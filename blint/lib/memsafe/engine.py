"""The memory-safety engine's entry point.

One function in, one :class:`FunctionAnalysis` out. The engine reaches
nothing else in blint: it decodes the function through the structured
builder, builds the CFG, and hands both to the driver. There is no
user-visible output on any code path here; the metadata JSON, the
findings and the SARIF output are unchanged. Tests and the debug
script under ``tests/scripts`` are the only callers.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Mapping
from typing import Any

from blint.lib import win_api_stack
from blint.lib.abi import (
    ABI_NOT_MODELLED,
    BY_NAME,
    extract_evidence,
    resolve_convention,
)
from blint.lib.call_names import call_name_lookup, mips_gp_base
from blint.lib.cfg import build_function_cfg
from blint.lib.disassembler import (
    build_addr_to_name_map,
    cfg_memory_view,
    fill_noreturn_calls,
    import_names_of_calls,
)
from blint.lib.memsafe.apis import ApiSummaryProvider
from blint.lib.memsafe.driver import FunctionAnalysis, analyze_cfg
from blint.lib.memsafe.effects import SummaryProvider
from blint.lib.memsafe.frames import FRAME_ARCHITECTURES, recover_frame_layout
from blint.lib.memsafe.isa.decode import normalize_arch
from blint.lib.memsafe.isa.model import InstructionKind
from blint.lib.memsafe.isa.structured import decode_binary_function
from blint.lib.memsafe.probes import StackProbe, stack_probes
from blint.lib.memsafe.registry import MODELLED_ARCHITECTURES
from blint.lib.memsafe.transfer import TransferContext


def architecture_of(arch_target: str) -> str | None:
    """The engine's name for a target architecture, None when unmodelled."""
    normalized = normalize_arch(arch_target)
    if normalized is None or normalized not in MODELLED_ARCHITECTURES:
        return None
    return normalized


def format_of(parsed_obj: Any) -> str:
    """The format word the convention lookup reads."""
    import lief

    if isinstance(parsed_obj, lief.ELF.Binary):
        return "elf"
    if isinstance(parsed_obj, lief.PE.Binary):
        return "pe"
    if isinstance(parsed_obj, lief.MachO.Binary):
        return "macho"
    return ""


def call_names_from_record(record: Mapping) -> dict[int, str]:
    """The resolved target addresses of one function's direct calls.

    The metadata record's ``direct_call_targets`` entries carry the
    name the disassembler resolved for each call, which is how the
    driver recognises allocation calls without reading any printed
    operand.
    """
    names: dict[int, str] = {}
    for entry in record.get("direct_call_targets", []) or []:
        address = entry.get("target_address")
        name = entry.get("target_name")
        if not address or not name:
            continue
        try:
            names[int(str(address), 16)] = name
        except ValueError:
            continue
    return names


def call_names_for_binary(metadata: Mapping, parsed_obj: Any) -> dict[int, str]:
    """Every address the binary names, for calls and tail jumps alike.

    A tail jump to an import has no ``direct_call_targets`` entry, so
    its name comes from the same address map the disassembler resolves
    call targets with: function symbols, PLT stubs and GOT slots.
    """
    return build_addr_to_name_map(dict(metadata), parsed_obj)


_COLD_SUFFIX = re.compile(r"^(?P<base>.+)\.cold(?:\.\d+)?$")


def fragment_base_name(symbol_name: str) -> str | None:
    """The function a ``foo.cold`` or ``foo.cold.N`` symbol is a fragment of."""
    if not isinstance(symbol_name, str):
        # A symbol table can carry bytes where a name is expected (an
        # ELF symbol whose bytes are no valid UTF-8); it names no
        # fragment.
        return None
    match = _COLD_SUFFIX.match(symbol_name)
    return match.group("base") if match else None


# The most recent parsed objects and their local function symbols, so the
# per-function cold-fragment lookups of one binary walk the symbol table
# only once (see ``_local_function_symbols``).
_LOCAL_SYMBOL_CACHE: dict[int, tuple[Any, list[Any]]] = {}


def _local_function_symbols(parsed_obj: Any) -> list[Any]:
    """The ELF local function symbols with a size, the shape GCC gives fragments.

    The walk over the whole symbol table is computed once per parsed
    object and kept in a small module-level cache: every function's
    cold-fragment lookup asks for the same list, and a binary with many
    functions beside many symbols would otherwise pay the product. LIEF
    objects take no Python attributes, so the cache lives beside them;
    each entry holds the object itself, which keeps its id valid, and
    only the most recent objects are kept.
    """
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return []
    cached = _LOCAL_SYMBOL_CACHE.get(id(parsed_obj))
    if cached is not None:
        return cached[1]
    symbols = [
        symbol
        for symbol in parsed_obj.symbols
        if symbol.type == lief.ELF.Symbol.TYPE.FUNC
        and symbol.binding == lief.ELF.Symbol.BINDING.LOCAL
        and symbol.size > 0
        and symbol.value
    ]
    _LOCAL_SYMBOL_CACHE[id(parsed_obj)] = (parsed_obj, symbols)
    while len(_LOCAL_SYMBOL_CACHE) > 4:
        _LOCAL_SYMBOL_CACHE.pop(next(iter(_LOCAL_SYMBOL_CACHE)))
    return symbols


def exported_function_addresses(parsed_obj: Any) -> frozenset[int]:
    """The addresses this binary exports to other code.

    ELF reads its dynamic symbols (a defined global or weak function),
    Mach-O its exported symbols, and PE its export table. A caller
    outside the process can pass such a function anything, so its
    parameters are input values; a local function's parameters are
    only what this binary's own callers pass.
    """
    import contextlib

    import lief

    found: set[int] = set()
    with contextlib.suppress(Exception):
        if isinstance(parsed_obj, lief.ELF.Binary):
            is_arm = parsed_obj.header.machine_type == lief.ELF.ARCH.ARM
            for symbol in parsed_obj.dynamic_symbols:
                if (
                    symbol.type == lief.ELF.Symbol.TYPE.FUNC
                    and symbol.value
                    and symbol.shndx != 0
                    and symbol.binding
                    in (lief.ELF.Symbol.BINDING.GLOBAL, lief.ELF.Symbol.BINDING.WEAK)
                ):
                    # A Thumb function's symbol address carries bit 0;
                    # the analysis addresses it without the bit.
                    found.add(int(symbol.value) & ~1 if is_arm else int(symbol.value))
        elif isinstance(parsed_obj, lief.MachO.Binary):
            for symbol in parsed_obj.exported_symbols:
                if symbol.value:
                    found.add(int(symbol.value))
        elif isinstance(parsed_obj, lief.PE.Binary):
            if parsed_obj.has_exports:
                base = int(parsed_obj.optional_header.imagebase)
                for entry in parsed_obj.get_export().entries:
                    found.add(base + int(entry.address))
    return frozenset(found)


def function_name_at(parsed_obj: Any, address: int) -> str | None:
    """The ELF function symbol that starts at ``address``, if there is one."""
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return None
    for symbol in parsed_obj.symbols:
        if symbol.type == lief.ELF.Symbol.TYPE.FUNC and symbol.value == address and symbol.name:
            return symbol.name
    return None


def cold_fragments(
    parsed_obj: Any, name: str, *, address: int, size: int
) -> list[tuple[int, int]]:
    """The cold fragments of the function ``name``, as ``(address, size)``.

    GCC splits rarely run code out of ``foo`` into a local function
    symbol named exactly ``foo.cold`` or ``foo.cold.N``. The
    ``.part.N``, ``.isra.N`` and ``.constprop.N`` clones are functions
    of their own that the program reaches by call, so they are not
    fragments. A fragment that overlaps the function's own range, or
    another fragment, is left out.
    """
    if not name:
        return []
    found: list[tuple[int, int]] = []
    taken = [(address, address + size)]
    candidates = sorted(
        (symbol.value, symbol.size)
        for symbol in _local_function_symbols(parsed_obj)
        if fragment_base_name(symbol.name) == name
    )
    for fragment_address, fragment_size in candidates:
        end = fragment_address + fragment_size
        if any(fragment_address < high and low < end for low, high in taken):
            continue
        taken.append((fragment_address, end))
        found.append((fragment_address, fragment_size))
    return found


def analyze_function(
    parsed_obj: Any,
    *,
    address: int,
    size: int,
    arch_target: str,
    call_names: Mapping[int, str] | None = None,
    name: str | None = None,
    debug_info: Any | None = None,
    cfi: Any | None = None,
    import_lookup: Mapping[int, Any] | None = None,
    summary_provider: SummaryProvider | None = None,
    memory: Any | None = None,
    params_from_input: bool | None = None,
    program_entry: bool = False,
    convention_override: str | None = None,
    driver_irp: bool = False,
    function_end: int | None = None,
) -> FunctionAnalysis:
    """Analyse one function and return the states at its calls.

    A function of an architecture the engine does not model returns an
    analysis with the reason recorded; it never borrows another
    architecture's model.

    ``name`` is the function's own symbol name; without it the ELF
    function symbol at ``address`` names the function. The function's
    ``.cold`` fragments are decoded and analysed together with it: one CFG covers the hot instructions and the fragments', so
    a jump into a fragment, and a jump from it back into the hot body,
    are ordinary edges. A jump from a fragment to anywhere else is a
    tail call.

    The frame layout is recovered before the fixed point runs and rides
    on the analysis; ``debug_info``, when given, contributes the
    locals' offsets and extents to it. ``cfi`` is the binary's
    :class:`~blint.lib.memsafe.cfa.CallFrameInfo`: a caller analysing
    several functions of one binary builds it once with
    ``read_call_frame_info`` and passes it to each, and without it the
    sections are read for this function alone. ``import_lookup`` is
    built the same way from the binary's own import tables, and marks
    the calls that land on a no-return import so the driver ends the
    path at them; a caller analysing several functions builds it once
    with ``call_name_lookup`` and passes it to each.

    ``summary_provider`` hands the call-effect step a summary per
    callee. None, the default, builds the API-summary provider from the
    table that ships with blint, keyed on the binary's own import
    tables and platform families.

    ``memory`` is the binary's memory view the block graph reads jump
    tables through (``cfg_memory_view``); a caller analysing several
    functions builds it once, and without it one is built here.

    ``params_from_input`` marks the parameters as input values; None
    asks the binary's export tables. ``program_entry`` marks the
    function the C runtime calls as the program's ``main``: its
    argument count is input read from outside, and the strings its
    argument and environment vectors point to are input bytes. The
    caller finds that function from the binary's own evidence
    (``summaries.program_entry_function``), never from its name.
    """
    arch = architecture_of(arch_target)
    if arch is None:
        return FunctionAnalysis(
            arch=arch_target or "unknown",
            convention="",
            converged=False,
            reason="unknown architecture",
        )
    convention, reason = resolve_convention(
        format_of(parsed_obj), arch_target, extract_evidence(parsed_obj)
    )
    if convention_override is not None:
        # One binary can hold functions of two conventions (Go's ABIInternal
        # functions beside the C code cgo links in), so a caller that knows
        # the function's convention names a record from the table. An
        # unknown name is refused, never read as the binary's default.
        override = BY_NAME.get(convention_override)
        if override is None:
            return FunctionAnalysis(
                arch=arch,
                convention="",
                converged=False,
                reason=ABI_NOT_MODELLED,
            )
        convention, reason = override, None
    if convention is None:
        return FunctionAnalysis(
            arch=arch,
            convention="",
            converged=False,
            reason=reason or "abi_not_modelled",
        )
    lookup = import_lookup if import_lookup else call_name_lookup(parsed_obj)
    try:
        instructions = decode_binary_function(
            parsed_obj,
            address=address,
            size=size,
            arch_target=arch_target,
        )
    except Exception:
        return FunctionAnalysis(
            arch=arch,
            convention=convention.name,
            converged=False,
            reason="decode failure",
        )
    function_name = name or function_name_at(parsed_obj, address) or ""
    segment_starts: list[int] = []
    ranges = [(address, address + size)]
    for fragment_address, fragment_size in cold_fragments(
        parsed_obj, function_name, address=address, size=size
    ):
        try:
            fragment = decode_binary_function(
                parsed_obj,
                address=fragment_address,
                size=fragment_size,
                arch_target=arch_target,
            )
        except Exception:
            # A fragment the decoder cannot read would turn the jumps
            # into it into exits, and its flow back into the body would
            # be lost: the function is not assessed.
            return FunctionAnalysis(
                arch=arch,
                convention=convention.name,
                converged=False,
                reason="decode failure",
            )
        if not fragment:
            continue
        segment_starts.append(len(instructions))
        ranges.append((fragment_address, fragment_address + fragment_size))
        instructions = [*instructions, *fragment]
    # The memory view of an unlinked object knows which operands a relocation
    # filled in, and says what they mean.
    resolve = getattr(memory, "resolve_operands", None)
    if resolve is not None:
        instructions = resolve(instructions)
    import_names: dict[int, str] = {}
    import_libraries: dict[int, str] = {}
    if lookup:
        # The body's and the fragments' calls alike: a call that lands
        # on, or reads its target from, an address the import tables
        # name as no-return ends its path, and a summary provider sees
        # the import a call lands on by that name alone. A PIE calls
        # its imports through a register the GOT slot was loaded into;
        # the walk tracks that register so the copy and heap rules see
        # the same import name the observation carries. MIPS names its
        # calls through the GOT the same way, seeded with the ``_gp``
        # value the binary's own tables state.
        fill_noreturn_calls(instructions, lookup, thumb=arch == "arm32")
        gp_base = mips_gp_base(parsed_obj) if arch == "mips64" else None
        for call_address, import_name in import_names_of_calls(
            instructions, lookup, thumb=arch == "arm32", mips_gp_base=gp_base
        ).items():
            import_names[call_address] = import_name.name
            import_libraries[call_address] = import_name.library
    truncated = _truncated_branch(instructions[: segment_starts[0]] if segment_starts else instructions,
                                  address, function_end, call_names, import_names)
    if truncated is not None:
        branch, target = truncated
        # The listing stopped before the function did: the code past the
        # decoded bytes is not in the CFG, so analysing the prefix alone
        # would report its paths as the whole function.
        return FunctionAnalysis(
            arch=arch,
            convention=convention.name,
            converged=False,
            reason=(
                f"{TRUNCATED_DECODE}: the branch at {branch:#x} targets {target:#x}, "
                f"inside the function (ends {function_end:#x}) but past the decoded bytes"
            ),
        )
    memory = memory if memory is not None else cfg_memory_view(parsed_obj)
    layout = None
    if arch in FRAME_ARCHITECTURES:
        layout = recover_frame_layout(
            parsed_obj,
            instructions,
            arch=arch,
            convention=convention,
            ranges=ranges,
            debug_info=debug_info,
            cfi=cfi,
            memory=memory,
            import_pops=_api_pops(parsed_obj, arch, import_names, import_libraries),
            probes=_stack_probes(parsed_obj, instructions, arch, arch_target, call_names, import_names, summary_provider),
        )
    if params_from_input is None:
        params_from_input = address in exported_function_addresses(parsed_obj)
    ctx = TransferContext(
        arch=arch,
        convention=convention,
        frame=layout,
        params_from_input=params_from_input,
        program_entry=program_entry,
    )
    # The binary's memory view rides on the context: the ARM32 literal
    # pools read their constants through it, and the i386 PIC thunk is
    # recognised from the bytes at its target.
    ctx.memory = memory
    ctx.driver_irp = driver_irp
    if function_end is not None and function_end > address:
        ctx.function_span = (address, function_end)
    ctx.pe_image = format_of(parsed_obj) == "pe"
    if format_of(parsed_obj) == "macho":
        from blint.lib.memsafe.objc import selector_tables

        ctx.objc_selector_refs = selector_tables(parsed_obj)[0] or None
    if summary_provider is None:
        # Production runs with the API-summary provider: the table ships
        # with blint, and the provider answers from the binary's own
        # import tables and platform families.
        summary_provider = ApiSummaryProvider.for_binary(parsed_obj)
    ctx.summary_provider = summary_provider
    ctx.import_names = import_names
    ctx.import_libraries = import_libraries
    cfg = build_function_cfg(instructions, address, segment_starts=segment_starts or None, memory=memory)
    analysis = analyze_cfg(instructions, cfg, ctx, call_names)
    analysis.frame = layout
    return analysis


def _stack_probes(
    parsed_obj,
    instructions: list,
    arch: str,
    arch_target: str,
    call_names: Mapping[int, str] | None,
    import_names: Mapping[int, str],
    provider: Any = None,
) -> dict[int, StackProbe]:
    """The calls of one function that reach a stack probe helper.

    Only a PE image keeps the helper as an unnamed function of its own; an
    unlinked object and a Mach-O image name it.
    """

    def name_of(ins) -> str | None:
        return import_names.get(ins.address) or (call_names or {}).get(ins.target or -1)

    # The provider is shared by every function of the binary, and the same
    # few helpers are called from most of them.
    bodies = getattr(provider, "_probe_bodies", None)
    if bodies is None:
        bodies = {}
        with contextlib.suppress(Exception):
            object.__setattr__(provider, "_probe_bodies", bodies)

    def body_of(address: int, size: int) -> list:
        if address not in bodies:
            bodies[address] = decoded(address, size)
        return bodies[address]

    def decoded(address: int, size: int) -> list:
        with contextlib.suppress(Exception):
            return decode_binary_function(
                parsed_obj, address=address, size=size, arch_target=arch_target, has_symbol=False
            )
        return []

    return stack_probes(
        instructions,
        arch,
        name_of=name_of,
        body_of=body_of if format_of(parsed_obj) == "pe" else None,
    )


def _api_pops(
    parsed_obj, arch: str, import_names: dict[int, str], import_libraries: dict[int, str]
) -> dict[int, int]:
    """The bytes each imported callee of an i386 PE function pops, by call address."""
    if arch != "i386" or format_of(parsed_obj) != "pe":
        return {}
    pops = {}
    for address, name in import_names.items():
        api = win_api_stack.lookup(name, import_libraries.get(address, ""))
        if api is not None:
            pops[address] = api.pop_bytes
    return pops


# The reason an analysis carries when the decode window ended before the
# function did.
TRUNCATED_DECODE = "truncated decode"


def _truncated_branch(
    instructions: list,
    address: int,
    function_end: int | None,
    call_names: Mapping[int, str] | None,
    import_names: Mapping[int, str],
) -> tuple[int, int] | None:
    """A direct branch into the function's own bytes past the decoded ones.

    ``function_end`` is the end the caller knows for the function. A jump
    or conditional branch whose target lies at or after the end of the
    last decoded instruction and before ``function_end`` continues code
    the listing cut off, unless the target is named (a tail call into a
    function that starts there). Returns ``(branch, target)`` for the
    first such branch, or None.
    """
    if not instructions or function_end is None or function_end <= address:
        return None
    decoded_end = max(ins.address + ins.size for ins in instructions)
    if decoded_end >= function_end:
        return None
    names = call_names or {}
    for ins in instructions:
        if ins.kind not in (InstructionKind.JUMP, InstructionKind.COND_BRANCH):
            continue
        target = ins.target
        if target is None or not decoded_end <= target < function_end:
            continue
        if target in names or ins.address in import_names:
            continue
        return ins.address, target
    return None


def analyze_call_instructions(
    parsed_obj: Any,
    *,
    address: int,
    size: int,
    arch_target: str,
) -> list:
    """The decoded call instructions of one function, for the debug script."""
    arch = architecture_of(arch_target)
    if arch is None:
        return []
    instructions = decode_binary_function(
        parsed_obj,
        address=address,
        size=size,
        arch_target=arch_target,
    )
    return [ins for ins in instructions if ins.kind is InstructionKind.CALL]
