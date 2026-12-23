"""Findings inside memory-safe code and the calls that cross its boundary.

Code attributed to Rust, Go or Swift is analysed like any other code, but
a finding inside it means something different: the language's own bounds
and overflow checks already stop most out-of-bounds accesses, so a
finding is reported only when the defect involves a call across the
language boundary into C or C++, or when it is a raw-pointer store or
load that no bounds-check branch of the language covers (a branch to the
language's panic or trap function dominates it). Findings in C or C++
code linked into a Rust or Go binary are reported like any other C code,
and every suppressed finding is recorded with its reason rather than
reading as clean.
"""

from __future__ import annotations

import contextlib
import re
from collections import ChainMap
from dataclasses import dataclass, field

from blint.lib.languages import CROSSING_LANGUAGES, GO, SAFE_LANGUAGES, C
from blint.lib.memsafe.model import SuppressedFinding

# The Rust panic functions a failed bounds or slice-range check calls. The
# slice family was renamed over time (``slice_index_fail`` is the unified
# form of Rust 1.89 and later); ``slice_error_fail`` is a ``str`` slice at an
# out-of-range or non-boundary index and ``len_mismatch_fail`` the length
# check of ``copy_from_slice``.
RUST_PANIC_NEEDLES = (
    "panic_bounds_check",
    "slice_index_fail",
    "slice_index_len_fail",
    "slice_index_order_fail",
    "slice_start_index_len_fail",
    "slice_end_index_len_fail",
    "str_index_overflow_fail",
    "slice_error_fail",
    "len_mismatch_fail",
)
# Go's bounds-failure entry points: ``runtime.panicBounds`` (Go 1.25 and
# later), the older ``panicIndex``/``panicSlice*`` family, the ``goPanic*``
# functions those call, and the ``panicExtend*`` forms of 32-bit targets.
GO_PANIC_RE = re.compile(
    r"^(runtime\.)?(panicBounds|panicIndex|panicSlice|panicExtend|goPanicIndex|goPanicSlice|goPanicExtend)"
    r"[A-Za-z0-9_.]*$"
)
# Go's other runtime panics: a branch to one of these is a nil, division,
# shift or type check, not a bounds check.
GO_OTHER_PANIC_RE = re.compile(r"^(runtime\.)?(gopanic|panic[a-z][A-Za-z0-9_.]*)$")
# Swift's precondition failures; a failed array index check calls them in
# unoptimised builds, and an optimised build traps in place.
SWIFT_PANIC_NEEDLES = ("_assertion_failure", "_assertionFailure", "_swift_stdlib_reportFatalErrorInFile")

# The rules whose defect is a raw store or load into an object, the class a
# language bounds check covers. Everything else in safe code (a heap event,
# a stack escape, a return contract) is not a raw-pointer access and is
# reported only across a crossing.
RAW_ACCESS_RULES = frozenset(
    {
        "BLINT-MS-IDX-001",
        "BLINT-MS-IDX-002",
        "BLINT-MS-IDX-003",
        "BLINT-MS-IDX-004",
        "BLINT-MS-COPY-001",
        "BLINT-MS-COPY-002",
        "BLINT-MS-COPY-003",
        "BLINT-MS-COPY-004",
        "BLINT-MS-COPY-005",
        "BLINT-MS-STR-001",
        "BLINT-MS-STR-002",
        "BLINT-MS-SIZE-001",
        "BLINT-MS-PTR-001",
        "BLINT-MS-PTR-002",
        "BLINT-MS-INT-001",
        "BLINT-MS-INT-003",
        "BLINT-MS-INT-004",
        "BLINT-MS-UNINIT-001",
    }
)

# How far a panic sink may sit from the branch that guards it, in blocks.
_PANIC_REACH = 2


@dataclass(frozen=True)
class CrossCall:
    """One call from memory-safe code into C or C++, with the cgo plumbing
    when the crossing went through it."""

    address: int
    caller: str
    caller_language: str
    callee: str
    callee_language: str
    via: str | None = None
    caller_start: int = 0
    # The start of the C function a cgo trampoline reaches, when the call's
    # own state still held its address; the trace of a finding inside that
    # function reads the crossing from here.
    callee_start: int = 0


@dataclass(frozen=True)
class Crossings:
    """The cross-language call sites of one binary, two ways.

    ``sites`` keys a crossing by its call address, which a finding whose
    sink is the crossing itself reads. ``into`` keys one by the start of
    the C function it enters, which a finding inside that function (the
    cgo wrapper the strcpy was inlined into) reads, so the trace names
    where the safe side handed the pointer over.
    """

    sites: dict[int, CrossCall] = field(default_factory=dict)
    into: dict[int, CrossCall] = field(default_factory=dict)

    def to_dict(self) -> dict[str, str | int]:
        out: dict[str, str | int] = {
            "address": f"{self.address:#x}",
            "caller": self.caller,
            "caller_language": self.caller_language,
            "callee": self.callee,
            "callee_language": self.callee_language,
        }
        if self.via:
            out["via"] = self.via
        return out


# The attribution evidence strong enough to hold a finding back: the
# compile unit's DW_AT_language, the Go pclntab and a language's own
# mangling. A runtime-marker name (``rust_``, ``swift_``) is a naming
# convention that C shims share, so a function named only by it is
# treated like any other C code.
GATING_EVIDENCE = frozenset({"dwarf", "pclntab", "mangling"})


def gating_language(attribution: object, start: int) -> str:
    """The memory-safe language the gate applies to one function, or ""."""
    record = attribution.language_record(start) if attribution is not None else None
    if record is None or record.language not in SAFE_LANGUAGES:
        return ""
    if record.evidence not in GATING_EVIDENCE:
        return ""
    return record.language


def crossings_from_observations(
    analyses: dict[int, object],
    attribution: object,
    import_names: dict[int, tuple[str, str]],
    call_names: dict[int, str],
    function_names: dict[int, str] | None = None,
    linkage_names: dict[str, tuple[str, ...]] | None = None,
) -> Crossings:
    """The cross-language call sites, two ways.

    A function attributed Rust, Go or Swift calling a callee that is C or
    C++ (a local definition the attribution names, or an import) crosses.
    A Go function calling ``runtime.cgocall``/``runtime.asmcgocall``/
    ``crosscall2`` crosses through cgo: the callee recorded is the C
    wrapper the argument names when the state still holds its address,
    and the runtime trampoline's own name otherwise. ``sites`` keys each
    crossing by its call address, ``into`` by the start of the C function
    it enters. ``linkage_names`` (``languages._import_linkage_names`` of
    the metadata) maps a demangled import name to its linkage names, so a
    Swift standard-library import reads as Swift and not as C.
    """
    sites: dict[int, CrossCall] = {}
    into: dict[int, CrossCall] = {}
    function_names = function_names or {}
    imported_names = {
        str(name).lstrip("_")
        for name, _library in import_names.values()
        if name
    }
    for start, analysis in sorted(analyses.items()):
        if not gating_language(attribution, start):
            continue
        record = attribution.language_record(start)
        caller = (record.detail or "") if record.evidence == "pclntab" else function_names.get(start, f"{start:#x}")
        for observation in getattr(analysis, "observations", None) or ():
            address = int(observation.address)
            target = int(getattr(observation, "call_target", 0) or 0)
            name = observation.call_name or import_names.get(address, ("",))[0] or call_names.get(target, "")
            bare_name = name.lstrip("_")
            language = _callee_language(target, name, attribution, imported_names, linkage_names)
            if record.language == GO and bare_name in ("runtime.cgocall", "runtime.asmcgocall", "crosscall2", "crosscall2_trampoline"):
                reached_name, reached_start = _cgo_reached_callee(
                    observation, function_names, analysis=analysis
                )
                if reached_name:
                    cross = CrossCall(
                        address=address,
                        caller=caller,
                        caller_language=GO,
                        callee=reached_name,
                        callee_language=C,
                        via=f"cgo ({bare_name})",
                        caller_start=start,
                        callee_start=reached_start,
                    )
                    sites[address] = cross
                    if reached_start:
                        into.setdefault(reached_start, cross)
                    continue
            if language not in CROSSING_LANGUAGES:
                continue
            sites[address] = CrossCall(
                address=address,
                caller=caller,
                caller_language=record.language,
                callee=name or (f"{target:#x}" if target else ""),
                callee_language=language,
                via="cgo" if record.language == GO and name.startswith(("_cgo", "_Cfunc", "x_cgo")) else None,
                caller_start=start,
            )
    return Crossings(sites=sites, into=into)


def _callee_language(
    target: int,
    name: str,
    attribution: object,
    imported_names: set[str] | None = None,
    linkage_names: dict[str, tuple[str, ...]] | None = None,
) -> str | None:
    """The language a call's callee was built from, or None unnamed.

    The attribution's own rule decides (``languages._callee_language``):
    a local function answers from its record, an import is read from its
    linkage names and its mangling with the format's underscore removed,
    a language runtime's entry point belongs to that language, and a
    name with no local definition counts as C only when the binary's
    import tables name it.
    """
    from blint.lib import languages

    if attribution is None:
        # No attribution names no local function; the import and mangling
        # rules still apply to the name.
        attribution = languages.FunctionAttribution()
    return languages._callee_language(target, name, attribution, imported_names, linkage_names)

def _argument_address(value: object) -> int | None:
    """The absolute constant address an observation argument reading carries."""
    from blint.lib.memsafe.state import Pointer, RegionKind

    if isinstance(value, Pointer):
        if value.region.kind is not RegionKind.DATA:
            return None
        key = value.region.key
        offset = value.offset.as_constant()
        if isinstance(key, int) and offset is not None:
            return key + offset
        return None
    as_constant = getattr(value, "as_constant", None)
    if callable(as_constant):
        result = as_constant()
        return int(result) if result is not None else None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _loaded_data_candidate(ins: object, fixed_point: object, arch: str) -> int | None:
    """The word a preceding pc-relative load or address materialisation names.

    A Go ABI0 cgo wrapper loads the C wrapper's address with a rip-relative
    load (or a lea) before calling ``runtime.cgocall`` in ABIInternal
    registers. The engine's 64-bit abstract state keeps those loads
    conservative, so the crossing reader resolves the binary's immutable
    word directly when it still names a known function.
    """
    from blint.lib.memsafe.isa.model import MemoryDirection

    expected_register = {"x86_64": "rax", "aarch64": "x0"}.get(arch)
    written = {reg.family for reg in getattr(ins, "regs_written", ()) if not reg.implicit}
    if expected_register is not None and expected_register not in written:
        return None
    for memory in getattr(ins, "memory", ()):
        if memory.pc_relative_address is None:
            continue
        if str(getattr(ins, "mnemonic", "")).startswith("lea"):
            return int(memory.pc_relative_address)
        if memory.direction not in (
            MemoryDirection.READ,
            MemoryDirection.READ_WRITE,
        ):
            continue
        size = memory.width or fixed_point.ctx.ptr_width // 8
        if not 0 < size <= 8:
            continue
        reader = getattr(fixed_point.ctx.memory, "immutable_bytes", None)
        word = reader(memory.pc_relative_address, size) if reader is not None else None
        if not word:
            # Go's linker initialises a cgo wrapper pointer in writable
            # data; the value loaded here is the binary's own initial
            # word, and the caller requires it to name a cgo wrapper.
            read = getattr(fixed_point.ctx.memory, "read_memory", None)
            if read is not None:
                word = read(memory.pc_relative_address, size)
        if word and len(word) == size:
            return int.from_bytes(word, "little")
    return None


def _cgo_reached_callee(
    observation: object,
    function_names: dict[int, str],
    analysis: object | None = None,
) -> tuple[str, int]:
    """The C wrapper a cgo call reaches, from the argument the state holds.

    ``runtime.cgocall`` takes the wrapper's address as its first argument;
    when the observation's argument reading still holds that constant the
    address names the wrapper. A Go ABI0 wrapper calls the runtime through
    ABIInternal registers, so the first argument register is read directly
    and a preceding pc-relative load of its immutable data word is
    resolved when the transfer left the register unknown. Without such
    evidence the state lost the value, and nothing is guessed.
    """
    arguments = getattr(observation, "arguments", None) or {}
    positions = [0, *(position for position in sorted(arguments) if position != 0)]
    for position in positions:
        address = _argument_address(arguments.get(position))
        if address is None:
            continue
        named = function_names.get(address, "")
        if named and ("_cgo_" in named or "_Cfunc_" in named):
            return named, address
    from blint.lib.memsafe.isa.model import InstructionKind

    fixed_point = getattr(analysis, "fixed_point", None)
    if fixed_point is None:
        return "", 0
    index = fixed_point.index_of.get(int(getattr(observation, "address", 0) or 0))
    if index is None:
        return "", 0
    arch = str(getattr(getattr(fixed_point, "ctx", None), "arch", ""))
    block = fixed_point.block_of(observation.address)
    if block is not None:
        from blint.lib.disassembler import _track_slot_load

        carriers: dict[str, int] = {}
        address_registers: dict[str, int] = {}
        first, _last = fixed_point.blocks[block]
        for current in range(first, index):
            _track_slot_load(
                fixed_point.instructions[current], carriers, address_registers
            )
        expected_register = {"x86_64": "rax", "aarch64": "x0"}.get(arch)
        slot = carriers.get(expected_register) if expected_register else None
        if slot is not None:
            size = fixed_point.ctx.ptr_width // 8
            reader = getattr(fixed_point.ctx.memory, "immutable_bytes", None)
            word = reader(slot, size) if reader is not None else None
            if not word:
                read = getattr(fixed_point.ctx.memory, "read_memory", None)
                if read is not None:
                    word = read(slot, size)
            if word and len(word) == size:
                address = int.from_bytes(word, "little")
                named = function_names.get(address, "")
                if named and ("_cgo_" in named or "_Cfunc_" in named):
                    return named, address
                parsed_obj = getattr(fixed_point.ctx.memory, "parsed_obj", None)
                if not named and parsed_obj is not None:
                    with contextlib.suppress(Exception):
                        import lief

                        if isinstance(parsed_obj, lief.MachO.Binary):
                            from blint.lib.macho_objc import _MachoReader

                            target = _MachoReader(parsed_obj).ptr(slot)
                            if target is not None:
                                address = int(target)
                                named = function_names.get(address, "")
                                if named and ("_cgo_" in named or "_Cfunc_" in named):
                                    return named, address
    for current in range(index - 1, -1, -1):
        ins = fixed_point.instructions[current]
        if ins.kind in (
            InstructionKind.CALL,
            InstructionKind.INDIRECT_CALL,
            InstructionKind.JUMP,
            InstructionKind.COND_BRANCH,
            InstructionKind.RETURN,
        ):
            break
        address = _loaded_data_candidate(ins, fixed_point, arch)
        if address is None:
            continue
        named = function_names.get(address, "")
        if named and ("_cgo_" in named or "_Cfunc_" in named):
            return named, address
    return "", 0


class PanicSinks(set):
    """The addresses of the bounds-check sinks of one function.

    The set holds the calls to a bounds-failure panic and the trap
    instructions; ``other`` holds the calls to the language's other
    panics (arithmetic overflow, nil and alignment checks, unwrap), which
    a bounds check never branches to.
    """

    def __init__(self, bounds=(), other=()) -> None:
        super().__init__(bounds)
        self.other: set[int] = set(other)


def panic_class(name: str) -> str | None:
    """``bounds`` for a bounds-failure panic, ``other`` for any other panic,
    None for a name that is not a panic."""
    if not name:
        return None
    bare = name.lstrip("_")
    if any(needle in name for needle in RUST_PANIC_NEEDLES):
        return "bounds"
    if GO_PANIC_RE.match(bare):
        return "bounds"
    if any(needle in name for needle in SWIFT_PANIC_NEEDLES):
        return "bounds"
    if GO_OTHER_PANIC_RE.match(bare):
        return "other"
    lowered = name.lower()
    if "panic" in lowered or "unwrap_failed" in lowered or "assert_failed" in lowered:
        return "other"
    return None


def panic_functions_of(analysis: object, call_names: dict[int, str], import_names: dict[int, tuple[str, str]]) -> PanicSinks:
    """The bounds-check sinks one function contains.

    A call is named from its direct target, the import tables, or the
    pointer slot it reads its target from (a position-independent library
    reaches its own panic functions through the GOT, directly or through
    a register the slot was loaded into); the slot's relocation names the
    function. Trap instructions count as sinks too: an optimised Swift
    check traps in place, and Rust ends every panic path with one.
    """
    from blint.lib.memsafe.isa.model import InstructionKind

    bounds: set[int] = set()
    other: set[int] = set()
    fixed_point = getattr(analysis, "fixed_point", None)
    if fixed_point is None:
        return PanicSinks()
    # A view, not a copy: both maps name every function of the binary.
    names = ChainMap(call_names or {}, getattr(fixed_point, "call_names", None) or {})
    for first, last in fixed_point.blocks:
        carriers: dict[str, int] = {}
        address_registers: dict[str, int] = {}
        for index in range(first, last + 1):
            instruction = fixed_point.instructions[index]
            if instruction.kind == InstructionKind.TRAP:
                bounds.add(instruction.address)
            elif instruction.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
                name = _call_name(fixed_point, instruction, names, import_names, carriers)
                kind = panic_class(name)
                if kind == "bounds":
                    bounds.add(instruction.address)
                elif kind == "other":
                    other.add(instruction.address)
            _track_carriers(instruction, carriers, address_registers)
    return PanicSinks(bounds, other)


def _track_carriers(instruction, carriers: dict[str, int], address_registers: dict[str, int]) -> None:
    from blint.lib.disassembler import _track_slot_load

    with contextlib.suppress(Exception):
        _track_slot_load(instruction, carriers, address_registers)


def _call_name(fixed_point, instruction, names, import_names, carriers) -> str:
    """The callee name of one call, from its target, import or pointer slot."""
    from blint.lib.memsafe.isa.model import MemoryDirection

    if instruction.target is not None and names.get(instruction.target):
        return names[instruction.target]
    imported = (import_names or {}).get(instruction.address)
    if imported and imported[0]:
        return imported[0]
    ctx = getattr(fixed_point, "ctx", None)
    ctx_imports = getattr(ctx, "import_names", None) or {}
    if ctx_imports.get(instruction.address):
        return ctx_imports[instruction.address]
    slot = None
    for access in instruction.memory:
        if access.direction in (MemoryDirection.READ, MemoryDirection.READ_WRITE) and access.pc_relative_address is not None:
            slot = int(access.pc_relative_address)
            break
    if slot is None:
        for register in instruction.regs_read:
            if not register.implicit and register.family in carriers:
                slot = carriers[register.family]
                break
    if slot is None:
        return ""
    parsed_obj = getattr(getattr(ctx, "memory", None), "parsed_obj", None)
    if parsed_obj is None:
        return ""
    from blint.lib.memsafe.summaries import _slot_word

    width = getattr(ctx, "ptr_width", 64)
    target = None
    with contextlib.suppress(Exception):
        target = _slot_word(parsed_obj, slot, width)
    if target is None:
        return ""
    return names.get(target, "")


def dominates_panic_check(
    finding_address: int,
    analysis: object,
    panic_addresses: set[int],
) -> bool:
    """Whether a bounds check of the language covers the finding's access.

    A conditional branch guards the access when all of these hold on the
    settled block graph:

    * its block dominates the access's block, so every path to the access
      runs the check;
    * one of its edges can never reach the access and reaches a
      bounds-failure panic or a trap within a few blocks, without passing
      a call to one of the language's other panics (an overflow, nil or
      unwrap check is not a bounds check);
    * the flags it branches on come from a compare, as every bounds check
      does, and the compared value is the value the access indexes with:
      the same register, unwritten between the two, or a reload of the
      same stack slot.

    A function with no CFG answers False, which leaves the finding
    reported: a missing graph is not a language check.
    """
    fixed_point = getattr(analysis, "fixed_point", None)
    if fixed_point is None:
        return False
    blocks = getattr(fixed_point, "blocks", None)
    successors = getattr(fixed_point, "successors", None)
    predecessors = getattr(fixed_point, "predecessors", None)
    if not blocks or successors is None or predecessors is None:
        return False
    finding_index = fixed_point.index_of.get(finding_address)
    finding_block = fixed_point.block_of(finding_address)
    if finding_index is None or finding_block is None:
        return False
    from blint.lib.memsafe.isa.model import InstructionKind

    other = getattr(panic_addresses, "other", set())
    # A panic or trap never returns: the edge a block holding one falls
    # through on is not a path, even when the call was not modelled as
    # no-return, so it neither bypasses a check nor reaches the access.
    live = _live_successors(fixed_point, successors, set(panic_addresses) | set(other))
    order = _dominator_order(blocks, live)
    dominators = _dominators(len(blocks), order, live, 0)
    reaches_finding = _blocks_reaching(finding_block, live)
    for block in sorted(dominators.get(finding_block, set())):
        if block == finding_block:
            continue
        first, last = blocks[block]
        branch = fixed_point.instructions[last]
        if branch.kind is not InstructionKind.COND_BRANCH:
            continue
        failing = [
            successor
            for successor, _kind in successors.get(block, ())
            if successor not in reaches_finding
        ]
        if not any(
            _reaches_panic(successor, successors, panic_addresses, other, fixed_point)
            for successor in failing
        ):
            continue
        compare = _flag_setter(fixed_point, first, last)
        if compare is None:
            continue
        if _compare_covers_access(fixed_point, compare, finding_index):
            return True
    return False


def _live_successors(fixed_point, successors: dict[int, tuple], sinks: set[int]) -> dict[int, tuple]:
    """The block graph without the edges out of blocks that end in a sink."""
    live: dict[int, tuple] = {}
    for block, edges in successors.items():
        first, last = fixed_point.blocks[block]
        if any(fixed_point.instructions[index].address in sinks for index in range(first, last + 1)):
            live[block] = ()
        else:
            live[block] = tuple(edges)
    return live


def _blocks_reaching(target: int, successors: dict[int, tuple]) -> set[int]:
    """Every block from which ``target`` is reachable, ``target`` included."""
    predecessors: dict[int, list[int]] = {}
    for source, edges in successors.items():
        for destination, _kind in edges:
            predecessors.setdefault(destination, []).append(source)
    seen = {target}
    frontier = [target]
    while frontier:
        block = frontier.pop()
        for source in predecessors.get(block, ()):
            if source not in seen:
                seen.add(source)
                frontier.append(source)
    return seen


def _reaches_panic(start: int, successors: dict[int, tuple], panic_addresses: set[int], other: set[int], fixed_point) -> bool:
    """Whether a short walk from ``start`` reaches a bounds-check sink.

    Instructions are read in order inside each block: a call to one of
    the language's other panics ends that path before any trap behind it
    counts.
    """
    seen = {start}
    frontier = [start]
    for _depth in range(_PANIC_REACH + 1):
        nxt = []
        for block in frontier:
            outcome = _block_panic(block, panic_addresses, other, fixed_point)
            if outcome is True:
                return True
            if outcome is False:
                continue
            for successor, _kind in successors.get(block, ()):
                if successor not in seen:
                    seen.add(successor)
                    nxt.append(successor)
        frontier = nxt
    return False


def _block_panic(block: int, panic_addresses: set[int], other: set[int], fixed_point) -> bool | None:
    """True at a bounds sink, False at another panic, None when neither."""
    first, last = fixed_point.blocks[block]
    for index in range(first, last + 1):
        address = fixed_point.instructions[index].address
        if address in other:
            return False
        if address in panic_addresses:
            return True
    return None


# Mnemonics that leave the flags as they were: data moves, address
# arithmetic and stack traffic between a compare and its branch.
_FLAG_NEUTRAL_PREFIXES = (
    "mov",
    "lea",
    "nop",
    "push",
    "pop",
    "ldr",
    "ldur",
    "ldp",
    "str",
    "stur",
    "stp",
    "adr",
    "lw",
    "ld",
    "sw",
    "sd",
)
# The compare mnemonics of the modelled instruction sets, the only flag
# producers a bounds check uses.
_COMPARE_MNEMONICS = frozenset(
    {
        "cmp",
        "cmpb",
        "cmpw",
        "cmpl",
        "cmpq",
        "cmn",
        "cmpd",
        "cmpdi",
        "cmpld",
        "cmpldi",
        "cmplw",
        "cmplwi",
        "cmpwi",
    }
)


def _flag_setter(fixed_point, first: int, last: int) -> int | None:
    """The index of the compare the block's closing branch reads, or None
    when the flags come from anything but a compare."""
    for index in range(last - 1, first - 1, -1):
        instruction = fixed_point.instructions[index]
        mnemonic = instruction.mnemonic.lower()
        if mnemonic in _COMPARE_MNEMONICS:
            return index
        if mnemonic.startswith("subs") and any(
            register.family in ("xzr", "wzr") for register in instruction.regs_written
        ):
            return index
        if mnemonic.startswith(_FLAG_NEUTRAL_PREFIXES) and not mnemonic.startswith(("movs", "lds")):
            continue
        return None
    return None


def _special_families(fixed_point) -> tuple[str, frozenset[str]]:
    """The stack pointer family and the families an address never indexes with."""
    convention = fixed_point.ctx.convention
    stack = convention.stack_pointer or ""
    frame = convention.frame_pointer or ""
    return stack, frozenset({stack, frame, "rip", "eip", "pc", "ip"} - {""})


def _access_registers(fixed_point, index: int) -> set[str]:
    """The registers the finding's instruction computes its access from."""
    from blint.lib.memsafe.isa.model import InstructionKind

    instruction = fixed_point.instructions[index]
    _stack, special = _special_families(fixed_point)
    if instruction.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL, InstructionKind.JUMP):
        return set(fixed_point.ctx.convention.integer_argument_registers)
    out: set[str] = set()
    for access in instruction.memory:
        for register in (access.base, access.index, access.offset_register):
            if register is not None and not register.implicit and register.family not in special:
                out.add(register.family)
    if out or instruction.memory:
        return out
    return {
        register.family
        for register in instruction.regs_read
        if not register.implicit and register.family not in special
    }


def _compare_covers_access(fixed_point, compare: int, access: int) -> bool:
    """Whether a compared operand carries the value the access indexes with."""
    from blint.lib.memsafe.isa.model import MemoryDirection

    instruction = fixed_point.instructions[compare]
    _stack, special = _special_families(fixed_point)
    compared: set[tuple] = set()
    for register in instruction.regs_read:
        if register.implicit or register.family in special:
            continue
        compared |= _value_sources(fixed_point, compare, register.family)
    for memory in instruction.memory:
        if memory.direction in (MemoryDirection.READ, MemoryDirection.READ_WRITE):
            key = _slot_key(memory, special)
            if key is not None:
                compared.add(key)
    if not compared:
        return False
    accessed: set[tuple] = set()
    for family in _access_registers(fixed_point, access):
        accessed |= _value_sources(fixed_point, access, family)
    return bool(compared & accessed)


def _slot_key(memory, special: frozenset[str]) -> tuple | None:
    """A frame slot an operand reads, named by its base and displacement."""
    if memory.base is None or memory.index is not None or memory.offset_register is not None:
        return None
    if memory.base.family not in special or memory.pc_relative_address is not None:
        return None
    return ("slot", memory.base.family, int(memory.displacement or 0))


_DATA_MOVE_PREFIXES = ("mov", "ldr", "ldur", "sxt", "uxt", "cdqe", "cltq")
_SOURCE_DEPTH = 8
# InstructionKind.CALL and InstructionKind.INDIRECT_CALL, by value.
_CALL_KINDS = ("call", "indirect-call")


def _value_sources(fixed_point, index: int, family: str, depth: int = 0) -> set[tuple]:
    """Where the value of ``family`` just before instruction ``index`` came from.

    The walk goes back through the block and then through a chain of
    single-predecessor blocks to the instruction that last wrote the
    register. A copy follows its source, address arithmetic follows every
    register it reads, a load from a frame slot names the slot, and any
    other definition names itself. A block reached by more than one edge
    names the register at that block's entry, so two values meet only when
    no path between them could have changed the register.
    """
    _stack, special = _special_families(fixed_point)
    block = fixed_point.block_of(fixed_point.instructions[index].address)
    if block is None:
        return {("def", index)}
    position = index - 1
    visited = {block}
    while True:
        first, _last = fixed_point.blocks[block]
        while position >= first:
            instruction = fixed_point.instructions[position]
            if any(register.family == family for register in instruction.regs_written):
                return _definition_sources(fixed_point, position, family, depth, special)
            if instruction.kind in _CALL_KINDS and family not in special:
                # A call may write any register the convention does not
                # preserve, its return registers among them, and the
                # instruction record does not list those writes.
                return {("def", position)}
            position -= 1
        predecessors = tuple(fixed_point.predecessors.get(block, ()))
        if len(predecessors) != 1 or predecessors[0] in visited:
            return {("entry", block, family)}
        block = predecessors[0]
        visited.add(block)
        position = fixed_point.blocks[block][1]


def _definition_sources(fixed_point, position: int, family: str, depth: int, special) -> set[tuple]:
    """The sources one defining instruction gives the register it writes."""
    from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection

    instruction = fixed_point.instructions[position]
    own = {("def", position)}
    if depth >= _SOURCE_DEPTH or instruction.kind is not InstructionKind.OTHER:
        return own
    mnemonic = instruction.mnemonic.lower()
    reads = [
        memory
        for memory in instruction.memory
        if memory.direction in (MemoryDirection.READ, MemoryDirection.READ_WRITE)
    ]
    sources = [
        register.family
        for register in instruction.regs_read
        if not register.implicit and register.family not in special
    ]
    if mnemonic.startswith(("xor", "eor", "sub")) and len(sources) == 2 and sources[0] == sources[1] and not reads:
        return set()
    if mnemonic.startswith(_DATA_MOVE_PREFIXES):
        if reads:
            key = _slot_key(reads[0], special)
            return {key} if key is not None else own
        out: set[tuple] = set()
        for source in sources:
            out |= _value_sources(fixed_point, position, source, depth + 1)
        return out
    if mnemonic.startswith(("lea", "add", "shl", "sal", "lsl", "imul", "mul", "madd", "orr", "and")):
        if reads:
            return own
        out = set()
        for source in sources:
            out |= _value_sources(fixed_point, position, source, depth + 1)
        return out or set()
    return own


def _dominator_order(blocks, successors) -> list[int]:
    """Blocks in reverse post-order, the walk the dominator pass needs."""
    seen = set()
    order: list[int] = []
    stack = [0]
    while stack:
        block = stack.pop()
        if block in seen:
            continue
        seen.add(block)
        order.append(block)
        for successor, _kind in successors.get(block, ()):
            if successor not in seen:
                stack.append(successor)
    return order


def _dominators(count: int, order: list[int], successors: dict[int, tuple], entry: int | None) -> dict[int, set[int]]:
    """The dominator sets of one reverse-post-order walk (the iterative
    algorithm of Cooper, Harvey and Kennedy)."""
    full = set(range(count))
    dominators = {block: set(full) for block in order}
    if entry is not None:
        dominators[entry] = {entry}
    changed = True
    while changed:
        changed = False
        for block in order:
            if block == entry:
                continue
            preds = [pred for pred in _predecessors_of(block, successors) if pred in dominators]
            if not preds:
                continue
            new = set(full)
            for pred in preds:
                new &= dominators[pred]
            new.add(block)
            if new != dominators[block]:
                dominators[block] = new
                changed = True
    return dominators


def _predecessors_of(block: int, successors: dict[int, tuple]) -> list[int]:
    return [src for src, dsts in successors.items() if any(dst == block for dst, _kind in dsts)]


def gate_findings(
    findings: list,
    language: str,
    analysis: object,
    crossings: dict[int, CrossCall],
    call_names: dict[int, str],
    import_names: dict[int, tuple[str, str]],
) -> tuple[list, list]:
    """Split one function's findings into what stays and what the
    safe-language gate holds back.

    A finding survives when its own address (or its trace's sink) is a
    crossing call site, or when it is a raw store or load no bounds-check
    branch of the language dominates. Everything else is recorded as
    suppressed, with the reason the gate read.
    """
    if language not in SAFE_LANGUAGES:
        return findings, []
    panic_addresses = panic_functions_of(analysis, call_names, import_names)
    sites = crossings.sites if isinstance(crossings, Crossings) else crossings
    into = crossings.into if isinstance(crossings, Crossings) else {}
    kept: list = []
    suppressed: list[SuppressedFinding] = []
    for finding in findings:
        sink = _sink_address(finding)
        if sink in sites or finding.address in sites:
            kept.append(finding)
            continue
        if finding.function.start in into:
            kept.append(finding)
            continue
        if finding.rule_id in RAW_ACCESS_RULES and analysis is not None:
            if not dominates_panic_check(finding.address, analysis, panic_addresses):
                kept.append(finding)
                continue
            suppressed.append(
                SuppressedFinding(
                    rule_id=finding.rule_id,
                    cwe=finding.cwe,
                    address=finding.address,
                    function_name=finding.function.name,
                    language=language,
                    reason="the language's own bounds check dominates the access",
                )
            )
            continue
        suppressed.append(
            SuppressedFinding(
                rule_id=finding.rule_id,
                cwe=finding.cwe,
                address=finding.address,
                function_name=finding.function.name,
                language=language,
                reason="inside memory-safe code with no crossing and no raw-pointer access",
            )
        )
    return kept, suppressed


def _sink_address(finding) -> int:
    """The finding's sink step address, when its trace names one."""
    for trace_step in reversed(finding.trace):
        if trace_step.role.value in ("sink", "use", "free", "call"):
            return trace_step.address
    return finding.address
