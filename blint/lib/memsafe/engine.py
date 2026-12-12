"""The memory-safety engine's entry point.

One function in, one :class:`FunctionAnalysis` out. The engine reaches
nothing else in blint: it decodes the function through the structured
builder, builds the CFG, and hands both to the driver. There is no
user-visible output on any code path here; the metadata JSON, the
findings and the SARIF output are unchanged. Tests and the debug
script under ``tests/scripts`` are the only callers.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from blint.lib.abi import (
    extract_evidence,
    resolve_convention,
)
from blint.lib.cfg import build_function_cfg
from blint.lib.disassembler import build_addr_to_name_map
from blint.lib.memsafe.driver import FunctionAnalysis, analyze_cfg
from blint.lib.memsafe.frames import FRAME_ARCHITECTURES, recover_frame_layout
from blint.lib.memsafe.isa.decode import normalize_arch
from blint.lib.memsafe.isa.model import InstructionKind
from blint.lib.memsafe.isa.structured import decode_binary_function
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
    match = _COLD_SUFFIX.match(symbol_name)
    return match.group("base") if match else None


def _local_function_symbols(parsed_obj: Any) -> list[Any]:
    """The ELF local function symbols with a size, the shape GCC gives fragments."""
    import lief

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return []
    return [
        symbol
        for symbol in parsed_obj.symbols
        if symbol.type == lief.ELF.Symbol.TYPE.FUNC
        and symbol.binding == lief.ELF.Symbol.BINDING.LOCAL
        and symbol.size > 0
        and symbol.value
    ]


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
    sections are read for this function alone.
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
    if convention is None:
        return FunctionAnalysis(
            arch=arch,
            convention="",
            converged=False,
            reason=reason or "abi_not_modelled",
        )
    instructions = decode_binary_function(
        parsed_obj,
        address=address,
        size=size,
        arch_target=arch_target,
    )
    function_name = name or function_name_at(parsed_obj, address) or ""
    segment_starts: list[int] = []
    ranges = [(address, address + size)]
    for fragment_address, fragment_size in cold_fragments(
        parsed_obj, function_name, address=address, size=size
    ):
        fragment = decode_binary_function(
            parsed_obj,
            address=fragment_address,
            size=fragment_size,
            arch_target=arch_target,
        )
        if not fragment:
            continue
        segment_starts.append(len(instructions))
        ranges.append((fragment_address, fragment_address + fragment_size))
        instructions = [*instructions, *fragment]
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
        )
    ctx = TransferContext(arch=arch, convention=convention, frame=layout)
    cfg = build_function_cfg(instructions, address, segment_starts=segment_starts or None)
    analysis = analyze_cfg(instructions, cfg, ctx, call_names)
    analysis.frame = layout
    return analysis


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
