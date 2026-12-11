"""The memory-safety engine's entry point.

One function in, one :class:`FunctionAnalysis` out. The engine reaches
nothing else in blint: it decodes the function through the structured
builder, builds the CFG, and hands both to the driver. There is no
user-visible output on any code path here; the metadata JSON, the
findings and the SARIF output are unchanged. Tests and the debug
script under ``tests/scripts`` are the only callers.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from blint.lib.abi import (
    extract_evidence,
    resolve_convention,
)
from blint.lib.cfg import build_function_cfg
from blint.lib.disassembler import build_addr_to_name_map
from blint.lib.memsafe.driver import FunctionAnalysis, analyze_cfg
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


def analyze_function(
    parsed_obj: Any,
    *,
    address: int,
    size: int,
    arch_target: str,
    call_names: Mapping[int, str] | None = None,
) -> FunctionAnalysis:
    """Analyse one function and return the states at its calls.

    A function of an architecture the engine does not model returns an
    analysis with the reason recorded; it never borrows another
    architecture's model.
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
    ctx = TransferContext(arch=arch, convention=convention)
    cfg = build_function_cfg(instructions, address)
    return analyze_cfg(instructions, cfg, ctx, call_names)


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
