"""Nyxstone disassembly bridge and top-level dispatch for the operand model.

The per-architecture parsers take disassembly text and never import nyxstone.
This module provides:

- ``parse_instruction`` and ``parse_instructions`` for pure-text parsing (used
  by unit tests and by consumers that already hold disassembly text);
- ``decode_function_bytes`` and ``decode_binary_function`` for running blint's
  nyxstone path (including ARM32 per-function Thumb/ARM mode selection and
  ``$d`` data-span skipping) and feeding the result into the parsers.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from blint.lib.memsafe.isa._common import split_mnemonic_and_operands
from blint.lib.memsafe.isa.aarch64_parser import parse_aarch64, parse_aarch64_memory
from blint.lib.memsafe.isa.arm32_parser import (
    parse_arm32,
    parse_arm32_memory,
    parse_arm32_sequence,
)
from blint.lib.memsafe.isa.mips_parser import parse_mips, parse_mips_memory
from blint.lib.memsafe.isa.model import Instruction, MemoryAccess
from blint.lib.memsafe.isa.ppc64_parser import parse_ppc64, parse_ppc64_memory
from blint.lib.memsafe.isa.riscv_parser import parse_riscv, parse_riscv_memory
from blint.lib.memsafe.isa.x86_parser import parse_x86, parse_x86_memory

SUPPORTED_ISAS = frozenset(
    {"x86_64", "i386", "aarch64", "arm32", "riscv64", "mips32", "mips64", "ppc64le"}
)


def normalize_arch(arch_or_triple: str) -> str | None:
    """Normalize an architecture name or LLVM target triple to a modelled ISA."""
    raw = (arch_or_triple or "").strip().lower()
    if not raw:
        return None
    head = raw.split("-", 1)[0]
    if head in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if head in ("i386", "i486", "i586", "i686", "x86", "x86_32"):
        return "i386"
    if head in ("aarch64", "arm64", "arm64e", "aarch64_be"):
        return "aarch64"
    if head.startswith(("arm", "thumb")) and not head.startswith(("aarch64", "arm64")):
        return "arm32"
    if head in ("riscv64", "riscv64gc"):
        return "riscv64"
    if head in ("mips64", "mips64el"):
        return "mips64"
    if head in ("mips", "mipsel", "mips32", "mips32el"):
        return "mips32"
    if head in ("ppc64le", "powerpc64le"):
        return "ppc64le"
    return None


def parse_instruction(
    assembly: str,
    *,
    arch: str,
    address: int = 0,
    size: int = 0,
    raw_bytes: bytes = b"",
    mode: str | None = None,
    it_condition: str | None = None,
) -> Instruction:
    """Parse one disassembled instruction line into the operand model.

    Does not call nyxstone. Unknown architectures, unknown mnemonics, and
    unreadable operands return a ``not parsed`` record with no partial model.
    """
    norm = normalize_arch(arch)
    effective_size = size if size > 0 else len(raw_bytes)
    if norm is None:
        mnem, ops = split_mnemonic_and_operands(assembly)
        return Instruction.not_parsed(
            address=address,
            size=effective_size,
            raw_bytes=bytes(raw_bytes),
            mnemonic=mnem,
            operand_text=ops,
            arch=(arch or "unknown").lower(),
            detail=f"unsupported architecture {arch!r}",
            isa_mode=mode,
        )
    if norm in ("x86_64", "i386"):
        return parse_x86(
            assembly,
            arch=norm,
            address=address,
            size=effective_size,
            raw_bytes=bytes(raw_bytes),
        )
    if norm == "aarch64":
        return parse_aarch64(
            assembly,
            address=address,
            size=effective_size or 4,
            raw_bytes=bytes(raw_bytes),
        )
    if norm == "arm32":
        return parse_arm32(
            assembly,
            address=address,
            size=effective_size or (2 if mode == "thumb" else 4),
            raw_bytes=bytes(raw_bytes),
            mode=mode,
            it_condition=it_condition,
        )
    if norm == "riscv64":
        return parse_riscv(
            assembly,
            address=address,
            size=effective_size or 4,
            raw_bytes=bytes(raw_bytes),
        )
    if norm in ("mips32", "mips64"):
        return parse_mips(
            assembly,
            arch=norm,
            address=address,
            size=effective_size or 4,
            raw_bytes=bytes(raw_bytes),
        )
    if norm == "ppc64le":
        return parse_ppc64(
            assembly,
            address=address,
            size=effective_size or 4,
            raw_bytes=bytes(raw_bytes),
        )
    mnem, ops = split_mnemonic_and_operands(assembly)
    return Instruction.not_parsed(
        address=address,
        size=effective_size,
        raw_bytes=bytes(raw_bytes),
        mnemonic=mnem,
        operand_text=ops,
        arch=norm,
        detail=f"unsupported architecture {arch!r}",
        isa_mode=mode,
    )


def parse_instructions(
    items: Sequence[tuple[str, int, int, bytes] | tuple[str, int, int, bytes, str | None]],
    *,
    arch: str,
    mode: str | None = None,
) -> list[Instruction]:
    """Parse an ordered sequence of instructions, preserving cross-instruction state.

    Each element is ``(assembly, address, size, raw_bytes)`` or
    ``(assembly, address, size, raw_bytes, per_instr_mode)``. On ARM32 this
    propagates Thumb IT-block guard conditions to the guarded instructions.
    """
    norm = normalize_arch(arch)
    if norm == "arm32":
        arm_items: list[tuple[str, int, int, bytes, str | None]] = []
        for item in items:
            if len(item) == 5:
                asm, addr, sz, raw, item_mode = item
                arm_items.append((asm, addr, sz, bytes(raw), item_mode or mode))
            else:
                asm, addr, sz, raw = item
                arm_items.append((asm, addr, sz, bytes(raw), mode))
        return parse_arm32_sequence(arm_items)

    out: list[Instruction] = []
    for item in items:
        if len(item) == 5:
            asm, addr, sz, raw, item_mode = item
        else:
            asm, addr, sz, raw = item
            item_mode = mode
        out.append(
            parse_instruction(
                asm,
                arch=arch,
                address=addr,
                size=sz,
                raw_bytes=bytes(raw),
                mode=item_mode,
            )
        )
    return out


def parse_memory_operand(
    arch: str,
    operand_text: str,
    *,
    address: int = 0,
    size: int = 0,
    mode: str | None = None,
) -> tuple[str | None, str | None, int, int] | None:
    """Extract ``(base_family, index_family, scale, displacement)`` from operand text.

    Used to cross-check memory operands against external disassemblers such as
    ``llvm-objdump``. Returns ``None`` when no memory operand is found.
    """
    norm = normalize_arch(arch)
    mem: MemoryAccess | None = None
    if norm in ("x86_64", "i386"):
        mem = parse_x86_memory(operand_text, norm, address=address, size=size)
    elif norm == "aarch64":
        mem = parse_aarch64_memory(operand_text, address=address)
    elif norm == "arm32":
        mem = parse_arm32_memory(operand_text, address=address, mode=mode)
    elif norm == "riscv64":
        mem = parse_riscv_memory(operand_text)
    elif norm in ("mips32", "mips64"):
        reg_width = 64 if norm == "mips64" else 32
        mem = parse_mips_memory(operand_text, reg_width=reg_width)
    elif norm == "ppc64le":
        mem = parse_ppc64_memory(operand_text)
    if mem is None:
        return None
    return (
        mem.base.family if mem.base else None,
        mem.index.family if mem.index else None,
        mem.scale,
        mem.displacement,
    )


def _nyxstone_triple_for(arch_target: str, mode: str | None = None) -> tuple[str, str, str]:
    """Return ``(nyxstone_triple, cpu, features)`` using blint's disassembler helpers."""
    from blint.lib.disassembler import (
        _arm32_mode_triples,
        _default_disassembly_features,
        _is_arm32_target,
        _merge_features,
        _to_nyxstone_triple,
    )

    nyx_triple = _to_nyxstone_triple(arch_target)
    cpu = ""
    if _is_arm32_target(nyx_triple):
        arm_t, thumb_t = _arm32_mode_triples(nyx_triple)
        nyx_triple = thumb_t if mode == "thumb" else arm_t
    elif nyx_triple.lower().startswith(("ppc64", "powerpc64")):
        cpu = "pwr8"
    features = _merge_features(_default_disassembly_features(nyx_triple), "")
    return nyx_triple, cpu, features


def decode_function_bytes(
    raw_bytes: bytes | Sequence[int],
    *,
    address: int,
    arch_target: str,
    mode: str | None = None,
    cpu: str = "",
    features: str = "",
    stop_at_undecodable: bool = False,
) -> list[Instruction]:
    """Disassemble a function's bytes through blint's nyxstone path and parse them.

    Raises ``RuntimeError`` when nyxstone is not installed. When nyxstone fails
    to decode part of the buffer:

    - if ``stop_at_undecodable`` is True (for trailing alignment or traceback
      tables after a function body), decoding stops at the longest valid prefix;
    - otherwise, the longest valid prefix is parsed and the undecodable tail is
      appended as a ``not parsed`` record so data-in-code is never silently
      dropped or guessed.
    """
    from blint.lib.disassembler import (
        NYXSTONE_AVAILABLE,
        Nyxstone,
        _longest_decodable_prefix,
        _merge_features,
        _try_disassemble,
    )

    if not NYXSTONE_AVAILABLE:
        raise RuntimeError("nyxstone is not installed; install blint[extended] to disassemble")
    norm = normalize_arch(arch_target)
    byte_data = bytes(raw_bytes)
    if not byte_data:
        return []
    if norm is None:
        return [
            Instruction.not_parsed(
                address=address,
                size=len(byte_data),
                raw_bytes=byte_data,
                mnemonic="",
                operand_text="",
                arch=(arch_target or "unknown").lower(),
                detail=f"unsupported architecture {arch_target!r}",
                isa_mode=mode,
            )
        ]

    nyx_triple, default_cpu, default_feats = _nyxstone_triple_for(arch_target, mode=mode)
    merged_feats = _merge_features(default_feats, features)
    instance = Nyxstone(
        target_triple=nyx_triple,
        cpu=cpu or default_cpu,
        features=merged_feats,
    )
    byte_list = list(byte_data)
    decoded = _try_disassemble(instance, byte_list, address)
    consumed = 0
    if decoded is not None:
        consumed = sum(len(ins.bytes) for ins in decoded)
    else:
        decoded = _longest_decodable_prefix(instance, byte_list, address)
        consumed = sum(len(ins.bytes) for ins in decoded)

    items: list[tuple[str, int, int, bytes, str | None]] = [
        (ins.assembly, int(ins.address), len(ins.bytes), bytes(ins.bytes), mode)
        for ins in decoded
    ]
    parsed = parse_instructions(items, arch=norm, mode=mode)

    if consumed < len(byte_data) and not stop_at_undecodable:
        tail = byte_data[consumed:]
        parsed.append(
            Instruction.not_parsed(
                address=address + consumed,
                size=len(tail),
                raw_bytes=tail,
                mnemonic=".bytes",
                operand_text=tail[:8].hex(),
                arch=norm,
                detail="nyxstone failed to decode bytes (possible data in code)",
                isa_mode=mode,
            )
        )
    return parsed


def decode_binary_function(
    parsed_obj: Any,
    *,
    address: int,
    size: int,
    arch_target: str,
    raw_address: int | None = None,
    has_symbol: bool = True,
) -> list[Instruction]:
    """Disassemble one function from a LIEF binary using blint's mode decisions.

    On ARM32 ELF binaries this honours ``$a``/``$t``/``$d`` mapping symbols so
    inline literal pools (``$d``) are excluded instead of decoded as
    instructions, and each code span uses its stated Thumb or ARM mode.
    """
    from blint.lib.disassembler import (
        _arm32_code_spans,
        _arm32_function_mode,
        _arm32_mapping_symbol_modes,
        _arm32_mode_at,
        _arm32_section_for_address,
        _is_arm32_target,
    )

    is_arm32 = _is_arm32_target(arch_target)
    aligned = address & ~1 if is_arm32 else address
    raw_addr = raw_address if raw_address is not None else address

    content = parsed_obj.get_content_from_virtual_address(aligned, size)
    if not content:
        return []
    byte_data = bytes(content)

    if not is_arm32:
        norm = normalize_arch(arch_target)
        return decode_function_bytes(
            byte_data,
            address=aligned,
            arch_target=arch_target,
            stop_at_undecodable=(norm == "ppc64le"),
        )

    mapping_modes = _arm32_mapping_symbol_modes(parsed_obj)
    shndx = _arm32_section_for_address(parsed_obj, aligned)
    sec_modes = mapping_modes.get(shndx, []) if shndx is not None else []
    fn_mode, _src = _arm32_function_mode(raw_addr, sec_modes, has_symbol=has_symbol)
    if fn_mode == "data":
        return []
    spans = _arm32_code_spans(aligned, len(byte_data), sec_modes)
    results: list[Instruction] = []
    for span_start, span_len in spans:
        off = span_start - aligned
        span_bytes = byte_data[off : off + span_len]
        if not span_bytes:
            continue
        span_mode = _arm32_mode_at(sec_modes, span_start) or fn_mode
        if span_mode == "data":
            continue
        results.extend(
            decode_function_bytes(
                span_bytes,
                address=span_start,
                arch_target=arch_target,
                mode=span_mode,
            )
        )
    return results
