"""Nyxstone disassembly bridge and top-level dispatch for the operand model.

The per-architecture parsers take disassembly text and never import nyxstone.
This module provides:

- ``parse_instruction`` and ``parse_instructions`` for pure-text parsing (used
  by unit tests and by consumers that already hold disassembly text);
- ``decode_function_bytes`` and ``decode_binary_function`` for running blint's
  nyxstone path (including ARM32 per-function Thumb/ARM mode selection and
  ``$d`` data-span skipping) and feeding the result into the parsers.

Data in code is never decoded as instructions and never dropped silently.
Bytes nyxstone cannot decode become ``not parsed`` records. On PowerPC 64,
where jump tables sit inline after ``bctr``, every run of undecodable words
becomes one such record and decoding resumes after it; the one exception is
the ELFv2 traceback table at the end of a function, which GCC and LLVM place
inside the symbol's size and which is left out.
"""

from __future__ import annotations

from collections.abc import Sequence
from functools import lru_cache
from typing import Any

from blint.lib.memsafe.isa._common import split_mnemonic_and_operands
from blint.lib.memsafe.isa.aarch64_parser import parse_aarch64, parse_aarch64_memory
from blint.lib.memsafe.isa.arm32_parser import (
    parse_arm32,
    parse_arm32_memory,
    parse_arm32_sequence,
)
from blint.lib.memsafe.isa.mips_parser import mips_is_big_endian, parse_mips, parse_mips_memory
from blint.lib.memsafe.isa.model import Instruction, InstructionKind, MemoryAccess
from blint.lib.memsafe.isa.ppc64_parser import parse_ppc64, parse_ppc64_memory
from blint.lib.memsafe.isa.riscv_parser import (
    parse_riscv,
    parse_riscv_memory,
    parse_riscv_sequence,
)
from blint.lib.memsafe.isa.s390x_parser import parse_s390x, parse_s390x_memory
from blint.lib.memsafe.isa.x86_parser import (
    apply_x86_prefix_records,
    parse_x86,
    parse_x86_memory,
)

SUPPORTED_ISAS = frozenset(
    {"x86_64", "i386", "aarch64", "arm32", "riscv64", "mips32", "mips64", "ppc64le", "s390x"}
)

# The architectures whose operand model covers ordinary code well enough to
# build a block graph from. The s390x table covers the CPACF instructions
# and a handful of the forms around them, so about half the instructions of
# a GCC build stay not parsed; each one would end a block with no
# successor, leaving a straight-line function as disconnected blocks. Its
# functions record cfg_not_modelled instead.
CFG_MODELLED_ISAS = SUPPORTED_ISAS - {"s390x"}


def normalize_arch(arch_or_triple: str) -> str | None:
    """Normalize an architecture name or LLVM target triple to a modelled ISA."""
    raw = (arch_or_triple or "").strip().lower()
    if not raw:
        return None
    head = raw.split("-", 1)[0]
    if head in ("x86_64", "x86_64h", "amd64", "x64"):
        return "x86_64"
    if head in ("i386", "i486", "i586", "i686", "x86", "x86_32"):
        return "i386"
    # ARM64EC code is AArch64 instructions under the x64-compatible
    # convention; the convention is the ABI table's business, not the ISA's.
    if head in ("aarch64", "arm64", "arm64e", "arm64ec", "aarch64_be"):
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
    if head in ("s390x", "s390", "systemz"):
        return "s390x"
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
            big_endian=mips_is_big_endian(arch),
        )
    if norm == "ppc64le":
        return parse_ppc64(
            assembly,
            address=address,
            size=effective_size or 4,
            raw_bytes=bytes(raw_bytes),
        )
    if norm == "s390x":
        return parse_s390x(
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
    propagates Thumb IT-block guard conditions to the guarded instructions,
    on x86 it folds ``lock`` prefix records into the next instruction, and
    on RISC-V it resolves ``auipc`` pairs (see ``parse_riscv_sequence``).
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
    if norm in ("x86_64", "i386"):
        return apply_x86_prefix_records(out)
    if norm == "riscv64":
        return parse_riscv_sequence(out)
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
    elif norm == "s390x":
        mem = parse_s390x_memory(operand_text)
    if mem is None:
        return None
    return (
        mem.base.family if mem.base else None,
        mem.index.family if mem.index else None,
        mem.scale,
        mem.displacement,
    )


# Architecture spellings normalize_arch accepts that LLVM does not, and the
# triple architecture LLVM uses for each.
_LLVM_ARCH_FOR_ALIAS = {
    "x64": "x86_64",
    "amd64": "x86_64",
    "x86": "i386",
    "x86_32": "i386",
    "riscv64gc": "riscv64",
    "mips32": "mips",
    "mips32el": "mipsel",
}

# The ISA level LLVM decodes MIPS at when the caller names none. Without one
# LLVM uses MIPS32r1/MIPS64r1 and rejects the r2 instructions GCC emits by
# default (ext, ins, seb, wsbh, dext).
_MIPS_DEFAULT_CPU = {"mips32": "mips32r2", "mips64": "mips64r2"}


def _nyxstone_triple_for(arch_target: str, mode: str | None = None) -> tuple[str, str, str]:
    """Return ``(nyxstone_triple, cpu, features)`` using blint's disassembler helpers."""
    from blint.lib.disassembler import (
        _arm32_mode_triples,
        _default_disassembly_features,
        _is_arm32_target,
        _merge_features,
        _to_nyxstone_triple,
        decode_cpu_for_arch,
    )

    head, sep, rest = (arch_target or "").strip().partition("-")
    head = _LLVM_ARCH_FOR_ALIAS.get(head.lower(), head)
    nyx_triple = _to_nyxstone_triple(f"{head}{sep}{rest}")
    norm = normalize_arch(nyx_triple)
    cpu = ""
    if _is_arm32_target(nyx_triple):
        arm_t, thumb_t = _arm32_mode_triples(nyx_triple)
        nyx_triple = thumb_t if mode == "thumb" else arm_t
    elif norm in _MIPS_DEFAULT_CPU:
        cpu = _MIPS_DEFAULT_CPU[norm]
    else:
        cpu = decode_cpu_for_arch(nyx_triple)
    features = _merge_features(_default_disassembly_features(nyx_triple), "")
    return nyx_triple, cpu, features


@lru_cache(maxsize=64)
def _nyxstone_instance(triple: str, cpu: str, features: str) -> Any:
    """One shared Nyxstone instance per ``(triple, cpu, features)``.

    Raises ``ValueError`` when LLVM rejects the triple.
    """
    from blint.lib.disassembler import Nyxstone

    return Nyxstone(target_triple=triple, cpu=cpu, features=features)


def _whole_buffer_record(
    byte_data: bytes, *, address: int, arch: str, detail: str, mode: str | None
) -> list[Instruction]:
    return [
        Instruction.not_parsed(
            address=address,
            size=len(byte_data),
            raw_bytes=byte_data,
            mnemonic="",
            operand_text="",
            arch=arch,
            detail=detail,
            isa_mode=mode,
        )
    ]


def _data_record(data: bytes, *, address: int, arch: str, mode: str | None) -> Instruction:
    return Instruction.not_parsed(
        address=address,
        size=len(data),
        raw_bytes=data,
        mnemonic=".bytes",
        operand_text=data[:8].hex(),
        arch=arch,
        detail="nyxstone failed to decode bytes (possible data in code)",
        isa_mode=mode,
    )


def _arm32_pre_v8_instance(triple: str, cpu: str, features: str) -> Any:
    """The ARM32 instance without the ARMv8 features, or None off ARM32.

    ARMv8 AArch32 dropped swp/swpb and the generic coprocessor transfers,
    so the decode features that admit the ARMv8 Crypto Extension fail
    those ARMv7 words; the prefix decode retries such a word here.
    """
    from blint.lib.disassembler import ARM32_PRE_V8_FEATURES, _is_arm32_target, _merge_features

    if not _is_arm32_target(triple):
        return None
    try:
        return _nyxstone_instance(triple, cpu, _merge_features(features, ARM32_PRE_V8_FEATURES))
    except ValueError:
        return None


def _decode_prefix(
    instance: Any,
    byte_data: bytes,
    address: int,
    *,
    fallback: Any = None,
    structured: bool = False,
) -> list:
    """The longest prefix of ``byte_data`` nyxstone decodes, as nyxstone records.

    With ``fallback``, a word the main instance rejects gets one try with
    it, and the decode carries on past the word when that succeeds.
    """
    from blint.lib.disassembler import _longest_decodable_prefix, _try_disassemble

    decoded: list = []
    offset = 0
    while offset < len(byte_data):
        rest = list(byte_data[offset:])
        chunk = _try_disassemble(instance, rest, address + offset, structured=structured)
        if chunk is None:
            chunk = _longest_decodable_prefix(
                instance, rest, address + offset, structured=structured
            )
        decoded.extend(chunk)
        offset += sum(len(ins.bytes) for ins in chunk)
        if offset >= len(byte_data) or fallback is None:
            break
        older = _try_disassemble(
            fallback,
            list(byte_data[offset : offset + 4]),
            address + offset,
            1,
            structured=structured,
        )
        if not older:
            break
        decoded.extend(older)
        offset += sum(len(ins.bytes) for ins in older)
    return decoded


_PPC_WORD = 4
_PPC_TRACEBACK_TAG = b"\x00\x00\x00\x00"


def _decode_ppc64_runs(
    instance: Any, byte_data: bytes, address: int
) -> tuple[list, list[tuple[int, int]]]:
    """Decode a PowerPC 64 function, stepping over runs of undecodable words.

    Returns the nyxstone records and the ``(start, end)`` byte offsets of
    every undecodable run. A run ends at the next word nyxstone decodes on
    its own; a trailing partial word joins the run before it.
    """
    from blint.lib.disassembler import _try_disassemble

    decoded: list = []
    runs: list[tuple[int, int]] = []
    pos = 0
    while pos < len(byte_data):
        part = _decode_prefix(instance, byte_data[pos:], address + pos)
        decoded.extend(part)
        pos += sum(len(ins.bytes) for ins in part)
        if pos >= len(byte_data):
            break
        run_start = pos
        while pos < len(byte_data):
            word = byte_data[pos : pos + _PPC_WORD]
            if len(word) == _PPC_WORD and _try_disassemble(instance, list(word), address + pos):
                break
            pos += len(word)
        runs.append((run_start, pos))
    return decoded, runs


def _ppc64_traceback_start(
    parsed: list[Instruction], runs: list[tuple[int, int]], byte_data: bytes, address: int
) -> int | None:
    """Offset of the ELFv2 traceback table at the end of a function, if any.

    GCC and LLVM put the table inside the symbol's size, after the last
    instruction; it starts with an all-zero word, which does not decode. An
    undecodable run is taken to be the table, and left out with everything
    after it, when either

    - it runs to the end of the bytes and starts with the zero word or
      directly follows the final unconditional ``blr``, ``b`` or ``bctr``
      (a function can also end in a call that does not return), or
    - it starts with the zero word directly after that final terminator,
      even if words after it happen to decode.

    A run that a branch in the function targets is never the table.
    """
    if not runs:
        return None
    terminators = (
        InstructionKind.RETURN,
        InstructionKind.JUMP,
        InstructionKind.INDIRECT_JUMP,
    )
    last_end = None
    for ins in reversed(parsed):
        if ins.parsed and ins.kind in terminators and not ins.conditional:
            last_end = ins.address + ins.size - address
            break

    def _tagged(offset: int) -> bool:
        return byte_data[offset : offset + _PPC_WORD] == _PPC_TRACEBACK_TAG

    cut = None
    tail_start, tail_end = runs[-1]
    if tail_end == len(byte_data) and (_tagged(tail_start) or tail_start == last_end):
        cut = tail_start
    if last_end is not None and _tagged(last_end) and any(run[0] == last_end for run in runs):
        cut = last_end if cut is None else min(cut, last_end)
    if cut is None:
        return None
    table_start, end = address + cut, address + len(byte_data)
    if any(
        ins.target is not None and table_start <= ins.target < end
        for ins in parsed
        if ins.parsed and ins.kind != InstructionKind.CALL
    ):
        return None
    return cut


def decode_function_bytes(
    raw_bytes: bytes | Sequence[int],
    *,
    address: int,
    arch_target: str,
    mode: str | None = None,
    cpu: str = "",
    features: str = "",
    stop_at_undecodable: bool = False,
    source: str | None = None,
) -> list[Instruction]:
    """Disassemble a function's bytes through blint's nyxstone path and parse them.

    ``source`` selects the builder: ``"structured"`` fills the model from
    nyxstone's structured disassembly result, ``"text"`` runs the text
    parsers, and None picks the structured builder when the installed
    nyxstone has ``disassemble_to_structured`` and the text parsers
    otherwise (see ``structured.resolve_source``).

    Raises ``RuntimeError`` when nyxstone is not installed. An architecture
    the operand model does not cover, or one LLVM rejects, gives a single
    ``not parsed`` record for the whole buffer. When nyxstone fails to decode
    part of the buffer:

    - if ``stop_at_undecodable`` is True, decoding stops at the longest
      valid prefix and the rest is left out;
    - on PowerPC 64, each run of undecodable words becomes one ``not
      parsed`` record and decoding resumes after it, except for the
      trailing ELFv2 traceback table, which is left out (see
      ``_ppc64_traceback_start``);
    - otherwise, the longest valid prefix is parsed and the undecodable tail
      is appended as one ``not parsed`` record, so data in code is never
      silently dropped or guessed.
    """
    from blint.lib.memsafe.isa.structured import decode_function_bytes as decode_structured
    from blint.lib.memsafe.isa.structured import resolve_source

    if resolve_source(source) == "structured":
        return decode_structured(
            raw_bytes,
            address=address,
            arch_target=arch_target,
            mode=mode,
            cpu=cpu,
            features=features,
            stop_at_undecodable=stop_at_undecodable,
        )
    from blint.lib.disassembler import NYXSTONE_AVAILABLE, _merge_features

    if not NYXSTONE_AVAILABLE:
        raise RuntimeError("nyxstone is not installed; install blint[extended] to disassemble")
    norm = normalize_arch(arch_target)
    byte_data = bytes(raw_bytes)
    if not byte_data:
        return []
    if norm is None:
        return _whole_buffer_record(
            byte_data,
            address=address,
            arch=(arch_target or "unknown").lower(),
            detail=f"unsupported architecture {arch_target!r}",
            mode=mode,
        )

    nyx_triple, default_cpu, default_feats = _nyxstone_triple_for(arch_target, mode=mode)
    merged_feats = _merge_features(default_feats, features)
    try:
        instance = _nyxstone_instance(nyx_triple, cpu or default_cpu, merged_feats)
    except ValueError as exc:
        return _whole_buffer_record(
            byte_data,
            address=address,
            arch=norm,
            detail=f"nyxstone rejected target {nyx_triple!r}: {exc}",
            mode=mode,
        )

    runs: list[tuple[int, int]] = []
    if norm == "ppc64le" and not stop_at_undecodable:
        decoded, runs = _decode_ppc64_runs(instance, byte_data, address)
    else:
        decoded = _decode_prefix(
            instance,
            byte_data,
            address,
            fallback=_arm32_pre_v8_instance(nyx_triple, cpu or default_cpu, merged_feats),
        )
        consumed = sum(len(ins.bytes) for ins in decoded)
        if consumed < len(byte_data) and not stop_at_undecodable:
            runs = [(consumed, len(byte_data))]

    items: list[tuple[str, int, int, bytes, str | None]] = [
        (ins.assembly, int(ins.address), len(ins.bytes), bytes(ins.bytes), mode) for ins in decoded
    ]
    parsed = parse_instructions(items, arch=arch_target, mode=mode)
    if not runs:
        return parsed

    if norm == "ppc64le":
        cut = _ppc64_traceback_start(parsed, runs, byte_data, address)
        if cut is not None:
            parsed = [ins for ins in parsed if ins.address - address < cut]
            runs = [run for run in runs if run[0] < cut]
    records = [
        _data_record(byte_data[start:end], address=address + start, arch=norm, mode=mode)
        for start, end in runs
    ]
    return sorted([*parsed, *records], key=lambda ins: ins.address)


def decode_binary_function(
    parsed_obj: Any,
    *,
    address: int,
    size: int,
    arch_target: str,
    raw_address: int | None = None,
    has_symbol: bool = True,
    source: str | None = None,
) -> list[Instruction]:
    """Disassemble one function from a LIEF binary using blint's mode decisions.

    ``source`` selects the builder exactly as for ``decode_function_bytes``.

    On ARM32 ELF binaries this honours ``$a``/``$t``/``$d`` mapping symbols so
    inline literal pools (``$d``) are excluded instead of decoded as
    instructions, and each code span uses its stated Thumb or ARM mode. MIPS
    functions decode at the ISA level the ELF header names (``EF_MIPS_ARCH``).
    PowerPC 64 functions keep the code after an inline jump table and leave
    out the traceback table at their end (see ``decode_function_bytes``).
    """
    from blint.lib.disassembler import (
        _arm32_code_spans,
        _arm32_function_mode,
        _arm32_mapping_symbol_modes,
        _arm32_mode_at,
        _arm32_section_for_address,
        _is_arm32_target,
        decode_cpu_for_arch,
        mips_cpu_from_elf,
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
        cpu = ""
        if norm in ("mips32", "mips64"):
            # The ISA level, or the Octeon machine value, in e_flags;
            # decode_function_bytes falls back to r2.
            cpu = mips_cpu_from_elf(parsed_obj)
        elif norm == "s390x" or norm == "ppc64le":
            cpu = decode_cpu_for_arch(arch_target)
        return decode_function_bytes(
            byte_data,
            address=aligned,
            arch_target=arch_target,
            cpu=cpu,
            source=source,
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
                source=source,
            )
        )
    return results
