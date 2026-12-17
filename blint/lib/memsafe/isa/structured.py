"""Fill the operand model from nyxstone's structured disassembly result.

``decode_function_bytes`` and ``decode_binary_function`` mirror the text
path in ``decode.py`` with one extra keyword, ``source``, that selects the
builder: ``"structured"`` fills every model field from nyxstone's
``StructuredInstruction`` (the result of ``disassemble_to_structured``),
layering the architecture's semantics table on top for the facts the
structured result does not carry, and ``"text"`` runs the text parsers.
The structured builder is the default when the installed nyxstone has
``disassemble_to_structured``.

The model is the interface: both builders produce the same ``Instruction``
record for the same instruction, and the only visible difference is
``Instruction.source``. An instruction the structured builder cannot map
in full becomes a ``not parsed`` record with
``UNSUPPORTED_INSTRUCTION_REASON``, exactly as on the text path; the two
builders are never mixed within one function.

## Where each fact comes from

The structured result carries, and the builders take, these facts without
consulting the printed operands: instruction boundaries and size, mnemonic
and operand text, the control-flow kind, the resolved direct branch and
call targets, every register read and written (explicit and implicit, the
register tuples already expanded by the fork), the immediates on plain
operands (``operands[i].imm``, the resolved PC-relative ``target``, the
decoded ``value`` of a condition, logical immediate, shift, extend or
bitfield), the memory accesses (base, index, scale, displacement, width,
direction, segment, writeback mode, PC-relative address and its resolved
value), the ARM32 condition and IT state, the MIPS delay slot, and the
fork's ``unpredictable`` and ``memory_incomplete`` marks. A builder never
corrects a value the fork reports: it takes the value, or it refuses the
instruction with a reason (``unsupported_detail``).

The printed operand text is read on the structured path only for the
entries of this table. Every other read of the printed text in a
``structured_*.py`` builder is a bug, and the fork is the place to fix it.

| Fact | What the builder does |
| --- | --- |
| The model spelling of an explicit register (the AArch64 arrangement suffixes ``v0.16b``, the AArch64 NEON and SVE register lists, the PowerPC VSX numbers) | read from the printed operand, because the fork reports the register under one LLVM name (``q31``, the Altivec alias of a VSX register); the builder aligns the printed registers with the fork's operands |
| The AArch64 operands an alias hides: the zero register of ``tst``, ``cmp``, ``mvn``, ``neg`` and ``mov``, the ``#0`` of an integer compare against zero, the inverted condition of ``cset`` and ``cinc``, the default extend of an ``sp`` operand, and the SVE logical, shifted ``imm8`` and floating-point immediates | read from the printed operand, because the fork keeps the operand list of the underlying instruction whole and sets no value for the SVE immediates |
| The key into the semantics table: the printed mnemonic, its ARM32 ``s`` suffix and NEON data type, the IT mask of ``it``, the x86 ``lock``, ``rep`` and ``repne`` prefix records and the address-size marker, the ``.set`` lines the fork prefixes to a MIPS ``rdhwr`` | read from the printed text, because the fork's ``opcode_name`` is an LLVM record name and the prefixes print as records of their own |
| The semantics tables, layered on the fork's result: the x86 and AArch64 flag reads and writes, sign extension, the MIPS partial-word sides, the ARM32 ``pc`` read value, the ``lui`` and ``adrp`` written values, the x86 ``bt`` unknown address and ``vzero*`` zeroing, the PowerPC whole-CR moves, the XER[SO] read of the fixed-point compares, and the model kinds the fork cannot know (a conditional trap, the PowerPC ``bcl`` call) | properties of the model or of the manual that LLVM's descriptors leave out or list too broadly |

An instruction whose structured result is incomplete, or whose fork value is
wrong, is not parsed on the structured path, with a reason. The refusals
are listed with their bytes in ``tests/test_memsafe_isa_expected.py``.

The mapping helpers below are shared by the six per-instruction-set
builders; a builder keeps only what is specific to its instruction set.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from typing import Any

from blint.lib.memsafe.isa import decode as _decode
from blint.lib.memsafe.isa._common import sign_extend, split_mnemonic_and_operands
from blint.lib.memsafe.isa.decode import (
    SUPPORTED_ISAS,
    _data_record,
    _nyxstone_triple_for,
    _ppc64_traceback_start,
    normalize_arch,
)
from blint.lib.memsafe.isa.model import (
    UNSUPPORTED_INSTRUCTION_REASON,
    ArchExtras,
    Instruction,
    InstructionKind,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)

STRUCTURED_SOURCE = "structured"
TEXT_SOURCE = "text"

# The fork's access direction and writeback names onto the model's. A
# direction of ``None`` is an address computation or a prefetch hint that
# touches no memory; each builder maps it to what its table says.
DIRECTION_BY_NAME: dict[str, MemoryDirection] = {
    "Read": MemoryDirection.READ,
    "Write": MemoryDirection.WRITE,
    "ReadWrite": MemoryDirection.READ_WRITE,
}

WRITEBACK_BY_NAME: dict[str, WritebackMode] = {
    "None_": WritebackMode.NONE,
    "PreIndex": WritebackMode.PRE,
    "PostIndex": WritebackMode.POST,
}


def has_structured_api() -> bool:
    """True when the installed nyxstone can produce structured instructions."""
    from blint.lib.disassembler import Nyxstone

    return hasattr(Nyxstone, "disassemble_to_structured")


def default_source() -> str:
    """The builder selected when the caller names none."""
    return STRUCTURED_SOURCE if has_structured_api() else TEXT_SOURCE


def resolve_source(source: str | None) -> str:
    """Resolve a caller's ``source`` argument to ``"structured"`` or ``"text"``.

    An explicit source must name a builder. When ``disassemble_to_structured``
    is missing, ``source="structured"`` falls back to the text parsers, the
    same way an installation without the structured API always decodes.
    """
    if source is None:
        return default_source()
    if source == STRUCTURED_SOURCE and not has_structured_api():
        return TEXT_SOURCE
    if source not in (STRUCTURED_SOURCE, TEXT_SOURCE):
        raise ValueError(f"unknown decode source: {source!r}")
    return source


def _decode_prefix_structured(instance: Any, byte_data: bytes, address: int) -> list:
    """The longest prefix of ``byte_data`` nyxstone decodes, as structured records."""
    from blint.lib.disassembler import _longest_decodable_prefix, _try_disassemble

    byte_list = list(byte_data)
    decoded = _try_disassemble(instance, byte_list, address, structured=True)
    if decoded is None:
        decoded = _longest_decodable_prefix(instance, byte_list, address, structured=True)
    return decoded


_PPC_WORD = 4


def _decode_ppc64_runs_structured(
    instance: Any, byte_data: bytes, address: int
) -> tuple[list, list[tuple[int, int]]]:
    """Decode a PowerPC 64 function as structured records, stepping over undecodable runs."""
    from blint.lib.disassembler import _try_disassemble

    decoded: list = []
    runs: list[tuple[int, int]] = []
    pos = 0
    while pos < len(byte_data):
        part = _decode_prefix_structured(instance, byte_data[pos:], address + pos)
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
            source=STRUCTURED_SOURCE,
        )
    ]


def decode_function_bytes(
    raw_bytes: bytes | list[int],
    *,
    address: int,
    arch_target: str,
    mode: str | None = None,
    cpu: str = "",
    features: str = "",
    stop_at_undecodable: bool = False,
) -> list[Instruction]:
    """Disassemble a function's bytes through nyxstone's structured result.

    Instruction boundaries, ARM32 mode selection, ``$d`` data spans, the
    PowerPC 64 run handling and the traceback-table cut behave exactly as
    on the text path (see ``decode.decode_function_bytes``); only the
    builder that turns each record into the operand model differs.
    """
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
    if norm not in SUPPORTED_ISAS:
        return _whole_buffer_record(
            byte_data,
            address=address,
            arch=norm,
            detail=f"unsupported architecture {arch_target!r}",
            mode=mode,
        )

    nyx_triple, default_cpu, default_feats = _nyxstone_triple_for(arch_target, mode=mode)
    merged_feats = _merge_features(default_feats, features)
    try:
        instance = _decode._nyxstone_instance(nyx_triple, cpu or default_cpu, merged_feats)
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
        decoded, runs = _decode_ppc64_runs_structured(instance, byte_data, address)
    else:
        # ARM32 retries a word the ARMv8 decode features reject without
        # them (see decode._arm32_pre_v8_instance).
        decoded = _decode._decode_prefix(
            instance,
            byte_data,
            address,
            fallback=_decode._arm32_pre_v8_instance(nyx_triple, cpu or default_cpu, merged_feats),
            structured=True,
        )
        consumed = sum(len(ins.bytes) for ins in decoded)
        if consumed < len(byte_data) and not stop_at_undecodable:
            runs = [(consumed, len(byte_data))]

    records = build_instructions([(ins, mode) for ins in decoded], arch=arch_target, mode=mode)
    if not runs:
        return records

    if norm == "ppc64le":
        cut = _ppc64_traceback_start(records, runs, byte_data, address)
        if cut is not None:
            records = [ins for ins in records if ins.address - address < cut]
            runs = [run for run in runs if run[0] < cut]
    data_records = [
        replace(
            _data_record(byte_data[start:end], address=address + start, arch=norm, mode=mode),
            source=STRUCTURED_SOURCE,
        )
        for start, end in runs
    ]
    return sorted([*records, *data_records], key=lambda ins: ins.address)


def decode_binary_function(
    parsed_obj: Any,
    *,
    address: int,
    size: int,
    arch_target: str,
    raw_address: int | None = None,
    has_symbol: bool = True,
) -> list[Instruction]:
    """Disassemble one function from a LIEF binary through the structured builder.

    ARM32 ELF mapping symbols, the per-span Thumb/ARM modes and the MIPS
    per-ELF ISA level behave exactly as on the text path (see
    ``decode.decode_binary_function``).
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
            if fn_mode in ("arm", "thumb"):
                span_mode = fn_mode
            else:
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


# ---------------------------------------------------------------------------
# Model building from structured records


# nyxstone's InstructionKind maps one to one onto the model's kinds; the
# fork already folds the per-architecture corrections (Thumb returns, MIPS
# ``jr $ra``, the x86 trap opcodes) into it.
_INSTRUCTION_KINDS: dict[Any, InstructionKind] = {}


def _instruction_kind_map() -> dict[Any, InstructionKind]:
    global _INSTRUCTION_KINDS
    if not _INSTRUCTION_KINDS:
        try:
            from nyxstone import InstructionKind as ForkKind
        except ImportError:
            ForkKind = None  # type: ignore[assignment]
        if ForkKind is not None:
            _INSTRUCTION_KINDS = {
                ForkKind.Call: InstructionKind.CALL,
                ForkKind.IndirectCall: InstructionKind.INDIRECT_CALL,
                ForkKind.Return: InstructionKind.RETURN,
                ForkKind.Branch: InstructionKind.JUMP,
                ForkKind.ConditionalBranch: InstructionKind.COND_BRANCH,
                ForkKind.IndirectBranch: InstructionKind.INDIRECT_JUMP,
                ForkKind.Trap: InstructionKind.TRAP,
                ForkKind.Other: InstructionKind.OTHER,
            }
    return _INSTRUCTION_KINDS


def map_kind(sins: Any) -> InstructionKind:
    """Map the structured result's control-flow kind onto the model's."""
    return _instruction_kind_map().get(sins.kind, InstructionKind.OTHER)


def not_parsed(
    sins: Any,
    *,
    arch: str,
    mode: str | None,
    detail: str,
    mnemonic: str | None = None,
    operand_text: str | None = None,
) -> Instruction:
    """Build a not-parsed record from a structured result."""
    mnem, ops = split_mnemonic_and_operands(sins.assembly)
    return Instruction.not_parsed(
        address=sins.address,
        size=len(sins.bytes),
        raw_bytes=bytes(sins.bytes),
        mnemonic=mnemonic if mnemonic is not None else mnem,
        operand_text=operand_text if operand_text is not None else ops,
        arch=arch,
        detail=detail,
        isa_mode=mode,
        source=STRUCTURED_SOURCE,
    )


def extras_for(
    sins: Any,
    *,
    mode: str | None = None,
    **overrides: Any,
) -> ArchExtras:
    """Build ``ArchExtras`` from the structured result's per-architecture fields."""
    values: dict[str, Any] = {
        "has_delay_slot": bool(sins.has_delay_slot),
        "isa_mode": mode,
    }
    values.update(overrides)
    return ArchExtras(**values)


def build_instructions(
    items: list[tuple[Any, str | None]],
    *,
    arch: str,
    mode: str | None,
) -> list[Instruction]:
    """Build model records for an ordered run of structured instructions.

    Each item is ``(structured_instruction, per_instruction_mode)``. The
    per-architecture sequence post-processing runs here as it does on the
    text path: x86 prefix records fold into the instruction that follows
    and RISC-V ``auipc`` pairs resolve across the run.
    """
    norm = normalize_arch(arch)
    if norm in ("x86_64", "i386"):
        from blint.lib.memsafe.isa.structured_x86 import build_x86
        from blint.lib.memsafe.isa.x86_parser import apply_x86_prefix_records

        return apply_x86_prefix_records([build_x86(ins, arch=norm) for ins, _m in items])
    if norm == "aarch64":
        from blint.lib.memsafe.isa.structured_aarch64 import build_aarch64

        return [build_aarch64(ins, arch=norm) for ins, _m in items]
    if norm == "arm32":
        from blint.lib.memsafe.isa.structured_arm32 import build_arm32

        return [build_arm32(ins, arch=norm, mode=item_mode or mode) for ins, item_mode in items]
    if norm == "riscv64":
        from blint.lib.memsafe.isa.riscv_parser import parse_riscv_sequence
        from blint.lib.memsafe.isa.structured_riscv import build_riscv

        return parse_riscv_sequence([build_riscv(ins, arch=norm) for ins, _m in items])
    if norm in ("mips32", "mips64"):
        from blint.lib.memsafe.isa.mips_parser import mips_is_big_endian
        from blint.lib.memsafe.isa.structured_mips import build_mips

        big_endian = mips_is_big_endian(arch)
        return [build_mips(ins, arch=norm, big_endian=big_endian) for ins, _m in items]
    if norm == "ppc64le":
        from blint.lib.memsafe.isa.structured_ppc64 import build_ppc64

        return [build_ppc64(ins, arch=norm) for ins, _m in items]
    if norm == "s390x":
        from blint.lib.memsafe.isa.structured_s390x import build_s390x

        return [build_s390x(ins, arch=norm) for ins, _m in items]
    return [
        not_parsed(
            ins,
            arch=(arch or "unknown").lower(),
            mode=item_mode or mode,
            detail=f"unsupported architecture {arch!r}",
        )
        for ins, item_mode in items
    ]


def unsupported_detail(sins: Any) -> str | None:
    """Why the structured result itself is incomplete for this instruction.

    A load or store whose access the fork could not decompose carries
    ``memory_incomplete``; the builder refuses the instruction instead of
    filling a partial model.
    """
    if sins.unpredictable:
        return "the encoding is UNPREDICTABLE"
    if sins.memory_incomplete:
        return "nyxstone structured result is incomplete: memory access not decomposed"
    return None


class NotMapped(Exception):
    """Internal signal: the structured record cannot be mapped in full.

    The per-architecture builders raise it whenever the model would come
    out partial, and ``build_or_not_parsed`` turns it into a not-parsed
    record with ``UNSUPPORTED_INSTRUCTION_REASON``.
    """

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


def build_or_not_parsed(
    sins: Any,
    *,
    arch: str,
    mode: str | None,
    build: Callable[[], Instruction],
    mnemonic: str,
    operand_text: str,
    memory_incomplete: bool = False,
) -> Instruction:
    """Run ``build``, turning a ``NotMapped`` signal into a not-parsed record.

    A structured result flagged ``memory_incomplete`` is refused unless
    ``memory_incomplete`` is True: the caller sets it for the forms whose
    access the semantics table models without a byte access (the AArch64
    cache and system operations, the ARM32 coprocessor transfers).
    """
    detail = unsupported_detail(sins)
    if detail is not None and not memory_incomplete:
        return not_parsed(
            sins,
            arch=arch,
            mode=mode,
            detail=detail,
            mnemonic=mnemonic,
            operand_text=operand_text,
        )
    try:
        return build()
    except NotMapped as exc:
        return not_parsed(
            sins,
            arch=arch,
            mode=mode,
            detail=exc.detail,
            mnemonic=mnemonic,
            operand_text=operand_text,
        )


def clean_operand_token(token: str) -> str:
    """The register a printed operand token names, without its modifiers.

    Strips the immediate marker, the register-list braces, the lane
    suffix (``{ v2.s }[1]`` prints ``v2.s``), the writeback marker and a
    trailing operand after a comma.
    """
    low = (token or "").strip().lower()
    if "[" in low:
        low = low.split("[", 1)[0]
    for ch in ("#", "{", "}", "!"):
        low = low.replace(ch, "")
    if "," in low:
        low = low.split(",", 1)[0]
    return " ".join(low.split()).strip()


def fork_immediates(sins: Any) -> list[int]:
    """The immediate values the structured result carries on plain operands.

    The operands of a memory access carry the encoded displacement and
    scale fields, and the model takes those from the decomposed access,
    so only operands outside a memory access count here.
    """
    return [
        op.imm
        for op in sins.operands
        if op.kind.name in ("Immediate", "PcRelative") and op.memory_index < 0
    ]


_TAKES_LLVM_NAME: dict[Any, bool] = {}


def _takes_llvm_name(lookup: Callable[..., Any]) -> bool:
    """Whether a register lookup declares an ``llvm_name`` parameter.

    The builders call the lookup for every register of every instruction,
    and reading a signature is far slower than the lookup itself, so the
    answer is kept per function. A ``functools.partial`` that binds only
    keywords keeps the parameters of the function it wraps, so it shares
    that function's answer.
    """
    target = lookup
    while isinstance(target, partial) and not target.args:
        target = target.func
    cacheable = inspect.isfunction(target)
    if cacheable and target in _TAKES_LLVM_NAME:
        return _TAKES_LLVM_NAME[target]
    try:
        takes = "llvm_name" in inspect.signature(lookup).parameters
    except (TypeError, ValueError):
        takes = False
    if cacheable:
        _TAKES_LLVM_NAME[target] = takes
    return takes


def _lookup_reg(
    lookup: Callable[..., RegisterUse | None], reg: Any, **kwargs: Any
) -> RegisterUse | None:
    """Look a fork register up by its printed name, plus its LLVM name when the lookup takes one.

    Two registers can print alike (MIPS ``$31`` is both the return address
    and the FP control register FCR31), so a lookup that declares an
    ``llvm_name`` parameter also receives the fork's register name.
    """
    if _takes_llvm_name(lookup):
        kwargs["llvm_name"] = reg.name
    return lookup(reg.asm_name, **kwargs)


def memory_registers(
    acc: Any, lookup: Callable[..., RegisterUse | None]
) -> tuple[RegisterUse | None, RegisterUse | None]:
    """The base and index registers of one fork memory access.

    A register the fork names but the model does not hold is not mapped:
    the access would otherwise lose an address register.
    """
    found: list[RegisterUse | None] = []
    for reg in (acc.base, acc.index):
        if not reg.id:
            found.append(None)
            continue
        mapped = _lookup_reg(lookup, reg)
        if mapped is None:
            raise NotMapped(f"the address register {reg.asm_name} is not modelled")
        found.append(mapped)
    return found[0], found[1]


def memory_direction(acc: Any, *, prefetch: bool = False) -> MemoryDirection:
    """The model direction of a fork access.

    A prefetch hint carries the fork direction ``None_`` and touches no
    memory; any other access without a direction is not mapped.
    """
    if prefetch:
        return MemoryDirection.PREFETCH
    direction = DIRECTION_BY_NAME.get(acc.direction.name)
    if direction is None:
        raise NotMapped("the memory access has no direction")
    return direction


def memory_writeback(acc: Any) -> WritebackMode:
    """The writeback mode of a fork access."""
    return WRITEBACK_BY_NAME.get(acc.writeback.name, WritebackMode.NONE)


def map_implicit_registers(
    sins: Any, lookup: Callable[..., RegisterUse | None]
) -> tuple[list, list]:
    """Map the fork's implicit register accesses onto the model.

    ``lookup`` is the architecture's structured-register function; it
    returns None for registers the model does not carry, and those drop
    (LLVM's pipeline hints, the coprocessor state, the kernel-clobbered
    registers the descriptors conservatively list).
    """
    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    for access in sins.regs_read:
        if not access.implicit:
            continue
        reg = _lookup_reg(lookup, access.reg, implicit=True)
        if reg is not None:
            regs_read.append(reg)
    for access in sins.regs_written:
        if not access.implicit:
            continue
        reg = _lookup_reg(lookup, access.reg, implicit=True)
        if reg is not None:
            regs_written.append(reg)
    return regs_read, regs_written


# The AArch64 pair tuples name the zero register as a member (``LR_XZR``);
# the fork's lists omit it.
_TUPLE_ZERO_MEMBERS = frozenset({"xzr", "wzr"})


def _tuple_parts(name: str) -> list[str] | None:
    """The member names of an LLVM register tuple (``X12_X13``), or None."""
    parts = (name or "").split("_")
    return parts if len(parts) > 1 and all(parts) else None


def map_explicit_registers(
    sins: Any,
    lookup: Callable[..., RegisterUse | None],
    *,
    spell: Callable[[RegisterUse, Any, int], RegisterUse | None] | None = None,
    zero_op: Callable[[Any, int], RegisterUse | None] | None = None,
    unmapped_ok: Callable[[Any, int], bool] | None = None,
    list_drop_ok: Callable[[str], bool] | None = None,
) -> tuple[list, list]:
    """Map the fork's explicit register operands onto the model.

    ``spell`` decides the spelling an operand records from the printed
    operand text (the per-ISA spelling rule of the module docstring);
    returning None keeps the lookup's spelling. ``zero_op`` decides
    whether a zero-register operand (``xzr``, ``wzr``, ``$zero``) the
    fork's lists omit counts: the aliases that hide a zero register
    record nothing, the operands that print one record the printed
    spelling. ``unmapped_ok`` excuses an operand the ISA maps elsewhere,
    such as the PowerPC CR-bit register. ``list_drop_ok`` names the
    explicit list entries that are LLVM bookkeeping the model does not
    carry.

    The rule is never partial. An explicit operand whose register the
    model does not carry, or that neither fork list names, ends the
    mapping with ``NotMapped``. A register tuple operand (``X12_X13``)
    maps member by member and every member must appear in the matching
    list, except a zero register, which the lists omit and the model
    records by its name. An explicit list entry no operand names (the
    fixed registers of ``mov pc, lr`` and ``bx lr``, the x87 ``fxch``
    exchange write) stands as the list states it, and one the model does
    not carry ends the mapping the same way.
    """
    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    explicit_reads = {a.reg.id for a in sins.regs_read if not a.implicit}
    explicit_writes = {a.reg.id for a in sins.regs_written if not a.implicit}

    def listed_families(accesses: Any) -> set[str]:
        families: set[str] = set()
        for access in accesses:
            if access.implicit:
                continue
            reg = _lookup_reg(lookup, access.reg)
            if reg is not None:
                families.add(reg.family)
        return families

    read_families = listed_families(sins.regs_read)
    write_families = listed_families(sins.regs_written)
    covered_reads: set[str] = set()
    covered_writes: set[str] = set()
    operand_reads: set[int] = set()
    operand_writes: set[int] = set()

    for index, op in enumerate(sins.operands):
        if op.kind.name != "Register" or not op.reg.id:
            continue
        (operand_writes if op.is_def else operand_reads).add(op.reg.id)
        if op.is_def and op.is_use:
            operand_reads.add(op.reg.id)
        sink = regs_written if op.is_def else regs_read
        covered = covered_writes if op.is_def else covered_reads
        if op.reg.is_zero:
            if zero_op is not None:
                reg = zero_op(op, index)
                if reg is not None:
                    sink.append(reg)
                    covered.add(reg.family)
            continue
        if op.role == "segment" and op.reg.id not in explicit_reads | explicit_writes:
            # The segment operand is part of LLVM's five-operand memory
            # reference. An instruction that ignores the segment (``lea``)
            # lists it in neither register list, and nothing is read.
            continue
        if unmapped_ok is not None and unmapped_ok(op, index):
            continue
        in_lists = op.reg.id in (explicit_writes if op.is_def else explicit_reads)
        if op.is_def and op.is_use:
            in_lists = op.reg.id in explicit_writes or op.reg.id in explicit_reads
        parts = None if in_lists else _tuple_parts(op.reg.asm_name)
        if parts is not None:
            listed = write_families if op.is_def else read_families
            for part in parts:
                member = lookup(part)
                if member is None:
                    raise NotMapped(
                        f"register tuple {op.reg.asm_name!r} has a member the model does not carry"
                    )
                if part.lower() not in _TUPLE_ZERO_MEMBERS and member.family not in listed:
                    raise NotMapped(
                        f"register tuple {op.reg.asm_name!r} member {part!r} "
                        "is missing from the structured result"
                    )
                sink.append(member)
                covered.add(member.family)
                if op.is_def and op.is_use and op.reg.id in explicit_reads:
                    regs_read.append(member)
                    covered_reads.add(member.family)
            continue
        reg = _lookup_reg(lookup, op.reg)
        if reg is None:
            raise NotMapped(f"register operand {op.reg.asm_name!r} is not in the model")
        if spell is not None:
            reg = spell(reg, op, index) or reg
        if not in_lists:
            raise NotMapped(
                f"register operand {op.reg.asm_name!r} is missing from the structured result"
            )
        sink.append(reg)
        covered.add(reg.family)
        if op.is_def and op.is_use and op.reg.id in explicit_reads:
            # A tied operand is a write and a read; the write list got it.
            regs_read.append(reg)
            covered_reads.add(reg.family)
    for accesses, operand_ids, covered, sink in (
        (sins.regs_read, operand_reads, covered_reads, regs_read),
        (sins.regs_written, operand_writes, covered_writes, regs_written),
    ):
        for access in accesses:
            if access.implicit or access.reg.id in operand_ids:
                continue
            reg = _lookup_reg(lookup, access.reg)
            if reg is None:
                if list_drop_ok is not None and list_drop_ok(access.reg.asm_name):
                    continue
                raise NotMapped(f"register {access.reg.asm_name!r} is not in the model")
            if reg.family not in covered:
                sink.append(reg)
                covered.add(reg.family)
    return regs_read, regs_written


__all__ = [
    "DIRECTION_BY_NAME",
    "STRUCTURED_SOURCE",
    "SUPPORTED_ISAS",
    "TEXT_SOURCE",
    "UNSUPPORTED_INSTRUCTION_REASON",
    "WRITEBACK_BY_NAME",
    "NotMapped",
    "build_instructions",
    "build_or_not_parsed",
    "clean_operand_token",
    "decode_binary_function",
    "decode_function_bytes",
    "default_source",
    "extras_for",
    "fork_immediates",
    "has_structured_api",
    "map_explicit_registers",
    "map_implicit_registers",
    "map_kind",
    "memory_direction",
    "memory_registers",
    "memory_writeback",
    "not_parsed",
    "resolve_source",
    "sign_extend",
    "unsupported_detail",
]
