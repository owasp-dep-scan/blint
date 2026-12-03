"""Operand tokenizer and parser for ARM32 (ARM, Thumb, Thumb-2, VFP, NEON)."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Sequence

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    parse_signed_int,
    split_mnemonic_and_operands,
    split_operands_balanced,
)
from blint.lib.memsafe.isa.arm32_tables import (
    ARM32_BARRIER_OPTIONS,
    ARM32_CONDITIONS,
    ARM32_SEMANTICS,
    ARM32_SHIFT_OPS,
    REG_FLAGS_IMPLICIT,
    REG_FPSCR_IMPLICIT,
    REG_LR_IMPLICIT,
    REG_SP_IMPLICIT,
    Arm32MnemonicSpec,
    invert_arm32_condition,
    lookup_arm32_register,
    parse_arm32_reg_or_lane,
    split_arm32_mnemonic,
)
from blint.lib.memsafe.isa.model import (
    ArchExtras,
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)

__all__ = [
    "invert_arm32_condition",
    "parse_arm32",
    "parse_arm32_memory",
    "parse_arm32_sequence",
]

_FLOAT_IMM_RE = re.compile(r"^#[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$")
_NEON_ALIGN_RE = re.compile(r"^([^:\s]+)\s*:\s*(\d+)$")
_REG_RANGE_BANKS: dict[str, tuple[str, int]] = {
    "r0": ("r", 0),
    "a1": ("r", 0),
    "r1": ("r", 1),
    "a2": ("r", 1),
    "r2": ("r", 2),
    "a3": ("r", 2),
    "r3": ("r", 3),
    "a4": ("r", 3),
    "r4": ("r", 4),
    "v1": ("r", 4),
    "r5": ("r", 5),
    "v2": ("r", 5),
    "r6": ("r", 6),
    "v3": ("r", 6),
    "r7": ("r", 7),
    "v4": ("r", 7),
    "r8": ("r", 8),
    "v5": ("r", 8),
    "r9": ("r", 9),
    "sb": ("r", 9),
    "v6": ("r", 9),
    "r10": ("r", 10),
    "sl": ("r", 10),
    "v7": ("r", 10),
    "r11": ("r", 11),
    "fp": ("r", 11),
    "v8": ("r", 11),
    "r12": ("r", 12),
    "ip": ("r", 12),
    "r13": ("r", 13),
    "sp": ("r", 13),
    "r14": ("r", 14),
    "lr": ("r", 14),
    "r15": ("r", 15),
    "pc": ("r", 15),
}
_R_CANONICAL_BY_INDEX = [f"r{i}" for i in range(13)] + ["sp", "lr", "pc"]
_VFP_RANGE_RE = re.compile(r"^([sdq])(\d+)$")
_DTYPE_WIDTH_RE = re.compile(r"\.[iusfp]?(8|16|32|64)\b")


def _arm32_pc_base(address: int, mode: str | None, *, align_thumb: bool = False) -> int:
    """Compute the ARM32 PC base for PC-relative branches and literal loads.

    ARM state uses ``address + 8``. Thumb state (and unspecified mode) uses
    ``address + 4``, rounded down to 4 bytes for ``blx #imm``, ``adr``, and
    ``[pc, #imm]`` literal loads.
    """
    if mode == "arm":
        return address + 8
    base = address + 4
    if align_thumb:
        base &= ~3
    return base


def _is_float_imm(token: str) -> bool:
    return bool(_FLOAT_IMM_RE.match((token or "").strip()))


def _parse_shift_operand(
    token: str,
) -> tuple[str, int | None, RegisterUse | None] | None:
    """Parse an ARM32 shift modifier like ``lsl #2``, ``asr r3``, or ``rrx``."""
    parts = (token or "").strip().lower().split()
    if not parts:
        return None
    op = parts[0]
    if op not in ARM32_SHIFT_OPS:
        return None
    if op == "rrx":
        if len(parts) != 1:
            return None
        return ("rrx", None, None)
    if len(parts) != 2:
        return None
    imm = parse_signed_int(parts[1])
    if imm is not None:
        return (op, imm, None)
    reg = lookup_arm32_register(parts[1])
    if reg is not None:
        return (op, None, reg)
    return None


def _expand_reg_range(start_tok: str, end_tok: str) -> list[RegisterUse] | None:
    s_low = start_tok.strip().lower()
    e_low = end_tok.strip().lower()
    if s_low in _REG_RANGE_BANKS and e_low in _REG_RANGE_BANKS:
        _, s_idx = _REG_RANGE_BANKS[s_low]
        _, e_idx = _REG_RANGE_BANKS[e_low]
        if s_idx > e_idx:
            return None
        out: list[RegisterUse] = []
        for idx in range(s_idx, e_idx + 1):
            reg = lookup_arm32_register(_R_CANONICAL_BY_INDEX[idx])
            if reg is None:
                return None
            out.append(reg)
        return out

    ms = _VFP_RANGE_RE.match(s_low)
    me = _VFP_RANGE_RE.match(e_low)
    if ms and me and ms.group(1) == me.group(1):
        prefix = ms.group(1)
        s_idx = int(ms.group(2))
        e_idx = int(me.group(2))
        if s_idx > e_idx:
            return None
        out = []
        for idx in range(s_idx, e_idx + 1):
            reg = lookup_arm32_register(f"{prefix}{idx}")
            if reg is None:
                return None
            out.append(reg)
        return out

    return None


def _parse_reglist(token: str) -> tuple[list[RegisterUse], bool] | None:
    """Parse ``{r4, r5-r7, lr}`` or NEON ``{d0, d1}`` / ``{d0[0]}``."""
    s = (token or "").strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    inner = s[1:-1].strip()
    if not inner:
        return None
    regs: list[RegisterUse] = []
    has_lane = False
    for raw_item in inner.split(","):
        item = raw_item.strip()
        if not item:
            return None
        if "-" in item:
            bounds = item.split("-", 1)
            expanded = _expand_reg_range(bounds[0], bounds[1])
            if expanded is None:
                return None
            regs.extend(expanded)
            continue
        if item.endswith("[]"):
            reg = lookup_arm32_register(item[:-2])
            if reg is None:
                return None
            regs.append(reg)
            has_lane = True
            continue
        parsed = parse_arm32_reg_or_lane(item)
        if parsed is None:
            return None
        reg, lane = parsed
        if lane is not None:
            has_lane = True
        regs.append(reg)
    return (regs, has_lane) if regs else None


def _parse_signed_index_reg(token: str) -> tuple[RegisterUse, bool] | None:
    s = (token or "").strip()
    neg = False
    if s.startswith("-"):
        neg = True
        s = s[1:].strip()
    elif s.startswith("+"):
        s = s[1:].strip()
    reg = lookup_arm32_register(s)
    if reg is None:
        return None
    return reg, neg


def _dtype_element_bytes(dtype: str | None) -> int:
    if not dtype:
        return 4
    match = _DTYPE_WIDTH_RE.search(dtype)
    if not match:
        return 4
    return int(match.group(1)) // 8


def _parse_arm32_memory_expr(
    expr: str,
    address: int = 0,
    mode: str | None = None,
) -> MemoryAccess | None:
    """Parse a single ARM32 memory operand expression starting with ``[``."""
    s = (expr or "").strip()
    if not s.startswith("["):
        return None
    close_idx = s.find("]")
    if close_idx == -1:
        return None

    inner = s[1:close_idx].strip()
    after = s[close_idx + 1 :].strip()
    if not inner:
        return None

    inner_parts = [p.strip() for p in inner.split(",")]
    if any(not p for p in inner_parts):
        return None

    # Base register with optional NEON alignment suffix (e.g. r0:64).
    base_tok = inner_parts[0]
    align_match = _NEON_ALIGN_RE.match(base_tok)
    if align_match:
        base_tok = align_match.group(1)
    base_reg = lookup_arm32_register(base_tok)
    if base_reg is None:
        return None

    index_reg: RegisterUse | None = None
    scale = 1
    displacement = 0
    writeback = WritebackMode.NONE
    writeback_offset: int | None = None
    shift_op: str | None = None

    if after == "!":
        writeback = WritebackMode.PRE
    elif after.startswith(","):
        if len(inner_parts) != 1:
            return None
        post_text = after[1:].strip()
        if not post_text:
            return None
        post_parts = [p.strip() for p in post_text.split(",")]
        if any(not p for p in post_parts) or len(post_parts) > 2:
            return None
        writeback = WritebackMode.POST
        if len(post_parts) == 1:
            post_imm = parse_signed_int(post_parts[0])
            if post_imm is not None:
                writeback_offset = post_imm
            else:
                idx_parsed = _parse_signed_index_reg(post_parts[0])
                if idx_parsed is None:
                    return None
                index_reg, neg = idx_parsed
                if neg:
                    shift_op = "-"
        else:
            idx_parsed = _parse_signed_index_reg(post_parts[0])
            sh_parsed = _parse_shift_operand(post_parts[1])
            if idx_parsed is None or sh_parsed is None or sh_parsed[2] is not None:
                return None
            index_reg, neg = idx_parsed
            sh_name, sh_amt, _ = sh_parsed
            if sh_name == "lsl" and sh_amt is not None and 0 <= sh_amt <= 31:
                scale = 1 << sh_amt
            shift_op = f"-{sh_name}" if neg else sh_name
    elif after != "":
        return None

    if writeback != WritebackMode.POST:
        if len(inner_parts) == 1:
            if writeback == WritebackMode.PRE:
                writeback_offset = 0
        elif len(inner_parts) == 2:
            imm = parse_signed_int(inner_parts[1])
            if imm is not None:
                displacement = imm
                if writeback == WritebackMode.PRE:
                    writeback_offset = imm
            else:
                idx_parsed = _parse_signed_index_reg(inner_parts[1])
                if idx_parsed is None:
                    return None
                index_reg, neg = idx_parsed
                if neg:
                    shift_op = "-"
        elif len(inner_parts) == 3:
            idx_parsed = _parse_signed_index_reg(inner_parts[1])
            sh_parsed = _parse_shift_operand(inner_parts[2])
            if idx_parsed is None or sh_parsed is None or sh_parsed[2] is not None:
                return None
            index_reg, neg = idx_parsed
            sh_name, sh_amt, _ = sh_parsed
            if sh_name == "lsl" and sh_amt is not None and 0 <= sh_amt <= 31:
                scale = 1 << sh_amt
            shift_op = f"-{sh_name}" if neg else sh_name
        else:
            return None

    pc_rel: int | None = None
    if base_reg.family == "pc" and index_reg is None and writeback == WritebackMode.NONE:
        pc_rel = _arm32_pc_base(address, mode, align_thumb=True) + displacement

    return MemoryAccess(
        base=base_reg,
        index=index_reg,
        scale=scale,
        displacement=displacement,
        width=None,
        direction=MemoryDirection.READ,
        writeback=writeback,
        writeback_offset=writeback_offset,
        pc_relative_address=pc_rel,
        shift_op=shift_op,
    )


def parse_arm32_memory(
    expr: str,
    address: int = 0,
    mode: str | None = None,
) -> MemoryAccess | None:
    """Parse an ARM32 memory operand expression or extract one from operand text.

    Supports ``[base]``, ``[base, #disp]``, ``[base, #disp]!``, ``[base], #disp``,
    ``[base, +/-index]``, ``[base, +/-index, shift]``, ``[base], +/-index[, shift]``,
    NEON alignment specifiers such as ``[r0:64]!``, and full operand strings
    such as ``r0, [sp, #4]``.
    """
    s = (expr or "").strip()
    if not s:
        return None
    if s.startswith("["):
        return _parse_arm32_memory_expr(s, address=address, mode=mode)
    if "[" not in s:
        return None
    parts = split_operands_balanced(s)
    if not parts:
        return None
    for idx, part in enumerate(parts):
        if part.startswith("["):
            return _parse_arm32_memory_expr(
                ", ".join(parts[idx:]),
                address=address,
                mode=mode,
            )
    return None


def _with_mem_attrs(
    mem: MemoryAccess,
    *,
    width: int | None,
    direction: MemoryDirection,
    writeback: WritebackMode | None = None,
    writeback_offset: int | None = None,
) -> MemoryAccess:
    return MemoryAccess(
        base=mem.base,
        index=mem.index,
        scale=mem.scale,
        displacement=mem.displacement,
        width=width,
        direction=direction,
        segment=mem.segment,
        writeback=writeback if writeback is not None else mem.writeback,
        writeback_offset=(
            writeback_offset if writeback_offset is not None else mem.writeback_offset
        ),
        pc_relative_address=mem.pc_relative_address,
        shift_op=mem.shift_op,
    )


def _record_mem_regs(
    mem: MemoryAccess,
    regs_read: list[RegisterUse],
    regs_written: list[RegisterUse],
) -> None:
    if mem.base is not None:
        regs_read.append(mem.base)
        if mem.writeback != WritebackMode.NONE:
            regs_written.append(mem.base)
    if mem.index is not None:
        regs_read.append(mem.index)


def _block_writeback(wb_mode: str, total_bytes: int) -> tuple[WritebackMode, int]:
    if wb_mode == "db":
        return WritebackMode.PRE, -total_bytes
    if wb_mode == "da":
        return WritebackMode.POST, -total_bytes
    if wb_mode == "ib":
        return WritebackMode.PRE, total_bytes
    return WritebackMode.POST, total_bytes


def parse_arm32(
    assembly: str,
    *,
    address: int = 0,
    size: int = 4,
    raw_bytes: bytes = b"",
    mode: str | None = None,
    it_condition: str | None = None,
) -> Instruction:
    """Parse one disassembled ARM32 (ARM, Thumb, or Thumb-2) instruction.

    ``mode`` must be supplied by the caller (``"arm"``, ``"thumb"``, or
    ``None``) and is never guessed from ``raw_bytes``.
    """
    mnemonic, operand_text = split_mnemonic_and_operands(assembly)

    def _fail(detail: str) -> Instruction:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch="arm32",
            detail=detail,
            isa_mode=mode,
        )

    if not mnemonic:
        return _fail("empty assembly string")

    split = split_arm32_mnemonic(mnemonic)
    if split is None:
        return _fail(f"unsupported arm32 mnemonic: {mnemonic}")

    base, sets_flags, cond, dtype, it_mask = split
    spec: Arm32MnemonicSpec = ARM32_SEMANTICS[base]

    ops = split_operands_balanced(operand_text)
    if ops is None:
        return _fail("unbalanced operand delimiters")

    in_it_block = it_condition is not None and base != "it"
    if in_it_block and cond is None and it_condition is not None:
        it_norm = it_condition.strip().lower()
        if it_norm in ARM32_CONDITIONS and it_norm != "al":
            cond = it_norm

    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = spec.kind
    target: int | None = None
    pc_relative_target: int | None = None
    operand_shift: tuple[str, int] | None = None
    extra_cond: str | None = cond

    handler = spec.handler

    # IT-block instruction itself.
    if handler == "it":
        if len(ops) != 1:
            return _fail("it expects one condition operand")
        it_op = ops[0].strip().lower()
        if it_op not in ARM32_CONDITIONS:
            return _fail(f"invalid it condition: {ops[0]}")
        extra_cond = it_op
        regs_read.append(REG_FLAGS_IMPLICIT)
        return Instruction(
            address=address,
            size=size,
            bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch="arm32",
            parsed=True,
            kind=InstructionKind.OTHER,
            regs_read=dedup_regs(regs_read),
            extras=ArchExtras(
                condition=extra_cond,
                in_it_block=False,
                it_mask=it_mask,
                isa_mode=mode,
            ),
        )

    # Control flow handlers.
    if handler == "branch":
        if len(ops) != 1:
            return _fail("branch expects one target operand")
        imm = parse_signed_int(ops[0])
        if imm is None:
            return _fail(f"unparseable branch target: {ops[0]}")
        target = _arm32_pc_base(address, mode, align_thumb=False) + imm
        immediates.append(Immediate(imm, resolved_address=target))
        kind = InstructionKind.COND_BRANCH if cond is not None else InstructionKind.JUMP

    elif handler == "call":
        if len(ops) != 1:
            return _fail("bl expects one target operand")
        imm = parse_signed_int(ops[0])
        if imm is None:
            return _fail(f"unparseable call target: {ops[0]}")
        target = _arm32_pc_base(address, mode, align_thumb=False) + imm
        immediates.append(Immediate(imm, resolved_address=target))
        regs_written.append(REG_LR_IMPLICIT)
        kind = InstructionKind.CALL

    elif handler == "blx":
        if len(ops) != 1:
            return _fail("blx expects one operand")
        reg = lookup_arm32_register(ops[0])
        if reg is not None:
            regs_read.append(reg)
            regs_written.append(REG_LR_IMPLICIT)
            kind = InstructionKind.INDIRECT_CALL
        else:
            imm = parse_signed_int(ops[0])
            if imm is None:
                return _fail(f"unparseable blx operand: {ops[0]}")
            target = _arm32_pc_base(address, mode, align_thumb=True) + imm
            immediates.append(Immediate(imm, resolved_address=target))
            regs_written.append(REG_LR_IMPLICIT)
            kind = InstructionKind.CALL

    elif handler == "bx":
        if len(ops) != 1:
            return _fail("bx expects one register operand")
        reg = lookup_arm32_register(ops[0])
        if reg is None:
            return _fail(f"unparseable bx operand: {ops[0]}")
        regs_read.append(reg)
        kind = InstructionKind.RETURN if reg.family == "lr" else InstructionKind.INDIRECT_JUMP

    elif handler == "cbz":
        if len(ops) != 2:
            return _fail("cbz/cbnz expects two operands")
        reg = lookup_arm32_register(ops[0])
        imm = parse_signed_int(ops[1])
        if reg is None or imm is None:
            return _fail("unparseable cbz/cbnz operands")
        regs_read.append(reg)
        target = (address + 4) + imm
        immediates.append(Immediate(imm, resolved_address=target))
        kind = InstructionKind.COND_BRANCH

    elif handler == "tb":
        if not ops:
            return _fail("tbb/tbh expects a memory operand")
        mem = _parse_arm32_memory_expr(", ".join(ops), address=address, mode=mode)
        if mem is None:
            return _fail("unparseable tbb/tbh memory operand")
        mem = _with_mem_attrs(mem, width=spec.mem_width, direction=MemoryDirection.READ)
        memory.append(mem)
        _record_mem_regs(mem, regs_read, regs_written)
        kind = InstructionKind.INDIRECT_JUMP

    # Loads and stores.
    elif handler == "ldr":
        if len(ops) < 2:
            return _fail("load expects destination and memory operand")
        dst = lookup_arm32_register(ops[0])
        if dst is None:
            return _fail(f"invalid load destination: {ops[0]}")
        mem = _parse_arm32_memory_expr(", ".join(ops[1:]), address=address, mode=mode)
        if mem is None:
            return _fail("invalid load memory operand")
        width = spec.mem_width if spec.mem_width is not None else (dst.width // 8 or 4)
        mem = _with_mem_attrs(mem, width=width, direction=MemoryDirection.READ)
        memory.append(mem)
        regs_written.append(dst)
        _record_mem_regs(mem, regs_read, regs_written)
        if mem.pc_relative_address is not None:
            pc_relative_target = mem.pc_relative_address
        if dst.family == "pc":
            if (
                mem.base is not None
                and mem.base.family == "sp"
                and mem.writeback == WritebackMode.POST
            ):
                kind = InstructionKind.RETURN
            else:
                kind = InstructionKind.INDIRECT_JUMP

    elif handler == "ldrd":
        if len(ops) < 3:
            return _fail("ldrd expects two destinations and a memory operand")
        dst1 = lookup_arm32_register(ops[0])
        dst2 = lookup_arm32_register(ops[1])
        if dst1 is None or dst2 is None:
            return _fail("invalid ldrd destinations")
        mem = _parse_arm32_memory_expr(", ".join(ops[2:]), address=address, mode=mode)
        if mem is None:
            return _fail("invalid ldrd memory operand")
        mem = _with_mem_attrs(mem, width=spec.mem_width, direction=MemoryDirection.READ)
        memory.append(mem)
        regs_written.extend((dst1, dst2))
        _record_mem_regs(mem, regs_read, regs_written)
        if mem.pc_relative_address is not None:
            pc_relative_target = mem.pc_relative_address

    elif handler == "str":
        if len(ops) < 2:
            return _fail("store expects source and memory operand")
        src = lookup_arm32_register(ops[0])
        if src is None:
            return _fail(f"invalid store source: {ops[0]}")
        mem = _parse_arm32_memory_expr(", ".join(ops[1:]), address=address, mode=mode)
        if mem is None:
            return _fail("invalid store memory operand")
        width = spec.mem_width if spec.mem_width is not None else (src.width // 8 or 4)
        mem = _with_mem_attrs(mem, width=width, direction=MemoryDirection.WRITE)
        memory.append(mem)
        regs_read.append(src)
        _record_mem_regs(mem, regs_read, regs_written)

    elif handler == "strd":
        if len(ops) < 3:
            return _fail("strd expects two sources and a memory operand")
        src1 = lookup_arm32_register(ops[0])
        src2 = lookup_arm32_register(ops[1])
        if src1 is None or src2 is None:
            return _fail("invalid strd sources")
        mem = _parse_arm32_memory_expr(", ".join(ops[2:]), address=address, mode=mode)
        if mem is None:
            return _fail("invalid strd memory operand")
        mem = _with_mem_attrs(mem, width=spec.mem_width, direction=MemoryDirection.WRITE)
        memory.append(mem)
        regs_read.extend((src1, src2))
        _record_mem_regs(mem, regs_read, regs_written)

    elif handler == "strex":
        if base == "strexd":
            if len(ops) < 4:
                return _fail("strexd expects status, two values, and memory operand")
            status_reg = lookup_arm32_register(ops[0])
            val1 = lookup_arm32_register(ops[1])
            val2 = lookup_arm32_register(ops[2])
            if status_reg is None or val1 is None or val2 is None:
                return _fail("invalid strexd register operands")
            mem = _parse_arm32_memory_expr(", ".join(ops[3:]), address=address, mode=mode)
            if mem is None:
                return _fail("invalid strexd memory operand")
            regs_written.append(status_reg)
            regs_read.extend((val1, val2))
        else:
            if len(ops) < 3:
                return _fail("strex expects status, value, and memory operand")
            status_reg = lookup_arm32_register(ops[0])
            val_reg = lookup_arm32_register(ops[1])
            if status_reg is None or val_reg is None:
                return _fail("invalid strex register operands")
            mem = _parse_arm32_memory_expr(", ".join(ops[2:]), address=address, mode=mode)
            if mem is None:
                return _fail("invalid strex memory operand")
            regs_written.append(status_reg)
            regs_read.append(val_reg)
        mem = _with_mem_attrs(mem, width=spec.mem_width, direction=MemoryDirection.WRITE)
        memory.append(mem)
        _record_mem_regs(mem, regs_read, regs_written)

    # Stack push/pop and block transfers.
    elif handler in ("push", "vpush"):
        if len(ops) != 1:
            return _fail("push expects one register list")
        rl = _parse_reglist(ops[0])
        if rl is None:
            return _fail("invalid push register list")
        rlist, _ = rl
        total_bytes = sum(r.width // 8 for r in rlist)
        regs_read.append(REG_SP_IMPLICIT)
        regs_read.extend(rlist)
        regs_written.append(REG_SP_IMPLICIT)
        memory.append(
            MemoryAccess(
                base=REG_SP_IMPLICIT,
                displacement=-total_bytes,
                width=total_bytes,
                direction=MemoryDirection.WRITE,
                writeback=WritebackMode.PRE,
                writeback_offset=-total_bytes,
            )
        )

    elif handler in ("pop", "vpop"):
        if len(ops) != 1:
            return _fail("pop expects one register list")
        rl = _parse_reglist(ops[0])
        if rl is None:
            return _fail("invalid pop register list")
        rlist, _ = rl
        total_bytes = sum(r.width // 8 for r in rlist)
        regs_read.append(REG_SP_IMPLICIT)
        regs_written.append(REG_SP_IMPLICIT)
        regs_written.extend(rlist)
        memory.append(
            MemoryAccess(
                base=REG_SP_IMPLICIT,
                width=total_bytes,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=total_bytes,
            )
        )
        if any(r.family == "pc" for r in rlist):
            kind = InstructionKind.RETURN

    elif handler in ("ldm", "vldm"):
        if len(ops) != 2:
            return _fail("ldm expects base and register list")
        base_tok = ops[0].strip()
        has_wb = base_tok.endswith("!")
        base_reg = lookup_arm32_register(base_tok[:-1] if has_wb else base_tok)
        rl = _parse_reglist(ops[1])
        if base_reg is None or rl is None:
            return _fail("invalid ldm operands")
        rlist, _ = rl
        total_bytes = sum(r.width // 8 for r in rlist)
        wb_mode = WritebackMode.NONE
        wb_off: int | None = None
        if has_wb:
            wb_mode, wb_off = _block_writeback(spec.writeback_mode, total_bytes)
            regs_written.append(base_reg)
        regs_read.append(base_reg)
        regs_written.extend(rlist)
        memory.append(
            MemoryAccess(
                base=base_reg,
                width=total_bytes,
                direction=MemoryDirection.READ,
                writeback=wb_mode,
                writeback_offset=wb_off,
            )
        )
        if any(r.family == "pc" for r in rlist):
            kind = (
                InstructionKind.RETURN
                if base_reg.family == "sp"
                else InstructionKind.INDIRECT_JUMP
            )

    elif handler in ("stm", "vstm"):
        if len(ops) != 2:
            return _fail("stm expects base and register list")
        base_tok = ops[0].strip()
        has_wb = base_tok.endswith("!")
        base_reg = lookup_arm32_register(base_tok[:-1] if has_wb else base_tok)
        rl = _parse_reglist(ops[1])
        if base_reg is None or rl is None:
            return _fail("invalid stm operands")
        rlist, _ = rl
        total_bytes = sum(r.width // 8 for r in rlist)
        wb_mode = WritebackMode.NONE
        wb_off: int | None = None
        if has_wb:
            wb_mode, wb_off = _block_writeback(spec.writeback_mode, total_bytes)
            regs_written.append(base_reg)
        regs_read.append(base_reg)
        regs_read.extend(rlist)
        memory.append(
            MemoryAccess(
                base=base_reg,
                width=total_bytes,
                direction=MemoryDirection.WRITE,
                writeback=wb_mode,
                writeback_offset=wb_off,
            )
        )

    elif handler in ("vld_struct", "vst_struct"):
        if len(ops) < 2:
            return _fail("vld/vst expects register list and memory operand")
        rl = _parse_reglist(ops[0])
        if rl is None:
            return _fail("invalid NEON register list")
        rlist, has_lane = rl
        mem = _parse_arm32_memory_expr(", ".join(ops[1:]), address=address, mode=mode)
        if mem is None:
            return _fail("invalid NEON memory operand")
        width = (
            _dtype_element_bytes(dtype) * len(rlist)
            if has_lane
            else sum(r.width // 8 for r in rlist)
        )
        direction = (
            MemoryDirection.READ if handler == "vld_struct" else MemoryDirection.WRITE
        )
        # In ARM NEON, [rN]! on vldN/vstN post-increments the base by width.
        if mem.writeback == WritebackMode.PRE and mem.index is None and mem.displacement == 0:
            mem = _with_mem_attrs(
                mem,
                width=width,
                direction=direction,
                writeback=WritebackMode.POST,
                writeback_offset=width,
            )
        else:
            mem = _with_mem_attrs(mem, width=width, direction=direction)
        memory.append(mem)
        if handler == "vld_struct":
            regs_written.extend(rlist)
        else:
            regs_read.extend(rlist)
        _record_mem_regs(mem, regs_read, regs_written)

    # Coprocessor load/store and transfers.
    elif handler in ("ldc", "stc"):
        if len(ops) < 3:
            return _fail("ldc/stc expects coproc, reg, and memory operand")
        coproc = lookup_arm32_register(ops[0])
        creg = lookup_arm32_register(ops[1])
        if coproc is None or creg is None:
            return _fail("invalid ldc/stc coprocessor operands")
        mem = _parse_arm32_memory_expr(", ".join(ops[2:]), address=address, mode=mode)
        if mem is None:
            return _fail("invalid ldc/stc memory operand")
        direction = MemoryDirection.READ if handler == "ldc" else MemoryDirection.WRITE
        mem = _with_mem_attrs(mem, width=spec.mem_width, direction=direction)
        memory.append(mem)
        if handler == "ldc":
            regs_written.append(creg)
        else:
            regs_read.append(creg)
        _record_mem_regs(mem, regs_read, regs_written)

    elif handler in ("mcr", "mrc"):
        if len(ops) < 5:
            return _fail("mcr/mrc expects at least 5 operands")
        for idx, tok in enumerate(ops):
            imm = parse_signed_int(tok)
            if imm is not None:
                immediates.append(Immediate(imm))
                continue
            reg = lookup_arm32_register(tok)
            if reg is None:
                return _fail(f"invalid mcr/mrc operand: {tok}")
            if idx == 2:
                if handler == "mcr":
                    regs_read.append(reg)
                else:
                    regs_written.append(reg)
            elif idx in (3, 4):
                if handler == "mcr":
                    regs_written.append(reg)
                else:
                    regs_read.append(reg)

    elif handler == "cdp":
        if len(ops) < 5:
            return _fail("cdp expects at least 5 operands")
        for idx, tok in enumerate(ops):
            imm = parse_signed_int(tok)
            if imm is not None:
                immediates.append(Immediate(imm))
                continue
            reg = lookup_arm32_register(tok)
            if reg is None:
                return _fail(f"invalid cdp operand: {tok}")
            if idx == 2:
                regs_written.append(reg)
            elif idx in (3, 4):
                regs_read.append(reg)

    # Data processing.
    elif handler == "alu":
        if len(ops) not in (2, 3, 4):
            return _fail(f"unexpected operand count for {base}: {len(ops)}")
        dst = lookup_arm32_register(ops[0])
        if dst is None:
            return _fail(f"invalid destination register: {ops[0]}")
        regs_written.append(dst)
        if len(ops) == 2:
            regs_read.append(dst)
            src_reg = lookup_arm32_register(ops[1])
            if src_reg is not None:
                regs_read.append(src_reg)
            else:
                imm = parse_signed_int(ops[1])
                if imm is None:
                    return _fail(f"invalid second operand: {ops[1]}")
                immediates.append(Immediate(imm))
        else:
            src1 = lookup_arm32_register(ops[1])
            if src1 is None:
                return _fail(f"invalid source register: {ops[1]}")
            regs_read.append(src1)
            src2_reg = lookup_arm32_register(ops[2])
            if src2_reg is not None:
                regs_read.append(src2_reg)
            else:
                imm = parse_signed_int(ops[2])
                if imm is None:
                    return _fail(f"invalid third operand: {ops[2]}")
                immediates.append(Immediate(imm))
            if len(ops) == 4:
                sh = _parse_shift_operand(ops[3])
                if sh is not None:
                    sh_op, sh_amt, sh_reg = sh
                    if sh_op == "rrx":
                        regs_read.append(REG_FLAGS_IMPLICIT)
                    elif sh_amt is not None:
                        operand_shift = (sh_op, sh_amt)
                    elif sh_reg is not None:
                        regs_read.append(sh_reg)
                else:
                    rot = parse_signed_int(ops[3])
                    if rot is None:
                        return _fail(f"invalid fourth operand: {ops[3]}")
                    immediates.append(Immediate(rot))
        if dst.family == "pc":
            kind = InstructionKind.INDIRECT_JUMP

    elif handler == "mov":
        if len(ops) not in (2, 3):
            return _fail(f"unexpected operand count for {base}: {len(ops)}")
        dst = lookup_arm32_register(ops[0])
        if dst is None:
            return _fail(f"invalid mov destination: {ops[0]}")
        regs_written.append(dst)
        src_reg = lookup_arm32_register(ops[1])
        if src_reg is not None:
            regs_read.append(src_reg)
        else:
            imm = parse_signed_int(ops[1])
            if imm is None:
                return _fail(f"invalid mov source: {ops[1]}")
            immediates.append(Immediate(imm))
        if len(ops) == 3:
            sh = _parse_shift_operand(ops[2])
            if sh is None:
                return _fail(f"invalid mov shift: {ops[2]}")
            sh_op, sh_amt, sh_reg = sh
            if sh_op == "rrx":
                regs_read.append(REG_FLAGS_IMPLICIT)
            elif sh_amt is not None:
                operand_shift = (sh_op, sh_amt)
            elif sh_reg is not None:
                regs_read.append(sh_reg)
        if dst.family == "pc":
            if base == "mov" and src_reg is not None and src_reg.family == "lr" and len(ops) == 2:
                kind = InstructionKind.RETURN
            else:
                kind = InstructionKind.INDIRECT_JUMP

    elif handler == "movt":
        if len(ops) != 2:
            return _fail("movt expects two operands")
        dst = lookup_arm32_register(ops[0])
        imm = parse_signed_int(ops[1])
        if dst is None or imm is None:
            return _fail("invalid movt operands")
        regs_read.append(dst)
        regs_written.append(dst)
        immediates.append(Immediate(imm))

    elif handler == "adr":
        if len(ops) != 2:
            return _fail("adr expects two operands")
        dst = lookup_arm32_register(ops[0])
        imm = parse_signed_int(ops[1])
        if dst is None or imm is None:
            return _fail("invalid adr operands")
        regs_written.append(dst)
        pc_relative_target = _arm32_pc_base(address, mode, align_thumb=True) + imm
        immediates.append(Immediate(imm, resolved_address=pc_relative_target))

    elif handler == "shift":
        if len(ops) not in (2, 3):
            return _fail("shift expects two or three operands")
        dst = lookup_arm32_register(ops[0])
        if dst is None:
            return _fail(f"invalid shift destination: {ops[0]}")
        regs_written.append(dst)
        if len(ops) == 2:
            regs_read.append(dst)
            amt_tok = ops[1]
        else:
            src = lookup_arm32_register(ops[1])
            if src is None:
                return _fail(f"invalid shift source: {ops[1]}")
            regs_read.append(src)
            amt_tok = ops[2]
        amt_reg = lookup_arm32_register(amt_tok)
        if amt_reg is not None:
            regs_read.append(amt_reg)
        else:
            imm = parse_signed_int(amt_tok)
            if imm is None:
                return _fail(f"invalid shift amount: {amt_tok}")
            immediates.append(Immediate(imm))

    elif handler == "rrx":
        if len(ops) != 2:
            return _fail("rrx expects two operands")
        dst = lookup_arm32_register(ops[0])
        src = lookup_arm32_register(ops[1])
        if dst is None or src is None:
            return _fail("invalid rrx operands")
        regs_written.append(dst)
        regs_read.append(src)

    elif handler == "unary":
        if len(ops) not in (2, 3):
            return _fail(f"unexpected operand count for {base}")
        dst = lookup_arm32_register(ops[0])
        src = lookup_arm32_register(ops[1])
        if dst is None or src is None:
            return _fail(f"invalid {base} operands")
        regs_written.append(dst)
        regs_read.append(src)
        if len(ops) == 3:
            sh = _parse_shift_operand(ops[2])
            if sh is None:
                return _fail(f"invalid {base} shift: {ops[2]}")
            if sh[1] is not None:
                operand_shift = (sh[0], sh[1])

    elif handler == "ternary_alu":
        if len(ops) not in (3, 4):
            return _fail(f"unexpected operand count for {base}")
        dst = lookup_arm32_register(ops[0])
        src1 = lookup_arm32_register(ops[1])
        src2 = lookup_arm32_register(ops[2])
        if dst is None or src1 is None or src2 is None:
            return _fail(f"invalid {base} operands")
        regs_written.append(dst)
        regs_read.extend((src1, src2))
        if len(ops) == 4:
            sh = _parse_shift_operand(ops[3])
            if sh is None:
                return _fail(f"invalid {base} shift: {ops[3]}")
            if sh[1] is not None:
                operand_shift = (sh[0], sh[1])

    elif handler == "bfx":
        if len(ops) != 4:
            return _fail("ubfx/sbfx expects four operands")
        dst = lookup_arm32_register(ops[0])
        src = lookup_arm32_register(ops[1])
        lsb = parse_signed_int(ops[2])
        width_imm = parse_signed_int(ops[3])
        if dst is None or src is None or lsb is None or width_imm is None:
            return _fail("invalid ubfx/sbfx operands")
        regs_written.append(dst)
        regs_read.append(src)
        immediates.extend((Immediate(lsb), Immediate(width_imm)))

    elif handler == "bfi":
        if len(ops) != 4:
            return _fail("bfi expects four operands")
        dst = lookup_arm32_register(ops[0])
        src = lookup_arm32_register(ops[1])
        lsb = parse_signed_int(ops[2])
        width_imm = parse_signed_int(ops[3])
        if dst is None or src is None or lsb is None or width_imm is None:
            return _fail("invalid bfi operands")
        regs_written.append(dst)
        regs_read.extend((dst, src))
        immediates.extend((Immediate(lsb), Immediate(width_imm)))

    elif handler == "bfc":
        if len(ops) != 3:
            return _fail("bfc expects three operands")
        dst = lookup_arm32_register(ops[0])
        lsb = parse_signed_int(ops[1])
        width_imm = parse_signed_int(ops[2])
        if dst is None or lsb is None or width_imm is None:
            return _fail("invalid bfc operands")
        regs_written.append(dst)
        regs_read.append(dst)
        immediates.extend((Immediate(lsb), Immediate(width_imm)))

    elif handler == "sat":
        if len(ops) not in (3, 4):
            return _fail("ssat/usat expects three or four operands")
        dst = lookup_arm32_register(ops[0])
        sat = parse_signed_int(ops[1])
        src = lookup_arm32_register(ops[2])
        if dst is None or sat is None or src is None:
            return _fail("invalid ssat/usat operands")
        regs_written.append(dst)
        regs_read.append(src)
        immediates.append(Immediate(sat))
        if len(ops) == 4:
            sh = _parse_shift_operand(ops[3])
            if sh is None:
                return _fail("invalid ssat/usat shift")
            if sh[1] is not None:
                operand_shift = (sh[0], sh[1])

    elif handler == "mul":
        if len(ops) == 2:
            dst = lookup_arm32_register(ops[0])
            src = lookup_arm32_register(ops[1])
            if dst is None or src is None:
                return _fail("invalid mul operands")
            regs_written.append(dst)
            regs_read.extend((dst, src))
        elif len(ops) == 3:
            dst = lookup_arm32_register(ops[0])
            src1 = lookup_arm32_register(ops[1])
            src2 = lookup_arm32_register(ops[2])
            if dst is None or src1 is None or src2 is None:
                return _fail("invalid mul operands")
            regs_written.append(dst)
            regs_read.extend((src1, src2))
        else:
            return _fail(f"unexpected operand count for {base}")

    elif handler == "mla":
        if len(ops) != 4:
            return _fail(f"{base} expects four operands")
        regs = [lookup_arm32_register(t) for t in ops]
        if any(r is None for r in regs):
            return _fail(f"invalid {base} operands")
        regs_written.append(regs[0])  # type: ignore[arg-type]
        regs_read.extend(regs[1:])  # type: ignore[arg-type]

    elif handler in ("mull", "mlal"):
        if len(ops) != 4:
            return _fail(f"{base} expects four operands")
        regs = [lookup_arm32_register(t) for t in ops]
        if any(r is None for r in regs):
            return _fail(f"invalid {base} operands")
        regs_written.extend(regs[:2])  # type: ignore[arg-type]
        if handler == "mlal":
            regs_read.extend(regs[:2])  # type: ignore[arg-type]
        regs_read.extend(regs[2:])  # type: ignore[arg-type]

    elif handler == "cmp":
        if len(ops) not in (2, 3):
            return _fail(f"{base} expects two or three operands")
        src1 = lookup_arm32_register(ops[0])
        if src1 is None:
            return _fail(f"invalid {base} first operand: {ops[0]}")
        regs_read.append(src1)
        src2_reg = lookup_arm32_register(ops[1])
        if src2_reg is not None:
            regs_read.append(src2_reg)
        else:
            imm = parse_signed_int(ops[1])
            if imm is None:
                return _fail(f"invalid {base} second operand: {ops[1]}")
            immediates.append(Immediate(imm))
        if len(ops) == 3:
            sh = _parse_shift_operand(ops[2])
            if sh is None:
                return _fail(f"invalid {base} shift: {ops[2]}")
            sh_op, sh_amt, sh_reg = sh
            if sh_op == "rrx":
                regs_read.append(REG_FLAGS_IMPLICIT)
            elif sh_amt is not None:
                operand_shift = (sh_op, sh_amt)
            elif sh_reg is not None:
                regs_read.append(sh_reg)

    # Barriers, hints, traps, system.
    elif handler == "nop":
        if ops:
            return _fail(f"{base} expects no operands")

    elif handler == "barrier":
        if len(ops) > 1:
            return _fail(f"{base} expects at most one option operand")
        if len(ops) == 1:
            opt = ops[0].strip().lower()
            imm = parse_signed_int(opt)
            if imm is not None:
                immediates.append(Immediate(imm))
            elif opt not in ARM32_BARRIER_OPTIONS:
                return _fail(f"invalid barrier option: {ops[0]}")

    elif handler in ("svc", "trap"):
        if len(ops) > 1:
            return _fail(f"{base} expects at most one immediate")
        if len(ops) == 1:
            imm = parse_signed_int(ops[0])
            if imm is None:
                return _fail(f"invalid {base} immediate: {ops[0]}")
            immediates.append(Immediate(imm))

    elif handler == "mrs":
        if len(ops) != 2:
            return _fail("mrs expects two operands")
        dst = lookup_arm32_register(ops[0])
        src = lookup_arm32_register(ops[1])
        if dst is None or src is None:
            return _fail("invalid mrs operands")
        regs_written.append(dst)
        regs_read.append(src)

    elif handler == "msr":
        if len(ops) != 2:
            return _fail("msr expects two operands")
        dst = lookup_arm32_register(ops[0])
        if dst is None:
            return _fail("invalid msr destination")
        regs_written.append(dst)
        src = lookup_arm32_register(ops[1])
        if src is not None:
            regs_read.append(src)
        else:
            imm = parse_signed_int(ops[1])
            if imm is None:
                return _fail("invalid msr source")
            immediates.append(Immediate(imm))

    elif handler == "cps":
        if len(ops) != 1:
            return _fail("cpsid/cpsie expects one interrupt flag mask")

    elif handler == "prefetch":
        if not ops:
            return _fail("prefetch expects a memory operand")
        mem = _parse_arm32_memory_expr(", ".join(ops), address=address, mode=mode)
        if mem is None:
            return _fail("invalid prefetch memory operand")
        mem = _with_mem_attrs(mem, width=None, direction=MemoryDirection.READ)
        memory.append(mem)
        _record_mem_regs(mem, regs_read, regs_written)

    # VFP / NEON handlers.
    elif handler == "vmrs":
        if len(ops) != 2:
            return _fail("vmrs expects two operands")
        dst = lookup_arm32_register(ops[0])
        src = lookup_arm32_register(ops[1])
        if dst is None or src is None:
            return _fail("invalid vmrs operands")
        regs_written.append(dst)
        regs_read.append(src)

    elif handler == "vmsr":
        if len(ops) != 2:
            return _fail("vmsr expects two operands")
        dst = lookup_arm32_register(ops[0])
        src = lookup_arm32_register(ops[1])
        if dst is None or src is None:
            return _fail("invalid vmsr operands")
        regs_written.append(dst)
        regs_read.append(src)

    elif handler == "vcmp":
        if len(ops) != 2:
            return _fail("vcmp expects two operands")
        src1 = lookup_arm32_register(ops[0])
        if src1 is None:
            return _fail("invalid vcmp first operand")
        regs_read.append(src1)
        src2 = lookup_arm32_register(ops[1])
        if src2 is not None:
            regs_read.append(src2)
        else:
            imm = parse_signed_int(ops[1])
            if imm is not None:
                immediates.append(Immediate(imm))
            elif not _is_float_imm(ops[1]):
                return _fail(f"invalid vcmp second operand: {ops[1]}")
        regs_written.append(REG_FPSCR_IMPLICIT)

    elif handler == "vmov":
        if len(ops) == 2:
            dst_parsed = parse_arm32_reg_or_lane(ops[0])
            if dst_parsed is None:
                return _fail(f"invalid vmov destination: {ops[0]}")
            dst_reg, dst_lane = dst_parsed
            regs_written.append(dst_reg)
            if dst_lane is not None:
                regs_read.append(dst_reg)
            src_parsed = parse_arm32_reg_or_lane(ops[1])
            if src_parsed is not None:
                regs_read.append(src_parsed[0])
            else:
                imm = parse_signed_int(ops[1])
                if imm is not None:
                    immediates.append(Immediate(imm))
                elif not _is_float_imm(ops[1]):
                    return _fail(f"invalid vmov source: {ops[1]}")
        elif len(ops) == 3:
            r0 = lookup_arm32_register(ops[0])
            r1 = lookup_arm32_register(ops[1])
            r2 = lookup_arm32_register(ops[2])
            if r0 is None or r1 is None or r2 is None:
                return _fail("invalid 3-operand vmov")
            if r0.width >= 64:
                regs_written.append(r0)
                regs_read.extend((r1, r2))
            else:
                regs_written.extend((r0, r1))
                regs_read.append(r2)
        elif len(ops) == 4:
            regs = [lookup_arm32_register(t) for t in ops]
            if any(r is None for r in regs):
                return _fail("invalid 4-operand vmov")
            regs_written.extend(regs[:2])  # type: ignore[arg-type]
            regs_read.extend(regs[2:])  # type: ignore[arg-type]
        else:
            return _fail(f"unexpected vmov operand count: {len(ops)}")

    elif handler == "vunary":
        if len(ops) not in (2, 3):
            return _fail(f"unexpected operand count for {base}")
        dst_parsed = parse_arm32_reg_or_lane(ops[0])
        if dst_parsed is None:
            return _fail(f"invalid {base} destination")
        regs_written.append(dst_parsed[0])
        src_parsed = parse_arm32_reg_or_lane(ops[1])
        if src_parsed is not None:
            regs_read.append(src_parsed[0])
        else:
            imm = parse_signed_int(ops[1])
            if imm is not None:
                immediates.append(Immediate(imm))
            elif not _is_float_imm(ops[1]):
                return _fail(f"invalid {base} source: {ops[1]}")
        if len(ops) == 3:
            fbits = parse_signed_int(ops[2])
            if fbits is None:
                return _fail(f"invalid {base} third operand: {ops[2]}")
            immediates.append(Immediate(fbits))

    elif handler == "vinplace":
        if len(ops) != 2:
            return _fail(f"{base} expects two operands")
        r0 = lookup_arm32_register(ops[0])
        r1 = lookup_arm32_register(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid {base} operands")
        regs_read.extend((r0, r1))
        regs_written.extend((r0, r1))

    elif handler in ("valu", "vaccum"):
        if len(ops) not in (2, 3):
            return _fail(f"unexpected operand count for {base}")
        dst = lookup_arm32_register(ops[0])
        if dst is None:
            return _fail(f"invalid {base} destination")
        regs_written.append(dst)
        if len(ops) == 2:
            regs_read.append(dst)
            src_parsed = parse_arm32_reg_or_lane(ops[1])
            if src_parsed is not None:
                regs_read.append(src_parsed[0])
            else:
                imm = parse_signed_int(ops[1])
                if imm is not None:
                    immediates.append(Immediate(imm))
                elif not _is_float_imm(ops[1]):
                    return _fail(f"invalid {base} immediate: {ops[1]}")
        else:
            if handler == "vaccum":
                regs_read.append(dst)
            s1 = parse_arm32_reg_or_lane(ops[1])
            if s1 is None:
                return _fail(f"invalid {base} second operand: {ops[1]}")
            regs_read.append(s1[0])
            s2 = parse_arm32_reg_or_lane(ops[2])
            if s2 is not None:
                regs_read.append(s2[0])
            else:
                imm = parse_signed_int(ops[2])
                if imm is not None:
                    immediates.append(Immediate(imm))
                elif not _is_float_imm(ops[2]):
                    return _fail(f"invalid {base} third operand: {ops[2]}")

    elif handler == "vext":
        if len(ops) != 4:
            return _fail("vext expects four operands")
        r0 = lookup_arm32_register(ops[0])
        r1 = lookup_arm32_register(ops[1])
        r2 = lookup_arm32_register(ops[2])
        imm = parse_signed_int(ops[3])
        if r0 is None or r1 is None or r2 is None or imm is None:
            return _fail("invalid vext operands")
        regs_written.append(r0)
        regs_read.extend((r1, r2))
        immediates.append(Immediate(imm))

    elif handler == "vtbl":
        if len(ops) != 3:
            return _fail("vtbl/vtbx expects three operands")
        dst = lookup_arm32_register(ops[0])
        rl = _parse_reglist(ops[1])
        idx_reg = lookup_arm32_register(ops[2])
        if dst is None or rl is None or idx_reg is None:
            return _fail("invalid vtbl/vtbx operands")
        regs_written.append(dst)
        if base == "vtbx":
            regs_read.append(dst)
        regs_read.extend(rl[0])
        regs_read.append(idx_reg)

    else:
        return _fail(f"unhandled arm32 handler: {handler}")

    # Implicit flag reads and writes.
    if spec.reads_flags or extra_cond is not None:
        regs_read.append(REG_FLAGS_IMPLICIT)
    if spec.writes_flags or sets_flags:
        regs_written.append(REG_FLAGS_IMPLICIT)

    return Instruction(
        address=address,
        size=size,
        bytes=raw_bytes,
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="arm32",
        parsed=True,
        kind=kind,
        regs_read=dedup_regs(regs_read),
        regs_written=dedup_regs(regs_written),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
        extras=ArchExtras(
            condition=extra_cond,
            in_it_block=in_it_block,
            it_mask=it_mask,
            isa_mode=mode,
            operand_shift=operand_shift,
        ),
    )


def parse_arm32_sequence(
    items: Sequence[tuple[str, int, int, bytes, str | None]],
) -> list[Instruction]:
    """Parse a sequence of ARM32 instructions while tracking Thumb IT blocks.

    Each item is ``(assembly, address, size, raw_bytes, mode)``. When an
    ``it*`` instruction is encountered, the following ``len(it_mask)``
    instructions receive their resolved ``extras.condition`` and
    ``extras.in_it_block = True``.
    """
    results: list[Instruction] = []
    pending_it: deque[str] = deque()
    for assembly, address, size, raw_bytes, mode in items:
        it_cond = pending_it.popleft() if pending_it else None
        ins = parse_arm32(
            assembly,
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mode=mode,
            it_condition=it_cond,
        )
        results.append(ins)
        if ins.parsed and ins.extras.it_mask and ins.extras.condition:
            pending_it.clear()
            base_cond = ins.extras.condition
            inv_cond = invert_arm32_condition(base_cond)
            for slot in ins.extras.it_mask:
                pending_it.append(base_cond if slot == "t" else inv_cond)
    return results
