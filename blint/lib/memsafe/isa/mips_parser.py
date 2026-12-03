"""Operand parser for MIPS32 and MIPS64 (little and big endian) instructions."""

from __future__ import annotations

import re

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    parse_signed_int,
    split_mnemonic_and_operands,
    split_operands_balanced,
)
from blint.lib.memsafe.isa.mips_tables import (
    MIPS_SPECS,
    lookup_mips_register,
    make_implicit_mips_reg,
)
from blint.lib.memsafe.isa.model import (
    ArchExtras,
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
)

_MEM_RE = re.compile(r"^([^\(\)]*)\(\s*([^\(\)\s]+)\s*\)$")


def _reg_width_for_arch(arch: str) -> int:
    low = (arch or "").strip().lower()
    if "64" in low:
        return 64
    return 32


def parse_mips_memory(expr: str, reg_width: int = 64) -> MemoryAccess | None:
    """Parse a MIPS memory operand: ``disp($base)``, ``($base)``, or ``$index($base)``."""
    text = (expr or "").strip()
    m = _MEM_RE.match(text)
    if not m:
        return None
    prefix, base_tok = m.group(1).strip(), m.group(2).strip()
    base = lookup_mips_register(base_tok, reg_width)
    if base is None:
        return None
    if not prefix:
        return MemoryAccess(base=base, displacement=0, direction=MemoryDirection.READ)
    index = lookup_mips_register(prefix, reg_width)
    if index is not None:
        return MemoryAccess(
            base=base,
            index=index,
            scale=1,
            displacement=0,
            direction=MemoryDirection.READ,
        )
    disp = parse_signed_int(prefix)
    if disp is None:
        return None
    return MemoryAccess(base=base, displacement=disp, direction=MemoryDirection.READ)


def parse_mips(
    assembly: str,
    *,
    arch: str = "mips64",
    address: int = 0,
    size: int = 4,
    raw_bytes: bytes = b"",
) -> Instruction:
    """Parse one nyxstone-disassembled MIPS32/MIPS64 instruction."""
    mnemonic, operand_text = split_mnemonic_and_operands(assembly)
    if not mnemonic:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch=arch,
            detail="empty assembly line",
        )

    spec = MIPS_SPECS.get(mnemonic)
    if spec is None:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch=arch,
            detail=f"unsupported mnemonic: {mnemonic}",
        )

    ops = split_operands_balanced(operand_text)
    if ops is None:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch=arch,
            detail="unbalanced operand syntax",
        )

    reg_width = _reg_width_for_arch(arch)
    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = spec.kind
    target: int | None = None
    pc_relative_target: int | None = None

    def _fail(detail: str) -> Instruction:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch=arch,
            detail=detail,
        )

    def _reg(tok: str) -> RegisterUse | None:
        return lookup_mips_register(tok, reg_width)

    pat = spec.pattern

    if pat == "none":
        if ops:
            return _fail(f"expected 0 operands for {mnemonic}")

    elif pat == "opt_imm":
        if len(ops) > 1:
            return _fail(f"expected 0 or 1 operand for {mnemonic}")
        if len(ops) == 1:
            val = parse_signed_int(ops[0])
            if val is None:
                return _fail(f"invalid immediate for {mnemonic}: {ops[0]}")
            immediates.append(Immediate(value=val))

    elif pat == "dst":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        r0 = _reg(ops[0])
        if r0 is None:
            return _fail(f"invalid register: {ops[0]}")
        regs_written.append(r0)

    elif pat == "src":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        r0 = _reg(ops[0])
        if r0 is None:
            return _fail(f"invalid register: {ops[0]}")
        regs_read.append(r0)

    elif pat == "dst_src":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(r1)

    elif pat == "mtc":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_read.append(r0)
        regs_written.append(r1)

    elif pat == "dst_imm":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = _reg(ops[0])
        imm = parse_signed_int(ops[1])
        if r0 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        immediates.append(Immediate(value=imm))

    elif pat == "src_src":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_read.extend((r0, r1))

    elif pat == "div_op":
        if len(ops) == 2:
            r0, r1 = _reg(ops[0]), _reg(ops[1])
            if r0 is None or r1 is None:
                return _fail(f"invalid register operands for {mnemonic}")
            regs_read.extend((r0, r1))
        elif len(ops) == 3:
            r0, r1, r2 = _reg(ops[0]), _reg(ops[1]), _reg(ops[2])
            if r0 is None or r1 is None or r2 is None:
                return _fail(f"invalid register operands for {mnemonic}")
            if r0.family != "zero":
                regs_written.append(r0)
            regs_read.extend((r1, r2))
        else:
            return _fail(f"expected 2 or 3 operands for {mnemonic}")

    elif pat == "dst_src_src":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        r0, r1, r2 = _reg(ops[0]), _reg(ops[1]), _reg(ops[2])
        if r0 is None or r1 is None or r2 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.extend((r1, r2))

    elif pat == "dst_src_imm":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        imm = parse_signed_int(ops[2])
        if r0 is None or r1 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(r1)
        immediates.append(Immediate(value=imm))

    elif pat in ("bitfield_ext", "bitfield_ins"):
        if len(ops) != 4:
            return _fail(f"expected 4 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        pos = parse_signed_int(ops[2])
        sz = parse_signed_int(ops[3])
        if r0 is None or r1 is None or pos is None or sz is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        if pat == "bitfield_ins":
            regs_read.append(r0)
        regs_read.append(r1)
        immediates.extend((Immediate(value=pos), Immediate(value=sz)))

    elif pat in ("load", "store", "store_cond"):
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = _reg(ops[0])
        mem = parse_mips_memory(ops[1], reg_width)
        if r0 is None or mem is None:
            return _fail(f"invalid memory operands for {mnemonic}")
        direction = MemoryDirection.READ if pat == "load" else MemoryDirection.WRITE
        mem = MemoryAccess(
            base=mem.base,
            index=mem.index,
            scale=mem.scale,
            displacement=mem.displacement,
            width=spec.mem_width,
            direction=direction,
        )
        memory.append(mem)
        if mem.base is not None:
            regs_read.append(mem.base)
        if mem.index is not None:
            regs_read.append(mem.index)
        if pat == "load":
            regs_written.append(r0)
        elif pat == "store":
            regs_read.append(r0)
        else:
            regs_read.append(r0)
            regs_written.append(r0)

    elif pat == "fp_cmp":
        if len(ops) == 2:
            r0, r1 = _reg(ops[0]), _reg(ops[1])
            if r0 is None or r1 is None:
                return _fail(f"invalid register operands for {mnemonic}")
            regs_read.extend((r0, r1))
            regs_written.append(make_implicit_mips_reg("fcc0", reg_width))
        elif len(ops) == 3:
            r0, r1, r2 = _reg(ops[0]), _reg(ops[1]), _reg(ops[2])
            if r0 is None or r1 is None or r2 is None:
                return _fail(f"invalid register operands for {mnemonic}")
            regs_written.append(r0)
            regs_read.extend((r1, r2))
        else:
            return _fail(f"expected 2 or 3 operands for {mnemonic}")

    elif pat == "branch_0reg":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        off = parse_signed_int(ops[0])
        if off is None:
            return _fail(f"invalid branch offset: {ops[0]}")
        resolved = address + off
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))

    elif pat == "branch_1reg":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = _reg(ops[0])
        off = parse_signed_int(ops[1])
        if r0 is None or off is None:
            return _fail(f"invalid branch operands for {mnemonic}")
        regs_read.append(r0)
        resolved = address + off
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))

    elif pat == "branch_2reg":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        off = parse_signed_int(ops[2])
        if r0 is None or r1 is None or off is None:
            return _fail(f"invalid branch operands for {mnemonic}")
        regs_read.extend((r0, r1))
        resolved = address + off
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))

    elif pat == "branch_fcc":
        if len(ops) == 1:
            off = parse_signed_int(ops[0])
            if off is None:
                return _fail(f"invalid branch offset: {ops[0]}")
            regs_read.append(make_implicit_mips_reg("fcc0", reg_width))
        elif len(ops) == 2:
            r0 = _reg(ops[0])
            off = parse_signed_int(ops[1])
            if r0 is None or off is None:
                return _fail(f"invalid branch operands for {mnemonic}")
            regs_read.append(r0)
        else:
            return _fail(f"expected 1 or 2 operands for {mnemonic}")
        resolved = address + off
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))

    elif pat == "jump_abs":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        imm = parse_signed_int(ops[0])
        if imm is None:
            return _fail(f"invalid jump target: {ops[0]}")
        resolved = ((address + 4) & ~0x0FFFFFFF) | (imm & 0x0FFFFFFF)
        target = resolved
        immediates.append(Immediate(value=imm, resolved_address=resolved))

    elif pat == "jr":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        r0 = _reg(ops[0])
        if r0 is None:
            return _fail(f"invalid register: {ops[0]}")
        regs_read.append(r0)
        kind = InstructionKind.RETURN if r0.family == "ra" else InstructionKind.INDIRECT_JUMP

    elif pat == "jalr":
        if len(ops) == 1:
            r0 = _reg(ops[0])
            if r0 is None:
                return _fail(f"invalid register: {ops[0]}")
            regs_read.append(r0)
            regs_written.append(make_implicit_mips_reg("ra", reg_width))
            kind = InstructionKind.INDIRECT_CALL
        elif len(ops) == 2:
            rd, rs = _reg(ops[0]), _reg(ops[1])
            if rd is None or rs is None:
                return _fail(f"invalid register operands for {mnemonic}")
            regs_read.append(rs)
            if rd.family == "zero":
                kind = InstructionKind.INDIRECT_JUMP
            else:
                regs_written.append(rd)
                kind = InstructionKind.INDIRECT_CALL
        else:
            return _fail(f"expected 1 or 2 operands for {mnemonic}")

    elif pat == "trap_reg":
        if len(ops) not in (2, 3):
            return _fail(f"expected 2 or 3 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_read.extend((r0, r1))
        if len(ops) == 3:
            code = parse_signed_int(ops[2])
            if code is None:
                return _fail(f"invalid trap code: {ops[2]}")
            immediates.append(Immediate(value=code))

    elif pat == "trap_imm":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = _reg(ops[0])
        imm = parse_signed_int(ops[1])
        if r0 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_read.append(r0)
        immediates.append(Immediate(value=imm))

    else:
        return _fail(f"unhandled pattern {pat} for {mnemonic}")

    for fam in spec.implicit_reads:
        regs_read.append(make_implicit_mips_reg(fam, reg_width))
    for fam in spec.implicit_writes:
        regs_written.append(make_implicit_mips_reg(fam, reg_width))

    return Instruction(
        address=address,
        size=size,
        bytes=raw_bytes,
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch=arch,
        parsed=True,
        kind=kind,
        regs_read=dedup_regs(regs_read),
        regs_written=dedup_regs(regs_written),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
        extras=ArchExtras(has_delay_slot=spec.has_delay_slot),
    )
