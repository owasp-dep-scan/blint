"""Operand tokenizer and parser for RISC-V 64 (RV64IMAFD + C extension)."""

from __future__ import annotations

import re

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    parse_signed_int,
    split_mnemonic_and_operands,
    split_operands_balanced,
)
from blint.lib.memsafe.isa.model import (
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
)
from blint.lib.memsafe.isa.riscv_tables import (
    REG_FCSR_IMPLICIT,
    REG_RA_IMPLICIT,
    REG_SP_IMPLICIT,
    RISCV_ROUNDING_MODES,
    is_riscv_fence_ordering,
    lookup_riscv_csr,
    lookup_riscv_register,
    lookup_riscv_spec,
)

__all__ = [
    "parse_riscv",
    "parse_riscv_memory",
]

_RISCV_MEM_RE = re.compile(r"^([^(]*)\(([^)]+)\)$")


def _parse_riscv_memory_expr(expr: str) -> MemoryAccess | None:
    """Parse a single RISC-V memory operand ``disp(base)`` or ``(base)``."""
    s = (expr or "").strip()
    match = _RISCV_MEM_RE.match(s)
    if not match:
        return None
    disp_str = match.group(1).strip()
    base_str = match.group(2).strip()
    if disp_str:
        disp = parse_signed_int(disp_str)
        if disp is None:
            return None
    else:
        disp = 0
    base_reg = lookup_riscv_register(base_str)
    if base_reg is None:
        return None
    return MemoryAccess(
        base=base_reg,
        displacement=disp,
        width=None,
        direction=MemoryDirection.READ,
    )


def parse_riscv_memory(expr: str) -> MemoryAccess | None:
    """Parse a RISC-V memory operand ``disp(base)`` or extract one from operand text."""
    s = (expr or "").strip()
    if not s:
        return None
    if "," not in s:
        return _parse_riscv_memory_expr(s)
    parts = split_operands_balanced(s)
    if not parts:
        return None
    for part in parts:
        mem = _parse_riscv_memory_expr(part)
        if mem is not None:
            return mem
    return None


def _strip_optional_rm(ops: list[str], expected_base: int) -> list[str] | None:
    if len(ops) == expected_base:
        return ops
    if len(ops) == expected_base + 1 and ops[-1].strip().lower() in RISCV_ROUNDING_MODES:
        return ops[:-1]
    return None


def parse_riscv(
    assembly: str,
    *,
    address: int = 0,
    size: int = 4,
    raw_bytes: bytes = b"",
) -> Instruction:
    """Parse one disassembled RISC-V 64 instruction (including compressed C forms)."""
    mnemonic, operand_text = split_mnemonic_and_operands(assembly)

    def _fail(detail: str) -> Instruction:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch="riscv64",
            detail=detail,
        )

    if not mnemonic:
        return _fail("empty assembly string")

    spec = lookup_riscv_spec(mnemonic)
    if spec is None:
        return _fail(f"unsupported riscv64 mnemonic: {mnemonic}")

    ops = split_operands_balanced(operand_text)
    if ops is None:
        return _fail("unbalanced operand delimiters")

    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = spec.kind
    target: int | None = None
    pc_relative_target: int | None = None

    handler = spec.handler

    if handler == "ret":
        if ops:
            return _fail("ret expects no operands")
        regs_read.append(REG_RA_IMPLICIT)
        kind = InstructionKind.RETURN

    elif handler == "jump":
        if len(ops) != 1:
            return _fail(f"{mnemonic} expects one target operand")
        imm = parse_signed_int(ops[0])
        if imm is None:
            return _fail(f"invalid jump target: {ops[0]}")
        target = address + imm
        immediates.append(Immediate(imm, resolved_address=target))
        kind = InstructionKind.JUMP

    elif handler == "jal":
        if len(ops) == 1:
            imm = parse_signed_int(ops[0])
            if imm is None:
                return _fail(f"invalid jal target: {ops[0]}")
            target = address + imm
            immediates.append(Immediate(imm, resolved_address=target))
            regs_written.append(REG_RA_IMPLICIT)
            kind = InstructionKind.CALL
        elif len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            imm = parse_signed_int(ops[1])
            if rd is None or imm is None:
                return _fail("invalid jal operands")
            target = address + imm
            immediates.append(Immediate(imm, resolved_address=target))
            regs_written.append(rd)
            kind = InstructionKind.JUMP if rd.family == "x0" else InstructionKind.CALL
        else:
            return _fail("jal expects one or two operands")

    elif handler == "call":
        if len(ops) == 1:
            imm = parse_signed_int(ops[0])
            if imm is None:
                return _fail(f"invalid call target: {ops[0]}")
            target = address + imm
            immediates.append(Immediate(imm, resolved_address=target))
            regs_written.append(REG_RA_IMPLICIT)
            kind = InstructionKind.CALL
        elif len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            imm = parse_signed_int(ops[1])
            if rd is None or imm is None:
                return _fail("invalid call operands")
            target = address + imm
            immediates.append(Immediate(imm, resolved_address=target))
            regs_written.append(rd)
            kind = InstructionKind.CALL
        else:
            return _fail("call expects one or two operands")

    elif handler == "jr":
        if len(ops) != 1:
            return _fail(f"{mnemonic} expects one operand")
        rs1 = lookup_riscv_register(ops[0])
        if rs1 is not None:
            regs_read.append(rs1)
            kind = InstructionKind.RETURN if rs1.family == "x1" else InstructionKind.INDIRECT_JUMP
        else:
            mem = _parse_riscv_memory_expr(ops[0])
            if mem is None or mem.base is None:
                return _fail(f"invalid jr operand: {ops[0]}")
            regs_read.append(mem.base)
            immediates.append(Immediate(mem.displacement))
            kind = (
                InstructionKind.RETURN
                if mem.base.family == "x1" and mem.displacement == 0
                else InstructionKind.INDIRECT_JUMP
            )

    elif handler == "jalr":
        if len(ops) == 1:
            rs1 = lookup_riscv_register(ops[0])
            if rs1 is not None:
                regs_read.append(rs1)
            else:
                mem = _parse_riscv_memory_expr(ops[0])
                if mem is None or mem.base is None:
                    return _fail(f"invalid jalr operand: {ops[0]}")
                regs_read.append(mem.base)
                immediates.append(Immediate(mem.displacement))
            regs_written.append(REG_RA_IMPLICIT)
            kind = InstructionKind.INDIRECT_CALL
        elif len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            if rd is None:
                return _fail(f"invalid jalr destination: {ops[0]}")
            rs1 = lookup_riscv_register(ops[1])
            if rs1 is not None:
                disp = 0
                base_reg = rs1
            else:
                mem = _parse_riscv_memory_expr(ops[1])
                if mem is None or mem.base is None:
                    return _fail(f"invalid jalr target operand: {ops[1]}")
                base_reg = mem.base
                disp = mem.displacement
                immediates.append(Immediate(disp))
            regs_written.append(rd)
            regs_read.append(base_reg)
            if rd.family == "x0" and base_reg.family == "x1" and disp == 0:
                kind = InstructionKind.RETURN
            elif rd.family == "x0":
                kind = InstructionKind.INDIRECT_JUMP
            else:
                kind = InstructionKind.INDIRECT_CALL
        elif len(ops) == 3:
            rd = lookup_riscv_register(ops[0])
            rs1 = lookup_riscv_register(ops[1])
            imm = parse_signed_int(ops[2])
            if rd is None or rs1 is None or imm is None:
                return _fail("invalid 3-operand jalr")
            regs_written.append(rd)
            regs_read.append(rs1)
            immediates.append(Immediate(imm))
            if rd.family == "x0" and rs1.family == "x1" and imm == 0:
                kind = InstructionKind.RETURN
            elif rd.family == "x0":
                kind = InstructionKind.INDIRECT_JUMP
            else:
                kind = InstructionKind.INDIRECT_CALL
        else:
            return _fail(f"unexpected jalr operand count: {len(ops)}")

    elif handler == "branch2":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        rs1 = lookup_riscv_register(ops[0])
        imm = parse_signed_int(ops[1])
        if rs1 is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_read.append(rs1)
        target = address + imm
        immediates.append(Immediate(imm, resolved_address=target))
        kind = InstructionKind.COND_BRANCH

    elif handler == "branch3":
        if len(ops) != 3:
            return _fail(f"{mnemonic} expects three operands")
        rs1 = lookup_riscv_register(ops[0])
        rs2 = lookup_riscv_register(ops[1])
        imm = parse_signed_int(ops[2])
        if rs1 is None or rs2 is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_read.extend((rs1, rs2))
        target = address + imm
        immediates.append(Immediate(imm, resolved_address=target))
        kind = InstructionKind.COND_BRANCH

    elif handler == "auipc":
        if len(ops) != 2:
            return _fail("auipc expects two operands")
        rd = lookup_riscv_register(ops[0])
        imm = parse_signed_int(ops[1])
        if rd is None or imm is None:
            return _fail("invalid auipc operands")
        regs_written.append(rd)
        pc_relative_target = address + (imm << 12)
        immediates.append(Immediate(imm, resolved_address=pc_relative_target))

    elif handler in ("load", "load_sp"):
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        rd = lookup_riscv_register(ops[0])
        if rd is None:
            return _fail(f"invalid load destination: {ops[0]}")
        mem = _parse_riscv_memory_expr(ops[1])
        if mem is None and handler == "load_sp":
            imm = parse_signed_int(ops[1])
            if imm is None:
                return _fail(f"invalid stack load offset: {ops[1]}")
            mem = MemoryAccess(
                base=REG_SP_IMPLICIT,
                displacement=imm,
                width=spec.mem_width,
                direction=MemoryDirection.READ,
            )
        elif mem is not None:
            mem = MemoryAccess(
                base=mem.base,
                displacement=mem.displacement,
                width=spec.mem_width,
                direction=MemoryDirection.READ,
            )
        else:
            return _fail(f"invalid load memory operand: {ops[1]}")
        regs_written.append(rd)
        if mem.base is not None:
            regs_read.append(mem.base)
        memory.append(mem)

    elif handler in ("store", "store_sp"):
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        rs2 = lookup_riscv_register(ops[0])
        if rs2 is None:
            return _fail(f"invalid store source: {ops[0]}")
        mem = _parse_riscv_memory_expr(ops[1])
        if mem is None and handler == "store_sp":
            imm = parse_signed_int(ops[1])
            if imm is None:
                return _fail(f"invalid stack store offset: {ops[1]}")
            mem = MemoryAccess(
                base=REG_SP_IMPLICIT,
                displacement=imm,
                width=spec.mem_width,
                direction=MemoryDirection.WRITE,
            )
        elif mem is not None:
            mem = MemoryAccess(
                base=mem.base,
                displacement=mem.displacement,
                width=spec.mem_width,
                direction=MemoryDirection.WRITE,
            )
        else:
            return _fail(f"invalid store memory operand: {ops[1]}")
        regs_read.append(rs2)
        if mem.base is not None:
            regs_read.append(mem.base)
        memory.append(mem)

    elif handler == "amo":
        if len(ops) != 3:
            return _fail(f"{mnemonic} expects three operands")
        rd = lookup_riscv_register(ops[0])
        rs2 = lookup_riscv_register(ops[1])
        mem = _parse_riscv_memory_expr(ops[2])
        if rd is None or rs2 is None or mem is None or mem.base is None:
            return _fail(f"invalid {mnemonic} operands")
        mem = MemoryAccess(
            base=mem.base,
            displacement=mem.displacement,
            width=spec.mem_width,
            direction=spec.mem_direction,
        )
        regs_written.append(rd)
        regs_read.extend((rs2, mem.base))
        memory.append(mem)

    elif handler == "alu_rrr":
        if len(ops) != 3:
            return _fail(f"{mnemonic} expects three operands")
        rd = lookup_riscv_register(ops[0])
        rs1 = lookup_riscv_register(ops[1])
        rs2 = lookup_riscv_register(ops[2])
        if rd is None or rs1 is None or rs2 is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(rd)
        regs_read.extend((rs1, rs2))

    elif handler == "alu_rri":
        if len(ops) != 3:
            return _fail(f"{mnemonic} expects three operands")
        rd = lookup_riscv_register(ops[0])
        rs1 = lookup_riscv_register(ops[1])
        imm = parse_signed_int(ops[2])
        if rd is None or rs1 is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(rd)
        regs_read.append(rs1)
        immediates.append(Immediate(imm))

    elif handler == "c_alu_imm":
        if len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            imm = parse_signed_int(ops[1])
            if rd is None or imm is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_written.append(rd)
            regs_read.append(rd)
            immediates.append(Immediate(imm))
        elif len(ops) == 3:
            rd = lookup_riscv_register(ops[0])
            rs1 = lookup_riscv_register(ops[1])
            imm = parse_signed_int(ops[2])
            if rd is None or rs1 is None or imm is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_written.append(rd)
            regs_read.append(rs1)
            immediates.append(Immediate(imm))
        else:
            return _fail(f"{mnemonic} expects two or three operands")

    elif handler == "c_alu_reg":
        if len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            rs2 = lookup_riscv_register(ops[1])
            if rd is None or rs2 is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_written.append(rd)
            regs_read.extend((rd, rs2))
        elif len(ops) == 3:
            rd = lookup_riscv_register(ops[0])
            rs1 = lookup_riscv_register(ops[1])
            rs2 = lookup_riscv_register(ops[2])
            if rd is None or rs1 is None or rs2 is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_written.append(rd)
            regs_read.extend((rs1, rs2))
        else:
            return _fail(f"{mnemonic} expects two or three operands")

    elif handler == "c_addi16sp":
        if len(ops) == 1:
            imm = parse_signed_int(ops[0])
            if imm is None:
                return _fail("invalid c.addi16sp immediate")
            regs_read.append(REG_SP_IMPLICIT)
            regs_written.append(REG_SP_IMPLICIT)
            immediates.append(Immediate(imm))
        elif len(ops) == 2:
            sp_reg = lookup_riscv_register(ops[0])
            imm = parse_signed_int(ops[1])
            if sp_reg is None or imm is None:
                return _fail("invalid c.addi16sp operands")
            regs_read.append(sp_reg)
            regs_written.append(sp_reg)
            immediates.append(Immediate(imm))
        else:
            return _fail("c.addi16sp expects one or two operands")

    elif handler == "c_addi4spn":
        if len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            imm = parse_signed_int(ops[1])
            if rd is None or imm is None:
                return _fail("invalid c.addi4spn operands")
            regs_written.append(rd)
            regs_read.append(REG_SP_IMPLICIT)
            immediates.append(Immediate(imm))
        elif len(ops) == 3:
            rd = lookup_riscv_register(ops[0])
            sp_reg = lookup_riscv_register(ops[1])
            imm = parse_signed_int(ops[2])
            if rd is None or sp_reg is None or imm is None:
                return _fail("invalid c.addi4spn operands")
            regs_written.append(rd)
            regs_read.append(sp_reg)
            immediates.append(Immediate(imm))
        else:
            return _fail("c.addi4spn expects two or three operands")

    elif handler == "rd_imm":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        rd = lookup_riscv_register(ops[0])
        imm = parse_signed_int(ops[1])
        if rd is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(rd)
        immediates.append(Immediate(imm))

    elif handler == "rd_rs":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        rd = lookup_riscv_register(ops[0])
        rs = lookup_riscv_register(ops[1])
        if rd is None or rs is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(rd)
        regs_read.append(rs)

    elif handler == "fp_unary":
        core = _strip_optional_rm(ops, 2)
        if core is None:
            return _fail(f"{mnemonic} expects two operands (plus optional rounding mode)")
        rd = lookup_riscv_register(core[0])
        rs1 = lookup_riscv_register(core[1])
        if rd is None or rs1 is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(rd)
        regs_read.append(rs1)

    elif handler == "fp_binary":
        core = _strip_optional_rm(ops, 3)
        if core is None:
            return _fail(f"{mnemonic} expects three operands (plus optional rounding mode)")
        rd = lookup_riscv_register(core[0])
        rs1 = lookup_riscv_register(core[1])
        rs2 = lookup_riscv_register(core[2])
        if rd is None or rs1 is None or rs2 is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(rd)
        regs_read.extend((rs1, rs2))

    elif handler == "fp_ternary":
        core = _strip_optional_rm(ops, 4)
        if core is None:
            return _fail(f"{mnemonic} expects four operands (plus optional rounding mode)")
        regs = [lookup_riscv_register(t) for t in core]
        if any(r is None for r in regs):
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(regs[0])  # type: ignore[arg-type]
        regs_read.extend(regs[1:])  # type: ignore[arg-type]

    elif handler == "csrr":
        if len(ops) != 2:
            return _fail("csrr expects two operands")
        rd = lookup_riscv_register(ops[0])
        csr = lookup_riscv_csr(ops[1])
        if rd is None or csr is None:
            return _fail("invalid csrr operands")
        regs_written.append(rd)
        regs_read.append(csr)

    elif handler == "csrw":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        csr = lookup_riscv_csr(ops[0])
        rs1 = lookup_riscv_register(ops[1])
        if csr is None or rs1 is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(csr)
        regs_read.append(rs1)
        if mnemonic in ("csrs", "csrc"):
            regs_read.append(csr)

    elif handler == "csrwi":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        csr = lookup_riscv_csr(ops[0])
        imm = parse_signed_int(ops[1])
        if csr is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(csr)
        if mnemonic in ("csrsi", "csrci"):
            regs_read.append(csr)
        immediates.append(Immediate(imm))

    elif handler == "csrrw":
        if len(ops) != 3:
            return _fail(f"{mnemonic} expects three operands")
        rd = lookup_riscv_register(ops[0])
        csr = lookup_riscv_csr(ops[1])
        rs1 = lookup_riscv_register(ops[2])
        if rd is None or csr is None or rs1 is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.extend((rd, csr))
        regs_read.extend((csr, rs1))

    elif handler == "csrrwi":
        if len(ops) != 3:
            return _fail(f"{mnemonic} expects three operands")
        rd = lookup_riscv_register(ops[0])
        csr = lookup_riscv_csr(ops[1])
        imm = parse_signed_int(ops[2])
        if rd is None or csr is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.extend((rd, csr))
        regs_read.append(csr)
        immediates.append(Immediate(imm))

    elif handler == "frcsr":
        if len(ops) != 1:
            return _fail(f"{mnemonic} expects one operand")
        rd = lookup_riscv_register(ops[0])
        if rd is None:
            return _fail(f"invalid {mnemonic} destination")
        regs_written.append(rd)
        regs_read.append(REG_FCSR_IMPLICIT)

    elif handler == "fscsr":
        if len(ops) == 1:
            rs1 = lookup_riscv_register(ops[0])
            if rs1 is None:
                return _fail(f"invalid {mnemonic} source")
            regs_read.append(rs1)
            regs_written.append(REG_FCSR_IMPLICIT)
        elif len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            rs1 = lookup_riscv_register(ops[1])
            if rd is None or rs1 is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_written.extend((rd, REG_FCSR_IMPLICIT))
            regs_read.extend((rs1, REG_FCSR_IMPLICIT))
        else:
            return _fail(f"{mnemonic} expects one or two operands")

    elif handler == "fence":
        if len(ops) not in (0, 2):
            return _fail("fence expects zero or two ordering operands")
        if len(ops) == 2 and (
            not is_riscv_fence_ordering(ops[0]) or not is_riscv_fence_ordering(ops[1])
        ):
            return _fail("invalid fence ordering operands")

    elif handler == "nop":
        if ops:
            return _fail(f"{mnemonic} expects no operands")

    else:
        return _fail(f"unhandled riscv64 handler: {handler}")

    return Instruction(
        address=address,
        size=size,
        bytes=raw_bytes,
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="riscv64",
        parsed=True,
        kind=kind,
        regs_read=dedup_regs(regs_read),
        regs_written=dedup_regs(regs_written),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
    )
