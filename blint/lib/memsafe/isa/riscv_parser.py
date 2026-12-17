"""Operand tokenizer and parser for RISC-V 64 (RV64GC and common extensions).

Register ``x0`` (``zero``) reads as the constant 0 and discards writes, so it
never appears in ``regs_read`` or ``regs_written``; a memory operand based on
``x0`` has ``base=None`` and an absolute displacement.

Writes to an integer register are full 64-bit writes (``addw`` and ``lw``
sign-extend their 32-bit result), so ``RegisterUse.zero_extends`` stays False.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import replace

from blint.lib.memsafe.isa._common import (
    all_present,
    dedup_regs,
    parse_signed_int,
    sign_extend,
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
    REG_RA_IMPLICIT,
    RISCV_ROUNDING_MODES,
    RISCV_VECTOR_DEST_READ,
    RISCV_VECTOR_MASKABLE,
    XLEN_MASK,
    RiscvMnemonicSpec,
    is_riscv_fence_ordering,
    lookup_riscv_csr,
    lookup_riscv_register,
    lookup_riscv_spec,
    make_implicit_riscv_csr,
    riscv_fp_environment,
)

__all__ = [
    "parse_riscv",
    "parse_riscv_memory",
    "parse_riscv_sequence",
]

_RISCV_MEM_RE = re.compile(r"^([^(]*)\(([^)]+)\)$")

# x1 (ra) and x5 (t0) are the link registers of the RISC-V calling
# convention; x5 is the alternate link register used by millicode such as
# the save/restore routines. The ISA's return-address-stack hints treat a
# jalr that writes either one as a call and a jalr through either one that
# writes x0 as a return.
_LINK_FAMILIES = frozenset({"x1", "x5"})
_ZERO_FAMILY = "x0"
_ZERO_REG = lookup_riscv_register("zero")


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
        base=None if base_reg.family == _ZERO_FAMILY else base_reg,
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


def _jalr_kind(rd_family: str, base_family: str) -> InstructionKind:
    """Classify ``jalr rd, disp(base)`` by the ISA's link-register hints."""
    if base_family == _ZERO_FAMILY:
        # The base is the constant zero: the jump goes to the immediate
        # itself, a direct jump or call.
        return InstructionKind.JUMP if rd_family == _ZERO_FAMILY else InstructionKind.CALL
    if rd_family == _ZERO_FAMILY:
        if base_family in _LINK_FAMILIES:
            return InstructionKind.RETURN
        return InstructionKind.INDIRECT_JUMP
    return InstructionKind.INDIRECT_CALL


def _add_fp_environment(
    spec: RiscvMnemonicSpec,
    static_rounding: bool,
    regs_read: list[RegisterUse],
    regs_written: list[RegisterUse],
) -> None:
    """Add ``frm`` and ``fflags`` for an FP instruction (see ``riscv_fp_environment``)."""
    reads, writes = riscv_fp_environment(spec, dynamic_rounding=not static_rounding)
    regs_read.extend(reads)
    regs_written.extend(writes)


def parse_riscv(
    assembly: str,
    *,
    address: int = 0,
    size: int = 4,
    raw_bytes: bytes = b"",
) -> Instruction:
    """Parse one disassembled RISC-V 64 instruction."""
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

    def _base_read(mem: MemoryAccess) -> None:
        if mem.base is not None:
            regs_read.append(mem.base)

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
        target = (address + imm) & XLEN_MASK
        immediates.append(Immediate(imm, resolved_address=target))
        kind = InstructionKind.JUMP

    elif handler == "jal":
        if len(ops) == 1:
            imm = parse_signed_int(ops[0])
            if imm is None:
                return _fail(f"invalid jal target: {ops[0]}")
            target = (address + imm) & XLEN_MASK
            immediates.append(Immediate(imm, resolved_address=target))
            regs_written.append(REG_RA_IMPLICIT)
            kind = InstructionKind.CALL
        elif len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            imm = parse_signed_int(ops[1])
            if rd is None or imm is None:
                return _fail("invalid jal operands")
            target = (address + imm) & XLEN_MASK
            immediates.append(Immediate(imm, resolved_address=target))
            regs_written.append(rd)
            kind = InstructionKind.JUMP if rd.family == _ZERO_FAMILY else InstructionKind.CALL
        else:
            return _fail("jal expects one or two operands")

    elif handler == "jr":
        # jr rs1 / jr disp(rs1): jalr x0, disp(rs1).
        if len(ops) != 1:
            return _fail(f"{mnemonic} expects one operand")
        rs1 = lookup_riscv_register(ops[0])
        disp = 0
        if rs1 is None:
            mem = _parse_riscv_memory_expr(ops[0])
            if mem is None:
                return _fail(f"invalid jr operand: {ops[0]}")
            rs1, disp = mem.base or _ZERO_REG, mem.displacement
            immediates.append(Immediate(disp))
        regs_read.append(rs1)
        kind = _jalr_kind(_ZERO_FAMILY, rs1.family)
        if rs1.family == _ZERO_FAMILY:
            target = disp & ~1 & XLEN_MASK

    elif handler == "jalr":
        # One operand: jalr rs1 / jalr disp(rs1) with rd = ra. Two operands:
        # jalr rd, rs1 / jalr rd, disp(rs1). Three: jalr rd, rs1, disp.
        if len(ops) == 1:
            rd = REG_RA_IMPLICIT
            base_tok = ops[0]
            disp_tok = None
        elif len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            base_tok = ops[1]
            disp_tok = None
        elif len(ops) == 3:
            rd = lookup_riscv_register(ops[0])
            base_tok = ops[1]
            disp_tok = ops[2]
        else:
            return _fail(f"unexpected jalr operand count: {len(ops)}")
        if rd is None:
            return _fail(f"invalid jalr destination: {ops[0]}")
        base_reg = lookup_riscv_register(base_tok)
        disp = 0
        if base_reg is not None and disp_tok is not None:
            parsed_disp = parse_signed_int(disp_tok)
            if parsed_disp is None:
                return _fail(f"invalid jalr offset: {disp_tok}")
            disp = parsed_disp
            immediates.append(Immediate(disp))
        elif base_reg is None and disp_tok is None:
            mem = _parse_riscv_memory_expr(base_tok)
            if mem is None:
                return _fail(f"invalid jalr target operand: {base_tok}")
            base_reg, disp = mem.base or _ZERO_REG, mem.displacement
            immediates.append(Immediate(disp))
        elif base_reg is None:
            return _fail(f"invalid jalr target operand: {base_tok}")
        regs_read.append(base_reg)
        regs_written.append(rd)
        kind = _jalr_kind(rd.family, base_reg.family)
        if base_reg.family == _ZERO_FAMILY:
            target = disp & ~1 & XLEN_MASK

    elif handler == "branch2":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        rs1 = lookup_riscv_register(ops[0])
        imm = parse_signed_int(ops[1])
        if rs1 is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_read.append(rs1)
        target = (address + imm) & XLEN_MASK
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
        target = (address + imm) & XLEN_MASK
        immediates.append(Immediate(imm, resolved_address=target))
        kind = InstructionKind.COND_BRANCH

    elif handler == "auipc":
        # auipc rd, imm20: rd = pc + sign_extend(imm20 << 12). LLVM prints the
        # 20-bit field unsigned, so 1048575 is -1 page.
        if len(ops) != 2:
            return _fail("auipc expects two operands")
        rd = lookup_riscv_register(ops[0])
        imm = parse_signed_int(ops[1])
        if rd is None or imm is None:
            return _fail("invalid auipc operands")
        offset = sign_extend(imm, 20) << 12
        regs_written.append(rd)
        pc_relative_target = (address + offset) & XLEN_MASK
        immediates.append(Immediate(offset, resolved_address=pc_relative_target))

    elif handler == "lui":
        # lui rd, imm20: rd = sign_extend(imm20 << 12) on RV64. The immediate
        # holds that value, not the printed 20-bit field.
        if len(ops) != 2:
            return _fail("lui expects two operands")
        rd = lookup_riscv_register(ops[0])
        imm = parse_signed_int(ops[1])
        if rd is None or imm is None:
            return _fail("invalid lui operands")
        regs_written.append(rd)
        immediates.append(Immediate(sign_extend(imm << 12, 32)))

    elif handler in ("load", "store"):
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        reg = lookup_riscv_register(ops[0])
        if reg is None:
            return _fail(f"invalid {handler} register: {ops[0]}")
        mem = _parse_riscv_memory_expr(ops[1])
        if mem is None:
            return _fail(f"invalid {handler} memory operand: {ops[1]}")
        mem = replace(
            mem,
            width=spec.mem_width,
            direction=spec.mem_direction,
            signed=spec.signed,
        )
        if handler == "load":
            regs_written.append(reg)
        else:
            regs_read.append(reg)
        _base_read(mem)
        memory.append(mem)

    elif handler == "amo":
        if len(ops) != 3:
            return _fail(f"{mnemonic} expects three operands")
        rd = lookup_riscv_register(ops[0])
        rs2 = lookup_riscv_register(ops[1])
        mem = _parse_riscv_memory_expr(ops[2])
        if rd is None or rs2 is None or mem is None:
            return _fail(f"invalid {mnemonic} operands")
        mem = replace(
            mem,
            width=spec.mem_width,
            direction=spec.mem_direction,
            signed=spec.signed,
        )
        regs_written.append(rd)
        regs_read.append(rs2)
        _base_read(mem)
        memory.append(mem)

    elif handler == "cbo":
        if len(ops) != 1:
            return _fail(f"{mnemonic} expects one memory operand")
        mem = _parse_riscv_memory_expr(ops[0])
        if mem is None:
            return _fail(f"invalid {mnemonic} memory operand: {ops[0]}")
        _base_read(mem)
        if spec.mem_direction != MemoryDirection.READ:
            memory.append(replace(mem, width=None, direction=spec.mem_direction))

    elif handler == "alu_rrr":
        if len(ops) == 4 and mnemonic in RISCV_VECTOR_MASKABLE and ops[3].strip() == "v0.t":
            # The masked form reads the mask in v0.
            mask = lookup_riscv_register("v0")
            if mask is not None:
                regs_read.append(mask)
            ops = ops[:3]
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

    elif handler == "alu_rrri":
        # The four-operand cryptography forms: two sources plus the
        # byte-select or round immediate (aes32esi, sm4ed).
        if len(ops) != 4:
            return _fail(f"{mnemonic} expects four operands")
        rd = lookup_riscv_register(ops[0])
        rs1 = lookup_riscv_register(ops[1])
        rs2 = lookup_riscv_register(ops[2])
        imm = parse_signed_int(ops[3])
        if rd is None or rs1 is None or rs2 is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(rd)
        regs_read.extend((rs1, rs2))
        immediates.append(Immediate(imm))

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

    elif handler == "fli":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        rd = lookup_riscv_register(ops[0])
        if rd is None or not rd.family.startswith("f"):
            return _fail(f"invalid {mnemonic} destination: {ops[0]}")
        regs_written.append(rd)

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
        _add_fp_environment(spec, len(core) != len(ops), regs_read, regs_written)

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
        _add_fp_environment(spec, len(core) != len(ops), regs_read, regs_written)

    elif handler == "fp_ternary":
        core = _strip_optional_rm(ops, 4)
        if core is None:
            return _fail(f"{mnemonic} expects four operands (plus optional rounding mode)")
        regs = all_present(lookup_riscv_register(t) for t in core)
        if regs is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(regs[0])
        regs_read.extend(regs[1:])
        _add_fp_environment(spec, len(core) != len(ops), regs_read, regs_written)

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
        # csrs/csrc with rs1 = x0 only read the CSR (Zicsr: no write).
        if mnemonic == "csrw" or rs1.family != "x0":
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
        # csrsi/csrci with a zero immediate only read the CSR.
        if mnemonic == "csrwi" or imm != 0:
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
        regs_written.append(rd)
        # csrrs/csrrc with rs1 = x0 only read the CSR (Zicsr: no write).
        if mnemonic == "csrrw" or rs1.family != "x0":
            regs_written.append(csr)
        regs_read.extend((csr, rs1))

    elif handler == "csrrwi":
        if len(ops) != 3:
            return _fail(f"{mnemonic} expects three operands")
        rd = lookup_riscv_register(ops[0])
        csr = lookup_riscv_csr(ops[1])
        imm = parse_signed_int(ops[2])
        if rd is None or csr is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(rd)
        # csrrsi/csrrci with a zero immediate only read the CSR.
        if mnemonic == "csrrwi" or imm != 0:
            regs_written.append(csr)
        regs_read.append(csr)
        immediates.append(Immediate(imm))

    elif handler == "csr_read":
        # rdtime rd, frrm rd, ...: csrrs rd, csr, x0.
        if len(ops) != 1:
            return _fail(f"{mnemonic} expects one operand")
        rd = lookup_riscv_register(ops[0])
        if rd is None:
            return _fail(f"invalid {mnemonic} destination")
        regs_written.append(rd)
        regs_read.append(make_implicit_riscv_csr(spec.csr or ""))

    elif handler == "csr_swap":
        # fsrm rs / fsrm rd, rs: csrrw rd, csr, rs.
        csr = make_implicit_riscv_csr(spec.csr or "")
        if len(ops) == 1:
            rs1 = lookup_riscv_register(ops[0])
            if rs1 is None:
                return _fail(f"invalid {mnemonic} source")
            regs_read.append(rs1)
            regs_written.append(csr)
        elif len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            rs1 = lookup_riscv_register(ops[1])
            if rd is None or rs1 is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_written.extend((rd, csr))
            regs_read.extend((rs1, csr))
        else:
            return _fail(f"{mnemonic} expects one or two operands")

    elif handler == "csr_swap_imm":
        # fsrmi imm / fsrmi rd, imm: csrrwi rd, csr, imm.
        csr = make_implicit_riscv_csr(spec.csr or "")
        if len(ops) == 1:
            imm = parse_signed_int(ops[0])
            if imm is None:
                return _fail(f"invalid {mnemonic} immediate")
            regs_written.append(csr)
        elif len(ops) == 2:
            rd = lookup_riscv_register(ops[0])
            imm = parse_signed_int(ops[1])
            if rd is None or imm is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_written.extend((rd, csr))
            regs_read.append(csr)
        else:
            return _fail(f"{mnemonic} expects one or two operands")
        immediates.append(Immediate(imm))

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

    if mnemonic in RISCV_VECTOR_DEST_READ:
        regs_read.extend(regs_written)

    return Instruction(
        address=address,
        size=size,
        bytes=raw_bytes,
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="riscv64",
        parsed=True,
        kind=kind,
        regs_read=dedup_regs([r for r in regs_read if r.family != _ZERO_FAMILY]),
        regs_written=dedup_regs([r for r in regs_written if r.family != _ZERO_FAMILY]),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
    )


def _jalr_base_and_disp(ins: Instruction) -> tuple[str, int] | None:
    """The base register family and displacement of a parsed ``jalr``/``jr``."""
    explicit = [r for r in ins.regs_read if not r.implicit]
    if len(explicit) != 1:
        return None
    disp = ins.immediates[0].value if ins.immediates else 0
    return explicit[0].family, disp


def parse_riscv_sequence(instructions: Sequence[Instruction]) -> list[Instruction]:
    """Resolve ``auipc`` pairs across an ordered run of parsed RISC-V instructions.

    ``auipc rX, hi`` leaves a known constant in ``rX``. Until ``rX`` is
    written again, a later use of ``rX`` as a base resolves exactly:

    - ``jalr lo(rX)`` (rd = ra or t0) becomes a direct ``call`` with ``target``;
    - ``jr lo(rX)`` (rd = x0) becomes a direct ``jump`` (a tail call) with
      ``target``;
    - ``addi rY, rX, lo`` gets ``pc_relative_target``;
    - a load, store or atomic through ``lo(rX)`` gets
      ``memory[0].pc_relative_address``.

    The known values are forgotten at every instruction that is not
    ``other`` (branches, jumps, calls, returns, traps), at every not-parsed
    record, and at every address another instruction in the run branches to,
    so a value is only used on the straight-line path that computed it.
    """
    branch_targets = {
        ins.target
        for ins in instructions
        if ins.parsed and ins.target is not None and ins.kind != InstructionKind.CALL
    }
    known: dict[str, int] = {}
    out: list[Instruction] = []
    for ins in instructions:
        if ins.address in branch_targets or not ins.parsed:
            known.clear()
        if not ins.parsed:
            out.append(ins)
            continue
        updated = ins
        mnemonic = ins.mnemonic
        if known and mnemonic in ("jalr", "jr"):
            base_disp = _jalr_base_and_disp(ins)
            if base_disp is not None and base_disp[0] in known:
                dest = (known[base_disp[0]] + base_disp[1]) & XLEN_MASK
                if ins.kind == InstructionKind.INDIRECT_CALL:
                    updated = replace(ins, kind=InstructionKind.CALL, target=dest)
                elif ins.kind in (InstructionKind.INDIRECT_JUMP, InstructionKind.RETURN):
                    updated = replace(ins, kind=InstructionKind.JUMP, target=dest)
        elif known and mnemonic == "addi" and len(ins.regs_read) == 1:
            base = ins.regs_read[0].family
            if base in known and ins.immediates:
                updated = replace(
                    ins,
                    pc_relative_target=(known[base] + ins.immediates[0].value) & XLEN_MASK,
                )
        elif known and len(ins.memory) == 1:
            mem = ins.memory[0]
            if mem.base is not None and mem.base.family in known:
                resolved = (known[mem.base.family] + mem.displacement) & XLEN_MASK
                updated = replace(ins, memory=(replace(mem, pc_relative_address=resolved),))
        out.append(updated)
        if updated.kind != InstructionKind.OTHER:
            known.clear()
            continue
        for reg in updated.regs_written:
            known.pop(reg.family, None)
        if mnemonic == "auipc" and updated.regs_written and updated.pc_relative_target is not None:
            known[updated.regs_written[0].family] = updated.pc_relative_target
    return out
