"""Operand tokenizer and parser for IBM z/Architecture (s390x) instructions.

The CPACF cipher-message instructions keep their buffer registers in the
printed operands but reach their keys and parameter blocks through general
registers 0 and 1, which the printer leaves out; the semantics table adds
them as implicit accesses. The printed forms LLVM produces for the CPACF
family are the two- and three-register buffer forms (``km %r2, %r4``,
``kmctr %r2, %r4, %r6``) and the parameter-less ``pcc``/``pckmo``.

Branches print their target as a signed offset from the branch itself
(``brasl %r14, -426``), which resolves to ``address + offset``; a
``0x``-prefixed operand is an absolute target, the spelling LLVM printed
before release 23.
"""

from __future__ import annotations

import re
from dataclasses import replace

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
from blint.lib.memsafe.isa.s390x_tables import (
    S390X_MASK,
    lookup_s390x_register,
    lookup_s390x_spec,
    make_implicit_s390x_reg,
    s390x_pair_halves,
)

__all__ = [
    "parse_s390x",
    "parse_s390x_memory",
]

_MEM_RE = re.compile(r"^([^(]*)\(([^)]+)\)$")

# The register the z/Architecture return address lives in: a branch through
# it is a return, through any other register an indirect branch.
_RETURN_FAMILY = "r14"


def _parse_s390x_memory_expr(expr: str) -> MemoryAccess | None:
    """Parse one z/Architecture memory operand ``disp(base)`` or ``(base)``."""
    s = (expr or "").strip()
    match = _MEM_RE.match(s)
    if not match:
        return None
    disp_str = match.group(1).strip()
    base_reg = lookup_s390x_register(match.group(2).strip())
    if base_reg is None:
        return None
    disp = 0
    if disp_str:
        disp = parse_signed_int(disp_str)
        if disp is None:
            return None
    return MemoryAccess(
        base=base_reg,
        displacement=disp,
        direction=MemoryDirection.READ,
    )


def parse_s390x_memory(expr: str) -> MemoryAccess | None:
    """Parse a z/Architecture memory operand ``disp(base)``, or the first of several."""
    s = (expr or "").strip()
    if not s:
        return None
    if "," not in s:
        return _parse_s390x_memory_expr(s)
    parts = split_operands_balanced(s)
    if parts is None:
        return None
    for part in parts:
        mem = _parse_s390x_memory_expr(part)
        if mem is not None:
            return mem
    return None


def _branch_target(token: str, address: int) -> tuple[int, int] | None:
    """The ``(target, printed value)`` of a branch operand.

    The printed value is the offset from the branch for the relative
    spellings, and the absolute address itself for the ``0x`` prefix.
    """
    s = (token or "").strip()
    if s.lower().startswith("0x"):
        value = parse_signed_int(s)
        if value is None:
            return None
        target = value & S390X_MASK
        return target, target
    offset = parse_signed_int(s)
    if offset is None:
        return None
    target = (address + offset) & S390X_MASK
    return target, offset


def parse_s390x(
    assembly: str,
    *,
    arch: str = "s390x",
    address: int = 0,
    size: int = 4,
    raw_bytes: bytes = b"",
) -> Instruction:
    """Parse one disassembled z/Architecture instruction."""
    arch = "s390x"
    mnemonic, operand_text = split_mnemonic_and_operands(assembly)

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

    if not mnemonic:
        return _fail("empty assembly string")

    spec = lookup_s390x_spec(mnemonic)
    if spec is None:
        return _fail(f"unsupported mnemonic: {mnemonic}")

    ops = split_operands_balanced(operand_text)
    if ops is None:
        return _fail("unbalanced operand delimiters")

    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind: InstructionKind = spec.kind
    target: int | None = None

    pattern = spec.pattern

    if pattern in ("cpacf_buffers", "cpacf_buffers3"):
        expected = 2 if pattern == "cpacf_buffers" else 3
        if len(ops) != expected:
            return _fail(f"{mnemonic} expects {expected} operands")
        buffers = [lookup_s390x_register(op) for op in ops]
        if any(reg is None for reg in buffers):
            return _fail(f"invalid {mnemonic} operands")
        # Every printed register names a buffer the instruction reads and
        # updates; the function code and parameter block registers come
        # from the table.
        regs_read.extend(buffers)
        regs_written.extend(buffers)

    elif pattern == "cpacf_pair":
        if len(ops) == 3:
            # The MSA 12 option form (kimd %r2, %r4, 1) selects a function
            # by immediate and writes both registers.
            dst, src = lookup_s390x_register(ops[0]), lookup_s390x_register(ops[1])
            imm = parse_signed_int(ops[2])
            if dst is None or src is None or imm is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_read.extend((dst, src))
            regs_written.extend((dst, src))
            immediates.append(Immediate(imm))
        elif len(ops) == 2:
            # The plain form reads both registers and updates the second,
            # which names the operand pair the instruction processed.
            dst, src = lookup_s390x_register(ops[0]), lookup_s390x_register(ops[1])
            if dst is None or src is None:
                return _fail(f"invalid {mnemonic} operands")
            regs_read.extend((dst, src))
            regs_written.append(src)
        else:
            return _fail(f"{mnemonic} expects two or three operands")

    elif pattern == "cpacf_none":
        if ops:
            return _fail(f"{mnemonic} expects no operands")

    elif pattern == "branch_reg":
        # br %r14 is the return; through any other register an indirect branch.
        if len(ops) != 1:
            return _fail(f"{mnemonic} expects one operand")
        reg = lookup_s390x_register(ops[0])
        if reg is None:
            return _fail(f"invalid {mnemonic} operand: {ops[0]}")
        regs_read.append(reg)
        kind = (
            InstructionKind.RETURN
            if reg.family == _RETURN_FAMILY
            else InstructionKind.INDIRECT_JUMP
        )

    elif pattern == "branch_target":
        # The relative branches: brasl and bras print their link register
        # before the target and write the return address into it; j, jg
        # and the j<mask> forms print the target alone.
        if len(ops) not in (1, 2):
            return _fail(f"{mnemonic} expects one or two operands")
        if len(ops) == 2:
            reg = lookup_s390x_register(ops[0])
            if reg is None:
                return _fail(f"invalid {mnemonic} operand: {ops[0]}")
            regs_written.append(reg)
        resolved = _branch_target(ops[-1], address)
        if resolved is None:
            return _fail(f"invalid {mnemonic} target: {ops[-1]}")
        target, printed = resolved
        immediates.append(Immediate(printed, resolved_address=target))

    elif pattern == "branch_reg2":
        # basr reg, reg writes the address of the next instruction into the
        # first register and branches through the second; with the constant
        # 0 it only saves the address. A return address saved in register 0
        # is one no calling convention returns through, so that transfer
        # is a jump.
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        link = lookup_s390x_register(ops[0])
        base = lookup_s390x_register(ops[1])
        if link is not None and base is not None:
            regs_read.append(base)
            regs_written.append(link)
            if link.family == "r0":
                kind = InstructionKind.INDIRECT_JUMP
        elif link is not None and parse_signed_int(ops[1]) == 0:
            regs_written.append(link)
            kind = InstructionKind.OTHER
        else:
            return _fail(f"invalid {mnemonic} operands")

    elif pattern in ("load_disp", "store_disp"):
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        reg = lookup_s390x_register(ops[0])
        mem = _parse_s390x_memory_expr(ops[1])
        if reg is None or mem is None:
            return _fail(f"invalid {mnemonic} operands")
        mem = replace(
            mem,
            width=spec.mem_width,
            direction=spec.mem_direction,
        )
        memory.append(mem)
        # The reads follow the printed order: the data register first, the
        # base register beside it, and loads read the base alone.
        if pattern == "load_disp":
            if mem.base is not None:
                regs_read.append(mem.base)
            regs_written.append(reg)
        else:
            regs_read.append(reg)
            if mem.base is not None:
                regs_read.append(mem.base)

    elif pattern == "dst_imm":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        reg = lookup_s390x_register(ops[0])
        imm = parse_signed_int(ops[1])
        if reg is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(reg)
        # llihf and llilh print the 16-bit immediate field; the model
        # records the value the register receives, as the PowerPC lis
        # entry does for its shifted halfword.
        if mnemonic == "llihf":
            imm <<= 32
        elif mnemonic == "llilh":
            imm <<= 16
        immediates.append(Immediate(imm))

    elif pattern == "dst_rw_imm":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        reg = lookup_s390x_register(ops[0])
        imm = parse_signed_int(ops[1])
        if reg is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(reg)
        regs_read.append(reg)
        immediates.append(Immediate(imm))

    elif pattern in ("dst_rw_src", "dst_low_src"):
        # dst_low_src is lr: it writes the low word and keeps the high one.
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        dst, src = lookup_s390x_register(ops[0]), lookup_s390x_register(ops[1])
        if dst is None or src is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(dst)
        regs_read.extend((dst, src))

    elif pattern == "dst_src":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        dst, src = lookup_s390x_register(ops[0]), lookup_s390x_register(ops[1])
        if dst is None or src is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_written.append(dst)
        regs_read.append(src)

    elif pattern == "src_imm":
        if len(ops) != 2:
            return _fail(f"{mnemonic} expects two operands")
        reg = lookup_s390x_register(ops[0])
        imm = parse_signed_int(ops[1])
        if reg is None or imm is None:
            return _fail(f"invalid {mnemonic} operands")
        regs_read.append(reg)
        immediates.append(Immediate(imm))

    elif pattern == "none":
        if ops:
            return _fail(f"{mnemonic} expects no operands")

    else:
        return _fail(f"unhandled s390x pattern: {pattern}")

    for index in spec.may_write_operands:
        reg = lookup_s390x_register(ops[index]) if index < len(ops) else None
        if reg is not None:
            regs_written.append(reg)
    pair_reads, pair_writes = s390x_pair_halves(
        spec, operand_text, {reg.family for reg in regs_written}
    )
    regs_read.extend(pair_reads)
    regs_written.extend(pair_writes)
    for family in spec.implicit_reads:
        regs_read.append(make_implicit_s390x_reg(family))
    for family in spec.implicit_writes:
        regs_written.append(make_implicit_s390x_reg(family))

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
    )
