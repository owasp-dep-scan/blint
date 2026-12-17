"""Operand parser for MIPS32 and MIPS64 (little and big endian) instructions.

``$zero`` reads as the constant 0 and discards writes, so it never appears in
``regs_read`` or ``regs_written``; a memory operand based on ``$zero`` has
``base=None`` and an absolute displacement. Register writes are full-width
writes (MIPS64 ``lw``/``addu`` sign-extend their 32-bit result), so
``RegisterUse.zero_extends`` stays False.
"""

from __future__ import annotations

import re
from dataclasses import replace

from blint.lib.memsafe.isa._common import (
    all_present,
    dedup_regs,
    parse_signed_int,
    sign_extend,
    split_mnemonic_and_operands,
    split_operands_balanced,
)
from blint.lib.memsafe.isa.mips_tables import (
    MIPS_SPECS,
    lookup_mips_register,
    make_implicit_mips_reg,
    trap_always_taken,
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


_ZERO_FAMILY = "zero"


def _reg_width_for_arch(arch: str) -> int:
    low = (arch or "").strip().lower()
    if "64" in low:
        return 64
    return 32


def mips_is_big_endian(arch_or_triple: str) -> bool:
    """Byte order named by a MIPS architecture or triple, as LLVM reads it.

    ``mipsel``, ``mips64el`` and ``mips32el`` are little endian; ``mips``,
    ``mips64`` and ``mips32`` are big endian.
    """
    head = (arch_or_triple or "").strip().lower().split("-", 1)[0]
    return not head.endswith("el")


def _partial_word(side: str | None, big_endian: bool) -> str | None:
    """``MemoryAccess.partial_word`` for an unaligned left/right access.

    The MIPS64 ISA defines LWL/LDL/SWL/SDL on the most-significant bytes of
    the register and LWR/LDR/SWR/SDR on the least-significant ones. In big
    endian order the most-significant bytes sit at the lower addresses, so
    the left form touches the effective address up to the end of its
    aligned word (``from-ea``) and the right form the word start up to the
    effective address (``to-ea``). Little endian order swaps the two: an
    unaligned word at A is read with ``lwl rt, 3(A)`` and ``lwr rt, 0(A)``.
    """
    if side is None:
        return None
    left_is_from_ea = big_endian
    if side == "left":
        return "from-ea" if left_is_from_ea else "to-ea"
    return "to-ea" if left_is_from_ea else "from-ea"


def _instruction_line(assembly: str) -> str:
    """The instruction line of nyxstone output that wraps it in directives.

    LLVM prints instructions outside the selected ISA level inside
    ``.set push`` / ``.set mips32r2`` / ``.set pop`` lines (``rdhwr``).
    """
    if "\n" not in (assembly or ""):
        return assembly
    lines = [
        line.strip()
        for line in assembly.splitlines()
        if line.strip() and not line.strip().startswith(".set")
    ]
    return lines[0] if len(lines) == 1 else assembly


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
    if base.family == _ZERO_FAMILY:
        base = None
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
    big_endian: bool | None = None,
) -> Instruction:
    """Parse one nyxstone-disassembled MIPS32/MIPS64 instruction.

    ``big_endian`` sets the byte order for ``lwl``/``lwr`` and the other
    partial-word accesses; when None it is read from ``arch`` the way LLVM
    reads a triple (``mips64`` is big endian, ``mips64el`` little).
    """
    if big_endian is None:
        big_endian = mips_is_big_endian(arch)
    arch = "mips64" if _reg_width_for_arch(arch) == 64 else "mips32"
    mnemonic, operand_text = split_mnemonic_and_operands(_instruction_line(assembly))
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
    addr_mask = (1 << reg_width) - 1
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
    conditional = spec.conditional

    if pat == "none":
        if ops:
            return _fail(f"expected 0 operands for {mnemonic}")

    elif pat == "opt_imm":
        if len(ops) > 2:
            return _fail(f"expected at most 2 operands for {mnemonic}")
        for tok in ops:
            val = parse_signed_int(tok)
            if val is None:
                return _fail(f"invalid immediate for {mnemonic}: {tok}")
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

    elif pat in ("mtc2_imm", "mfc2_imm"):
        # A COP2 transfer whose unit is named by a selector immediate
        # (the Octeon crypto units). The general register moves in or out;
        # the selector is recorded as an immediate.
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        reg = _reg(ops[0])
        imm = parse_signed_int(ops[1])
        if reg is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        if pat == "mtc2_imm":
            regs_read.append(reg)
        else:
            regs_written.append(reg)
        immediates.append(Immediate(imm))

    elif pat == "dst_imm":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = _reg(ops[0])
        imm = parse_signed_int(ops[1])
        if r0 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        immediates.append(Immediate(value=imm))

    elif pat == "lui":
        # lui rt, imm16: rt = sign_extend(imm16 << 16). The immediate holds
        # that value, not the printed 16-bit field.
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = _reg(ops[0])
        imm = parse_signed_int(ops[1])
        if r0 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        immediates.append(Immediate(value=sign_extend(imm << 16, 32)))

    elif pat == "rdhwr":
        if len(ops) not in (2, 3):
            return _fail(f"expected 2 or 3 operands for {mnemonic}")
        r0 = _reg(ops[0])
        hwr = ops[1].strip().lower().lstrip("$")
        if r0 is None or not hwr.isdigit():
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(RegisterUse(name=f"hwr{hwr}", family=f"hwr{hwr}", width=reg_width))

    elif pat == "cmov":
        # movn/movz rd, rs, rt and movf/movt rd, rs, cc (and the .s/.d FP
        # forms): rd is replaced only when the condition holds.
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        r0, r1, r2 = _reg(ops[0]), _reg(ops[1]), _reg(ops[2])
        if r0 is None or r1 is None or r2 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.extend((r0, r1, r2))

    elif pat == "dst_3src":
        if len(ops) != 4:
            return _fail(f"expected 4 operands for {mnemonic}")
        regs4 = all_present(_reg(tok) for tok in ops)
        if regs4 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_written.append(regs4[0])
        regs_read.extend(regs4[1:])

    elif pat == "pref":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        hint = parse_signed_int(ops[0])
        mem = parse_mips_memory(ops[1], reg_width)
        if hint is None or mem is None:
            return _fail(f"invalid operands for {mnemonic}")
        memory.append(replace(mem, width=None, direction=MemoryDirection.PREFETCH))
        if mem.base is not None:
            regs_read.append(mem.base)
        if mem.index is not None:
            regs_read.append(mem.index)
        immediates.append(Immediate(value=hint))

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
        if sz <= 0 or pos < 0 or pos + sz > (32 if mnemonic in ("ins", "ext") else 64):
            # msb < lsb, or a field past the register: UNPREDICTABLE.
            return _fail(f"{mnemonic} has an unpredictable bit-field position and size")
        regs_written.append(r0)
        if pat == "bitfield_ins":
            regs_read.append(r0)
        regs_read.append(r1)
        immediates.extend((Immediate(value=pos), Immediate(value=sz)))

    elif pat in ("load", "load_partial", "store", "store_cond"):
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = _reg(ops[0])
        mem = parse_mips_memory(ops[1], reg_width)
        if r0 is None or mem is None:
            return _fail(f"invalid memory operands for {mnemonic}")
        is_load = pat in ("load", "load_partial")
        mem = MemoryAccess(
            base=mem.base,
            index=mem.index,
            scale=mem.scale,
            displacement=mem.displacement,
            width=spec.mem_width,
            direction=MemoryDirection.READ if is_load else MemoryDirection.WRITE,
            # A load sign-extends only when it is narrower than the register.
            signed=spec.signed and (spec.mem_width or 0) * 8 < reg_width,
            partial_word=_partial_word(spec.partial, big_endian),
        )
        memory.append(mem)
        if mem.base is not None:
            regs_read.append(mem.base)
        if mem.index is not None:
            regs_read.append(mem.index)
        if pat == "load":
            regs_written.append(r0)
        elif pat == "load_partial":
            # The bytes outside the accessed part keep the register's value.
            regs_read.append(r0)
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
        resolved = (address + off) & addr_mask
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
        resolved = (address + off) & addr_mask
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))
        if mnemonic in ("beqz", "beqzl") and r0.family == "zero":
            # ``beql $zero, $zero`` always branches; the likely form still
            # prints as ``beqzl $zero``.
            kind = InstructionKind.JUMP

    elif pat == "branch_2reg":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        off = parse_signed_int(ops[2])
        if r0 is None or r1 is None or off is None:
            return _fail(f"invalid branch operands for {mnemonic}")
        regs_read.extend((r0, r1))
        resolved = (address + off) & addr_mask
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
        resolved = (address + off) & addr_mask
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))

    elif pat == "jump_abs":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        imm = parse_signed_int(ops[0])
        if imm is None:
            return _fail(f"invalid jump target: {ops[0]}")
        resolved = (((address + 4) & ~0x0FFFFFFF) | (imm & 0x0FFFFFFF)) & addr_mask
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
        if trap_always_taken(mnemonic, [r0.family, r1.family]):
            conditional = False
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
        regs_read=dedup_regs([r for r in regs_read if r.family != _ZERO_FAMILY]),
        regs_written=dedup_regs([r for r in regs_written if r.family != _ZERO_FAMILY]),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
        conditional=conditional,
        extras=ArchExtras(
            has_delay_slot=spec.has_delay_slot, annuls_delay_slot=spec.annuls_delay_slot
        ),
    )
