"""Operand parser for PowerPC 64 LE (ppc64le) instructions."""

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
from blint.lib.memsafe.isa.model import (
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)
from blint.lib.memsafe.isa.ppc64_tables import (
    HIDDEN_RAW_FIELDS,
    RAW_ROTATE_FIELDS,
    RECORD_CR_FIELD_BY_CLASS,
    lookup_ppc64_spec,
    make_implicit_ppc64_reg,
    make_ppc64_cr_bit,
    make_ppc64_cr_field,
    make_ppc64_fpr,
    make_ppc64_gpr,
    make_ppc64_vr,
    make_ppc64_vsr,
    ppc64_trap_alias_to,
)

_MEM_RE = re.compile(r"^([^\(\)]*)\(\s*([^\(\)\s]+)\s*\)$")


def _ocr_field(mask: int) -> RegisterUse:
    """The CR field the one-hot FXM mask of ``mfocrf``/``mtocrf`` selects.

    A mask that is not one-hot touches several fields, which the model
    records as the whole CR.
    """
    if mask in (1 << bit for bit in range(8)):
        field = make_ppc64_cr_field(str(7 - mask.bit_length() + 1))
        if field is not None:
            return field
    return make_implicit_ppc64_reg("cr")


def _parse_reg_by_class(token: str, reg_class: str) -> RegisterUse | None:
    if reg_class == "gpr":
        return make_ppc64_gpr(token)
    if reg_class == "fpr":
        return make_ppc64_fpr(token)
    if reg_class == "vr":
        return make_ppc64_vr(token)
    if reg_class == "vsr":
        return make_ppc64_vsr(token)
    return None


def _parse_branch_offset(token: str) -> int | None:
    """Parse a PPC64 PC-relative branch target (``.``, ``.+N``, ``.-N``, or signed int)."""
    s = (token or "").strip()
    if not s:
        return None
    if s == ".":
        return 0
    if s.startswith((".+", ".-")):
        return parse_signed_int(s[1:])
    return parse_signed_int(s)


def parse_ppc64_memory(expr: str) -> MemoryAccess | None:
    """Parse a PPC64 displacement memory operand ``disp(base)`` or ``(base)``.

    In PowerPC addressing, base register ``0`` (``r0``) means literal zero
    rather than the contents of ``r0``, so ``base`` is set to ``None``.
    """
    text = (expr or "").strip()
    m = _MEM_RE.match(text)
    if not m:
        return None
    disp_tok, base_tok = m.group(1).strip(), m.group(2).strip()
    base_reg = make_ppc64_gpr(base_tok)
    if base_reg is None:
        return None
    disp = 0
    if disp_tok:
        parsed_disp = parse_signed_int(disp_tok)
        if parsed_disp is None:
            return None
        disp = parsed_disp
    base = None if base_reg.name == "r0" else base_reg
    return MemoryAccess(base=base, displacement=disp, direction=MemoryDirection.READ)


def _bo_reads(bo: int) -> tuple[bool, bool]:
    """``(tests_cr, uses_ctr)`` for a branch BO field.

    BO bit 0 (0x10) set means the CR bit is ignored and BO bit 2 (0x04) set
    means CTR is not decremented; with both set the branch is always taken.
    """
    return not bo & 0x10, not bo & 0x04


def parse_ppc64(
    assembly: str,
    *,
    address: int = 0,
    size: int = 4,
    raw_bytes: bytes = b"",
) -> Instruction:
    """Parse one nyxstone-disassembled PowerPC 64 LE instruction."""
    arch = "ppc64le"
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

    spec, record_cr = lookup_ppc64_spec(mnemonic)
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

    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind: InstructionKind = spec.kind
    target: int | None = None
    pc_relative_target: int | None = None
    conditional = spec.conditional

    def _branch_condition(bo: int, bi: int | None) -> None:
        nonlocal conditional
        tests_cr, uses_ctr = _bo_reads(bo)
        conditional = tests_cr or uses_ctr
        if tests_cr and bi is not None:
            cr_bit = make_ppc64_cr_bit(str(bi))
            if cr_bit is not None:
                regs_read.append(cr_bit)
        if uses_ctr:
            regs_read.append(make_implicit_ppc64_reg("ctr"))
            regs_written.append(make_implicit_ppc64_reg("ctr"))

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

    def _reg(tok: str, cls: str | None = None) -> RegisterUse | None:
        return _parse_reg_by_class(tok, cls or spec.reg_class)

    pat = spec.pattern
    printed_fields = False

    if pat == "none":
        if mnemonic == "sync" and len(ops) == 1:
            # sync L prints the L field when it is not 0 or 1.
            level = parse_signed_int(ops[0])
            if level is None:
                return _fail(f"invalid {mnemonic} operand")
            immediates.append(Immediate(value=level))
            printed_fields = True
        elif ops:
            return _fail(f"expected 0 operands for {mnemonic}")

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

    elif pat == "dst_imm":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = _reg(ops[0])
        imm = parse_signed_int(ops[1])
        if r0 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        immediates.append(Immediate(value=imm))
        if mnemonic == "mfocrf":
            regs_read.append(_ocr_field(imm))

    elif pat == "imm_src":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        imm = parse_signed_int(ops[0])
        r1 = _reg(ops[1])
        if imm is None or r1 is None:
            return _fail(f"invalid operands for {mnemonic}")
        immediates.append(Immediate(value=imm))
        regs_read.append(r1)
        if mnemonic == "mtocrf":
            regs_written.append(_ocr_field(imm))

    elif pat == "dst_src":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(r1)

    elif pat == "gpr_from_fpr":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0, r1 = make_ppc64_gpr(ops[0]), make_ppc64_fpr(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(r1)

    elif pat == "gpr_from_vsr":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0, r1 = make_ppc64_gpr(ops[0]), make_ppc64_vsr(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(r1)

    elif pat == "fpr_from_gpr":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0, r1 = make_ppc64_fpr(ops[0]), make_ppc64_gpr(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(r1)

    elif pat == "vsr_from_gpr":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0, r1 = make_ppc64_vsr(ops[0]), make_ppc64_gpr(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(r1)

    elif pat == "dst_src_src":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        r0, r1, r2 = _reg(ops[0]), _reg(ops[1]), _reg(ops[2])
        if r0 is None or r1 is None or r2 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.extend((r1, r2))

    elif pat == "dst_3src":
        if len(ops) != 4:
            return _fail(f"expected 4 operands for {mnemonic}")
        r0, r1, r2, r3 = _reg(ops[0]), _reg(ops[1]), _reg(ops[2]), _reg(ops[3])
        if r0 is None or r1 is None or r2 is None or r3 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.extend((r1, r2, r3))

    elif pat == "dst_2src_imm":
        if len(ops) != 4:
            return _fail(f"expected 4 operands for {mnemonic}")
        r0, r1, r2 = _reg(ops[0]), _reg(ops[1]), _reg(ops[2])
        imm = parse_signed_int(ops[3])
        if r0 is None or r1 is None or r2 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.extend((r1, r2))
        immediates.append(Immediate(value=imm))

    elif pat == "dst_3src_imm":
        if len(ops) != 5:
            return _fail(f"expected 5 operands for {mnemonic}")
        r0, r1, r2, r3 = _reg(ops[0]), _reg(ops[1]), _reg(ops[2]), _reg(ops[3])
        imm = parse_signed_int(ops[4])
        if r0 is None or r1 is None or r2 is None or r3 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.extend((r1, r2, r3))
        immediates.append(Immediate(value=imm))

    elif pat == "dst_src_imm":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        imm = parse_signed_int(ops[2])
        if r0 is None or r1 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        regs_read.append(r1)
        raw_fields = RAW_ROTATE_FIELDS.get(mnemonic.rstrip("."))
        if raw_fields is not None:
            immediates.extend(Immediate(value=value) for value in raw_fields(imm))
        else:
            immediates.append(Immediate(value=imm))

    elif pat in ("dst_src_2imm", "dst_rw_src_2imm"):
        if len(ops) != 4:
            return _fail(f"expected 4 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        i2, i3 = parse_signed_int(ops[2]), parse_signed_int(ops[3])
        if r0 is None or r1 is None or i2 is None or i3 is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        if pat == "dst_rw_src_2imm":
            regs_read.append(r0)
        regs_read.append(r1)
        immediates.extend((Immediate(value=i2), Immediate(value=i3)))

    elif pat in ("dst_src_3imm", "dst_rw_src_3imm"):
        if len(ops) != 5:
            return _fail(f"expected 5 operands for {mnemonic}")
        r0, r1 = _reg(ops[0]), _reg(ops[1])
        i2 = parse_signed_int(ops[2])
        i3 = parse_signed_int(ops[3])
        i4 = parse_signed_int(ops[4])
        if r0 is None or r1 is None or i2 is None or i3 is None or i4 is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        if pat == "dst_rw_src_3imm":
            regs_read.append(r0)
        regs_read.append(r1)
        immediates.extend((Immediate(value=i2), Immediate(value=i3), Immediate(value=i4)))

    elif pat in ("isel", "isel_alias"):
        if len(ops) != (4 if pat == "isel" else 3):
            return _fail(f"expected {4 if pat == 'isel' else 3} operands for {mnemonic}")
        r0, r1, r2 = make_ppc64_gpr(ops[0]), make_ppc64_gpr(ops[1]), make_ppc64_gpr(ops[2])
        cr_bit = make_ppc64_cr_bit(ops[3]) if pat == "isel" else None
        if r0 is None or r1 is None or r2 is None or (pat == "isel" and cr_bit is None):
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        # RA = 0 selects the constant 0.
        if r1.name != "r0":
            regs_read.append(r1)
        regs_read.append(r2)
        # The bit's CR field; the isel<cond> aliases test the bits of cr0.
        regs_read.append(cr_bit if cr_bit is not None else make_ppc64_cr_field("0"))

    elif pat in ("lis", "addis"):
        n_ops = 2 if pat == "lis" else 3
        if len(ops) != n_ops:
            return _fail(f"expected {n_ops} operands for {mnemonic}")
        r0 = make_ppc64_gpr(ops[0])
        imm = parse_signed_int(ops[-1])
        if r0 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        if pat == "addis":
            ra = make_ppc64_gpr(ops[1])
            if ra is None:
                return _fail(f"invalid operands for {mnemonic}")
            # addis rt, 0, si is lis: RA = 0 is the constant 0.
            if ra.name != "r0":
                regs_read.append(ra)
        immediates.append(Immediate(value=sign_extend(imm, 16) << 16))

    elif pat in ("lmw", "stmw"):
        # lmw/stmw rt, d(ra): words rt..r31 at consecutive addresses.
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        rt = make_ppc64_gpr(ops[0])
        mem = parse_ppc64_memory(ops[1])
        if rt is None or mem is None:
            return _fail(f"invalid memory operands for {mnemonic}")
        first = int(rt.name[1:])
        # rt is the named register; the rest of the range is implied.
        regs = [rt]
        for num in range(first + 1, 32):
            tail = make_ppc64_gpr(str(num))
            if tail is not None:
                regs.append(replace(tail, implicit=True))
        memory.append(
            MemoryAccess(
                base=mem.base,
                displacement=mem.displacement,
                width=4 * (32 - first),
                direction=MemoryDirection.READ if pat == "lmw" else MemoryDirection.WRITE,
            )
        )
        if mem.base is not None:
            regs_read.append(mem.base)
        if pat == "lmw":
            regs_written.extend(r for r in regs if r is not None)
        else:
            regs_read.extend(r for r in regs if r is not None)

    elif pat in ("load_disp", "store_disp"):
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        rt = _reg(ops[0])
        mem = parse_ppc64_memory(ops[1])
        if rt is None or mem is None:
            return _fail(f"invalid memory operands for {mnemonic}")
        direction = MemoryDirection.READ if pat == "load_disp" else MemoryDirection.WRITE
        wb = WritebackMode.PRE if spec.update else WritebackMode.NONE
        wb_off = mem.displacement if spec.update else None
        mem = MemoryAccess(
            base=mem.base,
            index=None,
            scale=1,
            displacement=mem.displacement,
            width=spec.mem_width,
            direction=direction,
            writeback=wb,
            writeback_offset=wb_off,
            signed=spec.signed,
        )
        memory.append(mem)
        if mem.base is not None:
            regs_read.append(mem.base)
            if spec.update:
                regs_written.append(mem.base)
        if pat == "load_disp":
            regs_written.append(rt)
        else:
            regs_read.append(rt)

    elif pat in ("load_idx", "store_idx"):
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        rt = _reg(ops[0])
        ra = make_ppc64_gpr(ops[1])
        rb = make_ppc64_gpr(ops[2])
        if rt is None or ra is None or rb is None:
            return _fail(f"invalid indexed memory operands for {mnemonic}")
        base = None if ra.name == "r0" else ra
        direction = MemoryDirection.READ if pat == "load_idx" else MemoryDirection.WRITE
        wb = WritebackMode.PRE if spec.update else WritebackMode.NONE
        mem = MemoryAccess(
            base=base,
            index=rb,
            scale=1,
            displacement=0,
            width=spec.mem_width,
            direction=direction,
            writeback=wb,
            writeback_offset=None,
            signed=spec.signed,
        )
        memory.append(mem)
        if base is not None:
            regs_read.append(base)
            if spec.update:
                regs_written.append(base)
        regs_read.append(rb)
        if pat == "load_idx":
            regs_written.append(rt)
        else:
            regs_read.append(rt)

    elif pat == "branch_target":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        off = _parse_branch_offset(ops[0])
        if off is None:
            return _fail(f"invalid branch target: {ops[0]}")
        resolved = off if spec.absolute else (address + off) & 0xFFFFFFFFFFFFFFFF
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))

    elif pat == "branch_bi_target":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        cr_bit = make_ppc64_cr_bit(ops[0])
        off = _parse_branch_offset(ops[1])
        if cr_bit is None or off is None:
            return _fail(f"invalid branch operands for {mnemonic}")
        regs_read.append(cr_bit)
        resolved = off if spec.absolute else (address + off) & 0xFFFFFFFFFFFFFFFF
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))

    elif pat == "branch_opt_cr_target":
        if len(ops) == 1:
            off = _parse_branch_offset(ops[0])
            if off is None:
                return _fail(f"invalid branch target: {ops[0]}")
        elif len(ops) == 2:
            cr = make_ppc64_cr_field(ops[0])
            off = _parse_branch_offset(ops[1])
            if cr is None or off is None:
                return _fail(f"invalid branch operands for {mnemonic}")
            regs_read.append(cr)
        else:
            return _fail(f"expected 1 or 2 operands for {mnemonic}")
        resolved = off if spec.absolute else (address + off) & 0xFFFFFFFFFFFFFFFF
        target = resolved
        immediates.append(Immediate(value=off, resolved_address=resolved))

    elif pat in ("branch_bo_bi_target", "bcl"):
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        bo = parse_signed_int(ops[0])
        bi = parse_signed_int(ops[1])
        off = _parse_branch_offset(ops[2])
        if bo is None or bi is None or off is None:
            return _fail(f"invalid branch operands for {mnemonic}")
        resolved = off if spec.absolute else (address + off) & 0xFFFFFFFFFFFFFFFF
        immediates.extend(
            (
                Immediate(value=bo),
                Immediate(value=bi),
                Immediate(value=off, resolved_address=resolved),
            )
        )
        _branch_condition(bo, bi)
        if pat == "bcl" and not conditional and off == 4 and not spec.absolute:
            # bcl 20, 31, .+4: only loads the address of the next
            # instruction into lr (position-independent code finding itself).
            kind = InstructionKind.OTHER
            pc_relative_target = resolved
        else:
            target = resolved
            if pat == "branch_bo_bi_target":
                kind = InstructionKind.COND_BRANCH if conditional else InstructionKind.JUMP
                conditional = False

    elif pat == "bc_reg":
        # bclr/bcctr/bclrl/bcctrl BO, BI[, BH]
        if len(ops) not in (2, 3):
            return _fail(f"expected 2 or 3 operands for {mnemonic}")
        vals = all_present(parse_signed_int(tok) for tok in ops)
        if vals is None:
            return _fail(f"invalid {mnemonic} operands")
        if mnemonic in ("bcctr", "bcctrl") and not vals[0] & 0x04:
            return _fail(f"{mnemonic} with BO bit 2 clear is an invalid encoding")
        for val in vals:
            immediates.append(Immediate(value=val))
        _branch_condition(vals[0], vals[1])

    elif pat == "opt_cr":
        if len(ops) > 1:
            return _fail(f"expected 0 or 1 operand for {mnemonic}")
        if ops:
            cr = make_ppc64_cr_field(ops[0])
            if cr is None:
                return _fail(f"invalid CR field for {mnemonic}: {ops[0]}")
            regs_read.append(cr)

    elif pat == "cmp_reg":
        if len(ops) == 2:
            r0, r1 = _reg(ops[0]), _reg(ops[1])
            if r0 is None or r1 is None:
                return _fail(f"invalid compare operands for {mnemonic}")
            regs_read.extend((r0, r1))
            regs_written.append(make_ppc64_cr_field("0"))
        elif len(ops) == 3:
            bf = make_ppc64_cr_field(ops[0])
            r1, r2 = _reg(ops[1]), _reg(ops[2])
            if bf is None or r1 is None or r2 is None:
                return _fail(f"invalid compare operands for {mnemonic}")
            regs_written.append(bf)
            regs_read.extend((r1, r2))
        else:
            return _fail(f"expected 2 or 3 operands for {mnemonic}")

    elif pat == "cmp_imm":
        if len(ops) == 2:
            r0 = _reg(ops[0])
            imm = parse_signed_int(ops[1])
            if r0 is None or imm is None:
                return _fail(f"invalid compare operands for {mnemonic}")
            regs_read.append(r0)
            immediates.append(Immediate(value=imm))
            regs_written.append(make_ppc64_cr_field("0"))
        elif len(ops) == 3:
            bf = make_ppc64_cr_field(ops[0])
            r1 = _reg(ops[1])
            imm = parse_signed_int(ops[2])
            if bf is None or r1 is None or imm is None:
                return _fail(f"invalid compare operands for {mnemonic}")
            regs_written.append(bf)
            regs_read.append(r1)
            immediates.append(Immediate(value=imm))
        else:
            return _fail(f"expected 2 or 3 operands for {mnemonic}")

    elif pat == "cr_2field":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        bf, bfa = make_ppc64_cr_field(ops[0]), make_ppc64_cr_field(ops[1])
        if bf is None or bfa is None:
            return _fail(f"invalid CR fields for {mnemonic}")
        regs_written.append(bf)
        regs_read.append(bfa)

    elif pat == "cr_1bit":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        bt = make_ppc64_cr_bit(ops[0])
        if bt is None:
            return _fail(f"invalid CR bit for {mnemonic}")
        regs_read.append(bt)
        regs_written.append(bt)

    elif pat == "cr_2bit":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        bt, ba = make_ppc64_cr_bit(ops[0]), make_ppc64_cr_bit(ops[1])
        if bt is None or ba is None:
            return _fail(f"invalid CR bits for {mnemonic}")
        regs_written.append(bt)
        regs_read.append(ba)

    elif pat == "cr_3bit":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        bt = make_ppc64_cr_bit(ops[0])
        ba = make_ppc64_cr_bit(ops[1])
        bb = make_ppc64_cr_bit(ops[2])
        if bt is None or ba is None or bb is None:
            return _fail(f"invalid CR bits for {mnemonic}")
        regs_written.append(bt)
        regs_read.extend((ba, bb))

    elif pat in ("trap_reg", "trap_alias_reg"):
        if pat == "trap_reg":
            if len(ops) != 3:
                return _fail(f"expected 3 operands for {mnemonic}")
            to = parse_signed_int(ops[0])
            if to is None:
                return _fail(f"invalid trap operands for {mnemonic}")
            immediates.append(Immediate(value=to))
            # TO = 31 traps on every comparison result.
            conditional = to & 0x1F != 0x1F
            ops = ops[1:]
        if len(ops) != 2:
            return _fail(f"expected 2 register operands for {mnemonic}")
        if pat == "trap_alias_reg":
            to = ppc64_trap_alias_to(mnemonic)
            if to is not None:
                immediates.append(Immediate(value=to))
        ra, rb = make_ppc64_gpr(ops[0]), make_ppc64_gpr(ops[1])
        if ra is None or rb is None:
            return _fail(f"invalid trap operands for {mnemonic}")
        regs_read.extend((ra, rb))

    elif pat in ("trap_imm", "trap_alias_imm"):
        if pat == "trap_imm":
            if len(ops) != 3:
                return _fail(f"expected 3 operands for {mnemonic}")
            to = parse_signed_int(ops[0])
            if to is None:
                return _fail(f"invalid trap operands for {mnemonic}")
            immediates.append(Immediate(value=to))
            conditional = to & 0x1F != 0x1F
            ops = ops[1:]
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        if pat == "trap_alias_imm":
            to = ppc64_trap_alias_to(mnemonic)
            if to is not None:
                immediates.append(Immediate(value=to))
        ra = make_ppc64_gpr(ops[0])
        si = parse_signed_int(ops[1])
        if ra is None or si is None:
            return _fail(f"invalid trap operands for {mnemonic}")
        immediates.append(Immediate(value=si))
        regs_read.append(ra)

    else:
        return _fail(f"unhandled pattern {pat} for {mnemonic}")

    if not printed_fields:
        immediates.extend(
            Immediate(value=value) for value in HIDDEN_RAW_FIELDS.get(mnemonic.rstrip(".+-"), ())
        )
    for fam in spec.implicit_reads:
        if fam == "cr0" and any(reg.family == "cr" for reg in regs_read):
            # An explicit CR field or bit operand names the field.
            continue
        regs_read.append(make_implicit_ppc64_reg(fam))
    for fam in spec.implicit_writes:
        regs_written.append(make_implicit_ppc64_reg(fam))
    if record_cr:
        regs_written.append(
            make_implicit_ppc64_reg(RECORD_CR_FIELD_BY_CLASS.get(spec.reg_class, "cr0"))
        )
    sets_cr0 = record_cr or mnemonic.rstrip("+-").endswith(".")
    if (sets_cr0 or pat in ("cmp_reg", "cmp_imm")) and spec.reg_class == "gpr":
        # Fixed-point compares and fixed-point record forms copy XER[SO] into
        # the CR field they set. Floating-point and vector forms do not.
        regs_read.append(make_implicit_ppc64_reg("xer"))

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
        conditional=conditional,
    )
