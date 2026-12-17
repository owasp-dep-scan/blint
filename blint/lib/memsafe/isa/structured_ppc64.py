"""Build the operand model for PowerPC 64 LE from nyxstone's structured result.

The structured result carries every register, the decomposed memory
accesses with their update-form writeback, the resolved branch targets,
and the immediates of the instruction: the branch option (BO) and the
CR bit register (``CR0EQ``, whose name gives BI) of the conditional
branches, the trap option (TO), the rotate fields, and the FXM mask of
``mfocrf``/``mtocrf`` as the CR field register it selects. The builder
takes all of those from it. What it layers on top is the semantics
table's: the sign extension of the narrow loads, the fall-through flag of
the conditional forms, the kind of the link-register branches and of the
``bcl 20, 31, .+4`` get-PC idiom, the whole-CR moves the fork lists no
register for, and the XER summary-overflow read of the fixed-point
compares and record forms.

The invalid ``bcctr`` encodings (BO bit 2 clear) are refused through the
fork's ``unpredictable`` mark. ``darn`` builds over the fork's
``memory_incomplete`` mark instead of refusing on it: LLVM gives the
field naming its random-number source a memory operand shape the fork
cannot decompose, and the instruction only writes its target register.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    sign_extend,
    split_mnemonic_and_operands,
    split_operands_balanced,
)
from blint.lib.memsafe.isa.model import (
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    RegisterUse,
    WritebackMode,
)
from blint.lib.memsafe.isa.ppc64_tables import (
    Ppc64Spec,
    lookup_ppc64_spec,
    lookup_ppc64_structured_register,
    make_ppc64_vsr,
    ppc64_cr_bit_index,
    ppc64_ocr_mask,
)
from blint.lib.memsafe.isa.structured import (
    STRUCTURED_SOURCE,
    NotMapped,
    build_or_not_parsed,
    fork_immediates,
    map_explicit_registers,
    map_implicit_registers,
    map_kind,
    memory_direction,
    memory_registers,
    memory_writeback,
    not_parsed,
)

# Patterns whose first fork immediate is the branch option (BO).
_BO_PATTERNS = frozenset({"branch_bi_target", "branch_bo_bi_target", "bcl", "bc_reg"})
_MEMORY_PATTERNS = frozenset({"load_disp", "load_idx", "lmw", "store_disp", "store_idx", "stmw"})
_TRAP_PATTERNS = frozenset({"trap_reg", "trap_imm", "trap_alias_reg", "trap_alias_imm"})


def build_ppc64(sins: Any, *, arch: str) -> Instruction:
    """Build the model record for one structured PowerPC 64 LE instruction."""
    mnemonic, operand_text = split_mnemonic_and_operands(sins.assembly)
    spec, record_cr = lookup_ppc64_spec(mnemonic)
    if spec is None:
        return not_parsed(
            sins,
            arch=arch,
            mode=None,
            detail=f"unsupported mnemonic: {mnemonic}",
        )

    def build() -> Instruction:
        return _build(
            sins, spec=spec, record_cr=record_cr, mnemonic=mnemonic, operand_text=operand_text
        )

    return build_or_not_parsed(
        sins,
        arch=arch,
        mode=None,
        build=build,
        mnemonic=mnemonic,
        operand_text=operand_text,
        # darn carries the fork's memory_incomplete mark: LLVM gives the
        # field naming its random-number source a memory operand shape
        # the fork cannot decompose, and the table records no byte access
        # for an instruction that only writes its target register.
        memory_incomplete=spec.memory_incomplete,
    )


def _lookup(asm_name: str, *, llvm_name: str = "", implicit: bool = False) -> RegisterUse | None:
    return lookup_ppc64_structured_register(asm_name, llvm_name=llvm_name, implicit=implicit)


def _printed_vsx_spellings(printed_ops: list[str]) -> dict[str, RegisterUse]:
    """The VSX registers the operands print under their numbers.

    The VSX forms print ``vs33`` as ``33``, while the fork's register
    spelling is the Altivec alias (``v1``); the model spells the register
    the way the operand prints it, so a printed number in the VSX range
    supplies the ``vs`` spelling for its family.
    """
    out: dict[str, RegisterUse] = {}
    for token in printed_ops:
        if token.isdigit() and 0 <= int(token) <= 63:
            reg = make_ppc64_vsr(token)
            if reg is not None:
                out[reg.family] = reg
    return out


def _map_registers(
    sins: Any, vsx_spellings: dict[str, RegisterUse], spec: Ppc64Spec
) -> tuple[list[RegisterUse], list[RegisterUse]]:
    """Map the fork's register lists onto the model with the shared mappers.

    The lookup decides by LLVM name: the CR bit register the printer
    prints as a bare number (``CR0LT`` prints as ``0``) maps to its CR
    field, and the zero operand of ``lwz 3, 8(0)`` is the fork's ZERO
    register, which the shared mapper skips. The VSX forms print the
    register under its number while the fork names it with the Altivec
    alias, so the ``spell`` hook takes the ``vs`` spelling from the
    printed operand.
    """

    def spell(reg: RegisterUse, op: Any, index: int) -> RegisterUse | None:
        if reg.family in vsx_spellings and (spec.reg_class == "vsr" or reg.width == 128):
            vsx = vsx_spellings[reg.family]
            return replace(reg, name=vsx.name, width=vsx.width)
        return None

    listed = {a.reg.id for a in sins.regs_read if not a.implicit}

    def unmapped_ok(op: Any, index: int) -> bool:
        # A branch whose BO ignores the CR bit still carries the bit as an
        # operand; the fork lists no read of it, and the model records none.
        return (
            not op.is_def
            and ppc64_cr_bit_index(op.reg.name) is not None
            and op.reg.id not in listed
        )

    regs_read, regs_written = map_explicit_registers(
        sins, _lookup, spell=spell, unmapped_ok=unmapped_ok
    )
    implicit_reads, implicit_writes = map_implicit_registers(sins, _lookup)
    return regs_read + implicit_reads, regs_written + implicit_writes


def _cr_bit_operand(sins: Any) -> int | None:
    """The CR bit number (BI) of the CR bit register operand the fork carries."""
    for op in sins.operands:
        if op.kind.name == "Register":
            bit = ppc64_cr_bit_index(op.reg.name)
            if bit is not None:
                return bit
    return None


def _build(
    sins: Any,
    *,
    spec: Ppc64Spec,
    record_cr: bool,
    mnemonic: str,
    operand_text: str,
) -> Instruction:
    printed_ops = split_operands_balanced(operand_text) or []
    regs_read, regs_written = _map_registers(sins, _printed_vsx_spellings(printed_ops), spec)
    imm_ops = fork_immediates(sins)

    pat = spec.pattern
    kind = map_kind(sins)
    target: int | None = None
    pc_relative_target: int | None = None
    conditional = spec.conditional
    immediates: list[Immediate] = []
    memory: list[MemoryAccess] = []

    if pat in _MEMORY_PATTERNS:
        memory.append(_memory(sins, spec=spec, mnemonic=mnemonic))

    elif pat in ("branch_target", "branch_opt_cr_target") or pat in _BO_PATTERNS:
        if pat != "bc_reg":
            if not sins.has_branch_target:
                raise NotMapped(f"{mnemonic} has no resolved target")
            target = sins.branch_target
        bo = imm_ops[0] if pat in _BO_PATTERNS and imm_ops else None
        if bo is not None and pat != "branch_bi_target":
            # bt, bf and btl always test their bit; the table says whether
            # the kind falls through.
            tests_cr, uses_ctr = _bo_reads(bo)
            conditional = tests_cr or uses_ctr
        if pat == "branch_bi_target":
            kind = spec.kind
        elif pat in ("branch_bo_bi_target", "bcl", "bc_reg"):
            bi = _cr_bit_operand(sins)
            if bo is None or bi is None:
                raise NotMapped(f"{mnemonic} carries no BO or BI operand")
            immediates.extend([Immediate(value=bo), Immediate(value=bi)])
            if pat == "bc_reg":
                kind = spec.kind
                if len(imm_ops) > 1 and imm_ops[1]:
                    immediates.append(Immediate(value=imm_ops[1]))
        off = None
        if target is not None:
            # An absolute branch prints its target address as the operand.
            off = target if spec.absolute else sign_extend(target - sins.address, 64)
            immediates.append(Immediate(value=off, resolved_address=target))
        if pat == "bcl" and not conditional and off == 4:
            # bcl 20, 31, .+4 only loads the address of the next
            # instruction into lr; the model records an address computation.
            kind = InstructionKind.OTHER
            pc_relative_target = target
            target = None
        elif pat == "bcl":
            kind = spec.kind
        elif pat == "branch_bo_bi_target":
            kind = InstructionKind.COND_BRANCH if conditional else InstructionKind.JUMP
            conditional = False

    elif pat in _TRAP_PATTERNS:
        if not imm_ops:
            raise NotMapped(f"{mnemonic} carries no TO operand")
        immediates.extend(Immediate(value=value) for value in imm_ops)
        # TO = 31 traps on every comparison result.
        conditional = (imm_ops[0] & 0x1F) != 0x1F

    elif pat in ("lis", "addis"):
        if not imm_ops:
            raise NotMapped(f"missing immediate operand for {mnemonic}")
        immediates.append(Immediate(value=sign_extend(imm_ops[-1], 16) << 16))

    elif mnemonic in ("mfocrf", "mtocrf"):
        # The fork names the one CR field the FXM mask selects.
        mask = None
        for op in sins.operands:
            if op.kind.name == "Register":
                mask = ppc64_ocr_mask(op.reg.name)
                if mask is not None:
                    break
        if mask is None:
            raise NotMapped(f"{mnemonic} mask names no single CR field")
        immediates.append(Immediate(value=mask))

    else:
        immediates.extend(Immediate(value=value) for value in imm_ops)

    for family in spec.implicit_reads:
        reg = _lookup(family, implicit=True)
        if reg is not None and reg not in regs_read:
            regs_read.append(reg)
    for family in spec.implicit_writes:
        reg = _lookup(family, implicit=True)
        if reg is not None and reg not in regs_written:
            regs_written.append(reg)
    sets_cr0 = record_cr or mnemonic.rstrip("+-").endswith(".")
    if (sets_cr0 or pat in ("cmp_reg", "cmp_imm")) and spec.reg_class == "gpr":
        # Fixed-point record forms and fixed-point compares copy
        # XER[SO] into the CR field they set; floating-point and vector
        # forms do not.
        xer = _lookup("xer", implicit=True)
        if xer is not None and xer not in regs_read:
            regs_read.append(xer)

    return Instruction(
        address=sins.address,
        size=len(sins.bytes),
        bytes=bytes(sins.bytes),
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="ppc64le",
        parsed=True,
        source=STRUCTURED_SOURCE,
        kind=kind,
        regs_read=dedup_regs(regs_read),
        regs_written=dedup_regs(regs_written),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
        conditional=conditional,
    )


def _bo_reads(bo: int) -> tuple[bool, bool]:
    """``(tests_cr, uses_ctr)`` for a branch BO field.

    BO bit 4 (0x10) set means the CR bit is ignored and BO bit 2 (0x04)
    set means CTR is not decremented; with both set the branch is always
    taken.
    """
    return not bo & 0x10, not bo & 0x04


def _memory(sins: Any, *, spec: Ppc64Spec, mnemonic: str) -> MemoryAccess:
    """Map the structured memory access of a load or store.

    The fork gives base, index, displacement, width, direction and the
    update-form writeback; the semantics table adds the sign extension.
    """
    if not sins.memory:
        raise NotMapped(f"unmapped {mnemonic} memory access")
    acc = sins.memory[0]
    base, index = memory_registers(acc, _lookup)
    if not acc.width_bytes:
        raise NotMapped(f"{mnemonic} memory access has no width")
    direction = memory_direction(acc)
    writeback = memory_writeback(acc)
    return MemoryAccess(
        base=base,
        index=index,
        scale=1,
        displacement=acc.displacement,
        width=acc.width_bytes,
        direction=direction,
        writeback=writeback,
        # The displacement update forms add the displacement to the base;
        # the indexed forms add a register, which the model does not record.
        writeback_offset=(
            acc.displacement if writeback is not WritebackMode.NONE and index is None else None
        ),
        signed=spec.signed,
    )
