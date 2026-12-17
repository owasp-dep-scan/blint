"""Build the operand model for MIPS32/MIPS64 from nyxstone's structured result.

Every fact comes from the structured result: instruction boundaries,
mnemonic and operand text, registers read and written, memory accesses
with base, displacement and width, resolved branch targets, immediates,
and the delay slot. The semantics table in ``mips_tables`` layers the
facts the structured result does not carry (see the table in
``structured.py``): the load sign extension, the ``lwl``/``lwr``/``swl``/
``swr`` partial-word side, the prefetch direction and hint, the
``hi``/``lo`` accumulator registers (which LLVM names ``$ac0``), the
``lui`` written value and the trap kind of the conditional traps (LLVM
classifies them as plain instructions).

The register spelling follows the model, not the fork: the structured
result's printer spellings (``$sp``, ``$a0``) resolve through
``lookup_mips_structured_register``. ``$zero`` is dropped from the
register sets exactly as on the text path, and a memory access based on
``$zero`` becomes an absolute displacement.
"""

from __future__ import annotations

from dataclasses import replace
from functools import partial
from typing import Any

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    split_mnemonic_and_operands,
)
from blint.lib.memsafe.isa.mips_parser import _instruction_line, _partial_word
from blint.lib.memsafe.isa.mips_tables import (
    MIPS_SPECS,
    MipsSpec,
    lookup_mips_structured_register,
    make_implicit_mips_reg,
    trap_always_taken,
)
from blint.lib.memsafe.isa.model import (
    Immediate,
    Instruction,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
)
from blint.lib.memsafe.isa.structured import (
    STRUCTURED_SOURCE,
    NotMapped,
    build_or_not_parsed,
    extras_for,
    fork_immediates,
    map_explicit_registers,
    map_implicit_registers,
    map_kind,
    memory_direction,
    memory_registers,
    not_parsed,
    sign_extend,
)

_MIPS_REG_WIDTH = {"mips32": 32, "mips64": 64}

_ZERO_FAMILY = "zero"

# The trap patterns whose kind the semantics table owns: LLVM classifies
# the conditional traps as plain instructions, and the model records the
# trap the ISA says they are.
_TRAP_PATTERNS = frozenset({"trap_reg", "trap_imm"})


def build_mips(sins: Any, *, arch: str, big_endian: bool) -> Instruction:
    """Build the model record for one structured MIPS instruction.

    ``arch`` is the normalized name (``mips32`` or ``mips64``) and
    ``big_endian`` sets the byte order the partial-word accesses record.
    """
    reg_width = _MIPS_REG_WIDTH[arch]
    lookup = partial(lookup_mips_structured_register, reg_width=reg_width)
    mnemonic, operand_text = split_mnemonic_and_operands(_instruction_line(sins.assembly))
    spec = MIPS_SPECS.get(mnemonic)
    if spec is None:
        return not_parsed(
            sins,
            arch=arch,
            mode=None,
            detail=f"unsupported mnemonic: {mnemonic}",
        )

    def build() -> Instruction:
        return _build(
            sins,
            spec=spec,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch=arch,
            reg_width=reg_width,
            big_endian=big_endian,
            lookup=lookup,
        )

    return build_or_not_parsed(
        sins,
        arch=arch,
        mode=None,
        build=build,
        mnemonic=mnemonic,
        operand_text=operand_text,
    )


def _build(
    sins: Any,
    *,
    spec: MipsSpec,
    mnemonic: str,
    operand_text: str,
    arch: str,
    reg_width: int,
    big_endian: bool,
    lookup: Any,
) -> Instruction:
    regs_read, regs_written = map_explicit_registers(sins, lookup)
    implicit_reads, implicit_writes = map_implicit_registers(sins, lookup)
    regs_read.extend(implicit_reads)
    regs_written.extend(implicit_writes)
    # The condition code of the two operand compare and the one operand
    # branch aliases is the register the printer omits, which is always
    # ``$fcc0``: the model records it as implicit.
    if spec.pattern in ("fp_cmp", "branch_fcc"):
        regs_read = [_hide_fcc0(reg) for reg in regs_read]
        regs_written = [_hide_fcc0(reg) for reg in regs_written]
    if spec.pattern == "jalr":
        # The printer hides the link register of ``jalr $rs`` behind the
        # single operand alias, so the model records that write as implicit.
        regs_written = [
            replace(reg, implicit=True) if reg.family == "ra" else reg for reg in regs_written
        ]

    # The accumulator and other fixed registers the table names come from
    # the semantics table: LLVM names them ``$ac0`` and the mapping drops
    # it, and ``dedup_regs`` absorbs anything reported twice.
    for family in spec.implicit_reads:
        if family == "fcsr" or any(r.family == family for r in regs_read):
            # The fork reports the FP control register read itself, and the
            # halves of the accumulator for everything but mfhi and mflo.
            continue
        regs_read.append(make_implicit_mips_reg(family, reg_width))
    for family in spec.implicit_writes:
        if family == "fcsr" or any(r.family == family for r in regs_written):
            # The fork reports the FP control register write itself.
            continue
        regs_written.append(make_implicit_mips_reg(family, reg_width))
    kind = map_kind(sins)
    target: int | None = None
    immediates: list[Immediate] = []
    memory: list[MemoryAccess] = []

    fork_imms = fork_immediates(sins)

    pat = spec.pattern
    conditional = spec.conditional
    if pat == "none":
        pass
    elif pat == "opt_imm":
        # The code fields of ``break`` and ``syscall``: the model records
        # them without the trailing zero fields (``break 7`` is [7], plain
        # ``break`` is []).
        codes = list(fork_imms)
        while codes and codes[-1] == 0:
            codes.pop()
        immediates = [Immediate(value=value) for value in codes]
    elif pat in (
        "dst",
        "src",
        "dst_src",
        "mtc",
        "cmov",
        "dst_3src",
        "src_src",
        "div_op",
        "dst_src_src",
        "fp_cmp",
    ):
        pass
    elif pat == "dst_imm":
        if not fork_imms:
            raise NotMapped("missing immediate operand")
        immediates = [Immediate(value=fork_imms[0])]
    elif pat in ("mtc2_imm", "mfc2_imm"):
        # dmtc2/mtc2 move a general register into the COP2 unit the printed
        # selector names; dmfc2/mfc2 move it back. The selector is an
        # immediate and the COP2 context is not a register of the model.
        # LLVM's descriptor inverts the general register direction of the
        # move-to form (it lists rt as a definition), so the manual decides:
        # the value leaves the general register on the move-to forms and
        # arrives on the move-from forms.
        gpr = next((r for r in (*regs_read, *regs_written) if not r.implicit), None)
        if gpr is None:
            raise NotMapped(f"nyxstone reports no general register for {mnemonic}")
        regs_read = [gpr] if pat == "mtc2_imm" else []
        regs_written = [] if pat == "mtc2_imm" else [gpr]
        if not fork_imms:
            raise NotMapped("missing COP2 selector immediate")
        immediates = [Immediate(value=fork_imms[0])]
    elif pat == "dst_src_imm":
        if not fork_imms:
            raise NotMapped("missing immediate operand")
        immediates = [Immediate(value=fork_imms[-1])]
    elif pat == "lui":
        # lui rt, imm16 writes sign_extend(imm16 << 16); the immediate
        # holds that value, not the printed 16-bit field.
        if not fork_imms:
            raise NotMapped("missing immediate operand")
        immediates = [Immediate(value=sign_extend(fork_imms[0] << 16, 32))]
    elif pat == "rdhwr":
        # The hardware register is the fork's HWR operand, mapped above.
        pass
    elif pat == "pref":
        # The hint is the last plain immediate operand (the displacement
        # stays on the access), and the access the fork decomposes maps
        # with the table's prefetch direction.
        if not fork_imms:
            raise NotMapped("missing prefetch hint")
        immediates = [Immediate(value=fork_imms[-1])]
        mem = _memory(sins, spec=spec, reg_width=reg_width, big_endian=big_endian)
        if mem is None:
            raise NotMapped(f"nyxstone reports no memory access for {mnemonic}")
        memory.append(mem)
    elif pat in ("bitfield_ext", "bitfield_ins"):
        if len(fork_imms) < 2:
            raise NotMapped("missing bit-field position and size")
        position, size = fork_imms[:2]
        if (
            size <= 0
            or position < 0
            or position + size > (32 if mnemonic in ("ins", "ext") else 64)
        ):
            # msb < lsb, or a field past the register: UNPREDICTABLE.
            raise NotMapped(f"{mnemonic} has an unpredictable bit-field position and size")
        immediates = [Immediate(value=position), Immediate(value=size)]
        if pat == "bitfield_ins":
            # The insert reads the destination it modifies, which the fork
            # lists as a tied read of rt. A zero destination has none.
            dest = sins.operands[0]
            if not dest.reg.is_zero and not any(a.reg.id == dest.reg.id for a in sins.regs_read):
                raise NotMapped(f"nyxstone omits the tied destination read of {mnemonic}")
    elif pat in ("load", "load_partial", "store", "store_cond"):
        mem = _memory(sins, spec=spec, reg_width=reg_width, big_endian=big_endian)
        if mem is None:
            raise NotMapped(f"nyxstone reports no memory access for {mnemonic}")
        memory.append(mem)
        # LLVM lists the data register before the address registers; blint
        # records the address registers first (see the text parser), so
        # the read set is reordered for the stores.
        if pat in ("store", "store_cond"):
            addr_families = {r.family for r in (mem.base, mem.index) if r is not None}
            regs_read = [
                *[r for r in regs_read if r.family in addr_families],
                *[r for r in regs_read if r.family not in addr_families],
            ]
        # A partial load keeps the bytes outside the accessed part, so the
        # data register is read as well as written; LLVM lists only the
        # write.
        if (
            pat == "load_partial"
            and regs_written
            and not any(r.family == regs_written[0].family for r in regs_read)
        ):
            regs_read.append(regs_written[0])
    elif pat in ("branch_0reg", "branch_1reg", "branch_2reg", "branch_fcc"):
        if not sins.has_branch_target or not fork_imms:
            raise NotMapped(f"{mnemonic} has no resolved branch target")
        target = sins.branch_target
        immediates = [Immediate(value=fork_imms[-1], resolved_address=target)]
        if pat == "branch_0reg":
            # ``b`` is the assembler's unconditional branch (encoded as
            # ``beq $zero, $zero``); the table's kind is unconditional
            # whatever the fork's BEQ classification says.
            kind = spec.kind
    elif pat == "jump_abs":
        if not fork_imms or not sins.has_branch_target:
            raise NotMapped(f"{mnemonic} has no target operand")
        target = sins.branch_target
        immediates = [Immediate(value=fork_imms[0], resolved_address=target)]
    elif pat in ("jr", "jalr"):
        pass
    elif pat in _TRAP_PATTERNS:
        # The conditional traps are traps on the model whatever LLVM's
        # classification says (see the module docstring).
        kind = spec.kind
        if pat == "trap_imm":
            if not fork_imms:
                raise NotMapped("missing trap immediate")
            immediates = [Immediate(value=fork_imms[-1])]
        elif pat == "trap_reg":
            # The trap code is zero on the printed two operand aliases;
            # the model records it only when the instruction carries one.
            immediates = [Immediate(value=value) for value in fork_imms if value != 0]
            # The fork's register lists omit ``$zero``, so the printed
            # operands decide.
            if trap_always_taken(mnemonic, [op.strip() for op in operand_text.split(",")[:2]]):
                conditional = False
    else:
        raise NotMapped(f"unhandled semantics pattern {pat!r} for {mnemonic}")

    return Instruction(
        address=sins.address,
        size=len(sins.bytes),
        bytes=bytes(sins.bytes),
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch=arch,
        parsed=True,
        source=STRUCTURED_SOURCE,
        kind=kind,
        regs_read=dedup_regs([r for r in regs_read if r.family != _ZERO_FAMILY]),
        regs_written=dedup_regs([r for r in regs_written if r.family != _ZERO_FAMILY]),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        conditional=conditional,
        extras=extras_for(sins, annuls_delay_slot=spec.annuls_delay_slot),
    )


def _hide_fcc0(reg: RegisterUse) -> RegisterUse:
    return replace(reg, implicit=True) if reg.family == "fcc0" else reg


def _memory(
    sins: Any,
    *,
    spec: MipsSpec,
    reg_width: int,
    big_endian: bool,
) -> MemoryAccess | None:
    """Map the structured memory access of a load, store or prefetch."""
    if not sins.memory:
        return None
    acc = sins.memory[0]
    base, index = memory_registers(
        acc, partial(lookup_mips_structured_register, reg_width=reg_width)
    )
    if base is not None and base.family == _ZERO_FAMILY:
        base = None
    if spec.partial is not None:
        width = spec.mem_width
    else:
        width = acc.width_bytes or spec.mem_width
    direction = memory_direction(acc, prefetch=spec.pattern == "pref")
    if direction == MemoryDirection.PREFETCH:
        width = None
    return MemoryAccess(
        base=base,
        index=index,
        scale=1,
        displacement=acc.displacement,
        width=width,
        direction=direction,
        signed=bool(spec.signed and width and width * 8 < reg_width),
        partial_word=_partial_word(spec.partial, big_endian),
    )
