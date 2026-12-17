"""Build the operand model for IBM z/Architecture (s390x) from nyxstone's structured result.

The structured result carries the instruction boundaries, the explicit
registers of the printed operands, and the immediates; its implicit lists
hold the CPACF register 0 (function code) and register 1 (parameter block)
reads, and a condition-code access, which is outside the model and drops,
as it does on the text path. The semantics table layers on what the fork
does not carry: the odd registers of the CPACF register-pair operands,
the register 0 writeback of ``kmac``, the link register write of the
branch-and-save forms (which LLVM lists as a use), the high-word read of
the 32-bit ``lr``, and the control-flow kinds,
which the fork cannot separate here (it types the relative ``j``/``jg``
and the register ``br`` all as indirect branches, and ``brasl`` as an
indirect call). The resolved branch targets are layered too: the fork
leaves the PC-relative operand unresolved, and the model applies the
ISA's ``address + offset`` rule to it.

The displacement loads and stores reach the fork with
``memory_incomplete``: no decomposed access, but the base register and
the displacement are on the operand list in full, so the builder fills
the access from them with the table's width and direction, the way the
RISC-V builder fills the cache-block operations.
"""

from __future__ import annotations

from typing import Any

from blint.lib.memsafe.isa._common import dedup_regs, split_mnemonic_and_operands
from blint.lib.memsafe.isa.model import (
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    RegisterUse,
)
from blint.lib.memsafe.isa.s390x_tables import (
    S390X_MASK,
    S390xSpec,
    lookup_s390x_spec,
    lookup_s390x_structured_register,
    make_implicit_s390x_reg,
    s390x_pair_halves,
)
from blint.lib.memsafe.isa.structured import (
    STRUCTURED_SOURCE,
    NotMapped,
    build_or_not_parsed,
    fork_immediates,
    map_explicit_registers,
    map_implicit_registers,
    map_kind,
    not_parsed,
)

# The register the return address lives in (see the text parser).
_RETURN_FAMILY = "r14"

# The branch forms take their kind from the semantics table; the memory
# forms build their access from the operands.
_BRANCH_PATTERNS = frozenset({"branch_reg", "branch_target", "branch_reg2"})
_MEMORY_PATTERNS = frozenset({"load_disp", "store_disp"})
# The CPACF forms whose implicit reads the fork already lists; the table
# entries only fill the writes the fork leaves out.
_CPACF_PATTERNS = frozenset({"cpacf_none", "cpacf_buffers", "cpacf_buffers3", "cpacf_pair"})


def build_s390x(sins: Any, *, arch: str) -> Instruction:
    """Build the model record for one structured z/Architecture instruction."""
    mnemonic, operand_text = split_mnemonic_and_operands(sins.assembly)
    spec = lookup_s390x_spec(mnemonic)
    if spec is None:
        return not_parsed(
            sins,
            arch=arch,
            mode=None,
            detail=f"unsupported mnemonic: {mnemonic}",
        )

    def build() -> Instruction:
        return _build(sins, spec=spec, mnemonic=mnemonic, operand_text=operand_text)

    return build_or_not_parsed(
        sins,
        arch=arch,
        mode=None,
        build=build,
        mnemonic=mnemonic,
        operand_text=operand_text,
        # The CPACF instructions reach through the parameter block and the
        # displacement loads and stores leave their access undecomposed;
        # both fill from the operands instead of refusing.
        memory_incomplete=spec.memory_incomplete,
    )


def _build(sins: Any, *, spec: S390xSpec, mnemonic: str, operand_text: str) -> Instruction:
    explicit_reads, explicit_writes = map_explicit_registers(
        sins, lookup_s390x_structured_register
    )
    fork_reads, fork_writes = map_implicit_registers(sins, lookup_s390x_structured_register)
    imms = fork_immediates(sins)
    kind = map_kind(sins)
    target: int | None = None
    immediates: list[Immediate] = []
    memory: list[MemoryAccess] = []

    pattern = spec.pattern
    if pattern in _BRANCH_PATTERNS:
        # The fork lumps the relative and register forms together, so the
        # table's kind is the model's.
        kind = spec.kind
        if pattern == "branch_reg":
            if len(explicit_reads) != 1:
                raise NotMapped(f"{mnemonic} does not branch through exactly one register")
            if explicit_reads[0].family == _RETURN_FAMILY:
                kind = InstructionKind.RETURN
        elif pattern == "branch_target":
            if len(imms) != 1:
                raise NotMapped(f"{mnemonic} has no target operand")
            target = (sins.address + imms[0]) & S390X_MASK
            immediates.append(Immediate(imms[0], resolved_address=target))
            if len(explicit_reads) == 1 and not explicit_writes:
                # brasl and bras: LLVM lists the link register as a use;
                # the instruction writes the return address into it.
                explicit_writes = [explicit_reads.pop()]
            elif explicit_reads or explicit_writes:
                raise NotMapped(f"{mnemonic} has an unexpected operand shape")
        elif len(explicit_reads) == 1:
            # The constant 0 second operand: basr only saves the next
            # address, it does not branch.
            kind = InstructionKind.OTHER
            explicit_writes = [explicit_reads.pop()]
        elif len(explicit_reads) == 2:
            # The link register receives the return address; one saved in
            # register 0 is not returned through, so that transfer is a
            # jump rather than a call.
            if explicit_reads[0].family == "r0":
                kind = InstructionKind.INDIRECT_JUMP
            explicit_writes = [explicit_reads.pop(0)]
        else:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")

    elif pattern in _MEMORY_PATTERNS:
        if len(explicit_writes) > 1 or len(imms) > 1:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")
        memory.append(_memory(sins, spec=spec, imms=imms, mnemonic=mnemonic))

    elif pattern in _CPACF_PATTERNS:
        _check_cpacf(pattern, mnemonic, explicit_reads, explicit_writes, imms, immediates)

    elif pattern == "dst_imm":
        if len(explicit_writes) != 1 or len(imms) != 1:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")
        immediates.append(Immediate(_shifted_imm(mnemonic, imms[0])))

    elif pattern == "dst_rw_imm":
        if len(explicit_writes) != 1 or len(explicit_reads) != 1 or len(imms) != 1:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")
        immediates.append(Immediate(imms[0]))

    elif pattern == "dst_src":
        if len(explicit_writes) != 1 or len(explicit_reads) != 1:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")

    elif pattern == "dst_low_src":
        # lr writes the low word and keeps the high word of the register.
        if len(explicit_writes) != 1 or len(explicit_reads) != 1:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")
        explicit_reads = [explicit_writes[0], *explicit_reads]

    elif pattern == "dst_rw_src":
        if len(explicit_writes) != 1 or len(explicit_reads) != 2:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")

    elif pattern == "src_imm":
        if len(explicit_reads) != 1 or len(imms) != 1:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")
        immediates.append(Immediate(imms[0]))

    elif pattern == "none":
        if explicit_reads or explicit_writes or imms:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")

    else:
        raise NotMapped(f"unhandled s390x pattern: {pattern}")

    # The operands the function code may update (klmd's R1 pair) are
    # written whatever LLVM's descriptor of the plain form says.
    tokens = [tok.strip() for tok in operand_text.split(",")]
    for index in spec.may_write_operands:
        reg = lookup_s390x_structured_register(tokens[index]) if index < len(tokens) else None
        if reg is not None and reg.family not in {r.family for r in explicit_writes}:
            explicit_writes = [*explicit_writes, reg]
    # The fork names the even register of a pair operand only; the odd
    # register beside it comes from the table.
    pair_reads, pair_writes = s390x_pair_halves(
        spec, operand_text, {reg.family for reg in explicit_writes}
    )
    explicit_reads = explicit_reads + pair_reads
    explicit_writes = explicit_writes + pair_writes
    # The fork lists the CPACF reads of registers 0 and 1; the table entry
    # names the same registers, and adds the kmac register 0 writeback the
    # fork leaves out.
    regs_read = _with_table_implicits(explicit_reads + fork_reads, spec.implicit_reads)
    regs_written = _with_table_implicits(explicit_writes + fork_writes, spec.implicit_writes)

    return Instruction(
        address=sins.address,
        size=len(sins.bytes),
        bytes=bytes(sins.bytes),
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="s390x",
        parsed=True,
        source=STRUCTURED_SOURCE,
        kind=kind,
        regs_read=regs_read,
        regs_written=regs_written,
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
    )


def _check_cpacf(
    pattern: str,
    mnemonic: str,
    reads: list[RegisterUse],
    writes: list[RegisterUse],
    imms: list[int],
    immediates: list[Immediate],
) -> None:
    """Check the operand shape of a CPACF form against its pattern.

    The buffer forms read and write every printed register; the pair
    forms (``kimd``, ``klmd``, ``kmac``, ``kdsa``) read both printed
    registers and write the second, or both when the MSA 12 option form
    carries its immediate function selection.
    """
    if pattern == "cpacf_none":
        if reads or writes or imms:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")
        return
    if pattern == "cpacf_buffers":
        expected = 2
    elif pattern == "cpacf_buffers3":
        expected = 3
    else:
        expected = 2
    if len(reads) != expected or not {reg.family for reg in writes} <= {
        reg.family for reg in reads
    }:
        raise NotMapped(f"{mnemonic} has an unexpected operand shape")
    if pattern != "cpacf_pair":
        # The buffer forms update every printed register.
        if {reg.family for reg in reads} != {reg.family for reg in writes}:
            raise NotMapped(f"{mnemonic} has an unexpected operand shape")
        return
    if len(imms) > 1:
        raise NotMapped(f"{mnemonic} has an unexpected operand shape")
    if len(writes) == 2 and len(imms) == 1:
        immediates.append(Immediate(imms[0]))
    elif len(writes) != 1 or imms:
        raise NotMapped(f"{mnemonic} has an unexpected operand shape")


def _shifted_imm(mnemonic: str, imm: int) -> int:
    """The value an immediate load writes: llihf and llilh shift their field."""
    if mnemonic == "llihf":
        return imm << 32
    if mnemonic == "llilh":
        return imm << 16
    return imm


def _with_table_implicits(
    regs: list[RegisterUse], families: tuple[str, ...]
) -> tuple[RegisterUse, ...]:
    """Add a table implicit register the fork does not already list."""
    listed = {reg.family for reg in regs}
    for family in families:
        if family not in listed:
            regs.append(make_implicit_s390x_reg(family))
    return dedup_regs(regs)


def _memory(sins: Any, *, spec: S390xSpec, imms: list[int], mnemonic: str) -> MemoryAccess:
    """Fill the undecomposed displacement access from the fork's operands.

    The data register prints first and the base register last on every
    displacement form, so the base is the final register operand and the
    displacement the immediate beside it. A form with more than two
    register operands carries an index register the fork does not
    decompose; the builder refuses it.
    """
    reg_ops = [op for op in sins.operands if op.kind.name == "Register" and op.reg.id]
    if not reg_ops or len(reg_ops) > 2:
        raise NotMapped(f"unmapped {mnemonic} memory access")
    base = lookup_s390x_structured_register(reg_ops[-1].reg.asm_name)
    if base is None:
        raise NotMapped(f"the address register {reg_ops[-1].reg.asm_name} is not modelled")
    return MemoryAccess(
        base=base,
        displacement=imms[0] if imms else 0,
        width=spec.mem_width,
        direction=spec.mem_direction,
    )
