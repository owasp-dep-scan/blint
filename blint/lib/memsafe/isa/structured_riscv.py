"""Build the operand model for RISC-V 64 from nyxstone's structured result.

The structured result carries the instruction boundaries, the registers
read and written (with ``x0`` already excluded), the load and store
decomposition, and the resolved branch and ``auipc`` targets. The
semantics table in ``riscv_tables`` layers the facts the structured
result does not carry: the sign extension of the narrow loads, the CSR
name of the CSR operand (the fork carries the CSR address, which
``lookup_riscv_csr_address`` names), and the link-register
classification of ``jalr`` and ``jr``.

``jalr`` and ``jr`` take their kind from the fork, which applies the
ISA's link-register hints (a jump through ``ra`` or ``t0`` that writes x0
is a return, a jump that writes a link register is a call). The one form
the hints do not cover is a base of x0, where the jump goes to the
immediate itself: the builder records a direct jump or call with that
target. The fork leaves the target of every other ``jalr`` empty, and
``parse_riscv_sequence`` resolves the ``auipc`` pairs.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    split_mnemonic_and_operands,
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
    XLEN_MASK,
    lookup_riscv_csr_address,
    lookup_riscv_spec,
    lookup_riscv_structured_register,
)
from blint.lib.memsafe.isa.structured import (
    DIRECTION_BY_NAME,
    STRUCTURED_SOURCE,
    NotMapped,
    build_or_not_parsed,
    fork_immediates,
    map_explicit_registers,
    map_implicit_registers,
    map_kind,
    memory_direction,
    memory_registers,
    not_parsed,
    sign_extend,
)

_ZERO_FAMILY = "x0"

# The handlers whose printed form hides the CSR (``rdcycle``, ``frcsr``,
# ``fsrm``, ``fsflagsi``): the model records the CSR as an implicit
# register for them.
_HIDDEN_CSR_HANDLERS = frozenset({"csr_read", "csr_swap", "csr_swap_imm"})
_CSR_HANDLERS = frozenset({"csrr", "csrw", "csrwi", "csrrw", "csrrwi"} | _HIDDEN_CSR_HANDLERS)


def build_riscv(sins: Any, *, arch: str) -> Instruction:
    """Build the model record for one structured RISC-V 64 instruction."""
    mnemonic, operand_text = split_mnemonic_and_operands(sins.assembly)
    spec = lookup_riscv_spec(mnemonic)
    if spec is None:
        return not_parsed(
            sins,
            arch=arch,
            mode=None,
            detail=f"unsupported riscv64 mnemonic: {mnemonic}",
        )

    def build() -> Instruction:
        return _build(sins, spec=spec, mnemonic=mnemonic, operand_text=operand_text)

    # The cache-block operations and the prefetch hints touch memory in
    # LLVM's tables without a decomposable address; the model records the
    # table's direction (width None) and ignores the incomplete flag.
    return build_or_not_parsed(
        sins,
        arch=arch,
        mode=None,
        build=build,
        mnemonic=mnemonic,
        operand_text=operand_text,
        memory_incomplete=spec.handler == "cbo",
    )


def _build(sins: Any, *, spec: Any, mnemonic: str, operand_text: str) -> Instruction:
    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = map_kind(sins)
    target: int | None = None
    pc_relative_target: int | None = None

    handler = spec.handler
    fork_imms = fork_immediates(sins)
    regs_read, regs_written = map_explicit_registers(sins, lookup_riscv_structured_register)
    implicit_reads, implicit_writes = map_implicit_registers(
        sins, lookup_riscv_structured_register
    )
    regs_read.extend(implicit_reads)
    regs_written.extend(implicit_writes)

    if handler == "ret":
        # The alias carries no operand; the link register read is implicit
        # on the model even though the underlying jalr names it.
        if not regs_read:
            raise NotMapped("ret has no link register read")
        regs_read = [replace(reg, implicit=True) for reg in regs_read]
        kind = spec.kind

    elif handler in ("jump", "jal", "branch2", "branch3"):
        if not sins.has_branch_target:
            raise NotMapped(f"{mnemonic} has no resolved target")
        target = sins.branch_target
        if not fork_imms:
            raise NotMapped(f"{mnemonic} has no offset operand")
        imm = fork_imms[0]
        immediates.append(Immediate(imm, resolved_address=target))
        if handler == "jal":
            # The printer drops the destination of ``jal ra, target``, and
            # the model records that write as implicit; any other
            # destination is printed and stays explicit.
            regs_written = _hide_link_register(regs_written)
        kind = spec.kind

    elif handler in ("jr", "jalr"):
        # The fork types these from the link-register hints, and resolves
        # the target of a jump through x0 (the immediate itself).
        # ``parse_riscv_sequence`` upgrades a jalr whose base register an
        # auipc loaded.
        if sins.has_branch_target:
            target = sins.branch_target
        elif kind not in (
            InstructionKind.RETURN,
            InstructionKind.INDIRECT_JUMP,
            InstructionKind.INDIRECT_CALL,
        ):
            raise NotMapped(f"nyxstone types {mnemonic} as {kind.name}")
        disp = fork_imms[0] if fork_imms else 0
        if disp != 0:
            immediates.append(Immediate(disp))
        if handler == "jalr":
            # The printer drops the destination of ``jalr ra, disp(rs)``.
            regs_written = _hide_link_register(regs_written)

    elif handler == "auipc":
        # auipc rX, imm20: the immediate holds the sign-extended page
        # offset, and the resolved address comes from the fork's
        # PC-relative operand.
        if not fork_imms:
            raise NotMapped("auipc has no immediate operand")
        offset = sign_extend(fork_imms[0], 20) << 12
        last = sins.operands[-1]
        resolved = last.target if last.has_target else (sins.address + offset) & XLEN_MASK
        pc_relative_target = resolved
        immediates.append(Immediate(offset, resolved_address=resolved))

    elif handler == "lui":
        # lui rd, imm20 writes sign_extend(imm20 << 12) on RV64; the
        # immediate holds that value, not the printed 20-bit field.
        if not fork_imms:
            raise NotMapped("lui has no immediate operand")
        immediates.append(Immediate(sign_extend(fork_imms[0] << 12, 32)))

    elif handler in ("load", "store", "amo"):
        mem = _memory(sins, spec=spec)
        if mem is None:
            raise NotMapped(f"unmapped {mnemonic} memory access")
        memory.append(mem)
        # LLVM lists the data register before the address registers; the
        # model records the address register first (see the text parser),
        # so the read set is reordered for the stores.
        if handler == "store":
            base_family = mem.base.family if mem.base is not None else None
            if base_family is not None:
                regs_read = [
                    *[r for r in regs_read if r.family == base_family],
                    *[r for r in regs_read if r.family != base_family],
                ]

    elif handler == "cbo":
        # The cache-block operations and the prefetch hints carry a memory
        # entry on the model, width-less, because the block size is not in
        # the instruction. The cbo forms take the fork's direction. The
        # fork gives the prefetch hints no direction (they touch no data),
        # and the model records that as PREFETCH, as it does for MIPS pref.
        base = _memory_base(sins)
        if base is not None:
            regs_read.append(base)
        direction = _direction(sins.memory[0]) if sins.memory else None
        if spec.mem_direction == MemoryDirection.PREFETCH:
            if sins.memory and sins.memory[0].direction.name != "None_":
                raise NotMapped(
                    f"nyxstone gives {mnemonic} the direction {sins.memory[0].direction.name}"
                )
            direction = MemoryDirection.PREFETCH
        if direction is None:
            raise NotMapped(f"nyxstone reports no access direction for {mnemonic}")
        memory.append(
            MemoryAccess(
                base=base,
                width=None,
                direction=direction,
                # The offset the address form prints (``prefetch.r
                # 32(a0)``) reaches the fork as its first immediate; LLVM
                # drops it from the access.
                displacement=(
                    fork_imms[0]
                    if fork_imms
                    else next(
                        (
                            op.imm
                            for op in sins.operands
                            if op.kind.name == "Immediate" and op.role == "displacement"
                        ),
                        0,
                    )
                ),
            )
        )

    elif handler in ("alu_rri", "rd_imm", "alu_rrri"):
        if not fork_imms:
            raise NotMapped(f"missing immediate operand for {mnemonic}")
        immediates.append(Immediate(fork_imms[0]))

    elif handler in ("alu_rrr", "rd_rs", "fli", "fp_unary", "fp_binary", "fp_ternary"):
        pass

    elif handler in _CSR_HANDLERS:
        _build_csr(
            sins,
            spec=spec,
            mnemonic=mnemonic,
            regs_read=regs_read,
            regs_written=regs_written,
            immediates=immediates,
        )

    elif handler in ("fence", "nop"):
        pass

    else:
        raise NotMapped(f"unhandled riscv64 handler: {handler}")

    return Instruction(
        address=sins.address,
        size=len(sins.bytes),
        bytes=bytes(sins.bytes),
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="riscv64",
        parsed=True,
        source=STRUCTURED_SOURCE,
        kind=kind,
        regs_read=dedup_regs([r for r in regs_read if r.family != _ZERO_FAMILY]),
        regs_written=dedup_regs([r for r in regs_written if r.family != _ZERO_FAMILY]),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
    )


def _hide_link_register(regs: list[RegisterUse]) -> list[RegisterUse]:
    """Mark a link-register write implicit: the printer omits ``ra``."""
    return [replace(reg, implicit=True) if reg.family == "x1" else reg for reg in regs]


def _build_csr(
    sins: Any,
    *,
    spec: Any,
    mnemonic: str,
    regs_read: list[RegisterUse],
    regs_written: list[RegisterUse],
    immediates: list[Immediate],
) -> None:
    """Add the CSR the instruction reads and writes.

    Every Zicsr instruction, aliases included, reaches the fork as the
    destination register, the CSR address as an immediate and the source
    register or ``uimm``. The CSR is read unless this is ``csrrw``/
    ``csrrwi`` with destination x0, and written unless this is a set or
    clear whose source register is x0 or whose ``uimm`` is 0.
    """
    ops = sins.operands
    if len(ops) != 3 or ops[1].kind.name != "Immediate":
        raise NotMapped(f"{mnemonic} has an unexpected operand shape")
    hidden = spec.handler in _HIDDEN_CSR_HANDLERS
    csr = lookup_riscv_csr_address(ops[1].imm, implicit=hidden)
    if csr is None:
        raise NotMapped(f"{mnemonic} names a CSR address outside 12 bits")
    source = ops[2]
    immediate_form = source.kind.name == "Immediate"
    if immediate_form:
        immediates.append(Immediate(source.imm))
    if sins.opcode_name in ("CSRRW", "CSRRWI"):
        reads_csr = not ops[0].reg.is_zero
        writes_csr = True
    else:
        reads_csr = True
        writes_csr = source.imm != 0 if immediate_form else not source.reg.is_zero
    if reads_csr:
        regs_read.insert(0, csr)
    if writes_csr:
        regs_written.append(csr)


def _memory(sins: Any, *, spec: Any) -> MemoryAccess | None:
    """Map the structured memory access of a load, store or atomic."""
    if not sins.memory:
        return None
    acc = sins.memory[0]
    base, index = memory_registers(acc, lookup_riscv_structured_register)
    direction = memory_direction(acc)
    return MemoryAccess(
        base=base if base is not None and base.family != _ZERO_FAMILY else None,
        index=index,
        scale=1,
        displacement=acc.displacement,
        width=acc.width_bytes or spec.mem_width,
        direction=direction,
        signed=spec.signed,
    )


def _direction(acc: Any) -> MemoryDirection | None:
    return DIRECTION_BY_NAME.get(acc.direction.name)


def _memory_base(sins: Any) -> RegisterUse | None:
    """The base register of the access, for the cache-block operations."""
    if not sins.memory:
        return None
    acc = sins.memory[0]
    if not acc.base.id:
        return None
    base = lookup_riscv_structured_register(acc.base.asm_name)
    if base is None or base.family == _ZERO_FAMILY:
        return None
    return base
