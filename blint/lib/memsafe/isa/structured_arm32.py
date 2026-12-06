"""Build the operand model for ARM32 from nyxstone's structured result.

The structured result carries the registers, the decomposed memory
accesses of the ARM addressing modes (with the subtract flag and the
shift of a register offset), the block transfers of ``push``, ``pop``,
``ldm`` and ``stm`` as one access with its displacement, width and
writeback, the resolved branch and literal targets, and the condition of
every instruction including the ones an IT block guards, which the fork
tracks across the instruction stream. The semantics table in
``arm32_tables`` layers the facts the structured result does not carry
(see the table in ``structured.py``): the load sign extension, the
widths the block transfers need, the IT mask of the ``it`` instruction,
the value an explicit ``pc`` source reads, and the flag reads of the
conditions.

The register spelling follows the model, and the registers come from the
fork's operand and implicit lists through the shared mapping loop; the
ARM32 structured-register lookup spells every register the way the text
parser spells it.

The fork reports the value and meaning of each immediate (rotated
immediate, shift amount, bit-field position and width, saturation width,
byte offset, modified immediate, fraction bits, coprocessor opcode), and
``_model_immediates`` records them by meaning; the printed operands are
never read.

Two kinds of form are not parsed (see ``_refusal`` and
the fork's ``unpredictable`` marker): the user-bank ``ldm`` and ``stm`` forms, whose
registers the model has no names for, and the encodings the manual calls
UNPREDICTABLE.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

from blint.lib.memsafe.isa._common import dedup_regs, sign_extend, split_mnemonic_and_operands
from blint.lib.memsafe.isa.arm32_parser import _arm32_pc_base
from blint.lib.memsafe.isa.arm32_tables import (
    ARM32_SEMANTICS,
    REG_FLAGS_IMPLICIT,
    REG_FPSCR_IMPLICIT,
    USER_BANK_DETAIL,
    Arm32MnemonicSpec,
    lookup_arm32_structured_register,
    split_arm32_mnemonic,
)
from blint.lib.memsafe.isa.model import (
    ArchExtras,
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)
from blint.lib.memsafe.isa.structured import (
    STRUCTURED_SOURCE,
    NotMapped,
    build_or_not_parsed,
    map_explicit_registers,
    map_implicit_registers,
    map_kind,
    memory_direction,
    memory_registers,
    memory_writeback,
    not_parsed,
)

_PUSH_MODES: dict[str, str] = {"push": "db", "pop": "ia", "vpush": "db", "vpop": "ia"}

_CONTROL_KINDS: frozenset[InstructionKind] = frozenset(
    {
        InstructionKind.CALL,
        InstructionKind.RETURN,
        InstructionKind.JUMP,
        InstructionKind.INDIRECT_JUMP,
        InstructionKind.INDIRECT_CALL,
        InstructionKind.TRAP,
    }
)

# The memory barrier options the printer names; any other value prints as
# a bare immediate.
_BARRIER_NAMES: frozenset[int] = frozenset({15, 14, 13, 11, 10, 9, 7, 6, 5, 3, 2, 1})

_ALU = "ADC|ADD|AND|BIC|CMN|CMP|EOR|ORR|RSB|RSC|SBC|SUB|TEQ|TST"
_SO_REG_REG_RE = re.compile(rf"^(?:{_ALU})rsr$|^(?:MOVsr|MVNsr)$")
_NEON_LANE_RE = re.compile(r"^V(?:GET|SET|DUP)LN|^V[A-Z0-9]+sl(?:[su]?v\d+i\d+|fd|fq)$")
_NEON_ZERO_COMPARE_RE = re.compile(r"^V(?:CGE|CGT|CLE|CLT|CEQ)z")
_IGNORED_IMMEDIATE_RE = re.compile(r"HINT|CPS|SETEND|FCONST|^(t2)?MSR|^VMOVv\d+f32$")


def _is_thumb(sins: Any) -> bool:
    """True for Thumb opcodes, which LLVM names with a leading ``t``."""
    return sins.opcode_name[:1] == "t"


def _refusal(sins: Any, *, spec: Arm32MnemonicSpec) -> str | None:
    """Why the fork's result cannot fill the model for this instruction, or None."""
    name = sins.opcode_name
    if "banked" in name.lower():
        return "the banked register transfers name registers the model does not carry"
    if name.startswith("sys") and not _returns_from_exception(sins):
        return USER_BANK_DETAIL
    return None


def _returns_from_exception(sins: Any) -> bool:
    """True for an ``ldm ... ^`` whose list holds pc: it loads the current registers."""
    return any(
        op.role == "register_list" and op.reg.asm_name.lower() == "pc" for op in sins.operands
    ) and sins.opcode_name.startswith("sysLDM")


def build_arm32(sins: Any, *, arch: str, mode: str | None) -> Instruction:
    """Build the model record for one structured ARM32 instruction.

    ``mode`` is blint's per-function Thumb or ARM decision, the same one
    the text path receives.
    """
    mnemonic, operand_text = split_mnemonic_and_operands(sins.assembly)
    split = split_arm32_mnemonic(mnemonic)
    if split is None:
        return not_parsed(
            sins,
            arch="arm32",
            mode=mode,
            detail=f"unsupported arm32 mnemonic: {mnemonic}",
        )
    base, sets_flags, _cond, dtype, it_mask = split
    spec = ARM32_SEMANTICS[base]

    in_it_block = bool(sins.it_position) and not sins.is_it
    cond = sins.condition if sins.has_condition else None

    def build() -> Instruction:
        reason = _refusal(sins, spec=spec)
        if reason is not None:
            raise NotMapped(reason)
        ins = _build(
            sins,
            spec=spec,
            base=base,
            sets_flags=sets_flags,
            dtype=dtype,
            it_mask=it_mask,
            mnemonic=mnemonic,
            operand_text=operand_text,
            mode=mode,
            cond=cond,
            in_it_block=in_it_block,
        )
        return ins

    return build_or_not_parsed(
        sins,
        arch="arm32",
        mode=mode,
        build=build,
        mnemonic=mnemonic,
        operand_text=operand_text,
    )


# ---------------------------------------------------------------------------
# Operand decoding


def _plain_operands(sins: Any) -> list[Any]:
    """The operands outside a memory access, the predicate and the flag-output slot."""
    ops = [op for op in sins.operands if not op.role]
    while ops and (
        ops[-1].kind.name == "None_"
        or (ops[-1].kind.name == "Register" and ops[-1].reg.asm_name.lower() == "cpsr")
    ):
        ops.pop()
    if sins.is_predicable and ops and ops[-1].kind.name == "Immediate":
        ops.pop()
    return ops


_SELECTOR_MEANINGS = frozenset({"coprocessor", "coprocessor_register", "coprocessor_option"})


# Operand meanings whose value the model records as an immediate.
_RECORDED_MEANINGS = frozenset(
    {
        "coprocessor_opcode",
        "saturate_width",
        "bitfield_lsb",
        "bitfield_width",
        "byte_offset",
        "modified_immediate",
        "fraction_bits",
    }
)


def _model_immediates(
    sins: Any, spec: Arm32MnemonicSpec, base: str
) -> tuple[list[Immediate], tuple[str, int] | None]:
    """The immediates and the operand shift the model records for a non-memory form."""
    name = sins.opcode_name
    handler = spec.handler
    if _SO_REG_REG_RE.match(name):
        return [], None
    immediates: list[Immediate] = []
    operand_shift: tuple[str, int] | None = None
    for op in _plain_operands(sins):
        if op.kind.name != "Immediate":
            continue
        meaning = op.value_meaning
        if meaning in _SELECTOR_MEANINGS:
            continue
        if meaning == "rotated_immediate":
            # ARM state prints the modified immediate as a signed number;
            # the Thumb encodings are unsigned.
            # ``msr`` prints the immediate unsigned in both states.
            value = op.value if _is_thumb(sins) or name == "MSRi" else sign_extend(op.value, 32)
            immediates.append(Immediate(value))
        elif meaning in ("shift_amount", "rotation"):
            if handler == "shift":
                if op.shift != "rrx":
                    immediates.append(Immediate(op.value))
            elif op.shift != "rrx" and op.value:
                operand_shift = (op.shift, op.value)
        elif meaning in _RECORDED_MEANINGS:
            immediates.append(Immediate(op.value))
            if (
                meaning == "bitfield_lsb"
                and op.value_width
                and not any(o.value_meaning == "bitfield_width" for o in sins.operands)
            ):
                immediates.append(Immediate(op.value_width))
        elif op.has_value:
            continue
        elif name in ("DMB", "DSB", "ISB", "t2DMB", "t2DSB", "t2ISB"):
            # A named barrier option prints as its name, not an immediate.
            if op.imm not in _BARRIER_NAMES:
                immediates.append(Immediate(op.imm))
        elif _IGNORED_IMMEDIATE_RE.search(name) or _NEON_LANE_RE.match(name):
            continue
        else:
            immediates.append(Immediate(op.imm))
    if _NEON_ZERO_COMPARE_RE.match(name):
        immediates.append(Immediate(0))
    if name == "tRSB":
        immediates.append(Immediate(0))
    return immediates, operand_shift


# ---------------------------------------------------------------------------
# The record


def _normalize_flags(reg: RegisterUse) -> RegisterUse:
    """Spell the program status register the model's way: implicit ``flags``.

    LLVM's ``cpsr`` entries become the implicit flags use.
    """
    if reg.family == "flags" and reg.name == "cpsr":
        return replace(reg, name="flags", implicit=True)
    return reg


_STATUS_TRANSFERS = frozenset({"mrs", "msr", "vmrs", "vmsr"})


def _named_status(reg: RegisterUse) -> RegisterUse:
    """A status register the instruction names, as an explicit use."""
    if reg.family == "flags":
        return replace(reg, name="cpsr", implicit=False)
    if reg.family in ("spsr", "fpscr"):
        return replace(reg, name=reg.family, implicit=False)
    return reg


def _family_in(regs: list[RegisterUse], family: str, implicit_only: bool | None = None) -> bool:
    for reg in regs:
        if reg.family != family:
            continue
        if (
            implicit_only is None
            or (implicit_only is True and reg.implicit)
            or (implicit_only is False and not reg.implicit)
        ):
            return True
    return False


def _build(
    sins: Any,
    *,
    spec: Arm32MnemonicSpec,
    base: str,
    sets_flags: bool,
    dtype: str | None,
    it_mask: str | None,
    mnemonic: str,
    operand_text: str,
    mode: str | None,
    cond: str | None,
    in_it_block: bool,
) -> Instruction:
    regs_read, regs_written = map_explicit_registers(sins, lookup_arm32_structured_register)
    implicit_reads, implicit_writes = map_implicit_registers(
        sins, lookup_arm32_structured_register
    )
    # The model spells the program status register ``flags`` and records
    # it implicit, whatever LLVM names it (``cpsr``).
    regs_read = [_normalize_flags(reg) for reg in regs_read]
    regs_written = [_normalize_flags(reg) for reg in regs_written]
    # The fork lists the members of a register list or tuple in its
    # register lists, behind the first one its operands name.
    for access, mapped in ((sins.regs_read, regs_read), (sins.regs_written, regs_written)):
        for item in access:
            if item.implicit or not _is_d_or_q_name(item.reg.asm_name):
                continue
            member = lookup_arm32_structured_register(item.reg.asm_name)
            if member is not None and not any(
                reg.name == member.name and not reg.implicit for reg in mapped
            ):
                mapped.append(member)
    if spec.handler == "vtbl":
        # An aligned pair in the table list comes as one q register.
        regs_read = [
            half
            for reg in regs_read
            for half in (_expand_data_register(reg) if _is_d_or_q(reg) else [reg])
        ]
    if spec.handler in _STATUS_TRANSFERS:
        # These instructions name the status register they move (mrs,
        # msr, vmrs, vmsr); the fork lists it as an implicit access.
        implicit_reads = [_named_status(reg) for reg in implicit_reads]
        implicit_writes = [_named_status(reg) for reg in implicit_writes]
    else:
        implicit_reads = [_normalize_flags(reg) for reg in implicit_reads]
        implicit_writes = [_normalize_flags(reg) for reg in implicit_writes]
    regs_read.extend(implicit_reads)
    regs_written.extend(implicit_writes)
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = map_kind(sins)
    target: int | None = None
    pc_relative_target: int | None = None
    operand_shift: tuple[str, int] | None = None
    pc_value: int | None = None
    handler = spec.handler

    # The it instruction sets ITSTATE alone: no condition and no reads.
    if handler == "it":
        return Instruction(
            address=sins.address,
            size=len(sins.bytes),
            bytes=bytes(sins.bytes),
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch="arm32",
            parsed=True,
            source=STRUCTURED_SOURCE,
            kind=InstructionKind.OTHER,
            extras=ArchExtras(
                condition=None,
                in_it_block=False,
                it_mask=it_mask,
                isa_mode=mode,
            ),
        )

    if handler in ("branch", "call", "blx"):
        if sins.has_branch_target:
            # The model resolves the target the fork reports; the immediate
            # holds the offset from the PC base with the resolved address.
            target = sins.branch_target
            pc_base = _arm32_pc_base(sins.address, mode, align_thumb=handler == "blx")
            if pc_base is None:
                raise NotMapped(f"{mnemonic} has no PC base for mode {mode!r}")
            immediates.append(
                Immediate(value=sign_extend(target - pc_base, 32), resolved_address=target)
            )
            if handler in ("call", "blx"):
                kind = InstructionKind.CALL
            else:
                kind = InstructionKind.COND_BRANCH if cond is not None else InstructionKind.JUMP
        elif handler != "blx":
            raise NotMapped(f"{mnemonic} has no resolved target")
    elif handler == "cbz":
        if not sins.has_branch_target:
            raise NotMapped(f"{mnemonic} has no resolved target")
        target = sins.branch_target
        immediates.append(
            Immediate(value=sign_extend(target - (sins.address + 4), 32), resolved_address=target)
        )
        kind = InstructionKind.COND_BRANCH

    elif handler in ("ldr", "ldrd", "str", "strd", "strex", "prefetch", "tb", "ldc", "stc"):
        mem = _memory(sins, spec=spec, mode=mode)
        if mem.pc_relative_address is not None and handler in ("ldr", "ldrd", "prefetch"):
            pc_relative_target = mem.pc_relative_address
        # The PC base of a literal load reaches the fork through the
        # resolved address, not the register lists; the model records the
        # base read.
        if mem.base is not None and not _family_in(regs_read, mem.base.family):
            regs_read.append(mem.base)
        memory.append(mem)
        if handler in ("ldr", "ldrd") and _loads_into_pc(sins):
            # A load into the program counter branches; the pop form
            # (``ldr pc, [sp], #k``) is the return it performs.
            kind = (
                InstructionKind.RETURN
                if mem.base is not None
                and mem.base.family == "sp"
                and mem.writeback == WritebackMode.POST
                else InstructionKind.INDIRECT_JUMP
            )

    elif handler == "adr" or sins.opcode_name in ("tADR", "t2ADR"):
        literal = next((op for op in sins.operands if op.kind.name == "PcRelative"), None)
        if literal is None or not literal.has_target:
            raise NotMapped("the fork reports no resolved address for adr")
        pc_relative_target = literal.target
        pc_base = _arm32_pc_base(sins.address, mode, align_thumb=True)
        if pc_base is None:
            raise NotMapped(f"{mnemonic} has no PC base for mode {mode!r}")
        immediates.append(
            Immediate(
                value=sign_extend(literal.target - pc_base, 32), resolved_address=literal.target
            )
        )

    elif handler in ("push", "vpush", "pop", "vpop", "ldm", "vldm", "stm", "vstm"):
        mem = _memory(sins, spec=spec, mode=mode)
        if mem.base is not None and handler in _PUSH_MODES:
            # The printer hides the push and pop base behind the register
            # list, so the model records it implicit, like
            # ``REG_SP_IMPLICIT``; ``ldm`` and ``stm`` print their base.
            mem = replace(mem, base=replace(mem.base, implicit=True))
            regs_read = [
                replace(reg, implicit=True) if reg.family == mem.base.family else reg
                for reg in regs_read
            ]
            regs_written = [
                replace(reg, implicit=True) if reg.family == mem.base.family else reg
                for reg in regs_written
            ]
        memory.append(mem)
        list_families = {
            reg.family
            for reg in (
                lookup_arm32_structured_register(op.reg.asm_name)
                for op in sins.operands
                if op.role == "register_list"
            )
            if reg is not None
        }
        if (
            handler in ("push", "vpush")
            and "sp" in list_families
            and not _family_in(regs_read, "sp", implicit_only=False)
        ):
            # ``push {r4, sp, lr}`` stores the stack pointer the list
            # names; the hidden base stays implicit beside it.
            sp_read = lookup_arm32_structured_register("sp")
            if sp_read is not None:
                regs_read.append(sp_read)
        if handler in ("pop", "vpop", "ldm", "vldm") and "pc" in list_families:
            # pop {pc} and ldm sp!, {pc} return; ldm from another base
            # loads a jump target. The register list names pc: the
            # writeback write of an ``ldm pc!`` is not a load into it.
            kind = (
                InstructionKind.RETURN
                if sins.opcode_name.startswith("sys")
                or (mem.base is not None and mem.base.family == "sp")
                else InstructionKind.INDIRECT_JUMP
            )

    elif handler in ("vld_struct", "vst_struct"):
        regs_read, regs_written, mem = _neon_structure(
            sins,
            spec=spec,
            mode=mode,
            reads=regs_read,
            writes=regs_written,
        )
        memory.append(mem)

    elif handler in ("bx", "bxj"):
        if _family_in(regs_read, "lr"):
            kind = InstructionKind.RETURN

    if not memory and handler not in ("branch", "call", "blx", "cbz", "adr"):
        immediates, operand_shift = _model_immediates(sins, spec, base)

    # A data-processing write to PC branches (or, when the form sets
    # flags, returns from an exception: it copies SPSR to CPSR; the
    # fork's Return kind marks the ``mov pc, lr`` form).
    if handler in ("alu", "mov") and _family_in(regs_written, "pc"):
        kind = (
            InstructionKind.RETURN
            if (
                sets_flags
                or (
                    handler == "mov"
                    and _family_in(regs_read, "lr", implicit_only=False)
                    and sins.kind.name == "Return"
                )
            )
            else InstructionKind.INDIRECT_JUMP
        )

    # An ``add``/``sub`` of an immediate to PC is the ADR calculation;
    # the model resolves it from the decoded immediate.
    if (
        handler == "alu"
        and base in ("add", "sub", "addw", "subw")
        and not sets_flags
        and len(immediates) == 1
        and _family_in(regs_read, "pc", implicit_only=False)
    ):
        pc_base = _arm32_pc_base(sins.address, mode, align_thumb=True)
        if pc_base is not None:
            imm = immediates[0].value
            pc_relative_target = pc_base + (imm if base.startswith("add") else -imm)
            pc_value = pc_base

    # An explicit PC source that is not a resolved literal address reads
    # the instruction address + 8 (ARM) or + 4 (Thumb).
    if (
        pc_value is None
        and _family_in(regs_read, "pc", implicit_only=False)
        and not any(m.pc_relative_address is not None for m in memory)
    ):
        pc_value = _arm32_pc_base(sins.address, mode)

    # A guarded call, return, jump or trap may fall through; the
    # data-processing PC writes above demote their kind first.
    conditional = cond is not None and kind in _CONTROL_KINDS

    # Implicit flag reads and writes: the condition reads the flags, and
    # the table names the rest.
    if (spec.reads_flags or cond is not None) and not _family_in(regs_read, "flags"):
        regs_read.append(REG_FLAGS_IMPLICIT)
    if (spec.writes_flags or sets_flags) and not _family_in(regs_written, "flags"):
        regs_written.append(REG_FLAGS_IMPLICIT)
    if handler == "vcmp" and not _family_in(regs_written, "fpscr"):
        regs_written.append(REG_FPSCR_IMPLICIT)

    return Instruction(
        address=sins.address,
        size=len(sins.bytes),
        bytes=bytes(sins.bytes),
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="arm32",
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
        extras=ArchExtras(
            condition=cond,
            in_it_block=in_it_block,
            it_mask=it_mask,
            isa_mode=mode,
            operand_shift=operand_shift,
            pc_value=pc_value,
        ),
    )


def _loads_into_pc(sins: Any) -> bool:
    """True when a load names the program counter as a loaded register.

    The base register of a writeback form is also a def; an
    UNPREDICTABLE writeback to the PC is not a branch.
    """
    base_id = sins.memory[0].base.id if sins.memory else 0
    writeback = sins.memory[0].writeback.name != "None_" if sins.memory else False
    for op in sins.operands:
        if op.kind.name != "Register" or not op.is_def or op.role:
            continue
        if op.reg.asm_name.lower() != "pc":
            continue
        if writeback and op.reg.id == base_id:
            continue
        return True
    return False


# ---------------------------------------------------------------------------
# Memory


def _memory(sins: Any, *, spec: Arm32MnemonicSpec, mode: str | None) -> MemoryAccess:
    """Map the structured memory access onto the model.

    The block transfers (``push``, ``pop``, ``ldm``, ``stm``) arrive as
    one access over the whole block, whose displacement and width the
    fork carries with the writeback and its offset. A register offset
    that subtracts reaches the model as ``offset_subtract``, and a shift on
    the offset lands in ``shift_op``.
    """
    if not sins.memory:
        raise NotMapped(f"the fork reports no memory access for the {spec.handler} form")
    acc = sins.memory[0]
    direction = memory_direction(acc, prefetch=spec.handler == "prefetch")
    base, index = memory_registers(acc, lookup_arm32_structured_register)
    writeback = memory_writeback(acc)
    writeback_offset: int | None = None
    scale = abs(acc.scale)
    offset_subtract = acc.index_subtract
    shift_op: str | None = None
    post_register: RegisterUse | None = None
    extend = (acc.index_extend or "").lower()
    if index is not None and extend:
        if extend == "lsl":
            if acc.index_shift:
                # The shift multiplies the offset register; the fork folds
                # it into the scale for the adding forms only.
                shift_op = "lsl"
                scale = 1 << acc.index_shift
        elif extend == "rrx":
            shift_op = "rrx"
        else:
            shift_op = f"{extend} #{acc.index_shift}"

    if writeback != WritebackMode.NONE:
        reg_op = next(
            (
                o
                for o in sins.operands
                if o.role == "writeback_offset" and o.kind.name == "Register"
            ),
            None,
        )
        if reg_op is not None:
            post_register = lookup_arm32_structured_register(reg_op.reg.asm_name)
            shifted = next((o for o in sins.operands if o.role == "shift" and o.shift), None)
            if shifted is not None and shifted.shift == "rrx":
                shift_op = "rrx"
            elif shifted is not None and shifted.value:
                if shifted.shift == "lsl":
                    scale, shift_op = 1 << shifted.value, "lsl"
                else:
                    shift_op = f"{shifted.shift} #{shifted.value}"
        elif acc.has_writeback_offset:
            writeback_offset = acc.writeback_offset
        elif writeback == WritebackMode.POST:
            raise NotMapped("the fork reports no post-index offset")

    pc_relative_address = acc.address if acc.pc_relative and acc.has_address else None
    width = acc.width_bytes or spec.mem_width
    if direction == MemoryDirection.PREFETCH:
        width = None
    return MemoryAccess(
        base=base,
        index=index,
        offset_register=post_register,
        scale=scale if index is not None or post_register is not None else 1,
        displacement=acc.displacement,
        width=width,
        direction=direction,
        writeback=writeback,
        writeback_offset=writeback_offset,
        pc_relative_address=pc_relative_address,
        shift_op=shift_op,
        offset_subtract=offset_subtract,
        signed=spec.signed,
    )


# ---------------------------------------------------------------------------
# NEON structure loads and stores


def _is_d_or_q_name(name: str) -> bool:
    return name[:1].lower() in ("d", "q") and name[1:].isdigit()


def _is_d_or_q(reg: RegisterUse) -> bool:
    return reg.name[:1] in ("d", "q") and reg.name[1:].isdigit()


def _expand_data_register(reg: RegisterUse) -> list[RegisterUse]:
    """A NEON ``q`` register as the two ``d`` registers its list prints."""
    if reg.name.startswith("q"):
        index = int(reg.name[1:])
        halves = [
            lookup_arm32_structured_register(f"d{2 * index}"),
            lookup_arm32_structured_register(f"d{2 * index + 1}"),
        ]
        return [half for half in halves if half is not None]
    return [reg]


def _neon_structure(
    sins: Any,
    *,
    spec: Arm32MnemonicSpec,
    mode: str | None,
    reads: list[RegisterUse],
    writes: list[RegisterUse],
) -> tuple[list[RegisterUse], list[RegisterUse], MemoryAccess]:
    """The registers and access of a NEON ``vldN``/``vstN`` structure transfer."""
    mem = _memory(sins, spec=spec, mode=mode)
    if not mem.width:
        raise NotMapped("the fork reports no width for the NEON structure access")

    def expand(regs: list[RegisterUse]) -> list[RegisterUse]:
        out: list[RegisterUse] = []
        for reg in regs:
            out.extend(_expand_data_register(reg) if _is_d_or_q(reg) else [reg])
        return out

    reads = expand(reads)
    writes = expand(writes)
    if mem.offset_register is not None and not any(
        r.family == mem.offset_register.family for r in reads
    ):
        reads.append(mem.offset_register)
    if mem.base is not None and mem.writeback != WritebackMode.NONE:
        if not any(r.family == mem.base.family for r in writes):
            writes.append(mem.base)
    return reads, writes, mem
