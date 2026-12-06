"""Build the operand model for x86 (i386 and x86_64) from the structured result.

The structured result carries every register (the explicit ones named by
the operand list), the decomposed memory operands with their width, the
RIP-relative resolved addresses, the stack slots of the push, pop, call,
return and string families, the plain and PC-relative immediates and the
resolved direct branch target. The builder takes all of them from there.
The semantics table in ``x86_tables`` layers the facts the structured
result does not carry (see the table in ``structured.py``): the flag reads
and writes (LLVM's descriptor lists EFLAGS conservatively and the model
takes them from the table), the sign extension of ``movsx``, the
address-unknown bit of a ``bt`` with a register offset, the ``lock`` and
``rep`` prefixes, and the upper zeroing of the ``vzero*`` forms.

A form whose structured result lacks a fact the model needs is not parsed:
a call without its return-address slot, an x87 compare that lists no stack
top, a memory access with no direction or width. The builder never fills
such a hole from the printed text and never rewrites the fork's value.

The builder adds only what the manuals state and the fork cannot: the table
registers of a form the fork lists none for (``syscall``, ``sysenter``), the
``es`` segment of a string destination, the post-increment address of a
stack-based ``pop`` destination, the operand-size width of the x87 state
images, and on i386 the VEX zero-extension (the fork sets ``clears_upper``
on x86_64 only).

Two model rules differ from what the fork's records say:

- ``lea`` computes an address; the model records it under
  ``address_operand`` and leaves ``memory`` empty.
- The stack updates of the push, pop, call and return families are
  recorded as writebacks on their stack slot.
"""

from __future__ import annotations

from dataclasses import replace
from functools import partial
from typing import Any

from blint.lib.memsafe.isa._common import dedup_regs
from blint.lib.memsafe.isa.model import (
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)
from blint.lib.memsafe.isa.structured import (
    DIRECTION_BY_NAME,
    STRUCTURED_SOURCE,
    NotMapped,
    build_or_not_parsed,
    extras_for,
    fork_immediates,
    map_explicit_registers,
    map_implicit_registers,
    map_kind,
    not_parsed,
)
from blint.lib.memsafe.isa.x86_parser import _split_x86_prefixes
from blint.lib.memsafe.isa.x86_tables import (
    X86_LEGACY_SSE_COMPARES,
    X86_REP_PREFIXES,
    X86_RESERVED_IMM8_DETAIL,
    X86_SPECS,
    X86_STRING_ES_BASES,
    X86_TRAP_INT_VECTORS,
    X86_UNMODELLED_LLVM_REGS,
    X86Spec,
    is_x86_64_arch,
    lookup_x86_structured_register,
    make_implicit_x86_reg,
)

# The stack writeback the model records for the stack instructions, keyed
# on the mnemonic: a multiplier on the stack slot the access carries, or
# None where the model leaves the offset unknown (the interrupt-return
# families pop a processor-defined frame).
_STACK_WRITEBACK: dict[str, tuple[WritebackMode, int | None]] = {
    "push": (WritebackMode.PRE, -1),
    "pusha": (WritebackMode.PRE, -1),
    "pushad": (WritebackMode.PRE, -1),
    "pushal": (WritebackMode.PRE, -1),
    "pushaw": (WritebackMode.PRE, -1),
    "pushf": (WritebackMode.PRE, -1),
    "pushfw": (WritebackMode.PRE, -1),
    "pushfd": (WritebackMode.PRE, -1),
    "pushfq": (WritebackMode.PRE, -1),
    "call": (WritebackMode.PRE, -1),
    "pop": (WritebackMode.POST, 1),
    "popa": (WritebackMode.POST, 1),
    "popad": (WritebackMode.POST, 1),
    "popal": (WritebackMode.POST, 1),
    "popaw": (WritebackMode.POST, 1),
    "popf": (WritebackMode.POST, 1),
    "popfw": (WritebackMode.POST, 1),
    "popfd": (WritebackMode.POST, 1),
    "popfq": (WritebackMode.POST, 1),
    "ret": (WritebackMode.POST, 1),
    "retf": (WritebackMode.POST, 1),
    "retfw": (WritebackMode.POST, 1),
    "retfq": (WritebackMode.POST, 1),
    "iret": (WritebackMode.POST, None),
    "iretw": (WritebackMode.POST, None),
    "iretd": (WritebackMode.POST, None),
    "iretq": (WritebackMode.POST, None),
}

_VECTOR_PREFIXES = ("xmm", "ymm", "zmm")
_SEGMENT_FAMILIES = ("cs", "ds", "es", "ss", "fs", "gs")
_STRING_DS_BASES = ("rsi", "esi")

# LLVM's operand type of the condition-code immediate that setcc, cmovcc
# and jcc carry; the mnemonic already names the condition, so the operand
# is no model immediate.
_COND_CODE_OPERAND = 14


def _has_vector_register(sins: Any, arch: str) -> bool:
    """True when an explicit register operand is an SSE, AVX or AVX-512 register."""
    for op in sins.operands:
        if op.kind.name != "Register" or not op.reg.id:
            continue
        reg = lookup_x86_structured_register(op.reg.asm_name, arch)
        if reg is not None and reg.family.startswith(_VECTOR_PREFIXES):
            return True
    return False


def _select_spec(base_mnem: str, sins: Any, arch: str) -> X86Spec | None:
    """Resolve the spec, telling the SSE ``movsd``/``cmpsd`` from the string forms.

    The SSE forms have a vector register operand; the string forms name
    only the pointer registers.
    """
    if base_mnem in ("movsd", "cmpsd"):
        sse = _has_vector_register(sins, arch)
        if base_mnem == "movsd" and not sse:
            return X86Spec(pattern="string_movs", string_width=4, reads_flags=True)
        if base_mnem == "cmpsd" and sse:
            return X86Spec(pattern="rmw_r_r", default_mem_width=8)
    return X86_SPECS.get(base_mnem)


def build_x86(sins: Any, *, arch: str) -> Instruction:
    """Build the model record for one structured x86 instruction."""
    prefixes, base_mnem, operand_text = _split_x86_prefixes(sins.assembly)
    spec = _select_spec(base_mnem, sins, arch) if base_mnem else None
    if spec is None:
        # A standalone prefix record (``lock``) parses as its own model
        # record exactly as on the text path.
        if prefixes and not base_mnem:
            return Instruction(
                address=sins.address,
                size=len(sins.bytes),
                bytes=bytes(sins.bytes),
                mnemonic=" ".join(prefixes),
                operand_text="",
                arch=arch,
                parsed=True,
                source=STRUCTURED_SOURCE,
                kind=InstructionKind.OTHER,
            )
        return not_parsed(
            sins,
            arch=arch,
            mode=None,
            detail=f"unsupported mnemonic: {' '.join((*prefixes, base_mnem)).strip()}",
        )

    def build() -> Instruction:
        return _build(
            sins,
            spec=spec,
            prefixes=prefixes,
            base_mnem=base_mnem,
            operand_text=operand_text,
            arch=arch,
        )

    return build_or_not_parsed(
        sins,
        arch=arch,
        mode=None,
        build=build,
        mnemonic=" ".join((*prefixes, base_mnem)).strip(),
        operand_text=operand_text,
    )


def _register_operands(sins: Any) -> list[Any]:
    return [op for op in sins.operands if op.kind.name == "Register" and op.reg.id]


def _access_direction(acc: Any, spec: X86Spec) -> MemoryDirection:
    """The model direction of one structured access: the fork's, or a refusal.

    The cache-line and prefetch hints carry no direction in the fork and
    are recorded as a prefetch.
    """
    if spec.pattern == "prefetch":
        return MemoryDirection.PREFETCH
    direction = DIRECTION_BY_NAME.get(acc.direction.name)
    if direction is None:
        raise NotMapped("nyxstone reports no access direction")
    return direction


def _access_width(acc: Any, spec: X86Spec) -> int:
    """The fork's access width in bytes; the cache-line hints record one byte."""
    width = acc.width_bytes
    if not width and spec.pattern == "prefetch":
        width = 1
    if not width:
        raise NotMapped("nyxstone reports no access width")
    return width


def _build(
    sins: Any,
    *,
    spec: X86Spec,
    prefixes: list[str],
    base_mnem: str,
    operand_text: str,
    arch: str,
) -> Instruction:
    is_64 = is_x86_64_arch(arch)
    ptr_size = 8 if is_64 else 4
    lookup = partial(lookup_x86_structured_register, arch=arch)
    pattern = spec.pattern
    imms = fork_immediates(sins)
    for op in sins.operands:
        # The branch displacement is recorded with its target, and the
        # condition code of setcc, cmovcc and jcc is no operand value.
        if op.memory_index < 0 and (
            op.kind.name == "PcRelative"
            or (op.kind.name == "Immediate" and op.llvm_operand_type == _COND_CODE_OPERAND)
        ):
            imms.remove(op.imm)

    if base_mnem in X86_LEGACY_SSE_COMPARES and imms and imms[-1] & 0xF8:
        raise NotMapped(X86_RESERVED_IMM8_DETAIL)

    if pattern == "trap_ops":
        # ud0, ud1 and ud2 raise #UD at decode, before they evaluate any
        # operand. The fork lists no register for them, and for the memory
        # form no address registers and no access either (its scale and
        # displacement fields read as plain immediates). The record is a
        # trap with no register, memory or immediate, as on the text path.
        trap_without_operands = True
        regs_read, regs_written, imms = [], [], []
    else:
        trap_without_operands = False
        regs_read, regs_written = map_explicit_registers(
            sins,
            lookup,
            list_drop_ok=lambda name: name.lower() in X86_UNMODELLED_LLVM_REGS,
        )
    # The shared mapping keeps one explicit entry per family, while the fork
    # lists each register the printer names (``shl ecx, cl`` reads ecx and cl,
    # ``cmpxchg cl, dl`` reads cl), so the further names of a family join here.
    for accesses, sink in ((sins.regs_read, regs_read), (sins.regs_written, regs_written)):
        for access in accesses:
            if access.implicit or trap_without_operands:
                continue
            listed = lookup(access.reg.asm_name)
            if listed is not None and not any(
                (r.name, r.width) == (listed.name, listed.width) for r in sink
            ):
                sink.append(listed)
    implicit_reads, implicit_writes = map_implicit_registers(sins, lookup)
    # The flag facts come from the table (``lsl`` clears ZF only), so the
    # fork's flags entries drop.
    table_families = {"flags"}
    fork_count_register = next(
        (reg for reg in implicit_reads if reg.family in ("rcx", "ecx")), None
    )
    regs_read.extend(reg for reg in implicit_reads if reg.family not in table_families)
    regs_written.extend(reg for reg in implicit_writes if reg.family not in table_families)
    clears_upper: dict[str, bool] = {
        access.reg.asm_name.lower(): access.clears_upper for access in sins.regs_written
    }
    if spec.reads_flags:
        regs_read.append(make_implicit_x86_reg("@flags", arch))
    if spec.writes_flags:
        regs_written.append(make_implicit_x86_reg("@flags", arch))

    if pattern in ("push", "pop") and not sins.operands:
        # The encodings with a fixed segment register name it only in the
        # register lists; one the fork leaves out is not recoverable.
        listed = sins.regs_read if pattern == "push" else sins.regs_written
        if not any(not a.implicit and lookup(a.reg.asm_name) is not None for a in listed):
            raise NotMapped(f"nyxstone lists no register for {base_mnem} of a segment register")

    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = map_kind(sins)
    target: int | None = None
    pc_relative_target: int | None = None
    address_operand: MemoryAccess | None = None
    fork_implicit_slots: list[bool] = []
    pcrel_operands = [op for op in sins.operands if op.kind.name == "PcRelative"]
    is_direct_branch = bool(pcrel_operands) and pattern in ("call", "jmp", "cond_branch")

    if is_direct_branch:
        # The immediate operand is the branch displacement and the fork
        # resolves the absolute target of the direct forms.
        if not sins.has_branch_target:
            raise NotMapped(f"{base_mnem} has no resolved target")
        target = sins.branch_target & ((1 << (8 * ptr_size)) - 1)
        immediates.append(Immediate(value=pcrel_operands[0].imm, resolved_address=target))

    if pattern == "lea":
        if not sins.memory:
            raise NotMapped("lea has no address operand")
        address_operand = _memory_access(
            sins, acc=sins.memory[0], arch=arch, direction=MemoryDirection.READ, width=None
        )
        _record_mem_addr_regs(address_operand, regs_read)
        if address_operand.pc_relative_address is not None:
            pc_relative_target = address_operand.pc_relative_address
    elif pattern.startswith("string_"):
        for acc in sins.memory:
            direction = DIRECTION_BY_NAME.get(acc.direction.name)
            if direction is None or not acc.width_bytes:
                raise NotMapped("nyxstone reports no string access direction or width")
            memory.append(
                _memory_access(
                    sins, acc=acc, arch=arch, direction=direction, width=acc.width_bytes
                )
            )
        # The destination operand of the string instructions is always
        # ``es:[rdi]``, an architectural fact; the fork prints the segment
        # but leaves it off the access.
        memory = [
            replace(mem, segment="es")
            if mem.base is not None and mem.base.family in X86_STRING_ES_BASES and not mem.segment
            else mem
            for mem in memory
        ]
        # A segment override applies to the ``[rsi]`` source; the fork
        # lists it as an explicit segment-register operand.
        override = next(
            (reg for reg in regs_read if not reg.implicit and reg.family in _SEGMENT_FAMILIES),
            None,
        )
        if override is not None:
            memory = [
                replace(mem, segment=override.family)
                if mem.base is not None and mem.base.family in _STRING_DS_BASES and not mem.segment
                else mem
                for mem in memory
            ]
        memory.sort(key=lambda mem: 0 if mem.direction == MemoryDirection.WRITE else 1)
        for mem in memory:
            _record_mem_addr_regs(mem, regs_read)
        if any(p in X86_REP_PREFIXES for p in prefixes):
            if fork_count_register is None:
                raise NotMapped("nyxstone lists no count register for the repeated string form")
            memory[:] = [replace(m, count_register=fork_count_register) for m in memory]
    elif pattern in ("no_ops", "nop", "wait"):
        if pattern == "nop":
            # Multi-byte nops carry a memory operand in LLVM's tables
            # that touches nothing; the model records no side effects.
            regs_read = [reg for reg in regs_read if reg.implicit]
            regs_written = [reg for reg in regs_written if reg.implicit]
    elif pattern == "vzero":
        # vzeroupper reads the upper halves and vzeroall zeroes them;
        # LLVM lists the definitions, the model marks them clearing.
        regs_read = []
        regs_written = []
        for i in range(16 if is_64 else 8):
            ymm = make_implicit_x86_reg(f"ymm{i}", arch)
            if base_mnem == "vzeroupper":
                regs_read.append(ymm)
            regs_written.append(replace(ymm, zero_extends=True))
    elif pattern == "load_far":
        # The far-pointer loads read the pointer and the segment word
        # that follows it (``lds edx, [eax]`` reads six bytes), write
        # the destination, and land the segment part in the segment
        # register implicitly.
        dest = next(
            (lookup(op.reg.asm_name) for op in _register_operands(sins) if op.is_def), None
        )
        if dest is None:
            raise NotMapped(f"{base_mnem} has no destination register")
        for acc in sins.memory:
            memory.append(
                _memory_access(
                    sins,
                    acc=acc,
                    arch=arch,
                    direction=MemoryDirection.READ,
                    width=dest.width // 8 + 2,
                )
            )
            _record_mem_addr_regs(memory[-1], regs_read)
            if memory[-1].pc_relative_address is not None:
                pc_relative_target = memory[-1].pc_relative_address
        from blint.lib.memsafe.isa.x86_parser import _FAR_LOAD_SEGMENTS

        regs_written.append(make_implicit_x86_reg(_FAR_LOAD_SEGMENTS[base_mnem], arch))
    elif pattern in ("xstate_save", "xstate_restore"):
        # The XSAVE area's size depends on the requested component mask,
        # so the model records the area's address with no width.
        expected = MemoryDirection.WRITE if pattern == "xstate_save" else MemoryDirection.READ
        for acc in sins.memory:
            if DIRECTION_BY_NAME.get(acc.direction.name) is not expected:
                raise NotMapped(
                    f"nyxstone reports a {acc.direction.name.lower()} access for {base_mnem}"
                )
            memory.append(_memory_access(sins, acc=acc, arch=arch, direction=expected, width=None))
            _record_mem_addr_regs(memory[-1], regs_read)
            if memory[-1].pc_relative_address is not None:
                pc_relative_target = memory[-1].pc_relative_address
    else:
        # The register, memory, stack and indirect branch forms: the
        # fork's accesses carry the operand and the stack slots.
        for acc in sins.memory:
            memory.append(
                _memory_access(
                    sins,
                    acc=acc,
                    arch=arch,
                    direction=_access_direction(acc, spec),
                    width=_access_width(acc, spec),
                )
            )
            fork_implicit_slots.append(bool(acc.implicit))
            _record_mem_addr_regs(memory[-1], regs_read)
            if memory[-1].pc_relative_address is not None:
                pc_relative_target = memory[-1].pc_relative_address

    # The immediates beyond the branch displacement (a return's pop
    # count, enter's two).
    if pattern != "lea":
        for value in imms:
            immediates.append(Immediate(value=value))

    # The stack instructions record their base update as a writeback on
    # the stack slot, the implicit access the fork lists. A form whose
    # structured result lists no slot (a call through a stack-based
    # operand) is not parsed.
    wb = _STACK_WRITEBACK.get(base_mnem)
    if wb and not any(fork_implicit_slots):
        raise NotMapped("nyxstone lists no stack slot")
    if wb:
        mode, factor = wb
        for pos, mem in enumerate(memory):
            if (
                mem.base is None
                or not fork_implicit_slots[pos]
                or mem.base.family not in ("rsp", "esp")
            ):
                continue
            slot = mem.width or ptr_size
            offset = None if factor is None else factor * slot
            if base_mnem in ("ret", "retf", "retfw", "retfq") and imms:
                offset = (offset or 0) + imms[-1]
            memory[pos] = replace(
                mem,
                writeback=mode,
                writeback_offset=offset,
                base=replace(mem.base, implicit=True),
            )
            break
        if len(memory) > 1:
            stack_first = base_mnem in ("pop", "popa", "popf", "popfw", "popfd", "popfq")

            def _slot_pos(mem: MemoryAccess) -> int:
                is_slot = (
                    mem.base is not None
                    and mem.base.implicit
                    and mem.base.family in ("rsp", "esp")
                )
                return 0 if is_slot else (1 if stack_first else -1)

            memory.sort(key=_slot_pos)

    # A pop destination addressed through the stack pointer is computed after
    # the pop has incremented it, so its displacement counts from the new top.
    if base_mnem == "pop":
        memory = [
            replace(mem, displacement=mem.displacement + (mem.width or ptr_size))
            if mem.direction == MemoryDirection.WRITE
            and mem.base is not None
            and mem.base.family in ("rsp", "esp")
            else mem
            for mem in memory
        ]

    # ``enter`` pushes the frame pointer, sets it to the new stack top
    # and lowers the stack pointer by the allocation size; a non-zero
    # nesting level also copies outer frame pointers from the old frame.
    if pattern == "enter" and memory and len(imms) >= 2:
        alloc = imms[0] & 0xFFFF
        level = imms[1] & 0x1F
        sp = make_implicit_x86_reg("@sp", arch)
        bp = make_implicit_x86_reg("@bp", arch)
        regs_read.extend((sp, bp))
        regs_written.extend((sp, bp))
        memory = [
            replace(
                memory[0],
                base=sp,
                displacement=-ptr_size,
                width=ptr_size,
                direction=MemoryDirection.WRITE,
                writeback=WritebackMode.PRE,
                writeback_offset=-(ptr_size + alloc) if level == 0 else None,
            )
        ]
        if level > 1:
            memory.append(
                MemoryAccess(
                    base=bp,
                    displacement=-(level - 1) * ptr_size,
                    width=(level - 1) * ptr_size,
                    direction=MemoryDirection.READ,
                )
            )
        if level > 0:
            memory.append(
                MemoryAccess(
                    base=sp,
                    displacement=-(level + 1) * ptr_size,
                    width=level * ptr_size,
                    direction=MemoryDirection.WRITE,
                )
            )

    # A register bit offset of the bit test family reaches past the base.
    if (
        base_mnem in ("bt", "bts", "btr", "btc")
        and memory
        and any(op.memory_index < 0 for op in _register_operands(sins))
    ):
        memory[0] = replace(memory[0], address_unknown=True)

    # movsx and movsxd sign-extend what they read into the destination.
    if base_mnem in ("movsx", "movsxd"):
        memory[:] = [
            replace(m, signed=True) if m.direction == MemoryDirection.READ else m for m in memory
        ]

    # The ``eiz``/``riz`` placeholders of a SIB byte are no registers.
    regs_read = [reg for reg in regs_read if reg.name not in ("eiz", "riz")]

    # The table's fixed registers that the fork lists nowhere (the
    # far-load segment).
    for roles, sink in ((spec.implicit_reads, regs_read), (spec.implicit_writes, regs_written)):
        for role in roles:
            reg = make_implicit_x86_reg(role, arch)
            if not any(r.family == reg.family for r in sink):
                sink.append(reg)

    if pattern in ("cmpxchg", "rmw_1", "rmw_2"):
        # The model reads the destination of a read-modify-write form
        # (cmpxchg compares it, arpl adjusts it); the fork lists a
        # register destination of these as a definition only.
        for op in _register_operands(sins):
            if op.is_def and op.memory_index < 0 and not op.is_use:
                reg = lookup(op.reg.asm_name)
                if reg is not None and not any(r.family == reg.family for r in regs_read):
                    raise NotMapped(f"nyxstone lists no read of the {base_mnem} destination")

    # An x87 store or conditional move changes a stack entry; a result
    # that lists none leaves the model without the write.
    if (
        pattern in ("write_only", "rmw_2")
        and base_mnem.startswith("f")
        and any(
            (reg := lookup(op.reg.asm_name)) is not None and reg.family.startswith("st")
            for op in _register_operands(sins)
        )
    ):
        if not any(r.family.startswith("st") for r in regs_written):
            raise NotMapped("nyxstone lists no definition of the x87 destination")

    # The x87 compares and the one-operand arithmetic forms work on the
    # stack top; a structured result that lists none leaves the model
    # without its operand.
    if pattern == "fpu_cmp" and not any(reg.family == "st0" for reg in regs_read):
        raise NotMapped("nyxstone lists no stack-top read for the x87 compare")

    # ``int n`` is a trap for the breakpoint and fastfail vectors and a
    # system call otherwise; the vector is the immediate.
    if pattern == "int" and imms and (imms[0] & 0xFF) in X86_TRAP_INT_VECTORS:
        kind = InstructionKind.TRAP

    # With identical source registers the result does not depend on their
    # value (``xor eax, eax``), so the instruction reads nothing.
    if spec.zero_idiom:
        uses = [op for op in _register_operands(sins) if op.is_use and op.memory_index < 0]
        if len(uses) >= 2 and uses[-1].reg.id == uses[-2].reg.id:
            reg = lookup(uses[-1].reg.asm_name)
            if reg is not None:
                regs_read = [r for r in regs_read if r.family != reg.family]

    # Writes that clear the rest of the register: the fork's
    # ``clears_upper`` first, then the table's rule for the 32-bit
    # general-purpose writes (64-bit mode) and the VEX vector writes.
    regs_written = tuple(
        _mark_zero_extending(reg, clears_upper.get(reg.name, False), base_mnem, is_64)
        for reg in regs_written
    )

    return Instruction(
        address=sins.address,
        size=len(sins.bytes),
        bytes=bytes(sins.bytes),
        mnemonic=" ".join((*prefixes, base_mnem)).strip(),
        operand_text=operand_text,
        arch=arch,
        parsed=True,
        source=STRUCTURED_SOURCE,
        kind=kind,
        regs_read=dedup_regs(regs_read),
        regs_written=dedup_regs(list(regs_written)),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
        conditional=base_mnem == "into",
        address_operand=address_operand,
        extras=extras_for(sins, locked="lock" in prefixes),
    )


def _memory_access(
    sins: Any,
    *,
    acc: Any,
    arch: str,
    direction: MemoryDirection,
    width: int | None,
) -> MemoryAccess:
    """Map one structured memory access onto the model."""
    base: RegisterUse | None = None
    index: RegisterUse | None = None
    segment = acc.segment.asm_name.lower() if acc.segment.id else None
    if acc.base.id:
        base = lookup_x86_structured_register(acc.base.asm_name, arch)
    scale = acc.scale
    if acc.index.id and acc.index.asm_name.lower() not in ("eiz", "riz"):
        index = lookup_x86_structured_register(acc.index.asm_name, arch)
    if index is None:
        # No index, no scale: the SIB placeholder for "no index register"
        # leaves the scale of the empty slot on the access.
        scale = 1
    # The resolved address of a rip-relative access is the instruction
    # address plus its size plus the signed displacement (the fork
    # resolves it modulo 64 bits and leaves the segmented forms
    # unresolved).
    pc_relative_address = None
    if acc.pc_relative:
        if base is not None and base.family == "rip":
            pc_relative_address = sins.address + len(sins.bytes) + acc.displacement
        elif acc.has_address:
            pc_relative_address = acc.address
    # An address register the printer does not name is listed implicit.
    listed_explicit = {a.reg.id for a in sins.regs_read if not a.implicit}
    if base is not None and acc.base.id not in listed_explicit:
        base = replace(base, implicit=True)
    if index is not None and acc.index.id not in listed_explicit:
        index = replace(index, implicit=True)
    return MemoryAccess(
        base=base,
        index=index,
        scale=scale,
        displacement=acc.displacement,
        width=width,
        direction=direction,
        segment=segment,
        pc_relative_address=pc_relative_address,
    )


def _record_mem_addr_regs(mem: MemoryAccess, regs_read: list[RegisterUse]) -> None:
    """Add the address registers of an access to the read set."""
    if mem.base is not None and not any(r.family == mem.base.family for r in regs_read):
        regs_read.append(mem.base)
    if mem.index is not None and not any(r.family == mem.index.family for r in regs_read):
        regs_read.append(mem.index)


def _mark_zero_extending(
    reg: RegisterUse, clears_upper: bool, base_mnem: str, is_64: bool
) -> RegisterUse:
    """Set ``zero_extends`` on writes that clear the rest of the register.

    In 64-bit mode the fork's ``clears_upper`` decides, for the 32-bit
    general-purpose writes and the VEX vector writes alike. The fork never
    sets it on i386, where the 32-bit general-purpose registers have no
    upper half but a VEX or EVEX write to xmm or ymm still clears the
    register's upper lanes (SDM vol. 1, 14.8), so the VEX rule applies
    there.
    """
    if is_64:
        return replace(reg, zero_extends=True) if clears_upper else reg
    vex = base_mnem.startswith("v") and base_mnem not in ("vzeroupper", "vzeroall")
    if vex and reg.family.startswith("xmm") and reg.width in (128, 256):
        return replace(reg, zero_extends=True)
    return reg
