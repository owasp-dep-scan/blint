"""Instruction semantics for the memory-safety engine, x86-64 and AArch64.

Every transfer function reads the operand model in
``blint.lib.memsafe.isa.model``: the registers read and written with
their widths and zero-extension marks, the decomposed memory operands
with base, index, scale, displacement, access width, direction and
writeback, the immediates with their resolved addresses, the operand
shift or extend, the resolved branch targets, and the address operand
of ``lea``. Mnemonic text is read only to pick a handler and the
operation it performs, never to recover an operand the model carries.
The flag register is the model's status register, the one with width
zero.

Anything the engine does not model here falls back to the same
conservative step: every register the instruction writes goes unknown,
respecting the architecture's partial-write rules, and every memory
operand it writes is applied through the aliasing rules with an unknown
value. A repeated access, or one whose width the model does not know,
empties every slot its region may reach from the base. The step reports
it, so the driver can count unmodelled instructions per function.

A pointer value is a region plus an offset. Addresses compute from the
model's base, index, scale and displacement; the stack pointer lives in
the state as its frame offset. A parameter register holds an unknown
value that names its parameter: a 64-bit copy of it addresses that
parameter's object at the copy's offset once constant arithmetic has
been applied, and integer-shaped values with no parameter behind them
stay in the unknown region.

Every register write goes through ``_write_family``, which applies the
architecture's extension rule and keeps the stack pointer in the
state's frame offset.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from blint.lib.abi import CallingConvention
from blint.lib.memsafe import domain
from blint.lib.memsafe.frames import FrameLayout
from blint.lib.memsafe.isa.model import (
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)
from blint.lib.memsafe.state import (
    PTR_WIDTH,
    AbstractState,
    CompareFacts,
    Location,
    Pointer,
    Region,
    RegionKind,
    StateValue,
    _canonical_offset,
    _overlaps,
)

if TYPE_CHECKING:
    from blint.lib.memsafe.effects import SummaryProvider

X86_SP = "rsp"
AARCH64_SP = "sp"

# The AArch64 zero register reads as zero and drops writes.
AARCH64_ZERO = "xzr"

# The x86-64 register a variable shift counts by.
X86_COUNT_REGISTER = "rcx"

# The AArch64 extension aliases: whether they sign-extend, and the
# source bits they read.
AARCH64_EXTENDS = {
    "sxtb": (True, 8),
    "sxth": (True, 16),
    "sxtw": (True, 32),
    "uxtb": (False, 8),
    "uxth": (False, 16),
    "uxtw": (False, 32),
}

# The AArch64 extend operators of an extended-register operand.
AARCH64_OPERAND_EXTENDS = {
    "uxtb": (False, 8),
    "uxth": (False, 16),
    "uxtw": (False, 32),
    "uxtx": (False, 64),
    "sxtb": (True, 8),
    "sxth": (True, 16),
    "sxtw": (True, 32),
    "sxtx": (True, 64),
}

# How the flag-setting forms relate their operands. A plain compare
# subtracts, so every condition narrows; a flag-setting add narrows
# only the ordered conditions, because its equality means the sum is
# zero; a flag-setting and narrows nothing this engine can state.
COMPARE_SUBTRACT = "sub"
COMPARE_ADD = "add"
COMPARE_AND = "and"

WRITES = (MemoryDirection.WRITE, MemoryDirection.READ_WRITE)
READS = (MemoryDirection.READ, MemoryDirection.READ_WRITE)


@dataclass
class TransferContext:
    """Per-function facts the transfer functions read."""

    arch: str
    convention: CallingConvention
    # The pristine value of each integer parameter by position, so a
    # copy of one can still name the object it points into.
    parameters: dict[int, domain.Value] = field(default_factory=dict)
    # Set by the driver while it walks the entry block, where a store
    # of an untouched argument register records a spill slot.
    in_entry_block: bool = False
    # The function's recovered frame layout, shared by every state of
    # the analysis; the escape rules read its objects.
    frame: FrameLayout | None = None
    # Where a call's summary comes from, when a summary layer is in
    # use. None, the engine's own default, gives every call the
    # conservative effect.
    summary_provider: SummaryProvider | None = None
    # The import each call lands on, by call address, from the binary's
    # own import tables; what a summary provider keys an API summary on.
    import_names: dict[int, str] = field(default_factory=dict)
    # The supplying library of each import, from the same tables, which
    # separates the DLL families on PE.
    import_libraries: dict[int, str] = field(default_factory=dict)

    @property
    def sp_family(self) -> str:
        return X86_SP if self.arch == "x86_64" else AARCH64_SP


@dataclass
class StepOutcome:
    """What one step did beyond mutating the state."""

    unmodelled: str | None = None


Handler = Callable[[AbstractState, Instruction, TransferContext, StepOutcome], bool]


def parameter_value(position: int) -> domain.Value:
    """The pristine value of integer parameter ``position``."""
    return domain.parameter(PTR_WIDTH, position)


def entry_state(ctx: TransferContext) -> AbstractState:
    """The state at function entry: one unknown per integer parameter."""
    state = AbstractState(frame=ctx.frame)
    for position, family in enumerate(ctx.convention.integer_argument_registers):
        value = parameter_value(position)
        state.write_register(family, value)
        ctx.parameters[position] = value
    return state


def step(state: AbstractState, ins: Instruction, ctx: TransferContext) -> StepOutcome:
    """Apply one instruction to the state."""
    if not ins.parsed:
        _fallback(state, ins, ctx)
        return StepOutcome(unmodelled=f"{ins.mnemonic} not parsed".strip())
    handler = (
        _X86_HANDLERS.get(ins.mnemonic)
        if ctx.arch == "x86_64"
        else _AARCH64_HANDLERS.get(ins.mnemonic)
    )
    outcome = StepOutcome()
    flags_before = state.flags
    # The memory an instruction writes resolves against the state it
    # starts from: a push or a pre-indexed store moves its base after
    # the access.
    frame_writes = _frame_writes(state, ins, ctx)
    if handler is not None and handler(state, ins, ctx, outcome):
        _refresh_flags(state, ins, flags_before, frame_writes)
        return outcome
    _fallback(state, ins, ctx)
    outcome.unmodelled = ins.mnemonic
    return outcome


# -- operands ----------------------------------------------------------------


def _is_flags(reg: RegisterUse) -> bool:
    """The model's status register, the one use with width zero."""
    return reg.width == 0


def _writes_flags(ins: Instruction) -> bool:
    return any(_is_flags(r) for r in ins.regs_written)


def _non_flag_reads(ins: Instruction) -> list[RegisterUse]:
    """The register reads in operand order, flags apart.

    The explicit operands keep their printed order; the implicit reads
    (stack slots, the link register) sit behind them.
    """
    explicit = [r for r in ins.regs_read if not r.implicit and not _is_flags(r)]
    implicit = [r for r in ins.regs_read if r.implicit and not _is_flags(r)]
    return explicit + implicit


def _address_families(ins: Instruction) -> set[str]:
    """The families a memory operand reads to form its address."""
    families = set()
    for mem in ins.memory:
        if mem.base is not None:
            families.add(mem.base.family)
        if mem.index is not None:
            families.add(mem.index.family)
        if mem.offset_register is not None:
            families.add(mem.offset_register.family)
    return families


def _data_reads(ins: Instruction) -> list[RegisterUse]:
    """The register reads that are data operands, not address parts."""
    address = _address_families(ins)
    return [r for r in _non_flag_reads(ins) if r.family not in address]


def _writeback_bases(ins: Instruction) -> set[str]:
    return {
        mem.base.family
        for mem in ins.memory
        if mem.base is not None and mem.writeback is not WritebackMode.NONE
    }


def _destinations(ins: Instruction) -> list[RegisterUse]:
    """The registers an instruction writes as its result.

    Flags apart, and apart from a base register an indexed access
    writes back: the model lists that base first, before the loaded
    destinations.
    """
    bases = _writeback_bases(ins)
    return [r for r in ins.regs_written if not _is_flags(r) and r.family not in bases]


def _other_read(ins: Instruction, dest: RegisterUse) -> RegisterUse | None:
    """The register operand beside the destination of a two-operand form.

    The destination is read too; the other operand is the first read
    that is a different register, by name, so ``sub al, ah`` reads ah.
    ``add rax, rax`` reads the destination twice.
    """
    reads = _data_reads(ins)
    other = next((r for r in reads if r.name != dest.name), None)
    if other is not None:
        return other
    return next((r for r in reads if r.name == dest.name), None)


def _memory_writes(ins: Instruction) -> list[MemoryAccess]:
    return [mem for mem in ins.memory if mem.direction in WRITES and not mem.tag_only]


def _memory_reads(ins: Instruction) -> list[MemoryAccess]:
    return [mem for mem in ins.memory if mem.direction in READS]


def _is_sp(family: str, ctx: TransferContext) -> bool:
    return family == ctx.sp_family


def _sp_pointer(state: AbstractState) -> Pointer:
    """The stack pointer as a pointer into the frame."""
    return Pointer(Region(RegionKind.FRAME), state.sp_frame_offset)


def _read_value(state: AbstractState, reg: RegisterUse, ctx: TransferContext) -> domain.Value:
    """The integer reading of one register operand."""
    if _is_sp(reg.family, ctx):
        return state.sp_frame_offset if reg.width == PTR_WIDTH else domain.unknown(reg.width)
    if reg.family == AARCH64_ZERO and ctx.arch != "x86_64":
        return domain.constant(0, reg.width)
    return state.register_reading(reg.family, reg.width, reg.high_byte)


def _read_content(state: AbstractState, reg: RegisterUse, ctx: TransferContext) -> StateValue:
    """What a register operand holds: a pointer survives only whole.

    A full-width read of the stack pointer is the frame pointer it
    names; a full-width read of any other register is its cell. A
    narrower read is the integer its bits hold.
    """
    if reg.width != PTR_WIDTH:
        _escape_frame_pointer(state, state.registers.get(reg.family))
        return _read_value(state, reg, ctx)
    if _is_sp(reg.family, ctx):
        return _sp_pointer(state)
    if reg.family == AARCH64_ZERO and ctx.arch != "x86_64":
        return domain.constant(0, PTR_WIDTH)
    content = state.registers.get(reg.family)
    if content is None:
        return domain.unknown(PTR_WIDTH)
    if isinstance(content, domain.Value) and content.width != PTR_WIDTH:
        return _read_value(state, reg, ctx)
    return content


def _escape_frame_pointer(state: AbstractState, content: StateValue | None) -> None:
    """A frame pointer the engine stops following escapes at an unknown offset.

    Read narrower than a pointer, combined into an integer, or moved
    into a vector register, the address is still in the machine but no
    longer in the state, so any later callee may reach any frame object.
    """
    if isinstance(content, Pointer) and content.region.kind is RegionKind.FRAME:
        state.escape_unknown()


def _data_value(state: AbstractState, reg: RegisterUse, ctx: TransferContext) -> domain.Value:
    """The integer reading of a register operand an instruction computes with."""
    if not _is_sp(reg.family, ctx):
        _escape_frame_pointer(state, state.registers.get(reg.family))
    return _read_value(state, reg, ctx)


def _write_family(
    state: AbstractState,
    reg: RegisterUse,
    content: StateValue,
    ctx: TransferContext,
) -> None:
    """One register-family write with the architecture's extension rule.

    A write that clears the upper family lifts the content to the full
    width; the x86 8-bit and 16-bit writes that do not clear it merge
    into what the family held. A pointer is written only whole: a
    narrower write of one is unknown. The stack pointer keeps its frame
    offset in the state, and the zero register drops the write.
    """
    family = reg.family
    if reg.family == AARCH64_ZERO and ctx.arch != "x86_64":
        return
    if _is_sp(family, ctx):
        if isinstance(content, Pointer) and content.region.kind is RegionKind.FRAME and reg.width == PTR_WIDTH:
            state.sp_frame_offset = content.offset
        else:
            # An integer in the stack pointer is no frame offset the
            # engine can name.
            state.sp_frame_offset = domain.unknown(PTR_WIDTH)
        state.registers.pop(family, None)
        return
    if reg.width > PTR_WIDTH:
        # A vector register holds nothing the engine reads as an
        # integer; its cell stays at the pointer width every join and
        # call clobber uses.
        _escape_frame_pointer(state, content)
        state.write_register(family, domain.unknown(PTR_WIDTH))
        return
    if reg.width == PTR_WIDTH:
        if isinstance(content, domain.Value):
            content = _at_width(content, PTR_WIDTH)
        state.write_register(family, content)
        return
    if not isinstance(content, domain.Value):
        _escape_frame_pointer(state, content)
        content = domain.unknown(reg.width)
    piece = _at_width(content, reg.width)
    if reg.zero_extends:
        state.write_register(family, _extended(piece, PTR_WIDTH, signed=False))
        return
    low_bit = 8 if reg.high_byte else 0
    state.merge_partial_write(family, piece, low_bit, reg.width, PTR_WIDTH)


def _extended(content: domain.Value, width: int, signed: bool) -> domain.Value:
    """A narrower value read at a wider width.

    An unknown taken from a parameter becomes the whole range of its
    own width: it still derives from the parameter, but it is no longer
    the parameter's full value, so it can never pass for the pristine
    parameter a base register promotes to that parameter's object.
    """
    if content.is_unknown and content.param_source is not None:
        flags = {
            "from_param": content.from_param,
            "from_input": content.from_input,
            "param_source": content.param_source,
        }
        if signed:
            half = 1 << (content.width - 1)
            return domain.interval(-half, half - 1, width, signed=True, **flags)
        return domain.interval(0, domain.unsigned_max(content.width), width, **flags)
    return domain.sign_extend(content, width) if signed else domain.zero_extend(content, width)


def _at_width(content: domain.Value, width: int) -> domain.Value:
    """The content at another width: the low bits narrower, zeros wider."""
    if content.width == width:
        return content
    if content.width > width:
        return domain.truncate(content, width)
    return _extended(content, width, signed=False)


def _fit(content: domain.Value, bits: int, signed: bool) -> domain.Value:
    """The content at another width, extended in the sense named."""
    if content.width == bits:
        return content
    if content.width > bits:
        return domain.truncate(content, bits)
    return _extended(content, bits, signed)


def _extend_from(value: domain.Value, bits: int, signed: bool, width: int) -> domain.Value:
    """The low ``bits`` of a value, extended to ``width``."""
    low = _fit(value, bits, signed) if value.width >= bits else _fit(value, bits, False)
    return _fit(low, width, signed)


# -- addresses ---------------------------------------------------------------


def promote_base(state: AbstractState, family: str, ctx: TransferContext) -> Pointer:
    """The pointer a base register names, promoting parameter values.

    The pristine value of a parameter addresses that parameter's object
    at offset zero, and a constant names a data object at its address.
    Any other integer-shaped value has no pointer reading the engine
    can trust, so it lands in the unknown region, whose aliasing rules
    are the conservative ones.
    """
    if _is_sp(family, ctx):
        return _sp_pointer(state)
    content = state.registers.get(family)
    if isinstance(content, Pointer):
        return content
    if isinstance(content, domain.Value):
        if content.param_source is not None:
            pristine = ctx.parameters.get(content.param_source)
            if pristine is not None and content == pristine:
                return Pointer(
                    Region(RegionKind.PARAM, content.param_source),
                    domain.constant(0, PTR_WIDTH),
                )
        address = content.as_constant()
        if address is not None:
            return Pointer(Region(RegionKind.DATA, address), domain.constant(0, PTR_WIDTH))
    return Pointer(Region(RegionKind.UNKNOWN), domain.unknown(PTR_WIDTH))


def _unknown_pointer() -> Pointer:
    return Pointer(Region(RegionKind.UNKNOWN), domain.unknown(PTR_WIDTH))


def _index_value(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> domain.Value:
    """The scaled index of a memory operand, at the pointer width.

    A 32-bit AArch64 index extends in the sense its extend operator
    names before it scales; any other narrow index is unknown.
    """
    index = _read_value(state, mem.index, ctx)
    if index.width != PTR_WIDTH:
        extend = AARCH64_OPERAND_EXTENDS.get(mem.shift_op or "")
        if extend is None:
            return domain.unknown(PTR_WIDTH)
        index = _extend_from(index, min(extend[1], index.width), extend[0], PTR_WIDTH)
    if mem.scale != 1:
        index = domain.mul(index, domain.constant(mem.scale, PTR_WIDTH))
    return index


def _address(state: AbstractState, mem: MemoryAccess, ctx: TransferContext, *, as_integer: bool) -> StateValue:
    """The value an address expression computes.

    With ``as_integer`` (``lea``), a base and index that hold no
    pointer compute an integer; otherwise the base names the region the
    way ``promote_base`` does. An index register that holds the pointer
    lends its region when the base holds an integer; two pointers, or
    a scaled pointer, address nothing the engine can name.
    """
    if mem.pc_relative_address is not None:
        return Pointer(Region(RegionKind.DATA, mem.pc_relative_address), domain.constant(0, PTR_WIDTH))
    if mem.address_unknown or mem.segment in ("fs", "gs"):
        # A thread-local access addresses the segment's base, which the
        # engine does not know.
        return _unknown_pointer()
    base: StateValue | None = None
    if mem.base is not None:
        base = _read_content(state, mem.base, ctx) if mem.base.width == PTR_WIDTH else domain.unknown(PTR_WIDTH)
    index_content = (
        state.registers.get(mem.index.family) if mem.index is not None and not _is_sp(mem.index.family, ctx) else None
    )
    displacement = domain.constant(mem.displacement, PTR_WIDTH)
    if isinstance(index_content, Pointer) and mem.index.width == PTR_WIDTH:
        if isinstance(base, Pointer) or mem.scale != 1 or mem.offset_subtract:
            return _unknown_pointer()
        offset = index_content.offset
        if base is not None:
            offset = domain.add(offset, base)
        return Pointer(index_content.region, domain.add(offset, displacement))
    index = _index_value(state, mem, ctx) if mem.index is not None else None
    if isinstance(base, Pointer):
        pointer = base
    elif as_integer and not (mem.base is not None and _is_pristine_parameter(base, ctx)):
        total = base if base is not None else domain.constant(0, PTR_WIDTH)
        if index is not None:
            total = domain.add(total, index)
        return domain.add(total, displacement)
    elif mem.base is not None:
        if mem.base.width != PTR_WIDTH:
            return _unknown_pointer()
        pointer = promote_base(state, mem.base.family, ctx)
    else:
        # An absolute operand names the data object at its displacement.
        pointer = Pointer(Region(RegionKind.DATA, mem.displacement), domain.constant(0, PTR_WIDTH))
        displacement = domain.constant(0, PTR_WIDTH)
    offset = pointer.offset
    if index is not None:
        offset = domain.sub(offset, index) if mem.offset_subtract else domain.add(offset, index)
    return Pointer(pointer.region, domain.add(offset, displacement))


def _is_pristine_parameter(value: StateValue | None, ctx: TransferContext) -> bool:
    if not isinstance(value, domain.Value) or value.param_source is None:
        return False
    return ctx.parameters.get(value.param_source) == value


def _resolve_address(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> Pointer:
    """The address one memory operand reaches."""
    address = _address(state, mem, ctx, as_integer=False)
    assert isinstance(address, Pointer)
    return address


def _whole_extent(mem: MemoryAccess) -> bool:
    """Whether an access covers more than its one ``width``-byte cell."""
    return mem.count_register is not None or mem.width is None


def _load_content(state: AbstractState, mem: MemoryAccess, ctx: TransferContext, width: int | None = None) -> StateValue:
    """What a load reads: the slot's value or pointer, else unknown.

    A pointer comes back only from a full-width read.
    """
    size = width or mem.width or 8
    pointer = _resolve_address(state, mem, ctx)
    loaded = state.load_through(pointer, size)
    if isinstance(loaded, Pointer) and size * 8 == PTR_WIDTH:
        return loaded
    if state.frame_pointers_read(pointer, None if _whole_extent(mem) else size):
        # Part of a frame pointer, or one the read cannot return whole.
        state.escape_unknown()
    if isinstance(loaded, Pointer):
        return domain.unknown(size * 8)
    return _fit(loaded, size * 8, mem.signed)


def _store_through(state: AbstractState, pointer: Pointer, size: int, content: StateValue) -> None:
    """A store of one value or pointer at ``size`` bytes.

    The slot keeps the width its key names: a value is fitted to it,
    and a pointer stored narrower than the pointer width is unknown.
    """
    if isinstance(content, domain.Value):
        content = _fit(content, size * 8, False)
    elif size * 8 != PTR_WIDTH:
        _escape_frame_pointer(state, content)
        content = domain.unknown(size * 8)
    state.store_through(pointer, size, content)


def _note_spill(
    state: AbstractState,
    pointer: Pointer,
    size: int,
    source: RegisterUse,
    ctx: TransferContext,
) -> None:
    """Record a parameter's spill slot.

    The entry block's store of an argument register that still holds
    its entry value puts the parameter in its own frame object.
    """
    if not ctx.in_entry_block or pointer.region.kind is not RegionKind.FRAME:
        return
    offset = pointer.offset.as_constant()
    if offset is None:
        return
    arguments = ctx.convention.integer_argument_registers
    if source.family not in arguments:
        return
    pristine = ctx.parameters.get(arguments.index(source.family))
    content = state.registers.get(source.family)
    if (
        pristine is not None
        and isinstance(content, domain.Value)
        and content == pristine
        and content.param_source == pristine.param_source
    ):
        state.record_spill(offset, size)


def _store_content(state: AbstractState, mem: MemoryAccess, content: StateValue, ctx: TransferContext) -> None:
    """A store through one memory operand.

    A repeated store, or one of unknown width, empties what its region
    may reach instead of writing one slot.
    """
    pointer = _resolve_address(state, mem, ctx)
    if _whole_extent(mem):
        state.store_through(Pointer(pointer.region, domain.unknown(PTR_WIDTH)), mem.width or 1, domain.unknown(8))
        return
    _store_through(state, pointer, mem.width, content)


def _apply_writebacks(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> None:
    """Pre- and post-index base updates, the indexed forms.

    The x86 stack instructions record their update the same way; their
    base is the stack pointer, so the update lands in the frame offset.
    """
    if mem.writeback is WritebackMode.NONE or mem.base is None:
        return
    if mem.writeback_offset is not None:
        delta = domain.constant(mem.writeback_offset, PTR_WIDTH)
    elif mem.offset_register is not None:
        delta = _fit(_read_value(state, mem.offset_register, ctx), PTR_WIDTH, False)
    else:
        delta = domain.unknown(PTR_WIDTH)
    if mem.offset_subtract:
        negated = domain.negate(delta)
        delta = negated if negated is not None else domain.unknown(PTR_WIDTH)
    base = _read_content(state, mem.base, ctx)
    _write_family(state, mem.base, _combine(base, delta, subtract=False), ctx)


# -- the conservative step ---------------------------------------------------


def step_conservatively(state: AbstractState, ins: Instruction, ctx: TransferContext) -> None:
    """Apply the conservative step to one instruction, whatever it is."""
    _fallback(state, ins, ctx)



def _fallback(state: AbstractState, ins: Instruction, ctx: TransferContext) -> None:
    """The conservative step: writes go unknown, stores go through aliasing.

    The architecture's extension rules still hold, so an unmodelled
    32-bit write still clears the upper half, and an unmodelled store
    still empties exactly what it may change. A frame pointer the
    instruction reads as data, from a register or from the frame, goes
    where the engine cannot follow it, so it escapes.
    """
    address = _address_families(ins)
    for reg in _non_flag_reads(ins):
        if reg.family not in address and not _is_sp(reg.family, ctx):
            _escape_frame_pointer(state, state.registers.get(reg.family))
    for mem in _memory_reads(ins):
        pointer = _resolve_address(state, mem, ctx)
        if state.frame_pointers_read(pointer, None if _whole_extent(mem) else mem.width):
            state.escape_unknown()
    for mem in _memory_writes(ins):
        _store_content(state, mem, domain.unknown((mem.width or 8) * 8), ctx)
    for mem in ins.memory:
        _apply_writebacks(state, mem, ctx)
    bases = _writeback_bases(ins)
    for reg in ins.regs_written:
        if not _is_flags(reg) and reg.family not in bases:
            _write_family(state, reg, domain.unknown(reg.width), ctx)
    if ins.kind is InstructionKind.RETURN and not bases and ctx.arch == "x86_64":
        state.sp_frame_offset = domain.add(state.sp_frame_offset, domain.constant(PTR_WIDTH // 8, PTR_WIDTH))
    state.flags = None


# -- flags -------------------------------------------------------------------


@dataclass
class _FrameWrites:
    """The frame bytes an instruction's stores may reach."""

    ranges: list[tuple[int, int]]
    anywhere: bool = False


def _frame_writes(state: AbstractState, ins: Instruction, ctx: TransferContext) -> _FrameWrites:
    """The frame ranges the stores of an instruction reach, before it runs."""
    writes = _FrameWrites([])
    for mem in _memory_writes(ins):
        pointer = _resolve_address(state, mem, ctx)
        offset = pointer.offset.as_constant()
        if pointer.region.kind is RegionKind.FRAME and offset is not None and not _whole_extent(mem):
            writes.ranges.append((_canonical_offset(offset), mem.width))
        elif pointer.region.kind in (RegionKind.FRAME, RegionKind.UNKNOWN):
            writes.anywhere = True
    return writes


def _refresh_flags(
    state: AbstractState,
    ins: Instruction,
    flags_before: CompareFacts | None,
    frame_writes: _FrameWrites,
) -> None:
    """Track what the flags stand for after one instruction.

    A handler that computed facts replaces them. Any other flag-writing
    instruction, and any instruction that writes a register or frame
    slot the current facts compared, ends the facts: a branch on such
    flags would narrow operands the comparison never saw.
    """
    if _writes_flags(ins):
        if state.flags is not flags_before:
            return
        state.flags = None
        return
    if state.flags is None:
        return
    written = {r.family for r in ins.regs_written if not _is_flags(r)}
    for loc in (state.flags.left_loc, state.flags.right_loc):
        if loc is None:
            continue
        if loc.kind == "reg" and loc.family in written:
            state.flags = None
            return
        if loc.kind == "frame" and (
            frame_writes.anywhere
            or any(_overlaps(loc.offset, loc.width, offset, width) for offset, width in frame_writes.ranges)
        ):
            state.flags = None
            return


def _operand_shifted(value: domain.Value, shift: tuple[str, int] | None, width: int) -> domain.Value:
    """An AArch64 second operand after its shift or extend, at ``width``.

    ``lsl``, ``lsr`` and ``asr`` shift by their amount; an extend
    operator takes the low bits it names, extends them, then shifts
    left by its amount. Anything else is unknown.
    """
    if shift is None:
        return _at_width(value, width)
    kind, amount = shift
    if kind in AARCH64_OPERAND_EXTENDS:
        signed, bits = AARCH64_OPERAND_EXTENDS[kind]
        extended = _extend_from(value, min(bits, value.width), signed, width)
        return domain.shift_left(extended, amount) if amount else extended
    value = _at_width(value, width)
    if kind == "lsl":
        return domain.shift_left(value, amount)
    if kind == "lsr":
        return domain.shift_right(value, amount, signed=False)
    if kind == "asr":
        return domain.shift_right(value, amount, signed=True)
    return domain.unknown(width)


def _compare_operand_values(
    state: AbstractState, ins: Instruction, ctx: TransferContext
) -> list[tuple[domain.Value, Location | None]]:
    """The values of a comparison's operands, in operand order.

    Two register operands read in their printed order. A memory operand
    together with a register operand is ambiguous in the model, which
    keeps registers and accesses in separate lists, so no facts come
    out of such a form. Immediates read at the width of the other
    operand. An AArch64 shift or extend applies to the second operand,
    whose location then no longer holds the compared value.
    """
    memory_reads = _memory_reads(ins)
    registers = _data_reads(ins)
    if memory_reads and registers:
        return []
    values: list[tuple[domain.Value, Location | None]] = []
    if memory_reads:
        mem = memory_reads[0]
        loc = None
        pointer = _resolve_address(state, mem, ctx)
        offset = pointer.offset.as_constant()
        if pointer.region.kind is RegionKind.FRAME and offset is not None:
            loc = Location.frame_slot(offset, mem.width or 8)
        loaded = _load_content(state, mem, ctx)
        value = loaded if isinstance(loaded, domain.Value) else domain.unknown((mem.width or 8) * 8)
        values.append((value, loc))
    for reg in registers:
        # A location names the family's low bits, so a high-byte operand
        # has none: narrowing it would bound bits 0 to 7.
        loc = None if _is_sp(reg.family, ctx) or reg.high_byte else Location.register(reg.family)
        values.append((_read_value(state, reg, ctx), loc))
    if ins.immediates:
        width = values[0][0].width if values else PTR_WIDTH
        values.append((domain.constant(ins.immediates[-1].value, width), None))
    shift = ins.extras.operand_shift
    if shift is not None and len(values) >= 2:
        value, _loc = values[1]
        values[1] = (_operand_shifted(value, shift, values[0][0].width), None)
    return values


def _facts_from(
    state: AbstractState,
    ins: Instruction,
    ctx: TransferContext,
    operation: str,
) -> CompareFacts | None:
    """The comparison facts one instruction fixes, with operand locations.

    The reading stays open: the branch that reads the flags chooses
    signed or unsigned, so ``signed`` records None here. A test of a
    register against itself marks the equality shape.
    """
    operands = _compare_operand_values(state, ins, ctx)
    same_operands = (
        operation == COMPARE_AND
        and not ins.memory
        and not ins.immediates
        and len(_data_reads(ins)) == 1
    )
    if len(operands) < 2:
        if not same_operands or not operands:
            return None
        # test r, r: the model deduplicates the identical reads, and
        # the flags stand for the register against zero.
        value, loc = operands[0]
        return CompareFacts(
            kind="test",
            left=value,
            right=value,
            left_loc=loc,
            right_loc=loc,
            signed=None,
            same_operands=True,
            operation=operation,
        )
    (left, left_loc), (right, right_loc) = operands[0], operands[1]
    return CompareFacts(
        kind="cmp",
        left=left,
        right=right,
        left_loc=left_loc,
        right_loc=right_loc,
        signed=None,
        same_operands=same_operands,
        operation=operation,
    )


# -- shared arithmetic -------------------------------------------------------


def _strip_source(value: domain.Value) -> domain.Value:
    """A value that still derives from a parameter but no longer names it."""
    if value.param_source is None:
        return value
    return domain.Value(
        value.kind,
        value.width,
        elements=value.elements,
        low=value.low,
        high=value.high,
        stride=value.stride,
        signed_bounds=value.signed_bounds,
        from_param=value.from_param,
        from_input=value.from_input,
    )


def _combine(left: StateValue, right: StateValue, subtract: bool) -> StateValue:
    """Pointer arithmetic at the pointer width.

    A pointer plus or minus an integer stays in its region. A pointer
    minus a pointer of the same region is the integer difference of the
    offsets, the shape of ``end - start``. A pristine parameter plus an
    integer addresses that parameter's object: ``param + 8`` at offset
    8, and ``param + anything`` at an offset the engine cannot pin
    down, the shape of ``buf + strlen(buf)``. Anything else combines as
    integers, and an integer that no longer equals a parameter's value
    no longer names it.
    """
    if isinstance(right, Pointer):
        if isinstance(left, Pointer) and left.region == right.region and subtract:
            return domain.sub(left.offset, right.offset)
        if isinstance(left, domain.Value) and not subtract:
            # An integer plus a pointer addresses the pointer's region.
            return Pointer(right.region, domain.add(right.offset, _at_width(left, PTR_WIDTH)))
        return domain.unknown(PTR_WIDTH)
    right = _at_width(right, PTR_WIDTH)
    if isinstance(left, Pointer):
        offset = domain.sub(left.offset, right) if subtract else domain.add(left.offset, right)
        return Pointer(left.region, offset)
    if left.param_source is not None and left.is_unknown and left.width == PTR_WIDTH:
        delta = right.as_constant()
        region = Region(RegionKind.PARAM, left.param_source)
        if delta is None:
            return Pointer(region, domain.unknown(PTR_WIDTH))
        return Pointer(region, domain.constant(-delta if subtract else delta, PTR_WIDTH))
    total = domain.sub(left, right) if subtract else domain.add(left, right)
    if total.is_unknown and (left.param_source is not None or right.param_source is not None):
        total = _strip_source(total)
    return total


def _arithmetic(
    state: AbstractState, left: StateValue, right: StateValue, subtract: bool, width: int
) -> StateValue:
    """An add or subtract at a destination width.

    At the pointer width the operands may be pointers; a narrower
    result is the integer the low bits hold. A frame pointer that ends
    up in an integer the engine cannot read as an address escapes,
    except in the difference of two pointers into the frame.
    """
    if width == PTR_WIDTH:
        result = _combine(left, right, subtract)
        difference = (
            subtract
            and isinstance(left, Pointer)
            and isinstance(right, Pointer)
            and left.region == right.region
        )
        if not isinstance(result, Pointer) and not difference:
            _escape_frame_pointer(state, left)
            _escape_frame_pointer(state, right)
        return result
    if not isinstance(left, domain.Value) or not isinstance(right, domain.Value):
        _escape_frame_pointer(state, left)
        _escape_frame_pointer(state, right)
        return domain.unknown(width)
    left, right = _at_width(left, width), _at_width(right, width)
    total = domain.sub(left, right) if subtract else domain.add(left, right)
    return _strip_source(total)


def _bitwise(
    state: AbstractState, operation: str, left: StateValue, right: StateValue, width: int
) -> domain.Value:
    """``and``, ``or`` or ``xor`` of two integers at a width.

    A pointer operand has no integer the engine can combine, and a
    frame pointer combined away escapes.
    """
    if not isinstance(left, domain.Value) or not isinstance(right, domain.Value):
        _escape_frame_pointer(state, left)
        _escape_frame_pointer(state, right)
        return domain.unknown(width)
    left, right = _at_width(left, width), _at_width(right, width)
    if operation == "and":
        total = domain.bitwise_and(left, right)
    elif operation == "or":
        total = domain.bitwise_or(left, right)
    elif left.is_constant and right.is_constant:
        total = domain.constant(left.as_constant() ^ right.as_constant(), width)
    else:
        total = domain.unknown(width)
    return _strip_source(total)


def _shift(operation: str, value: domain.Value, bits: int) -> domain.Value:
    """A shift by a constant: ``shl``, ``shr`` (logical) or ``sar``."""
    if operation == "shl":
        total = domain.shift_left(value, bits)
    elif operation == "shr":
        total = domain.shift_right(value, bits, signed=False)
    else:
        total = domain.shift_right(value, bits, signed=True)
    return _strip_source(total)


# -- x86-64 ------------------------------------------------------------------


def _x86_mov(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    memory_writes = _memory_writes(ins)
    if memory_writes:
        mem = memory_writes[0]
        sources = _data_reads(ins)
        if sources:
            content = _read_content(state, sources[0], ctx)
            _note_spill(state, _resolve_address(state, mem, ctx), mem.width or 8, sources[0], ctx)
        elif ins.immediates:
            content = domain.constant(ins.immediates[-1].value, (mem.width or 8) * 8)
        else:
            # The stored register is also an address register, which
            # the model lists once (``mov [rax], rax``).
            content = _source_from_address(state, mem, ctx)
        _store_content(state, mem, content, ctx)
        return True
    destinations = _destinations(ins)
    if not destinations:
        return False
    dest = destinations[0]
    if ins.memory:
        _write_family(state, dest, _load_content(state, ins.memory[0], ctx), ctx)
        return True
    sources = _non_flag_reads(ins)
    if sources:
        _write_family(state, dest, _read_content(state, sources[0], ctx), ctx)
        return True
    if ins.immediates:
        _write_family(state, dest, domain.constant(ins.immediates[-1].value, dest.width), ctx)
        return True
    return False


def _source_from_address(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> StateValue:
    """The stored value of a store whose source is an address register.

    With the base alone forming the address the source is the base; with
    an index too it may be either, so the value is unknown and any frame
    pointer among them escapes where it lands.
    """
    width = (mem.width or 8) * 8
    if mem.base is not None and mem.index is None and mem.offset_register is None:
        if width == PTR_WIDTH:
            return _read_content(state, RegisterUse(name=mem.base.family, family=mem.base.family, width=PTR_WIDTH), ctx)
        _escape_frame_pointer(state, state.registers.get(mem.base.family))
        return domain.unknown(width)
    for reg in (mem.base, mem.index, mem.offset_register):
        if reg is not None:
            _escape_frame_pointer(state, state.registers.get(reg.family))
    return domain.unknown(width)


def _x86_movx(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """movzx, movsx and movsxd: an extension into the destination."""
    destinations = _destinations(ins)
    if not destinations or _memory_writes(ins):
        return False
    dest = destinations[0]
    signed = ins.mnemonic != "movzx"
    if ins.memory:
        loaded = _load_content(state, ins.memory[0], ctx)
        if not isinstance(loaded, domain.Value):
            return False
    else:
        sources = _non_flag_reads(ins)
        if not sources:
            return False
        loaded = _data_value(state, sources[0], ctx)
    _write_family(state, dest, _fit(loaded, dest.width, signed), ctx)
    return True


def _x86_lea(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    destinations = _destinations(ins)
    if not destinations or ins.address_operand is None:
        return False
    dest = destinations[0]
    address = _address(state, ins.address_operand, ctx, as_integer=True)
    if dest.width != PTR_WIDTH and isinstance(address, Pointer):
        _escape_frame_pointer(state, address)
        address = domain.unknown(dest.width)
    _write_family(state, dest, address, ctx)
    return True


def _x86_addsub(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """add and sub on a register destination."""
    destinations = _destinations(ins)
    if not destinations or _memory_writes(ins):
        return False
    dest = destinations[0]
    if not ins.immediates and not ins.memory and not _non_flag_reads(ins):
        # sub eax, eax: the model drops the reads of the zero idiom.
        _write_family(state, dest, domain.constant(0, dest.width), ctx)
        return True
    right: StateValue
    if ins.immediates:
        right = domain.constant(ins.immediates[-1].value, dest.width)
    elif ins.memory:
        right = _load_content(state, ins.memory[0], ctx)
    else:
        source = _other_read(ins, dest)
        if source is None:
            return False
        right = _read_content(state, source, ctx)
    left = _read_content(state, dest, ctx)
    _write_family(state, dest, _arithmetic(state, left, right, ins.mnemonic == "sub", dest.width), ctx)
    return True


def _x86_logic(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """and, or, xor and the self-cancelling zero idiom."""
    destinations = _destinations(ins)
    if not destinations or _memory_writes(ins):
        return False
    dest = destinations[0]
    if not ins.immediates and not ins.memory and not _non_flag_reads(ins):
        # xor eax, eax: the model drops the reads of the zero idiom.
        _write_family(state, dest, domain.constant(0, dest.width), ctx)
        return True
    left = _data_value(state, dest, ctx)
    right: StateValue
    if ins.immediates:
        right = domain.constant(ins.immediates[-1].value, dest.width)
    elif ins.memory:
        right = _load_content(state, ins.memory[0], ctx)
    else:
        source = _other_read(ins, dest)
        if source is None:
            return False
        right = _data_value(state, source, ctx)
    _write_family(state, dest, _bitwise(state, ins.mnemonic, left, right, dest.width), ctx)
    return True


def _x86_shift(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """shl, shr and sar by an immediate, by one, or by cl.

    The count masks to five bits, six for a 64-bit operand. A form
    with no immediate shifts by cl when it reads rcx and by one
    otherwise; the model cannot tell ``shl cl`` from ``shl cl, cl``,
    so a shift of rcx with no immediate is unknown.
    """
    destinations = _destinations(ins)
    if not destinations or ins.memory:
        return False
    dest = destinations[0]
    if ins.immediates:
        count = ins.immediates[-1].value
    elif any(r.family == X86_COUNT_REGISTER for r in _non_flag_reads(ins)):
        _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    else:
        count = 1
    count &= 63 if dest.width == 64 else 31
    left = _data_value(state, dest, ctx)
    operation = "shl" if ins.mnemonic == "sal" else ins.mnemonic
    _write_family(state, dest, _shift(operation, left, count) if count else left, ctx)
    return True


def _x86_multiply(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """The two- and three-operand imul forms, low half in the destination.

    The one-operand form writes its implicit high half too and is left
    to the conservative step. The three-operand form multiplies its
    source, a register or memory, by the immediate; the two-operand
    form multiplies the destination by its source.
    """
    if any(r.implicit for r in ins.regs_written if not _is_flags(r)):
        return False
    destinations = _destinations(ins)
    if not destinations:
        return False
    dest = destinations[0]
    source_reads = _data_reads(ins)
    if ins.immediates:
        if ins.memory:
            left = _load_content(state, ins.memory[0], ctx)
        elif source_reads:
            left = _data_value(state, source_reads[0], ctx)
        else:
            return False
        right: StateValue = domain.constant(ins.immediates[-1].value, dest.width)
    else:
        left = _data_value(state, dest, ctx)
        if ins.memory:
            right = _load_content(state, ins.memory[0], ctx)
        else:
            source = _other_read(ins, dest)
            if source is None:
                return False
            right = _data_value(state, source, ctx)
    if not isinstance(left, domain.Value) or not isinstance(right, domain.Value):
        product = domain.unknown(dest.width)
    else:
        product = domain.mul(_at_width(left, dest.width), _at_width(right, dest.width))
    _write_family(state, dest, _strip_source(product), ctx)
    return True


def _x86_neg(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """neg on a register; the bitwise not stays unknown."""
    destinations = _destinations(ins)
    if not destinations or ins.memory:
        return False
    dest = destinations[0]
    if ins.mnemonic == "neg":
        total = domain.sub(domain.constant(0, dest.width), _data_value(state, dest, ctx))
        _write_family(state, dest, _strip_source(total), ctx)
        return True
    _write_family(state, dest, domain.unknown(dest.width), ctx)
    return True


def _x86_extend_accumulator(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """cbw, cwde and cdqe: al, ax or eax sign-extended into the next width."""
    sources = _non_flag_reads(ins)
    destinations = _destinations(ins)
    if not sources or not destinations:
        return False
    dest = destinations[0]
    content = _fit(_data_value(state, sources[0], ctx), dest.width, True)
    _write_family(state, dest, content, ctx)
    return True


def _x86_compare(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """cmp and test: the state's flags facts carry the operands."""
    facts = _facts_from(state, ins, ctx, COMPARE_SUBTRACT if ins.mnemonic == "cmp" else COMPARE_AND)
    if facts is None:
        return False
    state.flags = facts
    return True


def _x86_push(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """push of a register, an immediate or a memory operand.

    The stack pointer moves first and the value lands at the new top;
    with an unknown stack pointer the store reaches the live frame at
    an unknown offset.
    """
    stack = next((m for m in ins.memory if m.writeback is WritebackMode.PRE), None)
    if stack is None:
        return False
    pushed: StateValue
    sources = [r for r in _non_flag_reads(ins) if not r.implicit]
    memory_source = next((m for m in _memory_reads(ins) if m is not stack), None)
    if memory_source is not None:
        pushed = _load_content(state, memory_source, ctx)
    elif sources:
        pushed = _read_content(state, sources[0], ctx)
    elif ins.immediates:
        pushed = domain.constant(ins.immediates[-1].value, PTR_WIDTH)
    else:
        pushed = domain.unknown(PTR_WIDTH)
    delta = stack.writeback_offset if stack.writeback_offset is not None else -(PTR_WIDTH // 8)
    top = domain.add(state.sp_frame_offset, domain.constant(delta, PTR_WIDTH))
    size = stack.width or PTR_WIDTH // 8
    if sources and memory_source is None:
        _note_spill(state, Pointer(Region(RegionKind.FRAME), top), size, sources[0], ctx)
    state.sp_frame_offset = top
    _store_through(state, Pointer(Region(RegionKind.FRAME), top), size, pushed)
    return True


def _x86_pop(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """pop into a register or a memory operand.

    The value comes from the top of the stack, and ``pop rsp`` takes
    the loaded value over the increment.
    """
    stack = next((m for m in ins.memory if m.writeback is WritebackMode.POST), None)
    if stack is None:
        return False
    loaded = _load_content(state, stack, ctx)
    # The model already counts an rsp-based destination from the
    # stack pointer after the pop, as an offset from the one before
    # it, so every address resolves before the stack pointer moves.
    targets = [(mem, _resolve_address(state, mem, ctx)) for mem in _memory_writes(ins)]
    _apply_writebacks(state, stack, ctx)
    for mem, pointer in targets:
        if _whole_extent(mem):
            state.store_through(Pointer(pointer.region, domain.unknown(PTR_WIDTH)), mem.width or 1, domain.unknown(8))
        else:
            _store_through(state, pointer, mem.width, loaded)
    for reg in ins.regs_written:
        if not reg.implicit and not _is_flags(reg):
            _write_family(state, reg, loaded, ctx)
    return True


def _x86_leave(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """leave: the frame pointer back into the stack pointer, then pop rbp."""
    rbp = RegisterUse(name="rbp", family="rbp", width=PTR_WIDTH)
    _write_family(state, RegisterUse(name=X86_SP, family=X86_SP, width=PTR_WIDTH), _read_content(state, rbp, ctx), ctx)
    top = _sp_pointer(state)
    loaded = state.load_through(top, PTR_WIDTH // 8)
    state.sp_frame_offset = domain.add(state.sp_frame_offset, domain.constant(PTR_WIDTH // 8, PTR_WIDTH))
    _write_family(state, rbp, loaded, ctx)
    return True


def _x86_conditional_result(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """setcc and cmovcc: the condition picks, so the destination is unknown."""
    destinations = _destinations(ins)
    if not destinations or _memory_writes(ins):
        return False
    for reg in _data_reads(ins):
        _data_value(state, reg, ctx)
    for reg in destinations:
        _write_family(state, reg, domain.unknown(reg.width), ctx)
    return True


def _no_state_change(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """A branch changes no value: calls go through the driver."""
    return True


def _x86_ret(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """ret pops the return address and the bytes ``ret imm16`` names."""
    stack = next((m for m in ins.memory if m.writeback is WritebackMode.POST), None)
    if stack is not None:
        _apply_writebacks(state, stack, ctx)
        return True
    extra = ins.immediates[-1].value if ins.immediates else 0
    state.sp_frame_offset = domain.add(state.sp_frame_offset, domain.constant(PTR_WIDTH // 8 + extra, PTR_WIDTH))
    return True


_X86_CONDITIONS = ("e", "ne", "s", "ns", "g", "ge", "l", "le", "a", "ae", "b", "be", "o", "no", "p", "np")

_X86_HANDLERS: dict[str, Handler] = {
    "mov": _x86_mov,
    "movzx": _x86_movx,
    "movsx": _x86_movx,
    "movsxd": _x86_movx,
    "lea": _x86_lea,
    "add": _x86_addsub,
    "sub": _x86_addsub,
    "and": _x86_logic,
    "or": _x86_logic,
    "xor": _x86_logic,
    "cmp": _x86_compare,
    "test": _x86_compare,
    "push": _x86_push,
    "pop": _x86_pop,
    "shl": _x86_shift,
    "sal": _x86_shift,
    "shr": _x86_shift,
    "sar": _x86_shift,
    "imul": _x86_multiply,
    "neg": _x86_neg,
    "not": _x86_neg,
    "cbw": _x86_extend_accumulator,
    "cwde": _x86_extend_accumulator,
    "cdqe": _x86_extend_accumulator,
    "leave": _x86_leave,
    "call": _no_state_change,
    "jmp": _no_state_change,
    "ret": _x86_ret,
}
for _cc in (*_X86_CONDITIONS, "z", "nz", "cxz", "ecxz", "rcxz"):
    _X86_HANDLERS["j" + _cc] = _no_state_change
for _cc in _X86_CONDITIONS:
    _X86_HANDLERS["set" + _cc] = _x86_conditional_result
    _X86_HANDLERS["cmov" + _cc] = _x86_conditional_result


# -- AArch64 -----------------------------------------------------------------


def _aarch64_mov(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """mov between registers, to and from sp, and of an immediate."""
    destinations = _destinations(ins)
    if not destinations or ins.memory:
        return False
    dest = destinations[0]
    if ins.immediates:
        _write_family(state, dest, domain.constant(ins.immediates[-1].value, dest.width), ctx)
        return True
    sources = _non_flag_reads(ins)
    if not sources:
        return False
    _write_family(state, dest, _read_content(state, sources[0], ctx), ctx)
    return True


def _aarch64_movz(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """movz, movn and movk, the wide-constant builders.

    The shift is the model's operand shift. movk keeps the other bits
    of the destination at its own width, so a w-register movk clears
    the upper half.
    """
    destinations = _destinations(ins)
    if not destinations or not ins.immediates:
        return False
    dest = destinations[0]
    value = ins.immediates[0].value
    shift = ins.extras.operand_shift[1] if ins.extras.operand_shift is not None else 0
    if ins.mnemonic == "movk":
        value &= 0xFFFF
        current = _read_value(state, dest, ctx)
        if current.is_constant:
            mask = domain.unsigned_max(dest.width) ^ (0xFFFF << shift)
            merged = (current.as_constant() & mask) | (value << shift)
            _write_family(state, dest, domain.constant(merged, dest.width), ctx)
        else:
            _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    value <<= shift
    if ins.mnemonic == "movn":
        value = ~value
    _write_family(state, dest, domain.constant(value, dest.width), ctx)
    return True


# The AArch64 ALU forms: the operation and whether it subtracts.
_AARCH64_ALU = {
    "add": "add",
    "adds": "add",
    "sub": "sub",
    "subs": "sub",
    "and": "and",
    "ands": "and",
    "orr": "or",
    "eor": "xor",
}


def _aarch64_second_operand(
    state: AbstractState, ins: Instruction, ctx: TransferContext, width: int
) -> tuple[domain.Value, Location | None] | None:
    """The second source of an ALU form after its shift, and its location.

    The location is kept only when no shift or extend changed the value.
    """
    reads = _non_flag_reads(ins)
    shift = ins.extras.operand_shift
    if ins.immediates:
        value = domain.constant(ins.immediates[-1].value, width)
        return _operand_shifted(value, shift, width), None
    if len(reads) < 2:
        return None
    second = reads[1]
    value = _read_value(state, second, ctx)
    loc = None if shift is not None or _is_sp(second.family, ctx) else Location.register(second.family)
    return _operand_shifted(value, shift, width), loc


def _aarch64_alu(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """add, sub, and, orr, eor and their flag-setting forms."""
    destinations = _destinations(ins)
    reads = _non_flag_reads(ins)
    if not reads:
        return False
    operation = _AARCH64_ALU[ins.mnemonic]
    first = reads[0]
    width = destinations[0].width if destinations else first.width
    second = _aarch64_second_operand(state, ins, ctx, width)
    if second is None:
        return False
    right, right_loc = second
    right_content: StateValue = right
    if not ins.immediates:
        source = reads[1]
        if width == PTR_WIDTH and ins.extras.operand_shift is None:
            # A pointer in the second operand combines as a pointer.
            right_content = _read_content(state, source, ctx)
        elif not _is_sp(source.family, ctx):
            _escape_frame_pointer(state, state.registers.get(source.family))
    left = _read_content(state, first, ctx) if width == PTR_WIDTH else _data_value(state, first, ctx)
    if operation in ("add", "sub"):
        result = _arithmetic(state, left, right_content, operation == "sub", width)
    else:
        result = _bitwise(state, operation, left, right_content, width)
    left_value = _read_value(state, first, ctx)
    left_loc = None if _is_sp(first.family, ctx) else Location.register(first.family)
    for dest in destinations:
        _write_family(state, dest, result, ctx)
    if _writes_flags(ins):
        # A destination that is also an operand no longer holds the
        # value the flags compared, unless the operation added or
        # subtracted zero.
        identity = operation in ("add", "sub") and right.as_constant() == 0
        written = set() if identity else {dest.family for dest in destinations}
        if left_loc is not None and left_loc.family in written:
            left_loc = None
        if right_loc is not None and right_loc.family in written:
            right_loc = None
        state.flags = CompareFacts(
            kind="cmp",
            left=left_value,
            right=right,
            left_loc=left_loc,
            right_loc=right_loc,
            signed=None,
            operation={"add": COMPARE_ADD, "sub": COMPARE_SUBTRACT}.get(operation, COMPARE_AND),
        )
    return True


def _aarch64_compare(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """cmp and tst, the aliases that write only the flag set."""
    facts = _facts_from(state, ins, ctx, COMPARE_SUBTRACT if ins.mnemonic == "cmp" else COMPARE_AND)
    if facts is None:
        return False
    state.flags = facts
    return True


def _aarch64_adrp(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """adrp and adr: a page or address the model resolved."""
    destinations = _destinations(ins)
    resolved = next(
        (imm.resolved_address for imm in reversed(ins.immediates) if imm.resolved_address is not None),
        None,
    )
    if not destinations or resolved is None:
        return False
    _write_family(state, destinations[0], Pointer(Region(RegionKind.DATA, resolved), domain.constant(0, PTR_WIDTH)), ctx)
    return True


def _aarch64_load_store(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """The single and pair loads and stores, with their writeback.

    A pair access splits its width between its two registers, the first
    register at the lower address. Loaded bits extend to each
    destination in the sense the access names.
    """
    if len(ins.memory) != 1:
        return False
    mem = ins.memory[0]
    if mem.width is None or mem.count_register is not None:
        return False
    if mem.direction in WRITES:
        pointer = _resolve_address(state, mem, ctx)
        parts = 2 if ins.mnemonic in ("stp", "stnp") else 1
        size = mem.width // parts
        contents = _stored_contents(state, ins, mem, parts, size, ctx)
        for position, (source, content) in enumerate(contents):
            part = Pointer(pointer.region, domain.add(pointer.offset, domain.constant(position * size, PTR_WIDTH)))
            if source is not None:
                _note_spill(state, part, size, source, ctx)
            _store_through(state, part, size, content)
    else:
        destinations = _destinations(ins)
        if not destinations:
            return False
        size = mem.width // len(destinations)
        pointer = _resolve_address(state, mem, ctx)
        loads = []
        for position, dest in enumerate(destinations):
            part = Pointer(pointer.region, domain.add(pointer.offset, domain.constant(position * size, PTR_WIDTH)))
            loaded = state.load_through(part, size)
            if isinstance(loaded, Pointer) and size * 8 == PTR_WIDTH and dest.width == PTR_WIDTH:
                loads.append((dest, loaded))
                continue
            if state.frame_pointers_read(part, size):
                # Part of a frame pointer, or one a vector register holds.
                state.escape_unknown()
            if isinstance(loaded, domain.Value):
                loads.append((dest, _fit(_fit(loaded, size * 8, False), dest.width, mem.signed)))
            else:
                loads.append((dest, domain.unknown(dest.width)))
        for dest, content in loads:
            _write_family(state, dest, content, ctx)
    _apply_writebacks(state, mem, ctx)
    return True


def _stored_contents(
    state: AbstractState,
    ins: Instruction,
    mem: MemoryAccess,
    parts: int,
    size: int,
    ctx: TransferContext,
) -> list[tuple[RegisterUse | None, StateValue]]:
    """What each register of a single or pair store puts in memory.

    The model lists each register family once, explicit operands in
    printed order, and the data registers apart from the address
    registers. A register stored twice (``stp xzr, xzr``) shows once.
    A stored register that is also the base shows only once, so
    ``stp x1, x2, [x1]`` lists x1 then x2 and its first half is the
    base, while ``stp x2, x1, [x1]`` reads the same as ``stp x2, x2,
    [x1]`` and its second half is not known.
    """
    data = _data_reads(ins)
    if len(data) == parts:
        return [(source, _read_content(state, source, ctx)) for source in data]
    base = mem.base
    base_is_data = base is not None and not _is_sp(base.family, ctx) and mem.index is None and mem.offset_register is None
    if not base_is_data:
        if parts == 2 and len(data) == 1:
            return [(data[0], _read_content(state, data[0], ctx))] * 2
        if not data:
            return [(None, _source_from_address(state, mem, ctx))]
        return [(None, domain.unknown(size * 8))] * parts
    as_stored = RegisterUse(name=base.family, family=base.family, width=size * 8)
    from_base = (None, _read_content(state, as_stored, ctx))
    if parts == 1 or not data:
        return [from_base] * parts
    explicit = [r for r in ins.regs_read if not r.implicit and not _is_flags(r)]
    if explicit and explicit[0].family == base.family:
        return [from_base, (data[0], _read_content(state, data[0], ctx))]
    _escape_frame_pointer(state, state.registers.get(base.family))
    return [(data[0], _read_content(state, data[0], ctx)), (None, domain.unknown(size * 8))]


def _aarch64_unknown_result(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """csel, cset and kin: the condition picks, so the result is unknown."""
    destinations = _destinations(ins)
    if not destinations or ins.memory:
        return False
    for reg in _data_reads(ins):
        _data_value(state, reg, ctx)
    for reg in destinations:
        _write_family(state, reg, domain.unknown(reg.width), ctx)
    return True


def _aarch64_mul(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """mul, and mneg, the negated product."""
    destinations = _destinations(ins)
    operands = _non_flag_reads(ins)
    if not destinations or len(operands) < 2:
        return False
    dest = destinations[0]
    product = domain.mul(
        _at_width(_data_value(state, operands[0], ctx), dest.width),
        _at_width(_data_value(state, operands[1], ctx), dest.width),
    )
    if ins.mnemonic == "mneg":
        product = domain.sub(domain.constant(0, dest.width), product)
    _write_family(state, dest, _strip_source(product), ctx)
    return True


def _aarch64_shift(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """lsl, lsr and asr by an immediate."""
    destinations = _destinations(ins)
    operands = _non_flag_reads(ins)
    if not destinations or not ins.immediates or not operands:
        return False
    dest = destinations[0]
    left = _at_width(_data_value(state, operands[0], ctx), dest.width)
    operation = {"lsl": "shl", "lsr": "shr", "asr": "sar"}[ins.mnemonic]
    _write_family(state, dest, _shift(operation, left, ins.immediates[-1].value), ctx)
    return True


def _aarch64_extend(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """sxtb, sxth, sxtw, uxtb, uxth and uxtw: the low bits, extended."""
    destinations = _destinations(ins)
    operands = _non_flag_reads(ins)
    if not destinations or not operands:
        return False
    dest = destinations[0]
    signed, bits = AARCH64_EXTENDS[ins.mnemonic]
    value = _data_value(state, operands[0], ctx)
    _write_family(state, dest, _extend_from(value, bits, signed, dest.width), ctx)
    return True


def zero_test_facts(state: AbstractState, ins: Instruction, ctx: TransferContext) -> CompareFacts | None:
    """What cbz and cbnz compare: their register against zero.

    The facts belong to the branch alone. The instruction leaves the
    flags as they were, so they never go into the state's flags.
    """
    tested = next(iter(_non_flag_reads(ins)), None)
    if tested is None:
        return None
    return CompareFacts(
        kind="cmp",
        left=_read_value(state, tested, ctx),
        right=domain.constant(0, tested.width),
        left_loc=Location.register(tested.family),
        signed=None,
        operation=COMPARE_SUBTRACT,
    )


_AARCH64_HANDLERS: dict[str, Handler] = {
    "mov": _aarch64_mov,
    "movz": _aarch64_movz,
    "movn": _aarch64_movz,
    "movk": _aarch64_movz,
    **dict.fromkeys(_AARCH64_ALU, _aarch64_alu),
    "cmp": _aarch64_compare,
    "tst": _aarch64_compare,
    "adrp": _aarch64_adrp,
    "adr": _aarch64_adrp,
    **dict.fromkeys(
        ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"),
        _aarch64_unknown_result,
    ),
    "mul": _aarch64_mul,
    "mneg": _aarch64_mul,
    "lsl": _aarch64_shift,
    "lsr": _aarch64_shift,
    "asr": _aarch64_shift,
    **dict.fromkeys(AARCH64_EXTENDS, _aarch64_extend),
    **dict.fromkeys(
        (
            "ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh", "ldrsb", "ldursb", "ldrsh", "ldursh",
            "ldrsw", "ldursw", "ldp", "ldpsw", "str", "stur", "strb", "sturb", "strh", "sturh", "stp",
        ),
        _aarch64_load_store,
    ),
    # cmn writes only the flags, and keeps no facts.
    **dict.fromkeys(("cmn", "cbz", "cbnz", "b", "br", "ret"), _no_state_change),
    "bl": _aarch64_unknown_result,
    "blr": _aarch64_unknown_result,
}
for _cond in ("eq", "ne", "lt", "le", "gt", "ge", "lo", "ls", "hi", "hs", "mi", "pl", "vs", "vc", "al"):
    _AARCH64_HANDLERS[f"b.{_cond}"] = _no_state_change
