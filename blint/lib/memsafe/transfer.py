"""Instruction semantics for the memory-safety engine, x86-64, i386,
AArch64, ARM32, RISC-V 64 and MIPS64.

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

The x86-64 handlers also run for i386 where the instruction means the
same thing at the narrower width; the rules that differ by width read
the context's pointer width, and the stack-only i386 calling
conventions read a call's arguments out of the outgoing stack slots.
The ARM32 handlers sit beside the AArch64 ones and read the condition
and IT-block facts the decoder carries: a conditional instruction's
effect is the join of the state with and without it, so a conditional
store may or may not write and a conditional return keeps the
fall-through alive.

The RISC-V 64 handlers read the same model with no flags register of
their own: a branch compares its two registers directly and carries
its comparison on the instruction alone, ``auipc`` names the data
object at the PC-relative address the decoder resolved, and an
``auipc``-based load reads the GOT slot's link-time word through the
same read-only memory view the ARM32 literal pools use. The word forms
(``addw`` and kin) wrap at 32 bits and sign-extend into the 64-bit
register.

The MIPS64 handlers read the same model with no flags register either:
a branch compares its own registers, whose relation the mnemonic
states, and every branch and jump carries a delay slot, the
instruction after it, which runs before the transfer takes effect on
both edges. The driver applies the slot to the states a conditional
branch hands its successors; here the branch itself changes nothing.
The 32-bit arithmetic wraps at 32 bits and sign-extends into the
register, ``lui`` writes the shifted immediate the decoder stored, and
``$zero`` reads as constant zero and discards its writes, so a source
the model dropped reads zero. The partial-word pairs (``lwl``/``lwr``
and their store twins) keep the bytes outside the accessed part, which
no value the engine carries can state, so they fall to the
conservative step like any other unmodelled instruction.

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
value that names its parameter: a full-width copy of it addresses that
parameter's object at the copy's offset once constant arithmetic has
been applied, and integer-shaped values with no parameter behind them
stay in the unknown region. A 64-bit value on a 32-bit target lives in
a register pair and is read as one wide value, never as a pointer.

Every register write goes through ``_write_family``, which applies the
architecture's extension rule and keeps the stack pointer in the
state's frame offset.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from blint.lib.abi import CallingConvention, VariadicRule, variadic_named_parameters
from blint.lib.memsafe import domain
from blint.lib.memsafe.frames import FrameLayout
from blint.lib.memsafe.isa.arm32_tables import split_arm32_mnemonic
from blint.lib.memsafe.isa.model import (
    Instruction,
    InstructionKind,
    LayoutAddress,
    LayoutPage,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)
from blint.lib.memsafe.state import (
    PTR_WIDTH,
    AbstractState,
    ChainedCompare,
    CompareFacts,
    Location,
    Pointer,
    Region,
    RegionKind,
    StateValue,
    _canonical_offset,
    _overlaps,
    pointer_width_of,
)

if TYPE_CHECKING:
    from blint.lib.memsafe.effects import SummaryProvider

X86_SP = "rsp"
I386_SP = "esp"
AARCH64_SP = "sp"
RISCV_SP = "x2"
MIPS_SP = "sp"

# The stack pointer's register family per architecture. The MIPS operand
# model names the fixed-role registers by their roles, so $29 is ``sp``.
SP_FAMILIES = {
    "x86_64": X86_SP,
    "i386": I386_SP,
    "aarch64": AARCH64_SP,
    "arm32": AARCH64_SP,
    "riscv64": RISCV_SP,
    "mips64": MIPS_SP,
}

# The x86-64 register a variable shift counts by.
X86_COUNT_REGISTER = "rcx"
# The i386 register a variable shift counts by.
I386_COUNT_REGISTER = "ecx"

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
# The flags of an or, an exclusive or, or another result that says
# nothing about how the operands compare.
COMPARE_NOTHING = "none"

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
    # The address range the caller knows the function occupies, when
    # its size is not exact. A branch whose target falls past the
    # decoded listing but inside this range is a continuation the
    # disassembly window cut off, not a tail call out of the function.
    function_span: tuple[int, int] | None = None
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
    # Set for a PE image: an i386 import there may pop its own arguments,
    # and the Windows API table says how many bytes.
    pe_image: bool = False
    # The binary's read-only memory view, the literal-pool loads of
    # ARM32 read their constants through. None leaves every pool load
    # at its conservative reading.
    memory: Any | None = None
    # Set for a function the binary exports: its parameters and the
    # contents of the objects they point to come from outside the
    # process, so entry values and parameter-object loads carry the
    # input flag. False for a local function, whose parameters are
    # only what its callers in this binary pass.
    params_from_input: bool = False
    # Set for the program's entry function (``main``), found from the
    # binary's own start-up evidence: its argument count is input, and
    # the argument and environment vectors point at input strings.
    program_entry: bool = False
    # Set for a Windows driver dispatch routine (the IRP_MJ_* handlers
    # driver_ioctl finds): the second parameter is the IRP, whose input
    # buffer, user buffer and lengths the driver reads as input.
    driver_irp: bool = False
    # Objective-C selector-ref slots, by address, to the address of the
    # selector string each holds: a load of such a slot names the
    # selector, so objc_msgSend's selector argument resolves to it.
    objc_selector_refs: dict[int, int] | None = None

    @property
    def ptr_width(self) -> int:
        """The pointer width of the analysed architecture."""
        return pointer_width_of(self.arch)

    @property
    def sp_family(self) -> str:
        return SP_FAMILIES.get(self.arch, AARCH64_SP)


@dataclass
class StepOutcome:
    """What one step did beyond mutating the state.

    A guarded instruction whose register list includes the program
    counter returns on its ran edge and falls through on the skipped
    one, so ``ran_state`` and ``skipped_state`` carry the two halves
    the state's own join cannot separate again.
    """

    unmodelled: str | None = None
    ran_state: AbstractState | None = None
    skipped_state: AbstractState | None = None


Handler = Callable[[AbstractState, Instruction, TransferContext, StepOutcome], bool]

# How far past the register positions a call's stack arguments are read,
# in slots. On the 64-bit register conventions (System V, AAPCS64) the
# function-summary pass never names a position beyond the register
# arguments today; on the stack-passing conventions, Win64, RISC-V
# lp64d and MIPS n64 the outgoing slots are the arguments themselves.
STACK_ARGUMENT_SLOTS = 8


def parameter_value(
    position: int, width: int = PTR_WIDTH, *, from_input: bool = False, from_input_call: bool = False
) -> domain.Value:
    """The pristine value of integer parameter ``position``."""
    return domain.parameter(width, position, from_input=from_input, from_input_call=from_input_call)


# The vector positions of a program entry function: argv and envp hold
# the addresses of strings the outside world chose, not values it chose.
ENTRY_VECTOR_POSITIONS = (1, 2)


def _parameter_input(ctx: TransferContext, position: int) -> dict[str, bool]:
    """The input flags parameter ``position`` enters the function with."""
    if ctx.program_entry:
        if position == 0:
            return {"from_input": True, "from_input_call": True}
        if position in ENTRY_VECTOR_POSITIONS:
            # The vector's own address is the loader's choice; what it
            # points to is input, and _mark_parameter_object marks it.
            return {"from_input": ctx.params_from_input, "from_input_call": False}
    return {"from_input": ctx.params_from_input, "from_input_call": False}


def _mark_parameter_object(state: AbstractState, ctx: TransferContext, position: int) -> None:
    """Mark what an input parameter points to as input bytes."""
    pointer = Pointer(Region(RegionKind.PARAM, position), domain.constant(0, ctx.ptr_width))
    if ctx.program_entry and position in ENTRY_VECTOR_POSITIONS:
        # Each vector cell holds the address of an input string.
        state.mark_input(pointer, deref=True, call=True)
    elif ctx.params_from_input:
        state.mark_input(pointer)


def entry_state(ctx: TransferContext) -> AbstractState:
    """The state at function entry: one unknown per integer parameter.

    On the stack-passing conventions (i386 cdecl, stdcall and
    fastcall, the ARM32 stack positions, and the stack slots past the
    eight register arguments on RISC-V and MIPS) the parameters beyond
    the registers sit above the entry stack pointer, in the slots the
    caller filled. They are written into the frame and recorded as
    spill slots, so a parameter's own object is bounded the same way a
    spilled argument register bounds one.
    """
    width = ctx.ptr_width
    state = AbstractState(frame=ctx.frame, ptr_width=width)
    for position, family in enumerate(ctx.convention.integer_argument_registers):
        value = parameter_value(position, width, **_parameter_input(ctx, position))
        state.write_register(family, value)
        ctx.parameters[position] = value
        # The bytes the parameter points to were chosen by the outside
        # caller too, so loads through it are input.
        _mark_parameter_object(state, ctx, position)
    if ctx.params_from_input and ctx.arch not in ("i386", "arm32"):
        # The parameters past the argument registers sit in the
        # caller's outgoing area above the entry stack pointer (past
        # the return address on x86-64, past the home area on Win64).
        first = width // 8 if ctx.arch == "x86_64" else 0
        state.mark_input(
            Pointer(Region(RegionKind.FRAME), domain.constant(first, width)),
            STACK_ARGUMENT_SLOTS * (width // 8) + ctx.convention.stack.home_area_bytes,
        )
    if ctx.arch in ("i386", "arm32", "riscv64", "mips64"):
        entry_sp_bytes = 0 if ctx.convention.link_register is not None else width // 8
        first = ctx.convention.stack.first_offset
        slot = ctx.convention.stack.slot_size
        named = len(ctx.convention.integer_argument_registers)
        # The stack-passing conventions read STACK_ARGUMENT_SLOTS slots
        # above the registers; on RISC-V and MIPS n64 the register
        # arguments and the stack slots are two halves of one
        # sixteen-position layout, so the stack slots follow the eight
        # registers instead of sharing the range with them.
        last = named + STACK_ARGUMENT_SLOTS if ctx.arch in ("riscv64", "mips64") else STACK_ARGUMENT_SLOTS
        for position in range(named, last):
            offset = entry_sp_bytes + first + slot * (position - named)
            value = parameter_value(position, width, **_parameter_input(ctx, position))
            state.write_frame_slot(offset, slot, value)
            state.record_spill(offset, slot)
            ctx.parameters[position] = value
            _mark_parameter_object(state, ctx, position)
        if ctx.arch in ("i386", "arm32"):
            # Each integer callee-saved register holds a cell at entry,
            # so the returns' comparison sees a register the function
            # never touched as the one that came in, and one a
            # save-and-restore hands back as it came in too. The 64-bit
            # targets compare nothing here: the ABI keeps their
            # callee-saved registers standing without a per-return check.
            for family in sorted(ctx.convention.callee_saved):
                if family != ctx.convention.stack_pointer and not family.startswith("q"):
                    state.write_register(family, domain.unknown(width))
    if ctx.driver_irp:
        _seed_driver_irp(state, ctx)
    return state


# The IRP fields a driver dispatch routine reads from an IOCTL request, at
# the offsets WDK wdm.h defines for the 64-bit (x64 and ARM64) and 32-bit
# (x86) layouts: _IRP.AssociatedIrp.SystemBuffer, _IRP.UserBuffer,
# _IRP.Tail.Overlay.CurrentStackLocation, and in the _IO_STACK_LOCATION
# Parameters.DeviceIoControl union OutputBufferLength, InputBufferLength,
# IoControlCode and Type3InputBuffer. The IRP's own fields come from
# _IRP in wdm.h; the stack-location fields from _IO_STACK_LOCATION in
# wdm.h. The DeviceIoControl members after OutputBufferLength carry
# POINTER_ALIGNMENT, which is DECLSPEC_ALIGN(8) on _WIN64 and empty on x86,
# so on 64-bit targets Parameters starts at 0x8 and each member takes an
# eight-byte slot (0x8, 0x10, 0x18, 0x20), and on x86 Parameters starts at
# 0x4 and the members follow at four-byte steps (0x4, 0x8, 0xC, 0x10).
_IRP_INPUT_OFFSETS = {
    8: {
        "stack_location": 0xB8,
        "system_buffer": 0x18,
        "user_buffer": 0x70,
        "output_length": 0x08,
        "input_length": 0x10,
        "ioctl_code": 0x18,
        "type3_input": 0x20,
    },
    4: {
        "stack_location": 0x60,
        "system_buffer": 0x0C,
        "user_buffer": 0x3C,
        "output_length": 0x04,
        "input_length": 0x08,
        "ioctl_code": 0x0C,
        "type3_input": 0x10,
    },
}
_DRIVER_IRP_DATA_BASE = 0x7FFF_FFFF_0000
_DRIVER_IRP_STACK_BASE = 0x7FFF_FFFE_0000
_DRIVER_IRP_BUFFER_BASES = {
    "system_buffer": 0x7FFF_FFFF_1000,
    "user_buffer": 0x7FFF_FFFF_2000,
    "type3_input": 0x7FFF_FFFF_3000,
}


def _mark_buffer_region(state: AbstractState, key: int, width: int) -> Pointer:
    """A synthetic data object whose bytes read as input."""
    pointer = Pointer(Region(RegionKind.DATA, key), domain.constant(0, width))
    # An open-ended input range covers every load through the pointer.
    state.mark_input(pointer, None)
    return pointer


def _seed_driver_irp(state: AbstractState, ctx: TransferContext) -> None:
    """Seed the IRP parameter's input fields for a driver dispatch routine.

    The second integer argument is the IRP. The engine keeps the IRP in
    a synthetic data region: SystemBuffer and UserBuffer hold pointers to
    synthetic input regions (the bytes the request carries), the stack
    location pointer names a region whose DeviceIoControl fields hold
    the two lengths and the control code as input bytes, and
    Type3InputBuffer likewise points to an input region. Loads through
    the buffer pointers then read input bytes, so a finding inside the
    handler traces back to the request rather than looking like clean
    code.
    """
    registers = ctx.convention.integer_argument_registers
    width = ctx.ptr_width
    ptr_size = width // 8
    offsets = _IRP_INPUT_OFFSETS.get(ptr_size)
    if offsets is None:
        return
    base = _DRIVER_IRP_DATA_BASE
    stack = _DRIVER_IRP_STACK_BASE
    irp_pointer = Pointer(Region(RegionKind.DATA, base), domain.constant(0, width))
    if len(registers) >= 2:
        state.write_register(registers[1], irp_pointer)
    elif ctx.arch in ("i386", "arm32"):
        # The stack-passing conventions put the second argument in the
        # frame slot the entry state filled from the caller's outgoing area.
        named = len(registers)
        entry_sp_bytes = 0 if ctx.convention.link_register is not None else width // 8
        offset = (
            entry_sp_bytes
            + ctx.convention.stack.first_offset
            + ctx.convention.stack.slot_size * (1 - named)
        )
        state.write_frame_slot(offset, ptr_size, irp_pointer)
    else:
        return
    for name in ("system_buffer", "user_buffer"):
        state.write_data_slot(
            base + offsets[name],
            ptr_size,
            _mark_buffer_region(state, _DRIVER_IRP_BUFFER_BASES[name], width),
        )
    state.write_data_slot(
        base + offsets["stack_location"],
        ptr_size,
        Pointer(Region(RegionKind.DATA, stack), domain.constant(0, width)),
    )
    for name in ("output_length", "input_length", "ioctl_code"):
        slot = Pointer(
            Region(RegionKind.DATA, stack), domain.constant(offsets[name], width)
        )
        state.mark_input(slot, 4)
        state.write_data_slot(
            stack + offsets[name],
            4,
            domain.unknown(32, from_input=True),
        )
    state.write_data_slot(
        stack + offsets["type3_input"],
        ptr_size,
        _mark_buffer_region(state, _DRIVER_IRP_BUFFER_BASES["type3_input"], width),
    )


def argument_layout(
    ctx: TransferContext,
    widths: tuple[int, ...] | list[int] | None = None,
    *,
    tail: bool = False,
    callee_name: str | None = None,
) -> list[tuple[str, Any] | None]:
    """Where each argument position lives at a call site.

    One entry per position: ``("reg", family)`` for a whole register,
    ``("pair", low_family, high_family)`` for the two registers a
    64-bit value takes, ``("stack", offset)`` for the outgoing stack
    slot the caller filled, and ``None`` for a position the layout
    cannot place, which every reader takes as the conservative answer.

    The 64-bit System V and AAPCS64 targets keep the register positions
    alone, as they always have: a stack position there stays out of the
    list. Win64 lists its stack positions after the four registers, and
    RISC-V lp64d and MIPS n64 their own after the eight, at the offsets
    the convention's stack rule names.

    On i386 and ARM32, ``widths`` names the byte width of each integer
    argument of a prototype the API table describes, and the positions
    follow the convention from them. Without widths the callee is one
    whose summary, if any, comes from its own code, and that summary
    names its positions by where they sit at entry: a register, then
    one stack word after another. The caller reads the same places, so
    the two sides agree whatever the prototype is.

    ``tail`` marks a jump that hands the function's own return address
    to the callee: on i386 that address already sits at the stack
    pointer, so the arguments start one word above it. A RISC-V or MIPS
    tail jump pushes nothing, so its stack slots keep their offsets.
    """
    registers = ctx.convention.integer_argument_registers
    if ctx.arch not in ("i386", "arm32"):
        if not registers:
            # Go's ABI0 wrappers pass every argument on the stack even on
            # the 64-bit targets; the register list is empty by design.
            slot_size = ctx.convention.stack.slot_size
            first = ctx.convention.stack.first_offset
            if tail:
                first += ctx.ptr_width // 8
            return [("stack", first + slot_size * position) for position in range(STACK_ARGUMENT_SLOTS)]
        if ctx.arch in ("riscv64", "mips64"):
            slot_size = ctx.convention.stack.slot_size
            first = ctx.convention.stack.first_offset
            layout = [("reg", family) for family in registers]
            for position in range(len(registers), len(registers) + STACK_ARGUMENT_SLOTS):
                layout.append(("stack", first + slot_size * (position - len(registers))))
            return layout
        if ctx.convention.variadic is VariadicRule.STACK and callee_name:
            named = variadic_named_parameters(callee_name)
            if named is not None:
                named = min(named, len(registers))
                layout: list[tuple[str, Any] | None] = [
                    ("reg", family) for family in registers[:named]
                ]
                slot_size = ctx.convention.stack.slot_size
                first = ctx.convention.stack.first_offset
                for position in range(named, STACK_ARGUMENT_SLOTS):
                    layout.append(("stack", first + slot_size * (position - named)))
                return layout
        if ctx.convention.name == "win64":
            # Win64 passes the fifth and later arguments in the caller's
            # outgoing area, above the 32-byte home area the callee owns
            # (first_offset 0x20 at the call). A tail jump leaves the
            # function's own return address at the stack pointer, so the
            # slots sit one word higher there.
            slot_size = ctx.convention.stack.slot_size
            first = ctx.convention.stack.first_offset
            if tail:
                first += ctx.ptr_width // 8
            win64: list[tuple[str, Any] | None] = [("reg", family) for family in registers]
            for position in range(len(registers), STACK_ARGUMENT_SLOTS):
                win64.append(("stack", first + slot_size * (position - len(registers))))
            return win64
        return [("reg", family) for family in registers]
    if widths is None:
        widths = (4,) * STACK_ARGUMENT_SLOTS
    if ctx.arch == "i386":
        return _i386_layout(ctx, widths, ctx.ptr_width // 8 if tail else 0)
    return _aapcs32_layout(widths)


def _i386_layout(ctx: TransferContext, widths, return_address_bytes: int = 0) -> list[tuple[str, Any] | None]:
    """The i386 stack layout: right-to-left pushes leave the first argument lowest.

    Each argument takes its width rounded up to whole words; one wider
    than a word is a value the layout does not read, and it still moves
    every later argument past its words.
    """
    registers = ctx.convention.integer_argument_registers
    slot = ctx.convention.stack.slot_size
    out: list[tuple[str, Any] | None] = [("reg", family) for family in registers[: len(widths)]]
    offset = ctx.convention.stack.first_offset + return_address_bytes
    for width in list(widths)[len(registers) : STACK_ARGUMENT_SLOTS]:
        words = max(1, -(-width // slot))
        out.append(("stack", offset) if words == 1 else None)
        offset += words * slot
    return out


def _aapcs32_layout(widths) -> list[tuple[str, Any] | None]:
    """The AAPCS32 core-register and stack layout of integer arguments.

    An argument of one to four bytes takes the next core register, a
    narrow one widened to a word. A doubleword takes the next even-odd
    pair, skipping an odd register; once one argument has gone to the
    stack, every later one does too. On the stack a word takes a word
    and a doubleword an 8-aligned doubleword, which the layout places
    but does not read as one value. Any other width (a structure passed
    by value) leaves that position and every later one unplaced.
    """
    out: list[tuple[str, Any] | None] = []
    next_register = 0
    stack_offset = 0
    on_stack = False
    for width in list(widths)[:STACK_ARGUMENT_SLOTS]:
        if width <= 4:
            if not on_stack and next_register <= 3:
                out.append(("reg", f"r{next_register}"))
                next_register += 1
                continue
            on_stack = True
            out.append(("stack", stack_offset))
            stack_offset += 4
            continue
        if width == 8:
            next_register += next_register & 1
            if not on_stack and next_register <= 2:
                out.append(("pair", f"r{next_register}", f"r{next_register + 1}"))
                next_register += 2
                continue
            on_stack = True
            stack_offset += stack_offset & 4
            out.append(None)
            stack_offset += 8
            continue
        out.extend([None] * (min(len(widths), STACK_ARGUMENT_SLOTS) - len(out)))
        break
    return out


def argument_reading(
    state: AbstractState, ctx: TransferContext, slot: tuple[str, Any] | None
) -> tuple[Pointer | None, domain.Value | None]:
    """The pointer and the value one argument slot holds, read early.

    A register slot reads its pointer and its integer value the way
    the 64-bit engines read an argument register. A pair reads as one
    wide value, never as a pointer: a 64-bit value on a 32-bit target
    is not an address. A stack slot reads the frame slot the outgoing
    area holds; a pristine parameter value there still names its
    parameter, and a constant names the data object at its address.
    None keeps both readings unknown, which is the conservative one.
    """
    if slot is None:
        return None, None
    kind = slot[0]
    if kind == "reg":
        family = slot[1]
        content = state.registers.get(family)
        if isinstance(content, Pointer):
            return content, None
        return None, state.read_register(family)
    if kind == "pair":
        low = state.read_register(slot[1])
        high = state.read_register(slot[2])
        shifted = domain.shift_left(high, 32) if high is not None else None
        value = domain.bitwise_or(shifted, low) if shifted is not None and low is not None else None
        if value is not None:
            value = _strip_source(value)
        return None, value
    start = state.sp_frame_offset.as_constant()
    if start is None:
        return None, None
    content = state.read_frame_slot(start + slot[1], ctx.ptr_width // 8)
    if isinstance(content, Pointer):
        return content, None
    if isinstance(content, domain.Value):
        constant = content.as_constant()
        if constant is not None and _names_mapped_memory(constant, ctx):
            return (
                Pointer(Region(RegionKind.DATA, constant), domain.constant(0, ctx.ptr_width)),
                content,
            )
        if content.param_source is not None:
            pristine = ctx.parameters.get(content.param_source)
            if pristine is not None and domain.without_input_flags(content) == domain.without_input_flags(pristine):
                return (
                    Pointer(
                        Region(RegionKind.PARAM, content.param_source),
                        domain.constant(0, ctx.ptr_width),
                    ),
                    content,
                )
    return None, content if isinstance(content, domain.Value) else None


def step(state: AbstractState, ins: Instruction, ctx: TransferContext) -> StepOutcome:
    """Apply one instruction to the state."""
    if not ins.parsed:
        _fallback(state, ins, ctx)
        return StepOutcome(unmodelled=f"{ins.mnemonic} not parsed".strip())
    if ctx.arch in ("x86_64", "i386"):
        handler = _X86_HANDLERS.get(ins.mnemonic)
    elif ctx.arch == "arm32":
        split = split_arm32_mnemonic(ins.mnemonic)
        handler = _ARM32_HANDLERS.get(split[0]) if split is not None else None
    elif ctx.arch == "riscv64":
        handler = _RISCV_HANDLERS.get(ins.mnemonic)
    elif ctx.arch == "mips64":
        handler = _MIPS_HANDLERS.get(ins.mnemonic)
    else:
        handler = _AARCH64_HANDLERS.get(ins.mnemonic)
    # A guarded ARM32 instruction may not run: its effect is the join
    # of the state with and without it. A branch that writes no
    # register and no memory joins with itself and is left alone.
    guarded = (
        ctx.arch == "arm32"
        and (ins.extras.condition is not None or ins.extras.in_it_block)
        and bool(ins.regs_written or ins.memory)
    )
    # A guarded instruction that writes the program counter returns on
    # its ran edge and falls through on the skipped one, so the two
    # halves travel to different continuations. The state keeps the
    # join for a reader that does not split control, and the outcome
    # carries the halves for the driver, which does.
    splits_control = guarded and any(reg.family == "pc" for reg in ins.regs_written)
    skipped = state.copy() if guarded else None
    outcome = StepOutcome()
    flags_before = state.flags
    # The memory an instruction writes resolves against the state it
    # starts from: a push or a pre-indexed store moves its base after
    # the access.
    frame_writes = _frame_writes(state, ins, ctx)
    shared_slot = _shared_slot(state, ins, ctx)
    sum_link = _sum_link(state, ins, ctx)
    if handler is not None and handler(state, ins, ctx, outcome):
        _refresh_flags(state, ins, flags_before, frame_writes)
        if shared_slot is not None:
            state.link_slot(*shared_slot)
        elif sum_link is not None:
            state.link_sum(*sum_link)
    else:
        _fallback(state, ins, ctx)
        outcome.unmodelled = ins.mnemonic
    if skipped is not None:
        if splits_control:
            outcome.ran_state = state.copy()
            outcome.skipped_state = skipped
        joined = skipped.joined_with(state)
        state.assign(joined)
    return outcome


# -- operands ----------------------------------------------------------------


# The single-register loads: the destination holds the slot's bits, zero-
# or sign-extended.
_PLAIN_LOADS = frozenset(
    {
        "mov", "movzx", "movsx", "movsxd",
        "ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh", "ldrsb", "ldursb", "ldrsh", "ldursh", "ldrsw", "ldursw",
        "lw", "lwu", "ld", "lb", "lbu", "lh", "lhu",
    }
)


# The single-register stores: the slot holds the register's low bits.
_PLAIN_STORES = frozenset({"mov", "str", "stur", "strb", "sturb", "strh", "sturh", "sw", "sd", "sb", "sh"})


def _shared_slot(state: AbstractState, ins: Instruction, ctx: TransferContext) -> tuple[str, int, int] | None:
    """The register and the frame slot a plain load or store leaves holding the same bits."""
    if len(ins.memory) != 1 or ins.immediates:
        return None
    mem = ins.memory[0]
    # Asked at every step, so the address is worked out only as far as a
    # frame slot needs.
    if mem.base is None or mem.segment is not None:
        return None
    if _is_sp(mem.base.family, ctx):
        base = state.sp_frame_offset.as_constant()
    else:
        held = state.registers.get(mem.base.family)
        if not isinstance(held, Pointer) or held.region.kind is not RegionKind.FRAME:
            return None
        base = held.offset.as_constant()
    if base is None:
        return None
    stores = mem.direction is MemoryDirection.WRITE and ins.mnemonic in _PLAIN_STORES
    if not stores and (mem.direction is not MemoryDirection.READ or ins.mnemonic not in _PLAIN_LOADS):
        return None
    if mem.width is None or mem.partial_word is not None:
        return None
    if mem.writeback is not WritebackMode.NONE or mem.index is not None or mem.offset_register is not None:
        return None
    registers = [reg for reg in (ins.regs_read if stores else ins.regs_written) if not reg.implicit and reg.width]
    if stores:
        registers = [reg for reg in registers if reg.family != mem.base.family]
    if len(registers) != 1 or registers[0].high_byte or registers[0].width > ctx.ptr_width:
        return None
    if registers[0].width < mem.width * 8:
        return None
    return registers[0].family, (base + mem.displacement) % (1 << ctx.ptr_width), mem.width


# The copies and constant sums whose result is linked to their source.
_SUM_SIGNS = {"mov": 0, "lea": 1, "add": 1, "adds": 1, "sub": -1, "subs": -1, "inc": 1, "dec": -1}


def _sum_link(state: AbstractState, ins: Instruction, ctx: TransferContext) -> tuple[str, str, int, int] | None:
    """The register a copy or constant sum writes, its source, the constant and the width.

    An instruction that overwrites its own source extends the link the
    source had, so ``mov ecx, eax`` and ``sub ecx, 6`` leave ``ecx``
    linked to ``eax``.
    """
    sign = _SUM_SIGNS.get(ins.mnemonic)
    if sign is None or ins.memory or ins.extras.operand_shift is not None or ctx.arch in ("riscv64", "mips64"):
        return None
    written = [reg for reg in ins.regs_written if not reg.implicit and reg.width]
    if len(written) != 1 or written[0].width < 32:
        return None
    delta = 0
    if ins.mnemonic == "lea":
        address = ins.address_operand
        if address is None or address.base is None or address.index is not None:
            return None
        source, delta = address.base, int(address.displacement or 0)
    else:
        reads = [reg for reg in ins.regs_read if not reg.implicit and reg.width]
        if len(reads) != 1 or reads[0].width != written[0].width:
            return None
        source = reads[0]
        if ins.mnemonic in ("inc", "dec"):
            delta = sign
        elif ins.mnemonic == "mov":
            if ins.immediates:
                return None
        elif len(ins.immediates) != 1:
            return None
        else:
            delta = sign * int(ins.immediates[0].value)
    dest, bits = written[0], written[0].width
    if any(_is_sp(reg.family, ctx) or reg.family in (AARCH64_ZERO, "rip") for reg in (dest, source)):
        return None
    if isinstance(state.registers.get(source.family), Pointer):
        return None
    if source.family != dest.family:
        return dest.family, source.family, delta, bits
    link = state.sum_links.get(dest.family)
    if link is None or link[2] != bits:
        return None
    return dest.family, link[0], link[1] + delta, bits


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
        return state.sp_frame_offset if reg.width == ctx.ptr_width else domain.unknown(reg.width)
    if reg.family == AARCH64_ZERO and ctx.arch != "x86_64":
        return domain.constant(0, reg.width)
    return state.register_reading(reg.family, reg.width, reg.high_byte)


def _read_content(state: AbstractState, reg: RegisterUse, ctx: TransferContext) -> StateValue:
    """What a register operand holds: a pointer survives only whole.

    A full-width read of the stack pointer is the frame pointer it
    names; a full-width read of any other register is its cell. A
    narrower read is the integer its bits hold.
    """
    if reg.width != ctx.ptr_width:
        _escape_frame_pointer(state, state.registers.get(reg.family))
        return _read_value(state, reg, ctx)
    if _is_sp(reg.family, ctx):
        return _sp_pointer(state)
    if reg.family == AARCH64_ZERO and ctx.arch not in ("x86_64", "i386"):
        return domain.constant(0, ctx.ptr_width)
    content = state.registers.get(reg.family)
    if content is None:
        return domain.unknown(ctx.ptr_width)
    if isinstance(content, domain.Value) and content.width != ctx.ptr_width:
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
        if isinstance(content, Pointer) and content.region.kind is RegionKind.FRAME and reg.width == ctx.ptr_width:
            state.sp_frame_offset = content.offset
        else:
            # An integer in the stack pointer is no frame offset the
            # engine can name.
            state.sp_frame_offset = domain.unknown(ctx.ptr_width)
        state.registers.pop(family, None)
        return
    if reg.width > ctx.ptr_width:
        # A vector register holds nothing the engine reads as an
        # integer; its cell stays at the pointer width every join and
        # call clobber uses.
        _escape_frame_pointer(state, content)
        state.write_register(family, domain.unknown(ctx.ptr_width, **_content_flags(content)))
        return
    if reg.width == ctx.ptr_width:
        if isinstance(content, domain.Value):
            content = _at_width(content, ctx.ptr_width)
        state.write_register(family, content)
        return
    if not isinstance(content, domain.Value):
        _escape_frame_pointer(state, content)
        content = domain.unknown(reg.width)
    piece = _at_width(content, reg.width)
    if reg.zero_extends:
        state.write_register(family, _extended(piece, ctx.ptr_width, signed=False))
        return
    low_bit = 8 if reg.high_byte else 0
    state.merge_partial_write(family, piece, low_bit, reg.width, ctx.ptr_width)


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
            "from_input_call": content.from_input_call,
            "points_to_input": content.points_to_input,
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
            if pristine is not None and domain.without_input_flags(content) == domain.without_input_flags(pristine):
                return Pointer(
                    Region(RegionKind.PARAM, content.param_source),
                    domain.constant(0, ctx.ptr_width),
                )
        address = content.as_constant()
        if address is not None and _names_mapped_memory(address, ctx):
            return Pointer(Region(RegionKind.DATA, address), domain.constant(0, ctx.ptr_width))
    return Pointer(Region(RegionKind.UNKNOWN), domain.unknown(ctx.ptr_width))


def _names_mapped_memory(address: int, ctx: TransferContext) -> bool:
    """Whether a constant address names memory the binary maps.

    The 64-bit targets keep the reading they have always given: every
    constant in a base register names the data object at it. On a
    32-bit target a constant is as often a length or an offset as an
    address, so there a constant that lands outside every mapped range
    stays out of the data region: a data object at an unmapped address
    would let a store narrow to one slot instead of forgetting what
    the write may reach.

    In an unlinked object a constant names nothing: what looks like an address
    of the layout is only a number that happens to be equal to one.
    """
    in_layout = getattr(ctx.memory, "in_layout", None)
    if in_layout is not None and in_layout(address):
        return False
    if ctx.ptr_width != 32 or ctx.memory is None:
        return True
    return ctx.memory.maps(address)


def _unknown_pointer(ctx: TransferContext) -> Pointer:
    return Pointer(Region(RegionKind.UNKNOWN), domain.unknown(ctx.ptr_width))


# The ARM32 register-offset shifts the scale does not carry: the decoder
# folds ``lsl #n`` into the scale and leaves these in ``shift_op``.
_UNSCALED_SHIFTS = ("lsr", "asr", "ror", "rrx")


def _shifts_unmodelled(mem: MemoryAccess) -> bool:
    """Whether the offset register moves through a shift the scale does not hold."""
    return bool(mem.shift_op) and mem.shift_op.split()[0] in _UNSCALED_SHIFTS


def _index_value(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> domain.Value:
    """The scaled index of a memory operand, at the pointer width.

    A 32-bit AArch64 index extends in the sense its extend operator
    names before it scales; any other narrow index is unknown.
    """
    index = _read_value(state, mem.index, ctx)
    if _shifts_unmodelled(mem):
        return domain.unknown(ctx.ptr_width)
    if index.width != ctx.ptr_width:
        extend = AARCH64_OPERAND_EXTENDS.get(mem.shift_op or "")
        if extend is None:
            return domain.unknown(ctx.ptr_width)
        index = _extend_from(index, min(extend[1], index.width), extend[0], ctx.ptr_width)
    if mem.scale != 1:
        index = _strip_source(domain.mul(index, domain.constant(mem.scale, ctx.ptr_width)))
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
        return Pointer(Region(RegionKind.DATA, mem.pc_relative_address), domain.constant(0, ctx.ptr_width))
    if mem.layout_part is not None:
        return _layout_address(state, mem, ctx)
    if mem.address_unknown or mem.segment in ("fs", "gs"):
        # A thread-local access addresses the segment's base, which the
        # engine does not know.
        return _unknown_pointer(ctx)
    base: StateValue | None = None
    if mem.base is not None:
        base = _read_content(state, mem.base, ctx) if mem.base.width == ctx.ptr_width else domain.unknown(ctx.ptr_width)
    index_content = (
        state.registers.get(mem.index.family) if mem.index is not None and not _is_sp(mem.index.family, ctx) else None
    )
    displacement = domain.constant(mem.displacement, ctx.ptr_width)
    if isinstance(index_content, Pointer) and mem.index.width == ctx.ptr_width:
        if isinstance(base, Pointer) or mem.scale != 1 or mem.offset_subtract:
            return _unknown_pointer(ctx)
        offset = index_content.offset
        if base is not None:
            offset = domain.add(offset, base)
        return Pointer(index_content.region, domain.add(offset, displacement))
    index = _index_value(state, mem, ctx) if mem.index is not None else None
    if isinstance(base, Pointer):
        pointer = base
    elif as_integer and (_scales_one_register(mem) or not (mem.base is not None and _is_pristine_parameter(base, ctx))):
        total = base if base is not None else domain.constant(0, ctx.ptr_width)
        if index is not None:
            total = _strip_source(domain.add(total, index))
        return _strip_source(domain.add(total, displacement)) if mem.displacement else total
    elif mem.base is not None:
        if mem.base.width != ctx.ptr_width:
            return _unknown_pointer(ctx)
        pointer = promote_base(state, mem.base.family, ctx)
    else:
        # An absolute operand names the data object at its displacement.
        pointer = Pointer(Region(RegionKind.DATA, mem.displacement), domain.constant(0, ctx.ptr_width))
        displacement = domain.constant(0, ctx.ptr_width)
    offset = pointer.offset
    if index is not None:
        offset = domain.sub(offset, index) if mem.offset_subtract else domain.add(offset, index)
    return Pointer(pointer.region, domain.add(offset, displacement))


def _layout_address(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> Pointer:
    """The page of a symbol of an unlinked object, or the symbol's address.

    The low 12 bits of an address say something only together with the page of
    the same symbol, so they are never added to anything else.
    """
    part = mem.layout_part
    if isinstance(part, LayoutPage):
        return Pointer(Region(RegionKind.DATA, part), domain.unknown(ctx.ptr_width))
    if part is not None and mem.base is not None:
        base = state.registers.get(mem.base.family)
        if isinstance(base, Pointer) and isinstance(base.region.key, LayoutPage):
            address = base.region.key.address_with(part)
            if address is not None:
                region = Region(RegionKind.DATA, LayoutAddress(address))
                return Pointer(region, domain.constant(0, ctx.ptr_width))
    return _unknown_pointer(ctx)


def _scales_one_register(mem: MemoryAccess) -> bool:
    """``[rdi + rdi*2]``: three times a number, whatever the register holds."""
    return mem.base is not None and mem.index is not None and mem.base.family == mem.index.family


def _repeated_operand(ins: Instruction, reads: list[RegisterUse]) -> bool:
    """Whether an ALU form names one register twice (``add x8, x0, x0, lsl #1``).

    The model lists a register once however often an instruction reads it.
    """
    return len(reads) == 1 and not ins.immediates and not ins.memory


def _is_pristine_parameter(value: StateValue | None, ctx: TransferContext) -> bool:
    if not isinstance(value, domain.Value) or value.param_source is None:
        return False
    pristine = ctx.parameters.get(value.param_source)
    return pristine is not None and domain.without_input_flags(pristine) == domain.without_input_flags(value)


def _resolve_address(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> Pointer:
    """The address one memory operand reaches."""
    address = _address(state, mem, ctx, as_integer=False)
    assert isinstance(address, Pointer)
    return address


def _vl_access(mem: MemoryAccess) -> bool:
    """Whether the access's reach scales with the run-time vector length.

    A contiguous SVE load or store covers one vector per active
    element and a gather or scatter addresses one access per element,
    so neither has a byte width the engine could name: the length the
    vector register runs at decides how many bytes move.
    """
    return mem.vl_scaled or mem.element_addressed


def _whole_extent(mem: MemoryAccess) -> bool:
    """Whether an access covers more than its one ``width``-byte cell."""
    return mem.count_register is not None or mem.width is None or _vl_access(mem)


def _load_content(state: AbstractState, mem: MemoryAccess, ctx: TransferContext, width: int | None = None) -> StateValue:
    """What a load reads: the slot's value or pointer, else unknown.

    A pointer comes back only from a full-width read. A load whose
    reach scales with the run-time vector length has no full width to
    read: the content is the per-element size of unknown bytes, never
    a fixed pointer-width slot, and the frame slots the vector may
    cover give up their pointers.
    """
    if width is None and _vl_access(mem):
        pointer = _resolve_address(state, mem, ctx)
        if state.frame_pointers_read(pointer, None):
            state.escape_unknown()
        through = _through_input_flags(state, mem, ctx)
        return domain.unknown((mem.width or ctx.ptr_width) * 8, **domain.input_flags(through))
    size = width or mem.width or 8
    pointer = _resolve_address(state, mem, ctx)
    if ctx.objc_selector_refs:
        slot = _data_address_of(pointer)
        string_va = ctx.objc_selector_refs.get(slot) if slot is not None else None
        if string_va is not None:
            return Pointer(Region(RegionKind.DATA, string_va), domain.constant(0, ctx.ptr_width))
    loaded = state.load_through(pointer, size, _address_anchor(state, mem, ctx))
    if isinstance(loaded, Pointer) and size * 8 == ctx.ptr_width:
        return loaded
    # A load through the address of an input buffer (a getline line, an
    # argv string) reads input bytes, whatever the engine knows of the
    # buffer itself.
    through = _through_input_flags(state, mem, ctx)
    if isinstance(loaded, domain.Value) and loaded.is_unknown:
        word = _mapped_word(pointer, size, ctx)
        if word is not None:
            return domain.with_input_flags(
                _fit(word, size * 8, mem.signed), domain.input_flags(loaded, through)
            )
    if through is not None and isinstance(loaded, domain.Value):
        loaded = domain.with_input_flags(loaded, domain.input_flags(through))
    if state.frame_pointers_read(pointer, None if _whole_extent(mem) else size):
        # Part of a frame pointer, or one the read cannot return whole.
        state.escape_unknown()
    if isinstance(loaded, Pointer):
        return domain.unknown(size * 8, **domain.input_flags(through))
    return _fit(loaded, size * 8, mem.signed)


def _data_address_of(pointer: Pointer) -> int | None:
    """The absolute address of a pointer into the data region, when constant."""
    if pointer.region.kind is not RegionKind.DATA:
        return None
    key = pointer.region.key
    offset = pointer.offset.as_constant()
    if isinstance(key, int) and offset is not None:
        return key + offset
    return None


def _address_anchor(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> int | None:
    """The frame offset an indexed access starts from, when it has one.

    ``[rbp - 0x30 + rax*4]`` walks the array at ``rbp - 0x30``: the
    input marks of a store or load whose index the engine cannot bound
    stay inside the frame object that start lies in.
    """
    if mem.index is None and mem.offset_register is None:
        return None
    if mem.base is None or mem.base.width != ctx.ptr_width:
        return None
    base = _sp_pointer(state) if _is_sp(mem.base.family, ctx) else state.registers.get(mem.base.family)
    if not isinstance(base, Pointer) or base.region.kind is not RegionKind.FRAME:
        return None
    offset = base.offset.signed_constant()
    if offset is None:
        return None
    return offset + mem.displacement


def _with_through(loaded: StateValue, through: domain.Value | None) -> StateValue:
    """A loaded value with the flags of a load through a pointer to input."""
    if through is not None and isinstance(loaded, domain.Value):
        return domain.with_input_flags(loaded, domain.input_flags(through))
    return loaded


def _through_input_flags(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> domain.Value | None:
    """A flag carrier for a load through a pointer to input, else None."""
    for reg in (mem.base, mem.index):
        if reg is None or _is_sp(reg.family, ctx):
            continue
        content = state.registers.get(reg.family)
        if content is None:
            # A register the call clobber emptied keeps its input flags
            # aside, as the address a ``__p___argc`` returns does.
            pointing = state.absent_input_flags(reg.family)["points_to_input"]
        else:
            pointing = isinstance(content, domain.Value) and content.points_to_input
        if pointing:
            return domain.unknown(8, from_input=True, from_input_call=True)
    return None


def _content_flags(content: StateValue | None) -> dict[str, bool]:
    """The input flags of a register's content; none for a pointer.

    A pointer's address is the engine's own object naming, not bytes
    read from outside, even when its offset derives from input (a VLA
    sized by an input count): storing it marks no input bytes, and
    reading it narrower gives no input value.
    """
    if isinstance(content, Pointer):
        return domain.input_flags(None)
    return domain.input_flags(content)


def _store_through(
    state: AbstractState,
    pointer: Pointer,
    size: int,
    content: StateValue,
    ctx: TransferContext,
    anchor: int | None = None,
) -> None:
    """A store of one value or pointer at ``size`` bytes.

    The slot keeps the width its key names: a value is fitted to it,
    and a pointer stored narrower than the pointer width is unknown.
    """
    if isinstance(content, domain.Value):
        content = _fit(content, size * 8, False)
    elif size * 8 != ctx.ptr_width:
        _escape_frame_pointer(state, content)
        content = domain.unknown(size * 8, **_content_flags(content))
    state.store_through(pointer, size, content, anchor)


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
        and domain.without_input_flags(content) == domain.without_input_flags(pristine)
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
        state.store_through(
            Pointer(pointer.region, domain.unknown(ctx.ptr_width)),
            mem.width or 1,
            domain.unknown(8, **_content_flags(content)),
        )
        return
    _store_through(state, pointer, mem.width, content, ctx, _address_anchor(state, mem, ctx))


def _apply_writebacks(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> None:
    """Pre- and post-index base updates, the indexed forms.

    The x86 stack instructions record their update the same way; their
    base is the stack pointer, so the update lands in the frame offset.
    """
    if mem.writeback is WritebackMode.NONE or mem.base is None:
        return
    if mem.writeback_offset is not None:
        delta = domain.constant(mem.writeback_offset, ctx.ptr_width)
    elif mem.offset_register is not None and not _shifts_unmodelled(mem):
        delta = _fit(_read_value(state, mem.offset_register, ctx), ctx.ptr_width, False)
        if mem.scale != 1:
            delta = domain.mul(delta, domain.constant(mem.scale, ctx.ptr_width))
    else:
        delta = domain.unknown(ctx.ptr_width)
    if mem.offset_subtract:
        negated = domain.negate(delta)
        delta = negated if negated is not None else domain.unknown(ctx.ptr_width)
    base = _read_content(state, mem.base, ctx)
    _write_family(state, mem.base, _combine(base, delta, subtract=False, width=ctx.ptr_width), ctx)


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
    # The unmodelled result keeps the input flags of what it read: an
    # instruction the engine does not model (a rotate, a byte swap,
    # ``inc``) still computes from those bytes. The flags are all it
    # keeps; the value stays the unknown it always was.
    flags = dict.fromkeys(domain.INPUT_FLAGS, False)
    for reg in _non_flag_reads(ins):
        if reg.family not in address and not _is_sp(reg.family, ctx):
            _escape_frame_pointer(state, state.registers.get(reg.family))
            read = _content_flags(state.registers.get(reg.family))
            if reg.family not in state.registers:
                read = state.absent_input_flags(reg.family)
            for name, on in read.items():
                flags[name] |= on
    if state.flags is not None and any(_is_flags(reg) for reg in ins.regs_read):
        for name, on in domain.input_flags(state.flags.left, state.flags.right).items():
            flags[name] |= on
    for mem in _memory_reads(ins):
        pointer = _resolve_address(state, mem, ctx)
        if state.frame_pointers_read(pointer, None if _whole_extent(mem) else mem.width):
            state.escape_unknown()
        width = None if _whole_extent(mem) else mem.width
        for name, on in state.input_load_flags(pointer, width or 1, _address_anchor(state, mem, ctx)).items():
            flags[name] |= on
    flags["points_to_input"] = False
    for mem in _memory_writes(ins):
        _store_content(state, mem, domain.unknown((mem.width or 8) * 8, **flags), ctx)
    for mem in ins.memory:
        _apply_writebacks(state, mem, ctx)
    bases = _writeback_bases(ins)
    for reg in ins.regs_written:
        if not _is_flags(reg) and reg.family not in bases:
            if reg.family in address and not _is_sp(reg.family, ctx):
                # An address register the instruction moves by a step
                # the model does not carry (``stosd`` advances edi): the
                # pointer it held leaves the engine's view, and the
                # stores that follow through it reach the same object.
                _escape_frame_pointer(state, state.registers.get(reg.family))
            _write_family(state, reg, domain.unknown(reg.width, **flags), ctx)
    if ins.kind is InstructionKind.RETURN and not bases and ctx.arch in ("x86_64", "i386"):
        state.sp_frame_offset = domain.add(
            state.sp_frame_offset, domain.constant(ctx.ptr_width // 8, ctx.ptr_width)
        )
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
    for loc in state.flags.locations:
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
        return _shift("shl", extended, amount) if amount else extended
    value = _at_width(value, width)
    if not amount:
        return value
    value = _strip_source(value)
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
            loc = Location.frame_slot(offset, mem.width or 8, ctx.ptr_width)
        loaded = _load_content(state, mem, ctx)
        value = loaded if isinstance(loaded, domain.Value) else domain.unknown((mem.width or 8) * 8)
        values.append((value, loc))
    for reg in registers:
        # A location names the family's low bits, so a high-byte operand
        # has none: narrowing it would bound bits 0 to 7.
        loc = None if _is_sp(reg.family, ctx) or reg.high_byte else Location.register(reg.family)
        values.append((_read_value(state, reg, ctx), loc))
    if ins.immediates:
        width = values[0][0].width if values else ctx.ptr_width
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
    # ``tst w0, w0, lsr #4`` names one register but tests two values.
    same_operands = (
        operation == COMPARE_AND
        and not ins.memory
        and not ins.immediates
        and ins.extras.operand_shift is None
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
        from_input_call=value.from_input_call,
        points_to_input=value.points_to_input,
    )


def _combine(left: StateValue, right: StateValue, subtract: bool, width: int = PTR_WIDTH) -> StateValue:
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
            return Pointer(right.region, domain.add(right.offset, _at_width(left, width)))
        return domain.unknown(width, **_merge_true(_content_flags(left), _content_flags(right)))
    right = _at_width(right, width)
    if isinstance(left, Pointer):
        offset = domain.sub(left.offset, right) if subtract else domain.add(left.offset, right)
        return Pointer(left.region, offset)
    if left.param_source is not None and left.is_unknown and left.width == width:
        delta = right.as_constant()
        region = Region(RegionKind.PARAM, left.param_source)
        if delta is None:
            return Pointer(region, domain.unknown(width, **domain.input_flags(right)))
        return Pointer(region, domain.constant(-delta if subtract else delta, width))
    total = domain.sub(left, right) if subtract else domain.add(left, right)
    if right.as_constant() == 0 or (left.as_constant() == 0 and not subtract):
        return total
    return _strip_source(total)


def _arithmetic(
    state: AbstractState,
    left: StateValue,
    right: StateValue,
    subtract: bool,
    width: int,
    ptr_width: int = PTR_WIDTH,
) -> StateValue:
    """An add or subtract at a destination width.

    At the pointer width the operands may be pointers; a narrower
    result is the integer the low bits hold. A frame pointer that ends
    up in an integer the engine cannot read as an address escapes,
    except in the difference of two pointers into the frame.
    """
    if width == ptr_width:
        result = _combine(left, right, subtract, width)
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
        return domain.unknown(width, **_merge_true(_content_flags(left), _content_flags(right)))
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
        return domain.unknown(width, **_merge_true(_content_flags(left), _content_flags(right)))
    left, right = _at_width(left, width), _at_width(right, width)
    if operation == "and":
        total = domain.bitwise_and(left, right)
    elif operation == "or":
        total = domain.bitwise_or(left, right)
    elif left.is_constant and right.is_constant:
        total = domain.constant(left.as_constant() ^ right.as_constant(), width, **domain.input_flags(left, right))
    else:
        total = domain.unknown(width, **domain.input_flags(left, right))
    return _strip_source(total)


def _masked_operand(state: AbstractState, family: str, value: StateValue, mask: object) -> StateValue:
    """A register an ``and`` masks, read through its bounded low bits.

    A mask that keeps only bits a narrower comparison bounded leaves
    the bound standing: ``cmp w0, #9`` and then ``and x8, x0, #0xf``.
    """
    view = state.low_views.get(family)
    if (
        view is None
        or not isinstance(value, domain.Value)
        or not isinstance(mask, domain.Value)
        or view.width >= value.width
        or not mask.is_constant
        or mask.as_constant() >> view.width
    ):
        return value
    return _extended(view, value.width, signed=False)


def _merge_true(first: dict[str, bool], second: dict[str, bool]) -> dict[str, bool]:
    """The union of two flag dictionaries."""
    return {name: first.get(name, False) or second.get(name, False) for name in set(first) | set(second)}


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
    return _write_layout_operand(state, ins, ctx, outcome)


def _write_layout_operand(
    state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome
) -> bool:
    """An instruction that computes the address of something in an unlinked object.

    Only the memory view of such an object turns the immediate of a move, an
    ``adrp`` or an ``add`` into an address operand, so the instructions of a
    linked binary are not handled here.
    """
    destinations = _destinations(ins)
    if ins.memory or ins.address_operand is None or not destinations:
        return False
    address = _address(state, ins.address_operand, ctx, as_integer=False)
    _write_family(state, destinations[0], address, ctx)
    return True


def _source_from_address(state: AbstractState, mem: MemoryAccess, ctx: TransferContext) -> StateValue:
    """The stored value of a store whose source is an address register.

    With the base alone forming the address the source is the base; with
    an index too it may be either, so the value is unknown and any frame
    pointer among them escapes where it lands.
    """
    width = (mem.width or 8) * 8
    if mem.base is not None and mem.index is None and mem.offset_register is None:
        if width == ctx.ptr_width:
            return _read_content(
                state, RegisterUse(name=mem.base.family, family=mem.base.family, width=ctx.ptr_width), ctx
            )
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
    if dest.width != ctx.ptr_width and isinstance(address, Pointer):
        _escape_frame_pointer(state, address)
        flags = _content_flags(address)
        if address.region.kind is RegionKind.PARAM and isinstance(address.region.key, int):
            # The narrow sum of an input parameter is still input.
            pristine = ctx.parameters.get(address.region.key)
            if pristine is not None:
                flags = _merge_true(flags, domain.input_flags(pristine))
        address = domain.unknown(dest.width, **flags)
    _write_family(state, dest, address, ctx)
    return True


def _x86_addsub(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """add, sub and their one-step forms on a register destination."""
    if ctx.arch == "i386" and ins.mnemonic in ("inc", "dec"):
        # The i386 builds keep the recorded fallback for their one-step
        # pointer adjustments; the x86-64 forms are modelled.
        return False
    destinations = _destinations(ins)
    if not destinations or _memory_writes(ins):
        return False
    dest = destinations[0]
    if not ins.immediates and not ins.memory and not _non_flag_reads(ins):
        # sub eax, eax: the model drops the reads of the zero idiom.
        _write_family(state, dest, domain.constant(0, dest.width), ctx)
        return True
    right: StateValue
    subtract = ins.mnemonic in ("sub", "dec")
    if ins.mnemonic in ("inc", "dec"):
        right = domain.constant(1, dest.width)
    elif ins.immediates:
        right = domain.constant(ins.immediates[-1].value, dest.width)
    elif ins.memory:
        right = _load_content(state, ins.memory[0], ctx)
    else:
        source = _other_read(ins, dest)
        if source is None:
            return False
        right = _read_content(state, source, ctx)
    left = _read_content(state, dest, ctx)
    _write_family(
        state, dest, _arithmetic(state, left, right, subtract, dest.width, ctx.ptr_width), ctx
    )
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
    if ins.mnemonic == "and":
        left = _masked_operand(state, dest.family, left, right)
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
    count_family = X86_COUNT_REGISTER if ctx.arch == "x86_64" else I386_COUNT_REGISTER
    if ins.immediates:
        count = ins.immediates[-1].value
    elif any(r.family == count_family for r in _non_flag_reads(ins)):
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
    """neg and not on a register."""
    destinations = _destinations(ins)
    if not destinations or ins.memory:
        return False
    dest = destinations[0]
    value = _data_value(state, dest, ctx)
    total = domain.complement(value) if ins.mnemonic == "not" else domain.sub(domain.constant(0, dest.width), value)
    _write_family(state, dest, _strip_source(total), ctx)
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
        pushed = domain.constant(ins.immediates[-1].value, ctx.ptr_width)
    else:
        pushed = domain.unknown(ctx.ptr_width)
    delta = stack.writeback_offset if stack.writeback_offset is not None else -(ctx.ptr_width // 8)
    top = domain.add(state.sp_frame_offset, domain.constant(delta, ctx.ptr_width))
    size = stack.width or ctx.ptr_width // 8
    if sources and memory_source is None:
        _note_spill(state, Pointer(Region(RegionKind.FRAME), top), size, sources[0], ctx)
    state.sp_frame_offset = top
    _store_through(state, Pointer(Region(RegionKind.FRAME), top), size, pushed, ctx)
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
            state.store_through(Pointer(pointer.region, domain.unknown(ctx.ptr_width)), mem.width or 1, domain.unknown(8))
        else:
            _store_through(state, pointer, mem.width, loaded, ctx)
    for reg in ins.regs_written:
        if not reg.implicit and not _is_flags(reg):
            _write_family(state, reg, loaded, ctx)
    return True


def _x86_leave(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """leave: the frame pointer back into the stack pointer, then pop rbp."""
    frame = ctx.convention.frame_pointer or ("rbp" if ctx.arch == "x86_64" else "ebp")
    width = ctx.ptr_width
    rbp = RegisterUse(name=frame, family=frame, width=width)
    _write_family(state, RegisterUse(name=ctx.sp_family, family=ctx.sp_family, width=width), _read_content(state, rbp, ctx), ctx)
    top = _sp_pointer(state)
    loaded = state.load_through(top, width // 8)
    state.sp_frame_offset = domain.add(state.sp_frame_offset, domain.constant(width // 8, width))
    _write_family(state, rbp, loaded, ctx)
    return True


def _merged_flags(values: list) -> dict:
    """The may-flags the operands of a conditional pick carry together.

    A conditional move picks between its operands, so the result
    derives from input (or a parameter) exactly when an operand it
    may pick does.
    """
    # Only the input flags cross: these handlers wrote a plain unknown
    # before, and a parameter flag on their result would change
    # settled states beyond the new flag.
    flags = dict.fromkeys(domain.INPUT_FLAGS, False)
    for value in values:
        flags = _merge_true(flags, _content_flags(value))
    return flags


# The AArch64 and ARM32 conditions that state a comparison, as the
# operator and whether it reads its operands signed.
ARM_CONDITION_RELATIONS = {
    "eq": ("==", False),
    "ne": ("!=", False),
    "lt": ("<", True),
    "le": ("<=", True),
    "gt": (">", True),
    "ge": (">=", True),
    "lo": ("<", False),
    "ls": ("<=", False),
    "hi": (">", False),
    "hs": (">=", False),
}
# The same for the x86 condition codes.
X86_CONDITION_RELATIONS = {
    "e": ("==", False),
    "z": ("==", False),
    "ne": ("!=", False),
    "nz": ("!=", False),
    "l": ("<", True),
    "le": ("<=", True),
    "g": (">", True),
    "ge": (">=", True),
    "b": ("<", False),
    "nae": ("<", False),
    "be": ("<=", False),
    "a": (">", False),
    "nbe": (">", False),
    "ae": (">=", False),
    "nb": (">=", False),
}


def _selected_value(
    state: AbstractState,
    relation: tuple[domain.Comparison, bool] | None,
    picks: list[RegisterUse],
    ctx: TransferContext,
) -> domain.Value | None:
    """The result of picking one of two registers on a compare, or None.

    The first register is picked where the relation holds. Each one is
    read as the compare leaves it on its own side, so a clamp written
    as a select keeps its limit.
    """
    facts = state.flags
    if len(picks) != 2 or relation is None or facts is None:
        return None
    if facts.chained is not None or facts.operation != COMPARE_SUBTRACT or facts.same_operands:
        return None
    op, signed = relation
    sides = []
    for reg, holds in zip(picks, (True, False), strict=True):
        value = _data_value(state, reg, ctx)
        here = Location.register(reg.family)
        if value.width == facts.left.width == facts.right.width:
            if here == facts.left_loc:
                value = domain.narrow_by_condition(value, op, facts.right, signed=signed, taken=holds)
            elif here == facts.right_loc and op not in ("==", "!="):
                value = domain.narrow_by_condition(
                    value, _SWAPPED_ORDERS[op], facts.left, signed=signed, taken=holds
                )
        sides.append(value)
    if sides[0].width != sides[1].width:
        return None
    return domain.join(sides[0], sides[1])


# The conditions that read the sign flag alone.
_SIGN_CONDITIONS: dict[str, domain.Comparison] = {"s": "<", "ns": ">=", "mi": "<", "pl": ">="}


def _condition_value(
    state: AbstractState,
    relation: tuple[domain.Comparison, bool] | None,
    condition: str,
    destinations: list[RegisterUse],
) -> domain.Value | None:
    """The 1 or 0 a condition stores, where the values compared decide it."""
    facts = state.flags
    if facts is None or facts.chained is not None or len(destinations) != 1:
        return None
    left, right = facts.left, facts.right
    if facts.same_operands:
        # A register tested against itself is compared with zero, whose
        # unsigned orders the flags do not state.
        right = domain.constant(0, left.width)
        if relation is not None and relation[0] not in ("==", "!=") and not relation[1]:
            return None
    elif facts.operation != COMPARE_SUBTRACT:
        return None
    if condition in _SIGN_CONDITIONS:
        if right.as_constant() != 0:
            return None
        relation = (_SIGN_CONDITIONS[condition], True)
    if relation is None or left.width != right.width:
        return None
    answer = domain.compare(left, relation[0], right, signed=relation[1])
    return None if answer is None else domain.constant(int(answer), destinations[0].width)


# An order read with its operands exchanged.
_SWAPPED_ORDERS: dict[domain.Comparison, domain.Comparison] = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}


def _x86_conditional_result(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """setcc and cmovcc: the condition picks one of two values, or 0 and 1."""
    destinations = _destinations(ins)
    if not destinations or _memory_writes(ins):
        return False
    picked = [_data_value(state, reg, ctx) for reg in _data_reads(ins)]
    if ins.mnemonic.startswith("cmov"):
        picked.extend(_data_value(state, reg, ctx) for reg in destinations)
    if state.flags is not None:
        picked.extend(v for v in (state.flags.left, state.flags.right) if v is not None)
    flags = _merged_flags(picked)
    chosen = None
    if ins.mnemonic.startswith("cmov") and not ins.memory:
        sources = [reg for reg in _data_reads(ins) if reg.family != destinations[0].family]
        relation = X86_CONDITION_RELATIONS.get(ins.mnemonic[4:])
        chosen = _selected_value(state, relation, [*sources, destinations[0]], ctx)
    elif ins.mnemonic.startswith("set"):
        chosen = _condition_value(state, X86_CONDITION_RELATIONS.get(ins.mnemonic[3:]), ins.mnemonic[3:], destinations)
    _write_choice(state, destinations, chosen, flags, ctx)
    return True


def _write_choice(
    state: AbstractState,
    destinations: list[RegisterUse],
    chosen: domain.Value | None,
    flags: dict,
    ctx: TransferContext,
) -> None:
    """A conditional result: the joined choice where it is known, with the flags of all it read."""
    for reg in destinations:
        value = domain.unknown(reg.width, **flags)
        if chosen is not None and chosen.width == reg.width and not chosen.is_unknown:
            value = replace(chosen, param_source=None, **flags)
        _write_family(state, reg, value, ctx)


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
    state.sp_frame_offset = domain.add(
        state.sp_frame_offset, domain.constant(ctx.ptr_width // 8 + extra, ctx.ptr_width)
    )
    return True


_X86_CONDITIONS = ("e", "ne", "s", "ns", "g", "ge", "l", "le", "a", "ae", "b", "be", "o", "no", "p", "np")

_X86_HANDLERS: dict[str, Handler] = {
    "mov": _x86_mov,
    "movabs": _write_layout_operand,
    "movzx": _x86_movx,
    "movsx": _x86_movx,
    "movsxd": _x86_movx,
    "lea": _x86_lea,
    "add": _x86_addsub,
    "sub": _x86_addsub,
    "inc": _x86_addsub,
    "dec": _x86_addsub,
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
    "nop": _no_state_change,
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


# What the flags of an ALU form state about its operands.
_FLAG_OPERATIONS = {"add": COMPARE_ADD, "sub": COMPARE_SUBTRACT, "and": COMPARE_AND}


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
    if not reads:
        return None
    second = reads[-1]
    value = _read_value(state, second, ctx)
    loc = None if shift is not None or _is_sp(second.family, ctx) else Location.register(second.family)
    return _operand_shifted(value, shift, width), loc


def _linked_slot(state: AbstractState, reg: RegisterUse | None) -> Location | None:
    """The frame slot whose bits one register operand reads whole, if it was loaded from one."""
    link = state.slot_links.get(reg.family) if reg is not None else None
    if link is None or link[1] * 8 != reg.width:
        return None
    return Location.frame_slot(link[0], link[1], state.ptr_width)


def _aarch64_alu(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """add, sub, and, orr, eor and their flag-setting forms."""
    if _write_layout_operand(state, ins, ctx, outcome):
        return True
    destinations = _destinations(ins)
    reads = _non_flag_reads(ins)
    if not reads:
        return False
    operation = _AARCH64_ALU[ins.mnemonic]
    first = reads[0]
    repeated = _repeated_operand(ins, reads)
    width = destinations[0].width if destinations else first.width
    second = _aarch64_second_operand(state, ins, ctx, width)
    if second is None:
        return False
    right, right_loc = second
    right_content: StateValue = right
    if not ins.immediates:
        source = reads[-1]
        if repeated:
            _escape_frame_pointer(state, state.registers.get(source.family))
        elif width == ctx.ptr_width and ins.extras.operand_shift is None:
            # A pointer in the second operand combines as a pointer.
            right_content = _read_content(state, source, ctx)
        elif not _is_sp(source.family, ctx):
            _escape_frame_pointer(state, state.registers.get(source.family))
    if repeated:
        # A register combined with itself is a number.
        left, right_content = _strip_source(_data_value(state, first, ctx)), _strip_source(right)
    elif width == ctx.ptr_width:
        left = _read_content(state, first, ctx)
    else:
        left = _data_value(state, first, ctx)
    if operation in ("add", "sub"):
        result = _arithmetic(state, left, right_content, operation == "sub", width, ctx.ptr_width)
    else:
        if operation == "and":
            left = _masked_operand(state, first.family, left, right_content)
        if isinstance(left, Pointer) and left.region.kind is RegionKind.PARAM:
            # A parameter with a constant added reads as an address in its
            # object. Rounded up to an alignment it is still that parameter's number.
            left = _data_value(state, first, ctx)
        result = _bitwise(state, operation, left, right_content, width)
    left_value = _read_value(state, first, ctx)
    left_loc = None if _is_sp(first.family, ctx) else Location.register(first.family)
    slots = [_linked_slot(state, reg) for reg in (first, reads[1] if len(reads) > 1 else None)]
    link = state.slot_links.get(first.family)
    # ``subs x8, x8, #0`` is how unoptimised code compares with zero: the
    # register keeps its value.
    identity = _writes_flags(ins) and operation in ("add", "sub") and right.as_constant() == 0
    if identity and [dest.family for dest in destinations] == [first.family]:
        result = left
    for dest in destinations:
        _write_family(state, dest, result, ctx)
    if _writes_flags(ins):
        # A destination that is also an operand no longer holds the
        # value the flags compared, unless the operation added or
        # subtracted zero.
        written = set() if identity else {dest.family for dest in destinations}
        if identity and link is not None and first.family in {dest.family for dest in destinations}:
            # ``subs x8, x8, #0`` leaves x8 equal to the slot it was loaded from.
            state.link_slot(first.family, *link)
        if left_loc is not None and left_loc.family in written:
            left_loc = slots[0]
        if right_loc is not None and right_loc.family in written:
            right_loc = slots[1]
        state.flags = CompareFacts(
            kind="cmp",
            left=left_value,
            right=right,
            left_loc=left_loc,
            right_loc=right_loc,
            signed=None,
            operation=_FLAG_OPERATIONS.get(operation, COMPARE_NOTHING),
        )
    return True


def _aarch64_compare(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """cmp and tst, the aliases that write only the flag set."""
    facts = _facts_from(state, ins, ctx, COMPARE_SUBTRACT if ins.mnemonic == "cmp" else COMPARE_AND)
    if facts is None:
        return False
    state.flags = facts
    return True


def _aarch64_compare_negative(
    state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome
) -> bool:
    """cmn with a constant: the comparison with that constant negated.

    Adding a constant sets every flag the way subtracting its negative
    does, apart from zero, whose carry differs. A register operand keeps
    no facts.
    """
    state.flags = None
    operands = [reg for reg in _non_flag_reads(ins) if not _is_flags(reg)]
    if len(operands) != 1 or len(ins.immediates) != 1 or ins.memory:
        return True
    shift = ins.extras.operand_shift
    amount = ins.immediates[0].value << (shift[1] if shift is not None and shift[0] == "lsl" else 0)
    if amount <= 0:
        return True
    left = operands[0]
    state.flags = CompareFacts(
        kind="cmp",
        left=_read_value(state, left, ctx),
        right=domain.constant(-amount, left.width),
        left_loc=Location.register(left.family),
        operation=COMPARE_SUBTRACT,
    )
    return True


def _aarch64_conditional_compare(
    state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome
) -> bool:
    """ccmp: a second comparison where the flags met a condition, else fixed flags."""
    first = state.flags
    relation = ARM_CONDITION_RELATIONS.get(ins.extras.condition or "")
    operands = [reg for reg in _non_flag_reads(ins) if not _is_flags(reg)]
    if first is None or first.chained is not None or relation is None or not operands or not ins.immediates:
        state.flags = None
        return True
    left = operands[0]
    if len(ins.immediates) > 1:
        right, right_loc = domain.constant(ins.immediates[0].value, left.width), None
    elif len(operands) > 1:
        right, right_loc = _read_value(state, operands[1], ctx), Location.register(operands[1].family)
    else:
        state.flags = None
        return True
    second = CompareFacts(
        kind="cmp",
        left=_read_value(state, left, ctx),
        right=right,
        left_loc=Location.register(left.family),
        right_loc=right_loc,
        operation=COMPARE_SUBTRACT,
    )
    state.flags = CompareFacts(
        kind="cmp",
        left=domain.unknown(left.width),
        right=domain.unknown(left.width),
        chained=ChainedCompare(first, relation[0], relation[1], second, int(ins.immediates[-1].value)),
    )
    return True


def _aarch64_adrp(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """adrp and adr: a page or address the model resolved."""
    if _write_layout_operand(state, ins, ctx, outcome):
        return True
    destinations = _destinations(ins)
    resolved = next(
        (imm.resolved_address for imm in reversed(ins.immediates) if imm.resolved_address is not None),
        None,
    )
    if not destinations or resolved is None:
        return False
    _write_family(
        state, destinations[0], Pointer(Region(RegionKind.DATA, resolved), domain.constant(0, ctx.ptr_width)), ctx
    )
    return True


def _aarch64_load_store(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """The single and pair loads and stores, with their writeback.

    A pair access splits its width between its two registers, the first
    register at the lower address. Loaded bits extend to each
    destination in the sense the access names. The vector-length forms
    (the SVE loads and stores and the gathers) refuse here: their
    reach scales with the run-time vector length, so the fixed-slot
    rules below would name a width the binary does not state.
    """
    if len(ins.memory) != 1:
        return False
    mem = ins.memory[0]
    if mem.width is None or mem.count_register is not None or _vl_access(mem):
        return False
    anchor = _address_anchor(state, mem, ctx)
    if mem.direction in WRITES:
        pointer = _resolve_address(state, mem, ctx)
        parts = 2 if ins.mnemonic in ("stp", "stnp") else 1
        size = mem.width // parts
        contents = _stored_contents(state, ins, mem, parts, size, ctx)
        for position, (source, content) in enumerate(contents):
            part = Pointer(pointer.region, domain.add(pointer.offset, domain.constant(position * size, ctx.ptr_width)))
            if source is not None:
                _note_spill(state, part, size, source, ctx)
            _store_through(state, part, size, content, ctx, anchor)
    else:
        destinations = _destinations(ins)
        if not destinations:
            return False
        size = mem.width // len(destinations)
        pointer = _resolve_address(state, mem, ctx)
        if ctx.objc_selector_refs and len(destinations) == 1 and size * 8 == ctx.ptr_width:
            slot = _data_address_of(pointer)
            string_va = ctx.objc_selector_refs.get(slot) if slot is not None else None
            if string_va is not None:
                _write_family(
                    state,
                    destinations[0],
                    Pointer(Region(RegionKind.DATA, string_va), domain.constant(0, ctx.ptr_width)),
                    ctx,
                )
                _apply_writebacks(state, mem, ctx)
                return True
        through = _through_input_flags(state, mem, ctx)
        loads = []
        for position, dest in enumerate(destinations):
            part = Pointer(pointer.region, domain.add(pointer.offset, domain.constant(position * size, ctx.ptr_width)))
            loaded = _with_through(state.load_through(part, size, anchor), through)
            if isinstance(loaded, Pointer) and size * 8 == ctx.ptr_width and dest.width == ctx.ptr_width:
                loads.append((dest, loaded))
                continue
            if state.frame_pointers_read(part, size):
                # Part of a frame pointer, or one a vector register holds.
                state.escape_unknown()
            if isinstance(loaded, domain.Value):
                loads.append((dest, _fit(_fit(loaded, size * 8, False), dest.width, mem.signed)))
            else:
                loads.append((dest, domain.unknown(dest.width, **domain.input_flags(through))))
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
    """csel, cset and kin: the condition picks between the values read."""
    destinations = _destinations(ins)
    if not destinations or ins.memory:
        return False
    picked = [_data_value(state, reg, ctx) for reg in _data_reads(ins)]
    if state.flags is not None:
        picked.extend(v for v in (state.flags.left, state.flags.right) if v is not None)
    flags = _merged_flags(picked)
    chosen = None
    if ins.mnemonic == "csel":
        relation = ARM_CONDITION_RELATIONS.get(ins.extras.condition or "")
        chosen = _selected_value(state, relation, [r for r in _data_reads(ins) if not _is_flags(r)], ctx)
    elif ins.mnemonic == "cset":
        condition = ins.extras.condition or ""
        chosen = _condition_value(state, ARM_CONDITION_RELATIONS.get(condition), condition, destinations)
    _write_choice(state, destinations, chosen, flags, ctx)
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
    # The ARM32 condition field rides on the mnemonic (uxthle); the
    # base names the extension.
    split = split_arm32_mnemonic(ins.mnemonic)
    signed, bits = AARCH64_EXTENDS[split[0] if split else ins.mnemonic]
    value = _data_value(state, operands[0], ctx)
    if ctx.arch == "arm32" and ins.extras.operand_shift is not None:
        # The ARM32 forms rotate their source first (``uxtb r0, r1,
        # ror #8``); the rotated bits are not the value read, so the
        # extension starts from an unknown of the source's width.
        value = domain.unknown(value.width)
    _write_family(state, dest, _extend_from(value, bits, signed, dest.width), ctx)
    return True


def _aarch64_bitfield(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """ubfiz and sbfiz place an extended low field higher up; ubfx and sbfx extract one.

    ``sbfiz x0, x1, #2, #32`` is the sign-extended 32-bit index times four.
    """
    destinations = _destinations(ins)
    operands = _non_flag_reads(ins)
    if not destinations or len(operands) != 1 or len(ins.immediates) != 2:
        return False
    dest = destinations[0]
    low_bit, bits = (int(immediate.value) for immediate in ins.immediates)
    if low_bit < 0 or bits < 1 or low_bit + bits > dest.width:
        return False
    signed = ins.mnemonic.startswith("s")
    if ins.mnemonic.endswith("x"):
        value = _at_width(_data_value(state, operands[0], ctx), dest.width)
        value = _extend_from(domain.shift_right(value, low_bit, signed=False), bits, signed, dest.width)
    else:
        # The field at its own width keeps the bound a compare of it left.
        narrow = operands[0].width != bits and bits == 32
        value = (
            state.register_reading(operands[0].family, 32) if narrow else _data_value(state, operands[0], ctx)
        )
        value = domain.shift_left(_extend_from(value, bits, signed, dest.width), low_bit)
    _write_family(state, dest, _strip_source(value), ctx)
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


def _aarch64_complement(
    state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome
) -> bool:
    """mvn of a register, shifted or not."""
    destinations = _destinations(ins)
    operands = _non_flag_reads(ins)
    if not destinations or len(operands) != 1:
        return False
    width = destinations[0].width
    value = _operand_shifted(_data_value(state, operands[0], ctx), ins.extras.operand_shift, width)
    _write_family(state, destinations[0], domain.complement(value), ctx)
    return True


_AARCH64_HANDLERS: dict[str, Handler] = {
    "mvn": _aarch64_complement,
    "mov": _aarch64_mov,
    "movz": _aarch64_movz,
    "movn": _aarch64_movz,
    "movk": _aarch64_movz,
    **dict.fromkeys(_AARCH64_ALU, _aarch64_alu),
    "cmp": _aarch64_compare,
    "tst": _aarch64_compare,
    "ccmp": _aarch64_conditional_compare,
    "adrp": _aarch64_adrp,
    "adr": _aarch64_adrp,
    **dict.fromkeys(
        ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"),
        _aarch64_unknown_result,
    ),
    "mul": _aarch64_mul,
    "mneg": _aarch64_mul,
    "lsl": _aarch64_shift,
    "ubfiz": _aarch64_bitfield,
    "sbfiz": _aarch64_bitfield,
    "ubfx": _aarch64_bitfield,
    "sbfx": _aarch64_bitfield,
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
    "cmn": _aarch64_compare_negative,
    **dict.fromkeys(("cbz", "cbnz", "b", "br", "ret"), _no_state_change),
    "bl": _aarch64_unknown_result,
    "blr": _aarch64_unknown_result,
}
for _cond in ("eq", "ne", "lt", "le", "gt", "ge", "lo", "ls", "hi", "hs", "mi", "pl", "vs", "vc", "al"):
    _AARCH64_HANDLERS[f"b.{_cond}"] = _no_state_change


# -- i386 position-independent code ------------------------------------------

# The register families an x86 ``mov reg, [esp]; ret`` thunk can load,
# by the ModRM reg field, for the i386 position-independent base.
_I386_THUNK_REGS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")


def i386_pic_thunk_register(ins: Instruction, ctx: TransferContext) -> str | None:
    """The register an i386 ``mov reg, [esp]; ret`` thunk loads, or None.

    The thunk is recognised from its own four bytes, never from its
    name, so a stripped twin that lost the ``__x86.get_pc_thunk``
    symbol behaves the same way. The ``call`` to it pushes a return
    address, the thunk loads it into one register and returns, so the
    net effect on the caller's state is that register holding the
    address of the instruction after the call.
    """
    memory = ctx.memory
    if (
        memory is None
        or ctx.arch != "i386"
        or ins.kind is not InstructionKind.CALL
        or ins.target is None
    ):
        return None
    code = memory.read_memory(ins.target, 4)
    if not code or len(code) != 4:
        return None
    if code[0] != 0x8B or code[2] != 0x24 or code[3] != 0xC3 or (code[1] & 0xC7) != 0x04:
        return None
    return _I386_THUNK_REGS[(code[1] >> 3) & 7]


def step_call_next(state: AbstractState, ins: Instruction, ctx: TransferContext) -> None:
    """A call whose target is the next instruction, and the i386 PIC thunk.

    The hardware pushes the return address and runs at the target,
    which is the instruction after the call; on i386 the ``pop`` that
    follows reads that address back, and the ``add`` after it turns the
    register into the GOT base. The push writes the constant here, so
    the pop loads it and the base register ends at a constant the data
    references resolve against. The ``mov reg, [esp]; ret`` thunk
    changes only the register it names and leaves the stack pointer
    where the call found it. Every other architecture keeps the
    conservative step it has always taken here.
    """
    if ctx.arch == "i386" and i386_pic_thunk_register(ins, ctx) is not None:
        thunk = i386_pic_thunk_register(ins, ctx)
        state.write_register(thunk, domain.constant(ins.address + ins.size, ctx.ptr_width))
        state.flags = None
        return
    if ctx.arch == "i386" and ins.target == ins.address + ins.size:
        width = ctx.ptr_width
        top = domain.add(state.sp_frame_offset, domain.constant(-(width // 8), width))
        state.sp_frame_offset = top
        state.store_through(
            Pointer(Region(RegionKind.FRAME), top),
            width // 8,
            domain.constant(ins.address + ins.size, width),
        )
        state.flags = None
        return
    step_conservatively(state, ins, ctx)


# -- ARM32 --------------------------------------------------------------------


def _arm32_mov(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """mov and mvn: a register, an immediate, or the shifted form.

    A shifted register second operand (``mov r0, r1, lsl #3``) reads
    through the operand shift; ``mvn`` writes the bitwise complement,
    which the domain does not carry, so its result is unknown.
    """
    destinations = _destinations(ins)
    if not destinations or ins.memory:
        return False
    dest = destinations[0]
    if ins.mnemonic.startswith("mvn"):
        for reg in _data_reads(ins):
            _data_value(state, reg, ctx)
        _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    if ins.immediates:
        _write_family(state, dest, domain.constant(ins.immediates[-1].value, dest.width), ctx)
        return True
    sources = _non_flag_reads(ins)
    if not sources:
        return False
    source = sources[0]
    value = _pc_or_value(state, ins, ctx, source)
    shifted = _arm32_shifted_value(state, ins, ctx, value, source)
    if source.family == "pc":
        # The program counter reads its resolved address, never a cell
        # an earlier write may have left behind.
        content = shifted
    elif source.width == ctx.ptr_width and ins.extras.operand_shift is None:
        content = _read_content(state, source, ctx)
    else:
        content = shifted
    _write_family(state, dest, content, ctx)
    return True


def _arm32_shifted_value(
    state: AbstractState,
    ins: Instruction,
    ctx: TransferContext,
    value: domain.Value,
    source: RegisterUse,
) -> domain.Value:
    """A register operand after its shift, at its own width.

    ``lsl``, ``lsr``, ``asr`` and ``ror`` by an immediate shift the
    value; a register shift amount, or ``rrx``, leaves it unknown. An
    unshifted operand reads at its own width.
    """
    shift = ins.extras.operand_shift
    if shift is None:
        return value
    kind, amount = shift
    width = value.width
    if kind == "lsl":
        return domain.shift_left(value, amount)
    if kind == "lsr":
        return domain.shift_right(value, amount, signed=False)
    if kind == "asr":
        return domain.shift_right(value, amount, signed=True)
    return domain.unknown(width)


# The ARM32 ALU forms: the operation and whether it subtracts. ``bic``
# subtracts nothing the domain states, and ``rsb`` reverses its
# operands.
_ARM32_ALU = {
    "add": ("add", False),
    "sub": ("sub", False),
    "and": ("and", False),
    "orr": ("or", False),
    "eor": ("xor", False),
    "bic": ("bic", False),
    "rsb": ("sub", True),
}


def _arm32_alu(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """add, sub, and, orr, eor, bic, rsb and their flag-setting forms.

    The flexible second operand shifts before it combines; a flag
    setting form leaves the comparison facts the branch narrowing
    reads, with the operand locations only where no shift moved the
    value.
    """
    destinations = _destinations(ins)
    reads = _non_flag_reads(ins)
    if not reads:
        return False
    operation, reverse = _ARM32_ALU[_base_of(ins)]
    first = reads[0]
    width = destinations[0].width if destinations else first.width
    right_value, right_loc, shifted = _arm32_second_operand(state, ins, ctx, width)
    if right_value is None:
        return False
    if first.family == "pc" and ins.extras.pc_value is not None:
        # ``add r0, pc, r0`` builds an address: the program counter
        # reads the instruction address plus 8 in ARM state, plus 4 in
        # Thumb state, which the decoder resolves. The position
        # independent code builds its GOT base with this form, and its
        # arithmetic runs from the unrounded read the decoder gives.
        left = domain.constant(ins.extras.pc_value, first.width)
    elif _repeated_operand(ins, reads):
        # A register combined with itself is a number.
        left = _strip_source(_data_value(state, first, ctx))
    else:
        left = _read_content(state, first, ctx) if width == ctx.ptr_width else _data_value(state, first, ctx)
    right: StateValue = right_value
    if _repeated_operand(ins, reads):
        _escape_frame_pointer(state, state.registers.get(first.family))
        right = _strip_source(right_value)
    elif not ins.immediates and not shifted and width == ctx.ptr_width:
        source = reads[1]
        # The program counter's resolved address already sits in the
        # second operand; reading it again as a register loses it.
        if source.family != "pc" and source.width == ctx.ptr_width:
            right = _read_content(state, source, ctx)
        elif not _is_sp(source.family, ctx) and source.family != "pc":
            _escape_frame_pointer(state, state.registers.get(source.family))
    if operation in ("add", "sub"):
        if reverse:
            result = _arithmetic(state, right, left, True, width, ctx.ptr_width)
        else:
            result = _arithmetic(state, left, right, operation == "sub", width, ctx.ptr_width)
    elif operation == "bic":
        result = _bitwise(state, "and", left, domain.unknown(width), width)
    else:
        result = _bitwise(state, operation, left, right, width)
    left_value = _pc_or_value(state, ins, ctx, first)
    slots = [_linked_slot(state, reg) for reg in (first, reads[1] if len(reads) > 1 else None)]
    link = state.slot_links.get(first.family)
    # ``subs x8, x8, #0`` is how unoptimised code compares with zero: the
    # register keeps its value.
    adds = operation in ("add", "sub") and not reverse
    identity = _writes_flags(ins) and adds and right_value.as_constant() == 0
    if identity and [dest.family for dest in destinations] == [first.family]:
        result = left
    for dest in destinations:
        _write_family(state, dest, result, ctx)
    if _writes_flags(ins):
        left_loc = None if _is_sp(first.family, ctx) else Location.register(first.family)
        written = set() if identity else {dest.family for dest in destinations}
        if identity and link is not None and first.family in {dest.family for dest in destinations}:
            # ``subs x8, x8, #0`` leaves x8 equal to the slot it was loaded from.
            state.link_slot(first.family, *link)
        if left_loc is not None and left_loc.family in written:
            left_loc = slots[0]
        if right_loc is not None and right_loc.family in written:
            right_loc = slots[1]
        if reverse:
            # rsbs sets the flags from the second operand minus the
            # first, so the facts compare them in that order.
            left_value, right_value = right_value, left_value
            left_loc, right_loc = right_loc, left_loc
        kept = right_value.as_constant() if operation == "bic" else None
        if kept is not None:
            # A bit clear is an AND with the operand's complement.
            operation = "and"
            right_value, right_loc = domain.constant(~kept, width), None
        state.flags = CompareFacts(
            kind="cmp",
            left=left_value,
            right=right_value,
            left_loc=left_loc,
            right_loc=right_loc,
            signed=None,
            operation=_FLAG_OPERATIONS.get(operation, COMPARE_NOTHING),
        )
    return True


def _base_of(ins: Instruction) -> str:
    """The ALU form's base mnemonic, condition and width marks apart."""
    split = split_arm32_mnemonic(ins.mnemonic)
    return split[0] if split is not None else ins.mnemonic


def _pc_or_value(
    state: AbstractState, ins: Instruction, ctx: TransferContext, reg: RegisterUse
) -> domain.Value:
    """What a register operand reads, the program counter included.

    An explicit ``pc`` source reads the instruction address plus 8 in
    ARM state and plus 4 in Thumb state, which the decoder resolves
    into ``pc_value``.
    """
    if reg.family == "pc" and ins.extras.pc_value is not None:
        return domain.constant(ins.extras.pc_value, reg.width)
    return _read_value(state, reg, ctx)


def _arm32_second_operand(
    state: AbstractState, ins: Instruction, ctx: TransferContext, width: int
) -> tuple[domain.Value | None, Location | None, bool]:
    """The second source of an ALU form after its shift, and its location.

    The location is kept only when no shift changed the value. The
    program counter reads through the decoder's resolved address, and
    a shifted operand is no longer the value its register holds.
    """
    reads = _non_flag_reads(ins)
    shift = ins.extras.operand_shift
    if ins.immediates:
        value = domain.constant(ins.immediates[-1].value, width)
        return value, None, shift is not None
    if not reads:
        return None, None, False
    second = reads[-1]
    value = _pc_or_value(state, ins, ctx, second)
    value = _arm32_shifted_value(state, ins, ctx, value, second)
    loc = (
        None
        if shift is not None or _is_sp(second.family, ctx) or second.family == "pc"
        else Location.register(second.family)
    )
    return value, loc, shift is not None


def _arm32_compare(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """cmp, tst and teq: the state's flags facts carry the operands."""
    base = _base_of(ins)
    if base == "teq":
        # teq sets the flags from an exclusive or, which no comparison
        # fact states: ``teq r0, r0`` always sets Z. The flags end.
        return True
    operation = COMPARE_SUBTRACT if base == "cmp" else COMPARE_AND
    facts = _facts_from(state, ins, ctx, operation)
    if facts is None:
        return False
    state.flags = facts
    return True


def _arm32_shift(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """lsl, lsr, asr and ror by an immediate; by a register it is unknown."""
    destinations = _destinations(ins)
    operands = _non_flag_reads(ins)
    if not destinations or not ins.immediates or not operands:
        if destinations:
            for reg in _data_reads(ins):
                _data_value(state, reg, ctx)
            for dest in destinations:
                _write_family(state, dest, domain.unknown(dest.width), ctx)
            return True
        return False
    dest = destinations[0]
    left = _at_width(_data_value(state, operands[0], ctx), dest.width)
    operation = {"lsl": "shl", "lsr": "shr", "asr": "sar"}.get(_base_of(ins))
    if operation is None:
        _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    _write_family(state, dest, _shift(operation, left, ins.immediates[-1].value), ctx)
    return True


def _arm32_movw(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """movw and movt, the halfword constants of an address.

    ``movw`` writes its immediate into the low half and clears the
    high half; ``movt`` merges into the high half and keeps the low
    one. A ``movw``/``movt`` pair leaves the whole 32-bit constant in
    the register, which is how a data address is built without a
    literal pool.
    """
    destinations = _destinations(ins)
    if not destinations or not ins.immediates:
        return False
    dest = destinations[0]
    value = ins.immediates[0].value & 0xFFFF
    if ins.mnemonic.startswith("movt"):
        current = _read_value(state, dest, ctx)
        if current.is_constant:
            merged = (current.as_constant() & 0xFFFF) | (value << 16)
            _write_family(state, dest, domain.constant(merged, dest.width), ctx)
        else:
            _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    _write_family(state, dest, domain.constant(value, dest.width), ctx)
    return True


def _mapped_word(pointer: Pointer, size: int, ctx: TransferContext) -> domain.Value | None:
    """The word a load reads at an address the binary itself maps.

    A 32-bit address the code builds from its own constants (a GOT
    base register, a movw/movt pair) reaches the binary's own slots,
    whose content the file carries once the linker filled it. The
    word is read out of the same view the literal pools use. The
    64-bit targets keep the conservative reading their observations
    have always carried.
    """
    if ctx.ptr_width != 32 or ctx.memory is None or not 0 < size <= 8:
        return None
    offset = pointer.offset.as_constant()
    if offset is None:
        return None
    kind = pointer.region.kind
    if kind is RegionKind.DATA:
        key = pointer.region.key
        if not isinstance(key, int):
            return None
        address = key + offset
    elif kind is RegionKind.UNKNOWN:
        address = offset
    else:
        return None
    return _immutable_word(ctx, address, size)


def _immutable_word(ctx: TransferContext, address: int, size: int) -> domain.Value | None:
    """The constant the binary holds at ``address``, where nothing can change it.

    Only bytes the program can never see differ from the file qualify:
    read-only data, and RELRO data no load-time relocation rewrites
    other than a relative one. A writable global is read by the
    program after any other code may have stored to it, so its file
    bytes are no fact. A view without the question answers nothing.
    """
    reader = getattr(ctx.memory, "immutable_bytes", None)
    if reader is None:
        return None
    address &= (1 << ctx.ptr_width) - 1
    word = reader(address, size)
    if not word or len(word) != size:
        return None
    return domain.constant(int.from_bytes(word, "little"), size * 8)


def _arm32_load_store(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """The single loads and stores, ``ldrd`` and ``strd``, and the pools.

    A pair access splits its width between its two registers, the
    first register at the lower address. A load whose base is the
    program counter reads its word out of the binary's literal pool,
    through the same memory view the jump-table readers use; the
    constant it yields is exact, and an address it names lands in the
    data region only where the binary maps it.
    """
    if len(ins.memory) != 1:
        return False
    mem = ins.memory[0]
    if mem.width is None or mem.count_register is not None:
        return False
    pair = _base_of(ins) in ("ldrd", "strd")
    anchor = _address_anchor(state, mem, ctx)
    through = None if mem.direction in WRITES else _through_input_flags(state, mem, ctx)
    if mem.direction in WRITES:
        pointer = _resolve_address(state, mem, ctx)
        sources = _stored_sources(state, ins, mem, pair, ctx)
        size = mem.width // max(len(sources), 1)
        for position, (source, content) in enumerate(sources):
            part = Pointer(
                pointer.region, domain.add(pointer.offset, domain.constant(position * size, ctx.ptr_width))
            )
            if source is not None:
                _note_spill(state, part, size, source, ctx)
            _store_through(state, part, size, content, ctx, anchor)
    else:
        destinations = _destinations(ins)
        if not destinations:
            return False
        size = mem.width // len(destinations)
        pointer = _resolve_address(state, mem, ctx)
        loads = []
        for position, dest in enumerate(destinations):
            part = Pointer(
                pointer.region, domain.add(pointer.offset, domain.constant(position * size, ctx.ptr_width))
            )
            pool = _literal_pool_value(state, mem, size, dest, ctx, position)
            if pool is None:
                pool = _got_relative_value(state, ins, mem, size, dest, ctx, position)
            if pool is not None:
                loads.append((dest, pool))
                continue
            loaded = _with_through(state.load_through(part, size, anchor), through)
            if isinstance(loaded, Pointer) and size * 8 == ctx.ptr_width and dest.width == ctx.ptr_width:
                loads.append((dest, loaded))
                continue
            if isinstance(loaded, domain.Value) and loaded.is_unknown:
                word = _mapped_word(part, size, ctx)
                if word is not None:
                    loads.append(
                        (dest, domain.with_input_flags(_fit(word, dest.width, mem.signed), domain.input_flags(loaded)))
                    )
                    continue
            if state.frame_pointers_read(part, size):
                # Part of a frame pointer, or one a vector register holds.
                state.escape_unknown()
            if isinstance(loaded, domain.Value):
                loads.append((dest, _fit(_fit(loaded, size * 8, False), dest.width, mem.signed)))
            else:
                loads.append((dest, domain.unknown(dest.width, **domain.input_flags(through))))
        for dest, content in loads:
            _write_family(state, dest, content, ctx)
    _apply_writebacks(state, mem, ctx)
    return True


def _stored_sources(
    state: AbstractState, ins: Instruction, mem: MemoryAccess, pair: bool, ctx: TransferContext
) -> list[tuple[RegisterUse | None, StateValue]]:
    """What each register of a single, pair or ``strd`` store puts in memory.

    The model lists each register family once; a register stored twice
    shows once. A stored register that is also the base shows once, so
    its slot is the base's own content and the other slot keeps what
    it can read.
    """
    parts = 2 if pair else 1
    size = (mem.width or (ctx.ptr_width // 8) * parts) // parts
    data = _data_reads(ins)
    if len(data) == parts:
        return [(source, _read_content(state, source, ctx)) for source in data]
    base = mem.base
    base_is_data = (
        base is not None
        and not _is_sp(base.family, ctx)
        and mem.index is None
        and mem.offset_register is None
    )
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


def _literal_pool_value(
    state: AbstractState,
    mem: MemoryAccess,
    size: int,
    dest: RegisterUse,
    ctx: TransferContext,
    position: int = 0,
) -> domain.Value | None:
    """The constant a literal-pool load reads out of the binary.

    The load's resolved address names the pool word; the word is read
    from the binary the jump tables are read through, and the value is
    the exact constant the code loaded. A word outside the mapped
    bytes, or a destination the engine reads as an integer only
    sometimes, leaves the load at its conservative reading.
    """
    if mem.pc_relative_address is None or ctx.memory is None:
        return None
    if dest.family == "pc" or dest.width > ctx.ptr_width:
        return None
    word = _immutable_word(ctx, mem.pc_relative_address + position * size, size)
    if word is None:
        return None
    return _fit(word, dest.width, mem.signed)


def _block_store_sources(
    state: AbstractState, ins: Instruction, mem: MemoryAccess, count: int, ctx: TransferContext
) -> list[tuple[RegisterUse | None, StateValue]]:
    """What each register of a block store puts in memory.

    The list's registers sit in ascending address order. The model
    hides the base of a ``push`` behind the list and names every other
    register as a data read; when the reads do not account for all
    ``count`` registers, a member the model hid among them included,
    every slot goes out unknown, which is the reading that cannot
    misplace a register.
    """
    named = _data_reads(ins)
    if len(named) != count:
        return [(None, domain.unknown(32))] * count
    return [(source, _read_content(state, source, ctx)) for source in named]


def _got_relative_value(
    state: AbstractState,
    ins: Instruction,
    mem: MemoryAccess,
    size: int,
    dest: RegisterUse,
    ctx: TransferContext,
    position: int = 0,
) -> domain.Value | None:
    """The word a load through the program counter and a register reads.

    The position-independent form ``ldr rN, [pc, rN]`` adds the offset
    the previous literal-pool load left in the register to the
    instruction address plus 8 (ARM state) or 4 (Thumb state), and
    reads the word there: a GOT entry holds the data address the code
    reaches the global through. The word is read out of the binary the
    literal pools are, and the value it carries lands in the data
    region only where the binary maps it.
    """
    if (
        mem.base is None
        or mem.base.family != "pc"
        or ins.extras.pc_value is None
        or mem.index is None
        or mem.offset_register is not None
        or mem.displacement
        or mem.scale != 1
        or mem.offset_subtract
        or mem.shift_op
        or ctx.memory is None
    ):
        return None
    if dest.family == "pc" or dest.width > ctx.ptr_width:
        return None
    index = state.register_reading(mem.index.family, mem.index.width).as_constant()
    if index is None:
        return None
    # A slot the loader fills (a GLOB_DAT for a symbol another module
    # may define) is no fact: the immutable read refuses it.
    word = _immutable_word(ctx, ins.extras.pc_value + index + position * size, size)
    if word is None:
        return None
    return _fit(word, dest.width, mem.signed)


def _arm32_block(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """push, pop, stm and ldm: the register lists, writeback included.

    The block transfer is one access over the whole list, whose width
    the decoder carries; the registers sit in ascending address order,
    the list's first register at the lowest address the access covers.
    A list that names ``pc`` returns or jumps: the loaded value goes
    where control does, not into a register cell.
    """
    if len(ins.memory) != 1:
        return False
    mem = ins.memory[0]
    if mem.width is None:
        return False
    if mem.width % 4:
        return False
    # One word per register of the list; the width the decoder carries
    # names the whole block.
    count = mem.width // 4
    size = 4
    destinations = [dest for dest in _destinations(ins) if dest.family != "pc"]
    sources = _block_store_sources(state, ins, mem, count, ctx)
    through = None if mem.direction in WRITES else _through_input_flags(state, mem, ctx)
    if mem.direction in WRITES:
        pointer = _resolve_address(state, mem, ctx)
        for position, (source, content) in enumerate(sources):
            part = Pointer(
                pointer.region, domain.add(pointer.offset, domain.constant(position * size, ctx.ptr_width))
            )
            if source is not None:
                _note_spill(state, part, size, source, ctx)
            _store_through(state, part, size, content, ctx)
    else:
        pointer = _resolve_address(state, mem, ctx)
        for position, dest in enumerate(destinations):
            part = Pointer(
                pointer.region, domain.add(pointer.offset, domain.constant(position * size, ctx.ptr_width))
            )
            if dest.family == "pc":
                # Control lands on the loaded value; no register cell
                # keeps it, and a frame pointer among the slots the
                # read covers still escapes if the read cannot return
                # it whole.
                if state.frame_pointers_read(part, size):
                    state.escape_unknown()
                continue
            loaded = _with_through(state.load_through(part, size), through)
            if isinstance(loaded, Pointer) and size * 8 == ctx.ptr_width and dest.width == ctx.ptr_width:
                _write_family(state, dest, loaded, ctx)
                continue
            if state.frame_pointers_read(part, size):
                state.escape_unknown()
            if isinstance(loaded, domain.Value):
                _write_family(state, dest, _fit(_fit(loaded, size * 8, False), dest.width, mem.signed), ctx)
            else:
                _write_family(state, dest, domain.unknown(dest.width, **domain.input_flags(through)), ctx)
    _apply_writebacks(state, mem, ctx)
    return True


_ARM32_HANDLERS: dict[str, Handler] = {
    "mov": _arm32_mov,
    "mvn": _arm32_mov,
    "movw": _arm32_movw,
    "movt": _arm32_movw,
    **dict.fromkeys(_ARM32_ALU, _arm32_alu),
    "cmp": _arm32_compare,
    "tst": _arm32_compare,
    "teq": _arm32_compare,
    # adr resolves a label address the decoder carries, the way adrp
    # and adr do on AArch64.
    "adr": _aarch64_adrp,
    "lsl": _arm32_shift,
    "lsr": _arm32_shift,
    "asr": _arm32_shift,
    "ror": _arm32_shift,
    "rrx": _arm32_shift,
    **dict.fromkeys(AARCH64_EXTENDS, _aarch64_extend),
    "ldr": _arm32_load_store,
    "ldrb": _arm32_load_store,
    "ldrh": _arm32_load_store,
    "ldrsb": _arm32_load_store,
    "ldrsh": _arm32_load_store,
    "str": _arm32_load_store,
    "strb": _arm32_load_store,
    "strh": _arm32_load_store,
    "ldrd": _arm32_load_store,
    "strd": _arm32_load_store,
    "push": _arm32_block,
    "pop": _arm32_block,
    "stm": _arm32_block,
    "stmib": _arm32_block,
    "stmdb": _arm32_block,
    "ldm": _arm32_block,
    "ldmib": _arm32_block,
    "ldmdb": _arm32_block,
    # cmn writes only the flags, and keeps no facts. cbz and cbnz
    # carry their own comparison, which the branch narrowing reads.
    **dict.fromkeys(("cmn", "b", "bx", "bxj", "nop", "it", "cbz", "cbnz", "dmb", "dsb", "isb"), _no_state_change),
}


# -- RISC-V 64 ---------------------------------------------------------------


# The RISC-V word forms: the operation computes at 32 bits and the result
# sign-extends into the 64-bit register (``addiw rd, rs, 0`` is ``sext.w``).
_RISCV_WORD_FORMS = frozenset(
    {
        "addw", "addiw", "subw", "mulw", "negw", "divw", "divuw", "remw", "remuw",
        "slliw", "srliw", "sraiw", "sllw", "srlw", "sraw",
    }
)

# The register-immediate and register-register logic and arithmetic, by
# the operation they perform. A RISC-V form never mixes its operand
# kinds: an entry with an immediate in the printed form is one of
# these, a form of two registers the other, so the handler tells the
# immediate forms by the immediate alone.
_RISCV_ALU_OPS = {
    "add": "add",
    "addi": "add",
    "addw": "add",
    "addiw": "add",
    "sub": "sub",
    "subw": "sub",
    "and": "and",
    "andi": "and",
    "or": "or",
    "ori": "or",
    "xor": "xor",
    "xori": "xor",
}

# The shifts by an immediate or a register amount.
_RISCV_SHIFTS = {
    "sll": "shl",
    "slli": "shl",
    "srl": "shr",
    "srli": "shr",
    "sra": "sar",
    "srai": "sar",
    "sllw": "shl",
    "slliw": "shl",
    "srlw": "shr",
    "srliw": "shr",
    "sraw": "sar",
    "sraiw": "sar",
}

# The narrowing extensions, by the sense and the bits they read.
_RISCV_EXTENDS = {
    "sext.w": (True, 32),
    "sext.b": (True, 8),
    "sext.h": (True, 16),
    "zext.b": (False, 8),
    "zext.h": (False, 16),
    "zext.w": (False, 32),
}

# The branch pseudos that compare one register against zero, with the
# operator and the signedness of the comparison. The canonical forms
# (``beq`` and kin) name both registers, and the operator map in the
# driver carries their conditions.
_RISCV_ZERO_BRANCHES = {
    "beqz": ("==", False),
    "bnez": ("!=", False),
    "blez": ("<=", True),
    "bgez": (">=", True),
    "bltz": ("<", True),
    "bgtz": (">", True),
}


def _register_branch_facts(
    state: AbstractState, ins: Instruction, ctx: TransferContext, zero_forms: frozenset[str]
) -> CompareFacts | None:
    """What a branch of the no-flags architectures compares.

    RISC-V and MIPS branches carry their comparison on the instruction
    alone: no flags register stands behind them, so the facts the
    driver narrows with come from the branch and leave the state
    alone. The zero pseudos (RISC-V ``beqz``, MIPS ``beqz``) compare
    their one register against zero; the canonical forms compare their
    two registers in the order printed, whose mnemonics state the
    relation directly. A canonical form whose other register was x0 or
    $zero says nothing (which of the printed operands the zero register
    stood in is lost when the model drops it), and so does a form the
    table does not name.
    """
    reads = _non_flag_reads(ins)
    if not reads:
        return None
    if ins.mnemonic in zero_forms:
        loc = None if _is_sp(reads[0].family, ctx) else Location.register(reads[0].family)
        return CompareFacts(
            kind="cmp",
            left=_read_value(state, reads[0], ctx),
            right=domain.constant(0, reads[0].width),
            left_loc=loc,
            signed=None,
            operation=COMPARE_SUBTRACT,
        )
    if len(reads) < 2:
        return None
    loc = None if _is_sp(reads[0].family, ctx) else Location.register(reads[0].family)
    other = None if _is_sp(reads[1].family, ctx) else Location.register(reads[1].family)
    return CompareFacts(
        kind="cmp",
        left=_read_value(state, reads[0], ctx),
        right=_read_value(state, reads[1], ctx),
        left_loc=loc,
        right_loc=other,
        signed=None,
        operation=COMPARE_SUBTRACT,
    )


def riscv_branch_facts(state: AbstractState, ins: Instruction, ctx: TransferContext) -> CompareFacts | None:
    """What a RISC-V conditional branch compares."""
    return _register_branch_facts(state, ins, ctx, frozenset(_RISCV_ZERO_BRANCHES))


_MIPS_ZERO_BRANCHES = frozenset(
    {"beqz", "bnez", "beqzl", "bnezl", "bgez", "bgezal", "bgtz", "blez", "bltz", "bltzal",
     "bgezl", "bgezall", "bgtzl", "blezl", "bltzl", "bltzall", "beqzc", "bnezc"}
)


def mips_branch_facts(state: AbstractState, ins: Instruction, ctx: TransferContext) -> CompareFacts | None:
    """What a MIPS conditional branch compares.

    The zero pseudos (``beqz`` and kin) read one register, and the
    two-register forms read both in the order printed. The FP condition
    branches (``bc1f`` and kin) read a condition bit of width zero,
    which the model keeps out of the register reads, so they compare
    nothing the driver could narrow with.
    """
    return _register_branch_facts(state, ins, ctx, _MIPS_ZERO_BRANCHES)


def _riscv_move(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """mv, li and lui: a register copy or a constant.

    A move whose printed source was x0 reads constant zero, the way
    ``mv rd, zero`` spells it.
    """
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    if ins.immediates:
        _write_family(state, dest, domain.constant(ins.immediates[-1].value, dest.width), ctx)
        return True
    sources = _non_flag_reads(ins)
    if not sources:
        _write_family(state, dest, domain.constant(0, dest.width), ctx)
        return True
    _write_family(state, dest, _read_content(state, sources[0], ctx), ctx)
    return True


def _riscv_auipc(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """auipc: the PC-relative base the decoder resolved.

    The destination reads as a pointer to the data object at the
    address the instruction computes, the way AArch64's ``adrp`` does.
    """
    destinations = _destinations(ins)
    resolved = next(
        (imm.resolved_address for imm in ins.immediates if imm.resolved_address is not None),
        None,
    )
    if not destinations or resolved is None:
        return False
    _write_family(
        state, destinations[0], Pointer(Region(RegionKind.DATA, resolved), domain.constant(0, ctx.ptr_width)), ctx
    )
    return True


def _source_operands(ins: Instruction, zero_names: frozenset[str]) -> list[RegisterUse | None] | None:
    """The register operands after the destination, by printed position.

    The model omits the zero register from the reads and deduplicates a
    register named twice, so the reads alone cannot say which operand
    slot a register fills: ``add a0, a1, zero`` and ``add a0, a1, a1``
    both show the one read ``a1``. This reads the operand text instead.
    A slot that was the zero register is ``None``, a register is its
    read, and an immediate fills no slot. A token the text does not let
    the model resolve answers ``None`` for the whole list, and the
    caller leaves its result unknown.
    """
    tokens = [t.strip().lower() for t in ins.operand_text.split(",")]
    by_name = {r.name: r for r in _non_flag_reads(ins)}
    slots: list[RegisterUse | None] = []
    for token in tokens[1:]:
        if token in zero_names:
            slots.append(None)
        elif token in by_name:
            slots.append(by_name[token])
        else:
            try:
                int(token, 0)
            except ValueError:
                return None
    return slots


_RISCV_ZERO_NAMES = frozenset({"zero", "x0"})
_MIPS_ZERO_NAMES = frozenset({"$zero", "$0"})


def _slot_value(
    state: AbstractState,
    slot: RegisterUse | None,
    width: int,
    ctx: TransferContext,
    content: bool = False,
    plain: bool = False,
):
    """The value of one operand slot: constant zero for the zero register.

    ``content`` keeps a pointer whole, ``plain`` reads the integer
    without treating the read as a use that escapes a frame pointer (a
    comparison against zero), and neither is the arithmetic reading.
    """
    if slot is None:
        return domain.constant(0, width)
    if content:
        return _read_content(state, slot, ctx)
    return _read_value(state, slot, ctx) if plain else _data_value(state, slot, ctx)


def _riscv_alu(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """add, sub, and, or, xor, the shifts, and their word forms.

    A word form computes at 32 bits and sign-extends into the register;
    the printed operand that was x0 reads constant zero. An ``addi``
    the decoder resolved against an ``auipc`` (the ``la`` idiom) names
    the data object at the address the pair built.
    """
    destinations = _destinations(ins)
    if not destinations:
        # The destination was x0, whose writes the register file discards.
        return True
    dest = destinations[0]
    if ins.mnemonic == "addi" and ins.pc_relative_target is not None:
        _write_family(
            state, dest, Pointer(Region(RegionKind.DATA, ins.pc_relative_target), domain.constant(0, ctx.ptr_width)), ctx
        )
        return True
    word = ins.mnemonic in _RISCV_WORD_FORMS
    width = 32 if word else ctx.ptr_width
    arithmetic = ins.mnemonic in _RISCV_ALU_OPS
    slots = _source_operands(ins, _RISCV_ZERO_NAMES)
    if slots is None or len(slots) != (1 if ins.immediates else 2):
        _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    full = arithmetic and width == ctx.ptr_width
    left = _slot_value(state, slots[0], width, ctx, full)
    if ins.immediates:
        right = domain.constant(ins.immediates[-1].value, width)
    else:
        right = _slot_value(state, slots[1], width, ctx, full)
    if arithmetic:
        operation = _RISCV_ALU_OPS[ins.mnemonic]
        if operation in ("add", "sub"):
            result = _arithmetic(state, left, right, operation == "sub", width, ctx.ptr_width)
        else:
            result = _bitwise(state, operation, left, right, width)
    else:
        operation = _RISCV_SHIFTS[ins.mnemonic]
        count = right.as_constant() if isinstance(right, domain.Value) else None
        if count is None:
            result = domain.unknown(width, **_content_flags(left))
        else:
            # The shift amount wraps to its register width's bits.
            count &= 63 if width == 64 else 31
            shifted = _at_width(left, width) if isinstance(left, domain.Value) else domain.unknown(width)
            result = _shift(operation, shifted, count) if count else shifted
    if isinstance(result, domain.Value) and width != dest.width:
        result = domain.sign_extend(_at_width(result, width), dest.width)
    _write_family(state, dest, result, ctx)
    return True


def _riscv_slt(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """slt, sltu, their immediates, and the zero and sign pseudos.

    The comparison decides between the constants 0 and 1 whenever the
    operands' ranges settle it, and the destination reads unknown where
    they do not.
    """
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    mnemonic = ins.mnemonic
    slots = _source_operands(ins, _RISCV_ZERO_NAMES)
    pseudo = mnemonic in ("seqz", "snez", "sltz", "sgtz")
    if slots is None or len(slots) != (1 if pseudo or ins.immediates else 2):
        _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    width = ctx.ptr_width
    zero = domain.constant(0, width)
    if mnemonic in ("seqz", "snez"):
        op, signed = ("==" if mnemonic == "seqz" else "!="), False
        left, right = _slot_value(state, slots[0], width, ctx, plain=True), zero
    elif mnemonic in ("sltz", "sgtz"):
        op, signed = ("<" if mnemonic == "sltz" else ">"), True
        left, right = _slot_value(state, slots[0], width, ctx, plain=True), zero
    else:
        op, signed = "<", mnemonic in ("slt", "slti")
        left = _slot_value(state, slots[0], width, ctx)
        if ins.immediates:
            # sltiu's immediate is sign-extended to the register width
            # before the unsigned compare; the constant holds the same
            # bit pattern either way.
            right = domain.constant(ins.immediates[-1].value, width)
        else:
            right = _slot_value(state, slots[1], width, ctx)
    decided = domain.compare(left, op, right, signed=signed)
    value = (
        domain.constant(1, dest.width)
        if decided is True
        else domain.constant(0, dest.width) if decided is False else domain.unknown(dest.width, **_content_flags(left))
    )
    _write_family(state, dest, value, ctx)
    return True


def _riscv_extend(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """sext and zext: the low bits of the source, extended in their sense."""
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    reads = _non_flag_reads(ins)
    signed, bits = _RISCV_EXTENDS[ins.mnemonic]
    value = _data_value(state, reads[0], ctx) if reads else domain.constant(0, dest.width)
    _write_family(state, dest, _extend_from(value, bits, signed, dest.width), ctx)
    return True


def _riscv_neg(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """neg and negw: zero minus the source; the word form wraps at 32 bits."""
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    width = 32 if ins.mnemonic == "negw" else ctx.ptr_width
    reads = _non_flag_reads(ins)
    right = _data_value(state, reads[0], ctx) if reads else domain.constant(0, width)
    result = _arithmetic(state, domain.constant(0, width), right, True, width, ctx.ptr_width)
    if isinstance(result, domain.Value) and width != dest.width:
        result = domain.sign_extend(_at_width(result, width), dest.width)
    _write_family(state, dest, result, ctx)
    return True


def _riscv_load_store(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """The single loads and stores of every width, integers and floats.

    A load whose address the decoder resolved against an ``auipc``
    (the GOT reads) takes its word out of the binary through the same
    read-only memory view the ARM32 literal pools use: a slot whose
    word is a link-time constant reads that constant, and a slot the
    loader fills keeps the conservative reading. Loaded bits extend in
    the sense the access names (``lw`` sign-extends, ``lwu`` does not).
    """
    if len(ins.memory) != 1:
        return False
    mem = ins.memory[0]
    if mem.width is None or mem.count_register is not None:
        return False
    anchor = _address_anchor(state, mem, ctx)
    if mem.direction in WRITES:
        sources = _data_reads(ins)
        pointer = _resolve_address(state, mem, ctx)
        if sources:
            _note_spill(state, pointer, mem.width, sources[0], ctx)
            content = _read_content(state, sources[0], ctx)
        else:
            content = _source_from_address(state, mem, ctx)
        _store_through(state, pointer, mem.width, content, ctx, anchor)
        return True
    destinations = _destinations(ins)
    if not destinations:
        return False
    dest = destinations[0]
    size = mem.width
    pool = _riscv_slot_word(state, mem, size, dest, ctx)
    if pool is not None:
        _write_family(state, dest, pool, ctx)
        return True
    through = _through_input_flags(state, mem, ctx)
    pointer = _resolve_address(state, mem, ctx)
    loaded = _with_through(state.load_through(pointer, size, anchor), through)
    if isinstance(loaded, Pointer) and size * 8 == ctx.ptr_width and dest.width == ctx.ptr_width:
        _write_family(state, dest, loaded, ctx)
        return True
    if state.frame_pointers_read(pointer, None if _whole_extent(mem) else size):
        state.escape_unknown()
    if isinstance(loaded, domain.Value) and loaded.is_unknown:
        word = _mapped_word(pointer, size, ctx)
        if word is not None:
            _write_family(
                state,
                dest,
                domain.with_input_flags(_fit(word, dest.width, mem.signed), domain.input_flags(loaded)),
                ctx,
            )
            return True
    if isinstance(loaded, domain.Value):
        _write_family(state, dest, _fit(_fit(loaded, size * 8, False), dest.width, mem.signed), ctx)
    else:
        _write_family(state, dest, domain.unknown(dest.width, **domain.input_flags(through)), ctx)
    return True


def _riscv_slot_word(
    state: AbstractState, mem: MemoryAccess, size: int, dest: RegisterUse, ctx: TransferContext
) -> domain.Value | None:
    """The constant an ``auipc``-based load reads out of the binary.

    The load's resolved address names the slot, whose word the binary
    holds when nothing can change it: a GOT entry for a symbol this
    file defines through a relative relocation, a literal the linker
    placed. A word outside the mapped bytes, or one a load-time
    relocation rewrites, leaves the load at its conservative reading.
    """
    if mem.pc_relative_address is None or ctx.memory is None:
        return None
    if dest.family == RISCV_SP or dest.width > ctx.ptr_width:
        return None
    word = _immutable_word(ctx, mem.pc_relative_address, size)
    if word is None:
        return None
    return _fit(word, dest.width, mem.signed)


def _riscv_call_link(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """jal and jalr: the destination reads the return address.

    The link write lands after the jump reads its base, and the
    address is the instruction after this one. The driver applies the
    call's own effect around its calls, so this handler is what the
    direct step reads.
    """
    destinations = _destinations(ins)
    if not destinations:
        # The destination was x0: a jump, and no link write stands.
        return True
    content = domain.constant(ins.address + ins.size, ctx.ptr_width)
    for reg in destinations:
        _write_family(state, reg, content, ctx)
    return True


def _riscv_unknown_result(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """mul's high and narrow forms, the divisions, ``not``, and the
    float moves and conversions: the destination reads unknown, keeping
    the input flags of what the instruction read."""
    destinations = _destinations(ins)
    if not destinations:
        return True
    picked = [_data_value(state, reg, ctx) for reg in _data_reads(ins)]
    flags = _merged_flags(picked)
    for reg in destinations:
        _write_family(state, reg, domain.unknown(reg.width, **flags), ctx)
    return True


_RISCV_HANDLERS: dict[str, Handler] = {
    "mv": _riscv_move,
    "li": _riscv_move,
    "lui": _riscv_move,
    "auipc": _riscv_auipc,
    **dict.fromkeys(_RISCV_ALU_OPS, _riscv_alu),
    **dict.fromkeys(_RISCV_SHIFTS, _riscv_alu),
    **dict.fromkeys(("slt", "slti", "sltu", "sltiu", "seqz", "snez", "sltz", "sgtz"), _riscv_slt),
    **dict.fromkeys(_RISCV_EXTENDS, _riscv_extend),
    "neg": _riscv_neg,
    "negw": _riscv_neg,
    "mul": _aarch64_mul,
    **dict.fromkeys(
        (
            "mulh", "mulhu", "mulhsu", "mulw", "div", "divu", "divw", "divuw",
            "rem", "remu", "remw", "remuw", "not",
        ),
        _riscv_unknown_result,
    ),
    # The float arithmetic, conversions and register moves: no float
    # value is a pointer, and the destination reads unknown.
    **dict.fromkeys(
        (
            "fmv.s", "fmv.d", "fmv.h", "fmv.x.w", "fmv.w.x", "fmv.x.d", "fmv.d.x",
            "fmv.x.h", "fmv.h.x", "fabs.s", "fabs.d", "fneg.s", "fneg.d",
            "fsqrt.s", "fsqrt.d", "fclass.s", "fclass.d", "fadd.s", "fadd.d",
            "fsub.s", "fsub.d", "fmul.s", "fmul.d", "fdiv.s", "fdiv.d",
            "fmin.s", "fmin.d", "fmax.s", "fmax.d", "fminm.s", "fminm.d",
            "fmaxm.s", "fmaxm.d", "fsgnj.s", "fsgnj.d", "fsgnjn.s", "fsgnjn.d",
            "fsgnjx.s", "fsgnjx.d", "feq.s", "feq.d", "flt.s", "flt.d",
            "fle.s", "fle.d", "fltq.s", "fltq.d", "fleq.s", "fleq.d",
            "fmadd.s", "fmadd.d", "fmsub.s", "fmsub.d", "fnmsub.s", "fnmsub.d",
            "fnmadd.s", "fnmadd.d", "csrr",
        ),
        _riscv_unknown_result,
    ),
    **dict.fromkeys(
        (
            "lb", "lbu", "lh", "lhu", "lw", "lwu", "ld",
            "sb", "sh", "sw", "sd", "flh", "fsh", "flw", "fsw", "fld", "fsd",
        ),
        _riscv_load_store,
    ),
    # The float conversions round with the mode register, whose value
    # the engine does not track; the destination reads unknown.
    **dict.fromkeys(
        (
            "fcvt.w.s", "fcvt.wu.s", "fcvt.l.s", "fcvt.lu.s", "fcvt.s.w",
            "fcvt.s.wu", "fcvt.s.l", "fcvt.s.lu", "fcvt.w.d", "fcvt.wu.d",
            "fcvt.l.d", "fcvt.lu.d", "fcvt.d.w", "fcvt.d.wu", "fcvt.d.l",
            "fcvt.d.lu", "fcvt.s.d", "fcvt.d.s", "fcvt.h.s", "fcvt.s.h",
            "fcvt.h.d", "fcvt.d.h", "fround.s", "fround.d", "froundnx.s",
            "froundnx.d", "fcvtmod.w.d",
        ),
        _riscv_unknown_result,
    ),
    # Branches, jumps and returns change no value: the driver reads the
    # branches' comparisons from the instructions themselves, and the
    # call effect applies to the calls.
    **dict.fromkeys(
        (
            "beq", "bne", "blt", "bge", "bltu", "bgeu", "bgt", "ble", "bgtu", "bleu",
            "beqz", "bnez", "blez", "bgez", "bltz", "bgtz",
            "j", "jr", "ret", "nop", "fence", "fence.i", "fence.tso", "pause",
            "csrw", "csrs", "csrc", "csrwi", "csrsi", "csrci",
            "csrrw", "csrrs", "csrrc", "csrrwi", "csrrsi", "csrrci",
        ),
        _no_state_change,
    ),
    "jal": _riscv_call_link,
    "jalr": _riscv_call_link,
}


# -- MIPS64 -------------------------------------------------------------------


# The 32-bit arithmetic of MIPS64: the operation computes at 32 bits and
# the result sign-extends into the 64-bit register (MIPS64 ISA manual,
# "the arithmetic overflow... the 32-bit word result is sign-extended").
# The ``d`` prefixed forms compute at the full width.
_MIPS_WORD_FORMS = frozenset({"add", "addi", "addu", "addiu", "sub", "subu", "neg", "negu"})

# The register-immediate and register-register arithmetic and logic, by
# the operation they perform. A form never mixes its operand kinds: an
# entry with an immediate in the printed form is one of these, a form of
# two registers the other, so the handler tells the immediate forms by
# the immediate alone.
_MIPS_ALU_OPS = {
    "add": "add",
    "addi": "add",
    "addu": "add",
    "addiu": "add",
    "dadd": "add",
    "daddi": "add",
    "daddu": "add",
    "daddiu": "add",
    "sub": "sub",
    "subu": "sub",
    "dsub": "sub",
    "dsubu": "sub",
    "and": "and",
    "andi": "and",
    "or": "or",
    "ori": "or",
    "xor": "xor",
    "xori": "xor",
}

# The logical immediates are zero-extended to the register width, never
# sign-extended (andi, ori, xori of the ISA manual).
_MIPS_LOGICAL_IMMEDIATES = frozenset({"andi", "ori", "xori"})

# The shifts by an immediate or a register amount, with the width the
# operation computes at, the sense the result extends in, and the extra
# amount the ``32`` suffixed forms add to the encoded field they record.
# The 32-bit forms shift the low word and sign-extend the 32-bit result
# into the register, ``srl`` and ``srlv`` included (the result is
# negative when the amount is 0 mod 32 and bit 31 is set). The
# doubleword forms shift the register and extend nothing.
_MIPS_SHIFTS = {
    "sll": ("shl", 32, "sign", 0),
    "srl": ("shr", 32, "sign", 0),
    "sra": ("sar", 32, "sign", 0),
    "sllv": ("shl", 32, "sign", 0),
    "srlv": ("shr", 32, "sign", 0),
    "srav": ("sar", 32, "sign", 0),
    "dsll": ("shl", 64, None, 0),
    "dsrl": ("shr", 64, None, 0),
    "dsra": ("sar", 64, None, 0),
    "dsll32": ("shl", 64, None, 32),
    "dsrl32": ("shr", 64, None, 32),
    "dsra32": ("sar", 64, None, 32),
    "dsllv": ("shl", 64, None, 0),
    "dsrlv": ("shr", 64, None, 0),
    "dsrav": ("sar", 64, None, 0),
}

# The narrowing extensions, by the bits they read. ``seb`` and ``seh``
# sign-extend the low byte and halfword into the register.
_MIPS_EXTENDS = {"seb": 8, "seh": 16}


def _mips_move(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """move, li and lui: a register copy or a constant.

    A move whose printed source was $zero reads constant zero, the way
    ``move rd, zero`` spells it, and ``li`` is ``daddiu rd, $zero, imm``
    on the printed form too. ``lui``'s immediate holds the shifted value
    the decoder stored, sign-extended the ISA manual's way.
    """
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    if ins.immediates:
        _write_family(state, dest, domain.constant(ins.immediates[-1].value, dest.width), ctx)
        return True
    sources = _non_flag_reads(ins)
    if not sources:
        _write_family(state, dest, domain.constant(0, dest.width), ctx)
        return True
    _write_family(state, dest, _read_content(state, sources[0], ctx), ctx)
    return True


def _mips_alu(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """add, sub, and, or, xor, the shifts, and their word forms.

    A 32-bit form computes at 32 bits and sign-extends into the
    register; a logical immediate is zero-extended; a shift computes at
    the width its form names and extends in the sense the table gives,
    the ``32`` suffixed doubleword forms shifting by 32 more than their
    recorded field. A printed operand that was $zero reads constant
    zero, and a shift by an unknown amount leaves the destination
    unknown with the source's flags.
    """
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    word = ins.mnemonic in _MIPS_WORD_FORMS
    width = 32 if word else ctx.ptr_width
    arithmetic = ins.mnemonic in _MIPS_ALU_OPS
    slots = _source_operands(ins, _MIPS_ZERO_NAMES)
    if slots is None or len(slots) != (1 if ins.immediates else 2):
        _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    if arithmetic:
        if ins.immediates:
            value = ins.immediates[-1].value
            if ins.mnemonic in _MIPS_LOGICAL_IMMEDIATES:
                # The logical immediates are 16-bit patterns; the sign the
                # printed text carries says nothing about the bits above.
                value &= 0xFFFF
            right = domain.constant(value, width)
        else:
            right = _slot_value(state, slots[1], width, ctx)
        left = _slot_value(state, slots[0], width, ctx, content=True)
        operation = _MIPS_ALU_OPS[ins.mnemonic]
        if operation in ("add", "sub"):
            result = _arithmetic(state, left, right, operation == "sub", width, ctx.ptr_width)
        else:
            result = _bitwise(state, operation, left, right, width)
        if isinstance(result, domain.Value) and width != dest.width:
            result = domain.sign_extend(_at_width(result, width), dest.width)
        _write_family(state, dest, result, ctx)
        return True
    operation, bits, extend, extra = _MIPS_SHIFTS[ins.mnemonic]
    left = _slot_value(state, slots[0], bits, ctx)
    if ins.immediates:
        # The encoded field holds 0 to 31 and the ``32`` forms add 32,
        # so the immediate forms need no wrap.
        count = ins.immediates[-1].value + extra
    else:
        amount = _slot_value(state, slots[1], bits, ctx).as_constant()
        if amount is None:
            _write_family(state, dest, domain.unknown(dest.width, **_content_flags(left)), ctx)
            return True
        # A register amount wraps to the shift-field bits of its width.
        count = amount & (63 if bits == 64 else 31)
    shifted = _shift(operation, _at_width(left, bits), count) if count else _at_width(left, bits)
    if isinstance(shifted, domain.Value) and shifted.width < dest.width:
        shifted = (
            domain.sign_extend(shifted, dest.width)
            if extend == "sign"
            else domain.zero_extend(shifted, dest.width)
        )
    _write_family(state, dest, shifted, ctx)
    return True


def _mips_slt(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """slt, sltu and their immediates.

    The comparison decides between the constants 0 and 1 whenever the
    operands' ranges settle it, and the destination reads unknown where
    they do not. ``sltiu``'s immediate is sign-extended to the register
    width before the unsigned compare; the constant holds the same bit
    pattern either way.
    """
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    slots = _source_operands(ins, _MIPS_ZERO_NAMES)
    if slots is None or len(slots) != (1 if ins.immediates else 2):
        _write_family(state, dest, domain.unknown(dest.width), ctx)
        return True
    width = ctx.ptr_width
    op, signed = "<", ins.mnemonic in ("slt", "slti")
    left = _slot_value(state, slots[0], width, ctx)
    if ins.immediates:
        right = domain.constant(ins.immediates[-1].value, width)
    else:
        right = _slot_value(state, slots[1], width, ctx)
    decided = domain.compare(left, op, right, signed=signed)
    value = (
        domain.constant(1, dest.width)
        if decided is True
        else domain.constant(0, dest.width) if decided is False else domain.unknown(dest.width, **_content_flags(left))
    )
    _write_family(state, dest, value, ctx)
    return True


def _mips_extend(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """seb and seh: the low bits of the source, sign-extended."""
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    reads = _non_flag_reads(ins)
    value = _data_value(state, reads[0], ctx) if reads else domain.constant(0, dest.width)
    _write_family(state, dest, _extend_from(value, _MIPS_EXTENDS[ins.mnemonic], True, dest.width), ctx)
    return True


def _mips_neg(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """neg and negu: zero minus the source; the word form wraps at 32 bits."""
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    width = 32 if ins.mnemonic in _MIPS_WORD_FORMS else ctx.ptr_width
    reads = _non_flag_reads(ins)
    right = _data_value(state, reads[0], ctx) if reads else domain.constant(0, width)
    result = _arithmetic(state, domain.constant(0, width), right, True, width, ctx.ptr_width)
    if isinstance(result, domain.Value) and width != dest.width:
        result = domain.sign_extend(_at_width(result, width), dest.width)
    _write_family(state, dest, result, ctx)
    return True


def _mips_conditional_move(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """movn, movz and the FP condition moves: the join of both outcomes.

    The destination keeps its value when the condition fails and takes
    the source when it holds, and the condition the FP forms read is a
    condition bit the engine does not track, so both readings stand.
    The model reads the destination it keeps first, so the source is
    the first read that names another register.
    """
    destinations = _destinations(ins)
    if not destinations:
        return True
    dest = destinations[0]
    sources = _non_flag_reads(ins)
    if not sources:
        return False
    kept = _read_value(state, dest, ctx)
    taken_read = next((r for r in sources if r.family != dest.family), sources[0])
    taken = _data_value(state, taken_read, ctx)
    if isinstance(kept, domain.Value):
        merged = _strip_source(domain.join(kept, taken))
    else:
        merged = domain.unknown(dest.width, **_content_flags(kept))
    _write_family(state, dest, merged, ctx)
    return True


def _mips_load_store(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """The single loads and stores of every width, integers and floats.

    Loaded bits extend in the sense the access names (``lw`` and ``lb``
    sign-extend into the register, ``lwu`` and ``lbu`` do not), the way
    the RISC-V loads read. A conditional store (``sc``, ``scd``) stores
    like an ordinary one and leaves its success bit unknown: the link
    may have been broken between the load and the store.
    """
    if len(ins.memory) != 1:
        return False
    mem = ins.memory[0]
    if mem.width is None or mem.count_register is not None or mem.partial_word:
        return False
    anchor = _address_anchor(state, mem, ctx)
    if mem.direction in WRITES:
        sources = _data_reads(ins)
        pointer = _resolve_address(state, mem, ctx)
        if sources:
            _note_spill(state, pointer, mem.width, sources[0], ctx)
            content = _read_content(state, sources[0], ctx)
        else:
            content = _source_from_address(state, mem, ctx)
        _store_through(state, pointer, mem.width, content, ctx, anchor)
        for dest in _destinations(ins):
            _write_family(state, dest, domain.unknown(dest.width, **_content_flags(content)), ctx)
        return True
    destinations = _destinations(ins)
    if not destinations:
        return False
    dest = destinations[0]
    size = mem.width
    through = _through_input_flags(state, mem, ctx)
    pointer = _resolve_address(state, mem, ctx)
    loaded = _with_through(state.load_through(pointer, size, anchor), through)
    if isinstance(loaded, Pointer) and size * 8 == ctx.ptr_width and dest.width == ctx.ptr_width:
        _write_family(state, dest, loaded, ctx)
        return True
    if state.frame_pointers_read(pointer, None if _whole_extent(mem) else size):
        state.escape_unknown()
    if isinstance(loaded, domain.Value) and loaded.is_unknown:
        word = _mapped_word(pointer, size, ctx)
        if word is not None:
            _write_family(
                state,
                dest,
                domain.with_input_flags(_fit(word, dest.width, mem.signed), domain.input_flags(loaded)),
                ctx,
            )
            return True
    if isinstance(loaded, domain.Value):
        _write_family(state, dest, _fit(_fit(loaded, size * 8, False), dest.width, mem.signed), ctx)
    else:
        _write_family(state, dest, domain.unknown(dest.width, **domain.input_flags(through)), ctx)
    return True


def _mips_call_link(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """jal, bal, jalr and the R6 call forms: the destination reads the return address.

    The link write lands after the jump reads its base, and the address
    is the instruction after this one. The driver applies the call's own
    effect around its calls, so this handler is what the direct step
    reads; a destination of $zero (``jalr $zero, $rs``) keeps no link.
    """
    destinations = _destinations(ins)
    content = domain.constant(ins.address + ins.size, ctx.ptr_width)
    for reg in destinations:
        _write_family(state, reg, content, ctx)
    return True


def _mips_unknown_result(state: AbstractState, ins: Instruction, ctx: TransferContext, outcome: StepOutcome) -> bool:
    """The products, quotients and bit fields: every destination reads unknown.

    ``mul``'s word product and the ``hi``/``lo`` accumulator, the
    divisions, the count-leading forms, the bit-field extract and
    insert, the byte swaps and rotates, ``rdhwr``'s TLS pointer, and the
    float arithmetic, moves and conversions: no result of these is a
    pointer the engine can name, and each keeps the input flags of what
    the instruction read.
    """
    destinations = _destinations(ins)
    if not destinations:
        return True
    picked = [_data_value(state, reg, ctx) for reg in _data_reads(ins)]
    flags = _merged_flags(picked)
    for reg in destinations:
        _write_family(state, reg, domain.unknown(reg.width, **flags), ctx)
    return True


_MIPS_HANDLERS: dict[str, Handler] = {
    "move": _mips_move,
    "li": _mips_move,
    "lui": _mips_move,
    **dict.fromkeys(_MIPS_ALU_OPS, _mips_alu),
    **dict.fromkeys(_MIPS_SHIFTS, _mips_alu),
    **dict.fromkeys(("slt", "slti", "sltu", "sltiu"), _mips_slt),
    **dict.fromkeys(_MIPS_EXTENDS, _mips_extend),
    "neg": _mips_neg,
    "negu": _mips_neg,
    "dnegu": _mips_neg,
    # nor and not are the complement, which the domain does not carry;
    # the destination reads unknown, keeping the input flags.
    **dict.fromkeys(("nor", "not"), _mips_unknown_result),
    **dict.fromkeys(("movn", "movz", "movf", "movt"), _mips_conditional_move),
    **{f"{op}.{fmt}": _mips_conditional_move for op in ("movn", "movz", "movf", "movt") for fmt in ("s", "d")},
    # The products, quotients and their accumulator: ``hi`` and ``lo``
    # are destinations of the model's implicit writes, and the
    # three-register divide forms read their quotient the same way.
    **dict.fromkeys(
        (
            "mul", "mult", "multu", "dmult", "dmultu", "madd", "maddu", "msub", "msubu",
            "div", "divu", "ddiv", "ddivu", "baddu",
            "clz", "dclz", "clo", "dclo",
            "ext", "dext", "dextm", "dextu", "ins", "dins", "dinsm", "dinsu",
            "wsbh", "dsbh", "dshd", "rotr", "drotr", "rotrv", "drotrv", "drotr32",
            "rdhwr", "mfhi", "mflo", "mthi", "mtlo",
        ),
        _mips_unknown_result,
    ),
    # The float arithmetic, moves and conversions round with the control
    # register, whose value the engine does not track; the destination
    # reads unknown, keeping the input flags.
    **dict.fromkeys(
        (
            "mfc1", "dmfc1", "mfhc1", "mtc1", "dmtc1", "mthc1",
            "mov.s", "mov.d", "abs.s", "abs.d", "neg.s", "neg.d",
            "sqrt.s", "sqrt.d", "cvt.d.s", "cvt.s.d", "cvt.s.w", "cvt.d.w",
            "cvt.w.s", "cvt.w.d", "cvt.l.s", "cvt.l.d", "cvt.s.l", "cvt.d.l",
            "trunc.w.s", "trunc.w.d", "trunc.l.s", "trunc.l.d",
            "add.s", "add.d", "sub.s", "sub.d", "mul.s", "mul.d", "div.s", "div.d",
        ),
        _mips_unknown_result,
    ),
    **dict.fromkeys(
        (f"{op}.{fmt}" for op in ("madd", "msub", "nmadd", "nmsub") for fmt in ("s", "d")),
        _mips_unknown_result,
    ),
    **dict.fromkeys(
        (
            "lb", "lbu", "lh", "lhu", "lw", "lwu", "ll", "ld", "lld",
            "sb", "sh", "sw", "sd", "sc", "scd",
            "lwc1", "lwxc1", "ldc1", "ldxc1", "swc1", "swxc1", "sdc1", "sdxc1",
        ),
        _mips_load_store,
    ),
    # The partial-word pairs keep the bytes outside the accessed part,
    # which no value the engine carries can state: the conservative
    # step writes the register unknown and forgets what a partial store
    # may change.
    **dict.fromkeys(("lwl", "lwr", "ldl", "ldr", "swl", "swr", "sdl", "sdr"), None),
    "pref": _no_state_change,
    # The FP comparisons write a condition bit, the model's width-zero
    # flag register, and change no value the engine carries.
    **dict.fromkeys(
        (
            f"c.{cond}.{fmt}"
            for cond in (
                "f", "un", "eq", "ueq", "olt", "ult", "ole", "ule", "sf", "ngle",
                "seq", "ngl", "lt", "nge", "le", "ngt",
            )
            for fmt in ("s", "d")
        ),
        _no_state_change,
    ),
    # Branches, jumps and returns change no value: the driver reads the
    # branches' comparisons from the instructions themselves, applies
    # the delay slot to its edge states, and applies the call effect to
    # the calls.
    **dict.fromkeys(
        (
            "beq", "bne", "beql", "bnel", "beqz", "bnez", "beqzl", "bnezl",
            "bgez", "bgtz", "blez", "bltz", "bgezl", "bgtzl", "blezl", "bltzl",
            "bc1f", "bc1t", "bc1fl", "bc1tl",
            "beqzc", "bnezc", "bc",
            "b", "j", "jr", "jr.hb", "jic", "nop", "ssnop", "ehb", "pause",
            "sync", "syscall", "break", "sdbbp",
            "teq", "tne", "tge", "tgeu", "tlt", "tltu",
            "teqi", "tnei", "tgei", "tgeiu", "tlti", "tltiu",
        ),
        _no_state_change,
    ),
    "jal": _mips_call_link,
    "bal": _mips_call_link,
    "jalx": _mips_call_link,
    "jalr": _mips_call_link,
    "jalr.hb": _mips_call_link,
    "balc": _mips_call_link,
    "jialc": _mips_call_link,
    "bgezal": _mips_call_link,
    "bltzal": _mips_call_link,
    "bgezall": _mips_call_link,
    "bltzall": _mips_call_link,
}
