"""The transfer functions, on hand-built and on decoded instructions.

The first part builds each ``Instruction`` record field by field. The
regression tests at the end assemble real instructions with nyxstone
and decode them through the structured builder, so the register
families, implicit operands and operand order are the model's own;
they carry ``needs_disassembler``. Each test states the instruction,
the state it starts from, and the cell values that must come out.
"""

from functools import cache

import pytest

from blint.lib.abi import AAPCS64, SYSV_X86_64
from blint.lib.memsafe import domain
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
from blint.lib.memsafe.state import (
    PTR_WIDTH,
    AbstractState,
    CompareFacts,
    Location,
    Pointer,
    Region,
    RegionKind,
)
from blint.lib.memsafe.transfer import (
    COMPARE_SUBTRACT,
    TransferContext,
    entry_state,
    i386_pic_thunk_register,
    step,
    zero_test_facts,
)

X86 = TransferContext(arch="x86_64", convention=SYSV_X86_64)
ARM = TransferContext(arch="aarch64", convention=AAPCS64)

FRAME = Region(RegionKind.FRAME)


def reg(name, family, width=PTR_WIDTH, zero_extends=False, high_byte=False):
    return RegisterUse(name=name, family=family, width=width, zero_extends=zero_extends, high_byte=high_byte)


def as_signed(value):
    """The signed reading of a constant or interval, for assertions.

    Frame offsets are negative numbers below the entry stack pointer;
    the domain stores them as bit patterns, so tests compare through
    the signed reading.
    """
    constant = value.signed_constant()
    if constant is not None:
        return constant
    reading = value.signed_reading() or value.unsigned_reading()
    if reading is None:
        return None
    if reading[0] == reading[1]:
        return reading[0]
    return reading


def mem(base=None, displacement=0, width=8, direction=MemoryDirection.READ, **kwargs):
    return MemoryAccess(
        base=base,
        displacement=displacement,
        width=width,
        direction=direction,
        **kwargs,
    )


def instruction(mnemonic, arch="x86_64", *, reads=(), written=(), memory=(), immediates=(), **kwargs):
    return Instruction(
        address=0x1000,
        size=4,
        bytes=b"",
        mnemonic=mnemonic,
        operand_text="",
        arch=arch,
        parsed=True,
        regs_read=tuple(reads),
        regs_written=tuple(written),
        memory=tuple(memory),
        immediates=tuple(immediates),
        extras=ArchExtras(),
        **kwargs,
    )


def x86(mnemonic, **kwargs):
    return instruction(mnemonic, "x86_64", **kwargs)


def arm(mnemonic, **kwargs):
    return instruction(mnemonic, "aarch64", **kwargs)


# -- x86-64 moves --------------------------------------------------------


def test_x86_immediate_move_zeroes_the_upper_half() -> None:
    """``mov edx, 256`` leaves rdx holding 256, not a mixed 64-bit value."""
    state = AbstractState()
    state.write_register("rdx", domain.constant(0x1111111111111111, PTR_WIDTH))
    step(
        state,
        x86("mov", written=(reg("edx", "rdx", 32, zero_extends=True),), immediates=(Immediate(value=256),)),
        X86,
    )
    assert state.read_register("rdx").as_constant() == 256


def test_x86_register_move_copies_a_pointer_whole() -> None:
    """``mov rsi, rdi`` moves a pointer with its region, not its integer reading."""
    state = AbstractState()
    pointer = Pointer(Region(RegionKind.HEAP, 0x2000), domain.constant(0, PTR_WIDTH))
    state.write_register("rdi", pointer)
    step(
        state,
        x86("mov", reads=(reg("rdi", "rdi"),), written=(reg("rsi", "rsi"),)),
        X86,
    )
    assert state.read_pointer("rsi") == pointer


def test_x86_store_puts_the_source_register_in_the_frame_slot() -> None:
    """``mov qword ptr [rbp - 8], rdi`` stores rdi's content, not rbp's.

    The model lists the address register among the reads; the value
    that reaches the slot is the other read.
    """
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-16, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    state.write_register("rdi", domain.parameter(PTR_WIDTH, 0))
    step(
        state,
        x86(
            "mov",
            reads=(reg("rbp", "rbp"), reg("rdi", "rdi")),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-8, direction=MemoryDirection.WRITE),),
        ),
        X86,
    )
    stored = state.read_frame_slot(-16, 8)
    assert stored == domain.parameter(PTR_WIDTH, 0)


def test_x86_load_brings_the_slot_value_back() -> None:
    """``mov rsi, qword ptr [rbp - 8]`` reads the slot the store filled."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-16, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    state.write_frame_slot(-16, 8, domain.parameter(PTR_WIDTH, 0))
    step(
        state,
        x86(
            "mov",
            reads=(reg("rbp", "rbp"),),
            written=(reg("rsi", "rsi"),),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-8),),
        ),
        X86,
    )
    assert state.read_register("rsi") == domain.parameter(PTR_WIDTH, 0)


def test_x86_load_brings_a_saved_pointer_back() -> None:
    """A frame slot that holds a heap pointer loads as that pointer."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-16, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    saved = Pointer(Region(RegionKind.HEAP, 0x2000), domain.constant(0, PTR_WIDTH))
    state.write_frame_slot(-16, 8, saved)
    step(
        state,
        x86(
            "mov",
            reads=(reg("rbp", "rbp"),),
            written=(reg("rdi", "rdi"),),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-8),),
        ),
        X86,
    )
    assert state.read_pointer("rdi") == saved


def test_x86_store_keeps_the_slot_width() -> None:
    """A 32-bit store of a 64-bit register cell writes a 32-bit slot.

    The sum of a loop body lives in a 64-bit register cell after the
    merge of a partial write; storing its low half must leave a cell
    the later 32-bit reads join against at the same width.
    """
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-48, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    state.write_register("rax", domain.unknown(PTR_WIDTH))
    step(
        state,
        x86(
            "mov",
            reads=(reg("rax", "rax"), reg("rbp", "rbp")),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-32, width=4, direction=MemoryDirection.WRITE),),
        ),
        X86,
    )
    stored = state.read_frame_slot(-40, 4)
    assert isinstance(stored, domain.Value)
    assert stored.width == 32
    assert stored.is_unknown


def test_x86_lea_computes_the_frame_object_address() -> None:
    """``lea rdi, [rbp - 32]`` names the frame at rbp's offset minus 32."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-48, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    step(
        state,
        x86(
            "lea",
            reads=(reg("rbp", "rbp"),),
            written=(reg("rdi", "rdi"),),
            address_operand=mem(base=reg("rbp", "rbp"), displacement=-32),
        ),
        X86,
    )
    pointer = state.read_pointer("rdi")
    assert pointer is not None
    assert pointer.region == FRAME
    assert as_signed(pointer.offset) == -40


def test_x86_lea_scales_the_index() -> None:
    """``lea rax, [rdx + rsi * 8]`` adds the scaled index to the offset."""
    state = AbstractState()
    state.write_register("rdx", Pointer(Region(RegionKind.HEAP, 0x2000), domain.constant(16, PTR_WIDTH)))
    state.write_register("rsi", domain.constant(3, PTR_WIDTH))
    step(
        state,
        x86(
            "lea",
            reads=(reg("rdx", "rdx"), reg("rsi", "rsi")),
            written=(reg("rax", "rax"),),
            address_operand=mem(base=reg("rdx", "rdx"), index=reg("rsi", "rsi"), scale=8),
        ),
        X86,
    )
    pointer = state.read_pointer("rax")
    assert pointer is not None
    assert pointer.region == Region(RegionKind.HEAP, 0x2000)
    assert as_signed(pointer.offset) == 40


def test_x86_sub_rsp_moves_the_frame_offset() -> None:
    """``sub rsp, 32`` deepens the frame offset by 32."""
    state = AbstractState()
    step(
        state,
        x86("sub", reads=(reg("rsp", "rsp"),), written=(reg("rsp", "rsp"),), immediates=(Immediate(value=32),)),
        X86,
    )
    assert as_signed(state.sp_frame_offset) == -32


def test_x86_push_writes_the_slot_below_the_new_top() -> None:
    """``push rbp`` saves rbp's content in the slot the new stack top names."""
    state = AbstractState()
    saved = Pointer(FRAME, domain.constant(-8, PTR_WIDTH))
    state.write_register("rbp", saved)
    step(
        state,
        x86(
            "push",
            reads=(reg("rbp", "rbp"), reg("rsp", "rsp")),
            written=(reg("rsp", "rsp"),),
            memory=(
                mem(base=reg("rsp", "rsp"), displacement=-8, direction=MemoryDirection.WRITE, writeback=WritebackMode.PRE, writeback_offset=-8),
            ),
        ),
        X86,
    )
    assert as_signed(state.sp_frame_offset) == -8
    assert state.read_frame_slot(-8, 8) == saved


def test_x86_pop_loads_the_top_slot_and_moves_the_stack_pointer() -> None:
    """``pop rbp`` reads the slot the push wrote and raises the stack pointer."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-8, PTR_WIDTH)
    saved = domain.parameter(PTR_WIDTH, 0)
    state.write_frame_slot(-8, 8, saved)
    step(
        state,
        x86(
            "pop",
            reads=(reg("rsp", "rsp"),),
            written=(reg("rbp", "rbp"), RegisterUse(name="rsp", family="rsp", width=PTR_WIDTH, implicit=True)),
            memory=(
                mem(base=reg("rsp", "rsp"), width=8, direction=MemoryDirection.READ, writeback=WritebackMode.POST, writeback_offset=8),
            ),
        ),
        X86,
    )
    assert state.read_register("rbp") == saved
    assert as_signed(state.sp_frame_offset) == 0


def test_x86_xor_self_is_zero() -> None:
    """``xor eax, eax`` zeroes the family without reading anything."""
    state = AbstractState()
    state.write_register("rax", domain.unknown(PTR_WIDTH))
    step(
        state,
        x86("xor", written=(reg("eax", "rax", 32, zero_extends=True),)),
        X86,
    )
    assert state.read_register("rax").as_constant() == 0


def test_x86_add_escalates_a_parameter_to_its_object() -> None:
    """``add rax, 1`` on a pristine parameter names that parameter's object at 1.

    This is the shape of ``memcpy(buf + 1, ...)`` when the buffer is a
    parameter: the destination argument reads as the parameter's
    region with the offset the add applied.
    """
    state = AbstractState()
    state.write_register("rax", domain.parameter(PTR_WIDTH, 0))
    entry_state(X86)
    X86.parameters[0] = domain.parameter(PTR_WIDTH, 0)
    step(
        state,
        x86("add", reads=(reg("rax", "rax"),), written=(reg("rax", "rax"),), immediates=(Immediate(value=1),)),
        X86,
    )
    pointer = state.read_pointer("rax")
    assert pointer is not None
    assert pointer.region == Region(RegionKind.PARAM, 0)
    assert pointer.offset.as_constant() == 1


def test_x86_add_from_a_frame_slot_keeps_the_pointer_region() -> None:
    """``add rdi, [rbp - 32]`` adds the slot's value to the pointer.

    This is the shape of ``buf + strlen(buf)`` at -O0, where the
    length lives in a frame slot: the destination argument must still
    name the pointer's region, with the offset moved by what the slot
    holds.
    """
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-40, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    state.write_register("rdi", Pointer(Region(RegionKind.PARAM, 0), domain.constant(0, PTR_WIDTH)))
    state.write_frame_slot(-40, 8, domain.constant(12, PTR_WIDTH))
    step(
        state,
        x86(
            "add",
            reads=(reg("rdi", "rdi"), reg("rbp", "rbp")),
            written=(reg("rdi", "rdi"),),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-32),),
        ),
        X86,
    )
    pointer = state.read_pointer("rdi")
    assert pointer is not None
    assert pointer.region == Region(RegionKind.PARAM, 0)
    assert pointer.offset.as_constant() == 12


def test_x86_or_from_a_frame_slot_is_not_the_zero_idiom() -> None:
    """``or eax, [rbp - 8]`` reads the slot; it sets no register to zero.

    The zero-idiom path only applies to the register-register form
    whose reads the model dropped; a memory source has a value to read
    even when no register read is listed.
    """
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-16, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    state.write_register("rax", domain.constant(0xF0, 32))
    state.write_frame_slot(-16, 4, domain.constant(0x0F, 32))
    step(
        state,
        x86(
            "or",
            reads=(reg("rax", "rax", 32), reg("rbp", "rbp")),
            written=(reg("rax", "rax", 32),),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-8, width=4),),
        ),
        X86,
    )
    assert state.read_register("rax").as_constant() == 0xFF


def test_x86_cmp_fixes_the_facts_the_branch_narrows() -> None:
    """``cmp edx, 128`` records the compared values and where they lived."""
    state = AbstractState()
    state.write_register("rdx", domain.constant(48, PTR_WIDTH))
    step(
        state,
        x86(
            "cmp",
            reads=(reg("edx", "rdx", 32),),
            written=(reg("rflags", "rflags", 0),),
            immediates=(Immediate(value=128),),
        ),
        X86,
    )
    facts = state.flags
    assert facts is not None
    assert facts.kind == "cmp"
    assert facts.left.as_constant() == 48
    assert facts.right.as_constant() == 128
    assert facts.left_loc == "reg" or facts.left_loc.family == "rdx"


def test_x86_cmp_of_a_frame_slot_names_the_signed_slot() -> None:
    """``cmp qword ptr [rbp - 88], 0`` compares the slot at -96.

    The address arithmetic produces the offset as an unsigned bit
    pattern; the compared location must carry the signed number the
    slots key on, or the branch narrows nothing.
    """
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-96, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    state.write_frame_slot(-96, 8, domain.unknown(PTR_WIDTH))
    step(
        state,
        x86(
            "cmp",
            reads=(reg("rbp", "rbp"),),
            written=(reg("rflags", "rflags", 0),),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-88),),
            immediates=(Immediate(value=0),),
        ),
        X86,
    )
    facts = state.flags
    assert facts is not None
    assert facts.left_loc is not None
    assert facts.left_loc.kind == "frame"
    assert facts.left_loc.offset == -96
    narrowed = state.read_frame_slot(-96, 8)
    state.narrow_on_branch(facts, ">", signed=True, taken=True)
    after = state.read_frame_slot(-96, 8)
    assert after is not narrowed


def test_x86_storing_to_the_compared_slot_ends_the_facts() -> None:
    """A store to the slot a comparison read leaves nothing to narrow."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-96, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    state.write_frame_slot(-96, 8, domain.unknown(PTR_WIDTH))
    step(
        state,
        x86(
            "cmp",
            reads=(reg("rbp", "rbp"),),
            written=(reg("rflags", "rflags", 0),),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-88),),
            immediates=(Immediate(value=0),),
        ),
        X86,
    )
    assert state.flags is not None
    step(
        state,
        x86(
            "mov",
            reads=(reg("rcx", "rcx"), reg("rbp", "rbp")),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-88, direction=MemoryDirection.WRITE),),
        ),
        X86,
    )
    assert state.flags is None


def test_x86_imul_reads_the_memory_operand() -> None:
    """``imul eax, dword ptr [rbp - 40], 31`` multiplies the slot's value.

    This is the accumulator step of ``s = s * 31 + b[i]``, the shape
    every checksum loop keeps at -O0.
    """
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-48, PTR_WIDTH)
    state.write_register("rbp", Pointer(FRAME, domain.constant(-8, PTR_WIDTH)))
    state.write_register("rax", domain.constant(2, 32))
    state.write_frame_slot(-48, 4, domain.constant(2, 32))
    step(
        state,
        x86(
            "imul",
            reads=(reg("rax", "rax", 32), reg("rbp", "rbp")),
            written=(reg("rax", "rax", 32),),
            memory=(mem(base=reg("rbp", "rbp"), displacement=-40, width=4),),
            immediates=(Immediate(value=31),),
        ),
        X86,
    )
    assert state.read_register("rax").as_constant() == 62


def test_x86_test_of_a_register_against_itself_marks_equality() -> None:
    """``test rax, rax`` fixes the equality shape the je or jne reads."""
    state = AbstractState()
    state.write_register("rax", domain.unknown(PTR_WIDTH))
    step(
        state,
        x86(
            "test",
            reads=(reg("rax", "rax"),),
            written=(reg("rflags", "rflags", 0),),
        ),
        X86,
    )
    facts = state.flags
    assert facts is not None
    assert facts.kind == "test"
    assert facts.same_operands
    assert facts.left_loc is not None and facts.left_loc.family == "rax"


def test_x86_flag_writing_arithmetic_ends_the_facts() -> None:
    """``sub rsp, 32`` between a cmp and its branch leaves nothing to narrow."""
    state = AbstractState()
    state.write_register("rdx", domain.constant(48, PTR_WIDTH))
    step(
        state,
        x86(
            "cmp",
            reads=(reg("edx", "rdx", 32),),
            written=(reg("rflags", "rflags", 0),),
            immediates=(Immediate(value=128),),
        ),
        X86,
    )
    assert state.flags is not None
    step(
        state,
        x86("sub", reads=(reg("rsp", "rsp"),), written=(reg("rsp", "rsp"), reg("rflags", "rflags", 0)), immediates=(Immediate(value=32),)),
        X86,
    )
    assert state.flags is None


def test_x86_move_between_compare_and_branch_ends_the_facts() -> None:
    """An instruction that rewrites a compared register invalidates the facts."""
    state = AbstractState()
    state.write_register("rdx", domain.constant(48, PTR_WIDTH))
    step(
        state,
        x86(
            "cmp",
            reads=(reg("edx", "rdx", 32),),
            written=(reg("rflags", "rflags", 0),),
            immediates=(Immediate(value=128),),
        ),
        X86,
    )
    assert state.flags is not None
    step(
        state,
        x86("mov", written=(reg("edx", "rdx", 32, zero_extends=True),), immediates=(Immediate(value=5),)),
        X86,
    )
    assert state.flags is None


def test_x86_setcc_writes_unknown() -> None:
    """``sete al`` depends on the flags, so the family goes unknown."""
    state = AbstractState()
    state.write_register("rax", domain.constant(7, PTR_WIDTH))
    step(
        state,
        x86("sete", written=(reg("al", "rax", 8),)),
        X86,
    )
    assert state.read_register("rax").is_unknown


# -- AArch64 -------------------------------------------------------------


def test_aarch64_w_write_zeroes_the_upper_half() -> None:
    """``mov w8, 48`` lifts the 32-bit value into x8 with zeros above."""
    state = AbstractState()
    state.write_register("x8", domain.constant(0x2222222222222222, PTR_WIDTH))
    step(
        state,
        arm("mov", written=(reg("w8", "x8", 32, zero_extends=True),), immediates=(Immediate(value=48),)),
        ARM,
    )
    assert state.read_register("x8").as_constant() == 48


def test_aarch64_pair_store_writes_two_slots() -> None:
    """``stp x29, x30, [sp, #80]`` stores each register in its own half."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-96, PTR_WIDTH)
    saved_fp = Pointer(FRAME, domain.constant(-16, PTR_WIDTH))
    state.write_register("x29", saved_fp)
    state.write_register("x30", domain.unknown(PTR_WIDTH))
    step(
        state,
        arm(
            "stp",
            reads=(reg("x29", "x29"), reg("x30", "x30"), reg("sp", "sp")),
            memory=(mem(base=reg("sp", "sp"), displacement=80, width=16, direction=MemoryDirection.WRITE),),
        ),
        ARM,
    )
    assert state.read_frame_slot(-16, 8) == saved_fp
    assert state.read_frame_slot(-8, 8).is_unknown


def test_aarch64_pair_load_reads_both_halves() -> None:
    """``ldp x29, x30, [sp, #80]`` brings both saved registers back."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-96, PTR_WIDTH)
    saved_fp = Pointer(FRAME, domain.constant(-16, PTR_WIDTH))
    state.write_frame_slot(-16, 8, saved_fp)
    state.write_frame_slot(-8, 8, domain.parameter(PTR_WIDTH, 2))
    step(
        state,
        arm(
            "ldp",
            written=(reg("x29", "x29"), reg("x30", "x30")),
            reads=(reg("sp", "sp"),),
            memory=(mem(base=reg("sp", "sp"), displacement=80, width=16),),
        ),
        ARM,
    )
    assert state.read_pointer("x29") == saved_fp
    assert state.read_register("x30") == domain.parameter(PTR_WIDTH, 2)


def test_aarch64_pre_index_writeback_moves_the_stack_pointer() -> None:
    """``stp x29, x30, [sp, #-16]!`` lowers the stack pointer by 16 first."""
    state = AbstractState()
    state.write_register("x29", domain.unknown(PTR_WIDTH))
    state.write_register("x30", domain.unknown(PTR_WIDTH))
    step(
        state,
        arm(
            "stp",
            reads=(reg("x29", "x29"), reg("x30", "x30"), reg("sp", "sp")),
            memory=(
                mem(
                    base=reg("sp", "sp"),
                    displacement=-16,
                    width=16,
                    direction=MemoryDirection.WRITE,
                    writeback=WritebackMode.PRE,
                    writeback_offset=-16,
                ),
            ),
        ),
        ARM,
    )
    assert as_signed(state.sp_frame_offset) == -16
    assert state.read_frame_slot(-16, 8).is_unknown
    assert state.read_frame_slot(-8, 8).is_unknown


def test_aarch64_post_index_writeback_moves_the_base_register() -> None:
    """``ldr x0, [x1], #8`` reads the base and then moves the base on by 8."""
    state = AbstractState()
    pointer = Pointer(Region(RegionKind.HEAP, 0x2000), domain.constant(16, PTR_WIDTH))
    state.write_register("x1", pointer)
    step(
        state,
        arm(
            "ldr",
            reads=(reg("x1", "x1"),),
            written=(reg("x0", "x0"),),
            memory=(
                mem(
                    base=reg("x1", "x1"),
                    width=8,
                    writeback=WritebackMode.POST,
                    writeback_offset=8,
                ),
            ),
        ),
        ARM,
    )
    moved = state.read_pointer("x1")
    assert moved is not None
    assert as_signed(moved.offset) == 24


def test_aarch64_add_sp_names_a_frame_object() -> None:
    """``add x1, sp, #12`` addresses the frame at the stack pointer's offset plus 12."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-96, PTR_WIDTH)
    step(
        state,
        arm(
            "add",
            reads=(reg("sp", "sp"),),
            written=(reg("x1", "x1"),),
            immediates=(Immediate(value=12),),
        ),
        ARM,
    )
    pointer = state.read_pointer("x1")
    assert pointer is not None
    assert pointer.region == FRAME
    assert as_signed(pointer.offset) == -84


def test_aarch64_sub_sp_moves_the_frame_offset() -> None:
    """``sub sp, sp, #96`` deepens the frame by 96 bytes."""
    state = AbstractState()
    step(
        state,
        arm(
            "sub",
            reads=(reg("sp", "sp"),),
            written=(reg("sp", "sp"),),
            immediates=(Immediate(value=96),),
        ),
        ARM,
    )
    assert as_signed(state.sp_frame_offset) == -96


def test_aarch64_adrp_names_a_data_object() -> None:
    """``adrp x8, 0x2000`` points x8 at the resolved page of a data object."""
    state = AbstractState()
    step(
        state,
        arm(
            "adrp",
            written=(reg("x8", "x8"),),
            immediates=(Immediate(value=0, resolved_address=0x2000),),
        ),
        ARM,
    )
    pointer = state.read_pointer("x8")
    assert pointer is not None
    assert pointer.region == Region(RegionKind.DATA, 0x2000)
    assert pointer.offset.as_constant() == 0


def test_aarch64_subs_fixes_the_compare_facts() -> None:
    """``subs x8, x8, #0`` fixes the compare of x8 against zero and keeps x8."""
    state = AbstractState()
    state.write_register("x8", domain.constant(5, PTR_WIDTH))
    step(
        state,
        arm(
            "subs",
            reads=(reg("x8", "x8"),),
            written=(reg("x8", "x8"), reg("nzcv", "nzcv", 0)),
            immediates=(Immediate(value=0),),
        ),
        ARM,
    )
    facts = state.flags
    assert facts is not None
    assert facts.left.as_constant() == 5
    assert facts.right.as_constant() == 0
    assert facts.left_loc is not None and facts.left_loc.family == "x8"
    assert state.read_register("x8").as_constant() == 5


def test_aarch64_cbz_tests_its_register_and_leaves_the_flags() -> None:
    """``cbz x0`` compares x0 against zero and keeps the earlier flags.

    A flag-reading branch after it still sees the cmp before it, so the
    cbz facts must never take the flags' place.
    """
    state = AbstractState()
    state.write_register("x0", domain.unknown(PTR_WIDTH))
    earlier = CompareFacts(
        kind="cmp", left=domain.unknown(PTR_WIDTH), right=domain.constant(5, PTR_WIDTH)
    )
    state.flags = earlier
    cbz = arm("cbz", reads=(reg("x0", "x0"),), kind=InstructionKind.COND_BRANCH, target=0x1100)
    step(state, cbz, ARM)
    assert state.flags is earlier
    facts = zero_test_facts(state, cbz, ARM)
    assert facts is not None
    assert facts.right.as_constant() == 0
    assert facts.left_loc is not None and facts.left_loc.family == "x0"


def test_aarch64_str_store_separates_the_source_from_the_base() -> None:
    """``str x19, [sp, #8]`` stores x19, not the base register sp."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-48, PTR_WIDTH)
    state.write_register("x19", domain.parameter(PTR_WIDTH, 1))
    step(
        state,
        arm(
            "str",
            reads=(reg("x19", "x19"), reg("sp", "sp")),
            memory=(mem(base=reg("sp", "sp"), displacement=8, width=8, direction=MemoryDirection.WRITE),),
        ),
        ARM,
    )
    assert state.read_frame_slot(-40, 8) == domain.parameter(PTR_WIDTH, 1)


def test_aarch64_ldrsw_sign_extends_the_load() -> None:
    """``ldrsw x0, [x8]`` reads the 4-byte slot and sign-extends it."""
    state = AbstractState()
    pointer = Pointer(FRAME, domain.constant(-16, PTR_WIDTH))
    state.write_register("x8", pointer)
    state.write_frame_slot(-16, 4, domain.interval(-8, -4, 32, signed=True))
    step(
        state,
        arm(
            "ldrsw",
            reads=(reg("x8", "x8"),),
            written=(reg("x0", "x0"),),
            memory=(mem(base=reg("x8", "x8"), width=4, signed=True),),
        ),
        ARM,
    )
    loaded = state.read_register("x0")
    assert loaded.signed_bounds
    assert (loaded.low, loaded.high) == (-8, -4)


# -- the conservative step -----------------------------------------------


def test_unmodelled_instruction_writes_unknown_and_keeps_the_rest() -> None:
    """An instruction no handler covers writes its destination unknown."""
    state = AbstractState()
    state.write_register("rax", domain.constant(7, PTR_WIDTH))
    state.write_register("rbx", domain.constant(9, PTR_WIDTH))
    outcome = step(
        state,
        x86("aesenc", reads=(reg("rax", "rax"),), written=(reg("rax", "rax"),)),
        X86,
    )
    assert outcome.unmodelled == "aesenc"
    assert state.read_register("rax").is_unknown
    assert state.read_register("rbx").as_constant() == 9


def test_unparsed_instruction_is_reported() -> None:
    """A record the decoder could not parse reports itself as unmodelled."""
    state = AbstractState()
    bad = Instruction.not_parsed(
        address=0x1000,
        size=4,
        raw_bytes=b"",
        mnemonic="",
        operand_text="",
        arch="x86_64",
        detail="unsupported mnemonic",
    )
    outcome = step(state, bad, X86)
    assert outcome.unmodelled == "not parsed"


def test_unmodelled_store_through_an_unknown_pointer_frees_heap_and_data() -> None:
    """A store no handler models empties the slots a wild store may change."""
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-32, PTR_WIDTH)
    state.write_heap_slot(0x2000, 0, 8, domain.constant(1, PTR_WIDTH))
    state.write_data_slot(0x4000, 8, domain.constant(2, PTR_WIDTH))
    state.write_frame_slot(-16, 8, domain.constant(3, PTR_WIDTH))
    state.write_frame_slot(-40, 8, domain.constant(4, PTR_WIDTH))
    step(
        state,
        x86(
            "orlobs",
            reads=(reg("rax", "rax"),),
            memory=(mem(base=reg("rax", "rax"), width=8, direction=MemoryDirection.WRITE),),
            written=(reg("rax", "rax"),),
        ),
        X86,
    )
    assert state.read_heap_slot(0x2000, 0, 8).is_unknown
    assert state.read_data_slot(0x4000, 8).is_unknown
    assert state.read_frame_slot(-16, 8).is_unknown
    assert state.read_frame_slot(-40, 8).as_constant() == 4


# -- decoded regressions -------------------------------------------------
#
# Each test below assembles its instructions with nyxstone at 0x1000 and
# runs them from the entry state, so the parameter registers hold their
# pristine values. ``L`` names 0x1100 for the branches.

needs_disassembler = pytest.mark.needs_disassembler

TRIPLES = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu"}


@cache
def _assembler(triple):
    from blint.lib.disassembler import Nyxstone

    return Nyxstone(triple)


def decoded(arch, text):
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    triple = TRIPLES[arch]
    raw = _assembler(triple).assemble(text, 0x1000, {"L": 0x1100})
    return decode_function_bytes(bytes(raw), address=0x1000, arch_target=triple)


def run(arch, text, state=None):
    ctx = TransferContext(arch=arch, convention=SYSV_X86_64 if arch == "x86_64" else AAPCS64)
    state = entry_state(ctx) if state is None else state
    for ins in decoded(arch, text):
        step(state, ins, ctx)
    return state


def constant_of(state, family):
    content = state.registers.get(family)
    assert isinstance(content, domain.Value), content
    return content.as_constant()


def slot(state, offset, width=8):
    return state.read_frame_slot(offset, width)


@needs_disassembler
def test_decoded_flag_writing_add_ends_earlier_compare_facts() -> None:
    """``cmp rax, 5; add rcx, 1``: the branch reads the add's flags."""
    state = run("x86_64", "mov rax, qword ptr [rsi]\ncmp rax, 5\nadd rcx, 1")
    assert state.flags is None


@needs_disassembler
def test_decoded_subs_replaces_earlier_compare_facts() -> None:
    """``cmp x0, #5; subs x3, x3, #1``: the flags now compare x3, not x0."""
    state = run("aarch64", "ldr x0, [x1]\ncmp x0, #5\nsubs x3, x2, #1")
    assert state.flags is not None
    assert state.flags.left_loc.family == "x2"
    assert state.flags.right.as_constant() == 1


@needs_disassembler
def test_decoded_cmn_compares_with_the_negated_constant() -> None:
    state = run("aarch64", "ldr x0, [x1]\ncmp x0, #5\ncmn x3, #1")
    assert state.flags is not None
    assert state.flags.left_loc == Location.register("x3")
    assert state.flags.right.signed_constant() == -1


@needs_disassembler
@pytest.mark.parametrize("compare", ["cmn x3, x4", "cmn x3, #0"])
def test_decoded_cmn_without_a_constant_to_negate_keeps_no_facts(compare) -> None:
    """The carry of an addition of zero is clear, that of ``cmp x3, #0`` is set."""
    state = run("aarch64", f"ldr x0, [x1]\ncmp x0, #5\n{compare}")
    assert state.flags is None


@needs_disassembler
def test_decoded_subs_onto_its_operand_drops_that_location() -> None:
    """``subs x0, x0, #1`` compares the old x0; the new x0 is not narrowed."""
    state = run("aarch64", "ldr x0, [x1]\nsubs x0, x0, #1")
    assert state.flags is not None
    assert state.flags.operation == COMPARE_SUBTRACT
    assert state.flags.left_loc is None


@needs_disassembler
def test_decoded_mov_rsp_rbp_restores_the_stack_pointer() -> None:
    state = run(
        "x86_64",
        "push rbp\nmov rbp, rsp\nsub rsp, 32\nmov qword ptr [rbp-8], 7\nmov rsp, rbp\npop rbp",
    )
    assert state.sp_frame_offset.as_constant() == 0
    assert "rsp" not in state.registers


@needs_disassembler
def test_decoded_post_index_load_writes_the_loaded_register() -> None:
    state = run(
        "aarch64",
        "sub sp, sp, #32\nmov x0, #99\nmov x5, #7\nstr x5, [sp]\nmov x1, sp\nldr x0, [x1], #8",
    )
    assert constant_of(state, "x0") == 7
    assert state.registers["x1"] == Pointer(FRAME, domain.constant(-24, PTR_WIDTH))


@needs_disassembler
def test_decoded_epilogue_ldp_restores_both_registers() -> None:
    state = run(
        "aarch64",
        "mov x29, #1\nmov x30, #2\nstp x29, x30, [sp, #-16]!\nmov x29, #5\nmov x30, #6\nldp x29, x30, [sp], #16",
    )
    assert constant_of(state, "x29") == 1
    assert constant_of(state, "x30") == 2
    assert state.sp_frame_offset.as_constant() == 0
    assert "sp" not in state.registers


@needs_disassembler
def test_decoded_ldp_w_reads_the_low_halves() -> None:
    state = run(
        "aarch64",
        "movz x0, #1, lsl #32\nmovk x0, #1\nmov w1, #2\nstp w0, w1, [sp, #-16]!\nldp w2, w3, [sp]",
    )
    assert constant_of(state, "x2") == 1
    assert constant_of(state, "x3") == 2


@needs_disassembler
def test_decoded_narrow_store_of_a_pointer_reads_back_unknown() -> None:
    state = run("aarch64", "add x0, sp, #8\nsub sp, sp, #32\nstr w0, [sp]\nldrsw x2, [sp]")
    assert isinstance(state.registers["x2"], domain.Value)
    assert state.registers["x2"].is_unknown


@needs_disassembler
def test_decoded_high_byte_store_writes_bits_8_to_15() -> None:
    state = run("x86_64", "mov eax, 0x1234\nmov byte ptr [rsp-8], ah")
    assert slot(state, -8, 1).as_constant() == 0x12


@needs_disassembler
def test_decoded_high_byte_add_adds_into_bits_8_to_15() -> None:
    state = run("x86_64", "mov eax, 0x0102\nadd ah, 1")
    assert constant_of(state, "rax") == 0x202


@needs_disassembler
def test_decoded_sub_al_ah_reads_both_bytes() -> None:
    state = run("x86_64", "mov eax, 0x0105\nsub al, ah")
    assert constant_of(state, "rax") == 0x104


@needs_disassembler
def test_decoded_add_al_ah_reads_both_bytes() -> None:
    state = run("x86_64", "mov eax, 0x0105\nadd al, ah")
    assert constant_of(state, "rax") == 0x106


@needs_disassembler
def test_decoded_three_operand_imul_multiplies_the_source() -> None:
    state = run("x86_64", "mov eax, 3\nmov ebx, 7\nimul rax, rbx, 5")
    assert constant_of(state, "rax") == 35


@needs_disassembler
def test_decoded_cwde_zeroes_the_upper_half() -> None:
    state = run("x86_64", "mov eax, 0x8000\ncwde")
    assert constant_of(state, "rax") == 0xFFFF8000


@needs_disassembler
def test_decoded_push_of_memory_pushes_the_loaded_value() -> None:
    state = run(
        "x86_64",
        "mov qword ptr [rsp-16], 5\nlea rbp, [rsp-16]\npush qword ptr [rbp]\npop rcx",
    )
    assert constant_of(state, "rcx") == 5


@needs_disassembler
def test_decoded_push_with_unknown_stack_pointer_reaches_the_frame() -> None:
    state = run("x86_64", "sub rsp, 64\nmov qword ptr [rsp+16], 1\nsub rsp, rdx\npush 9")
    assert slot(state, -48).is_unknown


@needs_disassembler
def test_decoded_pop_into_memory_stores_the_popped_value() -> None:
    state = run(
        "x86_64",
        "sub rsp, 64\nmov qword ptr [rsp+16], 1\nlea rax, [rsp+16]\npush 5\npop qword ptr [rax]",
    )
    assert slot(state, -48).as_constant() == 5


@needs_disassembler
def test_decoded_rep_stos_empties_the_frame_it_reaches() -> None:
    state = run(
        "x86_64",
        "sub rsp, 64\nmov qword ptr [rsp+16], 1\nmov rdi, rsp\nmov ecx, 8\nxor eax, eax\n"
        "rep stosq qword ptr es:[rdi], rax",
    )
    assert slot(state, -48).is_unknown


@needs_disassembler
def test_decoded_dc_zva_empties_the_frame_it_reaches() -> None:
    state = run("aarch64", "sub sp, sp, #64\nmov x1, #7\nstr x1, [sp, #16]\nmov x0, sp\ndc zva, x0")
    assert slot(state, -48).is_unknown


@needs_disassembler
def test_decoded_data_slots_key_on_the_absolute_address() -> None:
    state = run(
        "x86_64",
        "mov qword ptr [0x3008], 1\nmov eax, 0x3000\nmov qword ptr [rax+8], 2\nmov rcx, qword ptr [0x3008]",
    )
    assert constant_of(state, "rcx") == 2


@needs_disassembler
def test_decoded_store_through_a_parameter_may_write_a_global() -> None:
    state = run("x86_64", "mov qword ptr [0x3008], 1\nmov qword ptr [rdi], 2\nmov rcx, qword ptr [0x3008]")
    assert state.registers["rcx"].is_unknown


@needs_disassembler
def test_decoded_frame_pointer_in_the_index_names_the_frame() -> None:
    """``[rdi + rax]`` with rdi an integer parameter and rax a frame address."""
    state = run(
        "x86_64",
        "sub rsp, 32\nmov qword ptr [rsp+16], 1\nlea rax, [rsp+16]\nmov qword ptr [rdi+rax], 2",
    )
    assert slot(state, -16).is_unknown


@needs_disassembler
def test_decoded_frame_pointer_in_the_index_beside_a_constant_base() -> None:
    state = run(
        "x86_64",
        "mov qword ptr [rsp-16], 1\nlea rax, [rsp-16]\nxor edx, edx\nmov qword ptr [rdx+rax], 2",
    )
    assert slot(state, -16).as_constant() == 2


@needs_disassembler
def test_decoded_32_bit_add_to_a_parameter_stays_an_integer() -> None:
    x86 = run("x86_64", "add edi, 1")
    assert isinstance(x86.registers["rdi"], domain.Value)
    arm = run("aarch64", "add w0, w0, #1")
    assert isinstance(arm.registers["x0"], domain.Value)


@needs_disassembler
def test_decoded_and_of_a_frame_pointer_is_no_frame_offset() -> None:
    state = run("aarch64", "sub x9, sp, #40\nand sp, x9, #0xfffffffffffffff0")
    assert state.sp_frame_offset.is_unknown


@needs_disassembler
def test_decoded_shifted_immediate_adds_its_shifted_value() -> None:
    state = run("aarch64", "mov x1, #5\nadd x0, x1, #1, lsl #12")
    assert constant_of(state, "x0") == 4101


@needs_disassembler
def test_decoded_compare_reads_the_shifted_operand() -> None:
    immediate = run("aarch64", "ldr x0, [x1]\ncmp x0, #1, lsl #12")
    assert immediate.flags.right.as_constant() == 4096
    register = run("aarch64", "ldr x0, [x1]\nmov x2, #4\ncmp x0, x2, lsl #2")
    assert register.flags.right.as_constant() == 16
    assert register.flags.right_loc is None


@needs_disassembler
def test_decoded_movk_reads_its_shift() -> None:
    state = run("aarch64", "mov x0, #7\nmovk x0, #5, lsl #32")
    assert constant_of(state, "x0") == 0x500000007


@needs_disassembler
def test_decoded_movk_of_a_w_register_clears_the_upper_half() -> None:
    state = run("aarch64", "movz x0, #1, lsl #32\nmovk w0, #5")
    assert constant_of(state, "x0") == 5


@needs_disassembler
def test_decoded_uxtb_keeps_the_low_byte() -> None:
    state = run("aarch64", "mov w1, #0x1234\nuxtb w0, w1")
    assert constant_of(state, "x0") == 0x34


@needs_disassembler
def test_decoded_sxtb_sign_extends_from_bit_7() -> None:
    state = run("aarch64", "mov w1, #0x80\nsxtb x0, w1")
    assert as_signed(state.registers["x0"]) == -128


@needs_disassembler
def test_decoded_mneg_negates_the_product() -> None:
    state = run("aarch64", "mov x1, #3\nmov x2, #4\nmneg x0, x1, x2")
    assert as_signed(state.registers["x0"]) == -12


@needs_disassembler
def test_decoded_ret_imm16_pops_the_extra_bytes() -> None:
    state = run("x86_64", "ret 16")
    assert state.sp_frame_offset.as_constant() == 24


@needs_disassembler
def test_decoded_push_onto_a_compared_slot_ends_the_facts() -> None:
    """The push writes the slot it resolves before the stack pointer moves."""
    state = run("x86_64", "sub rsp, 16\nmov rax, qword ptr [rsi]\ncmp qword ptr [rsp-8], 5\npush rax")
    assert state.flags is None


@needs_disassembler
def test_decoded_w_register_flag_setting_forms_read_32_bit_operands() -> None:
    """``subs w0, w1, w2`` with x2 holding 0x1_0000_0003 subtracts 3."""
    setup = "movz x2, #1, lsl #32\nmovk x2, #3\nmov w1, #5\n"
    subs = run("aarch64", setup + "subs w0, w1, w2")
    assert constant_of(subs, "x0") == 2
    assert subs.flags.left.width == 32 and subs.flags.right.width == 32
    assert subs.flags.right.as_constant() == 3
    adds = run("aarch64", setup + "adds w0, w1, w2")
    assert constant_of(adds, "x0") == 8
    assert adds.flags.right.width == 32


# -- second-pass review regressions --------------------------------------
#
# Each test below assembles real instructions and states the concrete
# value the machine holds; the engine may know less, never something else.


def _cfg_run(arch, text, call_names=None, labels=None, convention=None):
    """Assemble at 0x1000, build the real CFG and run the driver over it."""
    from blint.lib.cfg import build_function_cfg
    from blint.lib.memsafe.driver import analyze_cfg
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    triple = TRIPLES[arch]
    raw = _assembler(triple).assemble(text, 0x1000, labels or {"L": 0x9000})
    instructions = decode_function_bytes(bytes(raw), address=0x1000, arch_target=triple)
    if convention is None:
        convention = SYSV_X86_64 if arch == "x86_64" else AAPCS64
    ctx = TransferContext(arch=arch, convention=convention)
    return analyze_cfg(instructions, build_function_cfg(instructions, 0x1000), ctx, call_names)


def _edges(arch, text, state):
    """The taken and fall-through states of the text's last instruction."""
    from blint.lib.memsafe.driver import _narrow_for_branch

    ctx = TransferContext(arch=arch, convention=SYSV_X86_64 if arch == "x86_64" else AAPCS64)
    instructions = decoded(arch, text)
    for ins in instructions[:-1]:
        step(state, ins, ctx)
    return _narrow_for_branch(state, instructions[-1], ctx)


@needs_disassembler
def test_decoded_right_operand_narrows_on_the_same_edge() -> None:
    """``cmp rax, rbx; je`` with rax 5 and rbx in {5, 6}: taken means rbx is 5."""
    state = entry_state(X86)
    state.write_register("rax", domain.constant(5, 64))
    state.write_register("rbx", domain.set_of([5, 6], 64))
    taken, fall = _edges("x86_64", "cmp rax, rbx\nje L", state)
    assert taken.registers["rbx"].elements == (5,)
    assert fall.registers["rbx"].elements == (6,)


@needs_disassembler
def test_decoded_adds_flags_narrow_nothing() -> None:
    """``adds x0, x1, #5; b.ge`` is taken for x1 = -2 and for x1 = 0."""
    state = entry_state(ARM)
    state.write_register("x1", domain.set_of([0, 3, 10, (1 << 64) - 2], 64))
    taken, fall = _edges("aarch64", "adds x0, x1, #5\nb.ge L", state)
    assert taken.registers["x1"].elements == (0, 3, 10, (1 << 64) - 2)
    assert fall.registers["x1"].elements == (0, 3, 10, (1 << 64) - 2)


@needs_disassembler
def test_decoded_pop_into_an_rsp_slot_writes_above_the_new_top() -> None:
    """``pop qword ptr [rsp+8]`` stores at the new rsp + 8, entry offset 16."""
    state = entry_state(X86)
    state.write_frame_slot(0, 8, domain.constant(222, 64))
    state.write_frame_slot(16, 8, domain.constant(111, 64))
    state.write_frame_slot(24, 8, domain.constant(333, 64))
    state = run("x86_64", "pop qword ptr [rsp+8]", state)
    assert state.sp_frame_offset.as_constant() == 8
    assert slot(state, 16).as_constant() == 222
    assert slot(state, 24).as_constant() == 333


@needs_disassembler
def test_decoded_pair_store_of_its_own_base_stores_the_base() -> None:
    """``stp x1, x2, [x1]`` puts the frame address in the first slot.

    ``stp x2, x1, [x1, #32]`` lists like ``stp x2, x2``, so its second
    slot holds the address or 7 and reads unknown.
    """
    state = run(
        "aarch64",
        "sub sp, sp, #64\nmov x1, sp\nmov x2, #7\nstp x1, x2, [x1]\nstp x2, x1, [x1, #32]",
    )
    assert slot(state, -64) == Pointer(FRAME, domain.constant(-64 & ((1 << 64) - 1), PTR_WIDTH))
    assert slot(state, -56).as_constant() == 7
    assert slot(state, -32).as_constant() == 7
    assert slot(state, -24).is_unknown


def _last_state(analysis):
    return analysis.observations[-1].state


@needs_disassembler
def test_decoded_frame_address_in_a_stack_argument_escapes() -> None:
    """A frame address in the 7th-argument slot reaches the callee."""
    analysis = _cfg_run(
        "x86_64",
        "sub rsp, 64\nmov qword ptr [rsp+32], 7\nlea rax, [rsp+32]\nmov qword ptr [rsp], rax\ncall L\ncall L",
    )
    assert _last_state(analysis).read_frame_slot(-32, 8).is_unknown


@needs_disassembler
def test_decoded_interior_frame_address_reaches_the_whole_object() -> None:
    """``f(&arr[1])`` may write ``arr[0]``."""
    analysis = _cfg_run(
        "x86_64",
        "sub rsp, 64\nmov qword ptr [rsp], 3\nmov qword ptr [rsp+8], 4\nlea rdi, [rsp+8]\ncall L\ncall L",
    )
    assert _last_state(analysis).read_frame_slot(-64, 8).is_unknown


@needs_disassembler
def test_decoded_frame_escape_is_transitive_past_a_spill_slot() -> None:
    """The escaped object at -56 holds &slot(-32), past rdi's spill at -48."""
    analysis = _cfg_run(
        "x86_64",
        "sub rsp, 64\nmov qword ptr [rsp+16], rdi\nmov qword ptr [rsp+32], 7\nlea rax, [rsp+32]\n"
        "mov qword ptr [rsp+8], rax\nlea rdi, [rsp+8]\ncall L\ncall L",
    )
    state = _last_state(analysis)
    assert (-48, 8) in state.spill_slots
    assert state.read_frame_slot(-32, 8).is_unknown


@needs_disassembler
def test_decoded_frame_address_copied_through_a_vector_register_escapes() -> None:
    """``movups`` copies a stored frame address into the parameter's object."""
    analysis = _cfg_run(
        "x86_64",
        "mov rbx, rdi\nsub rsp, 64\nmov qword ptr [rsp+32], 7\nlea rax, [rsp+32]\nmov qword ptr [rsp], rax\n"
        "movups xmm0, xmmword ptr [rsp]\nmovups xmmword ptr [rbx], xmm0\ncall L\ncall L",
    )
    assert _last_state(analysis).read_frame_slot(-32, 8).is_unknown


@needs_disassembler
def test_decoded_win64_call_overwrites_the_home_area() -> None:
    """The callee owns the 32 bytes at rsp; the slot above them survives."""
    from blint.lib.abi import WIN64

    analysis = _cfg_run(
        "x86_64",
        "sub rsp, 40\nmov qword ptr [rsp], 7\nmov qword ptr [rsp+32], 8\ncall L\ncall L",
        convention=WIN64,
    )
    state = _last_state(analysis)
    assert state.read_frame_slot(-40, 8).is_unknown
    assert state.read_frame_slot(-8, 8).as_constant() == 8


@needs_disassembler
def test_decoded_indexed_store_reaches_the_red_zone() -> None:
    """``mov [rsp+rcx*8-64], rax`` with rcx = 6 overwrites [rsp-16]."""
    state = run(
        "x86_64",
        "mov qword ptr [rsp-16], 5\nmov qword ptr [rsp+rcx*8-64], rax\nmov rbx, qword ptr [rsp-16]",
    )
    assert state.registers["rbx"].is_unknown


@needs_disassembler
def test_decoded_32_bit_copy_of_a_parameter_is_no_pointer_to_its_object() -> None:
    """``mov eax, edi`` holds the low half of rdi, not rdi."""
    from blint.lib.memsafe.transfer import promote_base

    state = run("x86_64", "mov eax, edi")
    assert state.registers["rax"].unsigned_reading() == (0, 0xFFFFFFFF, 1)
    assert promote_base(state, "rax", X86).region.kind is RegionKind.UNKNOWN


@needs_disassembler
def test_decoded_high_byte_test_leaves_the_low_byte_alone() -> None:
    """``test ah, ah; je`` taken says nothing about al: rax may be 0x0005."""
    state = entry_state(X86)
    state.write_register("rax", domain.unknown(64))
    taken, _fall = _edges("x86_64", "test ah, ah\nje L", state)
    assert taken.register_reading("rax", 8).is_unknown


@needs_disassembler
def test_decoded_call_to_the_next_instruction_pushes_its_return_address() -> None:
    """``call next; pop rbx`` leaves rsp where it was, 16 below entry."""
    analysis = _cfg_run(
        "x86_64",
        "sub rsp, 16\nmov qword ptr [rsp], 5\ncall N\nN:\npop rbx\nmov rax, qword ptr [rsp]\ncall L",
        labels={"L": 0x9000},
    )
    state = _last_state(analysis)
    assert state.sp_frame_offset.signed_constant() == -16
    assert state.registers["rax"].as_constant() == 5


@needs_disassembler
def test_decoded_conditional_tail_jump_is_observed() -> None:
    """``je ext`` calls ext on its taken edge, where rdi is zero."""
    analysis = _cfg_run("x86_64", "test rdi, rdi\nje L\nmov eax, 1\nret", {0x9000: "ext"})
    observation = analysis.observation_at(0x1003)
    assert observation is not None and observation.call_name == "ext"
    assert observation.state.registers["rdi"].as_constant() == 0


@needs_disassembler
def test_decoded_indirect_tail_jump_is_named_through_its_slot() -> None:
    """``jmp [rip+0x1000]`` at 0x1003, six bytes long, reads the slot at 0x2009."""
    analysis = _cfg_run("x86_64", "mov rdi, rsi\njmp qword ptr [rip+0x1000]", {0x2009: "memcpy"})
    observation = analysis.observation_at(0x1003)
    assert observation is not None and observation.call_name == "memcpy"


# -- decoded i386 and ARM32 forms ------------------------------------------
#
# The 32-bit targets assemble their own shapes: the conditional join,
# the literal pools and the position-independent idioms, the block
# transfers, the i386 stack arguments and callee-pop, and the compare
# forms whose NULL-guard reading the detectors depend on. Each test
# assembles real instructions with nyxstone and runs them through the
# same transfer functions the engine runs.

ARM32_TRIPLE = "armv7-linux-gnueabihf"
THUMB_TRIPLE = "thumbv7-linux-gnueabihf"


class _FlatMemory:
    """The memory a pool test points the transfer context at.

    Every image is read-only unless its base is named in ``writable``,
    the way a loaded ``.data`` section is.
    """

    def __init__(self, image: dict[int, bytes], writable: tuple[int, ...] = ()):
        self._image = image
        self._writable = set(writable)

    def read_memory(self, address: int, size: int) -> bytes:
        for base, data in self._image.items():
            if base <= address and address + size <= base + len(data):
                return data[address - base : address - base + size]
        return b""

    def immutable_bytes(self, address: int, size: int) -> bytes | None:
        for base, data in self._image.items():
            if base <= address and address + size <= base + len(data):
                if base in self._writable:
                    return None
                return data[address - base : address - base + size]
        return None

    def maps(self, address: int) -> bool:
        return any(base <= address < base + len(data) for base, data in self._image.items())


def raw_32(arch, text):
    """The bytes one assembled 32-bit form produces."""
    triple = THUMB_TRIPLE if arch == "thumb" else {"arm32": ARM32_TRIPLE, "i386": "i386-linux-gnu"}[arch]
    return bytes(_assembler(triple).assemble(text, 0x1000))


def decoded_32(arch, text):
    """Instructions the real decoder builds from one assembled 32-bit form."""
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    if arch == "thumb":
        raw = _assembler(THUMB_TRIPLE).assemble(text, 0x1000)
        return decode_function_bytes(bytes(raw), address=0x1000, arch_target="arm-linux-gnueabihf", mode="thumb")
    if arch == "arm32":
        raw = _assembler(ARM32_TRIPLE).assemble(text, 0x1000)
        return decode_function_bytes(bytes(raw), address=0x1000, arch_target="arm-linux-gnueabihf", mode="arm")
    triple, target = {
        "arm32": (ARM32_TRIPLE, "arm-linux-gnueabihf"),
        "i386": ("i386-linux-gnu", "i386-linux-gnu"),
    }[arch]
    raw = _assembler(triple).assemble(text, 0x1000)
    return decode_function_bytes(bytes(raw), address=0x1000, arch_target=target)


def run_32(arch, text, state=None, memory=None, thumb=False):
    from blint.lib.abi import AAPCS32_HARD, I386_CDECL

    convention = I386_CDECL if arch == "i386" else AAPCS32_HARD
    ctx = TransferContext(arch="arm32" if arch in ("arm32", "thumb") else arch, convention=convention, memory=memory)
    state = entry_state(ctx) if state is None else state
    for ins in decoded_32("thumb" if thumb else arch, text):
        step(state, ins, ctx)
    return state, ctx


@needs_disassembler
def test_decoded_arm32_conditional_move_joins_the_skipped_edge() -> None:
    """movne leaves r3 as it came in; an unconditional mov sets it."""
    conditional, _ctx = run_32("arm32", "cmp r1, #0\nmovne r3, #90")
    assert conditional.registers.get("r3").is_unknown
    unconditional, _ctx = run_32("arm32", "mov r3, #90")
    assert unconditional.registers.get("r3").as_constant() == 90


@needs_disassembler
def test_decoded_arm32_conditional_store_joins_the_skipped_edge() -> None:
    """strne writes its slot on the ran edge only."""
    conditional, _ctx = run_32("arm32", "sub sp, sp, #16\nmov r7, sp\nmov r3, #90\ncmp r1, #0\nstrne r3, [r7]")
    assert conditional.read_frame_slot(-16, 4).is_unknown
    unconditional, _ctx = run_32("arm32", "sub sp, sp, #16\nmov r7, sp\nmov r3, #90\nstr r3, [r7]")
    assert unconditional.read_frame_slot(-16, 4).as_constant() == 90


@needs_disassembler
def test_decoded_thumb_it_block_store_joins_the_skipped_edge() -> None:
    """An it block around a store joins the same way in Thumb state."""
    conditional, _ctx = run_32(
        "thumb",
        "sub sp, sp, #16\nmov r7, sp\nmov r3, #90\ncmp r1, #0\nit ne\nstrne r3, [r7]",
        thumb=True,
    )
    assert conditional.read_frame_slot(-16, 4).is_unknown


@needs_disassembler
def test_decoded_arm32_literal_pool_load_reads_the_word() -> None:
    """ldr r2, [pc, #imm] reads the pool word out of the binary."""
    memory = _FlatMemory({0x1000: raw_32("arm32", "ldr r2, [pc, #4]\nbx lr\nb .\n.word 0x1234")})
    state, _ctx = run_32("arm32", "ldr r2, [pc, #4]\nbx lr", memory=memory)
    assert state.registers.get("r2").as_constant() == 0x1234


@needs_disassembler
def test_decoded_thumb_literal_pool_rounds_the_pc_base() -> None:
    """A Thumb literal load at a 2 mod 4 address reads Align(PC, 4) + imm.

    The load sits at 0x1002, so the architecture reads the program
    counter as 0x1006 and rounds it down to 0x1004: the pool word is
    at 0x1008. Without the rounding the load would read the half-word
    boundary at 0x100a instead, and this test fails with whatever the
    next bytes hold.
    """
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    code = _assembler(THUMB_TRIPLE).assemble("ldr r2, [pc, #4]\nbx lr", 0x1002)
    data = (
        bytes.fromhex("0000")  # filler at 0x1000
        + bytes(code)  # the load at 0x1002, bx lr at 0x1004
        + bytes.fromhex("0000")  # filler at 0x1006
        + (0x1234).to_bytes(4, "little")  # the pool word at 0x1008
        + bytes.fromhex("ffff")  # 0x100c, past the pool word
    )
    memory = _FlatMemory({0x1000: data})
    from blint.lib.abi import AAPCS32_HARD

    ctx = TransferContext(arch="arm32", convention=AAPCS32_HARD, memory=memory)
    state = entry_state(ctx)
    for ins in decode_function_bytes(
        bytes(code), address=0x1002, arch_target="arm-linux-gnueabihf", mode="thumb"
    ):
        if ins.mnemonic.startswith("ldr"):
            step(state, ins, ctx)
    assert state.registers.get("r2").as_constant() == 0x1234


def _got_relative_state(word, loader_fills=False):
    """A state whose r0 points the GOT-relative load at the pool word.

    ``loader_fills`` marks the image as one the program cannot rely on,
    the way a slot a load-time relocation rewrites is.
    """
    from blint.lib.abi import AAPCS32_HARD

    raw = raw_32("arm32", f"ldr r4, [pc, r0]\nbx lr\nb .\n.word {word:#x}")
    memory = _FlatMemory({0x1000: raw}, writable=(0x1000,) if loader_fills else ())
    ctx = TransferContext(arch="arm32", convention=AAPCS32_HARD, memory=memory)
    state = entry_state(ctx)
    # The index register reaches the pool word: it sits at 0x100C and
    # the program counter reads 0x1008 here.
    state.write_register("r0", domain.constant(4, 32))
    return state, ctx


@needs_disassembler
def test_decoded_arm32_got_relative_load_reads_the_slot() -> None:
    """ldr r4, [pc, r0] reads the GOT slot at the program counter plus the index."""
    state, ctx = _got_relative_state(0x5678)
    for ins in decoded_32("arm32", "ldr r4, [pc, r0]"):
        step(state, ins, ctx)
    assert state.registers.get("r4").as_constant() == 0x5678


@needs_disassembler
def test_decoded_arm32_got_slot_the_linker_fills_later_reads_unknown() -> None:
    """A slot a load-time relocation rewrites reads unknown, whatever the file holds."""
    state, ctx = _got_relative_state(0x5678, loader_fills=True)
    for ins in decoded_32("arm32", "ldr r4, [pc, r0]"):
        step(state, ins, ctx)
    assert state.registers.get("r4").is_unknown


@needs_disassembler
def test_decoded_arm32_movw_movt_pair_builds_a_constant() -> None:
    """movw/movt assemble the halves into one exact value."""
    state, _ctx = run_32("arm32", "movw r0, #0x4141\nmovt r0, #0x4141")
    assert state.registers.get("r0").as_constant() == 0x41414141


@needs_disassembler
def test_decoded_arm32_add_pc_idiom_builds_an_address() -> None:
    """add r0, pc, r3 with the pool's offset lands on the exact address."""
    memory = _FlatMemory({0x1000: raw_32("arm32", "ldr r3, [pc, #4]\nadd r0, pc, r3\nbx lr\n.word 0x1010")})
    instructions = decoded_32("arm32", "ldr r3, [pc, #4]\nadd r0, pc, r3\nbx lr\nnop")
    from blint.lib.abi import AAPCS32_HARD

    ctx = TransferContext(arch="arm32", convention=AAPCS32_HARD, memory=memory)
    state = entry_state(ctx)
    for ins in instructions:
        step(state, ins, ctx)
    add_pc = next(i.extras.pc_value for i in instructions if i.mnemonic == "add")
    assert add_pc is not None
    assert state.registers.get("r0").as_constant() == add_pc + 0x1010


@needs_disassembler
def test_decoded_arm32_ldrd_strd_move_a_pair() -> None:
    """ldrd fills both registers from two slots, strd writes them back."""

    from blint.lib.abi import AAPCS32_HARD

    ctx = TransferContext(arch="arm32", convention=AAPCS32_HARD)
    state = entry_state(ctx)
    for step_ins in decoded_32("arm32", "sub sp, sp, #16\nmov r7, sp"):
        step(state, step_ins, ctx)
    state.write_frame_slot(-16, 4, domain.constant(0x11, 32))
    state.write_frame_slot(-12, 4, domain.constant(0x22, 32))
    for step_ins in decoded_32("arm32", "ldrd r4, r5, [r7]"):
        step(state, step_ins, ctx)
    assert state.registers.get("r4").as_constant() == 0x11
    assert state.registers.get("r5").as_constant() == 0x22
    for step_ins in decoded_32("arm32", "mov r4, #0\nmov r5, #0\nstrd r4, r5, [r7]"):
        step(state, step_ins, ctx)
    assert state.read_frame_slot(-16, 4).as_constant() == 0
    assert state.read_frame_slot(-12, 4).as_constant() == 0


@needs_disassembler
def test_decoded_arm32_push_pop_writeback_and_pc() -> None:
    """push lowers the stack pointer, pop restores it, and pop's pc is no register."""
    from blint.lib.abi import AAPCS32_HARD

    ctx = TransferContext(arch="arm32", convention=AAPCS32_HARD)
    state = entry_state(ctx)
    for step_ins in decoded_32("arm32", "push {r4, lr}"):
        step(state, step_ins, ctx)
    assert state.sp_frame_offset.signed_constant() == -8
    state.write_frame_slot(-8, 4, domain.constant(0x33, 32))
    for step_ins in decoded_32("arm32", "pop {r4, pc}"):
        step(state, step_ins, ctx)
    assert state.sp_frame_offset.signed_constant() == 0
    assert state.registers.get("r4").as_constant() == 0x33
    assert "pc" not in state.registers


@needs_disassembler
def test_decoded_arm32_conditional_pop_splits_its_edges() -> None:
    """A guarded pop that loads the pc carries its two halves in the outcome.

    ``popeq {r11, pc}`` after ``push {r11, lr}`` pops to the caller on
    the ran edge and leaves the frame at entry - 8 on the skipped one.
    The outcome names both states so the driver can send each down its
    own edge; the state itself keeps the join for a reader that does
    not split control.
    """
    from blint.lib.abi import AAPCS32_HARD

    ctx = TransferContext(arch="arm32", convention=AAPCS32_HARD)
    state = entry_state(ctx)
    for step_ins in decoded_32("arm32", "push {r11, lr}\ncmp r0, #0"):
        step(state, step_ins, ctx)
    popeq = decoded_32("arm32", "popeq {r11, pc}")[0]
    outcome = step(state, popeq, ctx)
    assert outcome.ran_state is not None and outcome.skipped_state is not None
    assert outcome.ran_state.sp_frame_offset.signed_constant() == 0
    assert outcome.skipped_state.sp_frame_offset.signed_constant() == -8
    joined = state.sp_frame_offset.as_constant()
    assert joined is None, joined


@needs_disassembler
def test_decoded_thumb_pc_add_reads_address_plus_four() -> None:
    """The Thumb ADD with the program counter reads the address plus four.

    The add sits at 0x1002, so the read is 0x1006, unrounded: the
    position-independent code builds its GOT base with this form, and
    the literal loads are the forms the architecture rounds for the
    decoder already aligns.
    """
    instructions = decoded_32("thumb", "nop\nadd r0, pc")
    raw_pc = next(i.extras.pc_value for i in instructions if i.mnemonic == "add")
    assert raw_pc == 0x1006, raw_pc
    state, _ctx = run_32("arm32", "nop\nadd r0, pc", thumb=True)
    # A pristine parameter plus the program counter addresses the
    # parameter's object at the pc's own reading.
    reading = state.registers.get("r0")
    assert isinstance(reading, Pointer), reading
    assert reading.offset.as_constant() == 0x1006, reading


@needs_disassembler
def test_decoded_i386_entry_holds_stack_arguments_by_position() -> None:
    """The i386 entry state names the incoming slots by position."""
    from blint.lib.abi import I386_CDECL

    ctx = TransferContext(arch="i386", convention=I386_CDECL)
    state = entry_state(ctx)
    assert state.read_frame_slot(4, 4).param_source == 0
    assert state.read_frame_slot(8, 4).param_source == 1
    assert state.read_frame_slot(16, 4).param_source == 3


@needs_disassembler
def test_decoded_i386_callee_pop_settles_the_stack_pointer() -> None:
    """ret 8 moves the stack pointer past its own frame and arguments."""
    from blint.lib.abi import I386_CDECL

    ctx = TransferContext(arch="i386", convention=I386_CDECL)
    state = entry_state(ctx)
    for step_ins in decoded_32("i386", "push ebx\nret 8"):
        step(state, step_ins, ctx)
    # The return pops its own address and the eight argument bytes
    # past the push.
    assert state.sp_frame_offset.signed_constant() == 8


@needs_disassembler
def test_decoded_i386_thunk_is_read_from_its_code() -> None:
    """mov ebx, [esp]; ret is the PIC thunk, whatever its name."""
    from blint.lib.abi import I386_CDECL
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    thunk_bytes = bytes([0x8B, 0x1C, 0x24, 0xC3])  # mov ebx, [esp]; ret
    memory = _FlatMemory({0x1010: thunk_bytes})
    ctx = TransferContext(arch="i386", convention=I386_CDECL, memory=memory)
    raw = _assembler("i386-linux-gnu").assemble("call L", 0x1000, {"L": 0x1010})
    call_ins = decode_function_bytes(bytes(raw), address=0x1000, arch_target="i386-linux-gnu")[0]
    assert i386_pic_thunk_register(call_ins, ctx) == "ebx"
    other = _FlatMemory({0x1010: bytes([0x55, 0xC3])})  # push ebp; ret
    ctx_other = TransferContext(arch="i386", convention=I386_CDECL, memory=other)
    assert i386_pic_thunk_register(call_ins, ctx_other) is None


@needs_disassembler
def test_decoded_arm32_whole_register_compare_is_the_pointer_guard() -> None:
    """cmp of a pointer register is the NULL guard; a pair's half is no pointer.

    The zero edge of the pointer compare reads the object absent; the
    same compare of a 64-bit value's low half narrows the number and
    produces no pointer fact at all.
    """
    from blint.lib.abi import AAPCS32_HARD
    from blint.lib.memsafe.driver import _narrow_for_branch
    from blint.lib.memsafe.state import Pointer, Region, RegionKind

    ctx = TransferContext(arch="arm32", convention=AAPCS32_HARD)
    state = entry_state(ctx)
    state.write_register("r0", Pointer(Region(RegionKind.PARAM, 0), domain.constant(0, 32)))
    instructions = decoded_32("arm32", "cmp r0, #0\nbeq 0x1010\nnop")
    for step_ins in instructions:
        step(state, step_ins, ctx)
    taken, fall = _narrow_for_branch(state, instructions[1], ctx)
    zero_edge = taken.registers.get("r0")
    assert isinstance(zero_edge, Pointer), zero_edge
    assert zero_edge.offset.as_constant() == 0
    assert isinstance(fall.registers.get("r0"), Pointer)

    state, _ctx = run_32("arm32", "cmp r0, #0\nbeq 0x1010\nnop")
    taken, fall = _narrow_for_branch(state, decoded_32("arm32", "cmp r0, #0\nbeq 0x1010\nnop")[1], ctx)
    narrowed = taken.registers.get("r0")
    assert isinstance(narrowed, domain.Value) and narrowed.as_constant() == 0, narrowed
    assert not isinstance(fall.registers.get("r0"), Pointer)
    assert fall.registers.get("r0").param_source == 0
