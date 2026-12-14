"""The abstract state: registers, slots, aliasing and sub-register writes.

The states here are built by hand, one cell at a time, and each test
states the rule it exercises. The rules come from the two architectures
the engine models: on x86-64 a 32-bit write zeroes the upper half while
8-bit and 16-bit writes merge into it, and on AArch64 a ``w`` write
zeroes the upper half. The aliasing rules bound what a store may
change: through a parameter pointer, only that region; through an
unknown pointer, heap and data slots and the frame at or above the
current stack pointer, and the frame below it only once an address
there has escaped.
"""

from blint.lib.memsafe import domain as d
from blint.lib.memsafe.state import (
    AbstractState,
    CompareFacts,
    Location,
    Pointer,
    Region,
    RegionKind,
    join_values,
)


def ptr(region: Region, offset: int) -> Pointer:
    """A pointer at a constant offset, the shape the fixtures produce."""
    return Pointer(region, d.constant(offset, 64))


FRAME = Region(RegionKind.FRAME)
UNKNOWN = Region(RegionKind.UNKNOWN)


# -- sub-register writes -----------------------------------------------------


def test_x86_32_bit_write_zeroes_upper_half() -> None:
    """``mov edx, 48`` makes edx 48 and the upper 32 bits zero."""
    state = AbstractState()
    old = d.constant(0x1111111111111111, 64)
    state.write_register("rdi", old)
    piece = d.constant(48, 32)
    state.write_register("rdx", d.zero_extend(piece, 64))
    assert state.read_register("rdx").as_constant() == 48
    assert state.read_register("rdi") == old


def test_x86_8_bit_write_merges_known_constants() -> None:
    """``mov al, 0x22`` into ``rax = 0x...AA`` merges to ``0x...22``."""
    state = AbstractState()
    state.write_register("rax", d.constant(0x11111111111111AA, 64))
    state.merge_partial_write("rax", d.constant(0x22, 8), low_bit=0, bits=8, total_width=64)
    assert state.read_register("rax").as_constant() == 0x1111111111111122


def test_x86_high_byte_write_merges_at_bit_8() -> None:
    """``mov ah, 0x55`` replaces bits 15:8 and keeps the rest."""
    state = AbstractState()
    state.write_register("rax", d.constant(0x11111111111100AA, 64))
    state.merge_partial_write("rax", d.constant(0x55, 8), low_bit=8, bits=8, total_width=64)
    assert state.read_register("rax").as_constant() == 0x11111111111155AA


def test_x86_16_bit_write_over_unknown_upper_bits_is_unknown() -> None:
    """A 16-bit write into a register whose upper bits are unknown stays unknown."""
    state = AbstractState()
    state.write_register("rcx", d.unknown(64))
    state.merge_partial_write("rcx", d.constant(7, 16), low_bit=0, bits=16, total_width=64)
    assert state.read_register("rcx").is_unknown


def test_x86_partial_write_destroys_a_pointer() -> None:
    """An 8-bit write to a register that held a pointer makes it unknown."""
    state = AbstractState()
    state.write_register("rax", ptr(Region(RegionKind.HEAP, 0x2000), 0))
    state.merge_partial_write("rax", d.constant(1, 8), low_bit=0, bits=8, total_width=64)
    assert state.read_pointer("rax") is None


def test_aarch64_w_write_zeroes_upper_half() -> None:
    """``mov w8, 0x30`` sets x8 to 0x30, never to a mixed 64-bit value."""
    state = AbstractState()
    state.write_register("x8", d.constant(0x2222222222222222, 64))
    state.write_register("x8", d.zero_extend(d.constant(0x30, 32), 64))
    assert state.read_register("x8").as_constant() == 0x30


# -- frame slots ---------------------------------------------------------


def test_frame_slot_roundtrip() -> None:
    """A store followed by a load at the same key gives the value back."""
    state = AbstractState()
    state.write_frame_slot(-0x20, 8, d.constant(0x41414141, 64))
    assert state.read_frame_slot(-0x20, 8).as_constant() == 0x41414141


def test_frame_slot_partial_overlap_drops_the_old_slot() -> None:
    """A 4-byte write over the low half of a known 8-byte slot empties it.

    The slot must never read the old value through the wide key: the
    store changed half of it and the engine cannot say which bits
    survive without modelling byte-level merges.
    """
    state = AbstractState()
    state.write_frame_slot(-0x20, 8, d.constant(0x1122334455667788, 64))
    state.write_frame_slot(-0x20, 4, d.constant(0x99999999, 32))
    assert state.read_frame_slot(-0x20, 8).is_unknown
    assert state.read_frame_slot(-0x20, 4).as_constant() == 0x99999999


def test_frame_slot_read_straddling_two_slots_is_unknown() -> None:
    """A load that straddles two neighbouring slots reads unknown."""
    state = AbstractState()
    state.write_frame_slot(-0x28, 4, d.constant(1, 32))
    state.write_frame_slot(-0x24, 4, d.constant(2, 32))
    assert state.read_frame_slot(-0x28, 8).is_unknown


def test_frame_slot_adjacent_does_not_overlap() -> None:
    """Slots that touch without sharing a byte stay independent."""
    state = AbstractState()
    state.write_frame_slot(-0x20, 4, d.constant(1, 32))
    state.write_frame_slot(-0x24, 4, d.constant(2, 32))
    assert state.read_frame_slot(-0x20, 4).as_constant() == 1
    assert state.read_frame_slot(-0x24, 4).as_constant() == 2


def test_frame_slot_pointers_roundtrip() -> None:
    """A saved pointer reloads as the same pointer."""
    state = AbstractState()
    saved = ptr(Region(RegionKind.HEAP, 0x2000), 0)
    state.write_frame_slot(-0x18, 8, saved)
    assert state.read_frame_slot(-0x18, 8) == saved


# -- aliasing ------------------------------------------------------------


def test_store_through_unknown_pointer_hits_heap_and_data() -> None:
    """An unknown-pointer store empties heap and data slots alike."""
    state = AbstractState()
    state.write_heap_slot(0x2000, 0, 8, d.constant(1, 64))
    state.write_data_slot(0x4000, 8, d.constant(2, 64))
    state.store_through(ptr(UNKNOWN, 16), 8, d.constant(3, 64))
    assert state.read_heap_slot(0x2000, 0, 8).is_unknown
    assert state.read_data_slot(0x4000, 8).is_unknown


def test_store_through_unknown_pointer_spares_frame_below_sp() -> None:
    """The frame below the current stack pointer survives a wild store."""
    state = AbstractState()
    state.sp_frame_offset = d.constant(-0x28, 64)
    state.write_frame_slot(-0x30, 8, d.constant(0xAA, 64))  # below sp
    state.write_frame_slot(-0x20, 8, d.constant(0xBB, 64))  # live local
    state.store_through(ptr(UNKNOWN, 0), 8, d.constant(0xCC, 64))
    assert state.read_frame_slot(-0x30, 8).as_constant() == 0xAA
    assert state.read_frame_slot(-0x20, 8).is_unknown


def test_store_through_unknown_pointer_with_unknown_sp_clears_frame() -> None:
    """When the stack pointer itself is unknown, no frame slot is provably dead."""
    state = AbstractState()
    state.sp_frame_offset = d.unknown(64)
    state.write_frame_slot(-0x30, 8, d.constant(0xAA, 64))
    state.store_through(ptr(UNKNOWN, 0), 8, d.constant(0, 64))
    assert state.read_frame_slot(-0x30, 8).is_unknown


def test_store_through_parameter_pointer_may_reach_a_global() -> None:
    """A store into a parameter's object may write a global the caller passed.

    Heap objects allocated here and the frame did not exist when the
    caller formed the pointer, so they stay.
    """
    state = AbstractState()
    state.write_heap_slot(0x2000, 0, 8, d.constant(1, 64))
    state.write_data_slot(0x4000, 8, d.constant(2, 64))
    state.write_frame_slot(-0x20, 8, d.constant(0xBB, 64))
    param_object = Region(RegionKind.PARAM, 0)
    state.store_through(ptr(param_object, 0), 8, d.constant(3, 64))
    assert state.read_heap_slot(0x2000, 0, 8).as_constant() == 1
    assert state.read_data_slot(0x4000, 8).is_unknown
    assert state.read_frame_slot(-0x20, 8).as_constant() == 0xBB


def test_store_through_frame_pointer_with_unknown_offset_drops_frame_slots() -> None:
    """A frame store at an unknown offset may hit any slot, below sp too.

    The frame pointer may address the SysV red zone below the stack
    pointer, so no slot of the frame is out of its reach.
    """
    state = AbstractState()
    state.sp_frame_offset = d.constant(-0x28, 64)
    state.write_frame_slot(-0x20, 8, d.constant(0xBB, 64))
    state.write_frame_slot(-0x30, 8, d.constant(0xAA, 64))
    state.store_through(Pointer(FRAME, d.unknown(64)), 8, d.constant(0, 64))
    assert state.read_frame_slot(-0x20, 8).is_unknown
    assert state.read_frame_slot(-0x30, 8).is_unknown


def test_store_through_heap_pointer_with_unknown_offset_drops_every_heap_slot() -> None:
    """An unknown offset may run past its heap object into the next one."""
    state = AbstractState()
    state.write_heap_slot(0x2000, 0, 8, d.constant(1, 64))
    state.write_heap_slot(0x2100, 0, 8, d.constant(2, 64))
    state.store_through(Pointer(Region(RegionKind.HEAP, 0x2000), d.unknown(64)), 8, d.constant(0, 64))
    assert state.read_heap_slot(0x2000, 0, 8).is_unknown
    assert state.read_heap_slot(0x2100, 0, 8).is_unknown


# -- calls ---------------------------------------------------------------


def test_call_clobbers_caller_saved_and_keeps_callee_saved() -> None:
    """A call wipes the caller-saved set and leaves rbx alone."""
    state = AbstractState()
    state.write_register("rdx", d.constant(5, 64))
    state.write_register("rbx", d.constant(6, 64))
    state.clobber_caller_saved(
        frozenset({"rdx", "rcx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rax"}),
        argument_registers=("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    )
    assert state.read_register("rdx").is_unknown
    assert state.read_register("rbx").as_constant() == 6
    assert state.flags is None


def test_call_marks_what_a_pointer_argument_reaches_unknown() -> None:
    """The callee may write through a pointer argument into the caller's frame.

    The live frame slots the pointer reaches go; the area below the
    stack pointer goes too, because the callee's frame overwrites it.
    """
    state = AbstractState()
    state.sp_frame_offset = d.constant(-0x28, 64)
    state.write_frame_slot(-0x20, 8, d.constant(0xBB, 64))
    state.write_frame_slot(-0x30, 8, d.constant(0xAA, 64))
    state.write_register("rdi", Pointer(FRAME, d.constant(-0x20, 64)))
    state.clobber_caller_saved(
        frozenset({"rdx"}),
        argument_registers=("rdi",),
    )
    assert state.read_frame_slot(-0x20, 8).is_unknown
    assert state.read_frame_slot(-0x30, 8).is_unknown


def test_call_does_not_follow_a_parameter_pointer_into_other_regions() -> None:
    """A pointer argument into a parameter's object cannot reach the frame."""
    state = AbstractState()
    state.sp_frame_offset = d.constant(-0x28, 64)
    state.write_frame_slot(-0x20, 8, d.constant(0xBB, 64))
    state.write_register("rdi", ptr(Region(RegionKind.PARAM, 1), 4))
    state.clobber_caller_saved(frozenset(), argument_registers=("rdi",))
    assert state.read_frame_slot(-0x20, 8).as_constant() == 0xBB


# -- joins ---------------------------------------------------------------


def test_join_of_registers_and_slots() -> None:
    """Registers that agree stay; disagreeing ones and the slots join."""
    left = AbstractState()
    left.write_register("rax", d.constant(5, 64))
    left.write_register("rcx", d.constant(7, 64))
    left.write_frame_slot(-0x20, 8, d.constant(0xA, 64))
    right = AbstractState()
    right.write_register("rax", d.constant(5, 64))
    right.write_frame_slot(-0x20, 8, d.constant(0xB, 64))
    joined = left.joined_with(right)
    assert joined.read_register("rax").as_constant() == 5
    assert joined.read_register("rcx").is_unknown
    assert joined.read_frame_slot(-0x20, 8).elements == (0xA, 0xB)


def test_join_of_pointers_same_region_joins_offsets() -> None:
    """Two paths into the same object join their offsets, not the region."""
    left = AbstractState()
    left.write_register("rax", ptr(Region(RegionKind.HEAP, 0x2000), 8))
    right = AbstractState()
    right.write_register("rax", ptr(Region(RegionKind.HEAP, 0x2000), 16))
    joined = left.joined_with(right)
    pointer = joined.read_pointer("rax")
    assert pointer is not None
    assert pointer.region == Region(RegionKind.HEAP, 0x2000)
    assert pointer.offset.elements == (8, 16)


def test_join_of_pointers_different_regions_is_unknown_region() -> None:
    """Two paths into different objects leave an unknown pointer."""
    left = AbstractState()
    left.write_register("rax", ptr(Region(RegionKind.HEAP, 0x2000), 0))
    right = AbstractState()
    right.write_register("rax", ptr(Region(RegionKind.PARAM, 0), 0))
    joined = left.joined_with(right)
    pointer = joined.read_pointer("rax")
    assert pointer is not None
    assert pointer.region.kind is RegionKind.UNKNOWN


def test_join_of_pointer_and_integer_is_unknown_pointer() -> None:
    """A cell that is a pointer on one path only reads as an unknown pointer."""
    left = AbstractState()
    left.write_register("rax", ptr(Region(RegionKind.HEAP, 0x2000), 0))
    right = AbstractState()
    right.write_register("rax", d.constant(3, 64))
    joined = left.joined_with(right)
    assert joined.read_pointer("rax") is not None
    assert joined.read_register("rax").is_unknown


def test_join_clears_flags_on_disagreement() -> None:
    """Flags the two paths do not share stand for no comparison."""
    facts = CompareFacts(
        kind="cmp",
        left=d.constant(1, 64),
        right=d.constant(2, 64),
        left_loc=Location.register("rax"),
    )
    left = AbstractState()
    left.flags = facts
    right = AbstractState()
    joined = left.joined_with(right)
    assert joined.flags is None


def test_states_equal_when_cells_equal() -> None:
    """The worklist convergence check compares cell by cell."""
    left = AbstractState()
    left.write_register("rax", d.constant(5, 64))
    same = left.copy()
    assert left == same
    same.write_register("rcx", d.constant(1, 64))
    assert left != same
    different = left.copy()
    different.sp_frame_offset = d.constant(-8, 64)
    assert left != different


def test_join_values_with_unset_cell_drops_the_key() -> None:
    """Joining with a cell the other path never set reads as unknown.

    The key drops on the join, which is the state's way of saying the
    cell is unknown there.
    """
    value = d.constant(5, 64)
    assert join_values(value, None, 64) is None
    assert join_values(None, value, 64) is None
    assert join_values(None, None, 64) is None


# -- calls and escapes -------------------------------------------------------

CALLER_SAVED = frozenset({"rax", "rdi", "rsi", "rdx"})
ARGUMENTS = ("rdi", "rsi", "rdx")


def test_a_call_forgets_globals_and_heap_objects() -> None:
    """The callee may write any global or heap object it can reach."""
    state = AbstractState()
    state.store_through(ptr(Region(RegionKind.DATA, 0x4000), 0), 4, d.constant(7, 32))
    state.store_through(ptr(Region(RegionKind.HEAP, 0x1200), 8), 4, d.constant(9, 32))
    state.clobber_caller_saved(CALLER_SAVED, ARGUMENTS)
    assert state.load_through(ptr(Region(RegionKind.DATA, 0x4000), 0), 4).is_unknown
    assert state.load_through(ptr(Region(RegionKind.HEAP, 0x1200), 8), 4).is_unknown


def test_a_frame_address_passed_once_reaches_every_later_call() -> None:
    """A callee may keep a frame address and a later callee write through it."""
    state = AbstractState()
    state.sp_frame_offset = d.constant(-64, 64)
    state.write_register("rdi", ptr(FRAME, -48))
    state.clobber_caller_saved(CALLER_SAVED, ARGUMENTS)
    state.write_frame_slot(-48, 4, d.constant(3, 32))
    state.clobber_caller_saved(CALLER_SAVED, ARGUMENTS)
    assert state.read_frame_slot(-48, 4).is_unknown


def test_a_frame_address_stored_in_a_global_escapes() -> None:
    state = AbstractState()
    state.sp_frame_offset = d.constant(-64, 64)
    state.store_through(ptr(Region(RegionKind.DATA, 0x4000), 0), 8, ptr(FRAME, -48))
    state.write_frame_slot(-48, 4, d.constant(3, 32))
    state.clobber_caller_saved(CALLER_SAVED, ARGUMENTS)
    assert state.read_frame_slot(-48, 4).is_unknown


def test_an_escaped_frame_object_stops_at_a_spilled_parameter() -> None:
    """A callee given ``buf`` reaches buf, not the spilled parameter above it."""
    state = AbstractState()
    state.sp_frame_offset = d.constant(-96, 64)
    state.write_frame_slot(-88, 4, d.constant(0, 32))
    state.write_frame_slot(-16, 8, Pointer(Region(RegionKind.PARAM, 1), d.constant(0, 64)))
    state.record_spill(-16, 8)
    state.write_frame_slot(-8, 4, d.constant(5, 32))
    state.write_register("rsi", ptr(FRAME, -88))
    state.clobber_caller_saved(CALLER_SAVED, ARGUMENTS)
    assert state.read_frame_slot(-88, 4).is_unknown
    spilled = state.read_frame_slot(-16, 8)
    assert isinstance(spilled, Pointer) and spilled.region == Region(RegionKind.PARAM, 1)
    assert state.read_frame_slot(-8, 4).as_constant() == 5


def test_a_frame_that_never_escaped_survives_a_call() -> None:
    state = AbstractState()
    state.sp_frame_offset = d.constant(-64, 64)
    state.write_frame_slot(-48, 4, d.constant(3, 32))
    state.clobber_caller_saved(CALLER_SAVED, ARGUMENTS)
    assert state.read_frame_slot(-48, 4).as_constant() == 3


def test_a_second_object_from_one_site_makes_its_stores_weak() -> None:
    """Two live objects from one malloc site share one region.

    A store through the second pointer must not overwrite what the
    first object holds, so the slot keeps both values.
    """
    state = AbstractState()
    first = state.allocate(0x1200)
    state.write_frame_slot(-8, 8, first)
    state.store_through(first, 4, d.constant(1, 32))
    second = state.allocate(0x1200)
    assert 0x1200 in state.summary_sites
    state.store_through(second, 4, d.constant(2, 32))
    held = state.load_through(first, 4)
    assert held.contains(1)
    assert held.contains(2)


def test_one_live_object_per_site_keeps_strong_stores() -> None:
    state = AbstractState()
    first = state.allocate(0x1200)
    state.store_through(first, 4, d.constant(1, 32))
    state.store_through(first, 4, d.constant(2, 32))
    assert state.load_through(first, 4).as_constant() == 2


def test_a_narrower_comparison_leaves_a_low_view() -> None:
    """A bound on edx is kept beside an unknown rdx and dropped on a write."""
    state = AbstractState()
    state.write_register("rdx", d.parameter(64, 2))
    facts = CompareFacts(
        kind="cmp",
        left=state.register_reading("rdx", 32),
        right=d.constant(64, 32),
        left_loc=Location.register("rdx"),
    )
    state.narrow_on_branch(facts, "<=", True, True)
    assert state.register_reading("rdx", 32).signed_reading()[:2] == (-(2**31), 64)
    assert state.read_register("rdx").is_unknown
    state.write_register("rdx", d.unknown(64))
    assert state.register_reading("rdx", 32).is_unknown


def test_a_slot_reaching_the_stack_pointer_goes_on_an_unknown_store() -> None:
    """A slot that starts below the stack pointer but ends above it is live."""
    state = AbstractState()
    state.sp_frame_offset = d.constant(-64, 64)
    state.write_frame_slot(-68, 8, d.constant(1, 64))
    state.write_frame_slot(-80, 8, d.constant(2, 64))
    state.store_through(ptr(UNKNOWN, 0), 8, d.constant(0, 64))
    assert state.read_frame_slot(-68, 8).is_unknown
    assert state.read_frame_slot(-80, 8).as_constant() == 2


def test_a_call_overwrites_the_frame_below_the_stack_pointer() -> None:
    """The return address and the callee's frame land below the caller's sp."""
    state = AbstractState()
    state.sp_frame_offset = d.constant(-64, 64)
    state.write_frame_slot(-72, 8, d.constant(1, 64))
    state.write_frame_slot(-68, 8, d.constant(2, 64))
    state.write_frame_slot(-48, 8, d.constant(3, 64))
    state.clobber_caller_saved(CALLER_SAVED, ARGUMENTS)
    assert state.read_frame_slot(-72, 8).is_unknown
    assert state.read_frame_slot(-68, 8).is_unknown
    assert state.read_frame_slot(-48, 8).as_constant() == 3


def test_data_slots_alias_by_absolute_address() -> None:
    """``data(0x4000)+8`` and ``data(0x4008)+0`` are the same bytes."""
    state = AbstractState()
    state.store_through(ptr(Region(RegionKind.DATA, 0x4008), 0), 8, d.constant(1, 64))
    state.store_through(ptr(Region(RegionKind.DATA, 0x4000), 8), 8, d.constant(2, 64))
    assert state.load_through(ptr(Region(RegionKind.DATA, 0x4008), 0), 8).as_constant() == 2
    state.store_through(Pointer(Region(RegionKind.DATA, 0x5000), d.unknown(64)), 8, d.constant(3, 64))
    assert state.load_through(ptr(Region(RegionKind.DATA, 0x4008), 0), 8).is_unknown


def test_an_unknown_store_reaches_below_sp_once_an_address_there_escaped() -> None:
    """A red-zone address handed out lets a wild store reach the red zone."""
    state = AbstractState()
    state.sp_frame_offset = d.constant(0, 64)
    state.write_frame_slot(-16, 8, d.constant(5, 64))
    state.store_through(ptr(Region(RegionKind.DATA, 0x4000), 0), 8, ptr(FRAME, -16))
    state.store_through(ptr(UNKNOWN, 0), 8, d.constant(9, 64))
    assert state.read_frame_slot(-16, 8).is_unknown


def test_an_escaped_object_runs_between_the_spill_slots_around_it() -> None:
    """``f(&arr[1])`` reaches from the spill below arr to the spill above it.

    The slots between the two spills go, the spills themselves and the
    slot below the lower one stay.
    """
    state = AbstractState()
    state.sp_frame_offset = d.constant(-96, 64)
    state.write_frame_slot(-96, 8, d.constant(1, 64))
    state.write_frame_slot(-88, 8, d.parameter(64, 0))
    state.record_spill(-88, 8)
    state.write_frame_slot(-80, 8, d.constant(3, 64))
    state.write_frame_slot(-72, 8, d.constant(4, 64))
    state.write_frame_slot(-64, 8, d.parameter(64, 1))
    state.record_spill(-64, 8)
    state.write_register("rdi", ptr(FRAME, -72))
    state.clobber_caller_saved(CALLER_SAVED, ARGUMENTS)
    assert state.read_frame_slot(-96, 8).as_constant() == 1
    assert state.read_frame_slot(-80, 8).is_unknown
    assert state.read_frame_slot(-72, 8).is_unknown
    assert state.read_frame_slot(-88, 8).param_source == 0
    assert state.read_frame_slot(-64, 8).param_source == 1
