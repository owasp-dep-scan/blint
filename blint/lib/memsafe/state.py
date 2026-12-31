"""Regions, pointers and the abstract state for the memory-safety engine.

Memory is divided into regions: the current frame, whose offsets are
relative to the stack pointer at function entry, a data or bss object
named by its symbol or address, a heap object named by its allocation
call site, the object a parameter points to, a read-only-data string,
and unknown. A pointer is a region plus an offset, and the offset is a
value from ``blint.lib.memsafe.domain``.

The abstract state holds one value or pointer per register family,
slots for frame, data and heap objects keyed by ``(offset, width)``,
the frame offset of the current stack pointer, and the comparison the
architectural flags currently stand for. Register and slot contents the
state does not know about read as unknown: nothing is ever invented to
fill a gap.

Stores go through the aliasing rules: a store through a pointer into a
parameter's object may change that object, whose contents this engine
does not track, and any global, because the caller may have passed a
global's address; a store through a frame or heap pointer at an
unknown offset may change any slot of that area; a store through an
unknown pointer may change any heap or data slot and any frame slot
that reaches the current stack pointer or above, and the frame below
it too once an address below the stack pointer has escaped.

A frame object whose address escapes, to a callee or through memory
the engine does not follow, may change at every later call. The object
it points into is the recovered frame object of the function's layout,
whose extent stands when two independent sources agree and whose
fallback bound is the distance to the saved-register area. Where the
function has no recovered object, the object runs between the spill
slots of the parameters, which the transfer functions record as the
entry block stores them, so a callee given a buffer reaches the buffer
and not the parameters spilled beside it.

Data slots are keyed by absolute address, so a global reached through
a RIP-relative operand, an absolute operand, an ``adrp`` page plus an
offset, or a register holding its address names the same slot.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from enum import Enum
from typing import TYPE_CHECKING, Union

from blint.lib.memsafe.domain import (
    INPUT_FLAGS,
    Comparison,
    Value,
    ValueKind,
    add,
    constant,
    input_flags,
    meet,
    narrow_by_condition,
    sign_bit_pattern,
    truncate,
    unknown,
    with_input_flags,
    without_input_flags,
)
from blint.lib.memsafe.domain import (
    join as domain_join,
)
from blint.lib.memsafe.domain import (
    widen as domain_widen,
)

if TYPE_CHECKING:
    from blint.lib.memsafe.frames import FrameLayout
    from blint.lib.memsafe.isa.model import LayoutPage

# The pointer width of the 64-bit architectures, and the default everywhere
# a width is not named. A state carries the width of the architecture it
# belongs to: 32 on i386 and ARM32, 64 on x86-64, AArch64, RISC-V 64 and
# MIPS64. Addresses, offsets and pointer comparisons wrap at that width.
PTR_WIDTH = 64

# The pointer width of each architecture the transfer functions model.
POINTER_WIDTHS = {"x86_64": 64, "aarch64": 64, "i386": 32, "arm32": 32, "riscv64": 64, "mips64": 64}


def pointer_width_of(arch: str) -> int:
    """The pointer width of one architecture, 64 where it is not modelled."""
    return POINTER_WIDTHS.get(arch, PTR_WIDTH)

# The bytes above the stack pointer a call may read as stack arguments,
# the Win64 home area included.
OUTGOING_ARGUMENT_BYTES = 128

StateValue = Union[Value, "Pointer"]


class RegionKind(str, Enum):
    """Which area of memory a region names."""

    FRAME = "frame"
    DATA = "data"
    HEAP = "heap"
    PARAM = "param"
    RODATA = "rodata"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Region:
    """One area of memory an address may point into.

    ``key`` is empty for the frame and for unknown, the address a data
    pointer was formed from (its slots key on the absolute address, the
    key plus the offset), the address of a read-only object, the
    call-site address of a heap object, and the zero-based index of a
    parameter. The page of an address that an unlinked object's layout made up
    has a ``LayoutPage`` as its key and an unknown offset.
    """

    kind: RegionKind
    key: str | int | LayoutPage = ""

    def desc(self) -> str:
        if self.kind in (RegionKind.FRAME, RegionKind.UNKNOWN):
            return self.kind.value
        return f"{self.kind.value}({self.key})"


@dataclass(frozen=True)
class Pointer:
    """A pointer: a region plus an offset value of the pointer width."""

    region: Region
    offset: Value

    def desc(self) -> str:
        return f"{self.region.desc()}@{self.offset.desc()}"


@dataclass(frozen=True)
class Location:
    """Where a compared operand lived: a register or a frame slot."""

    kind: str  # "reg" or "frame"
    family: str = ""
    offset: int = 0
    width: int = 0

    @classmethod
    def register(cls, family: str) -> Location:
        return cls("reg", family=family)

    @classmethod
    def frame_slot(cls, offset: int, width: int, ptr_width: int = PTR_WIDTH) -> Location:
        return cls("frame", offset=_canonical_offset(offset, ptr_width), width=width)


@dataclass(frozen=True)
class CompareFacts:
    """What the architectural flags stand for after one instruction.

    ``kind`` is ``"cmp"`` for a subtraction-style comparison of the two
    operands and ``"test"`` for an AND-style one. ``operation`` says
    how the operands combine, which decides which conditions narrow:
    every condition of a subtraction narrows, an add narrows only the
    ordered ones, and an and narrows nothing this engine states.
    ``signed`` records the reading the instruction itself fixed, and
    stays None when the branch that reads the flags chooses the
    reading, as on x86 and AArch64. ``same_operands`` is set by a test
    of a register against itself, the shape of an equality check
    against zero.
    """

    kind: str
    left: Value
    right: Value
    left_loc: Location | None = None
    right_loc: Location | None = None
    signed: bool | None = None
    same_operands: bool = False
    operation: str = "sub"
    # A conditional compare (AArch64 ``ccmp``): the flags stand for one
    # of two comparisons, so the operands above are left unknown.
    chained: ChainedCompare | None = None

    @property
    def locations(self) -> tuple[Location, ...]:
        """Every register and slot the facts compared."""
        parts = (self,) if self.chained is None else (self.chained.first, self.chained.second)
        return tuple(loc for part in parts for loc in (part.left_loc, part.right_loc) if loc is not None)


@dataclass(frozen=True)
class ChainedCompare:
    """What ``ccmp`` leaves in the flags.

    Where the relation ``op`` of ``first`` holds the flags are those of
    ``second``, and elsewhere they are the immediate ``nzcv``.
    """

    first: CompareFacts
    op: Comparison
    signed: bool
    second: CompareFacts
    nzcv: int


def _shape_eq(left: object, right: object) -> bool:
    """Equality of two state contents with every input flag left out."""
    if left is right or left == right:
        return True
    if type(left) is not type(right):
        return False
    if isinstance(left, Value):
        return without_input_flags(left) == without_input_flags(right)
    if isinstance(left, Pointer):
        return left.region == right.region and _shape_eq(left.offset, right.offset)
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(_shape_eq(left[key], right[key]) for key in left)
    if isinstance(left, (CompareFacts, ChainedCompare)):
        return all(_shape_eq(getattr(left, f.name), getattr(right, f.name)) for f in fields(left))
    return False


def _merge_cell_flags(mine: object, theirs: object) -> object:
    """``mine`` with the input flags ``theirs`` carries added, shape kept."""
    if isinstance(mine, Value):
        if isinstance(theirs, Pointer):
            theirs = theirs.offset
        return with_input_flags(mine, input_flags(theirs))
    if isinstance(mine, Pointer) and isinstance(theirs, Pointer) and mine.region == theirs.region:
        offset = with_input_flags(mine.offset, input_flags(theirs.offset))
        return mine if offset is mine.offset else Pointer(mine.region, offset)
    if isinstance(mine, CompareFacts) and isinstance(theirs, CompareFacts):
        left = _merge_cell_flags(mine.left, theirs.left)
        right = _merge_cell_flags(mine.right, theirs.right)
        if left is mine.left and right is mine.right:
            return mine
        return replace(mine, left=left, right=right)
    return mine


def _signed_offset(value: int, width: int) -> int:
    return sign_bit_pattern(value, width)


def sp_offset_at_entry(width: int = PTR_WIDTH) -> Value:
    """The frame offset of the stack pointer at function entry."""
    return constant(0, width)


def join_values(a: StateValue | None, b: StateValue | None, width: int) -> StateValue | None:
    """Join two state cell contents, pointers by region and offsets.

    ``None`` is a cell one path never wrote: the other path's value
    joins with unknown, and the key drops, which reads as unknown.
    """
    if a is b:
        # The one cell on both sides is its own join, and keeps its
        # identity: the callee-saved check reads a register's entry
        # cell back by identity, never by an equality two unknowns
        # would pass.
        return a
    if a is None or b is None:
        return None
    if isinstance(a, Pointer) and isinstance(b, Pointer):
        if a.region == b.region:
            return Pointer(a.region, domain_join(a.offset, b.offset))
        return Pointer(Region(RegionKind.UNKNOWN), unknown(width))
    if isinstance(a, Pointer) or isinstance(b, Pointer):
        # A cell that is a pointer on one path and an integer on the
        # other can be read either way; the pointer reading survives as
        # an unknown pointer.
        return Pointer(Region(RegionKind.UNKNOWN), unknown(width))
    return domain_join(a, b)


def widen_values(a: StateValue | None, b: StateValue | None, width: int) -> StateValue | None:
    """Widen two state cell contents at a loop head.

    ``None`` is a cell one iteration never wrote; the widening of a
    value with unknown is unknown, so the key drops.
    """
    if a is b:
        return a
    if a is None or b is None:
        return None
    if isinstance(a, Pointer) and isinstance(b, Pointer):
        if a.region == b.region:
            return Pointer(a.region, domain_widen(a.offset, b.offset))
        return Pointer(Region(RegionKind.UNKNOWN), unknown(width))
    if isinstance(a, Pointer) or isinstance(b, Pointer):
        return Pointer(Region(RegionKind.UNKNOWN), unknown(width))
    return domain_widen(a, b)


class AbstractState:
    """The values of registers and memory cells at one program point.

    A missing register or slot reads as unknown, which is why there is
    no constructor-time filler: a gap stays a gap until a transfer
    function or a join puts something there.
    """

    __slots__ = (
        "data_slots",
        "escaped_frame",
        "flags",
        "frame",
        "frame_slots",
        "heap_slots",
        "input_regions",
        "input_registers",
        "low_views",
        "ptr_width",
        "registers",
        "slot_links",
        "sp_frame_offset",
        "spill_slots",
        "sum_links",
        "summary_sites",
    )

    def __init__(self, frame: FrameLayout | None = None, ptr_width: int = PTR_WIDTH) -> None:
        # The function's recovered layout: shared by every state of the
        # one analysis and never joined or compared, so it sits outside
        # the lattice below.
        self.frame = frame
        # The pointer width of the analysed architecture: the width
        # addresses, offsets and pointer comparisons wrap at, and the
        # width a whole register reads at when no other is named.
        self.ptr_width = ptr_width
        self.registers: dict[str, StateValue] = {}
        # A narrower reading of a family's low bits that the full cell
        # cannot express: a 32-bit comparison bounds ``edx`` while
        # ``rdx`` stays unknown. Any write to the family drops it.
        self.low_views: dict[str, Value] = {}
        self.frame_slots: dict[tuple[int, int], StateValue] = {}
        # The ``(offset, width)`` frame slot a register was loaded from,
        # while its low ``width`` bytes and the slot still hold the same
        # bits: a comparison of the register bounds the slot as well,
        # which unoptimised code loads again after the branch. A write
        # to either ends the link, and so does a call.
        self.slot_links: dict[str, tuple[int, int]] = {}
        # The register a register was computed from by a copy or by
        # adding a constant, as ``(source, delta, bits)``: the low
        # ``bits`` of the two differ by ``delta``. A range check on
        # ``x - 6`` bounds ``x``. A write to either ends the link.
        self.sum_links: dict[str, tuple[str, int, int]] = {}
        # Keyed by absolute address and width.
        self.data_slots: dict[tuple[int, int], StateValue] = {}
        self.heap_slots: dict[tuple[int, int, int], StateValue] = {}
        # (region, start, end, call, deref) byte ranges that may hold
        # input: bytes a call the API table marks as reading from
        # outside the process filled (``call`` set), the contents of an
        # exported function's parameter object, or bytes a store of an
        # input value wrote. ``deref`` marks a pointer cell a call such
        # as ``getline`` filled with the address of its input buffer.
        # ``start`` or ``end`` None is an open end. A load from a
        # covered range reads as a value from input, whatever width the
        # slot it lands in was stored at. The marks are a may-fact: a
        # join unites them, only a store that must overwrite bytes
        # takes those bytes back out, and none of it takes part in the
        # shape the fixed point settles (see :meth:`same_shape`).
        self.input_regions: frozenset[tuple[Region, int | None, int | None, bool, bool]] = frozenset()
        # (family, flag) pairs for a register with no cell whose
        # unknown contents may still carry the input flag ``flag``: a
        # call that returns input into a register the clobber left
        # empty, or a join that dropped a flagged cell. The pair goes
        # as soon as the family is written.
        self.input_registers: frozenset[tuple[str, str]] = frozenset()
        self.sp_frame_offset: Value = sp_offset_at_entry(ptr_width)
        self.flags: CompareFacts | None = None
        # The frame offsets whose address may have left the function,
        # through a call argument, a stack argument, a store outside the
        # frame or an escaped object holding it, so every later call may
        # write the object there. None stands for an address at an
        # unknown offset, or one the engine lost track of, which exposes
        # the whole frame.
        self.escaped_frame: frozenset[int | None] = frozenset()
        # Allocation sites that returned a second object while an
        # earlier one was still reachable. Their region stands for more
        # than one object, so a store updates it weakly.
        self.summary_sites: frozenset[int] = frozenset()
        # The ``(offset, width)`` frame slots the entry block filled from
        # an argument register that still held its entry value. They
        # are the parameters' own objects and bound every other one.
        self.spill_slots: frozenset[tuple[int, int]] = frozenset()

    def copy(self) -> AbstractState:
        clone = AbstractState.__new__(AbstractState)
        clone.frame = self.frame
        clone.ptr_width = self.ptr_width
        clone.registers = dict(self.registers)
        clone.low_views = dict(self.low_views)
        clone.slot_links = dict(self.slot_links)
        clone.sum_links = dict(self.sum_links)
        clone.frame_slots = dict(self.frame_slots)
        clone.data_slots = dict(self.data_slots)
        clone.heap_slots = dict(self.heap_slots)
        clone.input_regions = self.input_regions
        clone.input_registers = self.input_registers
        clone.sp_frame_offset = self.sp_frame_offset
        clone.flags = self.flags
        clone.escaped_frame = self.escaped_frame
        clone.summary_sites = self.summary_sites
        clone.spill_slots = self.spill_slots
        return clone

    def assign(self, other: AbstractState) -> None:
        """Take another state's contents in place."""
        self.frame = other.frame
        self.ptr_width = other.ptr_width
        self.registers = dict(other.registers)
        self.low_views = dict(other.low_views)
        self.slot_links = dict(other.slot_links)
        self.sum_links = dict(other.sum_links)
        self.frame_slots = dict(other.frame_slots)
        self.data_slots = dict(other.data_slots)
        self.heap_slots = dict(other.heap_slots)
        self.input_regions = other.input_regions
        self.input_registers = other.input_registers
        self.sp_frame_offset = other.sp_frame_offset
        self.flags = other.flags
        self.escaped_frame = other.escaped_frame
        self.summary_sites = other.summary_sites
        self.spill_slots = other.spill_slots

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AbstractState):
            return NotImplemented
        # ``frame`` is the one function's layout, identical across the
        # states that share it, and takes no part in the comparison.
        return (
            self.ptr_width == other.ptr_width
            and self.registers == other.registers
            and self.low_views == other.low_views
            and self.slot_links == other.slot_links
            and self.sum_links == other.sum_links
            and self.frame_slots == other.frame_slots
            and self.data_slots == other.data_slots
            and self.heap_slots == other.heap_slots
            and self.input_regions == other.input_regions
            and self.input_registers == other.input_registers
            and self.sp_frame_offset == other.sp_frame_offset
            and self.flags == other.flags
            and self.escaped_frame == other.escaped_frame
            and self.summary_sites == other.summary_sites
            and self.spill_slots == other.spill_slots
        )

    def same_shape(self, other: AbstractState) -> bool:
        """Equality with every input flag and input mark left out.

        The fixed point settles on this: the input facts are a may-fact
        that rides on the states without deciding how many times a
        block runs, when a loop head widens, or what any value is. The
        driver settles them in a pass of its own once the shape holds.
        """
        if self == other:
            return True
        return (
            self.ptr_width == other.ptr_width
            and _shape_eq(self.registers, other.registers)
            and _shape_eq(self.low_views, other.low_views)
            and self.slot_links == other.slot_links
            and self.sum_links == other.sum_links
            and _shape_eq(self.frame_slots, other.frame_slots)
            and _shape_eq(self.data_slots, other.data_slots)
            and _shape_eq(self.heap_slots, other.heap_slots)
            and _shape_eq(self.sp_frame_offset, other.sp_frame_offset)
            and _shape_eq(self.flags, other.flags)
            and self.escaped_frame == other.escaped_frame
            and self.summary_sites == other.summary_sites
            and self.spill_slots == other.spill_slots
        )

    def with_input_from(self, other: AbstractState) -> AbstractState:
        """This state with ``other``'s input flags and marks added.

        Every value keeps its shape and identity unless a flag is new;
        a cell ``other`` holds and this state lacks adds nothing but its
        flags. The driver's flag pass uses it to grow the input facts
        of a settled state without moving anything else.
        """
        out = self.copy()
        registers = set(out.input_registers)
        for family, cell in other.registers.items():
            mine = out.registers.get(family)
            if mine is None:
                registers.update((family, name) for name, on in input_flags(cell).items() if on)
            else:
                out.registers[family] = _merge_cell_flags(mine, cell)
        for family, name in other.input_registers:
            mine = out.registers.get(family)
            if mine is None:
                registers.add((family, name))
            else:
                out.registers[family] = _merge_cell_flags(mine, unknown(mine.width if isinstance(mine, Value) else self.ptr_width, **{name: True}))
        out.input_registers = frozenset(registers)
        for family, view in other.low_views.items():
            if family in out.low_views:
                out.low_views[family] = _merge_cell_flags(out.low_views[family], view)
        for name in ("frame_slots", "data_slots", "heap_slots"):
            mine_map = getattr(out, name)
            for key, cell in getattr(other, name).items():
                if key in mine_map:
                    mine_map[key] = _merge_cell_flags(mine_map[key], cell)
        out.sp_frame_offset = _merge_cell_flags(out.sp_frame_offset, other.sp_frame_offset)
        if out.flags is not None and other.flags is not None and _shape_eq(out.flags, other.flags):
            out.flags = _merge_cell_flags(out.flags, other.flags)
        out.input_regions = out.input_regions | other.input_regions
        return out

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        regs = ", ".join(f"{name}={content.desc()}" for name, content in sorted(self.registers.items()))
        return f"AbstractState(sp={self.sp_frame_offset.desc()}, {regs})"

    # -- lattice -------------------------------------------------------------

    def joined_with(self, other: AbstractState) -> AbstractState:
        """The state that over-approximates both inputs."""
        out = AbstractState(frame=self.frame, ptr_width=self.ptr_width)
        for family in set(self.registers) | set(other.registers):
            joined = join_values(self.registers.get(family), other.registers.get(family), self.ptr_width)
            if joined is not None:
                out.registers[family] = joined
        out.input_registers = self._joined_input_registers(other, out)
        for family in set(self.low_views) & set(other.low_views):
            left, right = self.low_views[family], other.low_views[family]
            if left.width == right.width:
                out.low_views[family] = domain_join(left, right)
        out.slot_links = _common_links(self.slot_links, other.slot_links)
        out.sum_links = _common_links(self.sum_links, other.sum_links)
        out.frame_slots = _join_slot_maps(self.frame_slots, other.frame_slots, self.ptr_width)
        out.data_slots = _join_slot_maps(self.data_slots, other.data_slots, self.ptr_width)
        out.heap_slots = _join_slot_maps(self.heap_slots, other.heap_slots, self.ptr_width)
        out.input_regions = self.input_regions | other.input_regions
        out.sp_frame_offset = domain_join(self.sp_frame_offset, other.sp_frame_offset)
        # Facts that differ only in their input flags are the same
        # comparison; the flags themselves ride along.
        if self.flags == other.flags:
            out.flags = self.flags
        elif self.flags is not None and other.flags is not None and _shape_eq(self.flags, other.flags):
            out.flags = _merge_cell_flags(self.flags, other.flags)
        else:
            out.flags = None
        out.escaped_frame = self.escaped_frame | other.escaped_frame
        out.summary_sites = self.summary_sites | other.summary_sites
        # A spill slot both paths agree on is a bound on both; one only
        # a single path saw would let an escaped object stop short.
        out.spill_slots = self.spill_slots & other.spill_slots
        return out

    def widened_with(self, other: AbstractState) -> AbstractState:
        """The widening of two states at a loop head."""
        out = AbstractState(frame=self.frame, ptr_width=self.ptr_width)
        for family in set(self.registers) | set(other.registers):
            widened = widen_values(self.registers.get(family), other.registers.get(family), self.ptr_width)
            if widened is not None:
                out.registers[family] = widened
        out.input_registers = self._joined_input_registers(other, out)
        out.slot_links = _common_links(self.slot_links, other.slot_links)
        out.sum_links = _common_links(self.sum_links, other.sum_links)
        out.frame_slots = _widen_slot_maps(self.frame_slots, other.frame_slots, self.ptr_width)
        out.data_slots = _widen_slot_maps(self.data_slots, other.data_slots, self.ptr_width)
        out.heap_slots = _widen_slot_maps(self.heap_slots, other.heap_slots, self.ptr_width)
        out.input_regions = self.input_regions | other.input_regions
        out.sp_frame_offset = domain_widen(self.sp_frame_offset, other.sp_frame_offset)
        out.flags = None
        out.escaped_frame = self.escaped_frame | other.escaped_frame
        out.summary_sites = self.summary_sites | other.summary_sites
        # A spill slot both paths agree on is a bound on both; one only
        # a single path saw would let an escaped object stop short.
        out.spill_slots = self.spill_slots & other.spill_slots
        return out

    # -- registers -----------------------------------------------------------

    def register_reading(self, family: str, width: int, high_byte: bool = False) -> Value:
        """The integer a register operand of one width reads.

        A reading at the cell's own width is the cell. A narrower one
        is the low-bits view a comparison left when there is one, the
        bits of a constant, a range that fits the width, or an unknown that keeps the cell's
        parameter and input flags. A pointer reads as an unknown that
        remembers whether it points into a parameter's object.
        """
        content = self.registers.get(family)
        if content is None:
            return unknown(width, **self.absent_input_flags(family))
        if isinstance(content, Pointer):
            return unknown(width, from_param=content.region.kind is RegionKind.PARAM)
        if content.width == width:
            return content
        view = self.low_views.get(family)
        if view is not None and view.width == width and not high_byte:
            return view
        if content.is_constant:
            piece = (content.as_constant() >> (8 if high_byte else 0)) & ((1 << width) - 1)
            return constant(piece, width, from_param=content.from_param)
        if not high_byte and not content.is_unknown and width < content.width:
            piece = truncate(content, width)
            reading = piece.unsigned_reading()
            if not piece.is_unknown and (reading is None or reading[:2] != (0, (1 << width) - 1)):
                # A range that fits the low bits survives the narrower
                # reading; the whole range of the width bounds nothing.
                return piece
        return unknown(
            width,
            from_param=content.from_param,
            from_input=content.from_input,
            param_source=content.param_source,
            from_input_call=content.from_input_call,
            points_to_input=content.points_to_input,
        )

    def absent_input_flags(self, family: str) -> dict[str, bool]:
        """The input flags of a register with no cell, as keywords."""
        out = dict.fromkeys(INPUT_FLAGS, False)
        for name, flag in self.input_registers:
            if name == family:
                out[flag] = True
        return out

    def note_absent_input(self, family: str, flags: dict[str, bool]) -> None:
        """Record input flags for a register that keeps no cell."""
        new = {(family, name) for name, on in flags.items() if on}
        if new and family not in self.registers:
            self.input_registers = self.input_registers | new

    def _joined_input_registers(self, other: AbstractState, out: AbstractState) -> frozenset[tuple[str, str]]:
        """The absent-register flags a join or widening keeps.

        A family the result keeps no cell for carries every flag either
        side had for it, as a cell or as an absent-register flag.
        """
        if not (self.input_registers or other.input_registers) and not any(
            isinstance(cell, Value) and (cell.from_input or cell.points_to_input)
            for state in (self, other)
            for family, cell in state.registers.items()
            if family not in out.registers
        ):
            return frozenset()
        kept: set[tuple[str, str]] = set()
        for state in (self, other):
            kept.update(entry for entry in state.input_registers if entry[0] not in out.registers)
            for family, cell in state.registers.items():
                if family in out.registers:
                    continue
                kept.update((family, name) for name, on in input_flags(cell).items() if on)
        return frozenset(kept)

    def read_register(self, family: str, width: int | None = None) -> Value:
        """The integer reading of a register family, unknown when unset.

        Without a width the family reads at the state's pointer width.
        A pointer read as an integer is its offset for a pointer with a
        known offset and unknown otherwise, which is the integer the
        hardware would move for either.
        """
        if width is None:
            width = self.ptr_width
        content = self.registers.get(family)
        if content is None:
            return unknown(width, **self.absent_input_flags(family))
        if isinstance(content, Pointer):
            return unknown(width)
        if content.width == width:
            return content
        return unknown(width)

    def read_pointer(self, family: str) -> Pointer | None:
        """The pointer a register holds, None when it holds none."""
        content = self.registers.get(family)
        if isinstance(content, Pointer):
            return content
        return None

    def write_register(self, family: str, content: StateValue) -> None:
        """A full-family write."""
        self.registers[family] = content
        self.low_views.pop(family, None)
        self.end_links(family)
        if self.input_registers:
            self._drop_absent_input(family)

    def end_links(self, family: str) -> None:
        """A register changes: what it held no longer equals anything recorded."""
        self.slot_links.pop(family, None)
        self.sum_links.pop(family, None)
        if self.sum_links:
            self.sum_links = {reg: link for reg, link in self.sum_links.items() if link[0] != family}

    def _drop_absent_input(self, family: str) -> None:
        self.input_registers = frozenset(entry for entry in self.input_registers if entry[0] != family)

    def merge_partial_write(
        self,
        family: str,
        piece: Value,
        low_bit: int,
        bits: int,
        total_width: int,
    ) -> None:
        """A sub-register write that leaves the other bits alone.

        The family keeps its upper bits when they are a known constant
        and the piece is one too; any other combination makes the family
        unknown. A partial write to a register that held a pointer
        destroys the pointer.
        """
        self.low_views.pop(family, None)
        self.end_links(family)
        old = self.registers.get(family)
        if old is None or isinstance(old, Pointer):
            flags = input_flags(piece)
            if old is None:
                for name, on in self.absent_input_flags(family).items():
                    flags[name] |= on
            if self.input_registers:
                self._drop_absent_input(family)
            self.registers[family] = unknown(total_width, **flags)
            return
        old_constant = old.as_constant()
        piece_constant = piece.as_constant()
        if old_constant is None or piece_constant is None:
            self.registers[family] = unknown(
                total_width,
                from_param=old.from_param or piece.from_param,
                **input_flags(old, piece),
            )
            return
        mask = (1 << bits) - 1
        merged = (old_constant & ~(mask << low_bit)) | ((piece_constant & mask) << low_bit)
        self.registers[family] = constant(merged, total_width)

    # -- slots ---------------------------------------------------------------
    #
    # The three slot maps share one shape: a key ends in ``(offset,
    # width)`` and whatever comes before names the object. An exact
    # key reads its cell; any other read is unknown, and a write drops
    # every slot of the same object whose bytes it overlaps.

    def read_frame_slot(self, offset: int, width: int) -> StateValue:
        """A frame slot read: an exact match, unknown otherwise."""
        return _read_slot(self.frame_slots, (), _canonical_offset(offset, self.ptr_width), width)

    def write_frame_slot(self, offset: int, width: int, content: StateValue) -> None:
        """A frame slot write: overlapping slots drop, never misread."""
        offset = _canonical_offset(offset, self.ptr_width)
        self._unlink(offset, width)
        _write_slot(self.frame_slots, (), offset, width, content)

    def link_slot(self, family: str, offset: int, width: int) -> None:
        """Record that a register now holds what a frame slot holds."""
        self.slot_links[family] = (_canonical_offset(offset, self.ptr_width), width)

    def link_sum(self, family: str, source: str, delta: int, bits: int) -> None:
        """Record that a register now holds a source register plus a constant."""
        self.sum_links[family] = (source, delta, bits)

    def _unlink(self, offset: int, width: int) -> None:
        for family, slot in list(self.slot_links.items()):
            if _overlaps(offset, width, slot[0], slot[1]):
                del self.slot_links[family]

    def read_data_slot(self, address: int, width: int) -> StateValue:
        return _read_slot(self.data_slots, (), _data_address(address, self.ptr_width), width)

    def write_data_slot(self, address: int, width: int, content: StateValue) -> None:
        _write_slot(self.data_slots, (), _data_address(address, self.ptr_width), width, content)

    def read_heap_slot(self, site: int, offset: int, width: int) -> StateValue:
        return _read_slot(self.heap_slots, (site,), offset, width)

    def write_heap_slot(self, site: int, offset: int, width: int, content: StateValue) -> None:
        old = self.heap_slots.get((site, offset, width))
        if site in self.summary_sites:
            # The store reaches one of the site's objects; the others
            # keep what they held, so only a value both agree on stays.
            content = join_values(old, content, self.ptr_width)
        _write_slot(self.heap_slots, (site,), offset, width, content)

    def allocate(self, site: int) -> Pointer:
        """The pointer an allocation call at ``site`` returns.

        When an earlier object from the same site is still reachable,
        the site's region becomes a summary of several objects.
        """
        region = Region(RegionKind.HEAP, site)
        if site not in self.summary_sites and self._reaches_region(region):
            self.summary_sites = self.summary_sites | {site}
        return Pointer(region, constant(0, self.ptr_width))

    def _reaches_region(self, region: Region) -> bool:
        cells = [*self.registers.values(), *self.frame_slots.values(), *self.data_slots.values(), *self.heap_slots.values()]
        return any(isinstance(cell, Pointer) and cell.region == region for cell in cells)

    # -- input-filled ranges ---------------------------------------------------

    # The widest offset span a bounded unknown offset may mark or test
    # as one range; anything wider is no bound on where it lands.
    _RANGE_LIMIT = 1 << 16

    def _offset_span(self, ptr: Pointer) -> tuple[int, int] | None:
        """The lowest and highest offset ``ptr`` may hold, signed, when bounded."""
        value = ptr.offset
        width = value.width
        if value.kind is ValueKind.SET:
            offsets = [_signed_offset(element, width) for element in value.elements]
            low, high = min(offsets), max(offsets)
        elif value.kind is ValueKind.INTERVAL:
            reading = value.signed_reading()
            if reading is None:
                return None
            low, high = reading[0], reading[1]
        else:
            return None
        if high - low > self._RANGE_LIMIT:
            return None
        return low, high

    def _object_span(self, ptr: Pointer, anchor: int | None) -> tuple[int, int] | None:
        """The frame object an access at an unknown offset stays inside.

        ``anchor`` is the constant part of the address, the start of the
        array an indexed access walks; the recovered layout bounds the
        object it lies in. An access is taken to stay inside its object:
        the overflow the checks report is not the flow the input flag
        follows.
        """
        if ptr.region.kind is not RegionKind.FRAME or anchor is None or self.frame is None:
            return None
        bound, _source = self.frame.bound_for(anchor)
        if bound is None or bound <= 0:
            return None
        return anchor, anchor + bound

    def _range_of(
        self, ptr: Pointer, width: int | None, anchor: int | None = None
    ) -> tuple[int | None, int | None] | None:
        """The byte range an access through ``ptr`` may touch.

        ``width`` None runs to the end of the object: the frame object's
        recovered bound, else an open end. None means the access may
        land anywhere in its region.
        """
        offset = ptr.offset.signed_constant()
        if offset is not None:
            if width is not None:
                return offset, offset + max(width, 1)
            span = self._object_span(ptr, offset)
            return (offset, span[1]) if span is not None else (offset, None)
        span = self._offset_span(ptr)
        if span is not None:
            return span[0], span[1] + max(width or 1, 1)
        return self._object_span(ptr, anchor)

    def mark_input(
        self,
        ptr: Pointer,
        width: int | None = None,
        *,
        call: bool = False,
        deref: bool = False,
        anchor: int | None = None,
    ) -> None:
        """Mark the bytes at ``ptr`` as bytes that may hold input.

        ``width`` None marks to the end of the object. ``call`` says a
        known input call filled them; ``deref`` marks a pointer cell
        whose target holds input instead of the bytes themselves.
        """
        if ptr.region.kind in (RegionKind.UNKNOWN, RegionKind.RODATA):
            # An unknown pointer names no object a later load could be
            # matched against, and read-only bytes never change.
            return
        span = self._range_of(ptr, width, anchor)
        start, end = span if span is not None else (None, None)
        entry = (ptr.region, start, end, call, deref)
        if entry not in self.input_regions:
            self.input_regions = self.input_regions | {entry}

    def input_tag(
        self, ptr: Pointer, width: int = 1, anchor: int | None = None
    ) -> tuple[bool, bool, bool]:
        """What a load of ``width`` bytes at ``ptr`` may read.

        The answer is three flags: some input bytes, some bytes a known
        input call filled, and a pointer cell whose target holds input.
        """
        if not self.input_regions or ptr.region.kind in (RegionKind.UNKNOWN, RegionKind.RODATA):
            return False, False, False
        span = self._range_of(ptr, width, anchor)
        found = call_found = deref_found = False
        for region, start, end, call, deref in self.input_regions:
            if region != ptr.region:
                continue
            if span is not None:
                low, high = span
                if start is not None and high is not None and high <= start:
                    continue
                if end is not None and low is not None and low >= end:
                    continue
            if deref:
                deref_found = True
            else:
                found = True
                call_found = call_found or call
        return found, call_found, deref_found

    def input_covers(self, ptr: Pointer, width: int = 1) -> bool:
        """Whether a load of ``width`` bytes at ``ptr`` may read input bytes."""
        return self.input_tag(ptr, width)[0]

    def input_load_flags(self, ptr: Pointer, width: int, anchor: int | None = None) -> dict[str, bool]:
        """The input flags a load of ``width`` bytes at ``ptr`` gives its value."""
        found, call, deref = self.input_tag(ptr, width, anchor)
        return {"from_input": found, "from_input_call": call, "points_to_input": deref}

    def _clear_input_overlapping(self, ptr: Pointer, width: int | None) -> None:
        """Take out the input bytes a store must overwrite.

        Only a store of known width at a known offset must overwrite
        anything; the bytes of a range it does not cover stay marked.
        A store that may land anywhere overwrites nothing for certain,
        so the may-fact keeps every mark.
        """
        if not self.input_regions or width is None:
            return
        offset = ptr.offset.signed_constant()
        if offset is None:
            return
        low, high = offset, offset + width
        kept = set()
        changed = False
        for entry in self.input_regions:
            region, start, end, call, deref = entry
            if (
                region != ptr.region
                or (start is not None and high <= start)
                or (end is not None and low >= end)
            ):
                kept.add(entry)
                continue
            changed = True
            if start is None or start < low:
                kept.add((region, start, low, call, deref))
            if end is None or end > high:
                kept.add((region, high, end, call, deref))
        if changed:
            self.input_regions = frozenset(kept)

    def _clip_frame_input_below(self, limit: int) -> None:
        """Drop the frame input bytes below ``limit``: a callee's dead frame."""
        if not self.input_regions:
            return
        kept = set()
        for entry in self.input_regions:
            region, start, end, call, deref = entry
            if region.kind is not RegionKind.FRAME:
                kept.add(entry)
                continue
            if end is not None and end <= limit:
                continue
            if start is None or start < limit:
                entry = (region, limit, end, call, deref)
            kept.add(entry)
        self.input_regions = frozenset(kept)

    # -- stores and aliasing -------------------------------------------------

    def store_through(
        self, ptr: Pointer, width: int, content: StateValue, anchor: int | None = None
    ) -> None:
        """A store through a pointer, narrowed by the aliasing rules.

        A read-only string changes nothing tracked. A parameter's object
        may be a global the caller passed, so every data slot goes. A
        store into the frame, a data object or a heap object with a
        constant offset writes that one slot. An unknown offset may run
        past its object into the neighbours, so a frame, data or heap
        store at one empties that whole area, the frame below the stack
        pointer included. An unknown region may reach any heap or data
        slot and the live frame.

        The input marks follow the bytes: the store takes out the input
        bytes it must overwrite, and a stored input value marks the
        bytes it lands on (``anchor``, the constant part of an indexed
        address, bounds where an unknown offset may land).
        """
        kind = ptr.region.kind
        offset = ptr.offset.as_constant()
        if (
            isinstance(content, Pointer)
            and content.region.kind is RegionKind.FRAME
            and kind is not RegionKind.FRAME
        ):
            self._escape_frame(content)
        if kind is RegionKind.RODATA:
            return
        self._clear_input_overlapping(ptr, width)
        if isinstance(content, Value) and (content.from_input or content.points_to_input):
            if content.from_input:
                self.mark_input(ptr, width, call=content.from_input_call, anchor=anchor)
            if content.points_to_input:
                self.mark_input(ptr, width, deref=True, anchor=anchor)
        if kind is RegionKind.PARAM:
            self.data_slots.clear()
            return
        if kind is RegionKind.UNKNOWN:
            self.invalidate_unknown_store()
            return
        if offset is None:
            self._drop_region_slots(ptr.region)
        elif kind is RegionKind.FRAME:
            self.write_frame_slot(offset, width, content)
        elif kind is RegionKind.DATA:
            self.write_data_slot(ptr.region.key + offset, width, content)
        else:
            self.write_heap_slot(ptr.region.key, offset, width, content)

    def load_through(self, ptr: Pointer, width: int, anchor: int | None = None) -> StateValue:
        """A load through a pointer, matching the store rules.

        The value read is the one the store rules give, with the input
        flags of the bytes it covers added; nothing else about it moves.
        """
        kind = ptr.region.kind
        offset = ptr.offset.as_constant()
        exact = None
        if kind is RegionKind.DATA and offset is not None:
            exact = self.read_data_slot(ptr.region.key + offset, width)
        elif kind is RegionKind.HEAP and offset is not None:
            exact = self.read_heap_slot(ptr.region.key, offset, width)
        elif kind is RegionKind.FRAME and offset is not None:
            exact = self.read_frame_slot(offset, width)
        result = exact if exact is not None else unknown(width * 8)
        if not self.input_regions or not isinstance(result, Value):
            return result
        if result.from_param and result.param_source is not None:
            # A spilled argument keeps its own cell: it must still equal
            # the pristine parameter, or it stops naming that object.
            return result
        return with_input_flags(result, self.input_load_flags(ptr, width, anchor))

    def frame_pointers_read(self, ptr: Pointer, width: int | None) -> list[Pointer]:
        """The frame pointers held in the frame slots a read may cover.

        ``width`` None stands for a read of unknown extent. A read
        outside the frame covers none, and a frame read at an unknown
        offset or extent may cover any slot.
        """
        if ptr.region.kind is not RegionKind.FRAME:
            return []
        offset = ptr.offset.as_constant()
        held = [
            (key, cell)
            for key, cell in self.frame_slots.items()
            if isinstance(cell, Pointer) and cell.region.kind is RegionKind.FRAME
        ]
        if offset is None or width is None:
            return [cell for _key, cell in held]
        start = _canonical_offset(offset, self.ptr_width)
        return [cell for key, cell in held if _overlaps(start, width, key[0], key[1])]

    def invalidate_unknown_store(self) -> None:
        """What a store through an unknown pointer may change.

        The frame below the stack pointer is out of reach only while no
        address there, or at an unknown offset, has escaped.
        """
        self.heap_slots.clear()
        self.data_slots.clear()
        self.slot_links.clear()
        if self._escaped_below_sp():
            self.frame_slots.clear()
            return
        self._drop_frame_at_or_above_sp()

    def _escaped_below_sp(self) -> bool:
        sp = self.sp_frame_offset.signed_reading()
        if None in self.escaped_frame:
            return True
        if sp is None:
            return bool(self.escaped_frame)
        return any(start < sp[1] for start in self.escaped_frame if start is not None)

    def _drop_frame_at_or_above_sp(self) -> None:
        """Drop the frame slots the current frame can reach.

        A slot with any byte at or above the lowest stack pointer the
        state allows goes; with an unknown stack pointer every slot does.
        """
        sp = self.sp_frame_offset.signed_reading()
        if sp is None:
            self.frame_slots.clear()
            return
        sp_low = sp[0]
        for slot_key in list(self.frame_slots):
            if slot_key[0] + slot_key[1] > sp_low:
                del self.frame_slots[slot_key]

    def forget_frame(self) -> None:
        """Every frame slot goes, the spill slots and saved registers included."""
        self.slot_links.clear()
        self.frame_slots.clear()

    def _drop_frame_below(self, limit: int) -> None:
        """Drop the frame slots with any byte below ``limit``."""
        for slot_key in list(self.frame_slots):
            if slot_key[0] < limit:
                del self.frame_slots[slot_key]

    def _drop_region_slots(self, region: Region) -> None:
        if region.kind is RegionKind.FRAME:
            self.frame_slots.clear()
            self.slot_links.clear()
            return
        if region.kind is RegionKind.DATA:
            self.data_slots.clear()
            return
        if region.kind is RegionKind.HEAP:
            self.heap_slots.clear()

    # -- calls ---------------------------------------------------------------

    def record_spill(self, offset: int, width: int) -> None:
        """Mark a frame slot as a parameter's spill slot."""
        self.spill_slots = self.spill_slots | {(_canonical_offset(offset, self.ptr_width), width)}

    def escape_unknown(self) -> None:
        """A frame address left the engine's view at an unknown offset.

        Every later call may then write anywhere in the live frame.
        """
        self.escaped_frame = self.escaped_frame | {None}

    def mark_reachable_unknown(self, ptr: Pointer) -> None:
        """Forget what the callee of a call may write through one pointer.

        The extent of the write is unknown, so the whole area the
        pointer's region allows goes unknown, by the same rules a store
        through that pointer follows. A frame pointer escapes, and the
        object it reaches is forgotten with everything that object
        points to in turn.
        """
        kind = ptr.region.kind
        if kind is RegionKind.RODATA:
            return
        if kind is RegionKind.PARAM:
            self.data_slots.clear()
            return
        if kind is RegionKind.UNKNOWN:
            self.invalidate_unknown_store()
            return
        if kind is RegionKind.FRAME:
            self._escape_frame(ptr)
            self._forget_escaped_frame()
            return
        self._drop_region_slots(ptr.region)

    def _escape_frame(self, ptr: Pointer) -> None:
        offset = ptr.offset.as_constant()
        self.escaped_frame = self.escaped_frame | {None if offset is None else _canonical_offset(offset, self.ptr_width)}

    def _object_range(self, start: int) -> tuple[int | None, int | None]:
        """The frame bytes an address at ``start`` may reach, as ``[low, high)``.

        The spill-slot rule is the floor: the object runs from the end
        of the nearest spill slot below the address to the nearest spill
        slot above it, clamped to the live frame below the entry stack
        pointer, and an address inside a spill slot reaches that slot
        too. A recovered frame layout only ever narrows that range where
        a verified extent proves the object smaller.

        An address strictly inside an object with a verified extent
        reaches that object and nothing else, below the address as well
        as above it (an array element, a structure member). An address
        at a verified object's start may also be the one-past-the-end
        pointer of whatever ends there, so it reaches down to the start
        of the verified object below it, or by the spill-slot rule when
        none is verified, and up to the end of its own object.

        Without a verified extent the high end is the spill-slot rule's
        or the end of the object the layout gives the address (its
        distance to the saved registers), whichever is higher; an
        object whose bound is not assessed leaves both ends open. None
        is an open end.
        """
        low, high = self._spill_range(start)
        layout = self.frame
        if layout is None:
            return low, high
        verified = layout.verified_object_containing(start)
        if verified is not None:
            end = verified.start + verified.extent
            if start < 0:
                end = min(end, 0)
            if start > verified.start:
                return verified.start, end
            below = layout.verified_object_containing(start - 1)
            return (below.start if below is not None else low), end
        enclosing = layout.object_containing(start)
        if enclosing is None:
            return low, high
        if enclosing.bound is None:
            return None, None
        end = enclosing.start + enclosing.bound
        return low, (None if high is None else max(high, end))

    def _spill_range(self, start: int) -> tuple[int | None, int | None]:
        """The spill-slot rule's ``[low, high)`` for an address at ``start``."""
        low: int | None = None
        high: int | None = None
        for offset, width in self.spill_slots:
            if offset <= start < offset + width:
                low = offset if low is None else max(low, offset)
            elif offset < start:
                end = offset + width
                low = end if low is None else max(low, end)
            elif offset >= start + 1:
                high = offset if high is None else min(high, offset)
        sp = self.sp_frame_offset.signed_reading()
        if sp is not None:
            low = sp[0] if low is None else max(low, sp[0])
        if low is not None:
            low = min(low, start)
        if start < 0:
            high = 0 if high is None else min(high, 0)
        return low, high

    def _forget_escaped_frame(self) -> None:
        """Drop what a callee may have written through escaped frame addresses.

        An address at an unknown offset reaches the whole live frame.
        """
        reached = self._close_escape()
        if reached is None:
            self._drop_frame_at_or_above_sp()
            return
        for key in reached:
            del self.frame_slots[key]

    def _escape_held_by(self, ptr: Pointer) -> None:
        """Escape the frame addresses held in the object one frame address reaches."""
        offset = ptr.offset.as_constant()
        if offset is None:
            self.escaped_frame = self.escaped_frame | {None}
            return
        low, high = self._object_range(_canonical_offset(offset, self.ptr_width))
        for (start, width), cell in list(self.frame_slots.items()):
            if (low is None or start + width > low) and (high is None or start < high):
                if isinstance(cell, Pointer) and cell.region.kind is RegionKind.FRAME:
                    self._escape_frame(cell)

    def _close_escape(self) -> list[tuple[int, int]] | None:
        """Grow the escaped set over the frame pointers the escaped objects hold.

        Escape is transitive: a frame pointer held in a slot a callee
        may read escapes too, until the set stops growing. Returns the
        slots the escaped addresses reach, or None once an address at
        an unknown offset escaped, which reaches the whole live frame.
        """
        while True:
            if None in self.escaped_frame:
                return None
            ranges = [self._object_range(start) for start in self.escaped_frame]
            reached = [
                key
                for key in self.frame_slots
                if any(
                    (low is None or key[0] + key[1] > low) and (high is None or key[0] < high)
                    for low, high in ranges
                )
            ]
            before = self.escaped_frame
            for key in reached:
                cell = self.frame_slots[key]
                if isinstance(cell, Pointer) and cell.region.kind is RegionKind.FRAME:
                    self._escape_frame(cell)
            if self.escaped_frame == before:
                return reached

    def clobber_caller_saved(
        self,
        caller_saved: frozenset[str],
        argument_registers: tuple[str, ...],
        width: int | None = None,
        home_area_bytes: int = 0,
        written_arguments: frozenset[int] | None = None,
        indirect_result_register: str | None = None,
        writes_elsewhere: bool = True,
        bounded_arguments: frozenset[int] = frozenset(),
        stack_argument_pointers: Mapping[int, Pointer | None] | None = None,
        outgoing_bytes: int = OUTGOING_ARGUMENT_BYTES,
    ) -> None:
        """A call: caller-saved registers go unknown, memory it may reach too.

        What a pointer argument reaches is marked unknown by the same
        aliasing rules a store through that pointer follows, which is
        the callee's write through it that the caller cannot see. The
        convention's indirect result register (AAPCS64 x8) is a pointer
        argument too, and so is a frame pointer in the outgoing
        stack-argument area. The callee owns the convention's home area
        at the stack pointer, and the return address and the callee's
        own frame overwrite everything below it.

        ``written_arguments`` narrows the writes to the argument
        positions a summary says are written through with an unknown
        length; None, the default, writes through every pointer
        argument, which is the conservative rule. Every frame address
        handed over still escapes, written or not, because the callee
        may keep it. A written argument that holds no pointer the state
        can name may point at any global or heap object, so those go.
        ``writes_elsewhere`` False is a summary's promise that the
        callee writes no memory beyond its written arguments; without
        it every global and heap slot goes, as under the conservative
        rule.

        ``bounded_arguments`` names the written positions whose write
        this call applies as a store of a known count, which the caller
        applies itself after the clobber. The bytes such a write covers
        are the store's slots; the rest of the object the pointer
        reaches keeps its contents at this call, and the address still
        escapes for the calls after it.

        ``stack_argument_pointers`` holds the pointer of each argument
        position that lives outside an argument register, the outgoing
        stack slots of the stack-passing conventions included, and None
        for a slot that holds no pointer the state can name, which a
        written position treats the way it treats such a register; the
        register positions are read here from the registers themselves.
        ``outgoing_bytes`` is how far above the stack pointer the
        arguments may reach; a known prototype says it exactly.
        """
        if width is None:
            width = self.ptr_width
        self.slot_links.clear()
        clear_reachable = written_arguments is None or writes_elsewhere
        # A frame address the callee may keep but does not write through
        # at this call escapes after this call's forgetting, so the object
        # keeps its contents now and is forgotten at the calls after it.
        kept_frame_addresses: list[Pointer] = []
        # The arguments are read before the clobber: they are
        # caller-saved registers themselves.
        stack_pointers = stack_argument_pointers or {}
        for position, ptr in sorted(stack_pointers.items()):
            written = written_arguments is None or position in written_arguments
            spared = position in bounded_arguments
            if ptr is None:
                if written and not spared:
                    clear_reachable = True
                continue
            if ptr.region.kind is RegionKind.FRAME:
                if written and not spared:
                    self._escape_frame(ptr)
                else:
                    kept_frame_addresses.append(ptr)
            elif written and not spared:
                self.mark_reachable_unknown(ptr)
        for position, family in enumerate(argument_registers):
            if position in stack_pointers:
                continue
            written = written_arguments is None or position in written_arguments
            spared = position in bounded_arguments
            ptr = self.read_pointer(family)
            if ptr is None:
                if written and not spared:
                    clear_reachable = True
                continue
            if ptr.region.kind is RegionKind.FRAME:
                if written and not spared:
                    self._escape_frame(ptr)
                else:
                    kept_frame_addresses.append(ptr)
            elif written and not spared:
                self.mark_reachable_unknown(ptr)
        if indirect_result_register is not None:
            ptr = self.read_pointer(indirect_result_register)
            if ptr is None:
                # The callee may write a returned structure through any
                # address the register holds, a global or heap one too.
                clear_reachable = True
            elif ptr.region.kind is RegionKind.FRAME:
                self._escape_frame(ptr)
            else:
                self.mark_reachable_unknown(ptr)
        sp = self.sp_frame_offset.signed_reading()
        for (offset, slot_width), cell in self.frame_slots.items():
            if not isinstance(cell, Pointer) or cell.region.kind is not RegionKind.FRAME:
                continue
            if sp is None or _overlaps(offset, slot_width, sp[0], sp[1] - sp[0] + outgoing_bytes):
                self._escape_frame(cell)
        for family in caller_saved:
            if family in self.registers:
                self.write_register(family, unknown(width))
            self.low_views.pop(family, None)
        # The callee may write any global and any heap object whose
        # address it can reach, and the caller cannot tell which, so
        # those slots go, and so do the frame objects whose address
        # escaped at this call or before it. Only a summary that names
        # every write the callee makes, each through a pointer the
        # state can name, keeps the globals and the heap; the frame
        # objects whose address escaped earlier still go, because the
        # callee may hold one of those.
        if writes_elsewhere:
            # The callee may write memory beyond the bytes it writes
            # through a kept object, and the frame addresses that object
            # holds lead it there: those objects go at this call.
            for ptr in kept_frame_addresses:
                self._escape_held_by(ptr)
        if clear_reachable:
            self.data_slots.clear()
            self.heap_slots.clear()
        self._forget_escaped_frame()
        for ptr in kept_frame_addresses:
            self._escape_frame(ptr)
        # The callee may read a kept object and keep the frame addresses
        # it holds, so those escape with it, for the calls after this one.
        self._close_escape()
        if sp is None:
            self.frame_slots.clear()
        else:
            self._drop_frame_below(sp[1] + home_area_bytes)
            # The callee's own frame below the stack pointer is dead
            # once it returns; the input bytes there go with it. A call
            # that may write a live object leaves its marks alone: they
            # are a may-fact, and the callee may have left them as they
            # were.
            self._clip_frame_input_below(sp[1] + home_area_bytes)
        self.flags = None

    # -- branch narrowing ----------------------------------------------------

    def narrow_on_branch(
        self,
        facts: CompareFacts,
        op: Comparison,
        signed: bool,
        taken: bool,
    ) -> None:
        """Refine the compared operands in place for one branch edge.

        ``op`` is the condition the branch reads, already mapped onto
        the comparison operators, and ``signed`` the reading it chose.
        The operands refine against each other, so ``a < b`` taken
        gives ``a <= b - 1`` on the left and ``b >= a + 1`` on the
        right. The flipped operator states the same relation from the
        right operand's side, so it holds on the same edge.
        """
        if facts.kind == "test":
            # A test narrows only the equality shape: the same operand
            # on both sides means the register is, or is not, zero.
            if not facts.same_operands or facts.left_loc is None:
                return
            zero = constant(0, facts.left.width)
            self._narrow_location(facts.left_loc, zero, op, signed, taken)
            return
        self._narrow_location(facts.left_loc, facts.right, op, signed, taken)
        self._narrow_location(facts.right_loc, facts.left, _flip(op), signed, taken)

    def _narrow_location(
        self,
        loc: Location | None,
        bound: Value,
        op: Comparison,
        signed: bool,
        taken: bool,
    ) -> None:
        if loc is None:
            return
        if loc.kind == "reg":
            full = self.registers.get(loc.family)
            if isinstance(full, Pointer):
                # A pointer is not the integer the comparison compared.
                return
            cell = self.register_reading(loc.family, bound.width)
        else:
            cell = self._slot_cell(loc.offset, loc.width)
        if not isinstance(cell, Value) or cell.is_constant:
            # A constant is already exact.
            return
        narrowed = narrow_by_condition(cell, op, bound, signed=signed, taken=taken)
        if not isinstance(narrowed, Value):
            return
        if loc.kind != "reg":
            if narrowed != cell:
                self.frame_slots[(loc.offset, loc.width)] = narrowed
            return
        self._bound_register(loc.family, narrowed)
        link = self.sum_links.get(loc.family)
        if link is not None and link[2] == narrowed.width:
            source, delta, bits = link
            before = self.register_reading(source, bits)
            if isinstance(self.registers.get(source), Pointer) or before.is_constant:
                return
            bounded = meet(before, add(narrowed, constant(-delta, bits)))
            if not bounded.is_unknown:
                flags = input_flags(before)
                self._bound_register(
                    source, replace(bounded, from_param=before.from_param, param_source=before.param_source, **flags)
                )

    def _bound_register(self, family: str, narrowed: Value) -> None:
        """Give a register the range a comparison left it.

        The register still holds the same bits, so its links stay.
        """
        self._narrow_linked_slot(family, narrowed)
        full = self.registers.get(family)
        if full is None:
            # A register nothing recorded, such as an unknown callee's
            # result, needs a cell for its bound to be read back from.
            full = unknown(self.ptr_width, **self.absent_input_flags(family))
            self.registers[family] = full
            self._drop_absent_input(family)
        if isinstance(full, Value) and full.width == narrowed.width:
            self.registers[family] = narrowed
            self.low_views.pop(family, None)
        else:
            # The comparison read the low bits of a wider cell: the
            # bound holds for those bits only.
            self.low_views[family] = narrowed

    def _slot_cell(self, offset: int, width: int) -> StateValue | None:
        """The cell of one frame slot, unknown where no slot covers its bytes."""
        cell = self.frame_slots.get((offset, width))
        if cell is not None:
            return cell
        if any(_overlaps(offset, width, key[0], key[1]) for key in self.frame_slots):
            return None
        return self.load_through(Pointer(Region(RegionKind.FRAME), constant(offset, self.ptr_width)), width)

    def _narrow_linked_slot(self, family: str, narrowed: Value) -> None:
        """Bound the slot a compared register was loaded from.

        The register's low bits are the slot's, however the load
        extended them, so the slot holds one of the narrowed value's
        low parts.
        """
        link = self.slot_links.get(family)
        if link is None or link[1] * 8 > narrowed.width:
            return
        cell = self._slot_cell(*link)
        if not isinstance(cell, Value) or cell.is_constant or cell.width != link[1] * 8:
            return
        low = truncate(narrowed, cell.width) if narrowed.width > cell.width else narrowed
        bounded = meet(cell, low)
        if not bounded.is_unknown and bounded != cell:
            self.frame_slots[link] = replace(
                bounded, from_param=cell.from_param, param_source=cell.param_source, **input_flags(cell)
            )


def _common_links(left: dict, right: dict) -> dict:
    """The register links two states agree on."""
    return {family: link for family, link in left.items() if right.get(family) == link}


def _flip(op: Comparison) -> Comparison:
    return {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}[op]


def _canonical_offset(offset: int, width: int = PTR_WIDTH) -> int:
    """A slot offset as the signed number its bit pattern names.

    Address arithmetic produces unsigned bit patterns, and a frame
    offset below the entry stack pointer arrives as a huge positive
    pattern; the slots key on the signed number, which is what the
    reports and the tests name.
    """
    limit = 1 << width
    offset &= limit - 1
    return offset - limit if offset > (limit >> 1) - 1 else offset


def _data_address(address: int, width: int = PTR_WIDTH) -> int:
    """An absolute data address as the unsigned bit pattern it names."""
    return address & ((1 << width) - 1)


def _read_slot(slots: dict, owner: tuple, offset: int, width: int) -> StateValue:
    """The cell at an exact key, unknown for anything else."""
    exact = slots.get((*owner, offset, width))
    return exact if exact is not None else unknown(width * 8)


def _write_slot(slots: dict, owner: tuple, offset: int, width: int, content: StateValue | None) -> None:
    """Write one cell after dropping every overlapping cell of its owner.

    ``None`` content leaves the bytes unknown.
    """
    size = len(owner)
    for slot_key in list(slots):
        if slot_key[:size] == owner and _overlaps(offset, width, slot_key[size], slot_key[size + 1]):
            del slots[slot_key]
    if content is not None:
        slots[(*owner, offset, width)] = content


def _overlaps(offset_a: int, width_a: int, offset_b: int, width_b: int) -> bool:
    """Whether two byte ranges intersect."""
    return offset_a < offset_b + width_b and offset_b < offset_a + width_a


def _join_slot_maps(left: dict, right: dict, width: int) -> dict:
    out: dict = {}
    for key in set(left) | set(right):
        joined = join_values(left.get(key), right.get(key), width)
        if joined is not None:
            out[key] = joined
    return out


def _widen_slot_maps(left: dict, right: dict, width: int) -> dict:
    out: dict = {}
    for key in set(left) | set(right):
        widened = widen_values(left.get(key), right.get(key), width)
        if widened is not None:
            out[key] = widened
    return out
