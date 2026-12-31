"""Which stack slots hold the arguments of a call.

A convention says where the fifth argument of a Win64 call or the first
one of an i386 call would sit, not whether the call has one. Above the
arguments a call really passes, those places are the caller's own
locals, and reading one of them as an argument hands the callee a value
it never sees. A stack position is an argument on one of these grounds:

- the callee's prototype is known, and the position is one of its
  parameters. A position past the parameters of a function that is not
  variadic is no argument, in a register or on the stack.
- the callee is a function of this binary and its summary names the
  position.
- a store fills the slot for this call: it is made through the stack
  pointer after the call before it, every stack position below it is
  filled as well, and the slot lies below every local of the function.
  A caller never reads its outgoing arguments back, hands out their
  address, or addresses them through its frame pointer, so the lowest
  slot any instruction uses in one of those ways starts the locals.

A tail call is read as the convention places it: its stack arguments
sit in this function's own incoming area, where no local lies.
"""

from __future__ import annotations

from collections.abc import Mapping
from heapq import heapify, heappop, heappush
from typing import Any

from blint.lib.memsafe.driver import _delay_slot_of, _reverse_post_order
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from blint.lib.memsafe.state import Pointer, RegionKind
from blint.lib.memsafe.transfer import argument_layout

_READS = (MemoryDirection.READ, MemoryDirection.READ_WRITE)
_WRITES = (MemoryDirection.WRITE, MemoryDirection.READ_WRITE)
_CALLS = (InstructionKind.CALL, InstructionKind.INDIRECT_CALL)

# One store into the outgoing area: its frame offset, its width, and
# whether a push made it.
_Store = tuple[int, int, bool]


def argument_count(provider: Any, name: str | None, library: str = "") -> tuple[int | None, bool]:
    """How many parameters an import's prototype has, and whether more may follow.

    ``(None, True)`` is the answer where nothing knows the prototype.
    """
    lookup = getattr(provider, "argument_count", None)
    if lookup is None or not name:
        return None, True
    return lookup(name, library)


def argument_places(
    layout: list,
    count: int | None,
    open_ended: bool,
    *,
    tail: bool,
    stores: frozenset[int] | None,
    sp: int | None,
    summarised: int = 0,
) -> list:
    """The layout of one call with the places that hold no argument emptied.

    ``stores`` holds the frame offsets a store fills for this call, None
    where they were not worked out, and ``sp`` the stack pointer at the
    call. ``summarised`` is the number of positions the callee's own
    summary accounts for.
    """
    known = max(count or 0, summarised)
    places = list(layout)
    filled = True
    for position, slot in enumerate(places):
        if position < known or slot is None:
            continue
        if count is not None and not open_ended:
            places[position] = None
            continue
        if slot[0] != "stack" or tail or stores is None or sp is None:
            continue
        filled = filled and sp + int(slot[1]) in stores
        if not filled:
            places[position] = None
    return places


class OutgoingStores:
    """The outgoing stack slots one function's stores fill, per call."""

    def __init__(self, fx: Any, frame: Any = None) -> None:
        self._fx = fx
        self._frame = frame
        self._sp = fx.ctx.convention.stack_pointer
        self._word = fx.ctx.ptr_width // 8
        self._pending: dict[int, int] = {}
        self._order: list[_Store] = []
        self._masks: dict[tuple[int, bool], int] = {}
        # The work done, one step per instruction walked and per event
        # carried over, for the budget of the function that asked first.
        self.steps = len(fx.instructions)
        # A convention without argument registers (Go's ABI0) returns
        # results in the outgoing area too, so a read there says nothing.
        self._reads_mark_locals = bool(fx.ctx.convention.integer_argument_registers) or fx.ctx.arch == "i386"
        self._first_local = self._frame_locals()
        self._run()

    def filled(self, address: int) -> frozenset[int]:
        """The frame offsets that hold an outgoing argument at one call."""
        limit = self._first_local
        return frozenset(
            offset + step
            for offset, width, _pushed in self._stores_at(address)
            for step in range(0, max(width, 1), 4)
            if offset + step < limit
        )

    def _stores_at(self, address: int) -> list[_Store]:
        pending = self._pending.get(address, 0)
        return [store for number, store in enumerate(self._order) if pending >> number & 1]

    def _frame_locals(self) -> int:
        """The lowest frame offset the layout itself gives to a local or a saved register."""
        frame = self._frame
        if frame is None:
            return 0
        offsets = [slot.offset for slot in frame.saved_slots]
        offsets += [offset for offset, _size, _name, _line in frame.dwarf_locals]
        offsets += frame.dwarf_unsized
        return min([offset for offset in offsets if offset < 0], default=0)

    def _local_at(self, offset: int | None) -> None:
        if offset is not None and offset < self._first_local:
            self._first_local = offset

    def _run(self) -> None:
        """Carry the stores along the blocks until nothing changes.

        A set of stores is a number with one bit per store, and the blocks
        run in reverse post-order, so a function without loops takes one
        visit per block and a loop a few more.
        """
        fx = self._fx
        transfers = {block: self._walk(block) for block in fx.entry_states}
        self._order = sorted({event[1] for events in transfers.values() for event in events if event[0] == "store"})
        bits = {store: 1 << number for number, store in enumerate(self._order)}
        steps = {block: self._compiled(events, bits) for block, events in transfers.items()}
        order, _heads = _reverse_post_order(list(fx.blocks), dict(fx.successors))
        exits: dict[int, int] = {}
        entries: dict[int, int] = {}
        work = [(order.get(block, len(order)), block) for block in transfers]
        heapify(work)
        waiting = set(transfers)
        while work:
            _number, block = heappop(work)
            waiting.discard(block)
            self.steps += len(steps[block]) + 1
            entry = 0
            for pred in fx.predecessors.get(block, ()):
                entry |= exits.get(pred, 0)
            if entries.get(block) == entry:
                continue
            entries[block] = entry
            leaving = self._apply(steps[block], entry)
            if exits.get(block) == leaving:
                continue
            exits[block] = leaving
            for dst, _kind in fx.successors.get(block, ()):
                if dst in transfers and dst not in waiting:
                    waiting.add(dst)
                    heappush(work, (order.get(dst, len(order)), dst))

    def _compiled(self, events: list[tuple], bits: dict[_Store, int]) -> list[tuple[int | None, int, int]]:
        """One block's events as ``(call address or None, stores that stay, stores added)``."""
        steps: list[tuple[int | None, int, int]] = []
        for event in events:
            if event[0] == "store":
                if steps and steps[-1][0] is None:
                    steps[-1] = (None, steps[-1][1], steps[-1][2] | bits[event[1]])
                else:
                    steps.append((None, -1, bits[event[1]]))
            elif event[0] == "release":
                # The stack pointer moved up past these slots.
                steps.append((None, self._from(event[1], pushed=False), 0))
            else:
                _kind, address, sp, count = event
                # A push made for an outer call outlives a call whose own
                # arguments are known and lie below it.
                end = None if sp is None or count is None else sp + count * self._word
                steps.append((address, 0 if end is None else self._from(end, pushed=True), 0))
        return steps

    def _from(self, offset: int, *, pushed: bool) -> int:
        """The stores at ``offset`` or above, as bits."""
        key = (offset, pushed)
        if key not in self._masks:
            self._masks[key] = sum(
                1 << number for number, store in enumerate(self._order) if store[0] >= offset and (store[2] or not pushed)
            )
        return self._masks[key]

    def _apply(self, steps: list[tuple[int | None, int, int]], pending: int) -> int:
        """One block's stores and calls over the stores that reach it."""
        for address, kept, added in steps:
            if address is not None:
                self._pending[address] = self._pending.get(address, 0) | pending
            pending = pending & kept | added
        return pending

    def _walk(self, block: int) -> list[tuple]:
        """The stores, stack releases and calls of one block, in order."""
        from blint.lib.memsafe.replay import _step_replay

        fx = self._fx
        ctx = fx.ctx
        state = fx.entry_states[block].copy()
        first, last = fx.blocks[block]
        events: list[tuple] = []
        slot_done = None
        for index in range(first, last + 1):
            ins = fx.instructions[index]
            if ins.kind in _CALLS:
                slot = _delay_slot_of(index, last, fx.instructions)
                if slot is not None:
                    # The callee starts after the delay slot has run.
                    self._stores(state, slot, events)
                    slot_done = slot.address
                self._handed_out(state)
                sp = state.sp_frame_offset.signed_constant()
                registers = len(ctx.convention.integer_argument_registers)
                count, open_ended = argument_count(
                    ctx.summary_provider, ctx.import_names.get(ins.address), ctx.import_libraries.get(ins.address, "")
                )
                events.append(
                    ("call", ins.address, sp, None if count is None or open_ended else max(0, count - registers))
                )
            elif ins.address != slot_done:
                self._stores(state, ins, events)
            before = state.sp_frame_offset.signed_constant()
            _step_replay(state, ins, fx, block, fx.call_names)
            after = state.sp_frame_offset.signed_constant()
            if before is not None and after is not None and after > before:
                events.append(("release", after))
        return events

    def _handed_out(self, state: Any) -> None:
        """Mark the locals whose address an argument register holds at a call."""
        for family in self._fx.ctx.convention.integer_argument_registers:
            self._points_at_local(state.registers.get(family))

    def _points_at_local(self, content: Any) -> None:
        if isinstance(content, Pointer) and content.region.kind is RegionKind.FRAME:
            self._local_at(content.offset.signed_constant())

    def _stores(self, state: Any, ins: Any, events: list[tuple]) -> None:
        """Sort one instruction's memory accesses into arguments and locals."""
        from blint.lib.memsafe.transfer import _resolve_address

        ctx = self._fx.ctx
        sp = state.sp_frame_offset.signed_constant()
        address_registers: set[str] = set()
        wrote = False
        for mem in ins.memory:
            for reg in (mem.base, mem.index, mem.offset_register):
                if reg is not None:
                    address_registers.add(reg.family)
            if mem.direction not in (MemoryDirection.READ, MemoryDirection.WRITE, MemoryDirection.READ_WRITE):
                continue
            try:
                ptr = _resolve_address(state, mem, ctx)
            except Exception:
                continue
            if ptr.region.kind is not RegionKind.FRAME:
                continue
            implicit = mem.base is not None and mem.base.implicit
            writes = mem.direction in _WRITES
            wrote = wrote or writes
            offset = ptr.offset.signed_constant()
            if offset is None:
                # An indexed access starts at the array its constant part names.
                base = state.registers.get(mem.base.family) if mem.base is not None else None
                start = sp if mem.base is not None and mem.base.family == self._sp else None
                if isinstance(base, Pointer) and base.region.kind is RegionKind.FRAME:
                    start = base.offset.signed_constant()
                self._local_at(None if start is None else start + int(mem.displacement or 0))
                continue
            through_sp = mem.base is not None and mem.base.family == self._sp
            if not through_sp and mem.base is not None and sp is not None:
                # The slot may be addressed through a copy of the stack pointer.
                base = state.registers.get(mem.base.family)
                through_sp = (
                    isinstance(base, Pointer)
                    and base.region.kind is RegionKind.FRAME
                    and base.offset.signed_constant() == sp
                )
            if mem.direction in _READS and not implicit and self._reads_mark_locals:
                self._local_at(offset)
            elif writes and through_sp:
                events.append(("store", (offset, int(mem.width or self._word), implicit)))
            elif writes:
                self._local_at(offset)
        if wrote:
            for reg in ins.regs_read:
                if reg.family not in address_registers and reg.family != self._sp:
                    self._points_at_local(state.registers.get(reg.family))


def outgoing_stores(ctx: Any, analysis: Any, frame: Any = None) -> OutgoingStores | None:
    """The outgoing stores of one analysed function, worked out once."""
    fx = analysis.fixed_point if analysis is not None else None
    if fx is None:
        return None
    cached = getattr(fx, "_outgoing_stores", None)
    if cached is None:
        cached = OutgoingStores(fx, frame if frame is not None else fx.ctx.frame)
        object.__setattr__(fx, "_outgoing_stores", cached)
        budget = getattr(ctx, "budget", None)
        if budget is not None:
            budget.charge(cached.steps)
    return cached


def call_places(
    ctx: Any,
    analysis: Any,
    observation: Any,
    import_name: str | None,
    library: str,
    summaries: Mapping[int, Any],
    callee_name: str | None = None,
) -> list:
    """Where each argument of one observed call sits, None for a position without one."""
    fx = analysis.fixed_point
    transfer_ctx = fx.ctx
    provider = transfer_ctx.summary_provider if ctx.summary_provider is None else ctx.summary_provider
    ins = fx.instructions[fx.index_of[observation.address]]
    tail = ins.kind not in _CALLS
    widths = None
    lookup = getattr(provider, "argument_widths", None)
    if lookup is not None and import_name:
        widths = lookup(import_name, library)
    layout = argument_layout(transfer_ctx, widths, tail=tail, callee_name=callee_name or import_name)
    count, open_ended = argument_count(provider, import_name, library)
    named = _summary_positions(summaries.get(ctx.bound_calls.get(observation.address)))
    stores = None
    if not tail and open_ended and any(slot is not None and slot[0] == "stack" for slot in layout):
        outgoing = outgoing_stores(ctx, analysis)
        stores = outgoing.filled(observation.address) if outgoing is not None else None
    return argument_places(
        layout,
        count,
        open_ended,
        tail=tail,
        stores=stores,
        sp=observation.state.sp_frame_offset.signed_constant(),
        summarised=named,
    )


def _summary_positions(summary: Any) -> int:
    """How many argument positions a local callee's summary accounts for."""
    if summary is None:
        return 0
    positions = {
        *summary.writes,
        *summary.frees,
        *summary.may_frees,
        *summary.input_writes,
        *summary.input_deref,
        *summary.terminates,
        *summary.terminates_when,
        *summary.string_reads,
        *summary.reads_params,
    }
    if summary.format is not None:
        positions.add(summary.format.argument)
        if summary.format.va_list_argument is not None:
            positions.add(summary.format.va_list_argument)
    if summary.returns.argument_position is not None:
        positions.add(summary.returns.argument_position)
    return max(positions, default=-1) + 1


__all__ = ["OutgoingStores", "argument_count", "argument_places", "call_places", "outgoing_stores"]
