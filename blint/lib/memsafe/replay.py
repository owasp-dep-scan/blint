"""Replay of the states a settled fixed point holds.

The fixed point keeps one joined state per block entry and one exit
state per edge. The replay entry points walk those settled states
forward again for the detectors, without running the worklist a
second time and without changing its results:

- :func:`state_before` and :func:`state_after` replay one block from
  its settled entry state to one instruction, which is the state the
  detectors read at any program point and, at every call, the state
  the settled observation holds.
- :func:`replay_path` walks one path from the function's entry with
  its branch decisions applied and narrows the compared operands on
  each edge it takes, which is the path-sensitive view the joined
  states cannot give.
- :func:`replay_paths` walks paths in a fixed order until a path
  budget stops it, and names every path or loop it did not finish, so
  that "not assessed" and "checked, clean" stay distinguishable.

A path replay never joins states: it walks one line of execution. A
loop it re-enters therefore widens per loop-carried value, on that
value's own change count at the loop head, instead of per block visit
like the fixed point: a value that holds steady across iterations
stays exact, and only one that keeps changing is pushed to its limit.
Its own budgets bound the steps, the loop iterations and the number
of paths, and every budget it hits is named in the result.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field

from blint.lib.memsafe.driver import (
    FixedPoint,
    _delay_slot_of,
    _narrow_for_branch,
    _resolve_call_name,
    decide_branch,
    is_guarded,
    leaves_through_jump,
    step_call,
)
from blint.lib.memsafe.isa.model import Instruction, InstructionKind
from blint.lib.memsafe.state import AbstractState, StateValue, widen_values
from blint.lib.memsafe.transfer import (
    i386_pic_thunk_register,
    step,
    step_call_next,
)

# A loop-carried value widens on its own change count at a loop head,
# after this many changes, the same threshold the fixed point applies
# per block visit.
PATH_WIDEN_AFTER = 3
# A path replay's own budgets, independent of the fixed point's.
PATH_MAX_STEPS = 5_000
PATH_MAX_LOOP_ITERATIONS = 64
PATH_MAX_PATHS = 16

_MISSING = object()

# The kinds a cell key names: a register family, the low-bit view of
# one, a frame, data or heap slot keyed as its state keys it, and the
# stack pointer's frame offset.
CellKey = tuple


def _iter_cells(state: AbstractState):
    """Every cell of a state, under one namespaced key."""
    for family, value in state.registers.items():
        yield ("reg", family), value
    for family, value in state.low_views.items():
        yield ("low", family), value
    for key, value in state.frame_slots.items():
        yield ("frame", key[0], key[1]), value
    for key, value in state.data_slots.items():
        yield ("data", key[0], key[1]), value
    for key, value in state.heap_slots.items():
        yield ("heap", key[0], key[1], key[2]), value
    yield ("sp",), state.sp_frame_offset


def _set_cell(state: AbstractState, key: CellKey, value: StateValue) -> None:
    """Write one cell back under its namespaced key."""
    kind = key[0]
    if kind == "reg":
        state.registers[key[1]] = value
    elif kind == "low":
        state.low_views[key[1]] = value
    elif kind == "frame":
        state.frame_slots[(key[1], key[2])] = value
    elif kind == "data":
        state.data_slots[(key[1], key[2])] = value
    elif kind == "heap":
        state.heap_slots[(key[1], key[2], key[3])] = value
    elif kind == "sp":
        state.sp_frame_offset = value


class _LoopHistory:
    """What one path's loop heads hold, per loop-carried cell.

    ``last`` keeps, per loop head, the last value of each cell the
    path carried through it, and ``changes`` counts how often each
    cell changed from one iteration to the next. A cell whose count
    passes :data:`PATH_WIDEN_AFTER` widens against its last value,
    which pushes a bound that keeps growing to its limit and leaves a
    steady value exact.
    """

    def __init__(self) -> None:
        self.last: dict[int, dict[CellKey, StateValue]] = {}
        self.changes: dict[int, dict[CellKey, int]] = {}

    def enter(self, head: int, state: AbstractState) -> None:
        """Widen a re-entered loop head's cells, then record them."""
        last = self.last.get(head)
        if last is not None:
            for key, value in _iter_cells(state):
                previous = last.get(key, _MISSING)
                if previous is _MISSING or previous == value:
                    continue
                count = self.changes.setdefault(head, {}).get(key, 0) + 1
                self.changes[head][key] = count
                if count > PATH_WIDEN_AFTER:
                    _set_cell(state, key, widen_values(previous, value, state.ptr_width))
        self.last[head] = {key: value for key, value in _iter_cells(state)}

    def copy(self) -> _LoopHistory:
        clone = _LoopHistory()
        clone.last = {head: dict(cells) for head, cells in self.last.items()}
        clone.changes = {head: dict(counts) for head, counts in self.changes.items()}
        return clone


@dataclass(frozen=True)
class Decision:
    """The way one path left one branch.

    ``taken`` is True for a conditional branch's taken edge and False
    for its fall-through. At a jump through a table, ``target`` is the
    address of the block the path went on to and ``taken`` is None.
    """

    address: int
    taken: bool | None = None
    target: int | None = None


@dataclass
class PathReplay:
    """One walked path: the state before each instruction, and what it hit.

    ``steps`` holds, in walk order, the address of every instruction
    the path ran and the state before it, so an instruction inside a
    loop appears once per iteration. ``decisions`` is the way the path
    left every branch it met, in walk order: handing the sequence back
    to :func:`replay_path` walks the same path again. ``complete`` is
    True only when the path reached a return, a no-return call or a
    tail call out of the function; otherwise ``dropped`` names the
    branch, loop, budget or missing edge that stopped it. The states
    are shared with the enumeration that produced them; read them
    through :meth:`state_at` or :meth:`states_at`, which copy.
    """

    steps: list[tuple[int, AbstractState]] = field(default_factory=list)
    decisions: list[Decision] = field(default_factory=list)
    complete: bool = False
    end_reason: str | None = None
    dropped: list[str] = field(default_factory=list)

    def states_at(self, address: int) -> list[AbstractState]:
        """Copies of the state before one instruction, one per visit."""
        return [state.copy() for at, state in self.steps if at == address]

    def state_at(self, address: int) -> AbstractState | None:
        """A copy of the state before the path's last visit to one instruction."""
        for at, state in reversed(self.steps):
            if at == address:
                return state.copy()
        return None


@dataclass
class PathEnumeration:
    """The paths a bounded enumeration walked, and what it left.

    ``paths`` holds every path the enumeration finished, complete or
    not; a path a budget or a missing edge stopped carries its own
    ``dropped`` reason. ``dropped`` names what the enumeration as a
    whole left unexplored when its budgets ran out: the forks it never
    started, by the branch they forked at. ``exhausted`` is True only
    when every path was walked to an exit, so a caller can tell
    "checked, clean" from "not assessed".
    """

    paths: list[PathReplay] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)

    @property
    def exhausted(self) -> bool:
        return not self.dropped and all(path.complete for path in self.paths)


# The event one replayed instruction is. "step" runs its transfer, the
# others end the block or the path the way the driver's own walk does.
_STEP = "step"
_CALL_NEXT = "call-next"
_CALL = "call"
_NO_RETURN = "no-return"
_TAIL_CALL = "tail-call"
_RETURN = "return"


def _step_replay(
    state: AbstractState,
    ins: Instruction,
    fx: FixedPoint,
    block: int,
    call_names: Mapping[int, str] | None,
) -> str:
    """One instruction's effect on a replayed state, as the driver steps it.

    Returns the event: an ordinary step, the ``call next`` form that
    only pushes its return address, a call that comes back, a
    no-return call, a tail call out of the function, or a return. The
    three path-ending events leave the state untouched, because the
    driver applies no effect past them and nothing reads it.

    The step runs with the context's entry-block mark set for
    ``block``, as the driver's walk does, so a store of an argument
    register at the end of the entry block records its spill slot
    whichever caller steps it.
    """
    ctx = fx.ctx
    saved_entry_block = ctx.in_entry_block
    ctx.in_entry_block = block == 0
    try:
        return _step_replay_in_block(state, ins, fx, block, call_names)
    finally:
        ctx.in_entry_block = saved_entry_block


def _step_replay_in_block(
    state: AbstractState,
    ins: Instruction,
    fx: FixedPoint,
    block: int,
    call_names: Mapping[int, str] | None,
) -> str:
    if ins.kind is InstructionKind.CALL and ins.target is not None and (
        ins.target == ins.address + ins.size
        or i386_pic_thunk_register(ins, fx.ctx) is not None
    ):
        step_call_next(state, ins, fx.ctx)
        return _CALL_NEXT
    tail_call = (
        ins.kind is InstructionKind.JUMP
        and ins.target is not None
        and ins.target not in fx.index_of
    ) or leaves_through_jump(ins, fx.successors.get(block, ()))
    if tail_call and not (ins.kind is InstructionKind.INDIRECT_JUMP and is_guarded(ins)):
        return _TAIL_CALL
    if ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
        names = call_names if call_names is not None else fx.call_names
        if step_call(state, ins, fx.ctx, _resolve_call_name(ins, names, fx.ctx.arch)):
            return _CALL
        return _NO_RETURN
    step(state, ins, fx.ctx)
    return _RETURN if ins.kind is InstructionKind.RETURN else _STEP


def _replay_range(
    fx: FixedPoint,
    block: int,
    stop: int,
    call_names: Mapping[int, str] | None,
) -> tuple[AbstractState, bool]:
    """One block replayed from its settled entry state to ``stop``.

    ``stop`` is the exclusive instruction index. The second result is
    False when a path-ending event fires before ``stop``: the rest of
    the range is unreachable, and the state returned is the one at
    that event, which no reader follows.
    """
    first, _last = fx.blocks[block]
    state = fx.entry_states[block].copy()
    ctx = fx.ctx
    saved_entry_block = ctx.in_entry_block
    ctx.in_entry_block = block == 0
    try:
        for index in range(first, stop):
            event = _step_replay(state, fx.instructions[index], fx, block, call_names)
            if event in (_NO_RETURN, _TAIL_CALL, _RETURN):
                return state, False
    finally:
        ctx.in_entry_block = saved_entry_block
    return state, True


def state_before(
    fx: FixedPoint,
    address: int,
    call_names: Mapping[int, str] | None = None,
) -> AbstractState | None:
    """The state before one instruction, replayed from the settled entry state.

    None when the instruction belongs to no block, to a block the
    fixed point never settled, or to a point no path reaches because
    the block's walk ends before it, after a no-return call or a
    return.
    """
    block = fx.block_of(address)
    if block is None or block not in fx.entry_states:
        return None
    stop = fx.index_of[address]
    if stop > fx.blocks[block][1]:
        return None
    state, reached = _replay_range(fx, block, stop, call_names)
    return state if reached else None


def state_after(
    fx: FixedPoint,
    address: int,
    call_names: Mapping[int, str] | None = None,
) -> AbstractState | None:
    """The state after one instruction, replayed the same way.

    At a conditional branch this is the state its flags stand for,
    before either edge narrows; the per-edge states are the fixed
    point's own edge exits. None after a no-return call or a tail
    call, because no state of this function flows past them, and
    under the same conditions as :func:`state_before`.
    """
    block = fx.block_of(address)
    if block is None or block not in fx.entry_states:
        return None
    index = fx.index_of[address]
    if index > fx.blocks[block][1]:
        return None
    state, reached = _replay_range(fx, block, index, call_names)
    if not reached:
        return None
    event = _step_replay(state, fx.instructions[index], fx, block, call_names)
    if event in (_NO_RETURN, _TAIL_CALL):
        return None
    return state


# How many instructions back from the furthest one read a BlockReplay keeps.
REPLAY_WINDOW = 128


class BlockReplay:
    """The states inside one settled block, for a reader that asks at many instructions.

    :meth:`before` and :meth:`after` answer as :func:`state_before` and
    :func:`state_after` do, which replay the block from its start for
    every question. This keeps the states of the last
    :data:`REPLAY_WINDOW` instructions it stepped, so a walk backwards
    over a block steps each instruction once, and a later question
    further on continues from where the replay stands. It reads the
    fixed point as it is, so it is only for readers that run after the
    fixed point is final.
    """

    def __init__(self, fx: FixedPoint, block: int) -> None:
        self.fx = fx
        self.block = block
        self._restart()

    def _restart(self) -> None:
        self._low = self.fx.blocks[self.block][0]
        # The states before the instructions from ``_low`` on; None is
        # the point past an event that ends the block's walk.
        self._states: list[AbstractState | None] = []
        entry = self.fx.entry_states.get(self.block)
        self._states.append(entry.copy() if entry is not None else None)

    def _state_at(self, index: int) -> AbstractState | None:
        """The kept state before the instruction at ``index``, stepping up to it."""
        if index < self._low:
            self._restart()
        while self._low + len(self._states) <= index:
            state = self._states[-1]
            if state is None:
                return None
            position = self._low + len(self._states) - 1
            state = state.copy()
            event = _step_replay(state, self.fx.instructions[position], self.fx, self.block, None)
            ended = event in (_NO_RETURN, _TAIL_CALL, _RETURN)
            self._states.append(None if ended else state)
            if len(self._states) >= 2 * REPLAY_WINDOW:
                del self._states[:REPLAY_WINDOW]
                self._low += REPLAY_WINDOW
        return self._states[index - self._low]

    def before(self, index: int) -> AbstractState | None:
        """A copy of the state before the instruction at ``index``."""
        state = self._state_at(index)
        return state.copy() if state is not None else None

    def after(self, index: int) -> AbstractState | None:
        """The state after the instruction at ``index``."""
        state = self.before(index)
        if state is None:
            return None
        event = _step_replay(state, self.fx.instructions[index], self.fx, self.block, None)
        return None if event in (_NO_RETURN, _TAIL_CALL) else state


def taken_edge_state(
    fx: FixedPoint,
    address: int,
    call_names: Mapping[int, str] | None = None,
) -> AbstractState | None:
    """The state on a conditional branch's taken edge, replayed.

    The driver observes a conditional tail call on the taken edge
    alone, so this is the replay reading that matches such an
    observation. None when the address is no conditional branch of a
    settled block, or under the same conditions as
    :func:`state_before`.
    """
    block = fx.block_of(address)
    if block is None or block not in fx.entry_states:
        return None
    index = fx.index_of[address]
    if index > fx.blocks[block][1]:
        return None
    ins = fx.instructions[index]
    if ins.kind is not InstructionKind.COND_BRANCH:
        return None
    state, reached = _replay_range(fx, block, index, call_names)
    if not reached:
        return None
    _step_replay(state, ins, fx, block, call_names)
    taken, _fall = _narrow_for_branch(state, ins, fx.ctx)
    slot = _delay_slot_of(index, fx.blocks[block][1], fx.instructions)
    if slot is not None:
        # The slot runs on both edges before the branch takes effect,
        # as the driver's walk applies it.
        step(taken, slot, fx.ctx)
    return taken


def _block_outcome(
    fx: FixedPoint,
    walk: _Walk,
    call_names: Mapping[int, str] | None,
) -> tuple[str, object]:
    """Walk one block along a replay path.

    Returns ``("next", successor)`` when the block continues into one
    successor, ``("branch", (ins, taken, fall))`` when it ends at a
    conditional branch, ``("table", ins)`` when it ends at a jump
    through a table, ``("end", reason)`` when the path leaves the
    function, and ``("stop", message)`` when the walk cannot go on.
    """
    block = walk.block
    first, last = fx.blocks[block]
    ins = fx.instructions[first]
    for index in range(first, last + 1):
        ins = fx.instructions[index]
        if walk.budget.steps_left <= 0:
            return "stop", f"step budget reached before {ins.address:#x}"
        walk.budget.steps_left -= 1
        walk.path.steps.append((ins.address, walk.state.copy()))
        event = _step_replay(walk.state, ins, fx, block, call_names)
        if event == _TAIL_CALL:
            unresolved = _unresolved_jump(fx, ins, call_names)
            if unresolved is not None:
                return "stop", unresolved
            return "end", "tail call"
        if event == _NO_RETURN:
            return "end", "no-return call"
        if event == _RETURN:
            return "end", "return"
        if ins.kind is InstructionKind.COND_BRANCH:
            taken, fall = _narrow_for_branch(walk.state, ins, fx.ctx)
            slot = _delay_slot_of(index, last, fx.instructions)
            if slot is not None:
                # The slot instruction runs on both edges before the
                # branch takes effect, as the driver's walk applies it.
                step(taken, slot, fx.ctx)
                step(fall, slot, fx.ctx)
            return "branch", (ins, taken, fall)
    successors = fx.successors.get(block, ())
    if len(successors) == 1:
        return "next", successors[0][0]
    if not successors and ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
        # The CFG ends a block at a call it knows never returns, a local
        # one too, and gives it no fall-through edge; the driver's walk
        # ends there the same way.
        return "end", "no-return call"
    if not successors and ins.kind is InstructionKind.TRAP:
        # A trap (brk, ud2, int3) ends the process on this path: the
        # arm64e epilogue's pointer-authentication check branches over
        # `brk #0xc471` when the return address authenticates, and the
        # path through the brk goes nowhere. The function summaries read
        # such a block the same way (it does not fall off the function).
        return "end", "trap"
    if not successors:
        return "stop", (
            f"block at {fx.instructions[first].address:#x} ends at {ins.address:#x} with no successor,"
            " no return and no no-return call"
        )
    return "table", ins


def _unresolved_jump(fx: FixedPoint, ins: Instruction, call_names: Mapping[int, str] | None) -> str | None:
    """Why a jump the driver ends a path at may not leave the function.

    A jump to a named function, or through a slot the binary names, is
    a tail call. An indirect jump with no resolved table and no named
    slot may land on a block of this function, and a direct jump into
    the function's own range that lands on no instruction start is no
    exit either: the path is not finished there.
    """
    names = call_names if call_names is not None else fx.call_names
    if _resolve_call_name(ins, names, fx.ctx.arch) is not None:
        return None
    if fx.ctx.import_names.get(ins.address):
        # The register the jump goes through carries a named import slot
        # (``mov rax, rbx; jmp rax`` after ``mov rbx, [IAT]``): a tail call.
        return None
    if ins.kind is InstructionKind.INDIRECT_JUMP:
        return f"indirect jump at {ins.address:#x} has no resolved targets"
    if ins.target is not None and _inside_listing(fx, ins.target):
        return f"jump at {ins.address:#x} lands inside the function at {ins.target:#x}, on no instruction"
    return None


def _inside_listing(fx: FixedPoint, address: int) -> bool:
    """Whether an address falls inside one of the function's contiguous runs."""
    start = fx.instructions[0].address
    end = start
    for ins in fx.instructions:
        if ins.address != end:
            if start <= address < end:
                return True
            start = ins.address
        end = ins.address + ins.size
    return start <= address < end


@dataclass
class _Budget:
    """What one walk, or one whole enumeration, may still spend."""

    steps_left: int
    max_loop_iterations: int


@dataclass
class _Walk:
    """One path under construction."""

    block: int
    state: AbstractState
    path: PathReplay
    loop: _LoopHistory
    visits: dict[int, int]
    budget: _Budget
    forked_at: int | None = None

    def fork(self, block: int, state: AbstractState, decision: Decision) -> _Walk:
        return _Walk(
            block=block,
            state=state.copy(),
            path=PathReplay(steps=list(self.path.steps), decisions=[*self.path.decisions, decision]),
            loop=self.loop.copy(),
            visits=dict(self.visits),
            budget=self.budget,
            forked_at=decision.address,
        )


def _enter(fx: FixedPoint, walk: _Walk, call_names: Mapping[int, str] | None) -> tuple[str, object]:
    """Enter the walk's block and walk it, widening at a re-entered loop head."""
    block = walk.block
    # The entry block is the one whose stores record spill slots, the
    # same rule the fixed point's own walk applies per block.
    fx.ctx.in_entry_block = block == 0
    walk.visits[block] = walk.visits.get(block, 0) + 1
    if block in fx.loop_heads and walk.visits[block] > 1:
        limit = walk.budget.max_loop_iterations
        if walk.visits[block] > limit:
            start = fx.instructions[fx.blocks[block][0]].address
            return "stop", (
                f"loop at {start:#x} stopped after {walk.visits[block] - 1} iterations (loop budget of {limit})"
            )
        walk.loop.enter(block, walk.state)
    return _block_outcome(fx, walk, call_names)


def _branch_edges(fx: FixedPoint, walk: _Walk, ins: Instruction, taken_state, fall_state):
    """The two edges of a conditional branch: (taken, state, successor or None)."""
    successors = {kind: target for target, kind in fx.successors.get(walk.block, ())}
    return (
        (True, taken_state, successors.get("conditional")),
        (False, fall_state, successors.get("fallthrough")),
    )


def _leaves_function(fx: FixedPoint, ins: Instruction) -> bool:
    """Whether a branch's taken edge goes to an address outside the listing."""
    return ins.target is not None and ins.target not in fx.index_of


def _table_edges(fx: FixedPoint, walk: _Walk) -> list[tuple[int, int]]:
    """A table jump's successors, as (target address, block), in address order."""
    edges = [
        (fx.instructions[fx.blocks[target][0]].address, target)
        for target, _kind in fx.successors.get(walk.block, ())
    ]
    return sorted(set(edges))


def _finish(walk: _Walk, *, complete: bool, reason: str) -> PathReplay:
    path = walk.path
    if complete:
        path.complete = True
        path.end_reason = reason
    else:
        path.dropped.append(reason)
    return path


@contextmanager
def _with_entry_block_restored(fx: FixedPoint) -> Iterator[None]:
    """Keep the context's entry-block flag as the caller left it."""
    saved = fx.ctx.in_entry_block
    try:
        yield
    finally:
        fx.ctx.in_entry_block = saved


def _start(fx: FixedPoint, budget: _Budget) -> _Walk | None:
    entry = fx.entry_states.get(0)
    if entry is None:
        return None
    return _Walk(block=0, state=entry.copy(), path=PathReplay(), loop=_LoopHistory(), visits={}, budget=budget)


def replay_path(
    fx: FixedPoint,
    decisions: Mapping[int, bool] | Sequence[Decision] | None = None,
    *,
    call_names: Mapping[int, str] | None = None,
    max_steps: int = PATH_MAX_STEPS,
    max_loop_iterations: int = PATH_MAX_LOOP_ITERATIONS,
) -> PathReplay:
    """Walk one path from the entry with its branch decisions applied.

    ``decisions`` is either a mapping from a conditional branch's
    address to True for its taken edge and False for its fall-through,
    applied at every encounter, or the sequence a :class:`PathReplay`
    recorded, applied in order, which walks that path again. A branch
    with no given decision follows the direction its compared values
    decide; one the values do not decide stops the path, and the
    result names it. A given direction the values rule out stops the
    path too, because no execution takes it. Each decision narrows the
    compared operands on the edge it chooses.
    """
    by_address: Mapping[int, bool] = {}
    trail: list[Decision] = []
    if isinstance(decisions, Mapping):
        by_address = decisions
    elif decisions is not None:
        trail = list(decisions)
    budget = _Budget(steps_left=max_steps, max_loop_iterations=max_loop_iterations)
    walk = _start(fx, budget)
    if walk is None:
        return PathReplay(dropped=["the entry block has no settled state"])
    names = call_names if call_names is not None else fx.call_names
    with _with_entry_block_restored(fx):
        while True:
            outcome, payload = _enter(fx, walk, names)
            if outcome == "stop":
                return _finish(walk, complete=False, reason=str(payload))
            if outcome == "end":
                if trail:
                    return _finish(
                        walk, complete=False, reason=f"the path ended with {len(trail)} given decision(s) not used"
                    )
                return _finish(walk, complete=True, reason=str(payload))
            if outcome == "next":
                walk.block = int(payload)
                continue
            given = trail.pop(0) if trail else None
            at = payload[0].address if outcome == "branch" else payload.address
            if given is not None and (
                given.address != at or (outcome == "branch") != (given.taken is not None)
            ):
                return _finish(
                    walk, complete=False, reason=f"the given decision for {given.address:#x} does not match the path at {at:#x}"
                )
            if outcome == "table":
                ins = payload
                targets = dict(_table_edges(fx, walk))
                if given is None or given.target not in targets:
                    return _finish(
                        walk, complete=False, reason=f"jump table at {ins.address:#x} has no decision"
                    )
                walk.path.decisions.append(given)
                walk.block = targets[given.target]
                continue
            ins, taken_state, fall_state = payload
            decided = decide_branch(walk.state, ins, fx.ctx)
            if given is not None:
                taken = given.taken
            elif ins.address in by_address:
                taken = bool(by_address[ins.address])
            else:
                taken = decided
            if taken is None:
                return _finish(
                    walk,
                    complete=False,
                    reason=f"branch at {ins.address:#x} has no decision and the state does not decide it",
                )
            if decided is not None and decided != taken:
                return _finish(
                    walk,
                    complete=False,
                    reason=f"branch at {ins.address:#x}: the given direction is infeasible, the values decide the other",
                )
            walk.path.decisions.append(Decision(address=ins.address, taken=taken))
            outcome_edge = _follow_edge(fx, walk, ins, taken, taken_state, fall_state)
            if outcome_edge is not None:
                if outcome_edge.complete and trail:
                    outcome_edge.complete = False
                    outcome_edge.end_reason = None
                    outcome_edge.dropped.append(f"the path ended with {len(trail)} given decision(s) not used")
                return outcome_edge


def _follow_edge(fx, walk: _Walk, ins: Instruction, taken: bool, taken_state, fall_state) -> PathReplay | None:
    """Move a walk along one edge of a conditional branch, or finish it."""
    for edge_taken, edge_state, successor in _branch_edges(fx, walk, ins, taken_state, fall_state):
        if edge_taken != taken:
            continue
        if successor is not None:
            walk.state = edge_state.copy()
            walk.block = successor
            return None
        if edge_taken and _leaves_function(fx, ins) and not _inside_listing(fx, ins.target):
            # The taken edge of a conditional tail jump leaves the
            # function, and the callee returns to this one's caller.
            return _finish(walk, complete=True, reason="tail call")
        kind = "taken edge" if edge_taken else "fall-through"
        return _finish(walk, complete=False, reason=f"branch at {ins.address:#x}: the {kind} has no block to go to")
    return None


def replay_paths(
    fx: FixedPoint,
    *,
    call_names: Mapping[int, str] | None = None,
    max_paths: int = PATH_MAX_PATHS,
    max_steps: int = PATH_MAX_STEPS * PATH_MAX_PATHS,
    max_loop_iterations: int = PATH_MAX_LOOP_ITERATIONS,
) -> PathEnumeration:
    """Walk the paths from the entry in a fixed order, under shared budgets.

    At a branch the values decide, the path follows that edge; at one
    they do not, it forks, the taken edge first, and a jump through a
    table forks once per target in address order. ``max_paths`` bounds
    the paths finished, complete or stopped, and ``max_steps`` the
    instructions stepped over the whole enumeration, so a loop that
    forks on every iteration cannot grow the work past either. Each
    stopped path names its own reason, and once a budget runs out the
    forks never started are named by the branch they forked at.
    """
    enumeration = PathEnumeration()
    budget = _Budget(steps_left=max_steps, max_loop_iterations=max_loop_iterations)
    first = _start(fx, budget)
    if first is None:
        enumeration.dropped.append("the entry block has no settled state")
        return enumeration
    names = call_names if call_names is not None else fx.call_names
    stack: list[_Walk] = [first]
    with _with_entry_block_restored(fx):
        while stack and len(enumeration.paths) < max_paths and budget.steps_left > 0:
            walk = stack.pop()
            finished = _walk_forking(fx, walk, stack, enumeration, names)
            if finished is not None:
                enumeration.paths.append(finished)
    if stack:
        remaining: dict[int, int] = {}
        reason = "path budget" if len(enumeration.paths) >= max_paths else "step budget"
        for walk in stack:
            if walk.forked_at is None:
                enumeration.dropped.append(f"no path walked from the entry ({reason})")
                continue
            remaining[walk.forked_at] = remaining.get(walk.forked_at, 0) + 1
        for address in sorted(remaining):
            enumeration.dropped.append(
                f"branch at {address:#x}: {remaining[address]} edge(s) not walked ({reason})"
            )
    return enumeration


def _walk_forking(
    fx: FixedPoint,
    walk: _Walk,
    stack: list[_Walk],
    enumeration: PathEnumeration,
    names: Mapping[int, str] | None,
) -> PathReplay | None:
    """Walk one path until it ends, stops or forks; a fork goes on the stack."""
    while True:
        outcome, payload = _enter(fx, walk, names)
        if outcome == "stop":
            return _finish(walk, complete=False, reason=str(payload))
        if outcome == "end":
            return _finish(walk, complete=True, reason=str(payload))
        if outcome == "next":
            walk.block = int(payload)
            continue
        if outcome == "table":
            edges = _table_edges(fx, walk)
            # Pushed in reverse, so the lowest target is walked first.
            for target_address, block in reversed(edges):
                stack.append(walk.fork(block, walk.state, Decision(address=payload.address, target=target_address)))
            return None
        ins, taken_state, fall_state = payload
        decided = decide_branch(walk.state, ins, fx.ctx)
        if decided is not None:
            walk.path.decisions.append(Decision(address=ins.address, taken=decided))
            finished = _follow_edge(fx, walk, ins, decided, taken_state, fall_state)
            if finished is not None:
                return finished
            continue
        # Both edges are possible: each becomes its own walk, pushed so
        # the taken edge is walked first. An edge that ends at once (the
        # taken edge of a conditional tail jump) is a finished path.
        for edge_taken in (False, True):
            fork = walk.fork(walk.block, walk.state, Decision(address=ins.address, taken=edge_taken))
            finished = _follow_edge(fx, fork, ins, edge_taken, taken_state, fall_state)
            if finished is not None:
                enumeration.paths.append(finished)
            else:
                stack.append(fork)
        return None
