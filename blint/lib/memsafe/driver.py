"""The intraprocedural driver of the memory-safety engine.

The driver runs a worklist over the function's CFG in reverse post
order, joins at merge points, and widens at loop heads once a block
has been entered a few times. On the two edges of a conditional branch
it narrows the compared operands from the comparison the flags stand
for, the taken edge first. At a call it records the abstract state
before the call for the detectors, clobbers the caller-saved registers
from the ABI table, marks what each pointer argument reaches as
unknown, and sets the return registers to unknown; at a call the
engine recognises as an allocation it names the return value's heap
region by the call site instead.

This is the minimal driver the first deliverable needs. The fixed
point deliverable replaces it: it will add the callee's call effects
from summaries, replay of the converged state for the detectors, the
full budget machinery, no-return calls ending their paths, and a
determinism check. The pieces it takes over are ``FunctionAnalysis``,
``CallObservation``, ``analyze_cfg`` and the transfer context; the
per-edge state map and the visit-based widening are the parts most
likely to change shape.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field

from blint.lib.memsafe import domain
from blint.lib.memsafe.effects import CallSite, call_effect
from blint.lib.memsafe.frames import FrameLayout
from blint.lib.memsafe.isa.model import Instruction, InstructionKind, MemoryDirection
from blint.lib.memsafe.state import (
    PTR_WIDTH,
    AbstractState,
    CompareFacts,
    Pointer,
)
from blint.lib.memsafe.transfer import (
    COMPARE_ADD,
    COMPARE_AND,
    TransferContext,
    entry_state,
    promote_base,
    step,
    step_conservatively,
    zero_test_facts,
)

# Widening starts after a block has been entered this many times, and
# a block stops being entered after this many more.
WIDEN_AFTER_VISITS = 3
MAX_BLOCK_VISITS = 64
MAX_STEPS = 200_000


@dataclass(frozen=True)
class CallObservation:
    """The abstract state a call sees, recorded for the detectors.

    ``arguments`` is the reading of each integer argument register by
    position, where a value that names a parameter or a constant reads
    as the pointer it would be as a destination: the pristine value of
    parameter 0 reads as parameter 0's object at offset 0. A register
    whose reading is no pointer at all holds the plain value.
    """

    address: int
    call_name: str | None
    call_target: int | None
    state: AbstractState
    arguments: dict[int, object] = field(default_factory=dict)


@dataclass
class FixedPoint:
    """The settled states of one converged analysis, for replay.

    ``entry_states`` maps each block to the state its walk starts
    from, the join of its predecessors' settled edge exits, widened at
    the loop heads. ``edge_states`` maps each block to its successors'
    exit states, the branch narrowing included, exactly as the fixed
    point left them. The maps are the fixed point's own output, and
    the replay entry points read them without running the worklist
    again; a state handed out is a copy, so no reader can move the
    settled result.
    """

    blocks: tuple[tuple[int, int], ...]
    successors: Mapping[int, tuple[tuple[int, str], ...]]
    predecessors: Mapping[int, tuple[int, ...]]
    entry_states: Mapping[int, AbstractState]
    edge_states: Mapping[int, Mapping[int, AbstractState]]
    loop_heads: frozenset[int]
    instructions: list[Instruction]
    index_of: Mapping[int, int]
    # The context the fixed point ran under: replay steps the same
    # transfer functions with the same convention, frame layout and
    # parameter facts, or the states would not reproduce.
    ctx: TransferContext
    # The callee names the fixed point resolved its calls with; replay
    # names the same callees, so an allocation names the same heap
    # object and a summary applies to the same calls.
    call_names: Mapping[int, str] | None = None

    def block_of(self, address: int) -> int | None:
        """The block whose instruction range holds ``address``."""
        index = self.index_of.get(address)
        if index is None:
            return None
        return next(
            (number for number, (first, last) in enumerate(self.blocks) if first <= index <= last),
            None,
        )

    def block_entry_state(self, block: int) -> AbstractState | None:
        """A copy of the state one block's walk starts from."""
        state = self.entry_states.get(block)
        return state.copy() if state is not None else None

    def edge_exit_state(self, src: int, dst: int) -> AbstractState | None:
        """A copy of the settled exit state on the edge ``src`` to ``dst``."""
        state = self.edge_states.get(src, {}).get(dst)
        return state.copy() if state is not None else None


@dataclass
class FunctionAnalysis:
    """The driver's output for one function.

    ``converged`` is False whenever ``reason`` names why: an unknown
    architecture, no instructions, a decode failure, or a budget. A
    function that hit a budget keeps no observations, so nothing
    downstream can mistake a partial state for a settled one.
    """

    arch: str
    convention: str
    observations: list[CallObservation] = field(default_factory=list)
    unmodelled: Counter[str] = field(default_factory=Counter)
    converged: bool = True
    visits: int = 0
    steps: int = 0
    blocks: int = 0
    reason: str | None = None
    # The budget the walk hit, "block visits" or "instruction steps",
    # when the function was not assessed because of one.
    budget_hit: str | None = None
    # The function's recovered frame layout, for the tests, the debug
    # script and the detectors.
    frame: FrameLayout | None = None
    # The settled states of a converged analysis, for replay. None
    # when the function was not assessed: a budget leaves no states.
    fixed_point: FixedPoint | None = None
    # Bookkeeping of the driver itself: the call sites already
    # recorded, so a block the fixed point walks twice replaces the
    # site's observation instead of adding one, and the instructions
    # already counted as unmodelled.
    counted_addresses: set[int] = field(default_factory=set)

    def observation_at(self, address: int) -> CallObservation | None:
        """The recorded state at one call address, if the driver saw it."""
        found = None
        for observation in self.observations:
            if observation.address == address:
                found = observation
        return found


def _condition_of_branch(ins: Instruction) -> tuple[str, bool] | None:
    """The comparison a conditional branch reads, and its sense.

    The result is ``(operator, signed)`` in the comparison's own
    direction: the taken edge is the one where the operator holds.
    Operators this engine cannot narrow return None.
    """
    mnemonic = ins.mnemonic
    if mnemonic.startswith("j") and len(mnemonic) > 1:
        cc = mnemonic[1:]
        x86 = {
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
        return x86.get(cc)
    condition = ins.extras.condition
    if condition is not None:
        aarch64 = {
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
        return aarch64.get(condition)
    if mnemonic in ("cbz", "cbnz"):
        return ("==" if mnemonic == "cbz" else "!=", False)
    return None


def _facts_usable(facts: CompareFacts | None, state: AbstractState) -> CompareFacts | None:
    """The facts a branch can narrow with, if they still hold.

    The compared values must be the values the locations hold now: an
    instruction that rewrote an operand between the comparison and the
    branch would narrow the wrong thing.
    """
    if facts is None:
        return None
    for loc, value in (
        (facts.left_loc, facts.left),
        (facts.right_loc, facts.right),
    ):
        if loc is None or loc.kind != "reg":
            continue
        if not isinstance(state.registers.get(loc.family), domain.Value):
            return None
        if state.register_reading(loc.family, value.width) != value:
            return None
    return facts


def _narrow_for_branch(
    state: AbstractState,
    ins: Instruction,
    ctx: TransferContext,
) -> tuple[AbstractState, AbstractState]:
    """The states on the taken and the fall-through edge of a branch.

    cbz and cbnz test their register against zero and leave the flags
    alone, so their facts come from the instruction itself and a later
    flag-reading branch still sees the comparison before them.
    """
    taken_state = state.copy()
    fall_state = state.copy()
    if ins.mnemonic in ("cbz", "cbnz"):
        facts = zero_test_facts(state, ins, ctx)
    else:
        facts = _facts_usable(state.flags, state)
    if facts is None:
        return taken_state, fall_state
    if facts.operation == COMPARE_AND and facts.kind == "cmp":
        return taken_state, fall_state
    condition = _condition_of_branch(ins)
    if condition is None:
        return taken_state, fall_state
    op, signed = condition
    if facts.kind == "test":
        if not facts.same_operands or op not in ("==", "!="):
            return taken_state, fall_state
        # A test of a register against itself compares it with zero,
        # and the branch's own condition says which edge holds the
        # zero: je takes the zero edge, jne the one without it.
        taken_state.narrow_on_branch(facts, "==", False, op == "==")
        fall_state.narrow_on_branch(facts, "==", False, op != "==")
        return taken_state, fall_state
    if facts.operation == COMPARE_ADD:
        # An add's flags describe the sum, not a relation between the
        # operands: ``adds x0, x1, #5`` sets ge for x1 = -2, and its
        # carry for x1 near the top of the range. No condition narrows.
        return taken_state, fall_state
    taken_state.narrow_on_branch(facts, op, signed, True)
    fall_state.narrow_on_branch(facts, op, signed, False)
    return taken_state, fall_state


def decide_branch(state: AbstractState, ins: Instruction, ctx: TransferContext) -> bool | None:
    """Which way a conditional branch goes, when the state decides it.

    True for the taken edge and False for the fall-through when every
    combination the compared values allow agrees; None when the values
    do not decide it. The comparison that decides here is the one the
    branch narrowing applies, the branch's own operator included, so a
    decided branch and its narrowed edges can never disagree.
    """
    condition = _condition_of_branch(ins)
    if condition is None:
        return None
    op, signed = condition
    if ins.mnemonic in ("cbz", "cbnz"):
        facts = zero_test_facts(state, ins, ctx)
    else:
        facts = _facts_usable(state.flags, state)
        if facts is not None and facts.kind == "test":
            if not facts.same_operands:
                return None
        elif facts is not None and (
            facts.operation == COMPARE_ADD
            or (facts.operation == COMPARE_AND and facts.kind == "cmp")
        ):
            return None
    if facts is None:
        return None
    if facts.kind == "test":
        # ``test r, r`` and ``tst r, r`` set the zero and sign flags for
        # the register and clear the carry and overflow flags. A signed
        # condition and an equality then read as a comparison with zero,
        # and so does an unsigned one on x86, whose carry means "below".
        # AArch64's carry means "not below", so with it clear hi and hs
        # are never taken and lo and ls always are.
        if not signed and op not in ("==", "!=") and ctx.arch == "aarch64":
            return op in ("<", "<=")
        return domain.compare(facts.left, op, domain.constant(0, facts.left.width), signed=signed)
    return domain.compare(facts.left, op, facts.right, signed=signed)


def analyze_cfg(
    instructions: list[Instruction],
    cfg: Mapping,
    ctx: TransferContext,
    call_names: Mapping[int, str] | None = None,
) -> FunctionAnalysis:
    """Run the driver over one function's CFG."""
    analysis = FunctionAnalysis(arch=ctx.arch, convention=ctx.convention.name)
    analysis.frame = ctx.frame
    if not instructions:
        analysis.reason = "no instructions"
        analysis.converged = False
        return analysis
    index_of = {ins.address: index for index, ins in enumerate(instructions)}
    addresses = [ins.address for ins in instructions]
    blocks = _parse_blocks(cfg.get("blocks", []), index_of, addresses)
    if not blocks:
        analysis.reason = "no blocks"
        analysis.converged = False
        return analysis
    successors, predecessors = _parse_edges(cfg.get("edges", []), blocks)
    entry = 0
    order, loop_heads = _reverse_post_order(blocks, successors)

    def successor_edges(block: int) -> list[tuple[int, str]]:
        return successors.get(block, [])

    in_states: dict[int, AbstractState] = {entry: entry_state(ctx)}
    out_states: dict[int, dict[int, AbstractState]] = {}
    visits: dict[int, int] = dict.fromkeys(range(len(blocks)), 0)
    work: list[int] = [entry]
    while work:
        block = min(work, key=lambda b: order.get(b, len(order)))
        work.remove(block)
        if analysis.steps > MAX_STEPS:
            analysis.reason = "instruction budget exhausted"
            analysis.budget_hit = "instruction steps"
            analysis.converged = False
            break
        visits[block] += 1
        analysis.visits += 1
        if visits[block] > MAX_BLOCK_VISITS:
            analysis.reason = "visit budget exhausted"
            analysis.budget_hit = "block visits"
            analysis.converged = False
            continue
        in_state = _block_in_state(block, predecessors, out_states, in_states.get(block))
        if in_state is None:
            # A predecessor has no state yet; the block runs again when
            # that predecessor settles and re-enqueues this one.
            continue
        if block in loop_heads and visits[block] > WIDEN_AFTER_VISITS:
            previous = in_states.get(block)
            if previous is not None:
                # The widening reads the earlier value first: growing a
                # bound past what was there before is what pushes the
                # counter towards its reading's limit.
                in_state = previous.widened_with(in_state)
        in_states[block] = in_state
        exit_states, ended = _walk_block(
            block, blocks, instructions, in_state, ctx, analysis, call_names, successor_edges, index_of
        )
        previous = out_states.get(block)
        if previous is None or _edge_states_differ(previous, exit_states):
            out_states[block] = exit_states
            if not ended:
                for successor, _kind in successor_edges(block):
                    if successor not in work:
                        work.append(successor)
    analysis.blocks = len(blocks)
    if analysis.converged:
        unresolved = _unresolved_indirect_jump(blocks, instructions, successors, in_states, call_names)
        if unresolved is not None:
            # The jump may land on the blocks no path reached, a table
            # the CFG could not read: their states, and every join they
            # would feed, are missing, so no state here may be read.
            analysis.converged = False
            analysis.reason = f"unresolved indirect jump at {unresolved:#x}"
    if not analysis.converged:
        # A walk cut short by a budget leaves states short of the fixed
        # point, which no detector may read.
        analysis.observations.clear()
    else:
        analysis.fixed_point = FixedPoint(
            blocks=tuple(blocks),
            successors={block: tuple(edges) for block, edges in successors.items()},
            predecessors={block: tuple(edges) for block, edges in predecessors.items()},
            entry_states=dict(in_states),
            edge_states={block: dict(edges) for block, edges in out_states.items()},
            loop_heads=frozenset(loop_heads),
            instructions=instructions,
            index_of=dict(index_of),
            ctx=ctx,
            call_names=dict(call_names) if call_names is not None else None,
        )
        if ctx.frame is not None and ctx.frame.alloca_sites:
            _settle_alloca_extents(ctx.frame, analysis.fixed_point)
    return analysis


def _parse_blocks(
    raw_blocks: list, index_of: Mapping[int, int], addresses: list[int]
) -> list[tuple[int, int]]:
    """The block instruction ranges as ``(first, last)`` index pairs.

    A block's ``end`` is the exclusive address one past its last
    instruction, so the last index is the greatest instruction at or
    below it. The walk stops where the addresses stop rising: a listing
    that stitches a function's separately placed fragments after its
    main body is not in address order across the seam.
    """
    parsed: list[tuple[int, int]] = []
    for entry in raw_blocks:
        try:
            start = int(str(entry["start"]), 16)
            end = int(str(entry["end"]), 16)
        except (KeyError, TypeError, ValueError):
            continue
        first = index_of.get(start)
        if first is None:
            continue
        last = first
        while last + 1 < len(addresses) and addresses[last] < addresses[last + 1] < end:
            last += 1
        parsed.append((first, last))
    parsed.sort()
    return parsed


def _parse_edges(raw_edges: list, blocks: list[tuple[int, int]]) -> tuple[dict, dict]:
    """Successor and predecessor lists as ``(block, edge kind)`` pairs."""
    def block_of(index: int) -> int | None:
        for number, (first, last) in enumerate(blocks):
            if first <= index <= last:
                return number
        return None

    successors: dict[int, list[tuple[int, str]]] = {}
    predecessors: dict[int, list[int]] = {}
    for edge in raw_edges:
        try:
            src = int(edge["src"])
            dst = int(edge["dst"])
            kind = str(edge.get("kind", ""))
        except (KeyError, TypeError, ValueError):
            continue
        if src >= len(blocks) or dst >= len(blocks):
            continue
        successors.setdefault(src, []).append((dst, kind))
        predecessors.setdefault(dst, []).append(src)
    return successors, predecessors


def _reverse_post_order(
    blocks: list[tuple[int, int]], successors: Mapping[int, list[tuple[int, str]]]
) -> tuple[dict[int, int], set[int]]:
    """A reverse post-order numbering and the set of loop heads.

    An edge that reaches a block still on the DFS stack is a back
    edge, and the block it reaches is a loop head.
    """
    seen: set[int] = set()
    on_stack: set[int] = set()
    post_order: list[int] = []
    loop_heads: set[int] = set()
    for root in range(len(blocks)):
        if root in seen:
            continue
        stack: list[tuple[int, list[tuple[int, str]], int]] = [(root, successors.get(root, []), 0)]
        seen.add(root)
        on_stack.add(root)
        while stack:
            node, edges, position = stack[-1]
            advanced = False
            while position < len(edges):
                successor = edges[position][0]
                position += 1
                if successor in on_stack:
                    loop_heads.add(successor)
                    continue
                if successor in seen:
                    continue
                stack[-1] = (node, edges, position)
                seen.add(successor)
                on_stack.add(successor)
                stack.append((successor, successors.get(successor, []), 0))
                advanced = True
                break
            if not advanced:
                stack[-1] = (node, edges, position)
                on_stack.discard(node)
                post_order.append(node)
                stack.pop()
    order = {block: len(post_order) - position for position, block in enumerate(post_order)}
    return order, loop_heads


def _block_in_state(
    block: int,
    predecessors: Mapping[int, list[int]],
    out_states: Mapping[int, dict[int, AbstractState]],
    previous: AbstractState | None,
) -> AbstractState | None:
    """The join of the block's predecessors' per-edge exit states."""
    preds = predecessors.get(block, [])
    if not preds:
        return previous
    if block == 0:
        joined = previous
    else:
        joined = None
    for pred in preds:
        edges = out_states.get(pred)
        if edges is None:
            continue
        edge = edges.get(block)
        if edge is None:
            continue
        joined = edge if joined is None else joined.joined_with(edge)
    return joined


def _unresolved_indirect_jump(
    blocks: list[tuple[int, int]],
    instructions: list[Instruction],
    successors: Mapping[int, list[tuple[int, str]]],
    reached: Mapping[int, AbstractState],
    call_names: Mapping[int, str] | None,
) -> int | None:
    """An indirect jump that may land inside the function, when there is one.

    The walk ends a path at an indirect jump with no resolved targets
    and no named slot, as a tail call. That holds only when the jump
    leaves the function. Where some block of the function is reached by
    no path, the jump may be a table the CFG could not read whose
    targets are those blocks, and the address of the first such jump
    on a reached block is returned. Alignment padding between functions
    is no jump target and does not count.
    """
    unreached = [
        block for block in range(len(blocks)) if block not in reached and not _is_padding(instructions, blocks[block])
    ]
    if not unreached:
        return None
    for block in sorted(reached):
        ins = instructions[blocks[block][1]]
        if (
            ins.kind is InstructionKind.INDIRECT_JUMP
            and not successors.get(block)
            and _resolve_call_name(ins, call_names) is None
        ):
            return ins.address
    return None


def _is_padding(instructions: list[Instruction], block: tuple[int, int]) -> bool:
    """Whether a block holds nothing but alignment padding (nop, int3, ud2)."""
    first, last = block
    return all(
        instructions[index].mnemonic.startswith("nop")
        or instructions[index].mnemonic in ("int3", "ud2", "udf", "brk")
        for index in range(first, last + 1)
    )


def _edge_states_differ(previous: Mapping[int, AbstractState], current: Mapping[int, AbstractState]) -> bool:
    if set(previous) != set(current):
        return True
    return any(previous[key] != current[key] for key in current)


def _walk_block(
    block: int,
    blocks: list[tuple[int, int]],
    instructions: list[Instruction],
    in_state: AbstractState,
    ctx: TransferContext,
    analysis: FunctionAnalysis,
    call_names: Mapping[int, str] | None,
    successor_edges,
    function_addresses: Mapping[int, int],
) -> tuple[dict[int, AbstractState], bool]:
    """Step one block, recording calls and splitting the branch edges."""
    state = in_state.copy()
    first, last = blocks[block]
    branch_states: tuple[AbstractState, AbstractState] | None = None
    ended = False
    # Spill slots are the stores of untouched argument registers in the
    # entry block.
    ctx.in_entry_block = block == 0
    for index in range(first, last + 1):
        ins = instructions[index]
        analysis.steps += 1
        if ins.kind is InstructionKind.CALL and ins.target is not None and ins.target == ins.address + ins.size:
            # ``call next`` only pushes its return address, or sets the
            # link register, and runs on.
            step_conservatively(state, ins, ctx)
            continue
        tail_call = (
            ins.kind is InstructionKind.JUMP
            and ins.target is not None
            and ins.target not in function_addresses
        ) or (ins.kind is InstructionKind.INDIRECT_JUMP and not successor_edges(block))
        if tail_call or ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
            call_name = _resolve_call_name(ins, call_names)
            _record_observation(analysis, _observe(ins, call_name, state, ctx))
            if tail_call:
                # A jump out of the function hands its arguments to the
                # callee as a call would, and the callee returns to this
                # function's caller: the path ends here. An indirect jump
                # with no table behind it is such a jump too, and a tail
                # jump to a no-return function with it.
                ended = True
                break
            if not step_call(state, ins, ctx, call_name):
                ended = True
                break
            continue
        outcome = step(state, ins, ctx)
        if outcome.unmodelled and ins.address not in analysis.counted_addresses:
            # One count per instruction, however many times the fixed
            # point walks the block holding it.
            analysis.counted_addresses.add(ins.address)
            analysis.unmodelled[outcome.unmodelled] += 1
        if ins.kind is InstructionKind.COND_BRANCH:
            branch_states = _narrow_for_branch(state, ins, ctx)
            if ins.target is not None and ins.target not in function_addresses:
                # A conditional tail jump calls on its taken edge, and
                # the path goes on along the fall-through.
                call_name = _resolve_call_name(ins, call_names)
                _record_observation(analysis, _observe(ins, call_name, branch_states[0], ctx))
        elif ins.kind is InstructionKind.RETURN:
            ended = True
    exit_states: dict[int, AbstractState] = {}
    if ended:
        return exit_states, True
    for successor, kind in successor_edges(block):
        edge_state = state
        if branch_states is not None and kind == "conditional":
            edge_state = branch_states[0]
        elif branch_states is not None and kind == "fallthrough":
            edge_state = branch_states[1]
        # A branch whose target is its own fall-through block reaches it
        # on both edges, and the block sees the join of the two.
        earlier = exit_states.get(successor)
        exit_states[successor] = edge_state if earlier is None else earlier.joined_with(edge_state)
    return exit_states, False


def _settle_alloca_extents(frame, fx: FixedPoint) -> None:
    """The size of each dynamic stack adjustment, from the settled states.

    The layout names the register that holds each allocation's size and
    the instruction before which it holds it. The state there is the
    replay of the settled fixed point, so the size is the fixed point's
    and never an earlier visit's. A size the state cannot name, or one
    at a point no path reaches, stays unknown rather than guessed.
    """
    # The replay module builds on this one, so it is imported here.
    from blint.lib.memsafe.replay import state_before

    frame.alloca_extents.clear()
    for site in frame.alloca_sites:
        site.extent = None
        if site.size_register is None or site.size_address is None:
            continue
        state = state_before(fx, site.size_address)
        if state is None:
            continue
        value = state.read_register(site.size_register, PTR_WIDTH)
        if value is not None and not value.is_unknown:
            site.extent = value
            frame.alloca_extents[site.address] = value


def _observe(
    ins: Instruction, call_name: str | None, state: AbstractState, ctx: TransferContext
) -> CallObservation:
    """The observation of one call or tail jump in a given state."""
    return CallObservation(
        address=ins.address,
        call_name=call_name,
        call_target=ins.target,
        state=state.copy(),
        arguments=_argument_readings(state, ctx),
    )


def _argument_readings(state: AbstractState, ctx: TransferContext) -> dict[int, object]:
    """How each integer argument register reads as a value or pointer."""
    readings: dict[int, object] = {}
    for position, family in enumerate(ctx.convention.integer_argument_registers):
        content = state.registers.get(family)
        if isinstance(content, Pointer):
            readings[position] = content
            continue
        readings[position] = promote_base(state, family, ctx)
    return readings


def _record_observation(analysis: FunctionAnalysis, observation: CallObservation) -> None:
    """Keep one observation per call site, carrying the latest state.

    A block the fixed point walks again replaces its call sites'
    observations, so the list ends with the settled state of each call.
    """
    for index, existing in enumerate(analysis.observations):
        if existing.address == observation.address:
            analysis.observations[index] = observation
            return
    analysis.observations.append(observation)


def _resolve_call_name(ins: Instruction, call_names: Mapping[int, str] | None) -> str | None:
    """The name of a call's target, or of the slot an indirect jump reads.

    ``jmp [rip+X]`` names its callee through the slot at X, the way the
    disassembler names a GOT slot.
    """
    if call_names is None:
        return None
    if ins.target is not None:
        return call_names.get(ins.target)
    if ins.kind is InstructionKind.INDIRECT_JUMP:
        for mem in ins.memory:
            if mem.direction is MemoryDirection.READ and mem.pc_relative_address is not None:
                return call_names.get(mem.pc_relative_address)
    return None


def step_call(
    state: AbstractState,
    ins: Instruction,
    ctx: TransferContext,
    call_name: str | None,
) -> bool:
    """Apply one call instruction to the state; False when the path ends there.

    A call the binary's import tables name as no-return, or one a
    summary says does not return, ends the path: no state flows past
    it, and a merge after it never joins a state from it. The call
    effect is not applied then, because nothing reads the state after
    it. A conditional call may or may not run, so the state after it
    is the join of the called and the skipped state, and the path goes
    on whether or not the call returns.
    """
    if not ins.conditional:
        return not ins.noreturn and _apply_call(state, ins, ctx, call_name)
    called = state.copy()
    if not ins.noreturn and _apply_call(called, ins, ctx, call_name):
        state.assign(called.joined_with(state))
    return True


def _apply_call(
    state: AbstractState,
    ins: Instruction,
    ctx: TransferContext,
    call_name: str | None,
) -> bool:
    """The caller's view of a call: clobbers, pointer targets, return value.

    The observation above recorded the state before any of this. The
    call-effect step applies the ABI clobber and what the callee may
    reach, from a summary when the context carries a provider and by
    the conservative rule otherwise. At a call the engine recognises
    as an allocation, the return value names a heap object by this
    call site instead of going unknown. The result says whether the
    call comes back, which is the driver's reason to end the path when
    a summary says it does not.
    """
    call = CallSite(
        address=ins.address,
        target=ins.target,
        name=call_name,
        import_name=ctx.import_names.get(ins.address),
        import_library=ctx.import_libraries.get(ins.address, ""),
    )
    effect = call_effect(state, call=call, ctx=ctx, provider=ctx.summary_provider)
    return effect.returns
