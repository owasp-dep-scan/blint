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
from dataclasses import dataclass, field, replace

from blint.lib.memsafe import domain
from blint.lib.memsafe.domain import Comparison
from blint.lib.memsafe.effects import CallSite, call_effect
from blint.lib.memsafe.frames import FrameLayout
from blint.lib.memsafe.isa.model import Instruction, InstructionKind, MemoryDirection
from blint.lib.memsafe.state import (
    AbstractState,
    ChainedCompare,
    CompareFacts,
    Location,
    Pointer,
    Region,
    RegionKind,
)
from blint.lib.memsafe.transfer import (
    ARM_CONDITION_RELATIONS,
    COMPARE_ADD,
    COMPARE_AND,
    COMPARE_NOTHING,
    COMPARE_SUBTRACT,
    X86_CONDITION_RELATIONS,
    TransferContext,
    argument_layout,
    argument_reading,
    entry_state,
    i386_pic_thunk_register,
    mips_branch_facts,
    promote_base,
    riscv_branch_facts,
    step,
    step_call_next,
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
    # The state each return instruction leaves behind, by its address,
    # from the settled walk. The summary pass reads the callee-saved
    # registers out of these.
    return_states: dict[int, AbstractState] = field(default_factory=dict)
    # The callee-saved registers no return hands back as they came in.
    # Empty unless the architecture's summaries carry the fact.
    clobbered_callee_saved: frozenset[str] = frozenset()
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


# The branches that read the sign flag alone.
_SIGN_BRANCHES = {"js": "<", "jns": ">=", "mi": "<", "pl": ">="}


def _condition_of_branch(ins: Instruction, ctx: TransferContext) -> tuple[str, bool] | None:
    """The comparison a conditional branch reads, and its sense.

    The result is ``(operator, signed)`` in the comparison's own
    direction: the taken edge is the one where the operator holds.
    Operators this engine cannot narrow return None. A RISC-V or MIPS
    branch names its relation in the mnemonic itself, comparing the two
    registers the instruction reads (or its one register against zero).
    """
    mnemonic = ins.mnemonic
    if ctx.arch == "riscv64":
        return _RISCV_BRANCH_CONDITIONS.get(mnemonic)
    if ctx.arch == "mips64":
        return _MIPS_BRANCH_CONDITIONS.get(mnemonic)
    if mnemonic.startswith("j") and len(mnemonic) > 1:
        cc = mnemonic[1:]
        return X86_CONDITION_RELATIONS.get(cc)
    condition = ins.extras.condition
    if condition is not None:
        return ARM_CONDITION_RELATIONS.get(condition)
    if mnemonic in ("cbz", "cbnz"):
        return ("==" if mnemonic == "cbz" else "!=", False)
    return None


# The RISC-V branch conditions. The canonical two-register forms state
# the relation in the mnemonic (``bltu`` is "below, unsigned"); the
# zero pseudos compare their register against zero in the same sense.
_RISCV_BRANCH_CONDITIONS = {
    "beq": ("==", False),
    "bne": ("!=", False),
    "blt": ("<", True),
    "bge": (">=", True),
    "bgt": (">", True),
    "ble": ("<=", True),
    "bltu": ("<", False),
    "bgeu": (">=", False),
    "bgtu": (">", False),
    "bleu": ("<=", False),
    "beqz": ("==", False),
    "bnez": ("!=", False),
    "bltz": ("<", True),
    "bgez": (">=", True),
    "blez": ("<=", True),
    "bgtz": (">", True),
}

# The MIPS branch conditions. The register comparisons are signed where
# the sense names a sign (``bgez`` reads the sign bit) and equality
# otherwise; MIPS has no unsigned register-branch forms, so unsigned
# orderings travel through ``sltu`` and an equality. The branch-likely
# forms carry the same comparisons. The FP condition branches (``bc1f``
# and kin) read a condition bit the engine does not track and narrow
# nothing.
_MIPS_BRANCH_CONDITIONS = {
    "beq": ("==", False),
    "bne": ("!=", False),
    "beql": ("==", False),
    "bnel": ("!=", False),
    "beqz": ("==", False),
    "bnez": ("!=", False),
    "beqzl": ("==", False),
    "bnezl": ("!=", False),
    "bltz": ("<", True),
    "bgez": (">=", True),
    "bltzl": ("<", True),
    "bgezl": (">=", True),
    "blez": ("<=", True),
    "bgtz": (">", True),
    "blezl": ("<=", True),
    "bgtzl": (">", True),
}


def _branch_compare_facts(
    state: AbstractState, ins: Instruction, ctx: TransferContext
) -> CompareFacts | None:
    """The comparison a conditional branch narrows with.

    A RISC-V or MIPS branch carries its own operands: no flags register
    stands behind it, and the facts are current by construction.
    AArch64's cbz and cbnz test their register against zero the same
    way. Every other branch reads the flags a comparison left behind,
    checked against the state the operands still hold.
    """
    if ctx.arch == "riscv64":
        return riscv_branch_facts(state, ins, ctx)
    if ctx.arch == "mips64":
        return mips_branch_facts(state, ins, ctx)
    if ins.mnemonic in ("cbz", "cbnz"):
        return zero_test_facts(state, ins, ctx)
    return _facts_usable(state.flags, state)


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
        if isinstance(state.registers.get(loc.family), Pointer):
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

    cbz, cbnz and the RISC-V branches test their operands on the
    instruction itself and leave the flags alone, so their facts come
    from the instruction and a later flag-reading branch still sees the
    comparison before them.
    """
    taken_state = state.copy()
    fall_state = state.copy()
    for edge, facts, op, signed, holds in _edge_relations(state, ins, ctx):
        (taken_state if edge else fall_state).narrow_on_branch(facts, op, signed, holds)
    return taken_state, fall_state


# One relation an edge of a branch proves: the edge (True where taken),
# the compared operands, the operator, whether it reads them signed, and
# whether it holds there or fails there.
_EdgeRelation = tuple[bool, CompareFacts, Comparison, bool, bool]


def _edge_relations(state: AbstractState, ins: Instruction, ctx: TransferContext) -> list[_EdgeRelation]:
    """What each edge of a conditional branch proves of the operands compared."""
    bit = _sign_bit_test(state, ins, ctx)
    if bit is not None:
        facts, op = bit
        return [(edge, facts, op, True, edge) for edge in (True, False)]
    facts = _branch_compare_facts(state, ins, ctx)
    if facts is None:
        return []
    if facts.chained is not None:
        return _chained_relations(state, facts.chained, ins, ctx)
    relation = _relation_of(facts, ins, ctx)
    if relation is None:
        return []
    facts, op, signed = relation
    return [(edge, facts, op, signed, edge) for edge in (True, False)]


def _relation_of(
    facts: CompareFacts, ins: Instruction, ctx: TransferContext
) -> tuple[CompareFacts, Comparison, bool] | None:
    """The comparison a branch on plain flags states when it is taken."""
    condition = _condition_of_branch(ins, ctx)
    if condition is None:
        op = _SIGN_BRANCHES.get(ins.extras.condition or ins.mnemonic)
        compares_zero = facts.operation == COMPARE_SUBTRACT and facts.right.as_constant() == 0
        if op is None or not (facts.same_operands or compares_zero):
            return None
        condition = (op, True)
    op, signed = condition
    if facts.same_operands:
        # ``test r, r`` compares the register with zero. An unsigned
        # order says nothing: the carry is clear whatever the value is.
        # ARM32's tst keeps the older overflow flag, so its signed
        # orders say nothing either.
        if op not in ("==", "!=") and (not signed or (ctx.arch == "arm32" and ins.extras.condition not in _SIGN_BRANCHES)):
            return None
        return facts_against_zero(facts), op, signed
    if facts.operation == COMPARE_AND:
        return _mask_relation(facts, op)
    addend = facts.right.as_constant()
    if facts.operation == COMPARE_ADD and op in ("==", "!=") and addend is not None:
        # The sum is zero exactly where the operand is the negated constant:
        # ``adds x8, x8, #1`` is how unoptimised code compares with -1.
        negated = domain.constant(-addend % (1 << facts.left.width), facts.left.width)
        return replace(facts, right=negated, right_loc=None, operation=COMPARE_SUBTRACT), op, signed
    if facts.operation != COMPARE_SUBTRACT:
        # An add's flags describe the sum, not a relation between the
        # operands: ``adds x0, x1, #5`` sets ge for x1 = -2, and its
        # carry for x1 near the top of the range. No order narrows.
        return None
    return facts, op, signed


def facts_against_zero(facts: CompareFacts) -> CompareFacts:
    """A register tested against itself, as the comparison with zero it is."""
    return CompareFacts(
        kind="cmp",
        left=facts.left,
        right=domain.constant(0, facts.left.width),
        left_loc=facts.left_loc,
        operation=COMPARE_SUBTRACT,
    )


def _mask_relation(facts: CompareFacts, op: str) -> tuple[CompareFacts, Comparison, bool] | None:
    """``x & mask`` against zero, where the mask holds every bit from one upwards.

    None of those bits is set exactly when ``x`` lies below the lowest
    of them, read unsigned. The mask of the sign bit alone is one such.
    """
    mask = facts.right.as_constant()
    if mask is None or op not in ("==", "!="):
        return None
    limit = mask & -mask
    if not mask or mask + limit != 1 << facts.left.width:
        return None
    bound = replace(facts, right=domain.constant(limit, facts.left.width), right_loc=None, operation=COMPARE_SUBTRACT)
    return bound, "<" if op == "==" else ">=", False


def _sign_bit_test(
    state: AbstractState, ins: Instruction, ctx: TransferContext
) -> tuple[CompareFacts, Comparison] | None:
    """tbz and tbnz of the top bit of a register: whether it is negative."""
    if ctx.arch != "aarch64" or ins.mnemonic not in ("tbz", "tbnz") or not ins.immediates:
        return None
    reg = next((r for r in ins.regs_read if not r.implicit and r.width), None)
    if reg is None or int(ins.immediates[0].value) != reg.width - 1:
        return None
    facts = CompareFacts(
        kind="cmp",
        left=state.register_reading(reg.family, reg.width),
        right=domain.constant(0, reg.width),
        left_loc=Location.register(reg.family),
        operation=COMPARE_SUBTRACT,
    )
    return facts, "<" if ins.mnemonic == "tbnz" else ">="


def _tested_bit(state: AbstractState, ins: Instruction, ctx: TransferContext) -> bool | None:
    """The bit tbz and tbnz test, where the register's value or its sign settles it."""
    if ctx.arch != "aarch64" or ins.mnemonic not in ("tbz", "tbnz") or not ins.immediates:
        return None
    reg = next((r for r in ins.regs_read if not r.implicit and r.width), None)
    if reg is None:
        return None
    value, bit = state.register_reading(reg.family, reg.width), int(ins.immediates[0].value)
    held = value.as_constant()
    if held is not None:
        return bool(held >> bit & 1)
    reading = value.signed_reading() if bit == value.width - 1 else None
    if reading is None or reading[0] < 0 <= reading[1]:
        return None
    return reading[1] < 0


def _condition_on(nzcv: int, op: str, signed: bool) -> bool:
    """Whether a comparison's condition reads true on fixed AArch64 flags."""
    n, z, c, v = (bool(nzcv & bit) for bit in (8, 4, 2, 1))
    if op in ("==", "!="):
        return z == (op == "==")
    below, equal = (n != v, z) if signed else (not c, z)
    if op == "<":
        return below
    if op == ">=":
        return not below
    return (below or equal) == (op == "<=")


def _chained_relations(
    state: AbstractState, chained: ChainedCompare, ins: Instruction, ctx: TransferContext
) -> list[_EdgeRelation]:
    """What a branch on the flags of a ccmp proves.

    The edge the fixed flags would not take is reached only where the
    first comparison held and the second one was made, so both hold
    there. The other edge is reached either way and proves nothing.
    """
    condition = _condition_of_branch(ins, ctx)
    if condition is None:
        return []
    op, signed = condition
    edge = not _condition_on(chained.nzcv, op, signed)
    relations: list[_EdgeRelation] = []
    second = _facts_usable(chained.second, state)
    if second is not None:
        relations.append((edge, second, op, signed, edge))
    first = _facts_usable(chained.first, state)
    if first is not None and first.operation == COMPARE_SUBTRACT:
        relations.append((edge, first, chained.op, chained.signed, True))
    return relations


def decide_branch(state: AbstractState, ins: Instruction, ctx: TransferContext) -> bool | None:
    """Which way a conditional branch goes, when the state decides it.

    True for the taken edge and False for the fall-through when every
    combination the compared values allow agrees; None when the values
    do not decide it. The comparison that decides here is the one the
    branch narrowing applies, the branch's own operator included, so a
    decided branch and its narrowed edges can never disagree.
    """
    bit = _tested_bit(state, ins, ctx)
    if bit is not None:
        return bit == (ins.mnemonic == "tbnz")
    condition = _condition_of_branch(ins, ctx)
    if condition is None:
        return None
    op, signed = condition
    facts = _branch_compare_facts(state, ins, ctx)
    if facts is not None and facts.operation == COMPARE_AND and op in ("==", "!="):
        left, right = facts.left.as_constant(), facts.right.as_constant()
        if left is not None and right is not None:
            return (left & right == 0) == (op == "==")
    if facts is not None and facts.kind == "test" and not facts.same_operands:
        return None
    if facts is not None and (
        facts.operation in (COMPARE_ADD, COMPARE_NOTHING)
        or (facts.operation == COMPARE_AND and facts.kind == "cmp")
    ):
        return None
    if facts is None or facts.chained is not None:
        return None
    if facts.kind == "test":
        # ``test r, r`` and ``tst r, r`` set the zero and sign flags for
        # the register and clear the carry and overflow flags. A signed
        # condition and an equality then read as a comparison with zero,
        # and so does an unsigned one on x86, whose carry means "below".
        # AArch64's carry means "not below", so with it clear hi and hs
        # are never taken and lo and ls always are.
        if ctx.arch == "arm32" and op not in ("==", "!="):
            # ARM32 tst leaves V alone and sets C from the shifter, so
            # only the zero and sign readings follow from the operand;
            # the conditions that read C or V depend on older flags.
            return None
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
        elif exit_states != previous:
            # The same shape with other input facts: the shape's fixed
            # point does not move, so nothing is enqueued, and the flag
            # pass below carries the facts on. The stored exits stay the
            # walk of the stored entry state.
            out_states[block] = exit_states
    if analysis.converged:
        _settle_input_facts(
            blocks, instructions, ctx, analysis, call_names, successor_edges, index_of,
            predecessors, order, in_states, out_states,
        )
    analysis.blocks = len(blocks)
    if analysis.converged:
        unresolved = _unresolved_indirect_jump(
            blocks, instructions, successors, in_states, call_names, ctx.arch, ctx.import_names
        )
        if unresolved is not None:
            # The jump may land on the blocks no path reached, a table
            # the CFG could not read: their states, and every join they
            # would feed, are missing, so no state here may be read.
            analysis.converged = False
            analysis.reason = f"unresolved indirect jump at {unresolved:#x}"
    if analysis.converged:
        analysis.clobbered_callee_saved = _clobbered_callee_saved(analysis, ctx, in_states[entry])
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
            # Shared, not copied: the map names every function of the binary
            # and every function's fixed point keeps it.
            call_names=call_names,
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


# The flag pass's own budget, in block walks per block: the input facts
# only grow and only take finitely many forms, so the pass settles long
# before this; the cap keeps a pathological function bounded.
MAX_FLAG_WALKS_PER_BLOCK = 32


def _settle_input_facts(
    blocks, instructions, ctx, analysis, call_names, successor_edges, index_of,
    predecessors, order, in_states, out_states,
) -> None:
    """Grow the input facts of the settled states to their own fixed point.

    The main walk settles the shape of every state with the input flags
    and marks left out (:meth:`AbstractState.same_shape`), so the flags
    never cost a visit, a step or an earlier widening. A flag that first
    appears on a back edge has then not yet reached the blocks it flows
    into. This pass walks those blocks again, adding to each entry and
    state only the input facts its predecessors carry, never changing a
    value's shape: the transfer functions compute every value's shape
    from the shapes alone, so a walk from a state that differs only in
    its flags reproduces the settled shapes. Entry states only grow,
    as the union of their earlier facts and their predecessors', which
    bounds the pass; each block's stored exits are the walk of its
    stored entry state. Its walks are not counted as visits or steps.
    """
    visits, steps = analysis.visits, analysis.steps
    walks: dict[int, int] = {}
    work = [block for block in range(len(blocks)) if block in in_states]
    try:
        while work:
            block = min(work, key=lambda b: order.get(b, len(order)))
            work.remove(block)
            settled = in_states.get(block)
            if settled is None:
                continue
            joined = _block_in_state(block, predecessors, out_states, settled)
            in_state = settled.with_input_from(joined) if joined is not None else settled
            if in_state == settled:
                continue
            walks[block] = walks.get(block, 0) + 1
            if walks[block] > MAX_FLAG_WALKS_PER_BLOCK:
                continue
            in_states[block] = in_state
            exit_states, ended = _walk_block(
                block, blocks, instructions, in_state, ctx, analysis, call_names, successor_edges, index_of
            )
            if ended:
                continue
            if exit_states != out_states.get(block, {}):
                out_states[block] = exit_states
                for successor, _kind in successor_edges(block):
                    if successor not in work:
                        work.append(successor)
    finally:
        analysis.visits, analysis.steps = visits, steps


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
    arch: str | None = None,
    import_names: Mapping[int, str] | None = None,
) -> int | None:
    """An indirect jump that may land inside the function, when there is one.

    The walk ends a path at an indirect jump with no resolved targets
    and no named slot, as a tail call. A jump whose register the context's
    ``import_names`` names (a slot loaded into a register and copied to the
    one the jump reads) is a tail call into that import. That holds only
    when the jump leaves the function. Where some block of the function is reached by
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
            leaves_through_jump(ins, successors.get(block, ()))
            and _resolve_call_name(ins, call_names, arch) is None
            and not (import_names or {}).get(ins.address)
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
    return any(not previous[key].same_shape(current[key]) for key in current)


def _branch_leaves_function(
    ins: Instruction,
    call_names: Mapping[int, str] | None,
    function_addresses: Mapping[int, int],
    ctx: TransferContext,
) -> bool:
    """Whether a jump or conditional branch target lies outside the function.

    A target the listing does not contain is a tail call, except when
    the caller knows a wider span for a function whose disassembly
    window stopped early: inside that span the branch continues code
    the listing cut off, and no call observation belongs there.
    """
    target = ins.target
    if target is None or target in function_addresses:
        return False
    span = ctx.function_span
    if span is not None and span[0] <= target < span[1]:
        name = _resolve_call_name(ins, call_names, ctx.arch)
        if name is None:
            name = ctx.import_names.get(ins.address)
        if name is None:
            return False
    return True


def _delay_slot_of(
    index: int, last: int, instructions: list[Instruction]
) -> Instruction | None:
    """The delay slot instruction of a branch, when the block holds it.

    A MIPS branch or jump runs the instruction after it before the
    transfer takes effect, and the block graph keeps the slot inside
    the branch's block. A branch-likely form's slot is a block of its
    own (it runs on the taken edge only), so it is never the slot of
    this rule. A slot that is itself a control transfer makes the
    block graph incomplete and never reaches the driver.
    """
    ins = instructions[index]
    if not ins.extras.has_delay_slot or ins.extras.annuls_delay_slot:
        return None
    if index + 1 > last:
        return None
    slot = instructions[index + 1]
    if slot.address != ins.address + ins.size:
        return None
    if slot.kind in _SLOT_CONTROL_KINDS:
        return None
    return slot


# The instruction kinds a delay slot may not replay onto the branch's
# edge states: the block graph refuses such slots and never hands one
# to the driver.
_SLOT_CONTROL_KINDS = frozenset(
    {
        InstructionKind.COND_BRANCH,
        InstructionKind.JUMP,
        InstructionKind.INDIRECT_JUMP,
        InstructionKind.RETURN,
        InstructionKind.TRAP,
        InstructionKind.CALL,
        InstructionKind.INDIRECT_CALL,
    }
)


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
    branch_ins: Instruction | None = None
    branch_index: int | None = None
    branch_leaves: bool = False
    branch_call_name: str | None = None
    skipped_edge_state: AbstractState | None = None
    ended = False
    # The delay slot a call or tail jump already ran: the walk applied
    # it where the transfer consumed it, and the loop must not step it
    # again.
    slot_done: int | None = None
    # Spill slots are the stores of untouched argument registers in the
    # entry block.
    ctx.in_entry_block = block == 0
    for index in range(first, last + 1):
        ins = instructions[index]
        if ins.address == slot_done:
            continue
        analysis.steps += 1
        if ins.kind is InstructionKind.CALL and ins.target is not None and (
            ins.target == ins.address + ins.size
            or i386_pic_thunk_register(ins, ctx) is not None
        ):
            # ``call next`` only pushes its return address, or sets the
            # link register, and runs on; the i386 ``mov reg, [esp];
            # ret`` thunk changes only the register it names. Neither
            # call is observed: no library summary could describe it.
            step_call_next(state, ins, ctx)
            continue
        tail_call = (
            ins.kind is InstructionKind.JUMP
            and _branch_leaves_function(ins, call_names, function_addresses, ctx)
        ) or leaves_through_jump(ins, successor_edges(block))
        if tail_call or ins.kind in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL):
            slot = _delay_slot_of(index, last, instructions)
            if slot is not None:
                # The slot instruction runs before the transfer takes
                # effect, so the callee starts on the state it leaves:
                # the observation and the call's own effects read the
                # arguments it wrote, and the loop must not step the
                # slot a second time behind the call.
                slot_done = slot.address
                outcome = step(state, slot, ctx)
                if outcome.unmodelled and slot.address not in analysis.counted_addresses:
                    analysis.counted_addresses.add(slot.address)
                    analysis.unmodelled[outcome.unmodelled] += 1
            call_name = _resolve_call_name(ins, call_names, ctx.arch)
            if call_name is None:
                # The walk that filled the context named a call whose
                # callee reached the engine through a loaded GOT slot;
                # the observation and the detectors read the same name.
                call_name = ctx.import_names.get(ins.address)
            _record_observation(analysis, _observe(ins, call_name, state, ctx))
            if tail_call:
                analysis.return_states[ins.address] = state.copy()
            if tail_call and ins.kind is InstructionKind.INDIRECT_JUMP and is_guarded(ins):
                # A guarded indirect jump calls out on the edge where it
                # runs and falls through on the other, where it wrote
                # nothing; the path goes on.
                continue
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
            branch_ins = ins
            branch_index = index
            branch_leaves = False
            branch_call_name = None
            if _branch_leaves_function(ins, call_names, function_addresses, ctx):
                # A conditional tail jump calls on its taken edge, and
                # the path goes on along the fall-through. On MIPS the
                # callee runs the delay slot first, so the observation
                # waits for the state the slot leaves behind.
                branch_leaves = True
                branch_call_name = _resolve_call_name(ins, call_names, ctx.arch)
                if branch_call_name is None:
                    branch_call_name = ctx.import_names.get(ins.address)
        elif ins.kind is InstructionKind.RETURN:
            # A conditional return (``bxeq lr``, ``popne {pc}``) comes
            # back on one edge and falls through on the other, so the
            # path goes on and the successors keep their states. The
            # ran half of the step is the state the return leaves its
            # caller; the fall-through carries the skipped half, where
            # the guarded instruction never ran.
            ended = not ins.conditional
            analysis.return_states[ins.address] = (
                outcome.ran_state.copy()
                if outcome.ran_state is not None
                else state.copy()
            )
            if outcome.skipped_state is not None:
                skipped_edge_state = outcome.skipped_state
    exit_states: dict[int, AbstractState] = {}
    if ended:
        return exit_states, True
    if branch_states is not None and branch_ins is not None and branch_index is not None:
        slot = _delay_slot_of(branch_index, last, instructions)
        if slot is not None:
            # The slot instruction runs on both edges before the branch
            # takes effect, so each edge state steps it too. The branch
            # compared the values as they stood at the branch, which the
            # narrowing above already read; the main walk stepped the
            # slot into the block's own state, so its unmodelled count,
            # if any, is already recorded.
            step(branch_states[0], slot, ctx)
            step(branch_states[1], slot, ctx)
        if branch_leaves:
            _record_observation(analysis, _observe(branch_ins, branch_call_name, branch_states[0], ctx))
            analysis.return_states[branch_ins.address] = branch_states[0].copy()
    for successor, kind in successor_edges(block):
        edge_state = state
        if branch_states is not None and kind == "conditional":
            edge_state = branch_states[0]
        elif branch_states is not None and kind == "fallthrough":
            edge_state = branch_states[1]
        elif skipped_edge_state is not None:
            # The state after a guarded pc write joins both halves; the
            # edge a return splits carries the half where it did not
            # run, and no other edge leaves the block.
            edge_state = skipped_edge_state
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
        value = state.read_register(site.size_register)
        if value is not None and not value.is_unknown:
            value = domain.shift_left(value, site.size_shift) if site.size_shift else value
            if value.is_unknown:
                continue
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
        arguments=_argument_readings(
            state,
            ctx,
            ctx.import_names.get(ins.address),
            ctx.import_libraries.get(ins.address, ""),
            tail=ins.kind not in (InstructionKind.CALL, InstructionKind.INDIRECT_CALL),
        ),
    )


def _argument_readings(
    state: AbstractState,
    ctx: TransferContext,
    import_name: str | None = None,
    import_library: str = "",
    tail: bool = False,
) -> dict[int, object]:
    """How each argument slot reads as a value or pointer, by position.

    The positions come from the convention and, on the stack-passing
    conventions, from the callee's argument widths when a provider
    knows the prototype; a position nothing places has no reading.
    """
    widths = None
    lookup = getattr(ctx.summary_provider, "argument_widths", None)
    if lookup is not None and import_name:
        widths = lookup(import_name, import_library)
    layout = argument_layout(ctx, widths, tail=tail, callee_name=import_name)
    readings: dict[int, object] = {}
    for position, slot in enumerate(layout):
        if slot is None:
            continue
        if slot[0] == "reg":
            content = state.registers.get(slot[1])
            if isinstance(content, Pointer):
                readings[position] = content
                continue
            readings[position] = promote_base(state, slot[1], ctx)
            continue
        ptr, _value = argument_reading(state, ctx, slot)
        # A slot whose value the state cannot place reads as the
        # pointer it would be as a destination, the way an argument
        # register with a plain value does.
        if ptr is None:
            ptr = Pointer(Region(RegionKind.UNKNOWN), domain.unknown(ctx.ptr_width))
        readings[position] = ptr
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


def _clobbered_callee_saved(
    analysis: FunctionAnalysis, ctx: TransferContext, entry: AbstractState
) -> frozenset[str]:
    """The callee-saved registers no return hands back as they came in.

    A summary names these so its callers drop them after the call: the
    ABI promises the rest, and a callee that breaks the promise for one
    register (a hand-written stub that zeroes ebx and returns) must not
    leave the caller believing the old value. The entry state prefills
    each integer callee-saved family, so a register the function never
    touches, and one every return gives back the cell it holds, counts
    as preserved; anything else a return leaves behind does not. The
    cell is compared by identity: every unknown equals every other
    unknown, so equality would pass a register the function loaded
    with anything it could not name. A tail call's state counts as an
    exit too, because the tail callee hands the registers it was given
    back to this function's caller.

    A register the prologue saves in the frame counts as preserved.
    The epilogue reloads it from that slot, and the slot only loses its
    value when a write through a frame address runs past the object it
    points into, which is the overflow the checks report, not a value
    the caller should plan for: the engine extends the same trust to
    every callee it has no summary for. Without the exemption one
    escaped buffer would make every caller up the call graph forget
    its frame pointer.
    """
    if ctx.arch not in ("i386", "arm32") or not analysis.return_states:
        return frozenset()
    saved = (
        {slot.family for slot in ctx.frame.saved_slots if slot.kind == "callee-saved" and slot.family}
        if ctx.frame is not None
        else set()
    )
    families = [
        family
        for family in sorted(ctx.convention.callee_saved)
        if not family.startswith("q") and family != ctx.convention.stack_pointer and family not in saved
    ]
    return frozenset(
        family
        for family in families
        if any(
            state.registers.get(family) is not entry.registers.get(family)
            for state in analysis.return_states.values()
        )
    )


def leaves_through_jump(ins: Instruction, edges) -> bool:
    """Whether an indirect jump leaves the function as a tail call.

    An indirect jump with no jump-table edge has nowhere to go inside
    the function the CFG knows of. A guarded one (``bxne r3``, an
    IT-block ``ldrne pc, [r2]``) keeps its fall-through edge, which the
    CFG lists, so the test is the table edges and not an empty list.
    """
    return ins.kind is InstructionKind.INDIRECT_JUMP and not any(kind == "jump_table" for _block, kind in edges)


def is_guarded(ins: Instruction) -> bool:
    """Whether a condition decides if the instruction runs at all."""
    return bool(ins.conditional or ins.extras.condition is not None or ins.extras.in_it_block)


def _resolve_call_name(
    ins: Instruction, call_names: Mapping[int, str] | None, arch: str | None = None
) -> str | None:
    """The name of a call's target, or of the slot an indirect jump reads.

    ``jmp [rip+X]`` names its callee through the slot at X, the way the
    disassembler names a GOT slot.
    """
    if call_names is None:
        return None
    if ins.target is not None:
        name = call_names.get(ins.target)
        if name is None and arch == "arm32":
            # A Thumb function's symbol address carries bit 0, and the
            # branch that reaches it does not; try the address both
            # ways before giving up. Elsewhere a symbol one byte off is
            # another definition.
            name = call_names.get(ins.target & ~1) or call_names.get(ins.target | 1)
        return name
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
