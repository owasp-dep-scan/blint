"""Whether a call result can still be negative where the code uses it.

The settled states narrow a value by the comparisons of its own
function. A local helper that compares the value it is handed leaves no
such trace: the caller branches on the helper's answer. These functions
suppose the result negative and follow only the paths that supposition
leaves open. A helper's answer to a negative argument is read by running
its instructions on one, so a check whose sense is the wrong way round,
or whose answer the caller ignores, closes no path.
"""

from __future__ import annotations

from typing import Any

from blint.lib.memsafe import domain
from blint.lib.memsafe.driver import decide_branch
from blint.lib.memsafe.isa.model import InstructionKind
from blint.lib.memsafe.replay import _step_replay, state_before
from blint.lib.memsafe.transfer import entry_state

# A helper that takes more steps than this over all its paths is no
# simple check.
_HELPER_STEPS = 256
_EDGES = {True: "conditional", False: "fallthrough"}


def helper_answer(callee: Any, position: int, bits: int) -> domain.Value | None:
    """What a function returns, as a C int, for a negative argument of ``bits`` bits.

    None when some path cannot be followed to its return.
    """
    fx = callee
    families = fx.ctx.convention.integer_argument_registers
    if position >= len(families):
        return None
    width = fx.ctx.ptr_width
    state = entry_state(fx.ctx)
    state.write_register(families[position], domain.interval(-(1 << (bits - 1)), -1, width, signed=True))
    result = fx.ctx.convention.integer_return_registers[0]
    answers: list[domain.Value] = []
    steps = 0
    pending = [(0, state, frozenset({0}))]
    while pending:
        block, state, path = pending.pop()
        first, last = fx.blocks[block]
        steps += last - first + 1
        if steps > _HELPER_STEPS:
            return None
        for index in range(first, last):
            _step_replay(state, fx.instructions[index], fx, block, fx.call_names)
        final = fx.instructions[last]
        if final.kind is InstructionKind.RETURN:
            answers.append(state.register_reading(result, 32))
            continue
        taken = decide_branch(state, final, fx.ctx) if final.kind is InstructionKind.COND_BRANCH else None
        edges = fx.successors.get(block, ())
        _step_replay(state, final, fx, block, fx.call_names)
        open_edges = [dst for dst, kind in edges if taken is None or kind == _EDGES[taken]]
        if not open_edges:
            return None
        for dst in open_edges:
            if dst in path:
                return None
            pending.append((dst, state.copy(), path | {dst}))
    answer = answers[0] if answers else None
    for other in answers[1:]:
        answer = domain.join(answer, other)
    return answer


def _open_edge(fx: Any, block: int, after: int, helpers: Any, bits: int) -> str | None:
    """The one edge a block's branch takes while the value is negative, if that is settled."""
    first, last = fx.blocks[block]
    branch = fx.instructions[last]
    if branch.kind is not InstructionKind.COND_BRANCH:
        return None
    for index in range(last - 1, max(first, after + 1) - 1, -1):
        call = fx.instructions[index]
        if call.kind is not InstructionKind.CALL:
            continue
        callee, positions = helpers(call.address)
        for position in positions if callee is not None else ():
            answer = helper_answer(callee, position, bits)
            state = state_before(fx, call.address)
            if answer is None or state is None:
                continue
            _step_replay(state, call, fx, block, fx.call_names)
            result = fx.ctx.convention.integer_return_registers[0]
            state.write_register(result, domain.zero_extend(answer, fx.ctx.ptr_width))
            for later in range(index + 1, last):
                _step_replay(state, fx.instructions[later], fx, block, fx.call_names)
            taken = decide_branch(state, branch, fx.ctx)
            if taken is not None:
                return _EDGES[taken]
        return None
    return None


def reaches_while_negative(fx: Any, origin: int, sink: int, helpers: Any, bits: int) -> bool:
    """Whether the call at ``origin`` returning a negative number can lead to ``sink``.

    ``helpers`` maps a call address to the settled analysis of the local
    function it reaches and the argument positions that hold the result.
    """
    start, end = fx.block_of(origin), fx.block_of(sink)
    if start is None or end is None:
        return True
    after = fx.index_of[origin]
    if start == end and fx.index_of[sink] > after:
        return True
    pending = [(start, after)]
    seen: set[int] = set()
    while pending:
        block, after = pending.pop()
        only = _open_edge(fx, block, after, helpers, bits)
        for dst, kind in fx.successors.get(block, ()):
            if only is not None and kind != only:
                continue
            if dst == end:
                return True
            if dst not in seen:
                seen.add(dst)
                pending.append((dst, -1))
    return False


__all__ = ["helper_answer", "reaches_while_negative"]
