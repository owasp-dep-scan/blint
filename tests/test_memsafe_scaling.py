"""The memory-safety pass must not cost time quadratic in a binary's size.

Each lookup and dataflow here once searched or copied a list that grows with
the function or the binary. The tests compare the indexed versions with a
plain reading of the same rule on generated inputs, and count the work done
instead of timing it.
"""

from __future__ import annotations

import random
from types import SimpleNamespace

import pytest

from blint.lib.memsafe.detectors.intidx_rules import _is_fragment
from blint.lib.memsafe.effects import CallSummary
from blint.lib.memsafe.frames import FrameLayout, FrameObject
from blint.lib.memsafe.summaries import (
    FunctionSummaryProvider,
    _free_facts,
    _SummaryView,
    _Walk,
    _written_facts,
)

PARAMETERS = 4


def _flow(successors, *, returns, instructions_per_block=1):
    """A fixed point's shape and an empty walk over blocks of equal length."""
    count = len(successors)
    size = instructions_per_block
    fx = SimpleNamespace(
        blocks=tuple((block * size, block * size + size - 1) for block in range(count)),
        instructions=[
            SimpleNamespace(address=0x1000 + 4 * index) for index in range(count * size)
        ],
        successors={block: tuple(edges) for block, edges in successors.items()},
        entry_states=dict.fromkeys(successors),
        edge_states={
            block: {dst: None for dst, _kind in edges} for block, edges in successors.items()
        },
    )
    return fx, _Walk(return_blocks=set(returns))


def _address(block, size=1, index=0):
    return 0x1000 + 4 * (block * size + index)


def _iterated(fx, transfer, *, every_path):
    """The facts at each block's start, by repeating the definition until it settles."""
    full = set(range(PARAMETERS))
    facts = {block: set(full) if every_path and block != 0 else set() for block in fx.entry_states}
    edges = [(src, dst) for src, dsts in fx.edge_states.items() for dst in dsts]
    while True:
        after = {}
        for block, held in facts.items():
            incoming = [transfer(src, dst, facts[src]) for src, dst in edges if dst == block]
            if every_path:
                after[block] = held if block == 0 or not incoming else full.intersection(*incoming)
            else:
                after[block] = set().union(*incoming)
        if after == facts:
            return facts
        facts = after


def _random_flow(rng):
    count = rng.randint(1, 8)
    successors = {
        block: [
            (rng.randrange(count), rng.choice(["conditional", "fallthrough"]))
            for _ in range(rng.randint(0, 3))
        ]
        for block in range(count)
    }
    fx, walk = _flow(
        successors,
        returns=[block for block in range(count) if rng.random() < 0.4],
        instructions_per_block=2,
    )
    for instruction in fx.instructions:
        if rng.random() < 0.35:
            walk.free_events[instruction.address] = [
                (None if rng.random() < 0.2 else rng.randrange(PARAMETERS), rng.random() < 0.6)
            ]
        if rng.random() < 0.35:
            walk.write_events[instruction.address] = {rng.randrange(PARAMETERS)}
        if rng.random() < 0.3:
            walk.guards[instruction.address] = (
                rng.randrange(PARAMETERS),
                rng.choice(["taken", "fall"]),
            )
    return fx, walk


def _events(fx, block, events):
    first, last = fx.blocks[block]
    return [
        event
        for index in range(first, last + 1)
        for event in events.get(fx.instructions[index].address, ())
    ]


def _expected_free_facts(fx, walk):
    freed = {
        param for events in walk.free_events.values() for param, _ in events if param is not None
    }

    def must(src, dst, facts):
        out = facts | {
            param
            for param, sure in _events(fx, src, walk.free_events)
            if sure and param is not None
        }
        guard = walk.guards.get(fx.instructions[fx.blocks[src][1]].address)
        if dst is not None and guard is not None and guard[0] in freed:
            kind = next(kind for succ, kind in fx.successors[src] if succ == dst)
            if (kind == "conditional") == (guard[1] == "taken"):
                out = out | {guard[0]}
        return out

    def may(src, _dst, facts):
        out = set(facts)
        for param, _sure in _events(fx, src, walk.free_events):
            out |= set(range(PARAMETERS)) if param is None else {param}
        return out

    if not walk.return_blocks:
        return set(), set()
    must_in = _iterated(fx, must, every_path=True)
    may_in = _iterated(fx, may, every_path=False)
    return (
        set(range(PARAMETERS)).intersection(
            *(must(block, None, must_in[block]) for block in walk.return_blocks)
        ),
        set().union(*(may(block, None, may_in[block]) for block in walk.return_blocks)),
    )


def _expected_written_facts(fx, walk):
    def written(src, _dst, facts):
        return facts | set(_events(fx, src, walk.write_events))

    written_in = _iterated(fx, written, every_path=True)
    return set(range(PARAMETERS)).intersection(
        *(written(block, None, written_in[block]) for block in walk.return_blocks)
    )


def test_path_facts_match_their_definition_on_generated_graphs():
    rng = random.Random(20261223)
    told_apart = 0
    for _ in range(1500):
        fx, walk = _random_flow(rng)
        free = _free_facts(fx, walk, PARAMETERS)
        assert free == _expected_free_facts(fx, walk)
        told_apart += free[0] != free[1]
        expected = _expected_written_facts(fx, walk)
        assert _written_facts(fx, walk, PARAMETERS) == expected
    assert told_apart > 100


class _CountingDict(dict):
    """A dict that counts its lookups."""

    lookups = 0

    def get(self, key, default=None):
        self.lookups += 1
        return super().get(key, default)


def test_path_facts_read_each_block_a_bounded_number_of_times():
    # Control runs from the last block down to the first ones, against the
    # order the blocks are listed in: a sweep over all of them per round
    # then moves a fact by one block a round.
    count = 2000
    successors = {0: [(count - 1, "jump")], 1: []}
    successors.update({block: [(block - 1, "jump")] for block in range(2, count)})
    fx, walk = _flow(successors, returns=[1])
    walk.free_events = _CountingDict({_address(count - 1): [(0, True)]})
    walk.write_events = _CountingDict({_address(count - 1): {1}})
    assert _free_facts(fx, walk, PARAMETERS) == ({0}, {0})
    assert _written_facts(fx, walk, PARAMETERS) == {1}
    assert walk.free_events.lookups <= 3 * count
    assert walk.write_events.lookups <= 3 * count


def _layout(objects):
    return FrameLayout(
        arch="x86_64", pointer_bytes=8, frame_bottom=None, body_sp_delta=None, objects=objects
    )


def test_frame_object_lookups_match_a_search_of_the_list():
    rng = random.Random(7)
    found = 0
    for _ in range(600):
        objects = [
            FrameObject(
                start=rng.randint(-60, 10),
                extent=rng.choice([None, rng.randint(0, 30)]),
                bound=rng.choice([None, rng.randint(0, 40)]),
                source="test",
                name=str(number),
            )
            for number in range(rng.randint(0, 12))
        ]
        layout = _layout(objects)
        for offset in range(-62, 30):
            holding = []
            for obj in objects:
                span = obj.extent if obj.extent is not None else obj.bound
                if span is not None and obj.start <= offset < obj.start + span:
                    holding.append(obj)
            verified = [obj for obj in holding if obj.extent is not None]
            # ``max`` and ``min`` keep the first listed of equal starts.
            assert layout.object_containing(offset) is max(
                holding, key=lambda obj: obj.start, default=None
            )
            assert layout.verified_object_containing(offset) is min(
                verified, key=lambda obj: obj.start, default=None
            )
            found += bool(verified)
    assert found > 1000


class _CountingList(list):
    """A list that counts how often it is walked."""

    walks = 0

    def __iter__(self):
        self.walks += 1
        return super().__iter__()


def test_frame_object_lookups_walk_the_objects_once():
    objects = _CountingList(
        FrameObject(start=-8 * n, extent=8, bound=None, source="test") for n in range(1, 500)
    )
    layout = _layout(objects)
    for offset in range(-3992, 0):
        assert layout.object_containing(offset).start == offset // 8 * 8
        assert layout.verified_object_containing(offset).start == offset // 8 * 8
    assert objects.walks == 1
    # An object added later is found as well.
    objects.append(FrameObject(start=0, extent=8, bound=None, source="test"))
    assert layout.object_containing(4).start == 0


def test_fragment_check_reads_the_function_list_once_per_binary():
    functions = _CountingList(
        {"address": hex(0x1000 + 0x100 * n), "size": 0x100, "is_exported": True}
        for n in range(300)
    )
    # A size taken from an unwind gap spans exported functions, so it
    # contains none of them; a coherent function does contain its fragment.
    functions.append({"address": "0x800", "size": 0x5000})
    provider = SimpleNamespace()
    context = SimpleNamespace(metadata={"functions": functions}, summary_provider=provider)
    for n in range(300):
        context.function = SimpleNamespace(start=0x1000 + 0x100 * n)
        assert _is_fragment(context) is False
        context.function = SimpleNamespace(start=0x1000 + 0x100 * n + 0x40)
        assert _is_fragment(context) is True
    assert functions.walks <= 2


def test_summary_view_keeps_what_it_was_made_with():
    first, second, own = (CallSummary(never_returns=n) for n in (True, False, True))
    ledger = {0x10: (0, first)}
    view = _SummaryView(ledger, {0x30: own, 0x40: None})
    ledger[0x20] = (1, second)
    assert dict(view) == {0x10: first, 0x30: own, 0x40: None}
    assert len(view) == 3
    assert view.get(0x20) is None
    assert 0x20 not in view
    assert _SummaryView(ledger).get(0x20) is second
    # The provider reads the view itself; a plain mapping it still copies.
    assert FunctionSummaryProvider(None, view, None).summaries is view
    plain = {0x10: first}
    provider = FunctionSummaryProvider(None, plain, None)
    plain.clear()
    assert dict(provider.summaries) == {0x10: first}


def _settled_fixture():
    """The analyses of one fixture's functions, and the name map they ran with."""
    lief = pytest.importorskip("lief")
    pytest.importorskip("nyxstone")
    from blint.lib.memsafe.summaries import analyze_binary

    parsed = lief.parse(
        "tests/data/memory-safety/bin/zig/linux-x86_64-gnu/plain-O0/binary__bin14_api_summaries.so"
    )
    names = {
        symbol.value: symbol.name for symbol in parsed.symbols if symbol.value and symbol.name
    }
    out = analyze_binary(parsed, arch_target="x86_64-unknown-linux-gnu", call_names=names)
    settled = [item.fixed_point for item in out.analyses.values() if item.fixed_point is not None]
    assert len(settled) > 3
    return settled, names


@pytest.mark.needs_disassembler
def test_functions_share_one_call_name_map():
    settled, names = _settled_fixture()
    assert all(fixed_point.call_names is names for fixed_point in settled)


@pytest.mark.needs_disassembler
def test_block_replay_answers_as_the_single_replays_do(monkeypatch):
    from blint.lib.memsafe import replay

    monkeypatch.setattr(replay, "REPLAY_WINDOW", 3)
    rng = random.Random(3)
    settled, _names = _settled_fixture()
    reached = 0
    for fx in settled:
        for block, (first, last) in enumerate(fx.blocks):
            shared = replay.BlockReplay(fx, block)
            for index in rng.choices(range(first, last + 1), k=2 * (last - first + 1)):
                address = fx.instructions[index].address
                before = replay.state_before(fx, address)
                assert shared.before(index) == before
                assert shared.after(index) == replay.state_after(fx, address)
                reached += before is not None
    assert reached > 200


@pytest.mark.needs_disassembler
def test_block_replay_steps_a_block_once_for_a_walk_backwards(monkeypatch):
    from blint.lib.memsafe import replay

    settled, _names = _settled_fixture()
    fx, block, first, last = max(
        ((fx, block, *span) for fx in settled for block, span in enumerate(fx.blocks)),
        key=lambda item: item[3] - item[2],
    )
    steps = []
    single_step = replay._step_replay

    def counted(state, ins, *rest):
        steps.append(ins.address)
        return single_step(state, ins, *rest)

    monkeypatch.setattr(replay, "_step_replay", counted)
    shared = replay.BlockReplay(fx, block)
    for index in range(last, first - 1, -1):
        shared.before(index)
    assert last - first >= 8
    assert len(steps) == last - first
