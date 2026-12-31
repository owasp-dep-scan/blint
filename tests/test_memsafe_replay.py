"""The replay of the settled fixed point, against the committed fixtures.

The entry points read the converged states without running the
worklist again, so every case here replays what the driver settled:
the state before and after an instruction from its block's entry
state, the exit state on a CFG edge, and one path walked from the
function entry with its branch decisions applied. The expectations
are literals read off the fixture source and the build's disassembly,
function by function and instruction by instruction; the observations
and the values they hold are named in each test.

The cases need the disassembler and carry ``needs_disassembler``.
"""

import pytest

from blint.lib.abi import AAPCS64
from blint.lib.cfg import build_function_cfg
from blint.lib.disassembler import Nyxstone
from blint.lib.memsafe.driver import _narrow_for_branch, analyze_cfg
from blint.lib.memsafe.isa import decode_function_bytes
from blint.lib.memsafe.isa.model import InstructionKind
from blint.lib.memsafe.replay import (
    PATH_MAX_LOOP_ITERATIONS,
    PATH_MAX_PATHS,
    replay_path,
    replay_paths,
    state_after,
    state_before,
    taken_edge_state,
)
from blint.lib.memsafe.serialize import analysis_to_json, state_to_dict
from blint.lib.memsafe.state import Pointer, Region, RegionKind
from blint.lib.memsafe.transfer import TransferContext
from tests.memsafe_fixture_analyses import (
    FIXTURE_ROOT,
    all_fixture_functions,
    fixture_functions,
)

pytestmark = pytest.mark.needs_disassembler


def decision_at(path, address):
    """The direction a path took at its last visit to one branch."""
    taken = [decision.taken for decision in path.decisions if decision.address == address]
    return taken[-1] if taken else None

ASSEMBLY_ENTRY = 0x1000


@pytest.mark.memsafe_corpus
def test_the_settled_observations_equal_the_replayed_state_at_every_call():
    """On every fixture function of the four committed builds, the state
    the fixed point keeps at each call is the state the replay reads
    there, compared in the serialised form so every field counts, and
    the replay names the callees the fixed point named without being
    told. A conditional tail call is observed on its taken edge, and
    the replay reads that edge."""
    checked = 0
    for function in all_fixture_functions():
        analysis = function.analysis
        if not analysis.converged or analysis.fixed_point is None:
            continue
        for observation in analysis.observations:
            ins = analysis.fixed_point.instructions[analysis.fixed_point.index_of[observation.address]]
            if ins.kind is InstructionKind.COND_BRANCH:
                replayed = taken_edge_state(analysis.fixed_point, observation.address)
            else:
                replayed = state_before(analysis.fixed_point, observation.address)
            where = f"{function.build} {function.fixture} {function.name} call at {observation.address:#x}"
            assert replayed is not None, f"{where} has no replayed state"
            assert state_to_dict(replayed) == state_to_dict(observation.state), where
            checked += 1
    assert checked > 2000


@pytest.mark.memsafe_corpus
def test_every_settled_edge_state_is_the_replayed_block_exit():
    """The fixed point's stored exit on every edge is what its source
    block's settled entry state gives when replayed through the block
    and narrowed for the edge, field for field: no edge keeps a state
    from an earlier walk. Two edges to one block carry the join."""
    checked = 0
    for function in all_fixture_functions():
        fx = function.analysis.fixed_point
        if fx is None:
            continue
        for block, edges in fx.edge_states.items():
            first, last = fx.blocks[block]
            ins = fx.instructions[last]
            exit_state = state_after(fx, ins.address)
            if exit_state is None:
                continue
            expected = {}
            if ins.kind is InstructionKind.COND_BRANCH:
                taken, fall = _narrow_for_branch(exit_state, ins, fx.ctx)
                for target, kind in fx.successors[block]:
                    edge = taken if kind == "conditional" else fall
                    expected[target] = expected[target].joined_with(edge) if target in expected else edge
            else:
                for target, _kind in fx.successors.get(block, ()):
                    expected[target] = exit_state
            for target, state in edges.items():
                where = f"{function.build} {function.fixture} {function.name} edge {block}->{target}"
                assert state_to_dict(state) == state_to_dict(expected[target]), where
                checked += 1
    assert checked > 5000


def test_a_loop_that_changes_only_a_parameter_source_settles_on_the_join():
    """The loop hands x4 to the callee on the first iteration and x5's
    entry value on every later one. The two values differ only in the
    parameter they came from, and the fixed point must still re-walk
    the loop: the call cannot read argument 0 as parameter 4's pointer."""
    assembly = """head:
cmp x0, #0
b.eq out
mov x0, x4
bl helper
mov x4, x5
b head
out:
ret
"""
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, {"helper": 0x2000}, AAPCS64)
    assert analysis.converged, analysis.reason
    (observation,) = analysis.observations
    argument = observation.arguments[0]
    assert not (isinstance(argument, Pointer) and argument.region == Region(RegionKind.PARAM, 4))
    assert observation.state.read_register("x0").param_source is None


def test_replay_does_not_change_the_fixed_point():
    """Running the replays leaves the analysis exactly as it was: the
    serialised form is byte-identical after a full replay pass."""
    functions = list(fixture_functions("linux-x86_64-gnu/plain-O0"))
    before = [analysis_to_json(f.analysis) for f in functions]
    for function in functions:
        analysis = function.analysis
        if analysis.fixed_point is None:
            continue
        for instruction in analysis.fixed_point.instructions:
            state_before(analysis.fixed_point, instruction.address, function.call_names)
            state_after(analysis.fixed_point, instruction.address, function.call_names)
        flag = analysis.fixed_point.ctx.in_entry_block
        replay_path(analysis.fixed_point)
        replay_paths(analysis.fixed_point)
        assert analysis.fixed_point.ctx.in_entry_block == flag
    after = [analysis_to_json(f.analysis) for f in functions]
    assert before == after


# bin13's frame facts, read off the source and llvm-objdump of each
# build. Offsets are relative to the stack pointer at function entry:
# rbp sits at entry-0x8 on x86-64, and x29 at entry-0x10 (-O0) or
# entry-0x20 (-O2) on AArch64. Per function: the constants stored
# before the fill_head call, the slots of p the callee may write, and
# the slots of the other object, which it cannot reach.
BIN13_FRAMES = {
    "linux-x86_64-gnu/plain-O0": {
        # movl $11, -0xc(%rbp); movl $22, -0x8(%rbp); leaq -0xc(%rbp), %rdi
        "callee_writes_the_object_it_reaches": ({(-0x14, 4): 11, (-0x10, 4): 22}, [(-0x14, 4), (-0x10, 4)], {}),
        # other at rbp-0xc/-0x8 (41, 42), p.head at rbp-0x14 (11), &p = rbp-0x14
        "callee_cannot_reach_the_other_object": (
            {(-0x14, 4): 41, (-0x10, 4): 42, (-0x1C, 4): 11},
            [(-0x1C, 4)],
            {(-0x14, 4): 41, (-0x10, 4): 42},
        ),
    },
    "linux-x86_64-gnu/plain-O2": {
        # The store of 11 is dead (fill_head overwrites it): only
        # movl $22, -0xc(%rbp) is left, and &p = rbp-0x10.
        "callee_writes_the_object_it_reaches": ({(-0x14, 4): 22}, [(-0x14, 4)], {}),
    },
    "linux-aarch64-gnu/plain-O0": {
        # sp = entry-0x20: str w8, [sp, #4] (11); str w8, [sp, #8] (22); add x0, sp, #4
        "callee_writes_the_object_it_reaches": ({(-0x1C, 4): 11, (-0x18, 4): 22}, [(-0x1C, 4), (-0x18, 4)], {}),
        # stur [x29, #-0xc] (41), stur [x29, #-0x8] (42), str [sp, #0xc] (11), &p = sp+0xc
        "callee_cannot_reach_the_other_object": (
            {(-0x1C, 4): 41, (-0x18, 4): 42, (-0x24, 4): 11},
            [(-0x24, 4)],
            {(-0x1C, 4): 41, (-0x18, 4): 42},
        ),
    },
    "linux-aarch64-gnu/plain-O2": {
        # str w8, [x29, #0x1c] (22) with x29 = entry-0x20; &p = x29+0x18
        "callee_writes_the_object_it_reaches": ({(-0x4, 4): 22}, [(-0x4, 4)], {}),
    },
}


def _bin13(build: str, name: str):
    return next(
        f for f in fixture_functions(build) if f.fixture == "bin13_callee_frame_write" and f.name == name
    )


def _constant(state, key):
    content = state.frame_slots.get(key)
    return content.as_constant() if content is not None and not isinstance(content, Pointer) else None


@pytest.mark.parametrize(
    "build, name",
    [(build, name) for build, functions in BIN13_FRAMES.items() for name in functions],
)
def test_the_callee_write_invalidates_the_object_it_reaches_and_no_other(build, name):
    """bin13: the caller stores constants into p, hands &p to fill_head,
    which writes p.head through it, and reads p after the call. Every
    slot of p goes unknown at the call; the other object, above p and
    out of the escape's reach, keeps its constants."""
    stored, written, kept = BIN13_FRAMES[build][name]
    function = _bin13(build, name)
    analysis = function.analysis
    assert analysis.converged, analysis.reason
    (observation,) = [o for o in analysis.observations if o.call_name == "fill_head"]
    assert {key: _constant(observation.state, key) for key in stored} == stored
    after = state_after(analysis.fixed_point, observation.address)
    assert {key: _constant(after, key) for key in written} == dict.fromkeys(written)
    assert {key: _constant(after, key) for key in kept} == kept


# The no-return calls of bin13, read off llvm-objdump: abort through the
# PLT, the call through the volatile pointer, and quick_exit, which is
# an ordinary call at -O0 and a tail jump at -O2.
BIN13_CALLS = {
    "linux-x86_64-gnu/plain-O0": {"abort": 0x1751, "indirect": 0x1790, "quick_exit": (0x17AE, "call")},
    "linux-x86_64-gnu/plain-O2": {"abort": 0x171F, "indirect": 0x174C, "quick_exit": (0x1765, "jump")},
    "linux-aarch64-gnu/plain-O0": {"abort": 0x107A4, "indirect": 0x107EC, "quick_exit": (0x1081C, "call")},
    "linux-aarch64-gnu/plain-O2": {"abort": 0x10724, "indirect": 0x10750, "quick_exit": (0x10764, "jump")},
}


@pytest.mark.parametrize("build", list(BIN13_CALLS))
def test_a_no_return_import_ends_its_path_in_the_state(build):
    """abort through the PLT: the import tables mark it, nothing flows
    past it, and the walked paths end there or at the other branch's
    return."""
    address = BIN13_CALLS[build]["abort"]
    function = _bin13(build, "stops_after_direct_call")
    analysis = function.analysis
    observation = analysis.observation_at(address)
    assert observation is not None and observation.call_name == "abort"
    assert state_after(analysis.fixed_point, address) is None
    enumeration = replay_paths(analysis.fixed_point)
    assert enumeration.exhausted, enumeration.dropped
    assert sorted(path.end_reason for path in enumeration.paths) == ["no-return call", "return"]


@pytest.mark.parametrize("build", list(BIN13_CALLS))
def test_a_call_through_a_writable_pointer_is_not_no_return(build):
    """The call through ``leave`` reads a pointer the program may change
    (it is volatile and writable), so nothing proves the callee never
    returns: the path goes on past the call."""
    address = BIN13_CALLS[build]["indirect"]
    function = _bin13(build, "stops_after_indirect_call")
    analysis = function.analysis
    assert analysis.observation_at(address) is not None
    assert state_after(analysis.fixed_point, address) is not None
    enumeration = replay_paths(analysis.fixed_point)
    assert enumeration.exhausted, enumeration.dropped
    assert {path.end_reason for path in enumeration.paths} == {"return"}


@pytest.mark.parametrize("build", list(BIN13_CALLS))
def test_quick_exit_ends_the_path_as_a_call_or_a_tail_jump(build):
    """quick_exit is called at -O0 and tail-jumped to at -O2; either way
    the observation names it and the one path ends at it."""
    address, form = BIN13_CALLS[build]["quick_exit"]
    function = _bin13(build, "tail_jump_to_no_return")
    analysis = function.analysis
    observation = analysis.observation_at(address)
    assert observation is not None and observation.call_name == "quick_exit"
    assert state_after(analysis.fixed_point, address) is None
    enumeration = replay_paths(analysis.fixed_point)
    assert enumeration.exhausted, enumeration.dropped
    expected = "no-return call" if form == "call" else "tail call"
    assert [path.end_reason for path in enumeration.paths] == [expected]


def test_replayed_states_read_off_the_disassembly():
    """Per-instruction states of two fixture functions, each value read
    off the source and the build's disassembly and written here as a
    literal.

    ``bad_truncated_length`` (x86-64 -O0) truncates its length to 16
    bits, allocates, keeps the pointer in a frame slot, and copies with
    the original length. ``bad_read_count_too_big`` (AArch64 -O0) reads
    128 bytes into a 64-byte buffer. The rows name the state before
    each instruction: the stack pointer's frame offset, the frame
    slots, and the registers the instruction reads.
    """
    checked = 0
    for function in fixture_functions("linux-x86_64-gnu/plain-O0"):
        if function.fixture != "bin03_integer_sizes" or function.name != "bad_truncated_length":
            continue
        fx = function.analysis.fixed_point
        # (address, sp reading, frame slots, register readings)
        rows = [
            (0x1930, "{0}", {}, {}),
            (0x1931, "{-8}", {(-8, 8): "unknown64"}, {}),
            (0x1934, "{-8}", {(-8, 8): "unknown64"}, {"rbp": "frame@{-8}"}),
            (0x1938, "{-56}", {(-8, 8): "unknown64"}, {}),
            (0x193C, "{-56}", {(-24, 8): "unknown64", (-8, 8): "unknown64"}, {}),
            (0x1940, "{-56}", {(-32, 8): "unknown64", (-24, 8): "unknown64", (-8, 8): "unknown64"}, {}),
            (0x1948, "{-56}", {(-34, 2): "unknown16", (-32, 8): "unknown64", (-24, 8): "unknown64"}, {}),
            (0x194C, "{-56}", {}, {"rax": "[0,65535]"}),
            (0x194E, "{-56}", {}, {}),
            (0x1953, "{-56}", {}, {"rax": "heap(6478)@{0}"}),
            (0x1957, "{-56}", {(-48, 8): "heap(6478)@{0}"}, {}),
            (0x1966, "{-56}", {(-16, 8): "{0}", (-48, 8): "heap(6478)@{0}"}, {}),
            (0x1968, "{-56}", {(-48, 8): "heap(6478)@{0}"}, {}),
            (0x1974, "{-56}", {(-48, 8): "heap(6478)@{0}"}, {"rdi": "heap(6478)@{0}"}),
            (0x1981, "{-56}", {(-48, 8): "heap(6478)@{0}"}, {}),
            (0x1985, "{-56}", {}, {}),
            (0x1989, "{-8}", {}, {}),
            (0x198A, "{0}", {}, {"rbp": "unknown64"}),
        ]
        for address, sp, slots, registers in rows:
            state = state_before(fx, address, function.call_names)
            assert state is not None, hex(address)
            assert state.sp_frame_offset.desc() == sp, hex(address)
            for key, desc in slots.items():
                assert state.frame_slots[key].desc() == desc, (hex(address), key)
            for family, desc in registers.items():
                content = state.registers.get(family)
                assert content is not None and content.desc() == desc, (hex(address), family)
        # movzwl then movl %eax, %edi: rdi holds the 16-bit length, so
        # the engine's reading must cover all of [0, 65535].
        length = state_before(fx, 0x194E).read_register("rdi")
        assert all(length.contains(value) for value in (0, 1, 65535))
        checked += len(rows)
    for function in fixture_functions("linux-aarch64-gnu/plain-O0"):
        if function.fixture != "bin01_libc_call_sizes" or function.name != "bad_read_count_too_big":
            continue
        fx = function.analysis.fixed_point
        rows = [
            (0x1113C, "{0}", {}, {}),
            (0x11140, "{-96}", {}, {}),
            (0x11144, "{-96}", {(-16, 8): "unknown64", (-8, 8): "unknown64"}, {}),
            (0x11148, "{-96}", {(-16, 8): "unknown64", (-8, 8): "unknown64"}, {}),
            (0x1114C, "{-96}", {(-20, 4): "unknown32", (-16, 8): "unknown64", (-8, 8): "unknown64"}, {}),
            (0x11150, "{-96}", {}, {}),
            (0x11154, "{-96}", {}, {"x1": "frame@{-84}"}),
            (0x11158, "{-96}", {}, {"x1": "frame@{-84}", "x2": "{128}"}),
            # ``read`` writes at most its count of bytes from the
            # buffer, so the call marks the whole 128-byte range from
            # the buffer unknown, and the 4-byte slot at -20 that the
            # range covers goes with it.
            (0x1115C, "{-96}", {(-84, 128): "unknown1024"}, {}),
            # Its result is -1 or at most that count.
            (0x11160, "{-96}", {(-96, 8): "[-1,128]"}, {}),
            (0x11174, "{-96}", {}, {"x0": "frame@{-84}"}),
            (0x11178, "{-96}", {}, {}),
        ]
        for address, sp, slots, registers in rows:
            state = state_before(fx, address, function.call_names)
            assert state is not None, hex(address)
            assert state.sp_frame_offset.desc() == sp, hex(address)
            for key, desc in slots.items():
                assert state.frame_slots[key].desc() == desc, (hex(address), key)
            for family, desc in registers.items():
                content = state.registers.get(family)
                assert content is not None and content.desc() == desc, (hex(address), family)
        checked += len(rows)
    # Thirty hand-read rows across the two functions and both
    # architectures.
    assert checked == 30


def test_absint_keeps_the_constant_the_engine_invalidates():
    """The straight-line interpreter the stack strings use keeps the
    caller's constant in the slot a callee wrote through a pointer,
    which is the case this engine replaces: the same slot reads unknown
    in the engine's state after the call."""
    from blint.lib.absint import ARM64_MODEL, X86_64_MODEL, interpret, interpret_arm64
    from blint.lib.binary import parse as parse_binary

    cases = [
        (
            "linux-x86_64-gnu/plain-O0",
            "x86_64-linux-gnu",
            interpret,
            X86_64_MODEL,
            ("rbp", -0xC),
        ),
        (
            "linux-aarch64-gnu/plain-O0",
            "aarch64-linux-gnu",
            interpret_arm64,
            ARM64_MODEL,
            ("sp", 4),
        ),
    ]
    for build, _target, runner, model, slot in cases:
        so = FIXTURE_ROOT / build / "binary__bin13_callee_frame_write.so"
        meta = parse_binary(str(so), True)
        records = {r["name"]: r for r in meta["disassembled_functions"].values()}
        assembly = records["callee_writes_the_object_it_reaches"]["assembly"].split("\n")
        state = runner(assembly) if runner is interpret_arm64 else runner(assembly, model)
        # The interpreter still holds the caller's 11 after the call:
        # the callee's write through &p never reached its frame model.
        assert state.slots.get(slot) == 11, (build, slot)
        # The engine's state after the same call holds no constant: the
        # object the callee could write went unknown.
        function = next(
            f
            for f in fixture_functions(build)
            if f.fixture == "bin13_callee_frame_write"
            and f.name == "callee_writes_the_object_it_reaches"
        )
        (observation,) = [o for o in function.analysis.observations if o.call_name == "fill_head"]
        after = state_after(function.analysis.fixed_point, observation.address)
        _stored, written, _kept = BIN13_FRAMES[build]["callee_writes_the_object_it_reaches"]
        assert all(_constant(after, key) is None for key in written), build


def _assembled(arch_target, assembly, labels, convention):
    """One assembled sequence analysed through the production CFG builder."""
    raw = Nyxstone(arch_target).assemble(assembly, address=ASSEMBLY_ENTRY, labels=labels)
    instructions = decode_function_bytes(bytes(raw), address=ASSEMBLY_ENTRY, arch_target=arch_target)
    cfg = build_function_cfg(instructions, ASSEMBLY_ENTRY)
    ctx = TransferContext(arch="aarch64", convention=convention)
    return analyze_cfg(instructions, cfg, ctx, {a: n for n, a in labels.items()}), instructions


def test_a_path_replay_narrows_on_its_decisions():
    """A branch the values cannot decide takes its direction from the
    decisions, and the edge narrows the compared value: the taken edge
    of ``b.lt`` holds the counter below its bound, the fall-through at
    or above it."""
    assembly = """cmp x0, #10
b.lt other
bl helper
b end
nop
other:
mov x9, #1
end:
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    taken = replay_path(analysis.fixed_point, {0x1004: True}, call_names={})
    fall = replay_path(analysis.fixed_point, {0x1004: False}, call_names={})
    taken_x0 = taken.state_at(0x1014).read_register("x0")
    # b.lt is a signed condition, so the taken edge bounds the signed
    # reading, and the parameter's source flag survives.
    assert taken_x0.signed_reading() == (-(2**63), 9, 1)
    assert taken_x0.from_param
    fall_x0 = fall.state_at(0x1008).read_register("x0")
    assert fall_x0.signed_reading() == (10, 2**63 - 1, 1)


def test_a_path_replay_decides_what_the_values_decide():
    """A branch on a constant follows its direction without a decision."""
    assembly = """mov x8, #15
cmp x8, #10
b.lt other
bl helper
b end
nop
other:
mov x9, #1
end:
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    path = replay_path(analysis.fixed_point, call_names={})
    # x8 = 15 is not below 10, so the fall-through runs and the taken
    # block never does.
    assert decision_at(path, 0x1008) is False
    assert path.state_at(0x1018) is None
    assert path.complete


def test_a_path_replay_decides_a_zero_test_by_its_own_sense():
    """cbnz on a register the state proves zero takes the fall-through:
    the decision reads the branch's own operator, not the comparison
    the flags happen to stand for."""
    assembly = """mov x0, #0
cbnz x0, other
bl helper
b end
nop
other:
mov x9, #1
end:
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    path = replay_path(analysis.fixed_point, call_names={})
    assert decision_at(path, 0x1004) is False
    assert path.state_at(0x1014) is None
    assert path.complete


def test_a_path_replay_names_the_branch_it_cannot_decide():
    """A branch on an unknown parameter stops the path and the result
    names the branch, so an unfinished path is never mistaken for a
    walked one."""
    assembly = """cmp x0, #10
b.lt other
bl helper
b end
nop
other:
mov x9, #1
end:
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    path = replay_path(analysis.fixed_point, call_names={})
    assert not path.complete
    assert path.dropped == ["branch at 0x1004 has no decision and the state does not decide it"]


def test_a_decidable_loop_walks_under_its_own_budget():
    """A loop whose counter the values bound walks to its exit without
    hitting the loop budget, and the counter is exact at every entry."""
    assembly = """mov x8, #0
loop:
add x8, x8, #1
cmp x8, #3
b.lt loop
bl helper
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    path = replay_path(analysis.fixed_point, call_names={})
    assert path.complete, path.dropped
    assert path.end_reason == "return"
    # The loop body runs three times, the counter at 0, 1 and 2 before
    # each increment, and the call after the exit reads the exact 3.
    assert [state.read_register("x8").as_constant() for state in path.states_at(0x1004)] == [0, 1, 2]
    assert path.state_at(0x1010).read_register("x8").as_constant() == 3
    assert [(d.address, d.taken) for d in path.decisions] == [(0x100C, True), (0x100C, True), (0x100C, False)]


def test_an_undecidable_loop_hits_its_iteration_budget_and_names_it():
    """A loop whose exit depends on a parameter walks until the loop
    budget stops it, and the result names the loop."""
    assembly = """mov x8, #0
loop:
add x8, x8, #1
cmp x8, x0
b.lt loop
bl helper
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    path = replay_path(
        analysis.fixed_point,
        {0x100C: True},
        call_names={},
        max_loop_iterations=8,
    )
    assert not path.complete
    assert path.dropped == [
        "loop at 0x1004 stopped after 8 iterations (loop budget of 8)"
    ]


def test_a_loop_carried_value_widens_on_its_own_count_and_a_steady_one_stays_exact():
    """The counter keeps growing, so its own change count widens it past
    the exact sets; the cell the loop stores every iteration holds the
    same constant and stays exact."""
    assembly = """mov x8, #0
mov w9, #7
loop:
str w9, [sp, #4]
add x8, x8, #1
cmp x8, x0
b.lt loop
bl helper
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    path = replay_path(
        analysis.fixed_point,
        {0x1014: True},
        call_names={},
        max_loop_iterations=PATH_MAX_LOOP_ITERATIONS,
    )
    # The loop never exits on its own (the bound is the parameter), but
    # the widening keeps the state bounded while the budget holds.
    assert not path.complete
    assert any("loop budget" in dropped for dropped in path.dropped)
    widened = path.state_at(0x1008).read_register("x8")
    assert widened is not None and not widened.is_constant
    # The widening pushed the counter past the exact sets; the slot
    # the loop stores every iteration kept its constant.
    steady = path.state_at(0x1008).read_frame_slot(4, 4)
    assert steady is not None and steady.is_constant and steady.contains(7)


def test_the_path_budget_names_the_paths_it_dropped():
    """An enumeration with a path budget of one walks the first path and
    names the branches where the rest stayed unexplored."""
    assembly = """cmp x0, #1
b.lt other
cmp x0, #2
b.lt other2
bl helper
b end
nop
other2:
mov x9, #2
b end
nop
other:
mov x9, #1
end:
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    enumeration = replay_paths(analysis.fixed_point, call_names={}, max_paths=1)
    assert len(enumeration.paths) == 1
    assert enumeration.paths[0].complete
    assert enumeration.dropped, "the unexplored paths were not named"
    # The taken edge of the first branch is walked first and ends; the
    # fall-through forked there is the one left.
    assert enumeration.dropped == ["branch at 0x1004: 1 edge(s) not walked (path budget)"]
    assert not enumeration.exhausted


def test_a_full_enumeration_walks_every_path():
    """With the budget above the path count, both edges of every
    undecidable branch are walked and nothing is dropped."""
    assembly = """cmp x0, #1
b.lt other
bl helper
b end
nop
other:
mov x9, #1
end:
ret
"""
    labels = {"helper": 0x2000}
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, labels, AAPCS64)
    assert analysis.converged, analysis.reason
    enumeration = replay_paths(analysis.fixed_point, call_names={}, max_paths=8)
    assert len(enumeration.paths) == 2
    assert enumeration.dropped == []
    assert enumeration.exhausted
    # The taken edge is walked first, and each path's recorded
    # decisions walk the same path again.
    assert [[(d.address, d.taken) for d in path.decisions] for path in enumeration.paths] == [
        [(0x1004, True)],
        [(0x1004, False)],
    ]
    for path in enumeration.paths:
        again = replay_path(analysis.fixed_point, path.decisions)
        assert [address for address, _state in again.steps] == [address for address, _state in path.steps]
        assert again.complete




def _assembled_x86(assembly, labels):
    from blint.lib.abi import SYSV_X86_64

    arch_target = "x86_64-linux-gnu"
    raw = Nyxstone(arch_target).assemble(assembly, address=ASSEMBLY_ENTRY, labels=labels)
    instructions = decode_function_bytes(bytes(raw), address=ASSEMBLY_ENTRY, arch_target=arch_target)
    cfg = build_function_cfg(instructions, ASSEMBLY_ENTRY)
    ctx = TransferContext(arch="x86_64", convention=SYSV_X86_64)
    return analyze_cfg(instructions, cfg, ctx, {a: n for n, a in labels.items()}), instructions


@pytest.mark.parametrize("branch", ["je", "jne"])
def test_a_register_tested_against_itself_is_zero_on_the_equal_edge(branch):
    """``test rdi, rdi`` sets ZF when rdi is zero. rdi holds 0 or 5 at the
    test (the two paths into it), so the edge ``je`` takes, and the one
    ``jne`` falls through to, holds rdi = 0; the other edge holds 5."""
    assembly = f"""cmp rsi, 1
je five
xor edi, edi
jmp test_it
five:
mov edi, 5
test_it:
test rdi, rdi
{branch} other
call fall
ret
other:
call taken
ret
"""
    analysis, _instructions = _assembled_x86(assembly, {"fall": 0x2000, "taken": 0x2008})
    assert analysis.converged, analysis.reason
    calls = {o.call_name: o.state.read_register("rdi") for o in analysis.observations}
    zero_edge, other_edge = ("taken", "fall") if branch == "je" else ("fall", "taken")
    assert calls[zero_edge].as_constant() == 0
    assert calls[other_edge].as_constant() == 5


@pytest.mark.parametrize(
    "value, branch, taken",
    [(5, "je", False), (5, "jne", True), (0, "je", True), (0, "jne", False), (-5, "jl", True), (5, "jle", False), (5, "jg", True)],
)
def test_a_path_replay_decides_a_register_tested_against_itself_by_zero(value, branch, taken):
    """The decision after ``test eax, eax`` compares eax with zero, the
    way the processor's flags do, for every condition."""
    assembly = f"""mov eax, {value}
test eax, eax
{branch} other
call fall
ret
other:
call taken_call
ret
"""
    analysis, instructions = _assembled_x86(assembly, {"fall": 0x2000, "taken_call": 0x2008})
    assert analysis.converged, analysis.reason
    path = replay_path(analysis.fixed_point)
    assert path.complete, path.dropped
    assert decision_at(path, instructions[2].address) is taken


def test_a_given_decision_the_values_rule_out_stops_the_path():
    """x8 holds 15, so ``b.lt`` after ``cmp x8, #10`` cannot be taken;
    asking for the taken edge names the branch as infeasible."""
    assembly = """mov x8, #15
cmp x8, #10
b.lt other
bl helper
ret
other:
mov x9, #1
ret
"""
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, {"helper": 0x2000}, AAPCS64)
    path = replay_path(analysis.fixed_point, {0x1008: True})
    assert not path.complete
    assert path.dropped == ["branch at 0x1008: the given direction is infeasible, the values decide the other"]


def test_a_fall_through_that_leaves_the_listing_is_named_not_walked():
    """The listing ends at a conditional branch back to its start, so the
    fall-through has no block: a path along it is not complete, and the
    enumeration says so instead of counting it as a tail call."""
    assembly = """head:
bl helper
cmp x0, #3
b.lt head
"""
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, {"helper": 0x2000}, AAPCS64)
    assert analysis.converged, analysis.reason
    path = replay_path(analysis.fixed_point, {0x1008: False})
    assert not path.complete
    assert path.dropped == ["branch at 0x1008: the fall-through has no block to go to"]
    enumeration = replay_paths(analysis.fixed_point, max_paths=4)
    assert not enumeration.exhausted
    assert all(not path.complete for path in enumeration.paths)


def test_a_block_that_ends_with_no_successor_is_not_a_finished_path():
    """A listing that runs out without a return leaves the path unfinished,
    and the result names the block."""
    assembly = """mov x0, #1
bl helper
nop
"""
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, {"helper": 0x2000}, AAPCS64)
    path = replay_path(analysis.fixed_point)
    assert not path.complete
    assert path.dropped == ["block at 0x1000 ends at 0x1008 with no successor, no return and no no-return call"]


def test_an_enumeration_over_a_loop_that_forks_every_iteration_stops_on_its_budgets():
    """The loop's exit and the branch inside it both depend on a value
    the callee returns, so every iteration doubles the paths. The
    enumeration stops on its shared budgets with the default limits,
    and names the forks it never walked."""
    assembly = """loop:
bl helper
cmp x0, #5
b.lt skip
mov x9, #1
skip:
cmp x0, #7
b.ne loop
ret
"""
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, {"helper": 0x2000}, AAPCS64)
    assert analysis.converged, analysis.reason
    enumeration = replay_paths(analysis.fixed_point)
    assert len(enumeration.paths) <= PATH_MAX_PATHS
    assert enumeration.dropped
    assert not enumeration.exhausted
    small = replay_paths(analysis.fixed_point, max_steps=40)
    assert sum(len(path.steps) for path in small.paths) <= 40
    assert small.dropped


def test_an_enumeration_forks_at_a_jump_table_in_address_order():
    """A table jump with three targets forks into three paths, the
    lowest target first, and each path records the target it took."""
    assembly = """br x9
case0:
mov x0, #0
ret
case1:
mov x0, #1
ret
case2:
mov x0, #2
ret
"""
    arch_target = "aarch64-linux-gnu"
    raw = Nyxstone(arch_target).assemble(assembly, address=ASSEMBLY_ENTRY, labels={})
    instructions = decode_function_bytes(bytes(raw), address=ASSEMBLY_ENTRY, arch_target=arch_target)
    starts = [0x1000, 0x1004, 0x100C, 0x1014]
    end = instructions[-1].address + instructions[-1].size
    # The table the CFG builder would resolve from the binary's data,
    # given here as the block graph: block 0 jumps to the three cases.
    cfg = {
        "blocks": [
            {"start": f"{start:#x}", "end": f"{stop:#x}"} for start, stop in zip(starts, [*starts[1:], end])
        ],
        "edges": [{"src": 0, "dst": case, "kind": "jump_table"} for case in (3, 1, 2)],
    }
    analysis = analyze_cfg(instructions, cfg, TransferContext(arch="aarch64", convention=AAPCS64), {})
    assert analysis.converged, analysis.reason
    enumeration = replay_paths(analysis.fixed_point)
    assert enumeration.exhausted
    assert [[(d.address, d.target) for d in path.decisions] for path in enumeration.paths] == [
        [(0x1000, 0x1004)],
        [(0x1000, 0x100C)],
        [(0x1000, 0x1014)],
    ]
    assert [path.state_at(path.steps[-1][0]).read_register("x0").as_constant() for path in enumeration.paths] == [
        0,
        1,
        2,
    ]
    single = replay_path(analysis.fixed_point)
    assert single.dropped == ["jump table at 0x1000 has no decision"]
    chosen = replay_path(analysis.fixed_point, enumeration.paths[1].decisions)
    assert chosen.complete


@pytest.mark.parametrize(
    "value, branch, taken",
    [
        (5, "b.hi", False),
        (5, "b.hs", False),
        (0, "b.hs", False),
        (5, "b.lo", True),
        (0, "b.lo", True),
        (5, "b.ls", True),
        (5, "b.eq", False),
        (0, "b.eq", True),
        (-5, "b.lt", True),
        (5, "b.gt", True),
    ],
)
def test_a_path_replay_decides_an_aarch64_tst_by_its_flags(value, branch, taken):
    """``tst x0, x0`` sets Z and N for x0 and clears C and V. AArch64's
    carry means "not below", so hi and hs are never taken and lo and ls
    always are, whatever x0 holds; the signed conditions and the
    equalities compare x0 with zero."""
    assembly = f"""mov x0, #{value}
tst x0, x0
{branch} other
bl fall
ret
other:
bl taken_call
ret
"""
    analysis, _instructions = _assembled(
        "aarch64-linux-gnu", assembly, {"fall": 0x2000, "taken_call": 0x2008}, AAPCS64
    )
    assert analysis.converged, analysis.reason
    path = replay_path(analysis.fixed_point)
    assert path.complete, path.dropped
    assert decision_at(path, 0x1008) is taken


def test_an_indirect_jump_with_no_resolved_targets_is_not_a_finished_path():
    """``br x9`` with no table behind it and no named slot: every block is
    reached, so the fixed point takes it as a jump out of the function,
    but nothing proves that, and the path replay does not count it as
    finished, so the enumeration is not exhausted."""
    assembly = """cmp x0, #2
b.hi out
br x9
out:
ret
"""
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, {}, AAPCS64)
    assert analysis.converged, analysis.reason
    enumeration = replay_paths(analysis.fixed_point)
    assert not enumeration.exhausted
    reasons = sorted((path.end_reason or path.dropped[0]) for path in enumeration.paths)
    assert reasons == ["indirect jump at 0x1008 has no resolved targets", "return"]


def test_a_decision_trail_must_match_the_path_it_replays():
    """A trail is the record of one path: decisions left over at the end,
    one at the wrong address, or a table decision at a conditional
    branch each leave the path unfinished and say so."""
    assembly = """cmp x0, #1
b.lt other
bl helper
ret
other:
mov x9, #1
ret
"""
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, {"helper": 0x2000}, AAPCS64)
    fx = analysis.fixed_point
    from blint.lib.memsafe.replay import Decision

    leftover = replay_path(fx, [Decision(0x1004, taken=True), Decision(0x1004, taken=False)])
    assert not leftover.complete
    assert leftover.dropped == ["the path ended with 1 given decision(s) not used"]
    elsewhere = replay_path(fx, [Decision(0x2004, taken=True)])
    assert elsewhere.dropped == ["the given decision for 0x2004 does not match the path at 0x1004"]
    table = replay_path(fx, [Decision(0x1004, target=0x1010)])
    assert table.dropped == ["the given decision for 0x1004 does not match the path at 0x1004"]
    assert replay_path(fx, [Decision(0x1004, taken=True)]).complete


def test_a_conditional_jump_into_the_middle_of_an_instruction_is_not_a_tail_call():
    """``je`` to an address inside the ``mov`` before it lands in the
    function on no instruction start: the taken edge is no exit, and
    the enumeration is not exhausted."""
    from blint.lib.abi import SYSV_X86_64

    arch_target = "x86_64-linux-gnu"
    raw = Nyxstone(arch_target).assemble(
        "mov eax, 0x12345678\ntest edi, edi\nje mid\nret\n", address=ASSEMBLY_ENTRY, labels={"mid": 0x1002}
    )
    instructions = decode_function_bytes(bytes(raw), address=ASSEMBLY_ENTRY, arch_target=arch_target)
    cfg = build_function_cfg(instructions, ASSEMBLY_ENTRY)
    analysis = analyze_cfg(instructions, cfg, TransferContext(arch="x86_64", convention=SYSV_X86_64), {})
    enumeration = replay_paths(analysis.fixed_point)
    assert not enumeration.exhausted
    assert sorted(path.end_reason or path.dropped[0] for path in enumeration.paths) == [
        "branch at 0x1007: the taken edge has no block to go to",
        "return",
    ]


def test_an_unread_jump_table_leaves_the_function_not_assessed():
    """A switch whose table the CFG cannot read (no memory view is
    given here) reaches its case block by no path. The fixed point
    would claim the default's 7 at the join, so the function is not
    assessed and keeps no states."""

    assembly = """push rbp
mov rbp, rsp
sub rsp, 0x20
cmp edi, 1
ja dflt
mov eax, edi
lea rcx, [rip + 0x100]
movsxd rax, dword ptr [rcx + rax*4]
add rax, rcx
jmp rax
case0:
mov dword ptr [rbp - 0x10], 5
jmp join
dflt:
mov dword ptr [rbp - 0x10], 7
join:
call probe
add rsp, 0x20
pop rbp
ret
"""
    analysis, instructions = _assembled_x86(assembly, {"probe": 0x3000})
    jump = next(ins for ins in instructions if ins.kind is InstructionKind.INDIRECT_JUMP)
    assert not analysis.converged
    assert analysis.reason == f"unresolved indirect jump at {jump.address:#x}"
    assert analysis.fixed_point is None and analysis.observations == []


@pytest.mark.parametrize("build", ["linux-x86_64-gnu/plain-O0", "linux-x86_64-gnu/plain-O2"])
def test_the_engine_reads_a_fixture_jump_table_through_the_binary(build):
    """bin07's good_switch_slots switches through a table in .rodata.
    The engine reads it through the binary's memory, so every block of
    the function is reached and every path ends at the return."""
    function = next(
        f for f in fixture_functions(build) if f.fixture.startswith("bin07") and f.name == "good_switch_slots"
    )
    fx = function.analysis.fixed_point
    assert fx is not None, function.analysis.reason
    assert set(fx.entry_states) == set(range(len(fx.blocks)))
    enumeration = replay_paths(fx)
    assert enumeration.exhausted, enumeration.dropped
    assert {path.end_reason for path in enumeration.paths} == {"return"}


def test_a_path_ends_at_a_local_function_that_never_returns():
    """bin08 x86-64 -O2 links the C++ runtime in, so ``__cxa_throw`` is a
    local function the CFG knows never returns. Paths end at its calls
    as no-return calls, never as blocks with no successor."""
    ended_at_throw = 0
    for function in fixture_functions("linux-x86_64-gnu/plain-O2"):
        if function.fixture != "bin08_cpp_families" or function.analysis.fixed_point is None:
            continue
        fx = function.analysis.fixed_point
        for path in replay_paths(fx).paths:
            last = fx.instructions[fx.index_of[path.steps[-1][0]]] if path.steps else None
            if last is None or last.kind is not InstructionKind.CALL:
                continue
            if function.call_names.get(last.target) == "__cxa_throw":
                assert path.complete and path.end_reason == "no-return call", (function.name, path.dropped)
                ended_at_throw += 1
    assert ended_at_throw > 0


def test_an_enumeration_with_no_budget_says_it_walked_nothing():
    assembly = "mov x0, #1\nret\n"
    analysis, _instructions = _assembled("aarch64-linux-gnu", assembly, {}, AAPCS64)
    for limits in ({"max_paths": 0}, {"max_steps": 0}):
        enumeration = replay_paths(analysis.fixed_point, **limits)
        assert enumeration.paths == []
        assert not enumeration.exhausted
        assert len(enumeration.dropped) == 1
        assert enumeration.dropped[0].startswith("no path walked from the entry")


def test_alignment_padding_after_a_tail_jump_is_no_jump_target():
    """A tail jump through a table of function pointers, followed by the
    nop padding up to the next function: the padding is reached by no
    path but is no target, so the function stays assessed."""
    assembly = """push rbp
mov rbp, rsp
and edi, 1
lea rcx, [rip + 0x850]
mov edi, esi
pop rbp
jmp qword ptr [rcx + 8*rax]
nop word ptr cs:[rax + rax]
"""
    analysis, _instructions = _assembled_x86(assembly, {})
    assert analysis.converged, analysis.reason
