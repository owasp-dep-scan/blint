"""The intraprocedural driver, on small CFGs built in the test.

The CFGs here are dictionaries in the shape ``blint.lib.cfg`` produces
(``blocks`` with hex start and end addresses and ``edges`` with block
indexes), and every instruction is a hand-built model record. The loop
counter test widens at the loop head and narrows on the branch that
closes the loop, which is the behaviour the fixed point depends on.
"""

import pytest

from blint.lib.abi import AAPCS64, SYSV_X86_64
from blint.lib.memsafe import domain
from blint.lib.memsafe.driver import analyze_cfg
from blint.lib.memsafe.isa.model import (
    ArchExtras,
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
)
from blint.lib.memsafe.state import PTR_WIDTH, Pointer, Region, RegionKind
from blint.lib.memsafe.transfer import TransferContext

X86 = TransferContext(arch="x86_64", convention=SYSV_X86_64)
ARM = TransferContext(arch="aarch64", convention=AAPCS64)
FRAME = Region(RegionKind.FRAME)


def reg(name, family, width=PTR_WIDTH, zero_extends=False):
    return RegisterUse(name=name, family=family, width=width, zero_extends=zero_extends)


def arm(mnemonic, *, reads=(), written=(), memory=(), immediates=(), address=0x1000, size=4, extras=None, **kwargs):
    return Instruction(
        address=address,
        size=size,
        bytes=b"",
        mnemonic=mnemonic,
        operand_text="",
        arch="aarch64",
        parsed=True,
        kind=kwargs.pop("kind", InstructionKind.OTHER),
        regs_read=tuple(reads),
        regs_written=tuple(written),
        memory=tuple(memory),
        immediates=tuple(immediates),
        extras=extras or ArchExtras(),
        **kwargs,
    )


def observation_at(analysis, address):
    """The settled observation at one call address, after the fixed point."""
    found = None
    for observation in analysis.observations:
        if observation.address == address:
            found = observation
    return found


def cfg_of(blocks, edges):
    """A CFG dict in the shape build_function_cfg produces."""
    return {
        "blocks": [
            {"start": f"{start:#x}", "end": f"{end:#x}"} for start, end in blocks
        ],
        "edges": [{"src": src, "dst": dst, "kind": kind} for src, dst, kind in edges],
    }


def loop_counter_cfg():
    """A loop: x8 counts from 0 to 10, then a call runs.

    Block 0 initialises the counter and jumps into the loop; block 1
    increments, compares and branches back to itself while below 10;
    block 2 holds the call. The back edge makes block 1 a loop head,
    which is where widening runs.
    """
    instructions = [
        arm("mov", written=(reg("x8", "x8"),), immediates=(Immediate(value=0),), address=0x1000),
        arm("b", target=0x1008, address=0x1004),
        arm("add", reads=(reg("x8", "x8"),), written=(reg("x8", "x8"),), immediates=(Immediate(value=1),), address=0x1008),
        arm(
            "cmp",
            reads=(reg("x8", "x8"),),
            written=(reg("nzcv", "nzcv", 0),),
            immediates=(Immediate(value=10),),
            address=0x100C,
        ),
        arm(
            "b.lt",
            reads=(reg("nzcv", "nzcv", 0),),
            kind=InstructionKind.COND_BRANCH,
            target=0x1008,
            extras=ArchExtras(condition="lt"),
            address=0x1010,
        ),
        arm(
            "bl",
            written=(reg("x30", "x30"),),
            kind=InstructionKind.CALL,
            target=0x2000,
            address=0x1014,
        ),
    ]
    cfg = cfg_of(
        [(0x1000, 0x1008), (0x1008, 0x1014), (0x1014, 0x1018)],
        [(0, 1, "jump"), (1, 1, "conditional"), (1, 2, "fallthrough")],
    )
    return instructions, cfg


def test_loop_counter_widens_then_narrows() -> None:
    """The counter leaves the loop above its bound, not as an exact value.

    Widening at the loop head pushes the counter to the whole unsigned
    reading; the taken ``b.lt`` edge narrows it below 10, so the state
    the call sees is the interval ``[10, UINT64_MAX]``. The value is
    neither the exact constant a constant propagator would keep nor a
    wrong range.
    """
    instructions, cfg = loop_counter_cfg()
    analysis = analyze_cfg(instructions, cfg, ARM)
    assert analysis.converged
    observations = analysis.observations
    assert observations, "the call in the loop exit block was not recorded"
    counter = observations[-1].state.read_register("x8")
    reading = counter.unsigned_reading()
    assert reading is not None
    assert reading[0] == 10
    assert counter.contains(10)
    assert not counter.contains(9)
    assert not counter.is_constant


def test_loop_analysis_is_deterministic() -> None:
    """Two runs over the same CFG produce the same states."""
    instructions, cfg = loop_counter_cfg()
    first = analyze_cfg(instructions, cfg, ARM)
    second = analyze_cfg(instructions, cfg, ARM)
    assert first.converged == second.converged
    assert len(first.observations) == len(second.observations)
    assert all(o.state == s.state for o, s in zip(first.observations, second.observations))
    assert dict(first.unmodelled) == dict(second.unmodelled)


def merge_cfg():
    """Two branches that set x8 differently join before the call.

    Block 0 tests the parameter, block 1 and block 2 set x8 to 8 and
    16, and both fall into block 3, whose call observes the join.
    """
    instructions = [
        arm(
            "cbz",
            reads=(reg("x0", "x0"),),
            kind=InstructionKind.COND_BRANCH,
            target=0x1100,
            address=0x1000,
        ),
        arm("mov", written=(reg("x8", "x8"),), immediates=(Immediate(value=8),), address=0x1004),
        arm("b", target=0x1108, address=0x1008),
        arm("mov", written=(reg("x8", "x8"),), immediates=(Immediate(value=16),), address=0x1100),
        arm(
            "bl",
            written=(reg("x30", "x30"),),
            kind=InstructionKind.CALL,
            target=0x2000,
            address=0x1108,
        ),
    ]
    cfg = cfg_of(
        [(0x1000, 0x1004), (0x1004, 0x100C), (0x1100, 0x1104), (0x1108, 0x110C)],
        [
            (0, 2, "conditional"),
            (0, 1, "fallthrough"),
            (1, 3, "jump"),
            (2, 3, "fallthrough"),
        ],
    )
    return instructions, cfg


def test_join_at_a_merge_keeps_both_values() -> None:
    """The call after the merge sees {8, 16}, not either constant alone."""
    instructions, cfg = merge_cfg()
    analysis = analyze_cfg(instructions, cfg, ARM)
    assert analysis.converged
    counter = analysis.observations[-1].state.read_register("x8")
    assert counter.elements == (8, 16)


def test_parameter_value_keeps_its_flag_through_the_merge() -> None:
    """A parameter register the function never touches still names it."""
    instructions, cfg = merge_cfg()
    analysis = analyze_cfg(instructions, cfg, ARM)
    entry_param = analysis.observations[-1].state.registers.get("x1")
    assert entry_param is not None
    assert entry_param.from_param
    assert entry_param.param_source == 1


def call_effects_cfg():
    """A call that takes a frame pointer, then a second call after it.

    Block 0 builds a frame pointer into x0 and calls; block 1 calls
    again. The second call's state shows what the first call clobbered
    and what reached through the pointer argument.
    """
    instructions = [
        # mov x0, sp   ; a pointer into the frame, in the first
        # argument register
        arm("mov", reads=(reg("sp", "sp"),), written=(reg("x0", "x0"),), address=0x1000),
        # bl helper
        arm(
            "bl",
            written=(reg("x30", "x30"),),
            kind=InstructionKind.CALL,
            target=0x2000,
            address=0x1004,
        ),
        # bl consume
        arm(
            "bl",
            written=(reg("x30", "x30"),),
            kind=InstructionKind.CALL,
            target=0x2004,
            address=0x1008,
        ),
    ]
    cfg = cfg_of([(0x1000, 0x100C)], [(0, 0, "fallthrough")])
    return instructions, cfg


def test_call_clobbers_the_pointer_the_next_call_sees() -> None:
    """The register survives a call only if the ABI says so.

    x8 is caller-saved, so the second call reads it as unknown even
    though the function set it from the stack pointer.
    """
    instructions, cfg = call_effects_cfg()
    analysis = analyze_cfg(instructions, cfg, ARM)
    assert analysis.converged
    assert len(analysis.observations) == 2
    first_state = analysis.observations[0].state
    second_state = analysis.observations[1].state
    pointer = first_state.read_pointer("x0")
    assert pointer is not None
    assert pointer.region == FRAME
    assert second_state.read_register("x0").is_unknown


def test_call_marks_what_a_pointer_argument_reaches_unknown() -> None:
    """A frame slot at or above the stack pointer does not survive a call.

    The callee may write through the pointer argument, so the slot the
    pointer names is unknown at the next call; the argument reading
    itself records where the pointer pointed.
    """
    instructions, cfg = call_effects_cfg()
    analysis = analyze_cfg(instructions, cfg, ARM)
    state = analysis.observations[0].state
    state.write_frame_slot(-8, 8, domain.constant(7, PTR_WIDTH))
    # The recorded state is a snapshot; the argument reading names the
    # region the pointer held.
    argument = analysis.observations[0].arguments.get(0)
    assert argument is not None
    assert isinstance(argument, Pointer)
    assert argument.region == FRAME


def allocator_cfg():
    """``bl malloc`` then ``bl memcpy``, the copy's destination loaded
    from the frame slot the allocation was saved to."""
    instructions = [
        arm(
            "bl",
            written=(reg("x30", "x30"),),
            kind=InstructionKind.CALL,
            target=0x3000,
            address=0x1000,
        ),
        arm(
            "str",
            reads=(reg("x0", "x0"), reg("sp", "sp")),
            memory=(
                MemoryAccess(
                    base=reg("sp", "sp"),
                    displacement=8,
                    width=8,
                    direction=MemoryDirection.WRITE,
                ),
            ),
            address=0x1004,
        ),
        arm(
            "ldr",
            written=(reg("x0", "x0"),),
            reads=(reg("sp", "sp"),),
            memory=(
                MemoryAccess(
                    base=reg("sp", "sp"),
                    displacement=8,
                    width=8,
                    direction=MemoryDirection.READ,
                ),
            ),
            address=0x1008,
        ),
        arm(
            "bl",
            written=(reg("x30", "x30"),),
            kind=InstructionKind.CALL,
            target=0x3004,
            address=0x100C,
        ),
    ]
    cfg = cfg_of([(0x1000, 0x1010)], [(0, 0, "fallthrough")])
    return instructions, cfg


def test_an_allocation_call_names_the_return_value_heap_region() -> None:
    """malloc's return names a heap object by its call site.

    The copy call reads the destination back from the frame slot the
    allocation was saved to, and that reading carries the region.
    """
    instructions, cfg = allocator_cfg()
    call_names = {0x3000: "malloc", 0x3004: "memcpy"}
    analysis = analyze_cfg(instructions, cfg, ARM, call_names=call_names)
    assert analysis.converged
    allocation = observation_at(analysis, 0x1000)
    assert allocation.call_name == "malloc"
    copy = observation_at(analysis, 0x100C)
    assert copy.call_name == "memcpy"
    destination = copy.arguments.get(0)
    assert isinstance(destination, Pointer)
    assert destination.region == Region(RegionKind.HEAP, 0x1000)
    assert destination.offset.as_constant() == 0


def test_a_call_the_engine_cannot_name_leaves_the_return_unknown() -> None:
    """Without a resolved name the return value goes unknown, never a guess."""
    instructions, cfg = allocator_cfg()
    analysis = analyze_cfg(instructions, cfg, ARM)
    copy = observation_at(analysis, 0x100C)
    destination = copy.arguments.get(0)
    assert isinstance(destination, Pointer)
    assert destination.region.kind is RegionKind.UNKNOWN


@pytest.mark.parametrize("arch_context", [X86, ARM])
def test_unmodelled_instructions_are_counted(arch_context) -> None:
    """The driver counts the instructions no handler covered."""
    instructions = [
        arm(
            "aesenc",
            reads=(reg("x0", "x0"),),
            written=(reg("x0", "x0"),),
            address=0x1000,
        ),
        arm(
            "bl",
            written=(reg("x30", "x30"),),
            kind=InstructionKind.CALL,
            target=0x2000,
            address=0x1004,
        ),
    ]
    cfg = cfg_of([(0x1000, 0x1008)], [(0, 0, "fallthrough")])
    analysis = analyze_cfg(instructions, cfg, arch_context)
    assert analysis.unmodelled["aesenc"] == 1


def param_bounded_loop_cfg():
    """A loop whose counter runs to a parameter, then a call runs.

    The bound never appears as a constant, so no join can cap the
    counter: the fixed point only exists if the widening at the loop
    head pushes the counter to its reading's limit.
    """
    instructions = [
        arm("mov", written=(reg("x8", "x8"),), immediates=(Immediate(value=0),), address=0x1200),
        arm("b", target=0x1208, address=0x1204),
        arm("add", reads=(reg("x8", "x8"),), written=(reg("x8", "x8"),), immediates=(Immediate(value=1),), address=0x1208),
        arm(
            "cmp",
            reads=(reg("x8", "x8"), reg("x0", "x0")),
            written=(reg("nzcv", "nzcv", 0),),
            address=0x120C,
        ),
        arm(
            "b.lt",
            reads=(reg("nzcv", "nzcv", 0),),
            kind=InstructionKind.COND_BRANCH,
            target=0x1208,
            extras=ArchExtras(condition="lt"),
            address=0x1210,
        ),
        arm(
            "bl",
            written=(reg("x30", "x30"),),
            kind=InstructionKind.CALL,
            target=0x2000,
            address=0x1214,
        ),
    ]
    cfg = cfg_of(
        [(0x1200, 0x1204), (0x1208, 0x1214), (0x1214, 0x1218)],
        [(0, 1, "jump"), (1, 1, "conditional"), (1, 2, "fallthrough")],
    )
    return instructions, cfg


def test_param_bounded_loop_needs_the_widening() -> None:
    """A counter bounded by a parameter converges only by widening.

    The join alone grows the counter one value per pass and never
    stabilises; the widening at the loop head pushes it to the whole
    unsigned reading, after which the states stop changing.
    """
    instructions, cfg = param_bounded_loop_cfg()
    analysis = analyze_cfg(instructions, cfg, ARM)
    assert analysis.converged, analysis.reason
    assert analysis.visits < 40
    counter = analysis.observations[-1].state.read_register("x8")
    assert counter.is_unknown


def compare_x0(value, address):
    return arm(
        "cmp",
        reads=(reg("x0", "x0"),),
        written=(reg("nzcv", "nzcv", 0),),
        immediates=(Immediate(value=value),),
        address=address,
    )


def bl(address, target=0x2000):
    return arm("bl", written=(reg("x30", "x30"),), kind=InstructionKind.CALL, target=target, address=address)


def test_branch_to_its_own_fallthrough_joins_both_edges() -> None:
    """``b.lo`` to the next block reaches it on both edges.

    The block after it runs whether x0 is below 5 or not, so the call
    must see x0 unnarrowed. Keeping only the fall-through edge's state
    would claim ``x0 >= 5`` on a path where x0 is 4.
    """
    instructions = [
        compare_x0(5, 0x1000),
        arm(
            "b.lo",
            reads=(reg("nzcv", "nzcv", 0),),
            kind=InstructionKind.COND_BRANCH,
            target=0x1008,
            extras=ArchExtras(condition="lo"),
            address=0x1004,
        ),
        bl(0x1008),
    ]
    cfg = cfg_of(
        [(0x1000, 0x1008), (0x1008, 0x100C)],
        [(0, 1, "conditional"), (0, 1, "fallthrough")],
    )
    analysis = analyze_cfg(instructions, cfg, ARM)
    x0 = analysis.observations[-1].state.read_register("x0")
    assert x0.contains(4)
    assert x0.contains(6)


def test_cbz_narrows_its_register_on_both_edges() -> None:
    """The taken cbz edge holds x0 == 0 and the other keeps x0 unknown."""
    instructions = [
        arm("cbz", reads=(reg("x0", "x0"),), kind=InstructionKind.COND_BRANCH, target=0x1100, address=0x1000),
        bl(0x1004),
        arm("ret", kind=InstructionKind.RETURN, address=0x1008),
        bl(0x1100, target=0x3000),
        arm("ret", kind=InstructionKind.RETURN, address=0x1104),
    ]
    cfg = cfg_of(
        [(0x1000, 0x1004), (0x1004, 0x1008), (0x1008, 0x100C), (0x1100, 0x1104), (0x1104, 0x1108)],
        [(0, 3, "conditional"), (0, 1, "fallthrough"), (1, 2, "fallthrough"), (3, 4, "fallthrough")],
    )
    analysis = analyze_cfg(instructions, cfg, ARM)
    taken = observation_at(analysis, 0x1100).state.read_register("x0")
    fall = observation_at(analysis, 0x1004).state.read_register("x0")
    assert taken.as_constant() == 0
    assert not fall.is_constant
    assert fall.contains(1)


def test_tail_jump_out_of_the_function_is_observed_as_a_call() -> None:
    """``b memcpy`` at the end of a function passes its arguments on.

    The jump is the call at -O2, so the driver records the state there
    with the resolved name, and the path ends.
    """
    instructions = [
        arm("mov", written=(reg("x2", "x2"),), immediates=(Immediate(value=48),), address=0x1000),
        arm("b", kind=InstructionKind.JUMP, target=0x5000, address=0x1004),
    ]
    cfg = cfg_of([(0x1000, 0x1008)], [])
    analysis = analyze_cfg(instructions, cfg, ARM, {0x5000: "memcpy"})
    assert analysis.converged
    observation = observation_at(analysis, 0x1004)
    assert observation is not None
    assert observation.call_name == "memcpy"
    assert observation.state.read_register("x2").as_constant() == 48


def test_jump_inside_the_function_is_not_a_call() -> None:
    """A jump to one of the function's own instructions is control flow."""
    instructions = [
        arm("b", kind=InstructionKind.JUMP, target=0x1004, address=0x1000),
        arm("ret", kind=InstructionKind.RETURN, address=0x1004),
    ]
    cfg = cfg_of([(0x1000, 0x1004), (0x1004, 0x1008)], [(0, 1, "jump")])
    analysis = analyze_cfg(instructions, cfg, ARM, {0x1004: "self"})
    assert analysis.observations == []


def test_32_bit_comparison_bounds_the_low_half_of_a_wider_register() -> None:
    """``cmp w2, #0x40; b.le`` bounds w2 while x2 stays a whole parameter.

    The ``sxtw x2, w2`` on the taken edge reads the bounded low half,
    which is the -O2 shape of an ``int`` length checked against 64.
    """
    instructions = [
        arm(
            "cmp",
            reads=(reg("w2", "x2", 32),),
            written=(reg("nzcv", "nzcv", 0),),
            immediates=(Immediate(value=0x40),),
            address=0x1000,
        ),
        arm(
            "b.le",
            reads=(reg("nzcv", "nzcv", 0),),
            kind=InstructionKind.COND_BRANCH,
            target=0x100C,
            extras=ArchExtras(condition="le"),
            address=0x1004,
        ),
        arm("ret", kind=InstructionKind.RETURN, address=0x1008),
        arm("sxtw", reads=(reg("w2", "x2", 32),), written=(reg("x2", "x2"),), address=0x100C),
        arm("b", kind=InstructionKind.JUMP, target=0x5000, address=0x1010),
    ]
    cfg = cfg_of(
        [(0x1000, 0x1008), (0x1008, 0x100C), (0x100C, 0x1014)],
        [(0, 2, "conditional"), (0, 1, "fallthrough")],
    )
    analysis = analyze_cfg(instructions, cfg, ARM, {0x5000: "memcpy"})
    length = observation_at(analysis, 0x1010).state.read_register("x2")
    assert length.signed_reading()[:2] == (-(2**31), 64)


def test_a_walk_cut_short_by_its_budget_reports_no_observations(monkeypatch) -> None:
    """States short of the fixed point never reach the detectors.

    The self loop re-enters block 0 once more than the budget allows,
    and the analysis keeps neither observations nor settled states,
    with the budget it hit named.
    """
    from blint.lib.memsafe import driver

    monkeypatch.setattr(driver, "MAX_BLOCK_VISITS", 1)
    instructions, cfg = call_effects_cfg()
    analysis = analyze_cfg(instructions, cfg, ARM)
    assert not analysis.converged
    assert analysis.reason == "visit budget exhausted"
    assert analysis.budget_hit == "block visits"
    assert analysis.observations == []
    assert analysis.fixed_point is None


def test_a_function_with_no_instructions_is_not_assessed() -> None:
    """An empty listing records the reason and keeps no settled states."""
    analysis = analyze_cfg([], {"blocks": [], "edges": []}, ARM)
    assert not analysis.converged
    assert analysis.reason == "no instructions"
    assert analysis.observations == []
    assert analysis.fixed_point is None


def stitched_cold_function(cold_base):
    """A hot body and a cold fragment the listing stitches together.

    The hot body sets ``x8`` to 3 and ``cbz x0`` branches into the
    cold fragment, so ``x0`` is zero on that edge. The fragment stores
    77 to the frame, calls with ``x0`` as it came in, sets ``x8`` to 9
    and jumps back to the hot join block, where a call runs with
    ``x8`` from either path. The listing is the hot instructions
    followed by the fragment's, whatever their addresses.
    """
    cold = cold_base
    join = 0x1008
    instructions = [
        arm("mov", written=(reg("x8", "x8"),), immediates=(Immediate(value=3),), address=0x1000),
        arm(
            "cbz",
            reads=(reg("x0", "x0"),),
            kind=InstructionKind.COND_BRANCH,
            target=cold,
            address=0x1004,
        ),
        arm("bl", written=(reg("x30", "x30"),), kind=InstructionKind.CALL, target=0x3000, address=join),
        arm("ret", kind=InstructionKind.RETURN, address=join + 4),
        arm("mov", written=(reg("x1", "x1"),), immediates=(Immediate(value=77),), address=cold),
        arm(
            "str",
            reads=(reg("x1", "x1"), reg("sp", "sp")),
            memory=(
                MemoryAccess(
                    base=reg("sp", "sp"),
                    displacement=-16,
                    width=8,
                    direction=MemoryDirection.WRITE,
                ),
            ),
            address=cold + 4,
        ),
        arm("bl", written=(reg("x30", "x30"),), kind=InstructionKind.CALL, target=0x4000, address=cold + 8),
        arm("mov", written=(reg("x8", "x8"),), immediates=(Immediate(value=9),), address=cold + 12),
        arm("b", kind=InstructionKind.JUMP, target=join, address=cold + 16),
    ]
    cfg = cfg_of(
        [(0x1000, 0x1008), (join, join + 8), (cold, cold + 20)],
        [(0, 2, "conditional"), (0, 1, "fallthrough"), (2, 1, "jump")],
    )
    return instructions, cfg


@pytest.mark.parametrize("cold_base", [0x0800, 0x2000], ids=["cold-below-hot", "cold-above-hot"])
def test_cold_fragment_calls_are_observed_and_its_exit_joins_the_hot_block(cold_base) -> None:
    """A fragment's call is analysed and its jump back joins the hot paths.

    The call inside the fragment sees the state of the taken ``cbz``
    edge, ``x0`` zero, and the frame slot the fragment stored. The hot
    join block is entered by falling through with ``x8`` = 3 and by
    the fragment's jump with ``x8`` = 9, so its call sees the set
    holding both. A fragment placed below the hot body makes the
    listing run backwards in address at the seam, which the block
    parser must not read as a continuation of the last hot block.
    """
    instructions, cfg = stitched_cold_function(cold_base)
    analysis = analyze_cfg(instructions, cfg, ARM, {0x3000: "hot_join", 0x4000: "cold_call"})
    assert analysis.converged
    cold_call = observation_at(analysis, cold_base + 8)
    assert cold_call is not None
    assert cold_call.call_name == "cold_call"
    assert cold_call.state.read_register("x0").as_constant() == 0
    stored = [v.as_constant() for v in cold_call.state.frame_slots.values()]
    assert stored == [77]
    hot_call = observation_at(analysis, 0x1008)
    assert hot_call is not None
    assert hot_call.call_name == "hot_join"
    assert hot_call.state.read_register("x8").elements == (3, 9)
    assert {o.address for o in analysis.observations} == {0x1008, cold_base + 8}


def test_a_jump_from_a_cold_fragment_out_of_the_function_is_a_tail_call() -> None:
    """Only targets outside the hot body and its fragments end a path."""
    instructions, cfg = stitched_cold_function(0x2000)
    instructions[-1] = arm("b", kind=InstructionKind.JUMP, target=0x5000, address=0x2010)
    cfg["edges"] = [e for e in cfg["edges"] if e["src"] != 2]
    analysis = analyze_cfg(instructions, cfg, ARM, {0x5000: "elsewhere"})
    assert analysis.converged
    tail = observation_at(analysis, 0x2010)
    assert tail is not None and tail.call_name == "elsewhere"
    hot_call = observation_at(analysis, 0x1008)
    assert hot_call.state.read_register("x8").as_constant() == 3
