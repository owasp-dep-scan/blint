"""The engine analyses a function together with its ``.cold`` fragments.

``tests/data/memory-safety-cold`` holds two small GCC 14 builds of
``src/cold.c`` (x86-64 and AArch64, ``-O2 -freorder-blocks-and-partition``;
the README has the commands). In ``process`` the ``mode == 5`` branch
calls ``report_failure(42, 7)``, sets ``level`` to 9 and rejoins the hot
path, which ends in the tail jump ``finish(level, value + 1)`` with
``level`` 3 on the other path. GCC moves that branch into the local
symbol ``process.cold``. Every address below was read off the build's
``objdump -d``.

The fixture also holds ``helper.constprop.0``, a clone that
``process_with_helper`` reaches by call. A clone is a function of its
own and never a fragment.
"""

import pytest

pytestmark = pytest.mark.needs_disassembler

import lief

from blint.lib.binary import parse
from blint.lib.memsafe.cfa import read_call_frame_info
from blint.lib.memsafe.engine import (
    analyze_function,
    call_names_for_binary,
    cold_fragments,
    fragment_base_name,
)

FIXTURE_DIR = "tests/data/memory-safety-cold/bin"

# arch -> (target triple, argument registers, process.cold call to
# report_failure, the tail jump to finish at the end of process,
# the conditional or unconditional jump from the hot body into the fragment)
BUILDS = {
    "x86_64": ("x86_64-linux-gnu", ("rdi", "rsi"), 0x107A, 0x1195, 0x1186),
    "aarch64": ("aarch64-linux-gnu", ("x0", "x1"), 0x528, 0x6A8, 0x6AC),
}


def load(arch):
    path = f"{FIXTURE_DIR}/{arch}/cold.so"
    parsed = lief.parse(path)
    assert parsed is not None
    symbols = {s.name: s for s in parsed.symbols if s.size > 0}
    return parsed, symbols, call_names_for_binary(parse(path, True), parsed), read_call_frame_info(parsed)


def run(arch, function, *, name):
    parsed, symbols, names, cfi = load(arch)
    symbol = symbols[function]
    return analyze_function(
        parsed,
        address=symbol.value,
        size=symbol.size,
        arch_target=BUILDS[arch][0],
        call_names=names,
        name=name,
        cfi=cfi,
    )


def by_address(analysis):
    return {observation.address: observation for observation in analysis.observations}


@pytest.mark.parametrize("arch", sorted(BUILDS))
def test_the_cold_fragment_is_analysed_and_joins_the_hot_path(arch) -> None:
    """The fragment's call is seen and its exit joins the hot tail jump."""
    _triple, (arg0, arg1), cold_call, finish_jump, _into_cold = BUILDS[arch]
    analysis = run(arch, "process", name="process")
    assert analysis.converged
    seen = by_address(analysis)
    assert set(seen) == {cold_call, finish_jump}

    reported = seen[cold_call]
    assert reported.call_name == "report_failure"
    assert reported.state.read_register(arg0).as_constant() == 42
    assert reported.state.read_register(arg1).as_constant() == 7

    finish = seen[finish_jump]
    assert finish.call_name == "finish"
    # 3 on the hot path, 9 on the path through the fragment.
    assert finish.state.read_register(arg0).elements == (3, 9)


@pytest.mark.parametrize("arch", sorted(BUILDS))
def test_the_symbol_at_the_address_names_the_function_when_no_name_is_given(arch) -> None:
    """Without ``name`` the ELF symbol at the address finds the same fragment."""
    _triple, (arg0, _arg1), cold_call, finish_jump, _into_cold = BUILDS[arch]
    analysis = run(arch, "process", name=None)
    seen = by_address(analysis)
    assert set(seen) == {cold_call, finish_jump}
    assert seen[finish_jump].state.read_register(arg0).elements == (3, 9)


@pytest.mark.parametrize("arch", sorted(BUILDS))
def test_a_name_with_no_fragments_leaves_the_jump_into_the_fragment_a_tail_call(arch) -> None:
    """With no fragment found, the jump to ``process.cold`` is a tail call.

    The call in the fragment is then never seen and the hot join sees
    only the hot path, which is what stitching the fragment changes.
    """
    _triple, (arg0, _arg1), cold_call, finish_jump, into_cold = BUILDS[arch]
    analysis = run(arch, "process", name="no_such_function")
    seen = by_address(analysis)
    assert cold_call not in seen
    assert seen[into_cold].call_name == "process.cold"
    assert seen[finish_jump].state.read_register(arg0).as_constant() == 3


@pytest.mark.parametrize("arch", sorted(BUILDS))
def test_a_constprop_clone_is_not_stitched(arch) -> None:
    """``helper.constprop.0`` stays a call target and is not a fragment of anything."""
    parsed, symbols, _names, _cfi = load(arch)
    helper = symbols["helper.constprop.0"]
    for name in ("helper", "helper.constprop.0", "process_with_helper"):
        caller = symbols.get(name, helper)
        assert cold_fragments(parsed, name, address=caller.value, size=caller.size) == []
    analysis = run(arch, "process_with_helper", name="process_with_helper")
    assert analysis.converged
    assert [o.call_name for o in analysis.observations] == ["helper.constprop.0"] * 2
    # The fragment of process is found for process, and only for it.
    process = symbols["process"]
    cold = symbols["process.cold"]
    assert cold_fragments(parsed, "process", address=process.value, size=process.size) == [
        (cold.value, cold.size)
    ]


@pytest.mark.parametrize(
    ("symbol", "base"),
    [
        ("foo.cold", "foo"),
        ("foo.cold.0", "foo"),
        ("foo.cold.12", "foo"),
        ("_ZN3barC2Ev.cold", "_ZN3barC2Ev"),
        ("foo.part.0.cold", "foo.part.0"),
        ("foo.part.0", None),
        ("foo.constprop.0", None),
        ("foo.isra.1", None),
        ("foo.cold.part.0", None),
        ("foo.cold.x", None),
        ("foo.coldx", None),
        ("foo.cold.", None),
        ("foo", None),
        (".cold", None),
    ],
)
def test_only_cold_symbol_names_name_a_fragment(symbol, base) -> None:
    """``.cold`` and ``.cold.N`` are fragments; clone suffixes are not."""
    assert fragment_base_name(symbol) == base


# arch -> (the fragment's offset, the frame size the hot body sets up)
COLD_OFFSETS = {"x86_64": -8, "aarch64": -32}


@pytest.mark.parametrize("arch", sorted(BUILDS))
def test_the_cold_fragment_runs_at_the_offset_of_the_jump_into_it(arch) -> None:
    # The fragment's own bytes never adjust the stack pointer; it runs
    # with the frame the hot body set up before jumping in, which is
    # what the unwind table states for every fragment address. Its call
    # to report_failure does not decide the body's offset.
    from blint.lib.abi import extract_evidence, resolve_convention
    from blint.lib.memsafe.engine import format_of
    from blint.lib.memsafe.frames import _segment_starts, track_prologue
    from blint.lib.memsafe.isa.structured import decode_binary_function

    parsed, symbols, _names, cfi = load(arch)
    target = BUILDS[arch][0]
    hot = symbols["process"]
    convention, _ = resolve_convention(format_of(parsed), target, extract_evidence(parsed))
    instructions = decode_binary_function(parsed, address=hot.value, size=hot.size, arch_target=target)
    ranges = [(hot.value, hot.value + hot.size)]
    for start, size in cold_fragments(parsed, "process", address=hot.value, size=hot.size):
        instructions += decode_binary_function(parsed, address=start, size=size, arch_target=target)
        ranges.append((start, start + size))
    facts = track_prologue(instructions, arch, convention, _segment_starts(instructions, ranges))
    fragment = [ins for ins in instructions if not hot.value <= ins.address < hot.value + hot.size]
    assert fragment
    assert {facts.sp_deltas[ins.address] for ins in fragment} == {COLD_OFFSETS[arch]}
    for ins in fragment:
        row = cfi.row_at(cfi.fde_covering(ins.address), ins.address)
        assert row.cfa.offset == -COLD_OFFSETS[arch] + (8 if arch == "x86_64" else 0)
    assert facts.body_sp_delta == COLD_OFFSETS[arch]
