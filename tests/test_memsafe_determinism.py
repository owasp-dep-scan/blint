"""Determinism of the engine's output.

Two processes with different hash seeds must give byte-identical
output over the same input: the serialised form of every function's
analysis, frame and settled states included, is compared across them.
The serialised form itself must not depend on the order a state was
built in.

The cases need the disassembler and carry ``needs_disassembler``.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from blint.lib.memsafe import domain
from blint.lib.memsafe.serialize import analysis_to_json, state_to_dict
from blint.lib.memsafe.state import AbstractState, Pointer, Region, RegionKind
from tests.memsafe_fixture_analyses import BUILDS, fixture_functions

pytestmark = pytest.mark.needs_disassembler

_SUBPROCESS_RUNNER = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from blint.lib.memsafe.serialize import analysis_to_json
from tests.memsafe_fixture_analyses import BUILDS, fixture_functions

out = []
for build in BUILDS:
    for function in fixture_functions(build):
        out.append(json.dumps(
            {"build": build, "fixture": function.fixture, "name": function.name,
             "analysis": json.loads(analysis_to_json(function.analysis))},
            sort_keys=True))
Path(sys.argv[2]).write_text("\\n".join(out) + "\\n")
"""


def _all_analyses_serialised() -> list[str]:
    """One canonical line per function, builds in order."""
    lines = []
    for build in BUILDS:
        for function in fixture_functions(build):
            lines.append(
                json.dumps(
                    {
                        "build": build,
                        "fixture": function.fixture,
                        "name": function.name,
                        "analysis": json.loads(analysis_to_json(function.analysis)),
                    },
                    sort_keys=True,
                )
            )
    return lines


@pytest.mark.memsafe_corpus
def test_a_process_with_a_different_hash_seed_gives_the_same_bytes():
    """The same analyses run in a subprocess with a different
    ``PYTHONHASHSEED`` produce byte-identical output."""
    in_process = _all_analyses_serialised()
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory) / "seeded.jsonl"
        env = dict(os.environ)
        env["PYTHONHASHSEED"] = "13"
        root = Path(__file__).resolve().parents[1]
        env["PYTHONPATH"] = str(root)
        subprocess.run(
            [sys.executable, "-c", _SUBPROCESS_RUNNER, str(root), str(out)],
            check=True,
            env=env,
            timeout=600,
        )
        seeded = out.read_text().splitlines()
    assert seeded == in_process


def _state(order: list[str]) -> AbstractState:
    """One state with the same contents, filled in the given order."""
    state = AbstractState()
    cells = {
        "rdi": lambda: state.write_register("rdi", domain.constant(3, 64)),
        "rsi": lambda: state.write_register("rsi", Pointer(Region(RegionKind.HEAP, 0x40), domain.constant(0, 64))),
        "slot8": lambda: state.frame_slots.__setitem__((-8, 8), domain.constant(1, 64)),
        "slot16": lambda: state.frame_slots.__setitem__((-16, 8), domain.constant(2, 64)),
        "escaped": lambda: setattr(state, "escaped_frame", frozenset({-16, None, -8})),
    }
    for name in order:
        cells[name]()
    return state


def test_a_state_serialises_the_same_whatever_order_it_was_built_in():
    """Two equal states whose maps and sets were filled in opposite
    orders give the same serialised form, byte for byte."""
    forward = _state(["rdi", "rsi", "slot8", "slot16", "escaped"])
    backward = _state(["escaped", "slot16", "slot8", "rsi", "rdi"])
    assert list(forward.registers) != list(backward.registers)
    dump = lambda state: json.dumps(state_to_dict(state), separators=(",", ":"))
    assert dump(forward) == dump(backward)


def test_the_serialised_form_carries_the_frame_and_the_block_graph():
    """Two analyses that differ only in the recovered frame, or only in
    a loop head, serialise differently: nothing the analysis holds is
    left out of the bytes."""
    import copy

    function = next(
        f
        for f in fixture_functions("linux-x86_64-gnu/plain-O0")
        if f.analysis.frame is not None and f.analysis.fixed_point is not None
    )
    original = analysis_to_json(function.analysis)
    reframed = copy.deepcopy(function.analysis)
    reframed.frame.saved_bottom = (reframed.frame.saved_bottom or 0) - 8
    assert analysis_to_json(reframed) != original
    relooped = copy.deepcopy(function.analysis)
    relooped.fixed_point.loop_heads = relooped.fixed_point.loop_heads | {10_000}
    assert analysis_to_json(relooped) != original
