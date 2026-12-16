"""The corpus gate: a deliberately broken rule must fail it.

The broken rule is test-only: it fires on every memcpy-shaped call,
good twins included, so the gate must report negative-control hits
and exit non-zero. One small fixture build is enough to prove the
machinery; the full subset run is a maintainer command, not a test.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

HERE = Path(__file__).resolve().parent
SUBSET = HERE / "data" / "memory-safety"
# bin09's good twin calls memcpy with a fitting size, so a rule that
# fires on every memcpy lands on a @nofinding line there.
FIXTURE = (
    SUBSET
    / "bin/zig/linux-x86_64-gnu/plain-O0/binary__bin09_sizes_and_termination.so"
)


def _load_gate():
    path = HERE / "scripts" / "memsafe_gate.py"
    spec = importlib.util.spec_from_file_location("memsafe_gate_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_scorer():
    path = HERE / "scripts" / "memsafe_score.py"
    spec = importlib.util.spec_from_file_location("memsafe_score_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_broken_memcpy_rule_fails_the_gate(tmp_path):
    from blint.lib.memsafe import registry as registry_module

    original = dict(registry_module._RULES)
    try:
        gate = _load_gate()
        gate._broken_memcpy_rule()
        index_path = SUBSET / "truth-index.json"
        cells = gate._cells(SUBSET, index_path, ["zig/linux-x86_64-gnu/plain-O0"])
        path = str(FIXTURE.resolve())
        assert path in cells
        status, lines, _current = gate.gate(
            [path],
            index_path,
            SUBSET,
            cells,
            None,
            _load_scorer(),
            tmp_path,
            strict_baseline=False,
        )
    finally:
        registry_module._RULES.clear()
        registry_module._RULES.update(original)
    assert status == 1
    assert any(
        "BLINT-MS-COPY-099" in line and "negative-control" in line for line in lines
    ), lines


def test_baseline_document_names_every_field():
    gate = _load_gate()
    document = gate._baseline_document([])
    for field in (
        "rule",
        "format",
        "arch",
        "opt",
        "stripped",
        "labels_found",
        "labels_missed",
        "findings",
        "negative_hits",
        "not_assessed",
        "reviews",
    ):
        assert field in document["description"]
    assert document["precision_floor_default_on"] == 0.90


def test_new_findings_beyond_the_labels_fail_the_gate(tmp_path):
    # A rule whose labels stay found but whose findings grow past them
    # has lost precision in that cell; the gate must say so even when
    # no new finding lands on a negative control.
    gate = _load_gate()
    scorer = _load_scorer()
    index_path = SUBSET / "truth-index.json"
    cells = gate._cells(SUBSET, index_path, ["zig/linux-x86_64-gnu/plain-O0"])
    # bin01's labelled copies give the copy rules findings in this cell.
    path = str(
        (SUBSET / "bin/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so").resolve()
    )
    status, _lines, current = gate.gate(
        [path], index_path, SUBSET, cells, None, scorer, tmp_path, strict_baseline=False
    )
    assert status == 0
    entries = [dict(entry) for entry in current.values()]
    target = next(entry for entry in entries if entry["findings"] > 0)
    target["findings"] -= 1
    status, lines, _current = gate.gate(
        [path],
        index_path,
        SUBSET,
        cells,
        {"entries": entries},
        scorer,
        tmp_path,
        strict_baseline=False,
    )
    assert status == 1
    assert any(
        target["rule"] in line and "beyond the labels found rose" in line for line in lines
    ), lines


def test_disabled_rule_negative_hits_fail_only_when_they_rise(tmp_path):
    # A rule that ships disabled keeps its measured negative-control
    # hits in the baseline: the gate passes while they hold and fails
    # the cell where they grow. A default-on rule fails on any hit.
    import dataclasses

    from blint.lib.memsafe import registry as registry_module

    original = dict(registry_module._RULES)
    try:
        gate = _load_gate()
        gate._broken_memcpy_rule()
        broken = registry_module._RULES["BLINT-MS-COPY-099"]
        registry_module._RULES["BLINT-MS-COPY-099"] = dataclasses.replace(
            broken,
            metadata=dataclasses.replace(
                broken.metadata, default_enabled=False, precision_note="Test-only."
            ),
        )
        scorer = _load_scorer()
        index_path = SUBSET / "truth-index.json"
        cells = gate._cells(SUBSET, index_path, ["zig/linux-x86_64-gnu/plain-O0"])
        path = str(FIXTURE.resolve())
        _status, _lines, current = gate.gate(
            [path], index_path, SUBSET, cells, None, scorer, tmp_path, strict_baseline=False
        )
        entries = [dict(entry) for entry in current.values()]
        target = next(
            entry
            for entry in entries
            if entry["rule"] == "BLINT-MS-COPY-099" and entry["negative_hits"] > 0
        )
        status, lines, _current = gate.gate(
            [path],
            index_path,
            SUBSET,
            cells,
            {"entries": entries},
            scorer,
            tmp_path,
            strict_baseline=False,
        )
        assert status == 0, lines
        target["negative_hits"] -= 1
        status, lines, _current = gate.gate(
            [path],
            index_path,
            SUBSET,
            cells,
            {"entries": entries},
            scorer,
            tmp_path,
            strict_baseline=False,
        )
        assert status == 1
        assert any(
            "BLINT-MS-COPY-099" in line and "negative hits rose" in line for line in lines
        ), lines
    finally:
        registry_module._RULES.clear()
        registry_module._RULES.update(original)
