"""Corpus-gated truth comparison for the DWARF reader.

Every subset build under tests/data/memory-safety is read with the
debug-info reader and compared against its truth file, which llvm-dwarfdump
derived: line rows, function ranges, inlined calls, and every labelled
address mapped back through the reader's lookups. This is the same
comparison tests/scripts/debuginfo_truth_check.py performs, in pytest
form, over the repository's own binaries so it needs nothing outside the
checkout and no LLVM install.

CI does not run it. Run with
`BLINT_MEMSAFE_CORPUS_TESTS=1 pytest -m memsafe_corpus --no-cov`.
"""

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
DATA = TESTS / "data" / "memory-safety"
SCRIPTS = TESTS / "scripts"

pytestmark = [
    pytest.mark.memsafe_corpus,
    pytest.mark.skipif(
        os.environ.get("BLINT_MEMSAFE_CORPUS_TESTS") != "1",
        reason="memory-safety corpus tests run only with BLINT_MEMSAFE_CORPUS_TESTS=1",
    ),
]


def _load_check():
    previous = sys.modules.get("debuginfo_truth_check")
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec = importlib.util.spec_from_file_location(
            "debuginfo_truth_check", SCRIPTS / "debuginfo_truth_check.py"
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules["debuginfo_truth_check"] = module
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(SCRIPTS))
        if previous is None:
            sys.modules.pop("debuginfo_truth_check", None)
        else:
            sys.modules["debuginfo_truth_check"] = previous
    return module


_check = _load_check()
_entries = json.loads((DATA / "truth-index.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("entry", _entries, ids=lambda e: e["binary"])
def test_reader_matches_truth(entry):
    result = _check.compare(entry, DATA)
    problems = []
    if result["error"]:
        problems.append(result["error"])
    if not result["rows_equal"]:
        problems.append("rows differ")
    if not result["functions_equal"]:
        problems.append("functions differ")
    if not result["inlined_equal"]:
        problems.append("inlined calls differ")
    if result["label_mismatches"]:
        problems.append(f"{len(result['label_mismatches'])} label mismatches")
    assert not problems, f"{entry['binary']}: " + "; ".join(problems)
