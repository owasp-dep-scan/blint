"""Scoring blint's own memory-safety output with the corpus scorer.

The findings here are written by hand against the committed x86-64 build of
``bin01_libc_call_sizes.c``. The truth file of that build says, and the source
confirms, that line 24 is ``memcpy(buf, in, 256)`` into ``char buf[16]`` in
``bad_memcpy_large_const`` (an expected CWE-121) and that line 38 is the call in
``good_memcpy_exact``, which copies exactly ``sizeof(buf)`` bytes (a correct
look-alike). Line 24 starts at 0x1ee0 and line 25 at 0x1eed, so the call at
0x1ee8 belongs to line 24; line 38 starts at 0x1f38.
"""

import importlib.util
import json
from pathlib import Path

import pytest

from blint.lib.memsafe.model import (
    BinaryRef,
    CoverageRecord,
    Finding,
    FunctionRef,
    MemorySafetyReport,
    NotAssessed,
    NotAssessedReason,
    RuleMetadata,
    TraceStep,
)
from blint.lib.memsafe.output import memory_safety_document

SCRIPTS = Path(__file__).resolve().parent / "scripts"
SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety"
BUILD = "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
TRUTH = SUBSET / "truth/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.json"
SHA = "12" * 32
RULE = RuleMetadata("BLINT-MS-COPY-001", (121,), "COPY", "Provable copy overflow", True)


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


convert = _load("memsafe_convert")
score = _load("memsafe_score")


def document(path, findings=(), whole_binary_reason=None, arch="x86_64"):
    binary = BinaryRef(path, SHA, "elf", arch)
    if whole_binary_reason:
        entries = (NotAssessed("binary", whole_binary_reason, detail="no model"),)
        record = CoverageRecord(binary, 5, 0, entries)
    else:
        record = CoverageRecord(binary, 21, 21, (), (RULE.rule_id,))
    report = MemorySafetyReport(findings, (record,), (RULE,))
    return memory_safety_document(report, version="test")


def finding(path, function, start, address):
    binary = BinaryRef(path, SHA, "elf", "x86_64")
    step = TraceStep(address, start, "sink", "call memcpy")
    return Finding(
        "BLINT-MS-COPY-001",
        121,
        "Copy larger than its destination",
        "high",
        "high",
        binary,
        FunctionRef(start, function),
        address,
        [step],
    )


def write(tmp_path, name, doc):
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def score_paths(*paths, extra=()):
    return score.run(score.parse_args([*map(str, paths), *extra]))


@pytest.fixture(scope="module")
def truth():
    return json.loads(TRUTH.read_text(encoding="utf-8"))


def test_the_labels_these_tests_rely_on_are_where_the_docstring_says(truth):
    label = next(e for e in truth["expected"] if e["line"] == 24)
    assert (label["cwe"], label["status"], label["functions"]) == (
        "CWE-121",
        "present",
        ["bad_memcpy_large_const"],
    )
    negative = next(n for n in truth["negatives"] if n["line"] == 38)
    assert negative["addresses"] == ["0x1f38"] and negative["status"] == "present"
    rows = {int(a, 16): line for a, line in truth["rows"]}
    assert rows[0x1EE0] == 24 and rows[0x1EED] == 25 and rows[0x1F38] == 38
    source = (SUBSET / "src/binary/bin01_libc_call_sizes.c").read_text().splitlines()
    assert "memcpy(buf, in, 256)" in source[23] and "@nofinding" in source[37]


def test_conversion_gives_the_scorer_format_and_the_scanned_binaries(tmp_path):
    path = str(SUBSET / BUILD)
    doc = document(path, [finding(path, "bad_memcpy_large_const", 0x1ED0, 0x1EE8)])
    findings, scanned = convert.convert_document(doc)
    assert findings == [
        {
            "binary": path,
            "address": "0x1ee8",
            "function": "bad_memcpy_large_const",
            "cwe": "CWE-121",
            "rule": "BLINT-MS-COPY-001",
            "confidence": "high",
        }
    ]
    assert scanned == [path]
    out = tmp_path / "findings.json"
    scanned_file = tmp_path / "scanned.txt"
    source = write(tmp_path, "x-memory-safety.json", doc)
    assert convert.main([str(source), "-o", str(out), "--scanned", str(scanned_file)]) == 0
    assert json.loads(out.read_text()) == findings
    assert scanned_file.read_text().splitlines() == [path]


def test_a_binary_that_was_not_assessed_is_not_scanned(tmp_path):
    doc = document("/work/other.so", whole_binary_reason=NotAssessedReason.UNKNOWN_ARCHITECTURE)
    assert convert.convert_document(doc) == ([], [])


def test_directories_are_searched_for_documents(tmp_path):
    path = str(SUBSET / BUILD)
    write(tmp_path, "a.so-memory-safety.json", document(path))
    (tmp_path / "other.json").write_text("{}")
    assert [p.name for p in convert.find_documents([tmp_path])] == ["a.so-memory-safety.json"]
    with pytest.raises(SystemExit, match="not a blint memory-safety document"):
        convert.convert_paths([tmp_path / "other.json"])


def test_a_finding_on_the_labelled_call_scores_as_a_true_positive(tmp_path, truth):
    path = str(SUBSET / BUILD)
    doc = document(path, [finding(path, "bad_memcpy_large_const", 0x1ED0, 0x1EE8)])
    source = write(tmp_path, "x-memory-safety.json", doc)
    status, report = score_paths(source)
    present = sum(1 for e in truth["expected"] if e["status"] == "present")
    assert status == 0
    assert report[0].startswith(f"labels matched 1 of {present} ")
    assert "findings 1, precision 100.00%" in report[0]
    assert "negative-control hits 0" in report[0]


def test_a_finding_on_the_good_twin_is_a_negative_control_hit(tmp_path):
    path = str(SUBSET / BUILD)
    doc = document(path, [finding(path, "good_memcpy_exact", 0x1F30, 0x1F38)])
    status, report = score_paths(write(tmp_path, "x-memory-safety.json", doc))
    assert status == 1
    assert "negative-control hits 1" in report[0]
    assert any(line.startswith("  NEGATIVE ") for line in report)


def test_windows_paths_resolve_to_the_same_truth(tmp_path):
    windows = "C:\\work\\blint\\tests\\data\\memory-safety\\" + BUILD.replace("/", "\\")
    doc = document(windows, [finding(windows, "bad_memcpy_large_const", 0x1ED0, 0x1EE8)])
    status, report = score_paths(write(tmp_path, "x-memory-safety.json", doc))
    assert status == 0 and "labels matched 1 of" in report[0]
    assert convert.convert_document(doc)[0][0]["binary"] == windows


def test_binaries_that_were_not_assessed_are_left_out_of_recall(tmp_path):
    path = str(SUBSET / BUILD)
    not_assessed = document(path, whole_binary_reason=NotAssessedReason.UNKNOWN_ARCHITECTURE)
    status, report = score_paths(write(tmp_path, "x-memory-safety.json", not_assessed))
    assert status == 0
    assert report[0].startswith("labels matched 0 of 0 ")
    # The same binary counted as scanned with no findings misses every label.
    clean = document(path)
    status, report = score_paths(write(tmp_path, "y-memory-safety.json", clean))
    assert "labels matched 0 of 0" not in report[0]
    assert report[0].startswith("labels matched 0 of ")


def test_findings_files_still_work_beside_documents(tmp_path):
    path = str(SUBSET / BUILD)
    plain = tmp_path / "findings.json"
    plain.write_text(json.dumps([{"binary": path, "address": "0x1ee8", "cwe": "CWE-121"}]))
    status, report = score_paths(plain)
    assert status == 0 and "labels matched 1 of" in report[0]
    jsonl = tmp_path / "findings.jsonl"
    jsonl.write_text(json.dumps({"binary": path, "address": "0x1ee8"}) + "\n")
    status, report = score_paths(jsonl)
    assert status == 0 and "labels matched 1 of" in report[0]
