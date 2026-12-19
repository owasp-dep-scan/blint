"""Budgets and output size on the large-binary arms.

The per-function and per-binary budgets count instructions, so the same
binary is bounded the same way on every machine. These tests assert the
bound, never a wall-clock time: a run with the shipped limits either
finishes with a coverage record whose arithmetic adds up and names a
reason for every function it did not reach, or it does not, and a run
with a one-instruction function budget must stop after the first
function of every binary. The metadata of the analysed binary must be
byte-identical with and without the memory-safety pass, so the pass
leaks nothing into what `--disassemble` alone writes.

The binaries are the budget arms of the corpus checkout
(``BLINT_MEMSAFE_CORPUS``, the arms the evaluation plan names: a large
Go binary, a large Rust binary, the macOS dyld, two full libLLVM
libraries and Firefox's libxul). They run only with
``BLINT_MEMSAFE_CORPUS_TESTS=1``, like the other corpus tests.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.memsafe_corpus,
    pytest.mark.needs_disassembler,
    pytest.mark.skipif(
        os.environ.get("BLINT_MEMSAFE_CORPUS_TESTS") != "1",
        reason="memory-safety corpus tests run only with BLINT_MEMSAFE_CORPUS_TESTS=1",
    ),
]

CORPUS = Path(
    os.environ.get("BLINT_MEMSAFE_CORPUS", str(Path.home() / "sandbox" / "blint-memsafe-corpus"))
)
pytestmark.append(
    pytest.mark.skipif(not CORPUS.is_dir(), reason=f"corpus checkout not found at {CORPUS}")
)

from blint.api import analyze
from blint.config import (
    BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS,
    BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS,
)
from blint.lib.binary import parse
from blint.lib.memsafe.model import NotAssessedReason
from blint.lib.memsafe.runner import analyze_binary

# The large binaries, by arm path. Every one is big enough that an
# unbounded analysis would be obvious: together they cover a stripped Go
# executable, a Rust executable, a fat Mach-O dynamic linker, two full
# LLVM libraries (one ELF, one Mach-O) and Firefox's main library.
LARGE_BINARIES = [
    "arms/debian-amd64-restic/pkg/usr/bin/restic",
    "arms/debian-amd64-ripgrep/pkg/usr/bin/rg",
    "arms/macos-dyld/pkg/dyld",
    "arms/homebrew-llvm/pkg/libLLVM.23.1.dylib",
    "arms/debian-amd64-libllvm19/pkg/usr/lib/x86_64-linux-gnu/libLLVM.so.19.1",
    "arms/debian-amd64-firefox-esr/pkg/usr/lib/firefox-esr/libxul.so",
]


def _record_of(report, path: str):
    records = [r for r in report.coverage if r.binary.path == path] or report.coverage
    assert records, "the report has no coverage record"
    return records[0]


@pytest.mark.parametrize("rel", LARGE_BINARIES)
def test_large_binary_stops_within_budgets_and_records_every_miss(rel):
    binary = CORPUS / rel
    if not binary.is_file():
        pytest.skip(f"budget arm not present: {binary}")
    # The API entry point is the shipped path: it applies the configured
    # defaults (the CLI's 20000 and 2000000) that a bare analyze_binary
    # call would leave off.
    result = analyze(str(binary), memory_safety=True, quiet=True)
    assert result.memory_safety is not None, "the pass returned no report"
    record = _record_of(result.memory_safety, str(binary))
    budget = record.budget
    assert budget is not None, "the coverage record carries no budget"
    assert budget.max_function_instructions == BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS
    assert budget.max_binary_instructions == BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS
    # The binary's work stops within the per-binary limit. One function
    # may carry the charge that crossed it, so the record's total can
    # overshoot by up to one function's worth.
    assert budget.binary_instructions_used <= (
        budget.max_binary_instructions + budget.max_function_instructions
    )
    # The record adds up: every known function is either analysed to the
    # end or named with its reason (the device-code note never takes part
    # in the arithmetic).
    function_entries = [n for n in record.not_assessed if n.scope == "function"]
    assert record.functions_known == record.functions_analysed + len(function_entries)
    for entry in function_entries:
        assert entry.reason in (
            NotAssessedReason.BUDGET_EXHAUSTED,
            NotAssessedReason.NO_CFG,
            NotAssessedReason.UNSUPPORTED_INSTRUCTION,
            NotAssessedReason.ABI_NOT_MODELLED,
        ), f"function {entry.address:#x} not assessed for {entry.reason.value}"


@pytest.mark.parametrize("rel", LARGE_BINARIES)
def test_a_one_instruction_function_budget_stops_the_run(rel):
    binary = CORPUS / rel
    if not binary.is_file():
        pytest.skip(f"budget arm not present: {binary}")
    metadata = parse(str(binary), True)
    report = analyze_binary(
        str(binary),
        metadata,
        rules="default",
        min_confidence="medium",
        max_function_instructions=1,
        max_binary_instructions=0,
    )
    assert report is not None, "the pass returned no report"
    record = _record_of(report, str(binary))
    assert record.budget is not None
    # Two units are the most a one-instruction limit can spend: the charge
    # that passes the check and the one that crosses it.
    assert record.budget.binary_instructions_used <= record.budget.max_function_instructions + 2, (
        "a one-instruction function budget must stop the work at once"
    )
    assert not record.complete or record.functions_known == 0


def test_memory_safety_writes_its_own_file_and_spares_the_metadata():
    rel = "arms/debian-amd64-zlib1g/pkg/usr/lib/x86_64-linux-gnu/libz.so.1.3.1"
    binary = CORPUS / rel
    if not binary.is_file():
        pytest.skip(f"budget arm not present: {binary}")
    plain = analyze(str(binary), disassemble=True, quiet=True)
    with_ms = analyze(str(binary), disassemble=True, memory_safety=True, quiet=True)
    assert plain.metadata is not None and with_ms.metadata is not None
    # The metadata carries a `memory_safety` facts block in both runs (the
    # sanitizer and hardening facts); the pass must add nothing to it.
    assert plain.metadata == with_ms.metadata, (
        "the metadata changed when --memory-safety was added"
    )
    assert with_ms.memory_safety is not None
    assert with_ms.memory_safety.coverage, "the memory-safety report has no coverage record"
