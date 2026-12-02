"""Source positions on memory-safety findings, from the binary's DWARF line table.

The findings are made by hand against the committed x86-64 build of
``bin01_libc_call_sizes.c``. Its truth file, read from ``llvm-dwarfdump``,
starts line 24 (``memcpy(buf, in, 256)`` in ``bad_memcpy_large_const``) at
0x1ee0 and line 25 at 0x1eed, so the call at 0x1ee8 is on line 24; line 38
(the call in ``good_memcpy_exact``) starts at 0x1f38. The stripped twin has
no debug information, so its findings keep no source position.
"""

from pathlib import Path

from blint.lib.memsafe.model import FunctionRef, MemorySafetyReport, SourcePosition, TraceStep
from blint.lib.memsafe.source import attach_source_positions
from tests.memsafe_fixtures import make_finding

SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety"
PART = "zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
BUILD = SUBSET / "bin" / PART
STRIPPED = SUBSET / "stripped" / PART


def _finding(start, address, **overrides):
    return make_finding(
        function=FunctionRef(start=start, name=None, shape="f" * 16),
        address=address,
        trace=[TraceStep(address, start, "sink", "call memcpy")],
        **overrides,
    )


def _report(*findings):
    return MemorySafetyReport(findings=findings)


def test_findings_get_the_line_the_truth_file_gives():
    report = _report(_finding(0x1EE0, 0x1EE8), _finding(0x1F30, 0x1F38))
    filled = attach_source_positions(report, str(BUILD))
    lines = [(Path(f.source.file).name, f.source.line) for f in filled.findings]
    assert lines == [("bin01_libc_call_sizes.c", 24), ("bin01_libc_call_sizes.c", 38)]
    assert all(f.source.column is None or f.source.column > 0 for f in filled.findings)


def test_source_position_leaves_the_identities_alone():
    report = _report(_finding(0x1EE0, 0x1EE8))
    before = report.findings[0]
    after = attach_source_positions(report, str(BUILD)).findings[0]
    assert after.source is not None
    assert (after.finding_id, after.fingerprint) == (before.finding_id, before.fingerprint)


def test_stripped_twin_keeps_no_source_position():
    report = _report(_finding(0x1EE0, 0x1EE8))
    assert attach_source_positions(report, str(STRIPPED)).findings[0].source is None


def test_no_findings_means_no_read():
    def reader(*_args, **_kwargs):
        raise AssertionError("the debug information was read for an empty report")

    report = _report()
    assert attach_source_positions(report, str(BUILD), reader=reader) is report


def test_existing_positions_and_reader_failures_are_kept():
    given = SourcePosition("given.c", 7)
    report = _report(_finding(0x1EE0, 0x1EE8, source=given))
    assert attach_source_positions(report, str(BUILD)).findings[0].source == given

    def broken(*_args, **_kwargs):
        raise ValueError("damaged")

    bare = _report(_finding(0x1EE0, 0x1EE8))
    assert attach_source_positions(bare, str(BUILD), reader=broken) == bare
