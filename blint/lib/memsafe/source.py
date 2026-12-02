"""Source positions for memory-safety findings, from the binary's debug information.

A finding is proved from machine code alone; the source position only tells
a reader where to look. It comes from the DWARF line table through
``blint.lib.debuginfo``, so a binary without debug information, or a finding
address the line table does not cover, keeps ``source`` as ``None``.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable

from blint.lib.debuginfo import DebugInfo, read_debug_info
from blint.lib.memsafe.model import Finding, MemorySafetyReport, SourcePosition
from blint.logger import LOG


def _position(info: DebugInfo, address: int) -> SourcePosition | None:
    """The line-table position of an address, or ``None`` when it has none."""
    found = info.address_to_line(address)
    if found is None or not found.file or found.line < 1:
        return None
    # DWARF writes column 0 for "no column"; the finding model has no zero column.
    return SourcePosition(file=found.file, line=found.line, column=found.column or None)


def attach_source_positions(
    report: MemorySafetyReport,
    file_path: str,
    *,
    debug_dirs: list[str] | None = None,
    reader: Callable[..., DebugInfo] = read_debug_info,
) -> MemorySafetyReport:
    """Return the report with a source position on every finding the line table covers.

    The debug information is read only when some finding lacks a position, so
    a run without findings costs nothing. Findings are only made for the
    primary slice of a universal binary, which is the slice the reader reads.
    A failure to read the debug information leaves the findings as they are.
    """
    if not any(f.source is None for f in report.findings):
        return report
    try:
        info = reader(file_path, debug_dirs=debug_dirs or [])
    except Exception as e:  # the reader records its own errors; this is the last guard
        LOG.debug(f"Debug information not read for {file_path}: {type(e).__name__}: {e}")
        return report
    findings: list[Finding] = []
    for finding in report.findings:
        position = None if finding.source else _position(info, finding.address)
        findings.append(dataclasses.replace(finding, source=position) if position else finding)
    return dataclasses.replace(report, findings=tuple(findings))
