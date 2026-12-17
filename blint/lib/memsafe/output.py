"""Write a memory-safety report as ``<name>-memory-safety.json``.

The document holds everything about one binary and nothing from the metadata
JSON, which stays as it is without ``--memory-safety``::

    {
      "format_version": "1",
      "blint_version": "...",
      "binary": {path, sha256, format, architecture, slice: null},
      "min_confidence": "medium",
      "rules": [rule metadata for the rules that ran],
      "findings": [every finding, ordered by address then rule, no cap],
      "findings_below_min_confidence": 0,
      "suppressed": [findings the safe-language gate held back, with reasons],
      "coverage": [one record per binary, or per slice of a universal Mach-O]
    }
"""

from __future__ import annotations

import os
from typing import Any

from blint.lib.memsafe.model import FORMAT_VERSION, MemorySafetyReport
from blint.lib.utils import export_metadata, get_version


def memory_safety_document(
    report: MemorySafetyReport, version: str | None = None
) -> dict[str, Any]:
    """The JSON-ready document for one binary's report."""
    binary: dict[str, Any] | None = None
    if report.coverage:
        # The file as a whole: the slices are named in the coverage records.
        binary = {**report.coverage[0].binary.to_dict(), "slice": None}
    return {
        "format_version": FORMAT_VERSION,
        "blint_version": version or get_version(),
        "binary": binary,
        "min_confidence": report.min_confidence.value,
        "rules": [rule.to_dict() for rule in report.rules],
        "findings": [finding.to_dict() for finding in report.findings],
        "findings_below_min_confidence": report.findings_below_min_confidence,
        "suppressed": [finding.to_dict() for finding in report.suppressed],
        "coverage": [record.to_dict() for record in report.coverage],
    }


def write_memory_safety_report(reports_dir: str, exe_name: str, report: MemorySafetyReport) -> str:
    """Write ``<basename of exe_name>-memory-safety.json`` into ``reports_dir``.

    Returns the path written. The name follows the metadata JSON's, which
    lowercases it.
    """
    stem = f"{os.path.basename(exe_name)}-memory-safety"
    export_metadata(reports_dir, memory_safety_document(report), stem)
    return os.path.join(reports_dir, f"{stem.lower()}.json")
