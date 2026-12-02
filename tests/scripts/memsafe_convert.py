#!/usr/bin/env python3
"""Convert blint's memory-safety output to the scorer's finding format.

blint writes one `<name>-memory-safety.json` per binary. `memsafe_score.py`
reads findings as a JSON list, one object per finding, and a list of the
binaries a run analysed. This script reads one or more of blint's documents (or
directories that hold them) and writes both, so a run is scored with one
command:

    memsafe_score.py reports/            # the scorer converts on its own
    memsafe_convert.py reports/ -o findings.json --scanned scanned.txt

A finding becomes

    {"binary": "<path blint was given>", "address": "0x1ee8", "function": "name",
     "cwe": "CWE-121", "rule": "BLINT-MS-COPY-001", "confidence": "high"}

The binary path is kept as blint wrote it, whatever its separators or drive
letter, because the scorer matches paths by their trailing components.

A binary counts as scanned when its coverage record has no binary-level
not-assessed entry, so a binary blint could not look at (an unknown
architecture, a file that was not disassembled) is left out of the scorer's
recall instead of counting every label in it as a miss.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DOCUMENT_SUFFIX = "-memory-safety.json"


def is_blint_document(data: object) -> bool:
    """True for a parsed `<name>-memory-safety.json` document."""
    return (
        isinstance(data, dict)
        and "format_version" in data
        and isinstance(data.get("findings"), list)
        and isinstance(data.get("coverage"), list)
    )


def convert_document(document: dict) -> tuple[list[dict], list[str]]:
    """The scorer's findings and the paths of the binaries that were scanned."""
    findings = []
    for item in document["findings"]:
        function = item.get("function") or {}
        findings.append(
            {
                "binary": item["binary"]["path"],
                "address": item["address"],
                "function": function.get("name"),
                "cwe": f"CWE-{item['cwe']}",
                "rule": item["rule_id"],
                "confidence": item["confidence"],
            }
        )
    scanned: list[str] = []
    for record in document["coverage"]:
        if any(entry.get("scope") == "binary" for entry in record.get("not_assessed", [])):
            continue
        path = record["binary"]["path"]
        if path not in scanned:
            scanned.append(path)
    return findings, scanned


def find_documents(paths: list[Path]) -> list[Path]:
    """The documents named by `paths`: files as given, directories searched."""
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            found.extend(sorted(path.rglob(f"*{DOCUMENT_SUFFIX}")))
        else:
            found.append(path)
    return found


def convert_paths(paths: list[Path]) -> tuple[list[dict], list[str]]:
    findings: list[dict] = []
    scanned: list[str] = []
    for path in find_documents(paths):
        data = json.loads(path.read_text(encoding="utf-8"))
        if not is_blint_document(data):
            raise SystemExit(f"{path} is not a blint memory-safety document")
        more, seen = convert_document(data)
        findings.extend(more)
        scanned.extend(p for p in seen if p not in scanned)
    return findings, scanned


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "documents", nargs="+", type=Path, help="memory-safety documents or directories"
    )
    ap.add_argument("-o", "--output", type=Path, help="write the findings here (default: stdout)")
    ap.add_argument("--scanned", type=Path, help="write the scanned binaries here, one per line")
    args = ap.parse_args(argv)
    findings, scanned = convert_paths(args.documents)
    text = json.dumps(findings, indent=1) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.scanned:
        args.scanned.write_text("".join(f"{p}\n" for p in scanned), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
