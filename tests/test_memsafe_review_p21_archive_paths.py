"""Memory-safety output names an archive member as ``archive(member)``.

``review-p21/libtail_member.a`` is ``llvm-ar rcs libtail_member.a
tail_free_x86_64.so``: one member, the shared object whose
``bad_tail_df`` double free (HEAP-002 at 0x142c) the tail-jump test
pins. blint extracts members into a temporary ``ar-temp-*`` directory;
the findings, the memory-safety report and SARIF must show the archive
path with the member name instead of that directory.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

ARCHIVE = Path(__file__).resolve().parent / "data" / "memory-safety" / "review-p21" / "libtail_member.a"


def test_archive_member_locations_read_archive_and_member():
    from blint.lib.binary import parse
    from blint.lib.memsafe.output import memory_safety_document
    from blint.lib.memsafe.runner import analyze_binary
    from blint.lib.sarif import build_sarif, sarif_artifact
    from blint.lib.utils import display_path, extract_ar

    members = extract_ar(str(ARCHIVE))
    assert len(members) == 1
    member = members[0]
    assert "ar-temp" in member
    shown = f"{ARCHIVE}(tail_free_x86_64.so)"
    assert display_path(member) == shown

    metadata = parse(member, True)
    report = analyze_binary(member, metadata, rules="all", min_confidence="low")
    assert ("BLINT-MS-HEAP-002", 0x142C) in {(f.rule_id, f.address) for f in report.findings}
    for finding in report.findings:
        assert finding.binary.path == shown
    assert {record.binary.path for record in report.coverage} == {shown}

    document = json.dumps(memory_safety_document(report))
    assert "ar-temp" not in document
    assert json.dumps(shown)[1:-1] in document

    sarif = json.dumps(
        build_sarif([sarif_artifact(display_path(member), metadata)], memory_safety=[report])
    )
    assert "ar-temp" not in sarif
    assert "tail_free_x86_64.so" in sarif
