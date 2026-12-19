"""PE functions that .pdata leaves out or splits.

Both DLLs are the memory-safety corpus build of
``src/binary/bin09_sizes_and_termination.c`` with ``cl.exe /O2 /MD`` 19.44.35228
from the Visual Studio 2022 Build Tools (``tools/build_msvc.py``, the
``plain-O2`` builds), copied unchanged.

``bad_overlapping_memcpy`` is a leaf that tail-calls ``memcpy``, so MSVC
emits no .pdata entry for it and the DLL has no symbol for it: it sits at
RVA 0x1000 on x64 (before the first .pdata entry at 0x1020; ``jmp memcpy``
at 0x180001013) and at 0x35a8 on ARM64 (between ``udf #0`` padding words;
``b memcpy`` at 0x1800035bc). On ARM64 MSVC also shrink-wraps
``bad_strlen_without_terminator`` into three contiguous .pdata entries,
0x3678, 0x36a4 and 0x36c0; the last two have prologs that reach ``end_c``,
and the second carries the ``strcpy`` call at 0x1800036b4. On x64 the same
call is at 0x1800010f4.

The addresses below are the instructions ``llvm-objdump -d`` shows.
"""

from __future__ import annotations

from pathlib import Path

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.funcdisc.complete import find_pe_gap_candidates
from blint.lib.memsafe.runner import analyze_binary

SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety" / "pe-pdata"
X64_DLL = SUBSET / "bin09_msvc_x86_64_O2.dll"
ARM64_DLL = SUBSET / "bin09_msvc_aarch64_O2.dll"


def _extents(metadata):
    return [
        (int(entry["rva_start"], 16), int(entry["rva_end"], 16))
        for entry in metadata["exceptions"]
    ]


def test_arm64_shrink_wrapped_fragments_join_their_function():
    metadata = parse(str(ARM64_DLL), False)
    fragments = sorted(
        (entry["rva_start"], entry.get("fragment_of"))
        for entry in metadata["exceptions"]
        if entry.get("fragment")
    )
    assert fragments == [
        ("0x3638", "0x3618"),
        ("0x366c", "0x3618"),
        ("0x36a4", "0x3678"),
        ("0x36c0", "0x3678"),
        ("0x37a8", "0x3788"),
        ("0x37d8", "0x3788"),
        ("0x381c", "0x37e8"),
        ("0x383c", "0x37e8"),
    ]
    by_start = {entry["rva_start"]: entry for entry in metadata["exceptions"]}
    assert by_start["0x3678"]["function_length"] == 0x54
    assert by_start["0x3678"]["length"] == 44


def test_leaf_functions_without_pdata_are_gap_candidates():
    x64 = parse(str(X64_DLL), False)
    arm64 = parse(str(ARM64_DLL), False)
    x64_found = find_pe_gap_candidates(
        lief.PE.parse(str(X64_DLL)), "x86_64", _extents(x64), set()
    )
    arm64_found = find_pe_gap_candidates(
        lief.PE.parse(str(ARM64_DLL)), "aarch64", _extents(arm64), set()
    )
    assert x64_found[:4] == [0x1000, 0x1050, 0x1140, 0x1150]
    # `ja; int3; ret` inside the function at 0x1ee8 does not split it at the
    # int3, and leaf functions back to back with no padding stay one run.
    assert 0x1F02 not in x64_found
    assert 0x1EE0 in x64_found
    assert arm64_found[:4] == [0x35A8, 0x3610, 0x3708, 0x3710]


@pytest.mark.needs_disassembler
def test_msvc_x64_leaf_without_pdata_is_analysed():
    metadata = parse(str(X64_DLL), True)
    assert "0x180001000::sub_1000" in metadata["disassembled_functions"]
    assert {"name": "sub_1000", "address": "0x1000", "source": "pdata-gap"} in metadata[
        "discovered_functions"
    ]
    report = analyze_binary(str(X64_DLL), metadata, rules="BLINT-MS-COPY-005,BLINT-MS-STR-001", min_confidence="medium")
    assert sorted((f.rule_id, f.address) for f in report.findings) == [
        ("BLINT-MS-COPY-005", 0x180001013),
        ("BLINT-MS-STR-001", 0x1800010F4),
    ]


@pytest.mark.needs_disassembler
def test_msvc_arm64_leaf_and_split_function_are_analysed():
    metadata = parse(str(ARM64_DLL), True)
    functions = metadata["disassembled_functions"]
    assert "0x1800035a8::sub_35a8" in functions
    assert functions["0x180003678::sub_3678"]["instruction_count"] == 21
    assert not any("36a4" in key or "36c0" in key for key in functions)
    report = analyze_binary(str(ARM64_DLL), metadata, rules="BLINT-MS-COPY-005,BLINT-MS-STR-001", min_confidence="medium")
    assert sorted((f.rule_id, f.address) for f in report.findings) == [
        ("BLINT-MS-COPY-005", 0x1800035BC),
        ("BLINT-MS-STR-001", 0x1800036B4),
    ]
