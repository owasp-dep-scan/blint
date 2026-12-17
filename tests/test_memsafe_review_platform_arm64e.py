"""arm64e: the authenticated epilogue and __auth_stubs.

``arm64e/pac_epilogue_<arch>.dylib`` are built from ``pac_epilogue.c``
with ``xcrun clang -arch <arm64|arm64e> -O1 -fno-builtin -dynamiclib``.
In the arm64e build, bad_df (0x534) ends with ``autibsp``, ``eor x16,
x30, x30, lsl #1``, ``tbz x16, #62, 0x570``, ``brk #0xc471`` at 0x56c and
the tail ``b`` to the free() auth stub at 0x570. In the arm64 build the
same function (0x4dc) ends with ``b`` to the free() stub at 0x504.
``__auth_stubs`` (0x574 to 0x5c4) is linker trampolines, not functions.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

pytestmark = pytest.mark.needs_disassembler

HERE = Path(__file__).resolve().parent / "data" / "memory-safety" / "arm64e"


def _report(arch: str):
    path = HERE / f"pac_epilogue_{arch}.dylib"
    metadata = parse(str(path), True)
    return metadata, analyze_binary(str(path), metadata, rules="default", min_confidence="medium")


@pytest.mark.parametrize(("arch", "second_free"), [("arm64", 0x504), ("arm64e", 0x570)])
def test_double_free_in_a_tail_call_is_found_on_both_architectures(arch, second_free):
    _metadata, report = _report(arch)
    double_frees = {f.address for f in report.findings if f.rule_id == "BLINT-MS-HEAP-002"}
    assert double_frees == {second_free}


def test_auth_stubs_are_neither_functions_nor_not_assessed_records():
    metadata, report = _report("arm64e")
    assert sorted(metadata["disassembled_functions"]) == [
        "0x468::_bad_copy",
        "0x4c8::_bad_snprintf",
        "0x534::_bad_df",
    ]
    (coverage,) = report.coverage
    assert coverage.functions_known == coverage.functions_analysed
    assert sum(coverage.not_assessed_counts.values()) == 0
    # The unwind table's end marker (one past the end of __text) is not a
    # function either, and the last function stops at the end of __text.
    by_name = {entry["name"]: entry for entry in metadata["functions"]}
    assert by_name["_bad_df"]["size"] == 0x574 - 0x534


def test_last_text_function_without_a_size_stops_at_the_end_of_text():
    # _input_getline_e20 (0x13e0) is the last function of __text, which
    # ends at 0x1438, and has no exact size. Its window used to run to the
    # next known start through __stubs, __stub_helper and __cstring.
    binary = (
        Path(__file__).resolve().parent
        / "data/memory-safety/bin/apple/macos-arm64/plain-O2/binary__bin20_engine_traps.dylib"
    )
    metadata = parse(str(binary), True)
    function = metadata["disassembled_functions"]["0x13e0::_input_getline_e20"]
    assert function["instruction_count"] == (0x1438 - 0x13E0) // 4
    report = analyze_binary(str(binary), metadata, rules="default", min_confidence="medium")
    assert report.coverage[0].not_assessed == ()
