"""Platform regression checks on the tier-1 corpus binaries.

These use the corpus checkout under ``BLINT_MEMSAFE_CORPUS`` and the same
``BLINT_MEMSAFE_CORPUS_TESTS=1`` switch as the other corpus tests. Each
expectation comes from the source, the platform ABI or the disassembly of
the named binary: MSVC ARM64 loads imports through adrp/ldr before blr, Go
darwin keeps its cgo wrapper behind a leading Mach-O underscore, Go ARM has
a stale data mapping symbol after its first literal, Android x86-64 uses
``inc``/``dec`` in an overlapping copy, and the Darwin variadic stack test
is pinned on the committed subset in test_memsafe_platform.py.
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

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary


def test_msvc_arm64_imports_are_named_and_copy_sizes_are_found():
    binary = CORPUS / "out/bin/msvc/windows-aarch64-msvc/plain-O2/binary__bin01_libc_call_sizes.dll"
    metadata = parse(str(binary), True)
    report = analyze_binary(str(binary), metadata, rules="default", min_confidence="medium")
    found = {(f.rule_id, f.function.name) for f in report.findings}
    assert found, "no findings on the MSVC ARM64 fixture"
    # The adrp/ldr slot load before blr must name fgets/read, and the PE
    # unwind rows must give the frame recovery the buffer bounds.
    assert any(rule == "BLINT-MS-COPY-002" for rule, _name in found)
    assert any(rule == "BLINT-MS-COPY-001" for rule, _name in found)


def test_go_darwin_cgo_crossing_uses_the_underscored_runtime_name():
    import copy

    binary = CORPUS / "out/bin/go/darwin-arm64/gofixtures"
    metadata = parse(str(binary), True, debug_info=True)
    crossings = metadata.get("cross_language_calls") or []
    hits = [
        c
        for c in crossings
        if "Cfunc_bad_cgo_copy" in str(c.get("callee")) and c.get("caller_language") == "Go"
    ]
    assert hits
    assert hits[0]["via"].startswith("cgo")
    selected = {
        key: record
        for key, record in (metadata.get("disassembled_functions") or {}).items()
        if "Cfunc_bad_cgo_copy" in str(record.get("name") or "")
        or "Cfunc_good_cgo_copy" in str(record.get("name") or "")
    }
    narrowed = copy.deepcopy(metadata)
    narrowed["disassembled_functions"] = selected
    report = analyze_binary(
        str(binary),
        narrowed,
        rules=["BLINT-MS-COPY-003", "BLINT-MS-STACK-002"],
        min_confidence="low",
    )
    copy_hits = [finding for finding in report.findings if finding.rule_id == "BLINT-MS-COPY-003"]
    assert copy_hits
    crossing = [step for step in copy_hits[0].trace if step.role.value == "crossing"]
    assert crossing and crossing[0].callee.endswith("Cfunc_bad_cgo_copy")
    assert not [
        finding for finding in report.findings if finding.rule_id == "BLINT-MS-STACK-002"
    ]


def test_go_arm_disassembly_survives_a_stale_data_mapping_symbol():
    binary = CORPUS / "out/bin/go/linux-arm/gofixtures"
    metadata = parse(str(binary), True, debug_info=True)
    assert len(metadata.get("disassembled_functions") or {}) > 1000
    crossings = metadata.get("cross_language_calls") or []
    assert any("Cfunc_bad_cgo_copy" in str(c.get("callee")) for c in crossings)


def test_android_x86_64_scanf_push_and_incdecd_are_modelled():
    root = CORPUS / "out/bin/ndk/android-x86_64/plain-O2"
    sscanf_bin = root / "binary__bin12_contracts_and_input.so"
    sscanf_meta = parse(str(sscanf_bin), True)
    sscanf_report = analyze_binary(
        str(sscanf_bin), sscanf_meta, rules=["BLINT-MS-UNINIT-002"], min_confidence="medium"
    )
    assert [f.function.name for f in sscanf_report.findings] == ["bad_sscanf_unchecked"]
    copy_bin = root / "binary__bin09_sizes_and_termination.so"
    copy_meta = parse(str(copy_bin), True)
    copy_report = analyze_binary(str(copy_bin), copy_meta, rules="default", min_confidence="medium")
    assert any(f.rule_id == "BLINT-MS-COPY-005" for f in copy_report.findings)

def test_arm64e_auth_stubs_resolve_the_same_import_names_as_arm64():
    import lief

    from blint.lib.call_names import macho_import_slots, macho_stub_names

    root = CORPUS / "out/bin/apple"
    arm64 = root / "macos-arm64/plain-O2/binary__bin01_libc_call_sizes.dylib"
    arm64e = root / "macos-arm64e/plain-O2/binary__bin01_libc_call_sizes.dylib"
    parsed = lief.parse(str(arm64e))
    assert any(section.name == "__auth_stubs" for section in parsed.sections)
    plain_stubs = {imp.name for imp in macho_stub_names(lief.parse(str(arm64))).values()}
    auth_stubs = {imp.name for imp in macho_stub_names(parsed).values()}
    assert plain_stubs and auth_stubs
    assert auth_stubs == plain_stubs
    auth_slots = {imp.name for imp in macho_import_slots(parsed).values()}
    assert auth_slots == auth_stubs
    assert any(section.name == "__auth_stubs" for section in parsed.sections)
    assert any(section.name == "__auth_got" for section in parsed.sections)


def test_apple_o0_named_function_and_arm64e_import_stub_summaries():
    import lief

    from blint.lib.memsafe import apis
    from blint.lib.memsafe.effects import CallSite
    from blint.lib.memsafe.summaries import CallTargets

    apple_root = CORPUS / "out/bin/apple"
    arm64 = apple_root / "macos-arm64/plain-O0/binary__bin12_contracts_and_input.dylib"
    meta = parse(str(arm64), True)
    report = analyze_binary(
        str(arm64), meta, rules=["BLINT-MS-IDX-003"], min_confidence="medium"
    )
    assert [f.function.name for f in report.findings] == ["_bad_constant_offset_past_heap"]

    arm64e = apple_root / "macos-arm64e/plain-O0/binary__bin08_cpp_families.dylib"
    meta = parse(str(arm64e), True)
    report = analyze_binary(
        str(arm64e), meta, rules=["BLINT-MS-HEAP-005"], min_confidence="medium"
    )
    assert "bad_malloc_delete()" in {f.function.name for f in report.findings}

    parsed = lief.parse(str(arm64e))
    targets = CallTargets.from_binary(
        parsed,
        {0x418: 104, 0x5F8: 132, 0x9AC: 16, 0x95C: 24},
    )
    stub_call = CallSite(address=0x60C, target=0x9AC, name="_malloc", import_name="malloc")
    assert targets.bound_function(stub_call) is None
    local_call = CallSite(address=0x640, target=0x418, name="touch", import_name=None)
    assert targets.bound_function(local_call) == 0x418
    provider = apis.ApiSummaryProvider.for_binary(parsed)
    summary = provider.summary_for(stub_call)
    assert summary is not None and summary.returns.kind == "allocation"


def test_go_windows_pe_crossing_uses_dwarf_subprogram_names():
    import copy

    binary = CORPUS / "out/bin/go/windows-amd64/gofixtures.exe"
    metadata = parse(str(binary), True, debug_info=True)
    crossings = metadata.get("cross_language_calls") or []
    hits = [
        entry
        for entry in crossings
        if entry.get("caller") == "main._Cfunc_bad_cgo_copy"
        and entry.get("callee") == "_cgo_52e6662b1a0d_Cfunc_bad_cgo_copy"
    ]
    assert len(hits) == 1
    assert hits[0]["caller_language"] == "Go"
    assert hits[0]["callee_language"] == "C"
    assert hits[0]["via"].startswith("cgo")
    assert hits[0]["address"] == "0x1400a6a47"
    starts = {
        0x1400A6A00,
        0x1400A6B20,
        0x1400A6C60,
        0x1400A6C80,
        0x1400A6F40,
        0x1400A6F90,
    }
    selected = {
        key: record
        for key, record in (metadata.get("disassembled_functions") or {}).items()
        if int(record["address"], 16) in starts
    }
    narrowed = copy.deepcopy(metadata)
    narrowed["disassembled_functions"] = selected
    report = analyze_binary(
        str(binary), narrowed, rules=["BLINT-MS-COPY-003"], min_confidence="low"
    )
    copy_hits = [finding for finding in report.findings if finding.rule_id == "BLINT-MS-COPY-003"]
    assert copy_hits
    crossing = [step for step in copy_hits[0].trace if step.role.value == "crossing"]
    assert crossing
    assert crossing[0].caller == "main._Cfunc_bad_cgo_copy"
    assert crossing[0].callee == "_cgo_52e6662b1a0d_Cfunc_bad_cgo_copy"


def test_go_abi0_cgo_observation_places_stack_arguments_and_crosses():
    from blint.lib.memsafe import runner
    from blint.lib.memsafe.state import Pointer, RegionKind

    binary = CORPUS / "out/bin/go/linux-amd64-noopt/gofixtures"
    metadata = parse(str(binary), True)
    record = next(
        item
        for item in (metadata.get("disassembled_functions") or {}).values()
        if item.get("name") == "main._Cfunc_bad_cgo_copy.abi0"
    )
    start = int(record["address"], 16)
    engine = runner._run_engine_pass(
        str(binary),
        runner.binary_refs(str(binary), metadata)[0],
        metadata,
        {start: record},
        None,
    )
    assert engine.error is None
    analysis = engine.analyses[start]
    observation = next(
        item for item in analysis.observations if item.call_name == "runtime.cgocall"
    )
    assert len(observation.arguments) == 8
    assert any(
        isinstance(value, Pointer) and value.region.kind is RegionKind.FRAME
        for value in observation.arguments.values()
    )
    crossings = engine.crossings
    sites = getattr(crossings, "sites", {})
    assert any(
        item.callee == "_cgo_52e6662b1a0d_Cfunc_bad_cgo_copy" for item in sites.values()
    )
    into = getattr(crossings, "into", {})
    assert "_cgo_52e6662b1a0d_Cfunc_bad_cgo_copy" in {
        item.callee for item in into.values()
    }


def test_go_o2_computed_frame_controls_stay_silent():
    import copy

    binary = CORPUS / "out/bin/go/linux-amd64/gofixtures"
    metadata = parse(str(binary), True)
    names = {
        "runtime.runPerThreadSyscall",
        "runtime.sigtrampgo",
        "runtime.adjustSignalStack",
        "reflect.moveMakeFuncArgPtrs",
        "main.goodIndex",
    }
    records = {
        key: record
        for key, record in (metadata.get("disassembled_functions") or {}).items()
        if record.get("name") in names
    }
    assert records
    subset = copy.deepcopy(metadata)
    subset["disassembled_functions"] = records
    report = analyze_binary(
        str(binary), subset, rules=["BLINT-MS-IDX-001"], min_confidence="low"
    )
    assert report.findings == ()
