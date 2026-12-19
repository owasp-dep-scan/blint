"""The memory-safety pass over parsed binaries: coverage, budgets and filtering."""

import copy
from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe import registry as registry_module
from blint.lib.memsafe.model import (
    Finding,
    NotAssessedReason,
    RuleMetadata,
    TraceStep,
)
from blint.lib.memsafe.registry import FunctionNotAssessed, register_rule
from blint.lib.memsafe.runner import (
    analysis_error_report,
    analyze_binary,
    architecture_of,
    binary_refs,
    is_analysable_unit,
    known_functions,
)

DATA = Path(__file__).resolve().parent / "data"
SUBSET = DATA / "memory-safety"
X86_ELF = SUBSET / "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
X86_ELF_STRIPPED = (
    SUBSET / "stripped/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
)
AARCH64_ELF = SUBSET / "bin/zig/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
PE_DLL = SUBSET / "bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll"
MACHO = SUBSET / "bin/apple/macos-arm64/plain-O2/binary__bin01_libc_call_sizes.dylib"
WASM = SUBSET / "bin/zig/wasm32-wasi/plain-O2/binary__bin01_libc_call_sizes.wasm"
# A PowerPC 64 LE library: a decoder exists for it, but the analysis
# has no model. The i386, ARM32, RISC-V 64 and MIPS64 builds in the
# fixture tree carry models now.
PPC64_ELF = DATA / "call-forms/ppc64le-thunks.so"



@pytest.fixture(scope="module")
def parsed():
    cache = {}

    def get(path: Path):
        if path not in cache:
            cache[path] = parse(str(path), True)
        return cache[path]

    return get


@pytest.fixture
def clean_registry(monkeypatch):
    monkeypatch.setattr(registry_module, "_RULES", {})


def toy_rule(rule_id="BLINT-MS-COPY-001", cwe=121, default=True, confidence="high", every=1):
    """A rule that reports the entry instruction of every ``every``-th function.

    It stands in for a detector: the function it flags is chosen by position,
    never by name.
    """
    meta = RuleMetadata(
        rule_id,
        (cwe,),
        rule_id.split("-")[2],
        "Toy rule",
        default,
        "" if default else "toy rule, off by default",
    )
    seen = {"count": 0}

    def detector(ctx):
        seen["count"] += 1
        if seen["count"] % every:
            return []
        start = ctx.function.start
        step = TraceStep(start, start, "sink", ctx.record["assembly"].split("\n")[0])
        return [
            Finding(
                rule_id,
                cwe,
                "Toy finding",
                "high",
                confidence,
                ctx.binary,
                ctx.function,
                start,
                [step],
            )
        ]

    register_rule(meta, detector)
    return meta


@pytest.mark.needs_disassembler
def test_no_rule_enabled_gives_no_findings_and_a_complete_coverage_record(parsed, clean_registry):
    metadata = parsed(X86_ELF)
    before = copy.deepcopy(metadata)
    report = analyze_binary(str(X86_ELF), metadata)

    assert report.findings == ()
    assert report.rules == ()
    (record,) = report.coverage
    assert record.binary.architecture == "x86_64"
    assert record.binary.format == "elf"
    assert record.binary.slice is None
    assert record.binary.sha256 == metadata["hashes"]["sha256"]
    assert record.functions_known == len(metadata["disassembled_functions"]) == 21
    assert record.functions_analysed == 21
    assert record.not_assessed == () and record.complete
    assert record.rules_run == ()
    assert record.budget.binary_instructions_used == sum(
        f["instruction_count"] for f in metadata["disassembled_functions"].values()
    )
    # The metadata that goes into the metadata JSON is untouched.
    assert metadata == before


def test_unknown_architecture_is_not_assessed_not_clean(parsed, clean_registry):
    metadata = parsed(PPC64_ELF)
    assert architecture_of(metadata) == "ppc64le"
    report = analyze_binary(str(PPC64_ELF), metadata)

    (record,) = report.coverage
    assert report.findings == ()
    assert record.functions_analysed == 0
    assert record.functions_known > 0
    assert not record.complete
    (entry,) = record.not_assessed
    assert entry.scope == "binary"
    assert entry.reason is NotAssessedReason.UNKNOWN_ARCHITECTURE
    assert "ppc64le" in entry.detail
    assert record.not_assessed_counts["unknown-architecture"] == 1


def test_a_registered_rule_never_runs_on_an_unmodelled_architecture(parsed, clean_registry):
    toy_rule()
    report = analyze_binary(str(PPC64_ELF), parsed(PPC64_ELF))
    assert report.findings == ()
    assert report.rules == ()
    assert report.coverage[0].rules_run == ()


def test_wasm_has_no_model_and_says_so(parsed, clean_registry):
    metadata = parsed(WASM)
    report = analyze_binary(str(WASM), metadata)
    (record,) = report.coverage
    assert record.binary.format == "wasm" and record.binary.architecture == "wasm32"
    assert record.functions_analysed == 0
    assert record.functions_known == 22
    assert record.not_assessed[0].reason is NotAssessedReason.UNKNOWN_ARCHITECTURE


@pytest.mark.needs_disassembler
def test_pe_and_macho_cover_every_function_they_found(parsed, clean_registry):
    pe = parsed(PE_DLL)
    report = analyze_binary(str(PE_DLL), pe)
    (record,) = report.coverage
    assert (record.binary.format, record.binary.architecture) == ("pe", "x86_64")
    image_base = int(pe["imagebase"])
    starts = known_functions(pe, "x86_64")
    # Function addresses are virtual addresses, not image-relative ones.
    assert min(starts) >= image_base
    assert record.functions_known == record.functions_analysed + len(record.not_assessed)
    assert record.functions_analysed >= 500
    assert all(entry.reason is NotAssessedReason.NOT_DISASSEMBLED for entry in record.not_assessed)

    macho = parsed(MACHO)
    report = analyze_binary(str(MACHO), macho)
    (record,) = report.coverage
    assert (record.binary.format, record.binary.architecture) == ("macho", "aarch64")
    # 21 functions in __text; the compact unwind table's end marker at 0x1228
    # (the end of __text, where __stubs starts) is not a function.
    assert record.functions_analysed == 21 and record.complete


@pytest.mark.needs_disassembler
def test_known_function_not_disassembled_is_listed_with_its_address(parsed, clean_registry):
    metadata = copy.deepcopy(parsed(X86_ELF))
    dropped_key = next(iter(metadata["disassembled_functions"]))
    dropped = metadata["disassembled_functions"].pop(dropped_key)
    report = analyze_binary(str(X86_ELF), metadata)
    (record,) = report.coverage
    assert record.functions_known == 21 and record.functions_analysed == 20
    (entry,) = record.not_assessed
    assert entry.scope == "function"
    assert entry.reason is NotAssessedReason.NOT_DISASSEMBLED
    assert entry.address == int(dropped["address"], 16)


def test_a_binary_with_no_disassembly_gets_one_binary_level_entry(parsed, clean_registry):
    metadata = copy.deepcopy(parsed(X86_ELF))
    metadata["disassembled_functions"] = {}
    (record,) = analyze_binary(str(X86_ELF), metadata).coverage
    assert record.functions_analysed == 0
    (entry,) = record.not_assessed
    assert (entry.scope, entry.reason) == ("binary", NotAssessedReason.NOT_DISASSEMBLED)

    metadata["disassembly_skipped"] = "fairplay_encrypted"
    (record,) = analyze_binary(str(X86_ELF), metadata).coverage
    assert record.not_assessed[0].detail == "fairplay_encrypted"


@pytest.mark.needs_disassembler
def test_function_without_a_cfg_is_not_assessed(parsed, clean_registry):
    metadata = copy.deepcopy(parsed(X86_ELF))
    key = next(iter(metadata["disassembled_functions"]))
    metadata["disassembled_functions"][key].pop("cfg")
    (record,) = analyze_binary(str(X86_ELF), metadata).coverage
    (entry,) = record.not_assessed
    assert entry.reason is NotAssessedReason.NO_CFG
    assert record.functions_analysed == 20


@pytest.mark.needs_disassembler
def test_findings_are_collected_sorted_and_filtered_by_confidence(parsed, clean_registry):
    toy_rule(confidence="medium")
    toy_rule("BLINT-MS-HEAP-001", 416, confidence="low")
    metadata = parsed(X86_ELF)
    report = analyze_binary(str(X86_ELF), metadata, rules="all", min_confidence="medium")
    assert len(report.findings) == 21
    assert report.findings_below_min_confidence == 21
    assert {f.rule_id for f in report.findings} == {"BLINT-MS-COPY-001"}
    assert [f.address for f in report.findings] == sorted(f.address for f in report.findings)
    assert [m.rule_id for m in report.rules] == ["BLINT-MS-COPY-001", "BLINT-MS-HEAP-001"]
    assert report.coverage[0].rules_run == ("BLINT-MS-COPY-001", "BLINT-MS-HEAP-001")

    low = analyze_binary(str(X86_ELF), metadata, rules="all", min_confidence="low")
    assert len(low.findings) == 42 and low.findings_below_min_confidence == 0
    high = analyze_binary(str(X86_ELF), metadata, rules="all", min_confidence="high")
    assert high.findings == () and high.findings_below_min_confidence == 42


@pytest.mark.needs_disassembler
def test_rules_off_by_default_run_only_when_selected(parsed, clean_registry):
    toy_rule(default=False)
    metadata = parsed(X86_ELF)
    assert analyze_binary(str(X86_ELF), metadata).findings == ()
    assert len(analyze_binary(str(X86_ELF), metadata, rules="BLINT-MS-COPY-001").findings) == 21


@pytest.mark.needs_disassembler
def test_function_budget_lists_the_large_functions_and_runs_the_rest(parsed, clean_registry):
    toy_rule()
    metadata = parsed(X86_ELF)
    counts = sorted(f["instruction_count"] for f in metadata["disassembled_functions"].values())
    limit = counts[-4]
    report = analyze_binary(str(X86_ELF), metadata, max_function_instructions=limit)
    (record,) = report.coverage
    over = [c for c in counts if c > limit]
    assert record.not_assessed_counts["budget-exhausted"] == len(over) > 0
    assert record.functions_analysed == 21 - len(over)
    assert len(report.findings) == record.functions_analysed
    assert all(
        e.reason is NotAssessedReason.BUDGET_EXHAUSTED and e.address for e in record.not_assessed
    )
    assert record.budget.max_function_instructions == limit


@pytest.mark.needs_disassembler
def test_binary_budget_stops_in_address_order_and_never_aborts(parsed, clean_registry):
    metadata = parsed(X86_ELF)
    ordered = sorted(
        metadata["disassembled_functions"].values(), key=lambda f: int(f["address"], 16)
    )
    limit = sum(f["instruction_count"] for f in ordered[:5])
    (record,) = analyze_binary(str(X86_ELF), metadata, max_binary_instructions=limit).coverage
    assert record.functions_analysed >= 5
    listed = sorted(e.address for e in record.not_assessed)
    assert listed and listed == sorted(listed)
    # Everything after the budget ran out is listed, in address order.
    assert listed[-1] == int(ordered[-1]["address"], 16)
    assert record.budget.binary_instructions_used <= limit
    assert all(e.reason is NotAssessedReason.BUDGET_EXHAUSTED for e in record.not_assessed)
    # A limit of 0 switches the budget off.
    (record,) = analyze_binary(
        str(X86_ELF), metadata, max_function_instructions=0, max_binary_instructions=0
    ).coverage
    assert record.complete


@pytest.mark.needs_disassembler
def test_detector_failures_are_recorded_and_the_run_goes_on(parsed, clean_registry):
    calls = {"n": 0}

    def detector(ctx):
        calls["n"] += 1
        if calls["n"] == 2:
            raise FunctionNotAssessed(NotAssessedReason.UNSUPPORTED_INSTRUCTION, "vector op")
        if calls["n"] == 3:
            raise RuntimeError("detector bug")
        return []

    register_rule(RuleMetadata("BLINT-MS-COPY-001", (121,), "COPY", "t", True), detector)
    (record,) = analyze_binary(str(X86_ELF), parsed(X86_ELF)).coverage
    reasons = [e.reason for e in record.not_assessed]
    assert reasons == [NotAssessedReason.UNSUPPORTED_INSTRUCTION, NotAssessedReason.ANALYSIS_ERROR]
    assert record.not_assessed[0].detail == "vector op"
    assert "RuntimeError" in record.not_assessed[1].detail
    assert record.functions_analysed == 19


@pytest.mark.needs_disassembler
def test_a_detector_that_reports_the_wrong_rule_or_cwe_is_an_analysis_error(
    parsed, clean_registry
):
    def wrong_cwe(ctx):
        start = ctx.function.start
        step = TraceStep(start, start, "sink", "x")
        return [
            Finding(
                "BLINT-MS-COPY-001",
                787,
                "t",
                "high",
                "high",
                ctx.binary,
                ctx.function,
                start,
                [step],
            )
        ]

    register_rule(RuleMetadata("BLINT-MS-COPY-001", (121,), "COPY", "t", True), wrong_cwe)
    report = analyze_binary(str(X86_ELF), parsed(X86_ELF))
    assert report.findings == ()
    assert report.coverage[0].not_assessed_counts["analysis-error"] == 21


@pytest.mark.needs_disassembler
def test_stripped_binary_functions_keep_a_usable_identity(parsed, clean_registry):
    toy_rule()
    report = analyze_binary(str(X86_ELF_STRIPPED), parsed(X86_ELF_STRIPPED))
    assert len(report.findings) == 21
    for finding in report.findings:
        # Exported functions keep their dynamic-symbol names, which are identities.
        assert finding.function.identity.startswith(("sym:", "shape:"))


def test_synthetic_function_names_fall_back_to_the_shape(parsed, clean_registry):
    toy_rule()
    metadata = copy.deepcopy(parsed(X86_ELF))
    for key, record in list(metadata["disassembled_functions"].items()):
        record["name"] = f"sub_{int(record['address'], 16):x}"
    report = analyze_binary(str(X86_ELF), metadata)
    assert all(f.function.name == f"sub_{f.function.start:x}" for f in report.findings)
    assert all(f.function.identity.startswith("shape:") for f in report.findings)


def test_universal_macho_gets_one_record_per_slice(parsed, clean_registry):
    path = DATA / "embedded/brotli-universal-x86_64-patched.dylib"
    metadata = parsed(path)
    refs = binary_refs(str(path), metadata)
    assert [r.slice.index for r in refs] == [0, 1]
    assert refs[0].slice.architecture == refs[0].architecture
    report = analyze_binary(str(path), metadata)
    assert len(report.coverage) == 2
    primary, other = report.coverage
    assert primary.binary.slice.index == 0 and other.binary.slice.index == 1
    # Every slice is disassembled and analysed now; the second from its own
    # slice_disassembly block, under its own architecture.
    assert other.functions_analysed > 0
    assert other.binary.architecture == "aarch64"
    assert primary.binary.sha256 == other.binary.sha256


def test_units_that_are_not_binaries_get_no_record(clean_registry):
    assert not is_analysable_unit({"exe_type": "msi"})
    assert analyze_binary("x.msi", {"exe_type": "msi"}) is None
    assert is_analysable_unit({"binary_type": "ELF"})
    assert is_analysable_unit({"exe_type": "dexbinary"})
    managed = {
        "is_dotnet": True,
        "binary_type": "PE",
        "machine_type": "AMD64",
        "llvm_target_tuple": "x86_64-pc-windows-msvc",
        "hashes": {"sha256": "a" * 64},
    }
    (record,) = analyze_binary("app.dll", managed).coverage
    assert "managed" in record.not_assessed[0].detail
    assert record.not_assessed[0].reason is NotAssessedReason.UNKNOWN_ARCHITECTURE


def test_arm64ec_is_not_taken_for_aarch64():
    assert (
        architecture_of(
            {"machine_type": "ARM64EC", "llvm_target_tuple": "aarch64-pc-windows-msvc"}
        )
        == "arm64ec"
    )
    assert (
        architecture_of({"machine_type": "ARM64", "llvm_target_tuple": "aarch64-pc-windows-msvc"})
        == "aarch64"
    )
    assert architecture_of({"llvm_target_tuple": "i686-unknown-linux-android"}) == "i386"
    assert architecture_of({}) == "unknown"


@pytest.mark.needs_disassembler
def test_aarch64_is_modelled_like_x86_64(parsed, clean_registry):
    (record,) = analyze_binary(str(AARCH64_ELF), parsed(AARCH64_ELF)).coverage
    assert record.binary.architecture == "aarch64"
    assert record.functions_analysed == record.functions_known == 21


def test_thumb_bit_is_dropped_only_for_32_bit_arm():
    metadata = {"functions": [{"name": "f", "address": "0x1001", "size": 4}]}
    assert list(known_functions(metadata, "arm")) == [0x1000]
    assert list(known_functions(metadata, "armv7")) == [0x1000]
    assert list(known_functions(metadata, "arm64ec")) == [0x1001]
    assert list(known_functions(metadata, "aarch64")) == [0x1001]


def test_dalvik_files_are_reported_as_dex_without_a_model(clean_registry):
    metadata = {"exe_type": "dexbinary", "hashes": {"sha256": "a" * 64}}
    (record,) = analyze_binary("classes.dex", metadata).coverage
    assert record.binary.format == "dex"
    assert record.not_assessed[0].reason is NotAssessedReason.UNKNOWN_ARCHITECTURE
    assert "Dalvik" in record.not_assessed[0].detail


@pytest.mark.needs_disassembler
def test_a_function_without_a_cfg_spends_nothing_from_the_binary_budget(parsed, clean_registry):
    metadata = copy.deepcopy(parsed(X86_ELF))
    ordered = sorted(
        metadata["disassembled_functions"].values(), key=lambda f: int(f["address"], 16)
    )
    first, second = ordered[0], ordered[1]
    first.pop("cfg")
    # Room for the second function only: the first, which has no graph, must
    # not use it up.
    limit = second["instruction_count"]
    (record,) = analyze_binary(
        str(X86_ELF), metadata, max_function_instructions=0, max_binary_instructions=limit
    ).coverage
    reasons = {e.address: e.reason for e in record.not_assessed}
    assert reasons[int(first["address"], 16)] is NotAssessedReason.NO_CFG
    assert int(second["address"], 16) not in reasons
    assert record.budget.binary_instructions_used == limit


@pytest.mark.needs_disassembler
def test_unnamed_functions_that_share_a_shape_get_distinct_identities(parsed, clean_registry):
    toy_rule()
    metadata = copy.deepcopy(parsed(X86_ELF))
    records = sorted(
        metadata["disassembled_functions"].values(), key=lambda f: int(f["address"], 16)
    )
    for record in records:
        record["name"] = f"sub_{int(record['address'], 16):x}"
    # Two functions with one mnemonic sequence, as linker-duplicated helpers have.
    records[3]["fuzzy_hash"] = records[1]["fuzzy_hash"]
    report = analyze_binary(str(X86_ELF), metadata)
    by_start = {f.function.start: f for f in report.findings}
    one = by_start[int(records[1]["address"], 16)]
    two = by_start[int(records[3]["address"], 16)]
    assert one.function.identity == f"shape:{records[1]['fuzzy_hash']}#0"
    assert two.function.identity == f"shape:{records[1]['fuzzy_hash']}#1"
    assert one.fingerprint != two.fingerprint
    assert len({f.fingerprint for f in report.findings}) == len(report.findings)


def test_analysis_error_report_marks_the_binary_not_assessed(parsed, clean_registry):
    report = analysis_error_report(str(X86_ELF), parsed(X86_ELF), RuntimeError("boom"))
    (record,) = report.coverage
    (entry,) = record.not_assessed
    assert entry.scope == "binary"
    assert entry.reason is NotAssessedReason.ANALYSIS_ERROR
    assert entry.detail == "RuntimeError: boom"
    assert not report.findings
    # Without a readable file or a recorded digest there is nothing to name.
    assert analysis_error_report("/no/such/file", {"binary_type": "ELF"}, ValueError()) is None
