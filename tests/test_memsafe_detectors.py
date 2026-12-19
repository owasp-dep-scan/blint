"""The registered detectors over the labelled fixtures.

Expected findings come from the fixture sources: each ``@expect``
line names the CWE and sink, each ``@nofinding`` twin must stay
silent, and the addresses, CWEs and trace roles asserted here are
literals read off those sources and the builds' disassembly.
"""

from __future__ import annotations

import copy
from functools import cache
from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe.model import NotAssessedReason, TraceRole
from blint.lib.memsafe.registry import registered_rules
from blint.lib.memsafe.runner import analyze_binary

pytestmark = pytest.mark.needs_disassembler

SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety"

BUILDS = {
    "x86_64-O0": ("zig/linux-x86_64-gnu", "plain-O0"),
    "x86_64-O2": ("zig/linux-x86_64-gnu", "plain-O2"),
    "aarch64-O0": ("zig/linux-aarch64-gnu", "plain-O0"),
    "aarch64-O2": ("zig/linux-aarch64-gnu", "plain-O2"),
}
ARM32_O0 = ("zig/linux-armhf-gnu", "plain-O0")


@cache
def _report(build: str, fixture: str, stripped: bool = False):
    target, opt = BUILDS[build]
    base = "stripped" if stripped else "bin"
    path = SUBSET / base / target / opt / f"{fixture}.so"
    metadata = parse(str(path), True)
    return analyze_binary(str(path), metadata, rules="all", min_confidence="low")


@cache
def _arm32_report(fixture: str):
    target, opt = ARM32_O0
    path = SUBSET / "bin" / target / opt / f"{fixture}.so"
    metadata = parse(str(path), True)
    return analyze_binary(str(path), metadata, rules="all", min_confidence="low")


def _by_function(report):
    """Findings of one run grouped by the function they are in."""
    grouped: dict[str, list] = {}
    for finding in report.findings:
        grouped.setdefault(finding.function.name or "", []).append(finding)
    return grouped


REVIEW_RULES = {"BLINT-MS-API-001", "BLINT-MS-API-002"}


def _rules_in(report, function: str) -> set[str]:
    """Detector rules in one function (reviews counted apart)."""
    return {
        f.rule_id
        for f in _by_function(report).get(function, [])
        if f.rule_id not in REVIEW_RULES
    }


def _all_rules_in(report, function: str) -> set[str]:
    return {f.rule_id for f in _by_function(report).get(function, [])}


def test_copy_rules_are_registered_with_claims_and_defaults():
    rules = registered_rules()
    copy_001 = rules["BLINT-MS-COPY-001"]
    assert copy_001.metadata.cwe == (121, 122, 787)
    assert copy_001.metadata.default_enabled is False
    assert copy_001.metadata.precision_note
    assert copy_001.needs_engine is True
    assert copy_001.claims("x86_64") and copy_001.claims("aarch64")
    copy_002 = rules["BLINT-MS-COPY-002"]
    assert copy_002.metadata.cwe == (121, 787)
    assert copy_002.metadata.default_enabled is True
    # A rule that ships disabled keeps the pair its gate measured first.
    assert not copy_001.claims("arm32") and not copy_001.claims("riscv64")
    # A default-on rule also claims ARM32, and no rule claims RISC-V 64 or i386.
    assert copy_002.claims("arm32")
    assert not copy_002.claims("riscv64") and not copy_002.claims("i386")
    for rule_id in ("BLINT-MS-COPY-003", "BLINT-MS-COPY-004"):
        rule = rules[rule_id]
        assert rule.metadata.default_enabled is False
        assert rule.metadata.precision_note


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_copy001_labelled_overflows(build, stripped):
    report = _report(build, "binary__bin01_libc_call_sizes", stripped)
    assert "BLINT-MS-COPY-001" in _rules_in(report, "bad_memcpy_large_const")
    assert "BLINT-MS-COPY-001" in _rules_in(report, "bad_memcpy_small_const")
    assert _rules_in(report, "good_memcpy_exact") == set()
    finding = next(
        f
        for f in _by_function(report)["bad_memcpy_large_const"]
        if f.rule_id == "BLINT-MS-COPY-001"
    )
    assert finding.cwe == 121
    roles = [step.role for step in finding.trace]
    assert TraceRole.BUFFER_ORIGIN in roles
    assert TraceRole.EXTENT in roles
    assert TraceRole.LENGTH in roles
    assert roles[-1] is TraceRole.SINK
    assert finding.address == finding.trace[-1].address
    assert all(step.address >= finding.function.start for step in finding.trace)


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_copy002_labelled_sizes(build):
    report = _report(build, "binary__bin01_libc_call_sizes")
    for function in (
        "bad_snprintf_size_too_big",
        "bad_read_count_too_big",
        "bad_fgets_size_too_big",
    ):
        assert "BLINT-MS-COPY-002" in _rules_in(report, function), (build, function)
    for function in ("good_snprintf_sizeof", "good_read_sizeof", "good_fgets_sizeof"):
        assert _rules_in(report, function) == set(), (build, function)


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_copy003_labelled_unbounded(build):
    report = _report(build, "binary__bin01_libc_call_sizes")
    for function in (
        "bad_strcpy_param",
        "bad_strcat_param",
        "bad_sprintf_param",
        "bad_scanf_unbounded",
        "bad_gets",
    ):
        assert "BLINT-MS-COPY-003" in _rules_in(report, function), (build, function)
    assert _rules_in(report, "good_strcpy_literal") == set()
    assert _rules_in(report, "good_scanf_width") == set()


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_copy004_labelled_source_length(build):
    report = _report(build, "binary__bin01_libc_call_sizes")
    assert "BLINT-MS-COPY-004" in _rules_in(report, "bad_strncpy_source_length")
    assert _rules_in(report, "good_strncpy_dest_size") == set()


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_str001_labelled_allocation(build, stripped):
    report = _report(build, "binary__bin09_sizes_and_termination", stripped)
    assert "BLINT-MS-STR-001" in _rules_in(report, "bad_strlen_without_terminator")
    assert "BLINT-MS-STR-001" not in _rules_in(report, "good_strlen_plus_one")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_str002_labelled_termination(build, stripped):
    report = _report(build, "binary__bin09_sizes_and_termination", stripped)
    for function in ("bad_strncpy_no_terminator", "bad_read_no_terminator"):
        assert "BLINT-MS-STR-002" in _rules_in(report, function), (build, function)
    for function in ("good_strncpy_terminated", "good_read_terminated"):
        assert "BLINT-MS-STR-002" not in _rules_in(report, function), (build, function)
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    for function in (
        "good_strncpy_store_zero_last",
        "good_read_then_terminated_by_helper",
        "good_read_into_zeroed_buffer",
    ):
        assert "BLINT-MS-STR-002" not in _rules_in(traps, function), (build, function)


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_size001_labelled_pointer_sizes(build, stripped):
    # The bin09 memcpy and the bin19 memset at -O2 and on AArch64 are
    # inlined by the compiler into pointer-width loads and stores,
    # which read exactly like a correct field copy, so the call form
    # above is what remains; the x86_64 -O0 memset stays a call.
    report = _report(build, "binary__bin09_sizes_and_termination", stripped)
    assert "BLINT-MS-SIZE-001" not in _rules_in(report, "good_sizeof_object_copy")
    assert "BLINT-MS-SIZE-001" not in _rules_in(report, "good_clear_pointer_slot")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-SIZE-001" not in _rules_in(traps, "good_memcpy_pointer_slot")
    if build == "x86_64-O0" and not stripped:
        # Stripped, no frame extent is proven for the buffer.
        assert "BLINT-MS-SIZE-001" in _rules_in(traps, "bad_memset_pointer_size_on_large")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_copy005_labelled_overlaps(build, stripped):
    report = _report(build, "binary__bin09_sizes_and_termination", stripped)
    assert "BLINT-MS-COPY-005" in _rules_in(report, "bad_overlapping_memcpy")
    assert "BLINT-MS-COPY-005" not in _rules_in(report, "good_overlapping_memmove")
    contracts = _report(build, "binary__bin12_contracts_and_input", stripped)
    assert "BLINT-MS-COPY-005" in _rules_in(contracts, "bad_sprintf_overlap")
    assert "BLINT-MS-COPY-005" not in _rules_in(contracts, "good_sprintf_append")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-COPY-005" not in _rules_in(traps, "good_memmove_overlap19")
    assert "BLINT-MS-COPY-005" not in _rules_in(traps, "good_memcpy_between_blocks")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_ret001_labelled_snprintf_results(build, stripped):
    report = _report(build, "binary__bin10_returns_and_lifetimes", stripped)
    assert "BLINT-MS-RET-001" in _rules_in(report, "bad_snprintf_result_as_offset")
    assert "BLINT-MS-RET-001" not in _rules_in(report, "good_snprintf_result_clamped")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-RET-001" not in _rules_in(traps, "good_snprintf_clamped_offset")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_ret002_labelled_read_results(build, stripped):
    report = _report(build, "binary__bin10_returns_and_lifetimes", stripped)
    assert "BLINT-MS-RET-002" in _rules_in(report, "bad_read_result_as_length")
    assert "BLINT-MS-RET-002" not in _rules_in(report, "good_read_result_checked")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_uninit002_labelled_sscanf(build, stripped):
    report = _report(build, "binary__bin12_contracts_and_input", stripped)
    assert "BLINT-MS-UNINIT-002" in _rules_in(report, "bad_sscanf_unchecked")
    assert "BLINT-MS-UNINIT-002" not in _rules_in(report, "good_sscanf_checked")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_null002_labelled_getenv(build, stripped):
    report = _report(build, "binary__bin12_contracts_and_input", stripped)
    assert "BLINT-MS-NULL-002" in _rules_in(report, "bad_getenv_unchecked")
    assert "BLINT-MS-NULL-002" not in _rules_in(report, "good_getenv_checked")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-NULL-002" not in _rules_in(traps, "good_getenv_checked_on_copy")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_null003_labelled_mmap(build, stripped):
    report = _report(build, "binary__bin12_contracts_and_input", stripped)
    assert "BLINT-MS-NULL-003" in _rules_in(report, "bad_mmap_null_check")
    assert "BLINT-MS-NULL-003" not in _rules_in(report, "good_mmap_failed_check")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-NULL-003" not in _rules_in(traps, "good_mmap_map_failed19")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_fmt002_labelled_short_format(build, stripped):
    report = _report(build, "binary__bin12_contracts_and_input", stripped)
    assert "BLINT-MS-FMT-002" in _rules_in(report, "bad_format_too_few_arguments")
    assert "BLINT-MS-FMT-002" not in _rules_in(report, "good_format_arguments")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_stack002_labelled_escapes(build, stripped):
    report = _report(build, "binary__bin10_returns_and_lifetimes", stripped)
    assert "BLINT-MS-STACK-002" in _rules_in(report, "bad_return_stack_buffer")
    assert "BLINT-MS-STACK-002" in _rules_in(report, "bad_store_stack_address")
    assert "BLINT-MS-STACK-002" not in _rules_in(report, "good_store_heap_copy")
    contracts = _report(build, "binary__bin12_contracts_and_input", stripped)
    assert "BLINT-MS-STACK-002" in _rules_in(contracts, "bad_putenv_stack")
    assert "BLINT-MS-STACK-002" not in _rules_in(contracts, "good_putenv_heap")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-STACK-002" not in _rules_in(traps, "good_frame_address_to_readers")
    if build.endswith("-O0"):
        # At -O2 the compiler deletes the body (a store through a
        # never-assigned global) and the truth marks it absent.
        assert "BLINT-MS-STACK-002" in _rules_in(traps, "bad_frame_address_stored_to_heap")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_stack003_labelled_alloca_loop(build, stripped):
    report = _report(build, "binary__bin10_returns_and_lifetimes", stripped)
    assert "BLINT-MS-STACK-003" in _rules_in(report, "bad_alloca_in_loop")
    assert "BLINT-MS-STACK-003" not in _rules_in(report, "good_buffer_outside_loop")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-STACK-003" not in _rules_in(traps, "good_vla_in_loop_restored19")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_uninit001_labelled_reads(build, stripped):
    report = _report(build, "binary__bin10_returns_and_lifetimes", stripped)
    assert "BLINT-MS-UNINIT-001" in _rules_in(report, "bad_uninitialised_read")
    assert "BLINT-MS-UNINIT-001" not in _rules_in(report, "good_initialised_read")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_fd001_labelled_file_closes(build, stripped):
    report = _report(build, "binary__bin12_contracts_and_input", stripped)
    assert "BLINT-MS-FD-001" in _rules_in(report, "bad_fprintf_after_fclose")
    assert "BLINT-MS-FD-001" in _rules_in(report, "bad_double_fclose")
    assert "BLINT-MS-FD-001" not in _rules_in(report, "good_fprintf_before_fclose")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-FD-001" not in _rules_in(traps, "good_fclose_branch_disjoint")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_fd002_labelled_descriptor_closes(build, stripped):
    report = _report(build, "binary__bin11_descriptors_and_pointers", stripped)
    assert "BLINT-MS-FD-002" in _rules_in(report, "bad_read_after_close")
    assert "BLINT-MS-FD-002" in _rules_in(report, "bad_double_close")
    assert "BLINT-MS-FD-002" not in _rules_in(report, "good_read_then_close")
    assert "BLINT-MS-FD-002" not in _rules_in(report, "good_close_once")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-FD-002" not in _rules_in(traps, "good_close_loop_different_descriptors19")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_heap007_labelled_realloc_zero(build, stripped):
    report = _report(build, "binary__bin11_descriptors_and_pointers", stripped)
    assert "BLINT-MS-HEAP-007" in _rules_in(report, "bad_realloc_to_zero")
    assert "BLINT-MS-HEAP-007" not in _rules_in(report, "good_free_instead")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-HEAP-007" not in _rules_in(traps, "good_realloc_proven_nonzero")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_heap008_labelled_discarded_and_leaked(build, stripped):
    contracts = _report(build, "binary__bin12_contracts_and_input", stripped)
    if build.endswith("-O0"):
        # At -O2 the compiler deletes the discarded malloc call.
        assert "BLINT-MS-HEAP-008" in _rules_in(contracts, "bad_discarded_allocation")
    assert "BLINT-MS-HEAP-008" not in _rules_in(contracts, "good_returned_allocation")
    report = _report(build, "binary__bin11_descriptors_and_pointers", stripped)
    assert "BLINT-MS-HEAP-008" in _rules_in(report, "bad_leak_on_error")
    assert "BLINT-MS-HEAP-008" not in _rules_in(report, "good_free_on_error")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-HEAP-008" not in _rules_in(traps, "good_allocation_stored_global19")
    assert "BLINT-MS-HEAP-008" not in _rules_in(traps, "good_allocation_passed_to_keeper19")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_idx003_labelled_heap_offsets(build, stripped):
    report = _report(build, "binary__bin12_contracts_and_input", stripped)
    if build.endswith("-O0"):
        # At -O2 the compiler folds the whole body away.
        assert "BLINT-MS-IDX-003" in _rules_in(report, "bad_constant_offset_past_heap")
    assert "BLINT-MS-IDX-003" not in _rules_in(report, "good_constant_offset_in_heap")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_idx004_labelled_signed_indexes(build, stripped):
    report = _report(build, "binary__bin05_index_bounds", stripped)
    assert "BLINT-MS-IDX-004" in _rules_in(report, "bad_unchecked_index")
    assert "BLINT-MS-IDX-004" in _rules_in(report, "bad_one_sided_check")
    assert "BLINT-MS-IDX-004" not in _rules_in(report, "good_unsigned_check")
    assert "BLINT-MS-IDX-004" not in _rules_in(report, "good_masked_index")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_int004_labelled_input_sizes(build, stripped):
    report = _report(build, "binary__bin12_contracts_and_input", stripped)
    assert "BLINT-MS-INT-004" in _rules_in(report, "bad_size_from_input")
    assert "BLINT-MS-INT-004" not in _rules_in(report, "good_size_from_input_bounded")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-INT-004" in _rules_in(traps, "bad_input_size_checked_below_only19")
    assert "BLINT-MS-INT-004" not in _rules_in(traps, "good_input_size_checked_above19")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_ptr001_labelled_input_pointers(build, stripped):
    report = _report(build, "binary__bin11_descriptors_and_pointers", stripped)
    assert "BLINT-MS-PTR-001" in _rules_in(report, "bad_pointer_from_input")
    assert "BLINT-MS-PTR-001" not in _rules_in(report, "good_offset_from_input")
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-PTR-001" not in _rules_in(traps, "good_offset_checked_object19")


@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_ptr002_labelled_pointer_differences(build, stripped):
    traps = _report(build, "binary__bin19_detector_traps2", stripped)
    assert "BLINT-MS-PTR-002" in _rules_in(traps, "bad_pointer_difference_as_length19")
    assert "BLINT-MS-PTR-002" not in _rules_in(traps, "good_pointer_difference_same_object19")


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_compiler_idioms_stay_silent(build):
    # Detector rules stay silent; the banned-list review may report
    # the memcpy-shaped calls themselves, counted apart.
    report = _report(build, "binary__bin07_compiler_idioms")
    assert all(f.rule_id in REVIEW_RULES for f in report.findings)


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_api_reviews(build):
    report = _report(build, "binary__bin01_libc_call_sizes")
    gets = _by_function(report)["bad_gets"]
    assert any(f.rule_id == "BLINT-MS-API-001" and f.cwe == 242 for f in gets)
    # strcpy and sprintf are on the SDL required tier; scanf on the
    # recommended tier. Titles name the tier.
    strcpy = _by_function(report)["bad_strcpy_param"]
    banned = [f for f in strcpy if f.rule_id == "BLINT-MS-API-002"]
    assert banned and "required" in banned[0].title and "SDL 6.0" in banned[0].title
    scanf = _by_function(report)["bad_scanf_unbounded"]
    banned = [f for f in scanf if f.rule_id == "BLINT-MS-API-002"]
    assert banned and "recommended" in banned[0].title
    for finding in gets + strcpy + scanf:
        if finding.rule_id in REVIEW_RULES:
            assert finding.severity.value == "info"
            assert finding.confidence.value == "low"


def test_engine_run_does_not_change_the_metadata():
    target, opt = BUILDS["x86_64-O0"]
    path = SUBSET / "bin" / target / opt / "binary__bin01_libc_call_sizes.so"
    metadata = parse(str(path), True)
    before = copy.deepcopy(metadata)
    report = analyze_binary(str(path), metadata, rules="all", min_confidence="low")
    assert report.findings
    assert metadata == before


def test_function_budget_stops_engine_rules():
    target, opt = BUILDS["x86_64-O0"]
    path = SUBSET / "bin" / target / opt / "binary__bin01_libc_call_sizes.so"
    metadata = parse(str(path), True)
    report = analyze_binary(
        str(path),
        metadata,
        rules="BLINT-MS-COPY-001",
        min_confidence="low",
        max_function_instructions=1,
    )
    assert report.findings == ()
    (record,) = report.coverage
    assert record.functions_analysed == 0
    assert record.not_assessed_counts["budget-exhausted"] == record.functions_known


def test_binary_budget_bounds_the_engine_pass(monkeypatch):
    # The per-binary limit stops the engine pass itself, not only the
    # detectors after it: the pass is handed what the budget has left
    # and analyses no component past it.
    from blint.lib.memsafe import summaries

    seen: list[int] = []
    original = summaries.analyze_binary

    def recording(*args, **kwargs):
        seen.append(kwargs.get("max_steps", 0))
        return original(*args, **kwargs)

    monkeypatch.setattr(summaries, "analyze_binary", recording)
    target, opt = BUILDS["x86_64-O0"]
    path = SUBSET / "bin" / target / opt / "binary__bin01_libc_call_sizes.so"
    metadata = parse(str(path), True)
    report = analyze_binary(
        str(path),
        metadata,
        rules="BLINT-MS-COPY-001",
        min_confidence="low",
        max_binary_instructions=40,
    )
    assert seen == [40]
    (record,) = report.coverage
    assert record.functions_analysed < record.functions_known
    assert record.not_assessed_counts["budget-exhausted"] > 0


def test_engine_pass_stops_at_its_step_limit():
    import lief

    from blint.lib.memsafe.runner import _disassembled, _engine_functions
    from blint.lib.memsafe.summaries import analyze_binary as pass_binary

    target, opt = BUILDS["x86_64-O0"]
    path = SUBSET / "bin" / target / opt / "binary__bin01_libc_call_sizes.so"
    metadata = parse(str(path), True)
    disassembled = _disassembled(metadata, "x86_64")
    functions = _engine_functions(metadata, disassembled, "x86_64")
    parsed = lief.parse(str(path))
    whole = pass_binary(parsed, arch_target="x86_64-unknown-linux-gnu", functions=functions)
    capped = pass_binary(
        parsed, arch_target="x86_64-unknown-linux-gnu", functions=functions, max_steps=1
    )
    assert not whole.budget_hit
    assert capped.budget_hit
    assert 0 < len(capped.analyses) < len(whole.analyses)


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_heap001_use_after_free(build):
    report = _report(build, "binary__bin04_heap_state")
    assert "BLINT-MS-HEAP-001" in _rules_in(report, "bad_use_after_free")
    assert _rules_in(report, "good_use_before_free") == set()


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_heap002_and_006_labelled(build):
    report = _report(build, "binary__bin04_heap_state")
    assert "BLINT-MS-HEAP-004" in _rules_in(report, "bad_free_interior")
    assert "BLINT-MS-HEAP-006" in _rules_in(report, "bad_realloc_overwrite")
    # A pointer reset to NULL after a conditional free, and one freed
    # on disjoint paths, are not must-freed and stay silent.
    for function in (
        "good_free_base",
        "good_free_reset",
        "good_free_disjoint",
        "good_realloc_temp",
        "bad_double_free_error_path",
    ):
        assert _rules_in(report, function) == set(), function


@pytest.mark.parametrize("build", ["x86_64-O0", "x86_64-O2"])
def test_heap003_free_of_stack_buffer(build):
    # On AArch64 -O0 the fill() call's conservative effect forgets
    # the buffer pointer before the free, so only x86 builds assert.
    report = _report(build, "binary__bin04_heap_state")
    assert "BLINT-MS-HEAP-003" in _rules_in(report, "bad_free_stack_buffer")


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_heap_double_free_fixtures(build):
    report = _report(build, "c__cwe415_double_free")
    assert "BLINT-MS-HEAP-002" in _rules_in(report, "bad_direct")
    assert "BLINT-MS-HEAP-002" in _rules_in(report, "bad_interprocedural")
    assert _rules_in(report, "good_single") == set()
    # Conditional frees are may-frees: silent by the must-only rule.
    assert _rules_in(report, "bad_branch") == set()
    assert _rules_in(report, "bad_error_path") == set()


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_heap_use_after_free_fixtures(build):
    report = _report(build, "c__cwe416_use_after_free")
    assert "BLINT-MS-HEAP-001" in _rules_in(report, "bad_direct")
    assert "BLINT-MS-HEAP-001" in _rules_in(report, "bad_interprocedural")
    assert _rules_in(report, "good_nulled") == set()
    # The conditional free leaks on the path that skips it, which
    # the leak rule reports; the use-after-free stays silent under
    # must-information.
    assert _rules_in(report, "bad_conditional") <= {"BLINT-MS-HEAP-008"}


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_heap_free_non_heap_fixtures(build):
    report = _report(build, "c__cwe590_free_stack_storage")
    assert "BLINT-MS-HEAP-003" in _rules_in(report, "bad_free_local_address")
    assert "BLINT-MS-HEAP-003" in _rules_in(report, "bad_realloc_static")
    assert _rules_in(report, "good_free_heap_copy") == set()
    assert _rules_in(report, "good_free_either_heap") == set()


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_heap_free_mid_pointer_fixtures(build):
    report = _report(build, "c__cwe761_free_mid_pointer")
    assert "BLINT-MS-HEAP-004" in _rules_in(report, "bad_free_offset")
    assert "BLINT-MS-HEAP-003" in _rules_in(report, "bad_free_static")
    assert "BLINT-MS-HEAP-003" in _rules_in(report, "bad_free_string_literal")
    assert _rules_in(report, "good_free_original") == set()


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_fmt001_labelled(build):
    report = _report(build, "binary__bin02_format_strings")
    for function in (
        "bad_printf_param",
        "bad_fprintf_param",
        "bad_snprintf_param",
        "bad_printf_heap_copy",
    ):
        assert "BLINT-MS-FMT-001" in _rules_in(report, function), (build, function)
    for function in (
        "good_printf_literal",
        "good_printf_const_table",
        "good_printf_const_select",
        "good_log_literal",
        "log_message",
    ):
        assert _rules_in(report, function) == set(), (build, function)


def test_fmt001_through_logging_wrapper_on_macho():
    # The ELF fixture's PLT call to the default-visibility wrapper
    # can be preempted at load time, so the summary does not apply
    # there; the Mach-O build calls it directly and the format fact
    # reaches the caller.
    path = (
        SUBSET
        / "bin/apple/macos-arm64/plain-O2/binary__bin02_format_strings.dylib"
    )
    metadata = parse(str(path), True)
    report = analyze_binary(str(path), metadata, rules="all", min_confidence="low")
    names = {f.function.name for f in report.findings if f.rule_id == "BLINT-MS-FMT-001"}
    assert any(str(name).endswith("bad_log_param") for name in names)
    assert not any(str(name).endswith("good_log_literal") for name in names)


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_fmt001_cwe134_fixtures(build):
    report = _report(build, "c__cwe134_format_string")
    if build.endswith("O0"):
        for function in ("bad_printf", "bad_fprintf", "bad_syslog"):
            assert "BLINT-MS-FMT-001" in _rules_in(report, function), (build, function)
    assert "BLINT-MS-FMT-001" in _rules_in(report, "bad_snprintf")
    assert _rules_in(report, "good_literal_format") == set()


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_null001_labelled(build):
    report = _report(build, "binary__bin04_heap_state")
    assert "BLINT-MS-NULL-001" in _rules_in(report, "bad_unchecked_malloc")
    assert _rules_in(report, "good_checked_malloc") == set()


@pytest.mark.memsafe_corpus
def test_heap005_cpp_families():
    # The C++ fixtures commit for x86_64 -O2 in the subset.
    report = _report("x86_64-O2", "binary__bin08_cpp_families")
    by_name = _by_function(report)
    for function in (
        "bad_array_new_scalar_delete(int)",
        "bad_malloc_delete()",
        "bad_new_free()",
    ):
        rules = {
            f.rule_id
            for f in by_name.get(function, [])
            if f.rule_id not in REVIEW_RULES
        }
        assert "BLINT-MS-HEAP-005" in rules, function
    for function in (
        "good_array_new_array_delete(int)",
        "good_unique_ptr_array(int)",
    ):
        assert _rules_in(report, function) == set(), function
    use_after = {
        f.rule_id for f in by_name.get("bad_use_after_delete()", []) if f.rule_id not in REVIEW_RULES
    }
    assert "BLINT-MS-HEAP-001" in use_after


@pytest.mark.memsafe_corpus
def test_heap005_cwe762_fixture():
    report = _report("x86_64-O2", "cpp__cwe762_mismatched_family")
    assert "BLINT-MS-HEAP-005" in _rules_in(report, "bad_free_of_new()")
    assert "BLINT-MS-HEAP-005" in _rules_in(report, "bad_delete_of_malloc()")
    assert _rules_in(report, "good_new_delete()") == set()
    assert _rules_in(report, "good_malloc_free()") == set()


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_heap005_header_prefixed_static_free(build):
    # sqlite3MemFree is static, so its call binds and its header
    # offset is read from its own analysis. The zmalloc cases travel
    # through the PLT of a shared object and stay conservative.
    report = _report(build, "c__cwe761_header_prefixed_allocator")
    assert "BLINT-MS-HEAP-005" in _rules_in(report, "bad_memfree_of_malloc_result")
    assert _rules_in(report, "good_mem1_pair") == set()
    assert _rules_in(report, "good_plain_alloc_free_pair") == set()
    assert _rules_in(report, "good_zmalloc_zfree_pair") == set()


@pytest.mark.parametrize("build", ["x86_64-O0", "x86_64-O2"])
def test_int001_labelled(build):
    report = _report(build, "binary__bin03_integer_sizes")
    assert "BLINT-MS-INT-001" in _rules_in(report, "bad_count_times_size")
    for function in ("good_calloc", "good_limit_checked", "good_builtin_checked"):
        assert "BLINT-MS-INT-001" not in _rules_in(report, function), function


@pytest.mark.parametrize("build", ["x86_64-O0", "x86_64-O2", "aarch64-O0", "aarch64-O2"])
def test_int002_labelled(build):
    report = _report(build, "binary__bin03_integer_sizes")
    if build.startswith("x86_64") or build == "aarch64-O2":
        assert "BLINT-MS-INT-002" in _rules_in(report, "bad_signed_length_check")
        assert _rules_in(report, "good_signed_length_check") == set()
    # On AArch64 -O0 the narrowing does not reach the reload, so
    # both twins read as the full signed range (recorded in the gate).


@pytest.mark.parametrize("build", ["x86_64-O0", "x86_64-O2", "aarch64-O0"])
def test_int003_labelled(build):
    report = _report(build, "binary__bin03_integer_sizes")
    assert "BLINT-MS-INT-003" in _rules_in(report, "bad_truncated_length")
    assert "BLINT-MS-INT-003" not in _rules_in(report, "good_truncated_rejected")


@pytest.mark.parametrize("build", ["x86_64-O0", "x86_64-O2"])
def test_idx001_labelled(build):
    report = _report(build, "binary__bin05_index_bounds")
    assert "BLINT-MS-IDX-001" in _rules_in(report, "bad_unchecked_index")
    assert "BLINT-MS-IDX-001" in _rules_in(report, "bad_one_sided_check")
    for function in ("good_unsigned_check", "good_masked_index", "good_read_in_range"):
        assert _rules_in(report, function) == set(), function


@pytest.mark.parametrize("build", ["x86_64-O0", "x86_64-O2", "aarch64-O0"])
def test_stack001_labelled(build):
    report = _report(build, "binary__bin06_wrappers_alloca")
    assert "BLINT-MS-STACK-001" in _rules_in(report, "bad_alloca_unbounded")
    assert "BLINT-MS-STACK-001" in _rules_in(report, "bad_vla_unbounded")
    assert _rules_in(report, "good_alloca_bounded") == set()
    assert _rules_in(report, "good_vla_bounded") == set()


@pytest.mark.parametrize("build", ["x86_64-O0", "x86_64-O2", "aarch64-O0", "aarch64-O2"])
def test_interproc_copy_through_protected_wrapper(build):
    # bin15's protected-visibility wrapper binds its summary on ELF;
    # the default-visibility twin's PLT call can be preempted and
    # stays conservative, the binding rule the engine proves.
    report = _report(build, "binary__bin15_function_summaries")
    assert "BLINT-MS-COPY-001" in _rules_in(report, "p_bad_helper_overflow")
    finding = next(
        f
        for f in _by_function(report)["p_bad_helper_overflow"]
        if f.rule_id == "BLINT-MS-COPY-001"
    )
    if build != "aarch64-O2":
        # The AArch64 -O2 build inlines the wrapper, so the memcpy
        # call itself carries the finding there.
        assert any(
            step.function_name and "copy_bytes" in step.function_name
            for step in finding.trace
        )
    assert _rules_in(report, "d_bad_helper_overflow") == set()


def test_interproc_copy_through_wrapper_on_macho():
    path = (
        SUBSET
        / "bin/apple/macos-arm64/plain-O2/binary__bin06_wrappers_alloca.dylib"
    )
    metadata = parse(str(path), True)
    report = analyze_binary(str(path), metadata, rules="all", min_confidence="low")
    names = {f.function.name for f in report.findings if f.rule_id == "BLINT-MS-COPY-001"}
    assert any(str(name).endswith("bad_helper_overflow") for name in names)


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_bin18_detector_traps(build):
    report = _report(build, "binary__bin18_detector_traps")
    assert "BLINT-MS-HEAP-006" in _rules_in(report, "bad_realloc_sole_reference")
    assert "BLINT-MS-NULL-001" in _rules_in(report, "bad_null_guard_on_other_value")
    assert "BLINT-MS-COPY-001" in _rules_in(report, "bad_struct_member_copy")
    for function in (
        "good_realloc_second_reference",
        "good_null_guard_on_copy",
        "good_struct_member_copy",
    ):
        assert _rules_in(report, function) == set(), function
    # consume_trap reads buf[0] before any store to it in this
    # fixture: a genuine uninitialised read the heap trap predates.
    assert _rules_in(report, "good_free_replaced_by_heap") == {"BLINT-MS-UNINIT-001"}
    # At -O0 the extent comes from one source only, so the
    # saved-register bound covers the copy and it stays silent.
    assert "BLINT-MS-COPY-001" not in _rules_in(report, "bad_single_source_bound")


# Look-alikes that fired on the -O0 builds before the provenance walk
# followed every path, the heap identities counted a site's second
# block, the interior-free rule read the pointer compare guarding it,
# and the FORTIFY check read (size_t)-1 as an object size.
PROVENANCE_TRAPS = {
    "good_inline_buffer_free": "BLINT-MS-HEAP-004",
    "good_loop_site_frees": "BLINT-MS-HEAP-002",
    "good_free_refilled_through_address": "BLINT-MS-HEAP-002",
    "good_family_per_branch": "BLINT-MS-HEAP-005",
    "good_chk_unknown_object_size": "BLINT-MS-COPY-001",
}


@pytest.mark.parametrize("build", list(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_bin18_provenance_traps_stay_silent(build, stripped):
    report = _report(build, "binary__bin18_detector_traps", stripped)
    for function, rule_id in PROVENANCE_TRAPS.items():
        assert rule_id not in _rules_in(report, function), function
    if not stripped:
        for function in PROVENANCE_TRAPS:
            if function == "good_loop_site_frees":
                # At -O2 the loop unrolls into two allocation sites;
                # the first block genuinely leaks when the second
                # allocation fails and the function returns.
                assert _rules_in(report, function) <= {"BLINT-MS-HEAP-008"}, function
            else:
                assert _rules_in(report, function) == set(), function


@pytest.mark.parametrize("build", list(BUILDS))
@pytest.mark.parametrize("stripped", [False, True])
def test_bin18_family_mismatch_past_a_join(build, stripped):
    # The allocation reaches the release on both arms of the branch,
    # so the all-paths walk still names it.
    report = _report(build, "binary__bin18_detector_traps", stripped)
    findings = [
        f
        for f in report.findings
        if f.rule_id == "BLINT-MS-HEAP-005"
        and str(f.function.name or "").endswith("bad_family_after_join")
    ]
    if stripped and not findings:
        # A stripped build names functions by address only.
        findings = [f for f in report.findings if f.rule_id == "BLINT-MS-HEAP-005"]
    assert len(findings) == 1
    roles = [step.role for step in findings[0].trace]
    assert TraceRole.ALLOC in roles and TraceRole.FREE in roles


@pytest.mark.parametrize("build", ["x86_64-O2", "aarch64-O2"])
def test_bin18_single_source_bound_fires_when_sources_agree(build):
    report = _report(build, "binary__bin18_detector_traps")
    assert "BLINT-MS-COPY-001" in _rules_in(report, "bad_single_source_bound")


def test_i386_is_not_assessed_for_unclaimed_rules():
    target, opt = ("zig/linux-i386-gnu", "plain-O0")
    path = SUBSET / "bin" / target / opt / "binary__bin01_libc_call_sizes.so"
    metadata = parse(str(path), True)
    report = analyze_binary(
        str(path), metadata, rules="BLINT-MS-COPY-001", min_confidence="low"
    )
    assert report.findings == ()
    (record,) = report.coverage
    assert record.binary.architecture == "i386"
    assert record.functions_analysed == 0
    assert all(
        entry.reason is NotAssessedReason.UNKNOWN_ARCHITECTURE
        for entry in record.not_assessed
    )


@pytest.mark.parametrize("build", ["x86_64-O0", "aarch64-O0"])
def test_reference_release_may_frees_stay_silent(build):
    # Refcount releases free on some paths only (may_frees in the
    # summaries), so HEAP-001 must-information stays silent.
    report = _report(build, "c__cwe416_reference_release")
    for function in (
        "bad_unref_then_use",
        "bad_kref_put_then_use",
        "bad_py_decref_then_use",
    ):
        assert "BLINT-MS-HEAP-001" not in _rules_in(report, function), function


def test_unclaimed_architecture_is_not_assessed_not_clean():
    # No rule claims i386, although the engine models it.
    path = SUBSET / "bin" / "zig" / "linux-i386-gnu" / "plain-O0" / "binary__bin01_libc_call_sizes.so"
    report = analyze_binary(str(path), parse(str(path), True), rules="all", min_confidence="low")
    assert report.findings == ()
    (record,) = report.coverage
    assert record.binary.architecture == "i386"
    assert record.functions_analysed == 0
    assert record.not_assessed
    assert all(
        entry.reason is NotAssessedReason.UNKNOWN_ARCHITECTURE for entry in record.not_assessed
    )


def test_documented_defaults_match_the_registry():
    # docs/MEMORY_SAFETY.md lists every rule with its default; a rule
    # shipped disabled must never read as on there.
    import re

    docs = (Path(__file__).resolve().parent.parent / "docs" / "MEMORY_SAFETY.md").read_text(
        encoding="utf-8"
    )
    rows = dict(re.findall(r"^\| `(BLINT-MS-[A-Z]+-\d+)` \|[^|]*\|[^|]*\| (on|off)", docs, re.MULTILINE))
    rules = registered_rules()
    assert set(rows) == set(rules)
    for rule_id, rule in rules.items():
        assert (rows[rule_id] == "on") is rule.metadata.default_enabled, rule_id
