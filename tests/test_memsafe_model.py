"""The memory-safety finding model: validation, identities and the registry."""

import dataclasses
import json

import pytest

from blint.lib.finding_ids import (
    compute_finding_id,
    compute_memsafe_finding_id,
    compute_memsafe_fingerprint,
    memsafe_identity,
)
from blint.lib.memsafe import registry as registry_module
from blint.lib.memsafe.model import (
    BudgetUse,
    Confidence,
    CoverageRecord,
    Finding,
    InvalidRecordError,
    MemorySafetyReport,
    NotAssessed,
    NotAssessedReason,
    RuleMetadata,
    Severity,
    SliceRef,
    SourcePosition,
    SuppressedFinding,
    TraceRole,
    TraceStep,
    function_identity,
)
from blint.lib.memsafe.registry import (
    Budget,
    FunctionNotAssessed,
    UnknownRuleError,
    register_rule,
    select_rules,
)
from tests.memsafe_fixtures import OTHER_SHA, SHA, make_binary, make_finding


def test_finding_without_a_trace_is_rejected():
    with pytest.raises(InvalidRecordError, match="no trace"):
        make_finding(trace=[])


@pytest.mark.parametrize(
    "bad",
    ["BLINT-MS-COPY-1", "blint-ms-copy-001", "BLINT-COPY-001", "CHECK_NX", "BLINT-MS--001", ""],
)
def test_bad_rule_id_is_rejected(bad):
    with pytest.raises(InvalidRecordError, match="rule id"):
        make_finding(rule_id=bad)


def test_unknown_trace_role_is_rejected():
    with pytest.raises(InvalidRecordError, match="unknown trace role 'victim'"):
        TraceStep(0x1010, 0x1000, "victim", "ret")


def test_every_listed_role_is_accepted_and_the_list_is_closed():
    names = {role.value for role in TraceRole}
    assert {
        "buffer-origin",
        "extent",
        "length",
        "sink",
        "alloc",
        "free",
        "use",
        "check",
        "call",
        "return",
    } <= names
    for name in names:
        assert TraceStep(0x1010, 0x1000, name, "x").role.value == name


def test_other_invalid_fields_are_rejected():
    with pytest.raises(InvalidRecordError, match="CWE"):
        make_finding(cwe=0)
    with pytest.raises(InvalidRecordError, match="CWE"):
        make_finding(cwe="121")
    with pytest.raises(InvalidRecordError, match="confidence"):
        make_finding(confidence="certain")
    with pytest.raises(InvalidRecordError, match="severity"):
        make_finding(severity="bad")
    with pytest.raises(InvalidRecordError, match="before its function start"):
        make_finding(address=0x0FFF)
    with pytest.raises(InvalidRecordError, match="before its function start"):
        TraceStep(0x0FFF, 0x1000, "sink", "ret")
    with pytest.raises(InvalidRecordError, match="sha256"):
        make_binary(sha="xyz")


def test_finding_id_hashes_rule_binary_digest_and_trace_locations_only():
    base = make_finding()
    again = make_finding(
        title="A different title",
        severity="low",
        confidence="low",
        binary=make_binary(path="/elsewhere/renamed.so"),
        source=SourcePosition("a.c", 12, 3),
    )
    # Prose, path, severity, confidence and source position are not hashed.
    assert base.finding_id == again.finding_id
    assert len(base.finding_id) == 32
    # Each hashed input changes it.
    assert base.finding_id != make_finding(sha=OTHER_SHA).finding_id
    assert base.finding_id != make_finding(rule_id="BLINT-MS-COPY-002").finding_id
    assert base.finding_id != make_finding(base=0x2000).finding_id
    moved_role = make_finding(
        trace=[
            TraceStep(0x1004, 0x1000, "extent", "lea rdi, [rsp + 0x10]"),
            TraceStep(0x100F, 0x1000, "length", "mov edx, 0x40"),
            TraceStep(0x1024, 0x1000, "sink", "call memcpy"),
        ]
    )
    assert base.finding_id != moved_role.finding_id


def test_finding_id_uses_the_existing_hash_with_the_trace_as_locator():
    finding = make_finding()
    expected = compute_finding_id(
        "BLINT-MS-COPY-001",
        SHA,
        "memsafe:cwe=121;at=0x1024;0x1004:buffer-origin;0x100f:length;0x1024:sink",
    )
    assert finding.finding_id == expected
    assert finding.finding_id == compute_memsafe_finding_id(
        "BLINT-MS-COPY-001",
        SHA,
        [(0x1004, "buffer-origin"), (0x100F, "length"), (0x1024, "sink")],
        address=0x1024,
        cwe=121,
    )


def test_finding_id_tells_apart_findings_that_share_a_trace():
    base = make_finding()
    other_address = make_finding(address=0x1004)
    other_cwe = make_finding(cwe=122)
    assert len({base.finding_id, other_address.finding_id, other_cwe.finding_id}) == 3


def test_finding_address_must_be_a_trace_address():
    with pytest.raises(InvalidRecordError, match="not one of its trace's addresses"):
        make_finding(address=0x1010)


def test_finding_parts_must_have_their_types():
    with pytest.raises(InvalidRecordError, match="binary must be a BinaryRef"):
        make_finding(binary={"path": "x"})
    with pytest.raises(InvalidRecordError, match="function must be a FunctionRef"):
        make_finding(function=0x1000)
    with pytest.raises(InvalidRecordError, match="source must be a SourcePosition"):
        make_finding(source=("a.c", 3))


def test_uppercase_sha256_is_read_as_lowercase():
    upper = make_finding(binary=make_binary(sha=SHA.upper()))
    assert upper.binary.sha256 == SHA
    assert upper.finding_id == make_finding().finding_id


def test_coverage_record_refuses_bad_counts_and_repeated_entries():
    binary = make_binary()
    with pytest.raises(InvalidRecordError, match="whole numbers"):
        CoverageRecord(binary, True, 1)
    twice = (
        NotAssessed("function", "no-cfg", address=0x10),
        NotAssessed("function", "budget-exhausted", address=0x10),
    )
    with pytest.raises(InvalidRecordError, match="more than once"):
        CoverageRecord(binary, 2, 0, twice)
    mixed = (
        NotAssessed("binary", "unknown-architecture"),
        NotAssessed("function", "no-cfg", address=0x10),
    )
    with pytest.raises(InvalidRecordError, match="one entry and no function entries"):
        CoverageRecord(binary, 2, 0, mixed)


def test_slices_of_one_file_get_different_ids():
    first = make_finding(binary=make_binary(slice_ref=SliceRef(0, "x86_64")))
    second = make_finding(binary=make_binary(slice_ref=SliceRef(1, "aarch64")))
    assert first.finding_id != second.finding_id
    assert memsafe_identity(SHA, 1) == f"{SHA}#slice1"
    assert memsafe_identity(SHA) == SHA


def test_fingerprint_survives_a_rebuild_that_moves_the_function():
    first = make_finding(base=0x1000)
    moved = make_finding(base=0x4F40, sha=OTHER_SHA)
    assert first.finding_id != moved.finding_id
    assert first.fingerprint == moved.fingerprint


def test_fingerprint_changes_with_rule_function_offset_and_role():
    base = make_finding()
    assert base.fingerprint != make_finding(rule_id="BLINT-MS-COPY-002").fingerprint
    assert base.fingerprint != make_finding(name="other_name").fingerprint
    shifted = make_finding(
        trace=[
            TraceStep(0x1004, 0x1000, "buffer-origin", "x"),
            TraceStep(0x1010, 0x1000, "length", "x"),
            TraceStep(0x1024, 0x1000, "sink", "x"),
        ]
    )
    assert base.fingerprint != shifted.fingerprint
    reroled = make_finding(
        trace=[
            TraceStep(0x1004, 0x1000, "buffer-origin", "x"),
            TraceStep(0x100F, 0x1000, "extent", "x"),
            TraceStep(0x1024, 0x1000, "sink", "x"),
        ]
    )
    assert base.fingerprint != reroled.fingerprint


def test_fingerprint_ignores_prose_path_digest_and_instruction_text():
    base = make_finding()
    other = make_finding(
        title="Another title",
        sha=OTHER_SHA,
        binary=make_binary(sha=OTHER_SHA, path="C:\\build\\out\\lib.dll"),
        trace=[
            TraceStep(0x1004, 0x1000, "buffer-origin", "lea x0, [sp, #16]"),
            TraceStep(0x100F, 0x1000, "length", "mov w2, #64"),
            TraceStep(0x1024, 0x1000, "sink", "bl memcpy"),
        ],
    )
    assert base.fingerprint == other.fingerprint
    assert len(base.fingerprint) == 32


def test_function_identity_prefers_a_real_name_then_shape_then_address():
    assert function_identity(0x1000, "copy_name", "ab") == "sym:copy_name"
    # sub_<hex> is the disassembler's address-derived name, not an identity.
    assert function_identity(0x1000, "sub_1000", "ab") == "shape:ab"
    assert function_identity(0x1000, None, "ab") == "shape:ab"
    assert function_identity(0x1000, None, None) == "addr:0x1000"
    assert function_identity(0x1000, "", None) == "addr:0x1000"


def test_stripped_functions_use_their_shape_and_still_survive_a_rebuild():
    first = make_finding(base=0x1000, name="sub_1000", shape="1" * 16)
    moved = make_finding(base=0x3000, name="sub_3000", shape="1" * 16, sha=OTHER_SHA)
    different_code = make_finding(base=0x3000, name="sub_3000", shape="2" * 16, sha=OTHER_SHA)
    assert first.function.identity == f"shape:{'1' * 16}"
    assert first.fingerprint == moved.fingerprint
    assert first.fingerprint != different_code.fingerprint


def test_a_step_in_another_function_takes_that_functions_identity():
    helper = TraceStep(0x2010, 0x2000, "call", "call copy_helper", function_name="copy_helper")
    steps = [
        TraceStep(0x1004, 0x1000, "length", "x"),
        helper,
        TraceStep(0x1024, 0x1000, "sink", "x"),
    ]
    finding = make_finding(trace=steps)
    assert finding.step_function_identity(helper) == "sym:copy_helper"
    renamed = make_finding(
        trace=[
            steps[0],
            TraceStep(0x2010, 0x2000, "call", "x", function_name="another_helper"),
            steps[2],
        ]
    )
    assert finding.fingerprint != renamed.fingerprint


def test_compute_memsafe_fingerprint_hashes_identity_offset_and_role():
    one = compute_memsafe_fingerprint("BLINT-MS-COPY-001", "sym:f", [("sym:f", 4, "sink")])
    assert one == compute_memsafe_fingerprint("BLINT-MS-COPY-001", "sym:f", [("sym:f", 4, "sink")])
    assert one != compute_memsafe_fingerprint("BLINT-MS-COPY-001", "sym:f", [("sym:f", 5, "sink")])
    assert one != compute_memsafe_fingerprint("BLINT-MS-COPY-001", "sym:f", [("sym:f", 4, "use")])
    assert one != compute_memsafe_fingerprint("BLINT-MS-COPY-001", "sym:g", [("sym:g", 4, "sink")])


def test_finding_round_trips_through_dict_and_json_with_the_same_ids():
    original = make_finding(source=SourcePosition("src/copy.c", 41, 5))
    loaded = Finding.from_dict(json.loads(json.dumps(original.to_dict())))
    assert loaded == original
    assert loaded.finding_id == original.finding_id
    assert loaded.fingerprint == original.fingerprint
    document = original.to_dict()
    assert document["address"] == "0x1024"
    assert document["trace"][0]["role"] == "buffer-origin"
    assert document["source"] == {"file": "src/copy.c", "line": 41, "column": 5}
    assert document["binary"]["slice"] is None


def test_a_stored_trace_that_is_empty_is_rejected_when_loaded():
    document = make_finding().to_dict()
    document["trace"] = []
    with pytest.raises(InvalidRecordError, match="no trace"):
        Finding.from_dict(document)


def test_records_serialise_with_dataclasses_asdict():
    finding = make_finding()
    assert json.loads(json.dumps(dataclasses.asdict(finding)))["rule_id"] == "BLINT-MS-COPY-001"
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.HIGH


def test_coverage_counts_every_reason_and_checks_its_totals():
    binary = make_binary()
    record = CoverageRecord(
        binary=binary,
        functions_known=4,
        functions_analysed=2,
        not_assessed=(
            NotAssessed("function", NotAssessedReason.NO_CFG, address=0x10, name="a"),
            NotAssessed("function", "budget-exhausted", address=0x20, detail="too big"),
        ),
        rules_run=("BLINT-MS-COPY-001",),
        budget=BudgetUse(10, 100, 7),
    )
    counts = record.not_assessed_counts
    assert counts["no-cfg"] == 1 and counts["budget-exhausted"] == 1
    assert counts["unknown-architecture"] == 0
    assert set(counts) == {reason.value for reason in NotAssessedReason}
    assert not record.complete
    assert CoverageRecord.from_dict(json.loads(json.dumps(record.to_dict()))) == record
    with pytest.raises(InvalidRecordError, match="add up"):
        CoverageRecord(binary=binary, functions_known=4, functions_analysed=1)


def test_a_binary_that_was_not_assessed_has_no_analysed_functions():
    binary = make_binary()
    whole = NotAssessed("binary", NotAssessedReason.UNKNOWN_ARCHITECTURE, detail="s390x")
    record = CoverageRecord(
        binary=binary, functions_known=12, functions_analysed=0, not_assessed=(whole,)
    )
    assert record.not_assessed_counts["unknown-architecture"] == 1
    assert not record.complete
    with pytest.raises(InvalidRecordError, match="not assessed as a whole"):
        CoverageRecord(
            binary=binary, functions_known=12, functions_analysed=3, not_assessed=(whole,)
        )
    with pytest.raises(InvalidRecordError, match="start address"):
        NotAssessed("function", NotAssessedReason.NO_CFG)
    with pytest.raises(InvalidRecordError, match="no address"):
        NotAssessed("binary", NotAssessedReason.NO_CFG, address=1)
    with pytest.raises(InvalidRecordError, match="reason"):
        NotAssessed("binary", "because")


def test_rule_metadata_is_validated():
    ok = RuleMetadata("BLINT-MS-COPY-001", (121, 122, 787), "COPY", "Copy overflow", True)
    assert ok.to_dict()["cwe"] == [121, 122, 787]
    assert RuleMetadata.from_dict(ok.to_dict()) == ok
    with pytest.raises(InvalidRecordError, match="family"):
        RuleMetadata("BLINT-MS-COPY-001", (121,), "HEAP", "t", True)
    with pytest.raises(InvalidRecordError, match="why"):
        RuleMetadata("BLINT-MS-IDX-001", (129,), "IDX", "t", False)
    with pytest.raises(InvalidRecordError, match="CWE"):
        RuleMetadata("BLINT-MS-IDX-001", (), "IDX", "t", True)


@pytest.fixture
def clean_registry(monkeypatch):
    monkeypatch.setattr(registry_module, "_RULES", {})
    return registry_module


def test_empty_registry_selects_nothing_and_names_unknown_ids(clean_registry):
    assert select_rules("default") == []
    assert select_rules("all") == []
    with pytest.raises(UnknownRuleError) as raised:
        select_rules("BLINT-MS-COPY-001,nonsense")
    assert raised.value.names == ("BLINT-MS-COPY-001", "nonsense")
    assert "BLINT-MS-COPY-001" in str(raised.value) and "nonsense" in str(raised.value)
    with pytest.raises(ValueError, match="no memory-safety rules"):
        select_rules(" , ")


def test_rule_selection_default_all_and_ids(clean_registry):
    on = RuleMetadata("BLINT-MS-COPY-001", (121,), "COPY", "On", True)
    off = RuleMetadata("BLINT-MS-IDX-001", (129,), "IDX", "Off", False, "needs value ranges")
    register_rule(on)
    register_rule(off)
    with pytest.raises(ValueError, match="already registered"):
        register_rule(on)

    def ids(spec):
        return [r.metadata.rule_id for r in select_rules(spec)]

    assert ids("default") == ["BLINT-MS-COPY-001"]
    assert ids("all") == ["BLINT-MS-COPY-001", "BLINT-MS-IDX-001"]
    assert ids("blint-ms-idx-001") == ["BLINT-MS-IDX-001"]
    assert ids("default,BLINT-MS-IDX-001") == ["BLINT-MS-COPY-001", "BLINT-MS-IDX-001"]
    assert ids(["BLINT-MS-IDX-001"]) == ["BLINT-MS-IDX-001"]


def test_budget_counts_instructions_and_raises_when_a_limit_is_passed():
    budget = Budget(max_function=10, max_binary=15)
    budget.start_function()
    budget.charge(8)
    with pytest.raises(FunctionNotAssessed) as raised:
        budget.charge(3)
    assert raised.value.reason is NotAssessedReason.BUDGET_EXHAUSTED
    budget.start_function()
    budget.charge(7)
    with pytest.raises(FunctionNotAssessed, match="per-binary"):
        budget.start_function()
        budget.charge(1)
    unlimited = Budget(0, 0)
    unlimited.charge(10**9)


def test_budget_refuses_every_function_after_the_binary_limit():
    budget = Budget(max_function=0, max_binary=100)
    budget.start_function()
    budget.charge(60)
    budget.start_function()
    with pytest.raises(FunctionNotAssessed):
        budget.charge(60)
    # A smaller function after the refusal would fit, and is refused anyway.
    budget.start_function()
    with pytest.raises(FunctionNotAssessed, match="was reached"):
        budget.charge(30)


@pytest.mark.parametrize("bad", [-1, True, 1.5, "10"])
def test_budget_refuses_limits_that_are_not_whole_non_negative_numbers(bad):
    with pytest.raises(ValueError, match="whole number of 0 or more"):
        Budget(bad, 0)


def test_merged_report_keeps_both_suppressed_lists():
    first = SuppressedFinding(
        "BLINT-MS-COPY-001", 121, 0x1000, "f", "Rust", "no crossing and no raw access"
    )
    second = SuppressedFinding(
        "BLINT-MS-STACK-002", 562, 0x2000, "g", "Go", "no crossing and no raw access"
    )
    merged = MemorySafetyReport(suppressed=(first,)).merged(
        MemorySafetyReport(suppressed=(second,))
    )
    assert merged.suppressed == (first, second)
