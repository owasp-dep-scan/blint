"""SARIF 2.1.0 output: URIs, structure and validation against the official schema."""

import json
from pathlib import Path

import pytest

from blint.lib.memsafe.model import (
    CoverageRecord,
    MemorySafetyReport,
    NotAssessed,
    NotAssessedReason,
    RuleMetadata,
    SliceRef,
    SourcePosition,
    TraceStep,
)
from blint.lib.sarif import (
    FINGERPRINT_KEY,
    build_sarif,
    path_to_uri,
    write_sarif,
)
from tests.memsafe_fixtures import SHA, make_binary, make_finding

SCHEMA_PATH = Path(__file__).resolve().parent / "data" / "sarif" / "sarif-schema-2.1.0.json"

RULE = RuleMetadata("BLINT-MS-COPY-001", (121, 787), "COPY", "Provable copy overflow", True)
OFF_RULE = RuleMetadata(
    "BLINT-MS-IDX-001",
    (129,),
    "IDX",
    "Index past the object",
    False,
    "Off by default until its precision on every architecture reaches 90%.",
)


@pytest.fixture(scope="module")
def validator():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft4Validator.check_schema(schema)
    return jsonschema.Draft4Validator(schema)


def assert_valid(validator, document):
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message[:200]}" for e in errors[:5])
    assert_sarif_rules(document)


def assert_sarif_rules(document):
    """Rules of SARIF 2.1.0 that its JSON schema does not check."""
    for run in document["runs"]:
        for result in run.get("results", ()):
            # 3.27.10: a result whose kind is not "fail" has level "none".
            if result.get("kind", "fail") != "fail":
                assert result.get("level") == "none", result
            for location in [*result.get("locations", ()), *result.get("relatedLocations", ())]:
                artifact = location.get("physicalLocation", {}).get("artifactLocation", {})
                uri = artifact.get("uri", "")
                assert "\\" not in uri
                # A relative URI says what it is relative to.
                if uri and not uri.startswith("file:"):
                    assert artifact.get("uriBaseId"), artifact
        for artifact in run.get("artifacts", ()):
            if not artifact["location"]["uri"].startswith("file:"):
                assert artifact["location"]["uriBaseId"] in run.get("originalUriBaseIds", {})


def coverage_for(binary, **kwargs):
    fields = {"functions_known": 3, "functions_analysed": 3, "rules_run": (RULE.rule_id,)}
    fields.update(kwargs)
    return CoverageRecord(binary=binary, **fields)


def report_with(*findings, rules=(RULE,)):
    binary = findings[0].binary if findings else make_binary()
    return MemorySafetyReport(findings=findings, coverage=(coverage_for(binary),), rules=rules)


@pytest.mark.parametrize(
    ("path", "uri"),
    [
        ("/usr/lib/libz.so", "file:///usr/lib/libz.so"),
        ("/home/me/my lib/a b.so", "file:///home/me/my%20lib/a%20b.so"),
        ("lib/libz.so", "lib/libz.so"),
        ("lib\\sub\\libz.dll", "lib/sub/libz.dll"),
        ("C:\\build\\out\\lib.dll", "file:///C:/build/out/lib.dll"),
        ("c:/build/out/lib.dll", "file:///C:/build/out/lib.dll"),
        ("D:\\Program Files\\x.exe", "file:///D:/Program%20Files/x.exe"),
        ("\\\\server\\share\\dir\\x.dll", "file://server/share/dir/x.dll"),
        ("dir/x:y.so", "dir/x%3Ay.so"),
        ("ab:y/z.so", "ab%3Ay/z.so"),
        ("\\\\?\\C:\\a\\b.exe", "file:///C:/a/b.exe"),
        ("\\\\?\\UNC\\srv\\share\\x.dll", "file://srv/share/x.dll"),
        ("\\\\.\\D:\\x.sys", "file:///D:/x.sys"),
        ("C:lib.dll", "lib.dll"),
        ("dir\\sub file.exe", "dir/sub%20file.exe"),
    ],
)
def test_paths_become_valid_uris_on_every_host(path, uri):
    assert path_to_uri(path) == uri
    assert "\\" not in path_to_uri(path)


def test_a_hand_made_finding_becomes_a_located_result_with_a_code_flow(validator):
    finding = make_finding()
    document = build_sarif([], memory_safety=[report_with(finding)])
    assert_valid(validator, document)

    (run,) = document["runs"]
    (result,) = run["results"]
    assert result["ruleId"] == "BLINT-MS-COPY-001"
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == "BLINT-MS-COPY-001"
    assert result["level"] == "error" and result["kind"] == "fail"
    assert result["properties"]["findingId"] == finding.finding_id
    assert result["partialFingerprints"] == {FINGERPRINT_KEY: finding.fingerprint}
    assert result["properties"]["cwe"] == "CWE-121"
    assert result["properties"]["confidence"] == "high"

    location = result["locations"][0]["physicalLocation"]
    assert location["address"]["absoluteAddress"] == finding.address
    assert location["address"]["kind"] == "instruction"
    assert location["address"]["offsetFromParent"] == 0x24
    parent = run["addresses"][location["address"]["parentIndex"]]
    assert parent == {"absoluteAddress": 0x1000, "kind": "function", "name": "copy_name"}
    assert location["artifactLocation"]["uri"] == "file:///work/lib.so"
    artifact = run["artifacts"][location["artifactLocation"]["index"]]
    assert artifact["hashes"] == {"sha-256": SHA}
    assert result["locations"][0]["logicalLocations"][0]["name"] == "copy_name"

    (flow,) = result["codeFlows"]
    steps = flow["threadFlows"][0]["locations"]
    assert [s["properties"]["role"] for s in steps] == ["buffer-origin", "length", "sink"]
    assert [s["location"]["physicalLocation"]["address"]["absoluteAddress"] for s in steps] == [
        0x1004,
        0x100F,
        0x1024,
    ]
    assert steps[2]["properties"]["instruction"] == "call memcpy"
    assert all(s["importance"] == "essential" for s in steps)


def test_source_position_is_the_primary_location_and_the_instruction_is_related(validator):
    finding = make_finding(source=SourcePosition("/corpus/src/copy.c", 41, 5))
    document = build_sarif([], memory_safety=[report_with(finding)])
    assert_valid(validator, document)
    result = document["runs"][0]["results"][0]
    (primary,) = result["locations"]
    assert primary["physicalLocation"]["region"] == {"startLine": 41, "startColumn": 5}
    assert primary["physicalLocation"]["artifactLocation"]["uri"] == "file:///corpus/src/copy.c"
    assert "address" not in primary["physicalLocation"]
    (instruction,) = result["relatedLocations"]
    assert instruction["physicalLocation"]["address"]["absoluteAddress"] == finding.address
    assert instruction["physicalLocation"]["artifactLocation"]["uri"] == "file:///work/lib.so"
    assert result["properties"]["instructionAddress"] == hex(finding.address)
    without = build_sarif([], memory_safety=[report_with(make_finding())])
    (only,) = without["runs"][0]["results"][0]["locations"]
    assert "address" in only["physicalLocation"]
    assert "relatedLocations" not in without["runs"][0]["results"][0]


def test_relative_paths_name_their_base(validator, tmp_path):
    finding = make_finding(
        binary=make_binary(path="out\\lib.so"), source=SourcePosition("src/copy.c", 3)
    )
    document = build_sarif([], memory_safety=[report_with(finding)], base_dir=str(tmp_path))
    assert_valid(validator, document)
    run = document["runs"][0]
    assert run["artifacts"][0]["location"] == {"uri": "out/lib.so", "uriBaseId": "BINROOT", "index": 0}
    assert run["originalUriBaseIds"]["BINROOT"]["uri"].startswith("file:///")
    assert run["originalUriBaseIds"]["BINROOT"]["uri"].endswith("/")
    source = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert source == {"uri": "src/copy.c", "uriBaseId": "%SRCROOT%"}
    absolute = build_sarif([], memory_safety=[report_with(make_finding())])
    assert "originalUriBaseIds" not in absolute["runs"][0]


def test_rule_metadata_carries_cwe_default_enablement_and_precision_note(validator):
    finding = make_finding()
    document = build_sarif([], memory_safety=[report_with(finding, rules=(RULE, OFF_RULE))])
    assert_valid(validator, document)
    run = document["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    copy_rule, idx_rule = rules["BLINT-MS-COPY-001"], rules["BLINT-MS-IDX-001"]
    assert copy_rule["defaultConfiguration"]["enabled"] is True
    assert idx_rule["defaultConfiguration"]["enabled"] is False
    assert "precision" in idx_rule["properties"]["precisionNote"].lower()
    assert copy_rule["properties"]["precisionNote"] == ""
    assert "external/cwe/cwe-121" in copy_rule["properties"]["tags"]
    taxonomy = run["taxonomies"][0]
    assert taxonomy["name"] == "CWE"
    assert {t["id"] for t in taxonomy["taxa"]} == {"121", "787", "129"}
    assert run["tool"]["driver"]["supportedTaxonomies"] == [{"name": "CWE", "index": 0}]
    relationship = copy_rule["relationships"][0]["target"]
    assert relationship["id"] == "121" and relationship["toolComponent"] == {
        "name": "CWE",
        "index": 0,
    }


def test_coverage_record_and_not_assessed_binaries_are_in_the_run(validator):
    binary = make_binary(architecture="s390x")
    whole = NotAssessed(
        "binary", NotAssessedReason.UNKNOWN_ARCHITECTURE, detail="no model for s390x"
    )
    unmodelled = CoverageRecord(
        binary=binary, functions_known=9, functions_analysed=0, not_assessed=(whole,)
    )
    partial_binary = make_binary(path="/work/other.so")
    partial = CoverageRecord(
        binary=partial_binary,
        functions_known=3,
        functions_analysed=2,
        not_assessed=(
            NotAssessed(
                "function", NotAssessedReason.BUDGET_EXHAUSTED, address=0x2000, name="big"
            ),
        ),
        rules_run=(RULE.rule_id,),
    )
    report = MemorySafetyReport(coverage=(unmodelled, partial), rules=(RULE,))
    document = build_sarif([], memory_safety=[report])
    assert_valid(validator, document)
    run = document["runs"][0]
    assert run["results"] == []
    assert [
        c["not_assessed_counts"]["unknown-architecture"]
        for c in run["properties"]["memorySafetyCoverage"]
    ] == [1, 0]
    assert run["properties"]["memorySafetyCoverage"][0]["complete"] is False
    notifications = run["invocations"][0]["toolExecutionNotifications"]
    whole_note, partial_note = notifications
    assert (
        whole_note["descriptor"]["id"] == "BLINT-NOT-ASSESSED" and whole_note["level"] == "warning"
    )
    assert "unknown-architecture" in whole_note["message"]["text"]
    assert whole_note["properties"]["architecture"] == "s390x"
    assert partial_note["descriptor"]["id"] == "BLINT-PARTIAL-COVERAGE"
    assert partial_note["properties"]["counts"] == {"budget-exhausted": 1}
    ids = {n["id"] for n in run["tool"]["driver"]["notifications"]}
    assert {"BLINT-NOT-ASSESSED", "BLINT-PARTIAL-COVERAGE"} <= ids


def test_checks_and_reviews_without_memory_safety_validate(validator):
    artifacts = [{"path": "/work/a.out", "sha256": SHA, "format": "elf", "architecture": "x86_64"}]
    checks = [
        {
            "id": "CHECK_NX",
            "title": "NX is off",
            "description": "No non-executable stack.",
            "severity": "high",
            "filename": "/work/a.out",
            "exe_name": "/work/a.out",
            "finding_id": "1" * 32,
        },
        {
            "id": "CHECK_PIE",
            "title": "Not PIE",
            "severity": "info",
            "filename": "/work/a.out",
            "finding_id": "2" * 32,
        },
    ]
    reviews = [
        {
            "id": "INDIRECT_EXECUTION",
            "title": "Function with Indirect Execution",
            "summary": "Function uses indirect calls.",
            "description": "Indirect control flow.",
            "evidence": [{"function": "f", "address": "0x10", "snippet": "call rax"}],
            "filename": "/work/a.out",
            "review_id": "3" * 32,
        }
    ]
    document = build_sarif(artifacts, checks, reviews)
    assert_valid(validator, document)
    run = document["runs"][0]
    assert "properties" not in run and "taxonomies" not in run
    nx, pie, review = run["results"]
    assert (nx["level"], pie["level"], review["level"]) == ("error", "note", "none")
    assert review["kind"] == "review" and nx["kind"] == "fail"
    review_rule = run["tool"]["driver"]["rules"][review["ruleIndex"]]
    assert review_rule["defaultConfiguration"]["level"] == "none"
    assert nx["properties"]["findingId"] == "1" * 32
    assert review["properties"]["reviewId"] == "3" * 32
    keys = [r["partialFingerprints"]["blintPairingKey/v1"] for r in run["results"]]
    assert len(set(keys)) == 3
    assert nx["locations"][0]["physicalLocation"]["artifactLocation"]["index"] == 0
    assert run["artifacts"][0]["hashes"] == {"sha-256": SHA}
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [
        "CHECK_NX",
        "CHECK_PIE",
        "INDIRECT_EXECUTION",
    ]
    assert run["invocations"][0]["toolExecutionNotifications"] == []
    # An empty scan is still a valid SARIF log.
    assert_valid(validator, build_sarif([]))


def test_windows_paths_in_findings_and_artifacts(validator):
    windows = make_binary(path="C:\\build\\out\\lib.dll", fmt="pe")
    finding = make_finding(
        binary=windows,
        source=SourcePosition("C:\\src\\copy.c", 7),
    )
    document = build_sarif(
        [
            {
                "path": "C:\\build\\out\\lib.dll",
                "sha256": SHA,
                "format": "pe",
                "architecture": "x86_64",
            }
        ],
        memory_safety=[report_with(finding)],
    )
    assert_valid(validator, document)
    run = document["runs"][0]
    assert [a["location"]["uri"] for a in run["artifacts"]] == ["file:///C:/build/out/lib.dll"]
    result = run["results"][0]
    (source,) = result["locations"]
    (instruction,) = result["relatedLocations"]
    assert source["physicalLocation"]["artifactLocation"]["uri"] == "file:///C:/src/copy.c"
    assert instruction["physicalLocation"]["artifactLocation"]["uri"] == (
        "file:///C:/build/out/lib.dll"
    )
    # The model keeps the path as written.
    assert finding.to_dict()["binary"]["path"] == "C:\\build\\out\\lib.dll"
    assert (
        run["properties"]["memorySafetyCoverage"][0]["binary"]["path"] == "C:\\build\\out\\lib.dll"
    )


def test_slices_of_one_file_have_one_artifact_and_separate_parent_addresses(validator):
    one = make_finding(binary=make_binary(slice_ref=SliceRef(0, "x86_64")))
    two = make_finding(
        binary=make_binary(slice_ref=SliceRef(1, "aarch64"), architecture="aarch64")
    )
    document = build_sarif([], memory_safety=[report_with(one), report_with(two)])
    assert_valid(validator, document)
    run = document["runs"][0]
    assert len(run["artifacts"]) == 1
    assert len(run["addresses"]) == 2
    assert [r["properties"]["slice"]["index"] for r in run["results"]] == [0, 1]
    assert (
        run["results"][0]["properties"]["findingId"]
        != run["results"][1]["properties"]["findingId"]
    )


def test_trace_across_functions_validates(validator):
    helper = TraceStep(0x2010, 0x2000, "call", "call copy_helper", function_name="copy_helper")
    finding = make_finding(
        trace=[
            TraceStep(0x1004, 0x1000, "alloc", "call malloc"),
            helper,
            TraceStep(0x2018, 0x2000, "return", "ret", function_name="copy_helper"),
            TraceStep(0x1024, 0x1000, "free", "call free"),
        ]
    )
    document = build_sarif([], memory_safety=[report_with(finding)])
    assert_valid(validator, document)
    run = document["runs"][0]
    steps = run["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [s.get("kinds") for s in steps] == [
        ["acquire", "memory"],
        ["call"],
        ["return"],
        ["release", "memory"],
    ]
    assert {a["absoluteAddress"] for a in run["addresses"]} == {0x1000, 0x2000}


def test_a_finding_whose_rule_is_not_in_the_report_still_validates(validator):
    document = build_sarif([], memory_safety=[report_with(make_finding(), rules=())])
    assert_valid(validator, document)
    rule = document["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["id"] == "BLINT-MS-COPY-001"


def test_write_sarif_writes_the_file(tmp_path, validator):
    out = write_sarif(str(tmp_path / "reports"), [], [], [], [report_with(make_finding())])
    assert Path(out).name == "blint.sarif"
    assert_valid(validator, json.loads(Path(out).read_text(encoding="utf-8")))


def test_failed_and_skipped_units_make_the_invocation_unsuccessful(validator):
    coverage = {
        "failures": [
            {
                "file_path": "C:\\in\\broken.dll",
                "unit_role": "top-level",
                "stage": "process",
                "exception_type": "ValueError",
                "message": "bad header",
            }
        ],
        "skipped": [
            {"file_path": "/in/empty.apk", "unit_role": "top-level", "reason": "no_dex_bytecode"}
        ],
    }
    document = build_sarif([], analysis_coverage=coverage)
    assert_valid(validator, document)
    invocation = document["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    failed, skipped = invocation["toolExecutionNotifications"]
    assert (failed["descriptor"]["id"], failed["level"]) == ("BLINT-UNIT-FAILED", "error")
    assert "ValueError: bad header" in failed["message"]["text"]
    assert failed["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "file:///C:/in/broken.dll"
    )
    assert (skipped["descriptor"]["id"], skipped["level"]) == ("BLINT-UNIT-SKIPPED", "note")
    # A run with nothing wrong stays successful.
    clean = build_sarif([], analysis_coverage={"failures": [], "skipped": []})
    assert clean["runs"][0]["invocations"][0]["executionSuccessful"] is True


def _checks_for(path, sha):
    artifact = {"path": path, "sha256": sha, "format": "elf", "architecture": "x86_64"}
    check = {
        "id": "CHECK_NX",
        "title": "NX is off",
        "severity": "high",
        "filename": path,
        "finding_id": sha[:32],
    }
    review = {"id": "INDIRECT_EXECUTION", "title": "Indirect", "filename": path, "review_id": sha[:32]}
    return build_sarif([artifact], [check], [review])


def test_check_and_review_fingerprints_survive_a_rebuild(validator):
    before = _checks_for("/work/a.out", "1" * 64)
    after = _checks_for("/work/a.out", "2" * 64)
    assert_valid(validator, before)
    keys = [
        [r["partialFingerprints"] for r in doc["runs"][0]["results"]] for doc in (before, after)
    ]
    assert keys[0] == keys[1]
    ids = [[r["properties"] for r in doc["runs"][0]["results"]] for doc in (before, after)]
    assert ids[0] != ids[1]


def test_repeated_check_evidence_on_one_binary_gets_distinct_keys():
    artifact = {"path": "/work/a.out", "sha256": SHA}
    check = {"id": "CHECK_X", "title": "x", "severity": "low", "filename": "/work/a.out"}
    document = build_sarif([artifact], [dict(check), dict(check)])
    keys = [r["partialFingerprints"]["blintPairingKey/v1"] for r in document["runs"][0]["results"]]
    assert len(set(keys)) == 2
    other = build_sarif(
        [artifact, {"path": "/work/b.out", "sha256": SHA}],
        [dict(check), {**check, "filename": "/work/b.out"}],
    )
    # One key per binary: the artifact tells the two apart.
    keys = [r["partialFingerprints"]["blintPairingKey/v1"] for r in other["runs"][0]["results"]]
    assert keys[0] == keys[1]
