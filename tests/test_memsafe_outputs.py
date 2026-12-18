"""--memory-safety end to end: the JSON file, SARIF, the API and the options."""

import dataclasses
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from blint import analyze, cli
from blint.api import analyze_many
from blint.config import (
    BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS,
    BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS,
    BlintOptions,
)
from blint.lib.memsafe import registry as registry_module
from blint.lib.memsafe.model import Finding, RuleMetadata, TraceStep
from blint.lib.memsafe.registry import register_rule
from blint.lib.runners import run_default_mode

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "tests" / "data"
SUBSET = DATA / "memory-safety"
X86_ELF = SUBSET / "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
AARCH64_ELF = SUBSET / "bin/zig/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
PE_DLL = SUBSET / "bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll"
MACHO = SUBSET / "bin/apple/macos-arm64/plain-O2/binary__bin01_libc_call_sizes.dylib"
WASM = SUBSET / "bin/zig/wasm32-wasi/plain-O2/binary__bin01_libc_call_sizes.wasm"
# A PowerPC 64 LE library: a decoder exists for it, but the analysis
# has no model. The i386, ARM32, RISC-V 64 and MIPS64 builds in the
# fixture tree carry models now.
PPC64_ELF = DATA / "call-forms/ppc64le-thunks.so"
SCHEMA_PATH = DATA / "sarif" / "sarif-schema-2.1.0.json"



@pytest.fixture(scope="module")
def validator():
    jsonschema = pytest.importorskip("jsonschema")
    return jsonschema.Draft4Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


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


@pytest.fixture
def clean_registry(monkeypatch):
    monkeypatch.setattr(registry_module, "_RULES", {})


def scan(reports: Path, *files: Path, **options) -> None:
    run_default_mode(
        BlintOptions(
            src_dir_image=[str(f) for f in files],
            reports_dir=str(reports),
            no_reviews=True,
            quiet_mode=True,
            **options,
        )
    )


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def memory_safety_file(reports: Path, binary: Path) -> Path:
    return reports / f"{binary.name.lower()}-memory-safety.json"


@pytest.mark.parametrize(
    ("binary", "fmt", "arch", "assessed"),
    [
        (X86_ELF, "elf", "x86_64", True),
        (AARCH64_ELF, "elf", "aarch64", True),
        (PE_DLL, "pe", "x86_64", True),
        (MACHO, "macho", "aarch64", True),
        (WASM, "wasm", "wasm32", False),
    ],
)
@pytest.mark.needs_disassembler
def test_no_rule_enabled_writes_an_empty_result_and_a_coverage_record(
    tmp_path, validator, clean_registry, binary, fmt, arch, assessed
):
    scan(tmp_path, binary, memory_safety=True, sarif=True)

    document = load(memory_safety_file(tmp_path, binary))
    assert document["format_version"] == "1"
    assert document["findings"] == [] and document["rules"] == []
    assert document["binary"]["format"] == fmt and document["binary"]["architecture"] == arch
    assert document["binary"]["slice"] is None
    (record,) = document["coverage"]
    assert record["rules_run"] == []
    if assessed:
        assert record["functions_analysed"] > 0
        assert all(entry["scope"] == "function" for entry in record["not_assessed"])
    else:
        assert record["functions_analysed"] == 0 and not record["complete"]
        assert record["not_assessed"][0]["reason"] == "unknown-architecture"

    sarif = load(tmp_path / "blint.sarif")
    assert_valid(validator, sarif)
    assert (
        sarif["runs"][0]["properties"]["memorySafetyCoverage"][0]["binary"]["architecture"] == arch
    )
    notifications = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    whole_binary = [n for n in notifications if n["descriptor"]["id"] == "BLINT-NOT-ASSESSED"]
    assert bool(whole_binary) is (not assessed)


def test_an_architecture_without_a_model_is_not_assessed_in_the_file_and_in_sarif(
    tmp_path, validator, clean_registry
):
    scan(tmp_path, PPC64_ELF, memory_safety=True, sarif=True)

    (record,) = load(memory_safety_file(tmp_path, PPC64_ELF))["coverage"]
    assert record["binary"]["architecture"] == "ppc64le"
    assert record["functions_analysed"] == 0 and record["functions_known"] > 0
    assert record["complete"] is False
    assert record["not_assessed_counts"]["unknown-architecture"] == 1
    assert [e["scope"] for e in record["not_assessed"]] == ["binary"]

    sarif = load(tmp_path / "blint.sarif")
    assert_valid(validator, sarif)
    (note,) = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert note["descriptor"]["id"] == "BLINT-NOT-ASSESSED"
    assert note["properties"]["reason"] == "unknown-architecture"
    assert note["properties"]["architecture"] == "ppc64le"
    assert sarif["runs"][0]["properties"]["memorySafetyCoverage"][0]["complete"] is False


def test_sarif_with_only_the_existing_checks_validates(tmp_path, validator):
    scan(tmp_path, X86_ELF, sarif=True)
    assert not list(tmp_path.glob("*-memory-safety.json"))
    sarif = load(tmp_path / "blint.sarif")
    assert_valid(validator, sarif)
    run = sarif["runs"][0]
    assert {r["ruleId"] for r in run["results"]} >= {"CHECK_CANARY"}
    assert "properties" not in run
    findings = {f["finding_id"] for f in load(tmp_path / "findings.json")["findings"]}
    assert {r["properties"]["findingId"] for r in run["results"]} == findings
    assert all("blintPairingKey/v1" in r["partialFingerprints"] for r in run["results"])
    assert (
        run["artifacts"][0]["hashes"]["sha-256"]
        == load(tmp_path / f"{X86_ELF.name}-metadata.json")["hashes"]["sha256"]
    )


@pytest.mark.needs_disassembler
def test_sarif_with_reviews_validates(tmp_path, validator):
    run_default_mode(
        BlintOptions(
            src_dir_image=[str(DATA / "plain-libc-demo.elf")],
            reports_dir=str(tmp_path),
            quiet_mode=True,
            disassemble=True,
            sarif=True,
        )
    )
    sarif = load(tmp_path / "blint.sarif")
    assert_valid(validator, sarif)
    assert "review" in {r["kind"] for r in sarif["runs"][0]["results"]}


def test_nothing_is_written_without_the_options(tmp_path):
    scan(tmp_path, X86_ELF)
    assert not list(tmp_path.glob("*-memory-safety.json"))
    assert not (tmp_path / "blint.sarif").exists()


def test_memory_safety_does_not_change_the_metadata_json(tmp_path, clean_registry):
    plain, with_option = tmp_path / "disassemble", tmp_path / "memory-safety"
    scan(plain, X86_ELF, disassemble=True)
    scan(with_option, X86_ELF, memory_safety=True)
    name = f"{X86_ELF.name}-metadata.json"
    assert (plain / name).read_bytes() == (with_option / name).read_bytes()
    assert "memory" not in "".join(load(with_option / name).get("analysis_coverage", {}))


def test_memory_safety_turns_on_disassembly():
    assert BlintOptions(memory_safety=True).disassemble is True
    assert BlintOptions().disassemble is False


def toy_detector_rule():
    """A rule whose detector reports one hand-picked finding in the function at
    0x1ed0 of the x86-64 fixture, with offsets read from its disassembly."""
    meta = RuleMetadata("BLINT-MS-COPY-001", (121,), "COPY", "Provable copy overflow", True)

    def detector(ctx):
        if ctx.function.start != 0x1ED0:
            return []
        lines = ctx.record["assembly"].split("\n")
        steps = [
            TraceStep(0x1EDC, 0x1ED0, "buffer-origin", lines[5]),
            TraceStep(0x1EE0, 0x1ED0, "length", lines[6]),
            TraceStep(0x1EE8, 0x1ED0, "sink", lines[8]),
        ]
        return [
            Finding(
                meta.rule_id,
                121,
                "Copy larger than its destination",
                "high",
                "high",
                ctx.binary,
                ctx.function,
                0x1EE8,
                steps,
            )
        ]

    register_rule(meta, detector)


@pytest.mark.needs_disassembler
def test_a_finding_round_trips_through_the_file_sarif_and_the_api(
    tmp_path, validator, clean_registry
):
    toy_detector_rule()
    scan(tmp_path, X86_ELF, memory_safety=True, sarif=True)

    document = load(memory_safety_file(tmp_path, X86_ELF))
    (stored,) = document["findings"]
    assert [r["id"] for r in document["rules"]] == ["BLINT-MS-COPY-001"]
    assert document["coverage"][0]["rules_run"] == ["BLINT-MS-COPY-001"]
    assert stored["address"] == "0x1ee8"
    assert [s["instruction"] for s in stored["trace"]] == [
        "lea rbx, [rbp - 32]",
        "mov edx, 256",
        "call 1107",
    ]
    from_file = Finding.from_dict(stored)

    sarif = load(tmp_path / "blint.sarif")
    assert_valid(validator, sarif)
    (result,) = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "BLINT-MS-COPY-001"]
    flow = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [s["properties"]["role"] for s in flow] == ["buffer-origin", "length", "sink"]

    result_api = analyze(X86_ELF, memory_safety=True)
    (from_api,) = result_api.memory_safety.findings
    assert result_api.metadata is not None

    ids = {
        (stored["finding_id"], stored["fingerprint"]),
        (from_file.finding_id, from_file.fingerprint),
        (result["properties"]["findingId"], result["partialFingerprints"]["blintFingerprint/v1"]),
        (from_api.finding_id, from_api.fingerprint),
    }
    assert len(ids) == 1
    assert from_api == from_file
    assert from_api.binary.sha256 == document["binary"]["sha256"]
    assert from_api.function.name == "bad_memcpy_large_const"


@pytest.mark.needs_disassembler
def test_api_result_is_typed_and_serialises(clean_registry):
    toy_detector_rule()
    plain = analyze(X86_ELF)
    assert plain.memory_safety is None

    result = analyze(X86_ELF, memory_safety=True)
    report = result.memory_safety
    assert len(report.findings) == 1 and len(report.coverage) == 1
    assert report.coverage[0].functions_analysed == 21
    assert [r.rule_id for r in report.rules] == ["BLINT-MS-COPY-001"]
    dumped = json.loads(json.dumps(dataclasses.asdict(result)))
    assert dumped["memory_safety"]["findings"][0]["rule_id"] == "BLINT-MS-COPY-001"
    assert dumped["memory_safety"]["findings"][0]["finding_id"] == report.findings[0].finding_id
    # The findings are not in the metadata, and the metadata is what --disassemble gives.
    assert "BLINT-MS-COPY-001" not in json.dumps(result.metadata)
    assert result.metadata == analyze(X86_ELF, disassemble=True).metadata


@pytest.mark.needs_disassembler
def test_api_options_select_rules_confidence_and_budgets(clean_registry):
    toy_detector_rule()
    off = analyze(X86_ELF, memory_safety=True, memory_safety_rules="BLINT-MS-COPY-001")
    assert len(off.memory_safety.findings) == 1
    low_budget = analyze(
        X86_ELF, memory_safety=True, memory_safety_max_function_instructions=3
    ).memory_safety
    assert low_budget.coverage[0].not_assessed_counts["budget-exhausted"] > 0
    with pytest.raises(ValueError, match="BLINT-MS-NOPE-001"):
        analyze(X86_ELF, memory_safety=True, memory_safety_rules="BLINT-MS-NOPE-001")
    with pytest.raises(ValueError, match="not a valid Confidence"):
        analyze(X86_ELF, memory_safety=True, min_confidence="certain")


@pytest.mark.needs_disassembler
def test_budget_exhaustion_is_recorded_and_the_run_finishes(tmp_path, clean_registry):
    scan(
        tmp_path,
        X86_ELF,
        memory_safety=True,
        memory_safety_max_function_instructions=4,
    )
    (record,) = load(memory_safety_file(tmp_path, X86_ELF))["coverage"]
    counts = record["not_assessed_counts"]
    assert counts["budget-exhausted"] > 0
    assert record["functions_analysed"] + counts["budget-exhausted"] == record["functions_known"]
    assert record["budget"]["max_function_instructions"] == 4
    assert (tmp_path / f"{X86_ELF.name}-metadata.json").exists()


def test_two_workers_write_the_same_files_and_one_sarif(tmp_path, validator, clean_registry):
    scan(tmp_path, X86_ELF, PE_DLL, memory_safety=True, sarif=True, jobs=2)
    for binary in (X86_ELF, PE_DLL):
        assert load(memory_safety_file(tmp_path, binary))["coverage"][0]["binary"]["path"] == str(
            binary
        )
    sarif = load(tmp_path / "blint.sarif")
    assert_valid(validator, sarif)
    run = sarif["runs"][0]
    assert len(run["properties"]["memorySafetyCoverage"]) == 2
    assert len(run["artifacts"]) == 2


def test_command_line_options_and_their_defaults():
    parser = cli.build_parser()
    args = parser.parse_args([])
    assert args.memory_safety is False and args.sarif is False
    assert args.memory_safety_rules == "default" and args.min_confidence == "medium"
    assert args.memory_safety_max_function_instructions == BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS
    assert args.memory_safety_max_binary_instructions == BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS
    assert (BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS, BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS) == (
        20000,
        2000000,
    )

    args = parser.parse_args(
        [
            "--memory-safety",
            "--min-confidence",
            "low",
            "--memory-safety-max-function-instructions",
            "7",
            "--memory-safety-max-binary-instructions",
            "0",
            "--sarif",
            "--no-banner",
        ]
    )
    options = cli.handle_args(args)
    assert options.memory_safety and options.disassemble and options.sarif
    assert options.min_confidence == "low"
    assert options.memory_safety_max_function_instructions == 7
    assert options.memory_safety_max_binary_instructions == 0
    with pytest.raises(SystemExit):
        parser.parse_args(["--min-confidence", "certain"])


def test_unknown_rule_ids_are_an_error_that_names_them(monkeypatch, clean_registry):
    messages = []
    monkeypatch.setattr(cli.LOG, "error", messages.append)
    args = cli.build_parser().parse_args(
        ["--memory-safety", "--memory-safety-rules", "BLINT-MS-COPY-001,nope", "--no-banner"]
    )
    with pytest.raises(SystemExit) as raised:
        cli.handle_args(args)
    assert raised.value.code == 2
    assert "BLINT-MS-COPY-001" in messages[0] and "nope" in messages[0]


def test_budget_environment_variables_set_the_defaults():
    env = dict(os.environ)
    env.update(
        {
            "BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS": "123",
            "BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS": "4567",
            "PYTHONPATH": str(REPO),
        }
    )
    probe = (
        "from blint import cli\n"
        "a = cli.build_parser().parse_args([])\n"
        "print(a.memory_safety_max_function_instructions, a.memory_safety_max_binary_instructions)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, env=env, cwd=str(REPO)
    )
    assert proc.stdout.split() == ["123", "4567"], proc.stderr


@pytest.mark.parametrize("value", ["nan", "inf", "-5", "1.5", "lots"])
def test_bad_budget_environment_values_fall_back_with_a_warning(value):
    env = dict(os.environ)
    env.update({"BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS": value, "PYTHONPATH": str(REPO)})
    probe = (
        "from blint import cli\n"
        "print(cli.build_parser().parse_args([]).memory_safety_max_function_instructions)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, env=env, cwd=str(REPO)
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split() == ["20000"]
    assert "Ignoring BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS" in proc.stderr


def test_non_finite_numbers_in_other_environment_settings_take_the_default(monkeypatch):
    from blint.config import get_float_from_env, get_int_from_env

    for value in ("nan", "inf", "-inf"):
        monkeypatch.setenv("BLINT_TEST_NUMBER", value)
        assert get_float_from_env("BLINT_TEST_NUMBER", 1.5) == 1.5
        assert get_int_from_env("BLINT_TEST_NUMBER", 7) == 7


@pytest.mark.parametrize("value", ["-1", "x", "2.5"])
def test_negative_or_non_numeric_budget_options_are_refused(value):
    parser = cli.build_parser()
    for option in (
        "--memory-safety-max-function-instructions",
        "--memory-safety-max-binary-instructions",
    ):
        with pytest.raises(SystemExit):
            parser.parse_args([option, value])


def test_api_refuses_negative_budgets_before_reading_a_file(clean_registry):
    with pytest.raises(ValueError, match="whole number of 0 or more"):
        analyze(X86_ELF, memory_safety=True, memory_safety_max_function_instructions=-1)
    with pytest.raises(ValueError, match="whole number of 0 or more"):
        analyze_many([str(X86_ELF)], memory_safety=True, memory_safety_max_binary_instructions=-3)


@pytest.mark.needs_disassembler
def test_analyze_many_returns_each_units_memory_safety_result(clean_registry):
    toy_detector_rule()
    batch = analyze_many([str(X86_ELF), str(PE_DLL)], memory_safety=True)
    assert len(batch.results) == 2
    found = {}
    for unit in batch.results:
        report = unit.memory_safety
        assert report is not None and len(report.coverage) == 1
        assert report.coverage[0].binary.path == unit.metadata["file_path"]
        found[Path(unit.metadata["file_path"]).name] = len(report.findings)
    # The toy rule reports one finding in the ELF build and none in the DLL.
    assert found == {X86_ELF.name: 1, PE_DLL.name: 0}
    assert all(r.memory_safety is None for r in analyze_many([str(X86_ELF)]).results)


def test_a_failing_memory_safety_pass_is_recorded_and_reviews_still_run(
    tmp_path, monkeypatch, clean_registry
):
    from blint.lib import runners

    def broken(*_args, **_kwargs):
        raise RuntimeError("detector exploded")

    monkeypatch.setattr(runners, "analyze_memory_safety", broken)
    reviewed = []
    original = runners.AnalysisRunner.do_review

    def counting(self, *args, **kwargs):
        reviewed.append(args[1])
        return original(self, *args, **kwargs)

    monkeypatch.setattr(runners.AnalysisRunner, "do_review", counting)
    run_default_mode(
        BlintOptions(
            src_dir_image=[str(X86_ELF)],
            reports_dir=str(tmp_path),
            quiet_mode=True,
            memory_safety=True,
        )
    )
    assert reviewed == [str(X86_ELF)]
    (record,) = load(memory_safety_file(tmp_path, X86_ELF))["coverage"]
    (entry,) = record["not_assessed"]
    assert entry["scope"] == "binary" and entry["reason"] == "analysis-error"
    assert "detector exploded" in entry["detail"]
