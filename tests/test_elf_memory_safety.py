"""Table test over the ELF memory-safety fixtures (issue 273).

Every binary under ``tests/data/elf-memory-safety`` is built from one source
with one flag differing per variant (see the README beside them), so the
expected values below are the build matrix stated as facts: each row says
what blint must report for a binary built exactly that way, including the
cases where the honest answer is "not determined".
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from blint.lib.analysis import load_default_rules, run_checks
from blint.lib.binary import parse

DATA = Path(__file__).parent / "data" / "elf-memory-safety"

load_default_rules()

# One row per fixture: the relative path (os.path.join keeps the test
# runnable on Windows path separators), then the memory_safety facts that
# do not need disassembly. ``cet=None`` means no cet block (non-x86), and
# ``clash`` is the expected verdict under --disassemble, ``SKIP`` when the
# fixture is not part of that table.
CASES = [
    # path, sanitizers, cfi, cet(ibt, shstk), fortify status, clash
    ("x86_64", "gcc-plain", [], False, (False, False), "unfortified", "unprotected"),
    ("x86_64", "gcc-norelro", [], False, (False, False), "unfortified", "SKIP"),
    ("x86_64", "gcc-asan", ["asan"], False, (True, True), "fortified", "SKIP"),
    ("x86_64", "gcc-ubsan", ["ubsan"], False, (True, True), "fortified", "SKIP"),
    ("x86_64", "gcc-tsan", ["tsan"], False, (True, True), "fortified", "SKIP"),
    # The msan runtime defines its own __*_chk interceptors and intercepts
    # printf, so nothing is imported and the fact stays "not determined":
    # the fortified value a wrapper definition alone produced was the
    # statically-linked-runtime mistake, not evidence.
    ("x86_64", "clang-msan", ["msan", "ubsan"], False, (False, False), "not determined", "SKIP"),
    ("x86_64", "gcc-static-asan", ["asan"], False, (True, True), "fortified", "SKIP"),
    ("x86_64", "clang-ubsan-trap", [], False, (False, False), "unfortified", "SKIP"),
    ("x86_64", "clang-cfi", [], True, (False, False), "unfortified", "SKIP"),
    ("x86_64", "clang-cfi-none", [], False, (False, False), "unfortified", "SKIP"),
    ("x86_64", "gcc-cet-full", [], False, (True, True), "fortified", "SKIP"),
    ("x86_64", "gcc-cet-none", [], False, (False, False), "fortified", "SKIP"),
    ("x86_64", "gcc-cet-full-32", [], False, (False, False), "fortified", "SKIP"),
    ("x86_64", "gcc-stack-clash-on", [], False, (True, True), "fortified", "protected"),
    ("x86_64", "gcc-stack-clash-off", [], False, (True, True), "fortified", "unprotected"),
    ("x86_64", "clang-stack-clash-on", [], False, (False, False), "unfortified", "protected"),
    ("x86_64", "clang-stack-clash-off", [], False, (False, False), "unfortified", "unprotected"),
    ("x86_64", "gcc-small-only", [], False, (True, True), "fortified", "not determined"),
    ("x86_64", "gcc-fortify0", [], False, (True, True), "unfortified", "SKIP"),
    ("x86_64", "gcc-fortify2", [], False, (True, True), "fortified", "SKIP"),
    ("x86_64", "gcc-fortify3", [], False, (True, True), "fortified", "SKIP"),
    ("x86_64", "gcc-static-fortify3", [], False, (True, True), "not determined", "protected"),
    ("x86_64", "gcc-fortify2-sized", [], False, (True, True), "fortified", "not determined"),
    ("x86_64", "gcc-frame-on", [], False, (True, True), "fortified", "protected"),
    ("x86_64", "gcc-frame-off", [], False, (True, True), "fortified", "unprotected"),
    ("x86_64", "clang-frame-on", [], False, (False, False), "unfortified", "protected"),
    ("x86_64", "clang-frame-off", [], False, (False, False), "unfortified", "unprotected"),
    ("musl", "x86_64-musl-plain", [], False, (False, False), "not determined", "SKIP"),
    ("musl", "x86_64-musl-chk-def", [], False, (False, False), "not determined", "SKIP"),
    ("musl", "x86_64-musl-chk-call", [], False, (False, False), "not determined", "SKIP"),
    ("aarch64", "gcc-plain", [], False, None, "unfortified", "unprotected"),
    ("aarch64", "gcc-asan", ["asan"], False, None, "fortified", "SKIP"),
    ("aarch64", "gcc-ubsan", ["ubsan"], False, None, "fortified", "SKIP"),
    ("aarch64", "gcc-tsan", ["tsan"], False, None, "fortified", "SKIP"),
    ("aarch64", "clang-hwasan", ["hwasan", "ubsan"], False, None, "unfortified", "partial"),
    ("aarch64", "gcc-static-asan", ["asan"], False, None, "fortified", "SKIP"),
    ("aarch64", "clang-ubsan-trap", [], False, None, "unfortified", "SKIP"),
    ("aarch64", "clang-cfi", [], True, None, "unfortified", "SKIP"),
    ("aarch64", "clang-cfi-none", [], False, None, "unfortified", "SKIP"),
    ("aarch64", "gcc-stack-clash-on", [], False, None, "fortified", "protected"),
    ("aarch64", "gcc-stack-clash-off", [], False, None, "fortified", "unprotected"),
    ("aarch64", "clang-stack-clash-on", [], False, None, "unfortified", "protected"),
    ("aarch64", "clang-stack-clash-off", [], False, None, "unfortified", "unprotected"),
    ("aarch64", "gcc-small-only", [], False, None, "fortified", "not determined"),
    ("aarch64", "gcc-fortify0", [], False, None, "unfortified", "SKIP"),
    ("aarch64", "gcc-fortify2", [], False, None, "fortified", "SKIP"),
    ("aarch64", "gcc-fortify3", [], False, None, "fortified", "SKIP"),
    ("aarch64", "gcc-static-fortify3", [], False, None, "not determined", "protected"),
    ("aarch64", "gcc-frame-on", [], False, None, "fortified", "protected"),
    ("aarch64", "gcc-frame-off", [], False, None, "fortified", "unprotected"),
    ("aarch64", "clang-frame-on", [], False, None, "unfortified", "protected"),
    ("aarch64", "clang-frame-off", [], False, None, "unfortified", "unprotected"),
    ("musl", "aarch64-musl-plain", [], False, None, "not determined", "SKIP"),
]


def fixture_path(arch: str, name: str) -> str:
    parts = ("data", "elf-memory-safety", arch, name)
    return os.path.join(str(Path(__file__).parent), *parts)


@pytest.mark.parametrize(
    "arch,name,sanitizers,cfi,cet,fortify,clash",
    CASES,
    ids=[f"{a}-{n}" for a, n, *_ in CASES],
)
def test_memory_safety_facts(arch, name, sanitizers, cfi, cet, fortify, clash) -> None:
    metadata = parse(fixture_path(arch, name))
    facts = metadata["memory_safety"]
    assert facts["sanitizers"] == sanitizers
    assert facts["cfi"] is cfi
    if cet is None:
        assert "cet" not in facts
    else:
        assert (facts["cet"]["ibt"], facts["cet"]["shstk"]) == cet
    assert facts["fortify"]["status"] == fortify
    assert isinstance(facts["fortify"]["symbols"], list)
    # Without --disassemble the stack-clash verdict does not exist, and the
    # security_properties mirror must not invent one.
    assert "stack_clash_protection" not in facts
    properties = metadata["security_properties"]
    assert "stack_clash_protection" not in properties
    if cet is None:
        assert "cet_ibt" not in properties and "cet_shadow_stack" not in properties
    else:
        assert properties["cet_ibt"] is cet[0]
        assert properties["cet_shadow_stack"] is cet[1]
    if fortify == "not determined":
        assert "fortified" not in properties
        assert facts["fortify"]["reason"]
    else:
        assert properties["fortified"] is (fortify == "fortified")


@pytest.mark.parametrize(
    "arch,name,sanitizers,cfi,cet,fortify,clash",
    [case for case in CASES if case[-1] != "SKIP"],
    ids=[f"{a}-{n}" for a, n, *rest in CASES if rest[-1] != "SKIP"],
)
def test_stack_clash_verdict_needs_disassembly(
    arch, name, sanitizers, cfi, cet, fortify, clash
) -> None:
    metadata = parse(fixture_path(arch, name), disassemble=True)
    if not metadata.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    verdict = metadata["memory_safety"]["stack_clash_protection"]
    assert verdict["status"] == clash
    properties = metadata["security_properties"]
    if clash == "not determined":
        assert "stack_clash_protection" not in properties
        assert verdict["reason"] == "no_function_with_page_crossing_frame"
    else:
        assert properties["stack_clash_protection"] is (clash == "protected")
        assert (verdict["probed_function_count"] > 0) is (clash in ("protected", "partial"))
        assert (verdict["unprobed_function_count"] > 0) is (clash in ("unprotected", "partial"))


def _finding_ids(metadata: dict, file_name: str) -> set[str]:
    return {f["id"] for f in run_checks(file_name, metadata)}


def test_x86_cet_check_marks_the_gap_not_the_marked() -> None:
    marked = parse(fixture_path("x86_64", "gcc-cet-full"))
    assert "CHECK_X86_CET" not in _finding_ids(marked, "gcc-cet-full")
    unmarked = parse(fixture_path("x86_64", "gcc-cet-none"))
    ids = _finding_ids(unmarked, "gcc-cet-none")
    assert "CHECK_X86_CET" in ids
    cet_finding = next(
        f for f in run_checks("gcc-cet-none", unmarked) if f["id"] == "CHECK_X86_CET"
    )
    assert "IBT" in cet_finding["title"] and "SHSTK" in cet_finding["title"]
    # The AArch64 twin never sees an x86 rule (ground rule 35).
    arm = parse(fixture_path("aarch64", "gcc-plain"))
    assert "CHECK_X86_CET" not in _finding_ids(arm, "gcc-plain")


ADDRESS_TAKEN = Path(__file__).parent / "data" / "elf-address-taken" / "x86_64"

# Functions, functions with a landing pad, functions no direct branch reaches,
# those of them with a landing pad, and the verdict. The landing pads of files
# with symbols were counted with llvm-objdump and leave out the PLT.
CET_CODE = [
    ("gcc-pie-full", (True, True), (20, 13, 7, 6, True)),
    # One unmarked object: the marking is gone and the landing pads are not.
    ("gcc-mixed-full", (False, False), (21, 13, 8, 6, True)),
    ("gcc-m32-pie-full", (False, False), (23, 10, 7, 6, True)),
    # Built without landing pads. The start files carry five, and glibc 2.31
    # adds __libc_csu_init and __libc_csu_fini, unnamed in a stripped file.
    ("gcc-mixed-none", (False, False), (21, 5, 8, 0, False)),
    ("glibc231-none-stripped", (False, False), (9, 7, 1, 0, False)),
]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("name,marking,code", CET_CODE, ids=[row[0] for row in CET_CODE])
def test_cet_marking_and_landing_pads_are_separate_facts(name, marking, code) -> None:
    metadata = parse(str(ADDRESS_TAKEN / name), disassemble=True)
    cet = metadata["memory_safety"]["cet"]
    assert (cet["ibt"], cet["shstk"]) == marking
    assert cet["instructions"] == {
        "status": "measured",
        "function_count": code[0],
        "landing_pad_function_count": code[1],
        "pointer_only_function_count": code[2],
        "pointer_only_landing_pad_count": code[3],
        "code_has_landing_pads": code[4],
    }
    # The property the diff reads stays the marking.
    assert metadata["security_properties"]["cet_ibt"] is marking[0]


def test_cet_instructions_are_not_determined_without_disassembly() -> None:
    cet = parse(str(ADDRESS_TAKEN / "gcc-mixed-full"))["memory_safety"]["cet"]
    assert cet["instructions"]["status"] == "not determined"
    assert {v for k, v in cet["instructions"].items() if k != "status"} == {None}


def _cet_title(path: str, disassemble: bool) -> str | None:
    metadata = parse(path, disassemble=disassemble)
    findings = run_checks(Path(path).name, metadata)
    return next((f["title"] for f in findings if f["id"] == "CHECK_X86_CET"), None)


@pytest.mark.needs_disassembler
def test_cet_finding_tells_a_lost_marking_from_missing_landing_pads() -> None:
    assert _cet_title(str(ADDRESS_TAKEN / "gcc-pie-full"), True) is None
    lost = _cet_title(str(ADDRESS_TAKEN / "gcc-mixed-full"), True)
    assert "13 of 21 functions start with a landing pad" in lost
    assert "-Wl,-z,cet-report=error" in lost and "-fcf-protection" not in lost
    missing = _cet_title(str(ADDRESS_TAKEN / "gcc-mixed-none"), True)
    assert "5 of 21 functions start with a landing pad" in missing
    assert "rebuild with -fcf-protection=full" in missing and "cet-report" not in missing
    # Without disassembly nothing is said about the code.
    unknown = _cet_title(str(ADDRESS_TAKEN / "gcc-mixed-full"), False)
    assert "landing pad" not in unknown and "-fcf-protection=full" in unknown
    # The kernel and glibc support neither feature for 32-bit code.
    i386 = _cet_title(str(ADDRESS_TAKEN / "gcc-m32-pie-full"), False)
    assert "neither feature for 32-bit x86 code" in i386
    assert "32-bit" not in unknown


def test_fortify_check_fires_only_when_unfortified() -> None:
    for name in ("gcc-fortify2", "gcc-fortify3", "gcc-static-fortify3", "gcc-fortify2-sized"):
        metadata = parse(fixture_path("x86_64", name))
        assert "CHECK_FORTIFY" not in _finding_ids(metadata, name), name
    plain = parse(fixture_path("x86_64", "gcc-fortify0"))
    assert "CHECK_FORTIFY" in _finding_ids(plain, "gcc-fortify0")
    # A static musl build cannot be judged from imports: not determined, no check.
    musl = parse(fixture_path("musl", "x86_64-musl-plain"))
    assert "CHECK_FORTIFY" not in _finding_ids(musl, "x86_64-musl-plain")


def test_stack_clash_check_needs_a_measured_gap(monkeypatch) -> None:
    metadata = parse(fixture_path("x86_64", "gcc-stack-clash-off"), disassemble=True)
    if not metadata.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    assert "CHECK_STACK_CLASH" in _finding_ids(metadata, "gcc-stack-clash-off")
    protected = parse(fixture_path("x86_64", "gcc-stack-clash-on"), disassemble=True)
    if not protected.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    assert "CHECK_STACK_CLASH" not in _finding_ids(protected, "gcc-stack-clash-on")
    # Without disassembly the verdict is absent and the check stays silent:
    # not measured must not read as measured and clean.
    no_disassembly = parse(fixture_path("x86_64", "gcc-stack-clash-off"))
    assert "CHECK_STACK_CLASH" not in _finding_ids(no_disassembly, "gcc-stack-clash-off")


def test_stack_top_zero_stores_are_not_probes() -> None:
    """frame.c's zero_locals stores 0 to [rsp] / [sp] with no large frame.

    The unprotected build must still read unprotected and name only the
    function with the page-crossing frame.
    """
    for arch in ("x86_64", "aarch64"):
        metadata = parse(fixture_path(arch, "gcc-frame-off"), disassemble=True)
        if not metadata.get("disassembled_functions"):
            pytest.skip("disassembly unavailable (no nyxstone)")
        verdict = metadata["memory_safety"]["stack_clash_protection"]
        assert verdict["status"] == "unprotected", arch
        assert verdict["unprobed_functions"] == ["big"], arch
        assert verdict["probed_functions"] == [], arch


def test_android_x86_is_out_of_cet_scope() -> None:
    """bionic has no CET support, so an Android x86 ELF never gets the check."""
    metadata = parse(fixture_path("x86_64", "gcc-cet-none"))
    metadata["is_targeting_android"] = True
    assert "CHECK_X86_CET" not in _finding_ids(metadata, "gcc-cet-none")


def test_fortify_absence_is_evidence_only_for_glibc() -> None:
    """Import and call evidence drives the verdict; definitions never do."""
    from blint.lib.binary_elf import parse_elf_fortify

    imports = {"printf", "strcpy"}
    assert parse_elf_fortify(imports, imports, "glibc")["status"] == "unfortified"
    # musl's fortify-headers (Alpine) and bionic check inline or only for
    # known sizes, so a binary with no wrapper may still be fortified.
    for libc, reason in (
        ("musl", "musl_fortify_is_inline"),
        ("bionic", "bionic_wrappers_need_known_sizes"),
    ):
        verdict = parse_elf_fortify(imports, imports, libc, calls_visible=True)
        assert (verdict["status"], verdict["reason"]) == ("not determined", reason), libc
    # A statically linked build calls through no import table, so its calls
    # are unnamed until the disassembly names them.
    for libc in ("musl", "glibc"):
        verdict = parse_elf_fortify(set(), set(), libc, statically_linked=True)
        assert (verdict["status"], verdict["reason"]) == (
            "not determined",
            "static_calls_not_visible",
        ), libc
    # Size-checked calls stay plain whenever the size is unknown, so they
    # are not evidence either way.
    assert parse_elf_fortify({"strcpy"}, {"strcpy"}, "glibc")["status"] == "not determined"
    # A wrapper defined by a statically linked runtime, without an import
    # or a named call, is not evidence: the sanitizer interceptor shape.
    runtime = {"__memcpy_chk", "___interceptor___fprintf_chk", "__stack_chk_fail"}
    verdict = parse_elf_fortify(runtime, set(), "glibc")
    assert (verdict["status"], verdict["symbols"]) == ("not determined", [])
    verdict = parse_elf_fortify(runtime, set(), "musl", calls_visible=True, statically_linked=True)
    assert (verdict["status"], verdict["symbols"]) == ("not determined", [])
    # An imported wrapper is evidence with or without disassembly.
    verdict = parse_elf_fortify(runtime, {"__memcpy_chk"}, "glibc")
    assert verdict["status"] == "fortified" and verdict["symbols"] == ["__memcpy_chk"]
    # A named call to a locally defined wrapper counts only in a static musl
    # build: musl itself defines no wrapper, so the build supplied it.
    called = {"__memcpy_chk"}
    verdict = parse_elf_fortify(
        runtime, set(), "musl", called_names=called, calls_visible=True, statically_linked=True
    )
    assert verdict["status"] == "fortified" and verdict["symbols"] == ["__memcpy_chk"]
    # A static glibc calls its own wrappers from inside libc.a, so the same
    # call cannot be told from the program's.
    verdict = parse_elf_fortify(
        runtime, set(), "glibc", called_names=called, calls_visible=True, statically_linked=True
    )
    assert (verdict["status"], verdict["reason"]) == (
        "not determined",
        "static_libc_calls_its_own_wrappers",
    )
    # A dynamically linked program reaches libc's wrappers through imports;
    # a locally defined one came with a static runtime and never counts.
    verdict = parse_elf_fortify(
        runtime, {"puts"}, "glibc", called_names=called, calls_visible=True
    )
    assert verdict["status"] == "not determined"
    # Calls into sanitizer interception bodies are runtime plumbing, in
    # every spelling compiler_rt uses.
    for name in (
        "___interceptor___fprintf_chk",
        "__interceptor___sprintf_chk",
        "__interception::real___longjmp_chk",
    ):
        verdict = parse_elf_fortify(
            runtime,
            set(),
            "musl",
            called_names={name},
            calls_visible=True,
            statically_linked=True,
        )
        assert verdict["status"] == "not determined", name


def test_relro_absent_segment_reads_no() -> None:
    """A -z norelro binary carries no GNU_RELRO segment and reads "no".

    LIEF 1.0 answers a missing segment with None; the 0.x bindings answered
    with a lief_errors member. Both shapes must read "no", and a binary
    with the segment must not.
    """
    import lief

    from blint.lib.binary_common import parse_relro

    class _MissingSegmentNone:
        """The LIEF 1.0 shape: get() answers None for a missing segment."""

        def get(self, _tag):
            return None

    class _MissingSegmentError:
        """The LIEF 0.x shape: get() answers a lief_errors member."""

        def get(self, _tag):
            return lief.lief_errors.not_found

    class _HasSegment:
        """A binary whose GNU_RELRO segment exists, without BIND_NOW."""

        def get(self, tag):
            if tag == lief.ELF.Segment.TYPE.GNU_RELRO:
                return object()
            return lief.lief_errors.not_found

    assert parse_relro(_MissingSegmentNone()) == "no"
    assert parse_relro(_MissingSegmentError()) == "no"
    assert parse_relro(_HasSegment()) == "partial"
    norelro = lief.ELF.parse(fixture_path("x86_64", "gcc-norelro"))
    assert parse_relro(norelro) == "no"
    metadata = parse(fixture_path("x86_64", "gcc-norelro"))
    assert metadata["relro"] == "no"


@pytest.mark.needs_disassembler
def test_static_glibc_wrapper_calls_are_not_evidence() -> None:
    """gcc-static-fortify3's wrappers are defined, not imported.

    A static glibc calls its own ``__*_chk`` wrappers from inside libc.a
    (``__fprintf_chk``, ``__memcpy_chk``), so a build without
    ``_FORTIFY_SOURCE`` names the same calls. The fact stays "not
    determined" in both modes, with the reason saying why.
    """
    plain = parse(fixture_path("x86_64", "gcc-static-fortify3"))
    assert plain["memory_safety"]["fortify"]["reason"] == "static_calls_not_visible"
    assert "fortified" not in plain["security_properties"]
    disassembled = parse(fixture_path("x86_64", "gcc-static-fortify3"), disassemble=True)
    if not disassembled.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    fortify = disassembled["memory_safety"]["fortify"]
    assert (fortify["status"], fortify["reason"]) == (
        "not determined",
        "static_libc_calls_its_own_wrappers",
    )
    assert "fortified" not in disassembled["security_properties"]


@pytest.mark.needs_disassembler
def test_sanitizer_runtime_wrapper_calls_are_not_evidence() -> None:
    """clang-msan's static runtime calls ``__interceptor___fprintf_chk``;
    the program, built without FORTIFY, calls none."""
    metadata = parse(fixture_path("x86_64", "clang-msan"), disassemble=True)
    if not metadata.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    assert metadata["memory_safety"]["fortify"]["status"] == "not determined"
    assert "fortified" not in metadata["security_properties"]


@pytest.mark.needs_disassembler
def test_static_chk_twins_separate_definition_from_call() -> None:
    """A static runtime's __memcpy_chk counts only when the program calls it.

    The def twin keeps the definition and must never read fortified; the
    call twin reaches the same wrapper and reads fortified only once the
    disassembly names the call.
    """
    for name in ("x86_64-musl-chk-def", "x86_64-musl-chk-call"):
        plain = parse(fixture_path("musl", name))
        assert plain["memory_safety"]["fortify"]["status"] == "not determined", name
    called = parse(fixture_path("musl", "x86_64-musl-chk-call"), disassemble=True)
    if not called.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    assert called["memory_safety"]["fortify"]["status"] == "fortified"
    assert called["memory_safety"]["fortify"]["symbols"] == ["__memcpy_chk"]
    defined = parse(fixture_path("musl", "x86_64-musl-chk-def"), disassemble=True)
    if not defined.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (no nyxstone)")
    fortify = defined["memory_safety"]["fortify"]
    assert fortify["status"] == "not determined"
    assert fortify["reason"] == "musl_fortify_is_inline"
