"""Language attribution and the memory-safe-language rule on the language fixtures.

The two language fixtures in the subset are built the way their languages
build everything: ``libffi_fixtures`` is a Rust cdylib whose defects call C
through ``unsafe`` extern fns, ``gofixtures`` is a Go cgo binary whose C
side lives in the preamble and whose pure Go side keeps the bounds checks.
Each build has a stripped twin, and the assertions below were read off the
sources in ``src/lang`` and the builds' own metadata.

The cells state what blint must report for a build made exactly that way,
including the facts that stay unknown: a function no evidence names stays
unknown, and the Rust build without overflow panics reports no overflow
fact beyond what its symbols say. Findings inside memory-safe code are
reported only where a crossing or an undominated raw access carries them,
and every crossing names the call in the trace.
"""

from __future__ import annotations

import copy
from functools import cache
from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

from blint.lib.binary import parse
from blint.lib.languages import (
    CPP,
    GO,
    NIM,
    RUST,
    SWIFT,
    UNKNOWN,
    ZIG,
    D,
    classify_symbol_language,
)
from blint.lib.memsafe.model import NotAssessedReason
from blint.lib.memsafe.runner import analyze_binary
from blint.lib.memsafe.summaries import language_convention_override

SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety"
RUST_DEBUG = SUBSET / "bin/rust/x86_64-unknown-linux-gnu/debug/libffi_fixtures.so"
RUST_RELEASE = SUBSET / "bin/rust/x86_64-unknown-linux-gnu/release/libffi_fixtures.so"
GO_DEFAULT = SUBSET / "bin/go/linux-amd64/default/gofixtures"
GO_NOOPT = SUBSET / "bin/go/linux-amd64/noopt/gofixtures"


@cache
def metadata_of(path: Path) -> dict:
    return parse(str(path), True)


@cache
def report_of(path: Path):
    """The report for the fixture functions the state assertions observe.

    The compiled binaries carry their whole linked runtime; running every
    detector over thousands of Rust std or Go runtime functions makes the
    tests slow without adding an assertion. The metadata still holds the
    whole fixture for attribution, crossings and names; the disassembled
    function set is narrowed to the named fixture functions the checks read.
    """
    metadata = metadata_of(path)
    if path == GO_NOOPT:
        needles = (
            "main._Cfunc_bad_cgo_copy.abi0",
            "main._Cfunc_good_cgo_copy.abi0",
            "main.badUnsafeAdd",
            "main.goodIndex",
            "_cgo_52e6662b1a0d_Cfunc_bad_cgo_copy",
            "_cgo_52e6662b1a0d_Cfunc_good_cgo_copy",
        )
    elif path in (RUST_DEBUG, RUST_RELEASE):
        needles = (
            "bad_ffi_strcpy",
            "bad_ffi_memcpy_const",
            "good_ffi_memcpy_exact",
            "good_checked_index",
            "good_safe_index",
            "bad_unchecked_index",
            "btree::node::Handle",
        )
    else:
        needles = ()
    if needles:
        metadata = copy.deepcopy(metadata)
        metadata["disassembled_functions"] = {
            key: record
            for key, record in metadata.get("disassembled_functions", {}).items()
            if any(needle in str(record.get("name") or "") for needle in needles)
        }
    return analyze_binary(str(path), metadata, rules="all", min_confidence="low")


def findings_on(report, needle: str):
    return [f for f in report.findings if needle in (f.function.name or "")]


# The mangling table: one name per scheme, with the C++ forms that must not
# read as anything else. The Rust legacy form is distinguished from Itanium
# C++ by the trailing ``17h<16 hex>E`` hash; a plain ``_ZN`` name is C++.
MANGLING_CASES = [
    ("_RNvNtCs8uuN1nrGffB_4core9panicking18panic_bounds_check", (RUST, "Rust v0")),
    ("_ZN5alloc5alloc12crate_handle17h0e0a1c2b3d4f5e6aE", (RUST, "Rust legacy")),
    ("$s4main3runyyF", (SWIFT, "Swift mangled")),
    ("_ZN9wu_hdrview13HdrParser::parseE", (CPP, "Itanium")),
    ("?parse@HdrParser@@AEAAHXZ", (CPP, "MSVC")),
    ("_D4main8parse_keyFAyaZAya", (D, "D mangled")),
    ("parseKey__main_u12", (NIM, "Nim mangled")),
    ("std.heap.page_allocator", (ZIG, "Zig module path")),
    ("strcpy", None),
    ("_ZNSt3__16vectorIiNS_9allocatorIiEEE", (CPP, "Itanium")),
]


@pytest.mark.parametrize(("name", "expected"), MANGLING_CASES, ids=lambda v: str(v)[:30])
def test_mangling_schemes(name, expected):
    assert classify_symbol_language(name) == expected


def test_rust_fixture_attribution():
    """The Rust build's functions and the facts its symbols carry.

    Most functions are Rust's own (the cdylib links part of std); the C
    runtime pieces the linker keeps carry C++ mangling or nothing. Unknown
    stays unknown: no name is read as evidence it does not carry.
    """
    metadata = metadata_of(RUST_DEBUG)
    languages = metadata["languages"]
    assert languages["functions"][RUST] >= 400
    assert languages["functions"][UNKNOWN] > 0
    assert languages["evidence_counts"]["mangling"] > 0
    assert "rust-runtime" in languages["markers"]
    checks = metadata["language_checks"]["rust"]
    # The fixture has no overflow-capable arithmetic, so no overflow panic
    # function is linked; the bounds panics are there because the safe twins
    # keep their checks.
    assert checks["bounds_checks"] is True
    assert checks["overflow_checks"] is False
    assert checks["overflow_panic_functions"] == []
    assert any("panic_bounds_check" in name for name in checks["bounds_panic_functions"])


def test_go_fixture_attribution():
    """The Go build's pclntab names nearly every function, stripped or not."""
    for path in (GO_DEFAULT, SUBSET / "stripped/go/linux-amd64/default/gofixtures"):
        metadata = parse(str(path))
        languages = metadata["languages"]
        assert languages["functions"][GO] >= 1500
        assert languages["evidence_counts"]["pclntab"] >= 1500
    metadata = metadata_of(GO_DEFAULT)
    checks = metadata["language_checks"]["go"]
    for setting in ("race", "msan", "asan"):
        assert checks[setting]["build_setting"] is False
        assert checks[setting]["runtime_function"] is False
    assert checks["cgo_enabled"] == "1"


def test_language_convention_helper():
    """Go's own ABI for ABI0 wrappers and Swift's for Swift functions."""
    language_map = {0x1000: GO, 0x2000: GO, 0x3000: RUST, 0x4000: SWIFT, 0x5000: SWIFT}
    assert language_convention_override(language_map, 0x1000, "main.badUnsafeAdd", "x86_64") == (
        "go-abiinternal-amd64"
    )
    assert language_convention_override(language_map, 0x2000, "runtime.cgocall.abi0", "x86_64") == (
        "go-abi0-amd64"
    )
    assert language_convention_override(language_map, 0x2000, "runtime.cgocall.abi0", "arm64") == (
        "go-abi0-arm64"
    )
    assert language_convention_override(language_map, 0x3000, "bad_ffi_strcpy", "x86_64") is None
    assert language_convention_override({}, 0x1000, "main.badUnsafeAdd", "x86_64") is None
    # An architecture whose ABI the table does not carry gets a name the
    # table does not know, so the engine records the function as not
    # assessed rather than reading it under the C convention.
    assert (
        language_convention_override(language_map, 0x1000, "main.badUnsafeAdd", "riscv64")
        == "go-abi-unmodelled"
    )
    assert (
        language_convention_override(language_map, 0x1000, "main.badUnsafeAdd", "armv7-linux-gnueabihf")
        == "go-abi-unmodelled"
    )
    assert language_convention_override(language_map, 0x4000, "$s4main3runyyF", "x86_64-apple-darwin") == (
        "swift-x86_64"
    )
    assert language_convention_override(language_map, 0x5000, "$s4main3runyyF", "arm64-apple-darwin") == (
        "swift-arm64"
    )
    assert language_convention_override(language_map, 0x5000, "$s4main3runyyF", "armv7-apple-ios") == (
        "swift-unmodelled"
    )


@pytest.mark.memsafe_corpus
def test_go_conventions_converge():
    """Every Go function the attribution named gets a modelled ABI.

    The override table decides ABIInternal against ABI0 for every Go
    function in the compiled fixture, and the runner's coverage record on
    the narrowed report keeps no ``abi_not_modelled`` entry.
    """
    import lief

    from blint.lib import languages

    metadata = metadata_of(GO_NOOPT)
    attribution = languages.attribute_functions(metadata, lief.parse(str(GO_NOOPT)))
    go_functions = [
        record for record in attribution.by_address.values() if record.language == GO
    ]
    assert len(go_functions) >= 1700
    language_map = {
        address: record.language for address, record in attribution.by_address.items()
    }
    for record in go_functions:
        override = language_convention_override(
            language_map,
            record.address,
            record.name or record.detail,
            "x86_64-linux-gnu",
        )
        assert override in ("go-abiinternal-amd64", "go-abi0-amd64"), (record, override)
    report = report_of(GO_NOOPT)
    for coverage in report.coverage:
        counts = coverage.not_assessed_counts
        assert counts[NotAssessedReason.ABI_NOT_MODELLED.value] == 0


@pytest.mark.memsafe_corpus
def test_rust_crossings_in_traces():
    """The FFI crossings are named in the traces of the findings they carry.

    Both builds name the same calls: the release build reaches its
    imports through the GOT slot in the call itself, the debug build
    through a register the slot was loaded into, and both crossings
    must land in the trace either way.
    """
    for path in (RUST_RELEASE, RUST_DEBUG):
        report = report_of(path)
        for rule in ("BLINT-MS-COPY-001", "BLINT-MS-COPY-003"):
            hits = [f for f in report.findings if f.rule_id == rule and "ffi" in f.function.name]
            assert hits, f"{rule} did not report on an ffi fixture function"
            for finding in hits:
                roles = [step.role.value for step in finding.trace]
                assert "crossing" in roles
                crossing = [s for s in finding.trace if s.role.value == "crossing"]
                assert crossing[0].instruction
                assert crossing[0].caller and crossing[0].callee
                assert crossing[0].address


def test_rust_raw_store_reported_without_crossing():
    """The unchecked raw-pointer store is reported where it is.

    ``bad_unchecked_index`` writes through a raw pointer with no bounds
    check on the path, so the memory-safe-language rule reports it even
    though the function crosses nowhere.
    """
    report = report_of(RUST_DEBUG)
    hits = findings_on(report, "bad_unchecked_index")
    assert hits
    assert any(f.rule_id.startswith("BLINT-MS-") for f in hits)


def test_safe_code_without_findings_stays_silent():
    """The good twins carry no detector finding, in Rust and Go alike.

    The review rules count apart: ``good_ffi_memcpy_exact`` calls
    ``memcpy``, which the banned-function review names wherever the call
    survives, so a review finding there is the rule working, not a
    defect.
    """
    review_rules = {"BLINT-MS-API-001", "BLINT-MS-API-002"}
    for path, needles in (
        (RUST_DEBUG, ("good_ffi_memcpy_exact", "good_checked_index", "good_safe_index")),
        (RUST_RELEASE, ("good_ffi_memcpy_exact", "good_checked_index", "good_safe_index")),
        (GO_NOOPT, ("goodIndex", "good_cgo_copy")),
    ):
        report = report_of(path)
        for needle in needles:
            kept = [
                f
                for f in findings_on(report, needle)
                if f.rule_id not in review_rules
            ]
            assert not kept, needle


def test_rust_findings_suppressed_with_reason():
    """Findings that live in safe code with no crossing are suppressed.

    The build links Rust's own library code, whose bounds checks look like
    the defects the stack detector reads until the rule asks for the
    crossing or the raw access that makes the finding honest.
    """
    report = report_of(RUST_DEBUG)
    suppressed = [s for s in report.suppressed if s.rule_id == "BLINT-MS-STACK-002"]
    assert suppressed
    assert all("memory-safe" in s.reason for s in suppressed)
    # A suppressed finding never appears among the findings.
    kept_keys = {(f.rule_id, f.address) for f in report.findings}
    for s in report.suppressed:
        assert (s.rule_id, s.address) not in kept_keys


def test_go_cgo_crossing_in_traces():
    """The cgo crossing names where the Go side handed the pointer over.

    ``copy_name`` is C code reached through cgo; its findings carry the
    crossing step even though the finding sits in the wrapper the Go
    runtime generated, because the wrapper's start is the function the
    crossing entered. The unoptimised build carries every label; the
    default build's crossings are asserted from the metadata below.
    """
    report = report_of(GO_NOOPT)
    hits = [
        f
        for f in report.findings
        if "Cfunc_bad_cgo_copy" in f.function.name and f.rule_id == "BLINT-MS-COPY-003"
    ]
    assert hits
    for finding in hits:
        crossing = [step for step in finding.trace if step.role.value == "crossing"]
        assert crossing
        assert crossing[0].caller == "main._Cfunc_bad_cgo_copy.abi0"
        assert crossing[0].callee == "_cgo_52e6662b1a0d_Cfunc_bad_cgo_copy"
        assert crossing[0].address
        assert crossing[0].instruction


def test_go_unsafe_add_reported_on_unoptimised_build():
    """The unsafe pointer add survives its optimiser only unoptimised.

    The noopt build keeps the store, so the raw-access clause reports it;
    the default build's optimiser deletes it, and an absent label is not a
    miss.
    """
    noopt = report_of(GO_NOOPT)
    assert findings_on(noopt, "badUnsafeAdd")


@pytest.mark.memsafe_corpus
def test_go_crossings_in_metadata():
    """Both Go builds name the cgo crossing in their metadata.

    The metadata's list is computed from the disassembled listing without
    the engine pass. The stripped twins keep their pclntab language
    attribution but lose the symbol table the listing's function set is
    built from in this build, so they report no crossings rather than a
    guess.
    """
    from blint.lib.binary import parse

    for rel in (
        "bin/go/linux-amd64/default/gofixtures",
        "bin/go/linux-amd64/noopt/gofixtures",
    ):
        metadata = parse(str(SUBSET / rel), True)
        crossings = metadata.get("cross_language_calls") or []
        assert crossings, rel
        assert any(
            "Cfunc_bad_cgo_copy" in str(c.get("callee", "")) for c in crossings
        ), rel
    for rel in (
        "stripped/go/linux-amd64/default/gofixtures",
        "stripped/go/linux-amd64/noopt/gofixtures",
    ):
        metadata = parse(str(SUBSET / rel), True)
        assert metadata["languages"]["functions"][GO] >= 1500, rel
        assert not metadata.get("cross_language_calls"), rel


def test_go_bundled_allocators_and_facts_travel_together():
    """The Go build states its cgo setting, the Rust build its checks."""
    go_facts = metadata_of(GO_DEFAULT)["language_checks"]["go"]
    assert go_facts["cgo_enabled"] == "1"
    rust_facts = metadata_of(RUST_RELEASE)["language_checks"]["rust"]
    assert rust_facts["bounds_checks"] is True


@pytest.mark.memsafe_corpus
def test_rust_crossings_in_metadata():
    """Both Rust builds list the extern C calls when DWARF gives their language.

    The fixture's extern "C" functions carry plain C symbol names, so only
    the compile units' DW_AT_language names them Rust; the stripped twins
    hold no DWARF and no Rust symbols, and report those functions as
    unknown with no crossings rather than guessing.
    """
    from blint.lib.binary import parse

    for rel in (
        "bin/rust/x86_64-unknown-linux-gnu/debug/libffi_fixtures.so",
        "bin/rust/x86_64-unknown-linux-gnu/release/libffi_fixtures.so",
    ):
        metadata = parse(str(SUBSET / rel), True, debug_info=True)
        crossings = metadata.get("cross_language_calls") or []
        callees = {str(c.get("callee", "")) for c in crossings}
        assert {"strcpy", "memcpy"} <= callees, (rel, sorted(callees))
    for rel in (
        "stripped/rust/x86_64-unknown-linux-gnu/debug/libffi_fixtures.so",
        "stripped/rust/x86_64-unknown-linux-gnu/release/libffi_fixtures.so",
    ):
        metadata = parse(str(SUBSET / rel), True)
        languages = metadata["languages"]["functions"]
        assert languages.get("Rust", 0) == 0, (rel, languages)
        assert not metadata.get("cross_language_calls"), rel

def test_bundled_allocators_are_reported_with_their_evidence():
    """Allocator symbols give symbol evidence; a marker string is weak evidence.

    The compiled fixture defines the allocator symbols directly and carries
    one high-entropy marker string for an allocator with no symbol, so both
    evidence strengths are visible in the same metadata block.
    """
    fixture = SUBSET / "allocators/allocators.so"
    metadata = parse(str(fixture))
    facts = {fact["name"]: fact for fact in metadata.get("bundled_allocators") or []}
    for name in ("Scudo", "PartitionAlloc", "mimalloc", "jemalloc", "tcmalloc"):
        assert name in facts, name
        assert facts[name]["evidence"] == "symbols", (name, facts[name])
        assert facts[name]["symbols"], name
    weak = facts["hardened_malloc"]
    assert weak["evidence"] == "strings"
    assert weak["symbols"] == []
    assert any("hardened_malloc" in value for value in weak["strings"])
    # build_info.language names both builds. The crates of the standard library
    # are all the Rust one has.
    go_metadata = metadata_of(GO_DEFAULT)
    assert go_metadata["build_info"]["language"] == "Go"
    assert go_metadata["languages"]["functions"][GO] >= 1500
    rust_metadata = metadata_of(RUST_RELEASE)
    assert rust_metadata["build_info"]["language"] == "Rust"
    assert all(dep["standard_library"] for dep in rust_metadata["rust_dependencies"])
    assert rust_metadata["languages"]["functions"][RUST] >= 300

def test_go_abi0_stack_layout_and_arm64_conventions():
    """Go ABI0 passes arguments on the stack; arm64 internal ABI keeps x29."""
    from blint.lib.abi import GO_ABI0_AMD64, GO_ABI0_ARM64, GO_ABIINTERNAL_ARM64
    from blint.lib.memsafe.transfer import TransferContext, argument_layout

    assert argument_layout(
        TransferContext(arch="x86_64", convention=GO_ABI0_AMD64)
    )[:3] == [("stack", 0), ("stack", 8), ("stack", 16)]
    assert len(argument_layout(TransferContext(arch="x86_64", convention=GO_ABI0_AMD64))) == 8
    assert argument_layout(
        TransferContext(arch="aarch64", convention=GO_ABI0_ARM64)
    )[:2] == [("stack", 0), ("stack", 8)]
    assert "x29" in GO_ABIINTERNAL_ARM64.callee_saved
    assert "x29" not in GO_ABIINTERNAL_ARM64.caller_saved
    assert len(GO_ABIINTERNAL_ARM64.integer_return_registers) == 16

GUARD_FIXTURE = SUBSET / "guard-after-access/guard_after_access.so"


def test_a_later_panic_branch_does_not_guard_an_earlier_access():
    """A branch after an access cannot be its bounds check, and neither can
    a ``test`` of another register whose panic call falls through to the
    access: ``guarded_access`` tests ``esi`` and stores through ``rdi``.
    The compiled bounds checks that do cover a store are in
    ``test_memsafe_review_p21_panic_guards.py``."""
    import lief

    from blint.lib.debuginfo.reader import read_debug_info
    from blint.lib.memsafe.cfa import read_call_frame_info
    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary
    from blint.lib.memsafe.safe_language import dominates_panic_check, panic_functions_of

    parsed = lief.parse(str(GUARD_FIXTURE))
    metadata = parse(str(GUARD_FIXTURE), True)
    debug = read_debug_info(str(GUARD_FIXTURE), lief_obj=parsed)
    cfi = read_call_frame_info(parsed)
    call_names = call_names_for_binary(metadata, parsed)

    def analysis_and_access(function):
        symbol = next(s for s in parsed.symbols if s.name == function)
        analysis = analyze_function(
            parsed,
            address=symbol.value,
            size=symbol.size,
            arch_target="x86_64-linux-gnu",
            call_names=call_names,
            name=function,
            debug_info=debug,
            cfi=cfi,
        )
        fixed_point = analysis.fixed_point
        assert fixed_point is not None
        access = next(
            instruction.address
            for instruction in fixed_point.instructions
            if instruction.mnemonic.startswith("mov") and "[rdi]" in instruction.operand_text
        )
        return analysis, access, panic_functions_of(analysis, call_names, {})

    analysis, access, panic = analysis_and_access("access_then_panic")
    assert panic
    assert dominates_panic_check(access, analysis, panic) is False

    analysis, access, panic = analysis_and_access("guarded_access")
    assert panic
    assert dominates_panic_check(access, analysis, panic) is False


def test_big_endian_pclntab_magic_is_rejected_and_argument_address_reads_pointers():
    import struct

    from blint.lib.languages import _parse_pclntab
    from blint.lib.memsafe import domain
    from blint.lib.memsafe.safe_language import _argument_address
    from blint.lib.memsafe.state import Pointer, Region, RegionKind

    assert _parse_pclntab(struct.pack(">I", 0xFFFFFFF1) + b"\0" * 64) == {}
    assert (
        _argument_address(
            Pointer(Region(RegionKind.DATA, 0x1234), domain.constant(8, 64))
        )
        == 0x123C
    )
    assert _argument_address(domain.constant(0x5678, 64)) == 0x5678
    assert (
        _argument_address(
            Pointer(Region(RegionKind.PARAM, 0), domain.constant(0, 64))
        )
        is None
    )
    from blint.lib.memsafe.safe_language import _callee_language

    assert _callee_language(0x10, "local_helper", None, {"strcpy"}) is None
    assert _callee_language(0x10, "strcpy", None, {"strcpy"}) == "C"
    assert _callee_language(0x10, "_ZdlPv", None, set()) == "C++"


def test_dwarf_language_code_fallback_and_subprogram_name():
    from types import SimpleNamespace

    from blint.lib.languages import _dwarf_language_lookup

    debug = SimpleNamespace(
        compile_units=[SimpleNamespace(language=None, language_code=22)],
        functions=[
            SimpleNamespace(
                low=0x1000,
                high=0x1010,
                compile_unit_index=0,
                name="runtime.panicIndex",
            )
        ],
    )
    lookup = _dwarf_language_lookup(debug)
    assert lookup is not None
    assert lookup(0x1004) == ("Go", "DW_AT_language None", "runtime.panicIndex")
    assert lookup(0x2000) is None
