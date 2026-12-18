"""The language facts on every tier-1l build and the Rust check arms.

These tests read the full corpus under ``BLINT_MEMSAFE_CORPUS`` (default
``~/sandbox/blint-memsafe-corpus``) and run only when
``BLINT_MEMSAFE_CORPUS_TESTS=1``, the same switch the other corpus tests use.
Every Rust and Go build in the tier-1l matrix is covered in its plain and
stripped form. The expected facts come from the fixture sources and the
build flags recorded in ``out/build-log-lang.json``: Rust functions are
named by DWARF or mangling and carry at least the C runtime code linked
into the ELF builds, stripped Rust loses those names (apart from the
windows-gnu DLL, whose export table names every Rust function), Go builds keep their
functions in the pclntab when stripped, the two Rust overflow arms differ
only in the overflow-panic call, and the crossings name the C call each
language boundary reaches.
"""

from __future__ import annotations

import os
from functools import cache
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.memsafe_corpus,
    pytest.mark.skipif(
        os.environ.get("BLINT_MEMSAFE_CORPUS_TESTS") != "1",
        reason="memory-safety corpus tests run only with BLINT_MEMSAFE_CORPUS_TESTS=1",
    ),
]

CORPUS = Path(
    os.environ.get("BLINT_MEMSAFE_CORPUS", str(Path.home() / "sandbox" / "blint-memsafe-corpus"))
)
CORPUS_ENABLED = CORPUS.is_dir()
pytestmark.append(
    pytest.mark.skipif(not CORPUS_ENABLED, reason=f"corpus checkout not found at {CORPUS}")
)

from blint.lib.binary import parse
from blint.lib.languages import (
    CPP,
    GO,
    RUST,
    UNKNOWN,
    C,
    classify_symbol_language,
)

RUST_OVERFLOW_CHECKED = CORPUS / "arms/rust-overflow-checked/pkg/librust_overflow_arm.so"
RUST_OVERFLOW_UNCHECKED = CORPUS / "arms/rust-overflow-unchecked/pkg/librust_overflow_arm.so"
CPP_FIXTURE = (
    Path(__file__).resolve().parent
    / "data/memory-safety/bin/zig/linux-x86_64-gnu/plain-O2/binary__bin08_cpp_families.so"
)


def _builds():
    """Every plain and stripped Rust and Go build in the corpus output tree."""
    out = []
    for top in ("out/bin", "out/stripped"):
        for family in ("rust", "go"):
            base = CORPUS / top / family
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*")):
                if not path.is_file() or any(part.endswith(".dSYM") for part in path.parts):
                    continue
                if family == "rust":
                    if path.name not in (
                        "libffi_fixtures.so",
                        "libffi_fixtures.dylib",
                        "ffi_fixtures.dll",
                        "ffi_fixtures.wasm",
                    ):
                        continue
                elif path.name not in ("gofixtures", "gofixtures.exe", "gofixtures.wasm"):
                    continue
                rel = path.relative_to(CORPUS).as_posix()
                out.append((rel, path))
    return out


BUILDS = _builds()


@cache
def metadata_of(path: Path):
    return parse(str(path), False, debug_info=True)


@pytest.mark.parametrize(("rel", "path"), BUILDS, ids=[rel for rel, _p in BUILDS])
def test_every_language_build_reports_its_languages(rel, path):
    metadata = metadata_of(path)
    languages = (metadata.get("languages") or {}).get("functions") or {}
    evidence = (metadata.get("languages") or {}).get("evidence_counts") or {}
    stripped = "/stripped/" in rel
    if "rust" in rel:
        if rel.endswith(".wasm"):
            if stripped:
                assert languages == {UNKNOWN: 66}, languages
                assert evidence == {"none": 66}, evidence
            else:
                assert languages == {RUST: 66}, languages
                assert evidence == {"producer": 66}, evidence
            return
        if stripped and "windows" in rel:
            # The windows-gnu linker exports every Rust function of the
            # cdylib, and stripping keeps the export table: llvm-objdump -p
            # lists 1651 Rust v0 export names, which stay Rust evidence.
            assert languages.get(RUST, 0) >= 1500, languages
            assert languages.get(C, 0) == 0, languages
            assert not metadata.get("cross_language_calls"), rel
        elif stripped:
            assert languages.get(RUST, 0) <= 1, languages
            assert languages.get(C, 0) == 0, languages
            assert languages.get(CPP, 0) == 0, languages
            assert languages.get(UNKNOWN, 0) >= 300, languages
            assert evidence.get("none", 0) >= 300, evidence
            assert not metadata.get("cross_language_calls"), rel
        else:
            assert languages.get(RUST, 0) >= 400, languages
            if "linux-gnu" in rel:
                assert languages.get(C, 0) + languages.get(CPP, 0) > 0, languages
            assert evidence.get("dwarf", 0) > 0, evidence
    else:
        if rel.endswith(".wasm"):
            assert languages.get(GO, 0) >= 1600, languages
            assert evidence.get("producer", 0) >= 1600, evidence
            return
        assert languages.get(GO, 0) >= 1700, languages
        pure = "riscv64-pure" in rel
        if not stripped:
            if pure:
                assert languages.get(C, 0) == 0, languages
            else:
                assert languages.get(C, 0) >= 10, languages
        elif "darwin" not in rel:
            # Stripping removes the C symbols; the pclntab still names Go.
            assert languages.get(C, 0) == 0, languages
            assert evidence.get("pclntab", 0) >= 1700, evidence
            assert not metadata.get("cross_language_calls"), rel
        elif stripped:
            assert languages.get(C, 0) == 0, languages
            assert not metadata.get("cross_language_calls"), rel


@pytest.mark.parametrize(
    ("rel", "path"),
    [
        (rel, path)
        for rel, path in BUILDS
        if "/bin/rust/" in rel and not rel.endswith(".wasm")
    ],
    ids=[rel for rel, _p in BUILDS if "/bin/rust/" in rel and not rel.endswith(".wasm")],
)
def test_rust_checks_are_read_from_calls_on_every_plain_build(rel, path):
    metadata = parse(str(path), True, debug_info=True)
    checks = metadata.get("language_checks", {}).get("rust")
    assert checks is not None, rel
    assert checks["evidence"] == "calls", rel
    assert checks["overflow_checks"] is False, rel
    assert checks["bounds_checks"] is True, rel
    assert any("panic_bounds_check" in name for name in checks["bounds_panic_functions"])


@pytest.mark.parametrize(
    ("rel", "path"),
    [
        (rel, path)
        for rel, path in BUILDS
        if "/bin/go/" in rel and not rel.endswith(".wasm")
    ],
    ids=[rel for rel, _p in BUILDS if "/bin/go/" in rel and not rel.endswith(".wasm")],
)
def test_go_checks_report_cgo_and_sanitizer_settings(rel, path):
    metadata = parse(str(path), False, debug_info=True)
    formulation = metadata.get("go_formulation")
    if not formulation:
        return
    facts = metadata.get("language_checks", {}).get("go")
    assert facts is not None, rel
    assert facts["cgo_enabled"] == ("0" if "pure" in rel else "1"), rel
    for setting in ("race", "msan", "asan"):
        assert facts[setting]["build_setting"] is False, (rel, setting)
        assert facts[setting]["runtime_function"] is False, (rel, setting)


@pytest.mark.parametrize(
    ("rel", "path"),
    [
        (rel, path)
        for rel, path in BUILDS
        if "/bin/" in rel and not rel.endswith(".wasm")
    ],
    ids=[rel for rel, _p in BUILDS if "/bin/" in rel and not rel.endswith(".wasm")],
)
def test_plain_builds_name_their_cross_language_calls(rel, path):
    metadata = parse(str(path), True, debug_info=True)
    crossings = metadata.get("cross_language_calls") or []
    if "/bin/rust/" in rel:
        rust_crossings = [c for c in crossings if c.get("caller_language") == RUST]
        assert any("strcpy" in str(c.get("callee")).lower() for c in rust_crossings), rel
        if "windows" not in rel:
            assert any("memcpy" in str(c.get("callee")).lower() for c in rust_crossings), rel
    else:
        cgo = [
            c
            for c in crossings
            if "Cfunc_bad_cgo_copy" in str(c.get("callee"))
            and c.get("caller_language") == GO
            and str(c.get("via", "")).startswith("cgo")
        ]
        if "pure" in rel:
            assert not cgo, rel
        else:
            assert cgo, rel


def test_rust_overflow_arms_differ_only_in_overflow_checks():
    checked = parse(str(RUST_OVERFLOW_CHECKED), True)
    unchecked = parse(str(RUST_OVERFLOW_UNCHECKED), True)
    checked_facts = checked["language_checks"]["rust"]
    unchecked_facts = unchecked["language_checks"]["rust"]
    assert checked_facts["overflow_checks"] is True
    assert unchecked_facts["overflow_checks"] is False
    assert checked_facts["bounds_checks"] is True
    assert unchecked_facts["bounds_checks"] is True
    assert checked_facts["evidence"] == unchecked_facts["evidence"] == "calls"
    assert checked_facts["overflow_panic_functions"]
    assert unchecked_facts["overflow_panic_functions"] == []


def test_cpp_fixture_stays_cpp_without_rust_hash():
    """A compiled C++ binary stays C++, and a hash-less _ZN name is C++."""
    metadata = parse(str(CPP_FIXTURE), False, debug_info=True)
    languages = metadata["languages"]["functions"]
    assert languages.get(CPP, 0) > 0, languages
    assert languages.get(RUST, 0) == 0, languages
    assert classify_symbol_language("_ZN9wu_hdrview13HdrParser::parseE") == (CPP, "Itanium")
    assert classify_symbol_language("_ZN5alloc5alloc12crate_handle17h0e0a1c2b3d4f5e6aE") == (
        RUST,
        "Rust legacy",
    )


RISCV_BUILDS = [(rel, path) for rel, path in BUILDS if "riscv" in rel]


@pytest.mark.parametrize(
    ("rel", "path"),
    RISCV_BUILDS,
    ids=[rel for rel, _path in RISCV_BUILDS],
)
def test_riscv_builds_without_disassembly_are_not_assessed(rel, path):
    """A run without disassembly assesses nothing, on RISC-V 64 like anywhere else.

    The engine models RISC-V 64 now, so the not-assessed reason these
    builds carry is the missing metadata disassembly and no longer the
    architecture; the run still finds nothing and is never clean.
    """
    from blint.lib.memsafe.runner import NotAssessedReason, analyze_binary

    metadata = parse(str(path), False)
    report = analyze_binary(str(path), metadata, rules="default", min_confidence="medium")
    assert report.findings == (), rel
    assert len(report.coverage) == 1
    record = report.coverage[0]
    assert record.binary.architecture == "riscv64", rel
    assert record.functions_analysed == 0, rel
    attributed = (metadata.get("languages") or {}).get("functions") or {}
    assert record.functions_known > 0 or attributed.get(GO, 0) > 0, rel
    (entry,) = record.not_assessed
    assert entry.scope == "binary", rel
    assert entry.reason is NotAssessedReason.NOT_DISASSEMBLED, rel
    assert sum(record.not_assessed_counts.values()) == 1, rel
