"""Language attribution, Go build settings, crossings and allocators.

Fixtures in ``tests/data/languages`` and how they were built:

- ``cnames-macho`` (``clang -O1``, arm64 macOS) and ``cnames-elf``
  (``zig cc -target x86_64-linux-gnu -O1``) from ``cnames.c``: plain C
  functions whose names look like other manglings once a format prefix
  is added or kept (``ZSTD_compress`` is ``_ZSTD_compress`` on Mach-O,
  ``RNG_init`` is ``_RNG_init``).
- ``librlib-checked.dylib`` and ``librlib-unchecked.dylib`` from
  ``rlib/`` with rustc 1.100.1 (``cargo build --release`` with
  ``-C overflow-checks=on`` or ``off`` and ``-C link-arg=-lSystem``):
  a ``no_std`` cdylib whose symbols are Rust v0 names with the Mach-O
  underscore (``__RNv...``).
- ``zlangs-x86_64-linux-musl.elf`` from ``zlib.zig`` with zig 0.17.1
  (``zig build-lib -dynamic -O ReleaseSmall -fno-strip``): the LLVM
  backend writes ``DW_LANG_C99`` and producer ``zig 0.17.1``.
- ``go-cgo/go-cgo-darwin-arm64-stripped`` from ``go-cgo/main.go`` with
  go1.27.5 (``go build -ldflags="-s -w" -trimpath``, cgo on).
- ``tests/data/memory-safety/allocators/decoys.so`` from ``decoys.c``
  (``zig cc -target x86_64-linux-gnu -shared -O1``).

Expected addresses come from ``nm`` and ``llvm-objdump`` on the fixtures.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.binary_common import _parse_go_modinfo
from blint.lib.languages import (
    CPP,
    GO,
    MOJO,
    NIM,
    RUST,
    SWIFT,
    UNKNOWN,
    ZIG,
    C,
    D,
    _dwarf_language_lookup,
    attribute_functions,
    bundled_allocator_facts,
    classify_symbol_language,
    go_check_facts,
)

DATA = Path(__file__).parent / "data" / "languages"
ALLOCATORS = Path(__file__).parent / "data" / "memory-safety" / "allocators"


@pytest.mark.parametrize(
    ("name", "underscore", "expected"),
    [
        # Rust legacy: the hash must be the last element and nothing but an
        # LLVM suffix may follow the closing E.
        ("_ZN4core9panicking5panic17hdeadbeefdeadbeefE", False, (RUST, "Rust legacy")),
        ("_ZN4core9panicking5panic17hdeadbeefdeadbeefE.llvm.123", False, (RUST, "Rust legacy")),
        ("__ZN3std2io5stdio6_print17h0123456789abcdefE", True, (RUST, "Rust legacy")),
        # A C++ function carries parameter types after E.
        ("_ZN3foo17h0123456789abcdefEv", False, (CPP, "Itanium")),
        # "x17h<16 hex>" is one 20-character element, not a hash element.
        ("_ZN3Foo20x17h0123456789abcdefEv", False, (CPP, "Itanium")),
        # Rust v0, on ELF and with the Mach-O underscore.
        ("_RNvCs1QKdeIxY8eq_6rprobe6add_it", False, (RUST, "Rust v0")),
        ("__RNvCs1QKdeIxY8eq_6rprobe6add_it", True, (RUST, "Rust v0")),
        # C names that start like other schemes.
        ("_RNG_init", False, None),
        ("_RNG_init", True, None),
        ("_Znot_cpp", False, None),
        ("_ZSTD_compress", True, None),
        ("_D3DCompile", False, None),
        ("_D3DCompile", True, None),
        ("_D2D1Factory2", False, None),
        ("_Ttest_case", True, None),
        ("_Ttest_case", False, None),
        ("__lib_u32", False, None),
        ("_rust_bridge_init", True, None),
        # The real forms of each scheme.
        ("_Z3fooi", False, (CPP, "Itanium")),
        ("__Z3fooi", True, (CPP, "Itanium")),
        ("_ZdlPv", False, (CPP, "Itanium")),
        ("?parse@HdrParser@@AEAAHXZ", False, (CPP, "MSVC")),
        ("?parse@HdrParser@@QAEHXZ", True, (CPP, "MSVC")),
        ("_$s4main3runyyF", True, (SWIFT, "Swift mangled")),
        ("$s4main3runyyF", False, (SWIFT, "Swift mangled")),
        ("_TtC4main3Foo", False, (SWIFT, "Swift mangled")),
        ("_D4main8parse_keyFAyaZAya", False, (D, "D mangled")),
        ("__D3foo3barFZv", True, (D, "D mangled")),
        # Nim 2: <name>__<module>_u<id> (compiler/mangleutils.nim).
        ("parseKey__main_u12", False, (NIM, "Nim mangled")),
        ("eqdestroy___system_u2345", False, (NIM, "Nim mangled")),
    ],
)
def test_mangling_schemes_read_the_source_level_name(name, underscore, expected):
    assert classify_symbol_language(name, underscore) == expected


def test_plain_c_functions_carry_no_language_on_macho_or_elf():
    """No C function in either build is attributed to a language."""
    for fixture in ("cnames-macho", "cnames-elf"):
        metadata = parse(str(DATA / fixture))
        functions = metadata["languages"]["functions"]
        assert set(functions) == {UNKNOWN}, (fixture, functions)
        assert "rust-runtime" not in metadata["languages"]["markers"]


def test_macho_rust_v0_symbols_are_rust_and_checks_follow_the_build():
    """Mach-O metadata keeps only demangled names; the linkage names still
    carry the v0 mangling, and the overflow arm differs only in the
    ``panic_const_add_overflow`` call."""
    checked_path = str(DATA / "librlib-checked.dylib")
    checked = parse(checked_path, disassemble=True)
    attribution = attribute_functions(checked, lief.parse(checked_path))
    # nm: 0x704 rlib::add_it, 0x724 rlib::index_it, 0x750 _rlib_entry.
    assert attribution.language_of(0x704) == RUST
    assert attribution.language_of(0x724) == RUST
    assert attribution.language_of(0x750) == UNKNOWN
    assert checked["languages"]["functions"][RUST] >= 8
    rust = checked["language_checks"]["rust"]
    assert rust["overflow_checks"] is True
    assert rust["bounds_checks"] is True
    unchecked = parse(str(DATA / "librlib-unchecked.dylib"), disassemble=True)
    rust = unchecked["language_checks"]["rust"]
    assert rust["overflow_checks"] is False
    assert rust["bounds_checks"] is True


def test_zig_release_build_is_zig_from_the_producer():
    """The LLVM backend writes DW_LANG_C99 for Zig code; the producer says zig."""
    metadata = parse(str(DATA / "zlangs-x86_64-linux-musl.elf"), debug_info=True)
    assert metadata["languages"]["functions"] == {ZIG: 2}
    assert metadata["compile_units"][0]["language"] == "DW_LANG_C99"


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (0x27, ZIG),
        (0x2A, CPP),
        (0x2B, CPP),
        (0x3A, CPP),
        (0x2C, C),
        (0x3E, C),
        (0x1C, RUST),
        (0x9000, RUST),
        (0x1E, SWIFT),
        (0x16, GO),
        (0x33, MOJO),
        (0x45, NIM),
        (0x31, None),
        (0x8001, None),
    ],
)
def test_dwarf_language_codes(code, expected):
    debug = SimpleNamespace(
        compile_units=[SimpleNamespace(language=None, language_code=code, producer=None)],
        functions=[SimpleNamespace(low=0x1000, high=0x1010, compile_unit_index=0, name="f")],
    )
    result = _dwarf_language_lookup(debug)(0x1004)
    assert (result[0] if result else None) == expected


def test_dwarf_lookup_finds_an_enclosing_range_past_many_small_ones():
    """A long range that starts first still covers addresses after many
    short ranges, and an address no range covers answers None."""
    units = [
        SimpleNamespace(language=None, language_code=0x1C, producer=None),
        SimpleNamespace(language=None, language_code=0x0C, producer=None),
    ]
    functions = [SimpleNamespace(low=0x1000, high=0x100000, compile_unit_index=0, name="outer")]
    functions += [
        SimpleNamespace(low=0x2000 + 0x10 * i, high=0x2008 + 0x10 * i, compile_unit_index=1, name=f"c{i}")
        for i in range(2000)
    ]
    lookup = _dwarf_language_lookup(SimpleNamespace(compile_units=units, functions=functions))
    assert lookup(0x2004) == (C, "DW_AT_language None", "c0")
    assert lookup(0x200C) == (RUST, "DW_AT_language None", "outer")
    assert lookup(0x80000) == (RUST, "DW_AT_language None", "outer")
    assert lookup(0x200000) is None


def test_go_race_setting_is_read_from_build_info():
    """``go version -m`` on a go1.27.5 ``go build -race`` binary prints
    ``build -race=true``; the build info reader keeps ``race: "true"``."""
    deps: dict = {}
    formulation: dict = {}
    _parse_go_modinfo(
        "path\tgorace\nmod\tgorace\t(devel)\t\nbuild\t-buildmode=exe\n"
        "build\t-compiler=gc\nbuild\t-race=true\nbuild\tCGO_ENABLED=1\n",
        deps,
        formulation,
    )
    facts = go_check_facts({"go_formulation": formulation})
    assert facts["race"]["build_setting"] is True
    assert facts["msan"]["build_setting"] is False
    assert facts["cgo_enabled"] == "1"


def test_stripped_macho_crossings_skip_branches_inside_the_caller():
    """``notok`` in the Go runtime ends in ``b .`` (llvm-objdump: 0x100076fc8
    branches to itself), which the listing names as an import; a branch
    inside the caller is not a call. The runtime's libc trampolines stay
    crossings, and the stripped build keeps no cgo wrapper name to match."""
    metadata = parse(str(DATA / "go-cgo" / "go-cgo-darwin-arm64-stripped"), disassemble=True)
    crossings = metadata["cross_language_calls"]
    assert not [entry for entry in crossings if entry["caller"] == "notok"]
    assert {
        "caller": "runtime.write_trampoline",
        "callee": "_write",
    }.items() <= next(
        entry for entry in crossings if entry["caller"] == "runtime.write_trampoline"
    ).items()
    assert "0x100076fc8" not in {entry["address"] for entry in crossings}
    # runtime.osinit_hack_trampoline really calls xpc_date_create_from_current
    # (llvm-objdump: bl at 0x100077854 to its stub).
    assert any(
        entry["address"] == "0x100077854" and entry["callee"] == "_xpc_date_create_from_current"
        for entry in crossings
    )
    for entry in crossings:
        assert entry["caller_language"] == GO
        assert entry["callee_language"] in (C, CPP)


def test_allocator_names_inside_other_names_are_not_allocators():
    metadata = parse(str(ALLOCATORS / "decoys.so"))
    assert bundled_allocator_facts(metadata) == []
    assert "bundled_allocators" not in metadata
