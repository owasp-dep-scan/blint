"""Swift imports on Mach-O are classified from their linkage names.

The Mach-O reader shows imports demangled, so a Swift stdlib import such
as ``$ss5ErrorP5_codeSivgTj`` reads as ``dispatch thunk of
Swift.Error._code.getter``, which no mangling rule recognises. Each
imported symbol entry now keeps its ``raw_name`` when demangling changed
it, and the crossing pass classifies the callee from that name.

Fixtures:

- ``tests/data/languages/swift/libswcross.dylib`` from ``swcross.swift``
  (``xcrun swiftc -O -emit-library -module-name swcross``, Swift 6.4.4,
  arm64). ``otool -tvV``: ``copyIt`` at 0x8b0 is ``b`` to the ``_memcpy``
  stub, ``lengthOf`` at 0x8b4 is ``b`` to the ``_strlen`` stub, and
  ``codeOf`` calls ``_swift_getErrorValue`` (0x8d0) and the stdlib
  dispatch thunk ``_$ss5ErrorP5_codeSivgTj`` (0x8dc).
- ``tests/data/memory-safety/review-p21/liberr.dylib`` from ``err.swift``:
  its Swift functions call only libswiftCore (``nm -u``).
"""

from pathlib import Path

from blint.lib.binary import parse

DATA = Path(__file__).parent / "data"
SWCROSS = DATA / "languages" / "swift" / "libswcross.dylib"
LIBERR = DATA / "memory-safety" / "review-p21" / "liberr.dylib"


def test_macho_imports_keep_the_linkage_name():
    metadata = parse(str(SWCROSS))
    raw = {
        entry.get("raw_name")
        for entry in metadata["symtab_symbols"]
        if entry.get("is_imported")
    }
    assert "_$ss5ErrorP5_codeSivgTj" in raw
    assert "_$ss5ErrorPsE5_codeSivg" in raw
    plain = next(e for e in metadata["symtab_symbols"] if e.get("short_name") == "_memcpy")
    assert "raw_name" not in plain


def test_swift_stdlib_and_runtime_calls_are_not_crossings():
    crossings = parse(str(SWCROSS), disassemble=True)["cross_language_calls"]
    assert sorted((entry["address"], entry["callee"], entry["callee_language"]) for entry in crossings) == [
        ("0x8b0", "_memcpy", "C"),
        ("0x8b4", "_strlen", "C"),
    ]


def test_swift_error_conformance_calls_into_libswiftcore_are_not_crossings():
    assert parse(str(LIBERR), disassemble=True).get("cross_language_calls", []) == []
