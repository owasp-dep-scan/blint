"""Tests for the DWARF reader in blint/lib/debuginfo.

The small, fast checks run in the default suite on every platform: one
build per format, the stripped and missing-dSYM cases, the malformed and
mutated-section cases, and the separate-debug-file lookups. Expectations
that address the DWARF were read by hand off llvm-dwarfdump for the
fixture they use; the truth files under tests/data/memory-safety are the
reference llvm-dwarfdump itself produced.

The full row-and-label comparison against every subset build lives in the
corpus-gated module (tests/test_debuginfo_corpus.py), which runs with
BLINT_MEMSAFE_CORPUS_TESTS=1 pytest -m memsafe_corpus.
"""

import shutil
import struct
import subprocess
import zlib
from pathlib import Path

import pytest

from blint.lib.debuginfo import Budgets, read_debug_info
from blint.lib.debuginfo import sections as di_sections
from blint.lib.debuginfo.model import DebugInfo, FrameLocation, LineRow

TESTS = Path(__file__).resolve().parent
DATA = TESTS / "data" / "memory-safety"

ELF_O0 = DATA / "bin/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so"
ELF_O2 = DATA / "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
ELF_CPP = DATA / "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin08_cpp_families.so"
ELF_INLINED = DATA / "bin/zig/linux-x86_64-gnu/plain-O2/c__cwe415_scope_cleanup.so"
ELF_STRIPPED = DATA / "stripped/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so"
PE_O2 = DATA / "bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll"
WASM_O0 = DATA / "bin/zig/wasm32-wasi/plain-O0/binary__bin01_libc_call_sizes.wasm"
MACHO_O0 = DATA / "bin/apple/macos-arm64/plain-O0/binary__bin01_libc_call_sizes.dylib"
MACHO_STRIPPED = DATA / "stripped/apple/macos-arm64/plain-O0/binary__bin01_libc_call_sizes.dylib"
LLVM_OBJCOPY = "/opt/homebrew/opt/llvm/bin/llvm-objcopy"


def test_elf_compressed_reads_lines_functions_variables():
    info = read_debug_info(str(ELF_O0))
    assert info.status == "ok"
    assert info.format == "elf"
    # The ELF debug sections are zlib-compressed (SHF_COMPRESSED), so this
    # proves the decompression path as well.
    assert len(info.line_rows) == 163
    assert len(info.functions) == 21
    assert len(info.variables) == 46
    unit = info.compile_units[0]
    assert unit.producer == "Homebrew clang version 22.1.8"
    assert unit.language == "DW_LANG_C11"
    assert unit.language_code == 0x1D
    assert unit.dwarf_version == 4
    # llvm-dwarfdump --debug-line: 0x1eec is line 24 of the fixture, and the
    # subprogram at 0x1ee0 is bad_memcpy_large_const.
    position = info.address_to_line(0x1EEC)
    assert position is not None
    assert position.line == 24
    assert position.column == 5
    assert position.file.endswith("bin01_libc_call_sizes.c")
    func = info.function_at(0x1EEC)
    assert func is not None and func.name == "bad_memcpy_large_const"
    assert (func.low, func.high) == (0x1EE0, 0x1F0D)


def test_variable_extent_and_frame_location_match_the_source():
    info = read_debug_info(str(ELF_O0))
    # The fixture declares `char buf[16]` at line 23 (DW_AT_decl_line,
    # hand-checked against llvm-dwarfdump); at -O0 clang keeps it in the
    # frame at fbreg -32.
    bufs = [
        v
        for v in info.variables
        if v.name == "buf" and v.function == "bad_memcpy_large_const"
    ]
    assert len(bufs) == 1
    buf = bufs[0]
    assert buf.frame == FrameLocation(kind="fbreg", offset=-32, register=None, opcodes=["DW_OP_fbreg"])
    assert buf.type is not None
    assert buf.type.kind == "array"
    assert buf.type.array_count == 16
    assert buf.type.element_size == 1
    assert buf.type.byte_size == 16
    assert buf.decl_line == 23


def test_elf_o2_reads_inlined_calls():
    info = read_debug_info(str(ELF_INLINED))
    assert info.status == "ok"
    # clang -O2 inlines the cleanup helpers this fixture calls.
    assert len(info.inlined_calls) == 45
    assert all(c.call_file and c.call_file.endswith("cwe415_scope_cleanup.c") for c in info.inlined_calls)
    assert all(c.call_line for c in info.inlined_calls)
    assert all(c.name or c.linkage_name for c in info.inlined_calls)


def test_cpp_elf_reads_every_compile_unit():
    info = read_debug_info(str(ELF_CPP))
    assert info.status == "ok"
    # The fixture plus the statically linked libc++ runtime.
    assert len(info.compile_units) == 18
    languages = {(u.language, u.language_code) for u in info.compile_units}
    assert ("DW_LANG_C_plus_plus_14", 0x21) in languages
    assert ("DW_LANG_C99", 0x0C) in languages


@pytest.mark.parametrize("path", [ELF_CPP, PE_O2, WASM_O0, MACHO_O0], ids=["elf", "pe", "wasm", "macho"])
def test_units_only_read_gives_the_same_compile_units(path):
    full = read_debug_info(str(path))
    units = read_debug_info(str(path), units_only=True)
    assert full.compile_units
    assert units.compile_units_as_dicts() == full.compile_units_as_dicts()
    assert not units.line_rows and not units.functions and not units.variables


def test_pe_dwarf_reads_with_long_section_names():
    info = read_debug_info(str(PE_O2))
    assert info.status == "ok"
    assert info.format == "pe"
    # .debug_info lives under a >8 character name in the COFF string table
    # ("/29" as lief reports it); reading it proves the resolution worked.
    assert len(info.line_rows) == 110
    assert len(info.functions) == 21
    assert info.compile_units[0].dwarf_version == 4
    # The CodeView record names the PDB the linker wrote beside the DLL.
    assert info.codeview is not None
    assert info.codeview["signature"] == "RSDS"
    assert info.codeview["pdb_path"] == "binary__bin01_libc_call_sizes.pdb"
    assert info.codeview["age"] == 1
    assert info.codeview["guid"]


def test_wasm_reads_custom_sections():
    info = read_debug_info(str(WASM_O0))
    assert info.status == "ok"
    assert info.format == "wasm"
    assert len(info.line_rows) == 193
    assert len(info.functions) == 21
    # wasm addresses are offsets into the code section, as DWARF records them.
    assert info.line_rows[0].address == 5
    assert info.compile_units[0].dwarf_version == 4


def test_macho_reads_through_dsym_bundle():
    info = read_debug_info(str(MACHO_O0))
    assert info.status == "ok"
    assert info.format == "macho"
    # The dylib itself carries no __DWARF segment; the reader followed the
    # .dSYM bundle beside it.
    assert info.source_file is not None and info.source_file.endswith(".dSYM/Contents/Resources/DWARF/binary__bin01_libc_call_sizes.dylib")
    assert len(info.line_rows) == 125
    assert info.compile_units[0].dwarf_version == 5
    assert info.compile_units[0].producer == "Apple clang version 21.0.0 (clang-2100.4.1.1)"


def test_macho_without_dsym_is_empty(tmp_path):
    copied = tmp_path / MACHO_O0.name
    shutil.copy2(MACHO_O0, copied)
    info = read_debug_info(str(copied))
    assert info.status == "no_debug_info"
    assert not info.line_rows
    assert not info.errors
    assert info.address_to_line(0xDB0) is None
    assert info.function_at(0xDB0) is None


def test_macho_with_mismatched_dsym_is_ignored(tmp_path):
    """A dSYM from another build must not answer for this binary."""
    other = DATA / "bin/apple/macos-arm64/plain-O0/binary__bin02_format_strings.dylib"
    copied = tmp_path / MACHO_O0.name
    shutil.copy2(MACHO_O0, copied)
    wrong_dsym = tmp_path / (MACHO_O0.name + ".dSYM")
    shutil.copytree(other.with_name(other.name + ".dSYM"), wrong_dsym)
    info = read_debug_info(str(copied))
    assert info.status == "no_debug_info"
    assert not info.line_rows
    assert not info.errors


def test_stripped_binaries_are_empty_and_quiet():
    for path in (ELF_STRIPPED, MACHO_STRIPPED):
        info = read_debug_info(str(path))
        assert info.status == "no_debug_info"
        assert not info.line_rows
        assert not info.compile_units
        assert not info.errors
        assert info.address_to_line(0x1EEC) is None


def test_zdebug_legacy_sections():
    """The legacy zlib-gnu layout: a .zdebug_* name, then "ZLIB", the
    uncompressed size (big endian) and the zlib stream. llvm-objcopy no
    longer writes this format, so the bytes are made here; the read goes
    through the same section-dict path a real file takes."""

    from blint.lib.debuginfo.reader import Budgets, read_dwarf_sections

    extracted = di_sections.extract_elf(str(ELF_O0))
    legacy = {}
    for name, data in extracted.sections.items():
        compressed = zlib.compress(data)
        legacy[".zdebug_" + name[len(".debug_"):]] = b"ZLIB" + struct.pack(">Q", len(data)) + compressed
    out = di_sections.ExtractedSections()
    out.format = "elf"
    for name, data in legacy.items():
        out.add(name, data)
    info = DebugInfo(path=str(ELF_O0))
    read_dwarf_sections(out, info, Budgets())
    info.finish()
    assert info.status == "ok"
    assert len(info.line_rows) == 163
    assert info.address_to_line(0x1EEC).line == 24


def test_gnu_debuglink_followed_in_binary_directory(tmp_path):
    if not Path(LLVM_OBJCOPY).is_file():
        pytest.skip("llvm-objcopy not available")
    debug_file = tmp_path / "full.so"
    shutil.copy2(ELF_O0, debug_file)
    stripped = tmp_path / "slim.so"
    shutil.copy2(ELF_O0, stripped)
    proc = subprocess.run(
        [LLVM_OBJCOPY, "--strip-debug", "--add-gnu-debuglink=" + str(debug_file), str(stripped)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    info = read_debug_info(str(stripped))
    assert info.status == "ok"
    assert info.source_file == str(debug_file)
    assert len(info.line_rows) == 163
    assert info.address_to_line(0x1EEC).line == 24


def test_gnu_debuglink_crc_mismatch_is_ignored(tmp_path):
    if not Path(LLVM_OBJCOPY).is_file():
        pytest.skip("llvm-objcopy not available")
    debug_file = tmp_path / "full.so"
    shutil.copy2(ELF_O0, debug_file)
    stripped = tmp_path / "slim.so"
    shutil.copy2(ELF_O0, stripped)
    proc = subprocess.run(
        [LLVM_OBJCOPY, "--strip-debug", "--add-gnu-debuglink=" + str(debug_file), str(stripped)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    # Corrupt the debug file: its CRC no longer matches the link.
    data = bytearray(debug_file.read_bytes())
    data[len(data) // 2] ^= 0xFF
    debug_file.write_bytes(bytes(data))
    info = read_debug_info(str(stripped))
    assert info.status == "no_debug_info"
    assert not info.line_rows


def test_build_id_path_followed_through_debug_dir(tmp_path):
    """The build-id layout <root>/.build-id/xx/rest.debug is searched in the
    directories the user passes, never outside them."""
    if not Path(LLVM_OBJCOPY).is_file():
        pytest.skip("llvm-objcopy not available")
    # The zig .so carries no build id, so a minimal GNU build-id note is
    # added to a copy first (namesz 4, "GNU", type 3, an 8-byte id).
    build_id = "d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5"
    note = struct.pack("<III", 4, 16, 3) + b"GNU\x00" + bytes.fromhex(build_id)
    note_section = tmp_path / "note.bin"
    note_section.write_bytes(note)
    binary = tmp_path / "withid.so"
    shutil.copy2(ELF_O0, binary)
    proc = subprocess.run(
        [LLVM_OBJCOPY, "--add-section", f".note.gnu.build-id={note_section}", str(binary)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    # The debug file lands under the user's debug directory, laid out by
    # build id; nothing else points at it.
    debug_file = tmp_path / "debugroot" / ".build-id" / build_id[:2] / f"{build_id[2:]}.debug"
    debug_file.parent.mkdir(parents=True)
    shutil.copy2(ELF_O0, debug_file)
    stripped = tmp_path / "slim.so"
    shutil.copy2(binary, stripped)
    proc = subprocess.run([LLVM_OBJCOPY, "--strip-debug", str(stripped)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    info = read_debug_info(str(stripped), debug_dirs=[str(tmp_path / "debugroot")])
    assert info.status == "ok"
    assert info.source_file == str(debug_file)
    assert info.address_to_line(0x1EEC).line == 24
    assert info.build_id == build_id


def test_debug_dirs_are_never_escaped():
    """A debuglink name with separators is unusable, so nothing outside the
    allowed directories is ever opened."""
    from blint.lib.debuginfo import debug_files

    assert debug_files._plain_filename("../escape.so") is None
    assert debug_files._plain_filename("sub/dir/escape.so") is None
    assert debug_files._plain_filename("C:\\temp\\escape.so") is None
    assert debug_files._plain_filename("legit.so") == "legit.so"


def test_budgets_stop_the_read_and_keep_the_result():
    info = read_debug_info(str(ELF_CPP), budgets=Budgets(max_compile_units=2, max_dies=0, max_line_rows=0))
    assert info.status == "ok"
    assert len(info.compile_units) == 2
    assert info.budgets_exceeded == [{"budget": "compile_units", "limit": 2}]
    info = read_debug_info(str(ELF_CPP), budgets=Budgets(max_compile_units=0, max_dies=0, max_line_rows=10))
    assert len(info.line_rows) == 10
    assert info.budgets_exceeded == [{"budget": "line_rows", "limit": 10}]
    info = read_debug_info(str(ELF_CPP), budgets=Budgets(max_compile_units=0, max_dies=50, max_line_rows=0))
    assert info.budgets_exceeded == [{"budget": "dies", "limit": 50}]


def test_budgets_from_env(monkeypatch):
    monkeypatch.setenv("BLINT_MAX_DEBUG_COMPILE_UNITS", "7")
    monkeypatch.setenv("BLINT_MAX_DEBUG_LINE_ROWS", "not-a-number")
    budgets = Budgets.from_env()
    assert budgets.max_compile_units == 7
    assert budgets.max_line_rows == 2_000_000
    monkeypatch.setenv("BLINT_MAX_DEBUG_COMPILE_UNITS", "0")
    assert Budgets.from_env().max_compile_units == 0


def _corrupted_read(path: Path, mutate) -> DebugInfo:
    """Read a binary whose debug sections were damaged by mutate()."""
    extracted = di_sections.extract_elf(str(path))
    assert ".debug_info" in extracted.sections
    mutate(extracted.sections)
    from blint.lib.debuginfo.reader import Budgets, read_dwarf_sections

    info = DebugInfo(path=str(path))
    read_dwarf_sections(extracted, info, Budgets())
    return info


def test_truncated_debug_info_is_recorded_and_read():
    def truncate(sections):
        sections[".debug_info"] = sections[".debug_info"][:20]

    info = _corrupted_read(ELF_O0, truncate)
    # Whatever pyelftools could parse before hitting the truncation stays;
    # the damage is recorded, never raised.
    assert info.status == "ok"
    assert any(e["section"] == ".debug_info" for e in info.errors)


def test_flipped_debug_bytes_still_finish(tmp_path):
    """Fuzz-style: flipping bytes in the debug sections of a real build must
    never make the reader raise or stop blint's other analysis."""
    for offset_mark, xor in ((80, 0xFF), (400, 0x01), (900, 0x80)):
        def flip(sections, _offset=offset_mark, _xor=xor):
            for name, data in sections.items():
                if len(data) > _offset:
                    mutated = bytearray(data)
                    mutated[_offset] ^= _xor
                    sections[name] = bytes(mutated)

        info = _corrupted_read(ELF_O0, flip)
        assert info.status in ("ok", "no_debug_info")
        assert isinstance(info.line_rows, list)


def test_malformed_line_section_is_recorded():
    def mangle_line(sections):
        sections[".debug_line"] = b"\x00\x01\x02\x03garbage" * 4

    info = _corrupted_read(ELF_O0, mangle_line)
    assert info.status == "ok"  # .debug_info still parsed
    assert any(e["section"] == ".debug_line" for e in info.errors)


def test_mutated_wasm_still_finishes(tmp_path):
    copied = tmp_path / WASM_O0.name
    shutil.copy2(WASM_O0, copied)
    data = bytearray(copied.read_bytes())
    data[len(data) // 3] ^= 0xFF
    data[len(data) // 2] ^= 0x55
    copied.write_bytes(bytes(data))
    info = read_debug_info(str(copied))
    assert info.status in ("ok", "no_debug_info")
    assert isinstance(info.line_rows, list)
    # And blint's own parse finishes on the same damaged module.
    from blint.lib.binary import parse

    metadata = parse(str(copied), debug_info=True)
    assert "file_path" in metadata


def test_mutated_macho_still_finishes(tmp_path):
    copied = tmp_path / MACHO_O0.name
    shutil.copy2(MACHO_O0, copied)
    data = bytearray(copied.read_bytes())
    data[len(data) // 4] ^= 0xFF
    copied.write_bytes(bytes(data))
    info = read_debug_info(str(copied))
    assert info.status in ("ok", "no_debug_info", "error")
    assert isinstance(info.line_rows, list)


def test_mutated_pe_still_finishes(tmp_path):
    copied = tmp_path / PE_O2.name
    shutil.copy2(PE_O2, copied)
    data = bytearray(copied.read_bytes())
    data[len(data) - 2000] ^= 0xFF
    copied.write_bytes(bytes(data))
    info = read_debug_info(str(copied))
    assert info.status in ("ok", "no_debug_info", "error")
    assert isinstance(info.line_rows, list)
    from blint.lib.binary import parse

    metadata = parse(str(copied), debug_info=True)
    assert "file_path" in metadata


def test_line_row_model_directly():
    """The lookup rules, on a synthetic table: statement rows beat boundary
    rows at one address, a sequence ends at its end_sequence row."""
    info = DebugInfo(path="synthetic")
    info.line_rows = [
        LineRow(address=0x100, file="a.c", line=10, column=0, is_stmt=True, end_sequence=False),
        LineRow(address=0x104, file="a.c", line=11, column=0, is_stmt=True, end_sequence=False),
        LineRow(address=0x108, file="a.c", line=12, column=0, is_stmt=True, end_sequence=False),
        LineRow(address=0x108, file="a.c", line=0, column=0, is_stmt=False, end_sequence=True),
    ]
    info.finish()
    assert info.address_to_line(0x100).line == 10
    assert info.address_to_line(0x106).line == 11
    # 0x108 carries the row that ends the sequence: llvm-dwarfdump prints
    # that row, and llvm-symbolizer answers it. Past it nothing does.
    assert info.address_to_line(0x108).line == 12
    assert info.address_to_line(0x109) is None
    assert info.address_to_line(0x200) is None


def test_format_detection():
    assert di_sections.detect_format(str(ELF_O0)) == "elf"
    assert di_sections.detect_format(str(PE_O2)) == "pe"
    assert di_sections.detect_format(str(WASM_O0)) == "wasm"
    assert di_sections.detect_format(str(MACHO_O0)) == "macho"
    assert di_sections.detect_format("/nonexistent/file") == "unknown"


def test_zstd_section_reported_not_decoded(monkeypatch):
    data = b"\x00" * 64
    name, decoded, error = di_sections.decompress_section(".debug_info", data, compressed=True, elf64=True)
    monkeypatch.setattr(di_sections, "zstandard", None)
    header = struct.pack("<I", 2) + b"\x00" * 4 + struct.pack("<Q", len(data)) + struct.pack("<Q", 1) + data
    name, decoded, error = di_sections.decompress_section(".debug_info", header, compressed=True, elf64=True)
    assert decoded == b""
    assert error is not None
    assert "zstd" in error["error"]


def test_parse_metadata_key_is_opt_in():
    """parse() gains exactly one key with --debug-info and none without."""
    from blint.lib.binary import parse

    binary = str(ELF_CPP)
    base = parse(binary)
    assert "compile_units" not in base
    with_info = parse(binary, debug_info=True)
    assert set(with_info) - set(base) == {"compile_units"}
    units = with_info["compile_units"]
    assert len(units) == 18
    assert units[0]["name"].endswith("bin08_cpp_families.cpp")
    assert units[0]["language"] == "DW_LANG_C_plus_plus_14"
    assert units[0]["language_code"] == 0x21
    assert units[0]["dwarf_version"] == 4
    # A binary without debug information still gets the key when asked,
    # holding an empty list.
    stripped = parse(str(ELF_STRIPPED), debug_info=True)
    assert stripped["compile_units"] == []


def test_parse_wasm_metadata_key_is_opt_in():
    from blint.lib.binary import parse

    base = parse(str(WASM_O0))
    assert "compile_units" not in base
    with_info = parse(str(WASM_O0), debug_info=True)
    assert set(with_info) - set(base) == {"compile_units"}
    assert with_info["compile_units"][0]["language"] == "DW_LANG_C11"
