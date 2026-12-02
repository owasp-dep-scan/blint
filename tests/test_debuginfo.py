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
# llvm-objcopy from PATH (LLVM on Windows, llvm-18 on Debian and Ubuntu),
# else the Homebrew copy.
LLVM_OBJCOPY = (
    shutil.which("llvm-objcopy")
    or shutil.which("llvm-objcopy-18")
    or "/opt/homebrew/opt/llvm/bin/llvm-objcopy"
)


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
    assert info.source_file is not None
    assert Path(info.source_file).parts[-5:] == (
        "binary__bin01_libc_call_sizes.dylib.dSYM",
        "Contents",
        "Resources",
        "DWARF",
        "binary__bin01_libc_call_sizes.dylib",
    )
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
        [
            LLVM_OBJCOPY,
            "--add-section",
            f".note.gnu.build-id={note_section}",
            "--set-section-alignment",
            ".note.gnu.build-id=4",
            str(binary),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    # The debug file lands under the user's debug directory, laid out by
    # build id; nothing else points at it.
    debug_file = tmp_path / "debugroot" / ".build-id" / build_id[:2] / f"{build_id[2:]}.debug"
    debug_file.parent.mkdir(parents=True)
    stripped = tmp_path / "slim.so"
    shutil.copy2(binary, stripped)
    proc = subprocess.run([LLVM_OBJCOPY, "--strip-debug", str(stripped)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    # A file filed under the id that carries another build (here none) is
    # refused: its lines would describe different code.
    shutil.copy2(ELF_O0, debug_file)
    refused = read_debug_info(str(stripped), debug_dirs=[str(tmp_path / "debugroot")])
    assert refused.status == "no_debug_info"
    shutil.copy2(binary, debug_file)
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


def _chdr64(size: int) -> bytes:
    """An Elf64_Chdr for a zlib section: type, reserved, size, alignment."""
    return struct.pack("<IIQQ", 1, 0, size, 1)


def test_compressed_sections_stop_at_their_declared_size():
    """A stream that inflates past the size its header states is refused
    instead of being decompressed into memory, in both ELF layouts."""
    payload = b"\0" * (1 << 20)
    bomb = zlib.compress(payload)
    name, data, error = di_sections.decompress_section(".debug_info", _chdr64(16) + bomb, compressed=True)
    assert data == b"" and "larger than its declared size" in error["error"]
    name, data, error = di_sections.decompress_section(".debug_info", _chdr64(len(payload)) + bomb, compressed=True)
    assert error is None and data == payload
    legacy = b"ZLIB" + struct.pack(">Q", 16) + bomb
    name, data, error = di_sections.decompress_section(".zdebug_info", legacy)
    assert data == b"" and "larger than its declared size" in error["error"]


def test_section_size_cap(monkeypatch):
    monkeypatch.setenv("BLINT_MAX_DEBUG_SECTION_BYTES", "1024")
    payload = b"\1" * 4096
    _name, data, error = di_sections.decompress_section(
        ".debug_info", _chdr64(len(payload)) + zlib.compress(payload), compressed=True
    )
    assert data == b"" and "section cap" in error["error"]


def test_missing_string_sections_are_recorded_not_raised():
    """pyelftools asserts when a DWARF 5 form needs .debug_str_offsets or
    .debug_line_str and the section is absent; the reader records it."""
    from blint.lib.debuginfo.reader import read_dwarf_sections

    dsym = MACHO_O0.with_name(MACHO_O0.name + ".dSYM") / "Contents" / "Resources" / "DWARF" / MACHO_O0.name
    extracted = di_sections.extract_macho_slice(di_sections.lief.MachO.parse(str(dsym)).at(0))
    assert ".debug_str_offsets" in extracted.sections
    for dropped in (".debug_str_offsets", ".debug_line_str"):
        extracted.sections.pop(dropped, None)
    for units_only in (False, True):
        info = DebugInfo(path=str(MACHO_O0))
        read_dwarf_sections(extracted, info, Budgets(), units_only)
        assert info.errors


class _Attr:
    def __init__(self, value, form):
        self.value = value
        self.form = form


class _Die:
    def __init__(self, **attributes):
        self.attributes = {f"DW_AT_{k}": v for k, v in attributes.items()}


def test_array_dimensions_need_constant_bounds():
    from blint.lib.debuginfo.reader import _subrange_count

    # A variable-length array: the count refers to the variable holding it.
    assert _subrange_count(_Die(count=_Attr(0x5E, "DW_FORM_ref4"))) is None
    assert _subrange_count(_Die(upper_bound=_Attr(0x5E, "DW_FORM_ref4"))) is None
    assert _subrange_count(_Die(upper_bound=_Attr(b"\x91\x70", "DW_FORM_exprloc"))) is None
    assert _subrange_count(_Die(count=_Attr(16, "DW_FORM_data1"))) == 16
    assert _subrange_count(_Die(upper_bound=_Attr(15, "DW_FORM_data1"))) == 16
    # Fortran-style arrays start at 1 when the lower bound is not stated.
    assert _subrange_count(_Die(upper_bound=_Attr(10, "DW_FORM_data1")), default_lower=1) == 10
    assert (
        _subrange_count(
            _Die(upper_bound=_Attr(10, "DW_FORM_data1"), lower_bound=_Attr(0, "DW_FORM_data1")), default_lower=1
        )
        == 11
    )


def test_high_pc_address_forms_name_the_end():
    from blint.lib.debuginfo.reader import _die_ranges

    for form in ("DW_FORM_addr", "DW_FORM_addrx", "DW_FORM_addrx1", "DW_FORM_addrx4"):
        die = _Die(low_pc=_Attr(0x1000, "DW_FORM_addr"), high_pc=_Attr(0x1040, form))
        assert _die_ranges(die, None)[0] == [(0x1000, 0x1040)]
    die = _Die(low_pc=_Attr(0x1000, "DW_FORM_addr"), high_pc=_Attr(0x40, "DW_FORM_data4"))
    assert _die_ranges(die, None)[0] == [(0x1000, 0x1040)]


def test_lookups_find_outer_ranges_past_many_inner_ones():
    """An outer inlined call or function stays found however many nested
    ranges start between it and the address."""
    from blint.lib.debuginfo.model import InlinedCall, Subprogram

    info = DebugInfo(path="synthetic")
    info.inlined_calls.append(InlinedCall("outer", None, 0x1000, 0x2000, "main.c", 165, 3, "main.c"))
    for i in range(200):
        low = 0x1010 + i * 8
        info.inlined_calls.append(InlinedCall(f"h{i}", None, low, low + 4, "helpers.h", 10, 1, "main.c"))
    info.functions.append(Subprogram("entry", None, 0x1000, 0x2000))
    for i in range(200):
        low = 0x1010 + i * 8
        info.functions.append(Subprogram(f"f{i}", None, low, low + 4))
    info.finish()
    address = 0x1010 + 199 * 8 + 6  # past the last helper, still inside outer
    assert info.address_to_line(address).line == 165
    assert info.function_at(address).name == "entry"
    assert info.function_at(0x1010 + 5 * 8 + 1).name == "f5"


def test_overlapping_sequences_answer_in_table_order():
    """Code a linker discarded keeps its line sequence at address 0; the
    sequence listed first answers, as before the lookup was indexed."""
    rows = [
        LineRow(0x0, "kept.c", 3, 1, True, False),
        LineRow(0x20, None, 0, 0, False, True),
        LineRow(0x0, "dropped.c", 9, 1, True, False),
        LineRow(0x10, None, 0, 0, False, True),
        LineRow(0x100, "later.c", 5, 1, True, False),
        LineRow(0x140, None, 0, 0, False, True),
    ]
    info = DebugInfo(path="synthetic", line_rows=rows).finish()
    assert info.address_to_line(0x8).file == "kept.c"
    assert info.address_to_line(0x18).file == "kept.c"
    assert info.address_to_line(0x120).file == "later.c"
    assert info.address_to_line(0x80) is None


def test_debuglink_names_with_drives_or_streams_are_refused():
    from blint.lib.debuginfo import debug_files

    assert debug_files._plain_filename("D:x.debug") is None
    assert debug_files._plain_filename("x.debug:stream") is None
    assert debug_files._plain_filename("x\0.debug") is None


def test_debuglink_found_at_the_mirrored_directory(tmp_path):
    """GDB's layout: <debug-dir>/<the binary's absolute directory>/<name>."""
    if not Path(LLVM_OBJCOPY).is_file():
        pytest.skip("llvm-objcopy not available")
    bindir = tmp_path / "usr" / "lib"
    bindir.mkdir(parents=True)
    staging = tmp_path / "staging"
    staging.mkdir()
    debug_source = staging / "libv.so.debug"
    shutil.copy2(ELF_O0, debug_source)
    stripped = bindir / "libv.so"
    shutil.copy2(ELF_O0, stripped)
    proc = subprocess.run(
        [LLVM_OBJCOPY, "--strip-debug", "--add-gnu-debuglink=" + str(debug_source), str(stripped)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    debug_root = tmp_path / "dbg"
    mirrored = debug_root / Path(*bindir.resolve().parts[1:])
    mirrored.mkdir(parents=True)
    debug_source.rename(mirrored / "libv.so.debug")
    info = read_debug_info(str(stripped), debug_dirs=[str(debug_root)])
    assert info.status == "ok"
    assert info.address_to_line(0x1EEC).line == 24


def test_debug_file_links_out_of_the_roots_are_not_followed(tmp_path):
    if not Path(LLVM_OBJCOPY).is_file():
        pytest.skip("llvm-objcopy not available")
    outside = tmp_path / "outside"
    outside.mkdir()
    real = outside / "full.so"
    shutil.copy2(ELF_O0, real)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stripped = bindir / "slim.so"
    shutil.copy2(ELF_O0, stripped)
    proc = subprocess.run(
        [LLVM_OBJCOPY, "--strip-debug", "--add-gnu-debuglink=" + str(real), str(stripped)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    try:
        (bindir / "full.so").symlink_to(real)
    except OSError:
        pytest.skip("symbolic links not available")
    assert read_debug_info(str(stripped)).status == "no_debug_info"
    assert read_debug_info(str(stripped), debug_dirs=[str(outside)]).status == "ok"


def test_relocatable_objects_are_recorded_not_misread(tmp_path):
    clang = shutil.which("clang")
    if not clang:
        pytest.skip("clang not available")
    source = tmp_path / "v.c"
    source.write_text("int f(int n) { int a[n]; a[0] = n; return a[0]; }\n", encoding="utf-8")
    obj = tmp_path / "v.o"
    proc = subprocess.run(
        [clang, "--target=x86_64-linux-gnu", "-g", "-c", str(source), "-o", str(obj)], capture_output=True, text=True
    )
    if proc.returncode != 0:
        pytest.skip("clang cannot target x86_64-linux-gnu here")
    info = read_debug_info(str(obj))
    assert info.status == "no_debug_info"
    assert not info.variables
    assert any("relocatable" in e["error"] for e in info.errors)


@pytest.mark.parametrize("name", ["a.debug", "ab.debug", "abc.debug", "full.so"])
def test_debuglink_crc_follows_the_padded_name(name):
    raw = name.encode() + b"\0"
    raw += b"\0" * (-len(raw) % 4)
    assert di_sections._parse_gnu_debuglink(raw + struct.pack("<I", 0x12345678)) == (name, 0x12345678)
