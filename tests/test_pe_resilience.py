"""One malformed record in a PE must not discard the rest of its metadata."""

import struct
from pathlib import Path

import lief
import pytest

from blint.lib import binary_pe
from blint.lib.binary import _build_analysis_coverage, parse

DATA = Path(__file__).parent / "data"
MINGW = DATA / "pe" / "mingw-gcc" / "gcc-canary-static.exe"
EXPORTING_DLL = DATA / "memory-safety" / "pe-carriers" / "win32_families.dll"
COFF_SYMBOL_SIZE = 18


@pytest.fixture(scope="module")
def baseline():
    return parse(str(MINGW))


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(bytes(data))
    return str(path)


def _with_non_utf8_symbol(data):
    """Overwrite the first byte of the first short external symbol name."""
    parsed = lief.PE.parse(str(MINGW))
    index = 0
    while index < parsed.header.numberof_symbols:
        offset = parsed.header.pointerto_symbol_table + COFF_SYMBOL_SIZE * index
        section_number = struct.unpack_from("<h", data, offset + 12)[0]
        storage_class, aux_count = data[offset + 16], data[offset + 17]
        if data[offset : offset + 4] != b"\0\0\0\0" and section_number > 0 and storage_class == 2:
            data[offset] = 0xFF
            return data
        index += 1 + aux_count
    raise AssertionError("no short external symbol in the fixture")


def _with_non_utf8_section_name(data):
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    optional_header_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    data[pe_offset + 24 + optional_header_size] = 0xFF
    return data


def _with_unreadable_unwind_info(data):
    """Point the second RUNTIME_FUNCTION's UNWIND_INFO outside the image."""
    pdata = lief.PE.parse(str(MINGW)).get_section(".pdata")
    struct.pack_into("<I", data, pdata.pointerto_raw_data + 12 + 8, 0x7FFFFF00)
    return data


def _assert_rest_survives(metadata, baseline):
    assert metadata["imports"] == baseline["imports"]
    assert len(metadata["functions"]) == len(baseline["functions"])
    assert len(metadata["exceptions"]) == len(baseline["exceptions"])
    assert metadata["strings"]
    assert "layout" in metadata


def test_well_formed_pe_reports_no_unreadable_tables(baseline):
    assert "pe_unreadable_tables" not in baseline
    assert not [d for d in baseline["analysis_coverage"]["degradations"] if d.startswith("pe_")]


def test_non_utf8_symbol_name_is_decoded(tmp_path, baseline):
    data = _with_non_utf8_symbol(bytearray(MINGW.read_bytes()))
    metadata = parse(_write(tmp_path, "symbol.exe", data))

    _assert_rest_survives(metadata, baseline)
    assert len(metadata["symtab_symbols"]) == len(baseline["symtab_symbols"])
    assert any("\ufffd" in s["name"] for s in metadata["symtab_symbols"])
    assert "pe_unreadable_tables" not in metadata


def test_non_utf8_section_name_is_decoded(tmp_path, baseline):
    data = _with_non_utf8_section_name(bytearray(MINGW.read_bytes()))
    metadata = parse(_write(tmp_path, "section.exe", data))

    _assert_rest_survives(metadata, baseline)
    assert metadata["sections"][0]["name"] == "\ufffdtext"
    assert "\ufffdtext" in [s["name"] for s in metadata["entropy"]["sections"]]
    assert "\ufffdtext" in metadata["entropy"]["packing"]["executable_section_entropy"]
    assert "pe_unreadable_tables" not in metadata


def test_non_utf8_export_name_is_decoded(tmp_path):
    data = EXPORTING_DLL.read_bytes()
    assert b"bad_heap_to_local\0" in data
    data = data.replace(b"bad_heap_to_local\0", b"\xffad_heap_to_local\0")
    metadata = parse(_write(tmp_path, "export.dll", data))

    assert "\ufffdad_heap_to_local" in [e["name"] for e in metadata["exports"]]
    assert "\ufffdad_heap_to_local" in [e["name"] for e in metadata["exported_functions"]]
    assert metadata["exceptions"]
    assert "pe_unreadable_tables" not in metadata


def test_exception_entry_without_unwind_info_keeps_its_range(tmp_path, baseline):
    data = _with_unreadable_unwind_info(bytearray(MINGW.read_bytes()))
    metadata = parse(_write(tmp_path, "unwind.exe", data))

    _assert_rest_survives(metadata, baseline)
    broken, intact = metadata["exceptions"][1], baseline["exceptions"][1]
    assert broken["rva_start"] == intact["rva_start"]
    assert broken["rva_end"] == intact["rva_end"]
    assert "version" not in broken and "opcodes" not in broken
    assert metadata["exceptions"][0] == baseline["exceptions"][0]
    assert metadata["pe_unreadable_tables"] == ["exceptions"]
    assert "pe_exceptions_unreadable" in metadata["analysis_coverage"]["degradations"]


class _RuntimeFunction:
    """A stand-in for ``lief.PE.RuntimeFunctionX64``."""

    def __init__(self, unwind_info):
        self.arch = type("Arch", (), {"name": "X86_64"})()
        self.rva_start, self.rva_end, self.size = 0x1000, 0x1020, 0x20
        self.offset, self.unwind_rva = 0, 0x3000
        self.unwind_info = unwind_info


def test_chained_entry_without_unwind_info(monkeypatch):
    head = type(
        "Unwind",
        (),
        {
            "version": 1,
            "flags": 4,
            "sizeof_prologue": 0,
            "count_opcodes": 0,
            "frame_reg_offset": 0,
            "handler": 0,
            "opcodes": [],
            "chained": _RuntimeFunction(None),
        },
    )()
    monkeypatch.setattr(binary_pe.lief.PE, "RuntimeFunctionX64", _RuntimeFunction)

    entries = binary_pe.parse_pe_exceptions([_RuntimeFunction(head)])

    assert entries[0]["version"] == 1
    assert entries[0]["chained"]["rva_start"] == "0x1000"
    assert "version" not in entries[0]["chained"]
    assert binary_pe._lacks_unwind_info(entries)


def _fail(*_args, **_kwargs):
    raise TypeError("malformed table")


@pytest.mark.parametrize(
    ("reader", "stage", "key", "empty"),
    [
        ("parse_pe_symbols", "symbols", "symtab_symbols", None),
        ("pe_imports_parse", "imports", "imports", []),
        ("parse_pe_exceptions", "exceptions", "exceptions", []),
        ("process_pe_resources", "resources", "resources", None),
        ("parse_pe_code_signature", "code_signature", "code_signature", {}),
        ("_parse_pe_tls", "tls", "tls_callbacks", None),
    ],
)
def test_stage_failure_leaves_later_stages(monkeypatch, baseline, reader, stage, key, empty):
    monkeypatch.setattr(binary_pe, reader, _fail)

    metadata = parse(str(MINGW))

    if empty is not None:
        assert metadata[key] == empty
    assert metadata["pe_unreadable_tables"] == [stage]
    assert f"pe_{stage}_unreadable" in metadata["analysis_coverage"]["degradations"]
    assert len(metadata["functions"]) == len(baseline["functions"])
    assert "layout" in metadata


def test_export_failure_is_named_once(monkeypatch):
    monkeypatch.setattr(binary_pe, "parse_pe_exports", _fail)

    metadata = parse(str(EXPORTING_DLL))

    assert metadata["exports"] == []
    assert metadata["exceptions"]
    assert metadata["exports_read_status"] == "failed"
    assert metadata["pe_unreadable_tables"] == ["exports"]
    degradations = metadata["analysis_coverage"]["degradations"]
    assert "export_table_unreadable" in degradations
    assert "pe_exports_unreadable" not in degradations


@pytest.mark.parametrize(
    ("ranges", "disassembled", "expected"),
    [
        ([{"start": "0x1000"}], {"0x2000::f": {}}, True),
        ([{"start": "0x1000"}], {}, False),
        ([], {"0x2000::f": {}}, False),
    ],
)
def test_high_entropy_code_degradation(ranges, disassembled, expected):
    metadata = {
        "entropy": {"packing": {"high_entropy_code_ranges": ranges}},
        "disassembled_functions": disassembled,
    }

    coverage = _build_analysis_coverage(metadata, False)

    assert ("high_entropy_code_not_reviewed" in coverage["degradations"]) is expected
