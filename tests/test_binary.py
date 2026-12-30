import hashlib
import os
import platform
import plistlib
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import lief
import pytest

import blint.lib.binary as binary_module
import blint.lib.binary_macho as macho_module
import blint.lib.binary_wasm as wasm_module
from blint.lib.binary import (
    _macho_address_to_virtual,
    _macho_content_segment_ranges,
    _macho_signature_blob,
    _normalize_macho_function_list,
    _parse_address,
    add_derived_attributes,
    build_disassembly_callgraph_metadata,
    build_wasm_callgraph,
    construct_llvm_target_tuple,
    demangle_symbolic_name,
    demangle_symbolic_names,
    is_shared_library,
    merge_macho_function_starts,
    merge_macho_objc_functions,
    parse,
    parse_go_buildinfo,
    parse_informative_strings,
    parse_macho_symbols,
)
from blint.lib.binary_common import (
    _parse_go_buildinfo_text,
    _parse_go_modinfo,
    _read_go_inline_blob,
    parse_go_toolchain_version,
)
from blint.lib.codesign_macho import parse_superblob
from blint.lib.sbom import process_go_dependencies
from blint.lib.tbd_index import SDK_ATTRIBUTIONS_KEY
from tests.test_codesign_macho import (
    CSMAGIC_BLOBWRAPPER,
    _code_directory,
    _der_entitlements,
    _entitlements_blob,
    _superblob,
)


class _FakeFunctionStart:
    def __init__(self, address):
        self.address = address


class _FakeFunctionStarts:
    def __init__(self, addresses):
        self.functions = [_FakeFunctionStart(a) for a in addresses]


class _FakeBinaryWithStarts:
    def __init__(self, addresses):
        self.function_starts = _FakeFunctionStarts(addresses)


def test_parse_address_handles_int_hex_and_invalid():
    assert _parse_address(0x4000) == 0x4000
    assert _parse_address("0x4000") == 0x4000
    assert _parse_address("16384") == 16384
    assert _parse_address("not-an-address") is None
    assert _parse_address(None) is None


def test_merge_function_starts_adds_unnamed_and_reuses_symbol_names():
    # __mh_execute_header is the only function lief recovered for a stripped
    # binary; function_starts has the real entry points.
    functions = [{"index": 0, "name": "__mh_execute_header", "address": "0x4000", "size": 0}]
    symtab = [{"short_name": "main", "address": "0x5000"}]
    parsed = _FakeBinaryWithStarts([0x4000, 0x5000, 0x6000])
    merged = merge_macho_function_starts(functions, symtab, parsed)
    by_addr = {f["address"]: f["name"] for f in merged}
    # The pre-existing entry is preserved, the symbol-named entry is labelled,
    # and the unknown entry is synthesised as sub_<address>.
    assert by_addr["0x4000"] == "__mh_execute_header"
    assert by_addr["0x5000"] == "main"
    assert by_addr["0x6000"] == "sub_6000"
    assert len(merged) == 3


class _FakeSegmentLayout:
    """A Mach-O segment stand-in exposing the range fields the classifier reads."""

    def __init__(self, name, va, vsz, fo, fsz):
        self.name = name
        self.virtual_address = va
        self.virtual_size = vsz
        self.file_offset = fo
        self.file_size = fsz


class _FakeBinaryWithSegments:
    """A Mach-O stand-in with segment ranges, imagebase and function starts."""

    def __init__(self, segments, imagebase, starts=None):
        self._segments = segments
        self.imagebase = imagebase
        self.function_starts = _FakeFunctionStarts(starts or [])

    @property
    def segments(self):
        return self._segments


def _x264_like_layout():
    """The segment layout shape of a PIE executable such as x264.

    __TEXT spans file [0, 0x20000) and virtual [0x100000000, 0x100020000);
    __PAGEZERO maps the whole low half virtually but carries no file bytes.
    """
    return [
        _FakeSegmentLayout("__PAGEZERO", 0, 0x100000000, 0, 0),
        _FakeSegmentLayout("__TEXT", 0x100000000, 0x20000, 0, 0x20000),
    ]


def test_macho_address_space_detection_from_segment_ranges():
    ranges = _macho_content_segment_ranges(
        _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000)
    )
    assert ranges is not None
    virtual, file = ranges
    # __PAGEZERO contributes no range at all: it has no file content.
    assert file == [(0, 0x20000)]
    assert virtual == [(0x100000000, 0x100020000)]

    ib = 0x100000000
    # A symtab-style address inside the virtual range is already absolute.
    assert _macho_address_to_virtual(0x10000DDD4, ranges, ib) == 0x10000DDD4
    # A function-starts offset inside the file range is file-relative and is
    # rebased by the imagebase.
    assert _macho_address_to_virtual(0xDDD4, ranges, ib) == 0x10000DDD4
    # Addresses in neither range are returned unchanged for the caller to
    # count, not guessed at.
    assert _macho_address_to_virtual(0x50000000, ranges, ib) == 0x50000000


def test_macho_address_space_detection_coinciding_ranges():
    # A dylib-style image (imagebase 0): virtual and file ranges coincide, so
    # an address in both is the same number in either space and stays put.
    layout = [_FakeSegmentLayout("__TEXT", 0, 0x20000, 0, 0x20000)]
    fake = _FakeBinaryWithSegments(layout, 0)
    ranges = _macho_content_segment_ranges(fake)
    assert _macho_address_to_virtual(0x1234, ranges, 0) == 0x1234


def test_macho_address_space_detection_ambiguous_overlap_is_left_alone():
    # Overlapping virtual/file ranges with a non-zero imagebase: the image
    # cannot say which space the address is in, so it must be returned
    # unchanged rather than rebased on a guess.
    layout = [
        _FakeSegmentLayout("__TEXT", 0x1000, 0x20000, 0, 0x20000),
    ]
    fake = _FakeBinaryWithSegments(layout, 0x1000)
    ranges = _macho_content_segment_ranges(fake)
    # 0x1800 is inside both the virtual range [0x1000, 0x21000) and the file
    # range [0, 0x20000).
    assert _macho_address_to_virtual(0x1800, ranges, 0x1000) == 0x1800


def test_macho_pagezero_does_not_swallow_relative_addresses():
    # The negative fixture for the classifier: a reader that counted
    # __PAGEZERO's virtual range (it covers the entire low half of the
    # address space) would classify every file-relative address as absolute
    # and never rebase anything.
    ranges = _macho_content_segment_ranges(
        _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000)
    )
    assert _macho_address_to_virtual(0xDDD4, ranges, 0x100000000) == 0x10000DDD4


def test_normalize_macho_function_list_rebases_and_renames_synthetic_names():
    ranges = _macho_content_segment_ranges(
        _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000)
    )
    functions = [
        {"index": 0, "name": "_main", "address": "0x100000a80", "size": 0, "flags": None},
        {"index": 1, "name": "sub_ddd4", "address": "0xddd4", "size": 76, "flags": None},
    ]
    normalized, stats = _normalize_macho_function_list(functions, ranges, 0x100000000)
    by_name = {f["name"]: f for f in normalized}
    # The relative entry is rebased, and its synthetic name — which encodes
    # the pre-rebase address — is renamed to stay consistent with it.
    assert by_name["sub_10000ddd4"]["address"] == "0x10000ddd4"
    assert by_name["sub_10000ddd4"]["size"] == 76
    assert stats["rebased"] == 1
    assert stats["ambiguous"] == 0
    assert stats["unresolved"] == 0
    # Indexes are re-assigned in list order.
    assert [f["index"] for f in normalized] == [0, 1]


def test_normalize_macho_function_list_merges_synthetic_duplicate_of_named():
    # The x264 bug in miniature: one function twice — named from the symtab
    # (absolute) and sub_* from function_starts (file-relative).
    ranges = _macho_content_segment_ranges(
        _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000)
    )
    functions = [
        {"index": 0, "name": "_x264_mdate", "address": "0x10000ddd4", "size": 0, "flags": None},
        {"index": 613, "name": "sub_ddd4", "address": "0xddd4", "size": 76, "flags": None},
    ]
    normalized, stats = _normalize_macho_function_list(functions, ranges, 0x100000000)
    assert len(normalized) == 1
    entry = normalized[0]
    assert entry["name"] == "_x264_mdate"
    assert entry["address"] == "0x10000ddd4"
    # The synthetic twin's exact size survives the merge.
    assert entry["size"] == 76
    assert stats["duplicates_merged"] == 1
    assert stats["names_recovered"] == 1


def test_normalize_macho_function_list_keeps_two_named_entries_at_one_address():
    # Two genuinely named entries at one address are aliases, not the
    # two-source duplicate: both are kept, as every earlier version did.
    ranges = _macho_content_segment_ranges(
        _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000)
    )
    functions = [
        {"index": 0, "name": "_real", "address": "0x10000ddd4", "size": 0, "flags": None},
        {"index": 1, "name": "_alias", "address": "0x10000ddd4", "size": 0, "flags": None},
    ]
    normalized, stats = _normalize_macho_function_list(functions, ranges, 0x100000000)
    assert sorted(f["name"] for f in normalized) == ["_alias", "_real"]
    assert stats["duplicates_merged"] == 0


def test_normalize_macho_function_list_merges_same_symbol_from_two_tables():
    # /usr/bin/swift in miniature: one symbol reaches an address from two
    # tables, so both copies carry the same name and only one carries the
    # size. Same name at one address is one function, not an alias pair.
    ranges = _macho_content_segment_ranges(
        _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000)
    )
    functions = [
        {"index": 0, "name": "_main", "address": "0x100000680", "size": 173, "flags": None},
        {"index": 1, "name": "_main", "address": "0x100000680", "size": 0, "flags": None},
    ]
    normalized, stats = _normalize_macho_function_list(functions, ranges, 0x100000000)
    assert len(normalized) == 1
    assert normalized[0]["size"] == 173
    assert stats["duplicates_merged"] == 1


def test_normalize_macho_function_list_nameless_entry_loses_to_symbol():
    # lief leaves some aggregate entries nameless. An absent name identifies
    # nothing, so it must rank with sub_<addr> rather than survive alongside
    # the real symbol at the same address.
    ranges = _macho_content_segment_ranges(
        _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000)
    )
    functions = [
        {"index": 0, "name": "", "address": "0x10000ddd4", "size": 0, "flags": None},
        {"index": 1, "name": "_x264_mdate", "address": "0x10000ddd4", "size": 76, "flags": None},
    ]
    normalized, stats = _normalize_macho_function_list(functions, ranges, 0x100000000)
    assert len(normalized) == 1
    assert normalized[0]["name"] == "_x264_mdate"
    assert stats["names_recovered"] == 1


def test_normalize_macho_function_list_counts_unplaceable_addresses():
    # Addresses the segment ranges cannot place (in both ranges with a
    # non-zero imagebase, or in neither) are left unchanged and counted.
    overlapping = [_FakeSegmentLayout("__TEXT", 0x1000, 0x20000, 0, 0x20000)]
    ranges = _macho_content_segment_ranges(_FakeBinaryWithSegments(overlapping, 0x1000))
    functions = [
        {"index": 0, "name": "sub_1800", "address": "0x1800", "size": 0, "flags": None},
        {"index": 1, "name": "_far", "address": "0x50000000", "size": 0, "flags": None},
    ]
    normalized, stats = _normalize_macho_function_list(functions, ranges, 0x1000)
    by_name = {f["name"]: f for f in normalized}
    assert by_name["sub_1800"]["address"] == "0x1800"
    assert by_name["_far"]["address"] == "0x50000000"
    assert stats["ambiguous"] == 1
    assert stats["unresolved"] == 1
    assert stats["rebased"] == 0


def test_merge_function_starts_rebases_starts_and_dedupes_across_spaces():
    # lief's aggregate holds the symtab entry (absolute); the load command
    # holds the same function as a file-relative offset. The merge must
    # rebase the start, recognise the duplicate and not append it.
    parsed = _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000, starts=[0xDDD4, 0x2000])
    functions = [
        {"index": 0, "name": "_x264_mdate", "address": "0x10000ddd4", "size": 0, "flags": None},
    ]
    symtab = [{"short_name": "_sym_at_2000", "address": "0x100002000"}]
    merged = merge_macho_function_starts(functions, symtab, parsed)
    by_addr = {f["address"]: f["name"] for f in merged}
    assert by_addr == {"0x10000ddd4": "_x264_mdate", "0x100002000": "_sym_at_2000"}
    # A start with no surviving symbol is synthesised with the virtual address.
    parsed = _FakeBinaryWithSegments(_x264_like_layout(), 0x100000000, starts=[0x3000])
    merged = merge_macho_function_starts([], [], parsed)
    assert [(f["name"], f["address"]) for f in merged] == [("sub_100003000", "0x100003000")]


def test_merge_function_starts_names_nameless_entries_from_symtab():
    # lief's aggregate can keep an entry's address but drop its symbol name;
    # the symtab still has the name and the merge adopts it (on an unstripped
    # dylib this is the difference between reading as symbolized and reading
    # as stripped).
    parsed = _FakeBinaryWithSegments(
        [_FakeSegmentLayout("__TEXT", 0, 0x20000, 0, 0x20000)], 0, starts=[0x1234]
    )
    functions = [
        {"index": 0, "name": None, "address": "0x1234", "size": 0, "flags": None},
        {"index": 1, "name": "sub_5678", "address": "0x5678", "size": 0, "flags": None},
    ]
    symtab = [
        {"short_name": "_real_name", "address": "0x1234"},
        {"short_name": "_second_name", "address": "0x5678"},
    ]
    merged = merge_macho_function_starts(functions, symtab, parsed)
    by_addr = {f["address"]: f["name"] for f in merged}
    assert by_addr["0x1234"] == "_real_name"
    # A synthetic sub_<addr> name is upgraded too, not only a missing one.
    assert by_addr["0x5678"] == "_second_name"


@pytest.mark.skipif(
    not (sys.platform == "darwin" and os.path.exists("/usr/bin/curl")),
    reason="needs a real macOS system binary",
)
def test_real_macho_functions_live_in_one_address_space():
    # /usr/bin/curl is a stripped universal binary; blint analyses slice 0
    # (x86_64, imagebase 0x100000000). Ground truth for the one surviving
    # symbol is the __TEXT vmaddr the load commands carry: llvm-nm and otool
    # both report __mh_execute_header exactly at the imagebase.
    metadata = parse("/usr/bin/curl")
    imagebase = metadata["imagebase"]
    addresses = [int(str(f["address"]), 16) for f in metadata["functions"]]
    assert addresses
    # One address space: nothing file-relative below the imagebase.
    assert all(addr >= imagebase for addr in addresses)
    # No function listed twice.
    assert len(addresses) == len(set(addresses))
    header_entry = [f for f in metadata["functions"] if f.get("name") == "__mh_execute_header"]
    assert header_entry and int(str(header_entry[0]["address"]), 16) == imagebase
    space = metadata["macho_function_address_space"]
    assert space["normalized_to"] == "virtual"
    assert space["imagebase"] == imagebase
    assert space["ambiguous_entries"] == 0
    assert space["unresolved_entries"] == 0


@pytest.mark.slow
@pytest.mark.skipif(
    not (sys.platform == "darwin" and os.path.exists("/usr/bin/curl")),
    reason="needs a real macOS system binary",
)
def test_real_macho_disassembly_keys_are_not_double_rebased():
    metadata = parse("/usr/bin/curl", disassemble=True)
    imagebase = metadata["imagebase"]
    keys = [int(k.split("::", 1)[0], 16) for k in metadata["disassembled_functions"]]
    assert keys
    assert all(imagebase <= addr < 2 * imagebase for addr in keys)


def test_merge_objc_functions_upgrades_synthesised_names():
    functions = [
        {"index": 0, "name": "sub_6000", "address": "0x6000", "size": 0},
    ]
    metadata = {
        "functions": functions,
        "objc_metadata": {
            "method_imps": [
                {"name": "-[Foo bar]", "address": 0x6000},  # upgrades sub_6000
                {"name": "-[Foo baz]", "address": 0x7000},  # newly added
            ]
        },
    }
    merge_macho_objc_functions(metadata)
    by_addr = {f["address"]: f["name"] for f in metadata["functions"]}
    assert by_addr["0x6000"] == "-[Foo bar]"
    assert by_addr["0x7000"] == "-[Foo baz]"


def test_merge_objc_functions_noop_without_metadata():
    metadata = {"functions": [{"name": "x", "address": "0x10"}]}
    assert merge_macho_objc_functions(metadata) is metadata


TEST_DATA_DIR = Path(__file__).resolve().parent / "data"


def test_parse():
    if os.path.exists("/bin/ls"):
        metadata = parse("/bin/ls")
        assert metadata


@pytest.mark.parametrize(
    "wasm_name",
    [
        "adversarial_ops.wasm",
        "bulk_memory.wasm",
        "complex_flow.wasm",
        "dos_growth_loop.wasm",
    ],
)
def test_parse_wasm_metadata(wasm_name):
    wasm_file = TEST_DATA_DIR / wasm_name
    metadata = parse(str(wasm_file))

    assert wasm_file.exists(), f"Missing test fixture: {wasm_file}"
    assert metadata["binary_type"] == "WASM"
    assert metadata["machine_type"] == "WASM32"
    assert metadata["module_version"] == 1
    assert metadata["functions"]
    assert metadata["exports"]
    assert metadata["section_count"] > 0
    assert isinstance(metadata.get("wasm_imports"), list)
    assert metadata["imports"] == metadata["dynamic_entries"]
    assert metadata["import_dependencies"]["libraries"][str(wasm_file)]["type"] == "main_binary"
    assert metadata["llvm_target_tuple"] == "wasm32-unknown-unknown"
    assert metadata["hashes"]["sha256"]
    assert metadata["wasm_report"]["file"] == str(wasm_file)
    assert metadata["is_component"] is False
    assert isinstance(metadata["wasm_toolchain"], dict)
    assert isinstance(metadata["wasm_unknown_opcodes"], list)
    assert metadata["wasm_strings_summary"]["detected"] is False
    assert metadata["wasm_call_graph_summary"]["truncated"] is False


def test_parse_wasm_parser_failure(tmp_path):
    wasm_file = tmp_path / "broken.wasm"
    wasm_file.write_bytes(b"\x00asm\x01\x00")
    metadata = parse(str(wasm_file))

    assert metadata["binary_type"] == "WASM"
    assert metadata["errors"]
    assert "WebAssembly" in metadata["errors"][0]


def test_parse_wasm_component_metadata():
    wasm_file = TEST_DATA_DIR / "component_minimal.wasm"
    metadata = parse(str(wasm_file))

    assert metadata["binary_type"] == "WASM"
    assert metadata["is_component"] is True
    # Raw 32-bit header value: component version 13, layer 1.
    assert metadata["module_version"] == 65549
    build_info = metadata["build_info"]
    assert build_info["runtime"] == "WASI"
    assert build_info["wasi_variants"] == ["preview2", "preview3"]
    assert build_info["component_version"] == 13
    assert build_info["layer_version"] == 1
    wasm_report = metadata["wasm_report"]
    assert wasm_report["component"]["core_modules"]
    assert wasm_report["functions"]
    assert all("core_module" in fn for fn in wasm_report["functions"])
    assert set(metadata["wasm_call_graph_summary"]["edge_kinds"]) <= {
        "direct",
        "indirect-approx",
        "typed-approx",
    }


def test_parse_wasm_strings_summary():
    wasm_file = TEST_DATA_DIR / "strings_secrets.wasm"
    metadata = parse(str(wasm_file))

    summary = metadata["wasm_strings_summary"]
    assert summary["detected"] is True
    assert summary["string_count"] >= 2
    assert "aws_access_key" in summary["signals"]
    assert "url" in summary["signals"]
    # wasm-tools masks credential-like samples before reporting them.
    assert summary["samples"]["aws_access_key"].startswith("AKIA")
    assert summary["samples"]["aws_access_key"].endswith("...")
    findings = {f["id"] for f in metadata["wasm_report"]["analysis"]["findings"]}
    assert "WASM-STR-007" in findings


def test_parse_wasm_toolchain():
    wasm_file = TEST_DATA_DIR / "producers_toolchain.wasm"
    metadata = parse(str(wasm_file))

    toolchain = metadata["wasm_toolchain"]
    assert toolchain["languages"] == ["Rust"]
    assert {"name": "rustc", "version": "1.75.0"} in toolchain["processed_by"]
    assert toolchain["target_features"] == [
        {"enabled": True, "name": "mutable-globals"},
        {"enabled": True, "name": "sign-ext"},
        {"enabled": False, "name": "simd128"},
    ]
    assert metadata["build_info"]["languages"] == ["Rust"]


@pytest.mark.parametrize(
    "wasm_name",
    [
        "gc_rec_group.wasm",
        "gc_ops.wasm",
    ],
)
def test_parse_wasm_gc_isa_capability(wasm_name):
    wasm_file = TEST_DATA_DIR / wasm_name
    metadata = parse(str(wasm_file))

    # wasm-tools 2.1 derives instruction-set capability tokens from decoded
    # opcodes and type definitions; GC types or ops require isa.gc.
    assert metadata["wasm_isa_capabilities"] == ["isa.gc"]
    assert "isa.gc" in metadata["wasm_analysis"]["capabilities"]
    types_summary = metadata["wasm_types_summary"]
    assert types_summary["total"] == sum(
        types_summary[kind] for kind in ("func", "struct", "array")
    )
    # Every report type entry carries the new kind attribute.
    assert all("kind" in t for t in metadata["wasm_report"]["types"])


def test_parse_wasm_gc_rec_group_type_kinds():
    wasm_file = TEST_DATA_DIR / "gc_rec_group.wasm"
    metadata = parse(str(wasm_file))

    # The rec group decodes to one type-slot entry per member with its
    # composite kind; only the func members keep a signature.
    types_summary = metadata["wasm_types_summary"]
    assert types_summary == {"total": 4, "func": 2, "struct": 2, "array": 0}
    report_types = metadata["wasm_report"]["types"]
    assert [t["kind"] for t in report_types] == ["func", "struct", "struct", "func"]
    struct_types = [t for t in report_types if t["kind"] == "struct"]
    assert all(t["params"] == [] and t["results"] == [] for t in struct_types)


def test_parse_wasm_exceptions_isa_capability():
    wasm_file = TEST_DATA_DIR / "exceptions_basic.wasm"
    metadata = parse(str(wasm_file))

    assert "isa.exceptions" in metadata["wasm_isa_capabilities"]
    # Legacy and current EH opcodes decode instead of surfacing as unknown.
    assert metadata["wasm_unknown_opcodes"] == []


def test_parse_wasm_dos003_loop_grow_evidence():
    wasm_file = TEST_DATA_DIR / "dos_growth_loop.wasm"
    metadata = parse(str(wasm_file))

    # wasm-tools 2.1 tightened WASM-DOS-003 to fire on memory.grow inside a
    # loop body and reports the loop-context counts in the evidence.
    finding = next(f for f in metadata["wasm_analysis"]["findings"] if f["id"] == "WASM-DOS-003")
    assert finding["evidence"]["memory_grow_ops"] > 0
    assert finding["evidence"]["loop_memory_grow_ops"] > 0


@pytest.mark.parametrize("encoded", [True, False])
def test_parse_wasm_bytecode_vm(encoded):
    # Both fixtures dispatch over a br_table in a loop. Only the encoded one
    # XORs each opcode with a value derived from its address.
    name = "bytecode-vm-encoded.wasm" if encoded else "bytecode-vm-plain.wasm"
    metadata = parse(str(Path(__file__).parent / "data" / name))
    assert metadata["wasm_bytecode_vm"] == {
        "detected": True,
        "encoded_fetch": encoded,
        "interpreter_count": 1,
    }
    assert "vm.bytecode-interpreter" in metadata["wasm_analysis"]["capabilities"]
    finding_ids = {f["id"] for f in metadata["wasm_analysis"]["findings"]}
    assert ("WASM-VM-011" in finding_ids) is encoded


def test_parse_wasm_without_bytecode_vm(tmp_path):
    wasm_file = tmp_path / "debug.wasm"
    wasm_file.write_bytes(_debug_wasm_module())
    assert parse(str(wasm_file))["wasm_bytecode_vm"] == {
        "detected": False,
        "encoded_fetch": False,
        "interpreter_count": 0,
    }


def _debug_wasm_module():
    """A minimal core module carrying DWARF custom sections."""

    def leb(value):
        out = bytearray()
        while True:
            byte = value & 0x7F
            value >>= 7
            if value:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                return bytes(out)

    def name(text):
        raw = text.encode()
        return leb(len(raw)) + raw

    def custom(payload):
        return b"\x00" + leb(len(payload)) + payload

    return (
        b"\x00asm\x01\x00\x00\x00"
        + custom(name(".debug_info") + b"\x00\x01\x02")
        + custom(name(".debug_str") + b"src/main.c\x00libfoo\x00")
    )


def test_parse_wasm_debug_info_present(tmp_path):
    wasm_file = tmp_path / "debug.wasm"
    wasm_file.write_bytes(_debug_wasm_module())
    metadata = parse(str(wasm_file))

    # wasm-tools 2.1 flags unstripped DWARF builds and mines .debug_str.
    assert metadata["wasm_debug_info_present"] is True
    assert ".debug_str" in {s["name"] for s in metadata["sections"]}
    assert any(s.get("source") == "custom:.debug_str" for s in metadata["wasm_report"]["strings"])


def test_parse_wasm_debug_info_absent():
    wasm_file = TEST_DATA_DIR / "gc_ops.wasm"
    assert parse(str(wasm_file))["wasm_debug_info_present"] is False


def _wx_elf_binary(data_segment_flags: int) -> bytes:
    """A minimal x86_64 ELF image with a parameterized second PT_LOAD."""
    ehdrsize, phentsize = 64, 56

    def phdr(p_type, flags, offset, vaddr, memsz):
        return struct.pack("<IIQQQQQQ", p_type, flags, offset, vaddr, vaddr, memsz, memsz, 0x1000)

    phdrs = [
        phdr(1, 0x5, 0, 0x400000, 0x1000),  # PT_LOAD R+X
        phdr(1, data_segment_flags, 0x1000, 0x401000, 0x200),
        phdr(0x6474E551, 0x6, 0, 0, 0),  # PT_GNU_STACK R+W
    ]
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        0x400000,
        ehdrsize,
        0,
        0,
        ehdrsize,
        phentsize,
        len(phdrs),
        64,
        0,
        0,
    )
    return b"".join([ehdr] + phdrs).ljust(0x1200, b"\x00")


def _wx_macho_binary(
    data_protection: int,
    data_max_protection: int | None = None,
    cpu_type: int = 0x01000007,
    cpu_subtype: int = 3,
    signature_blob: bytes | None = None,
) -> bytes:
    """A minimal x86_64 mach-o image with a parameterized __DATA segment.

    With ``signature_blob``, an LC_CODE_SIGNATURE load command names the
    appended blob exactly the way codesign lays a SuperBlob out: after the
    load commands, 16-byte aligned.
    """
    if data_max_protection is None:
        data_max_protection = data_protection

    def segment(name, vmaddr, maxprot, initprot):
        body = struct.pack(
            "<16sQQQQiiII",
            name.encode().ljust(16, b"\x00"),
            vmaddr,
            0x1000,
            vmaddr - 0x100000000,
            0x1000,
            maxprot,
            initprot,
            0,
            0,
        )
        return struct.pack("<II", 0x19, len(body) + 8) + body

    segments = [
        segment("__TEXT", 0x100000000, 5, 5),
        segment("__DATA", 0x100001000, data_max_protection, data_protection),
    ]
    commands = list(segments)
    if signature_blob is not None:
        offset = 32 + sum(len(c) for c in commands) + 16
        blob_offset = (offset + 15) & ~15
        commands.append(struct.pack("<IIII", 0x1D, 16, blob_offset, len(signature_blob)))
    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,
        cpu_type,
        cpu_subtype,
        2,
        len(commands),
        sum(len(c) for c in commands),
        0,
        0,
    )
    image = header + b"".join(commands)
    if signature_blob is not None:
        image = image.ljust(blob_offset, b"\x00") + signature_blob
    return image.ljust(0x2000, b"\x00")


MACHO_CPU_X86_64 = 0x01000007
MACHO_CPU_ARM64 = 0x0100000C
MACHO_CPU_ARM64E_SUBTYPE = 0x80000002  # ARM64E | ABI64 flag


def _macho_fat_image(slices: list[tuple[int, int, bytes, int]]) -> bytes:
    """Wrap thin Mach-O images into a fat (universal) binary.

    Each slice is a ``(cpu_type, cpu_subtype, image, align)`` tuple; slice
    offsets are aligned to the slice's own ``2**align`` requirement, which
    LIEF's fat reader enforces. No binary blobs are committed — the thin
    images come from the same inline builder the W^X tests use.
    """
    placements = []
    offset = 8 + 20 * len(slices)
    for cpu_type, cpu_subtype, image, align in slices:
        step = 1 << align
        offset = (offset + step - 1) & ~(step - 1)
        placements.append((cpu_type, cpu_subtype, offset, len(image), align, image))
        offset += len(image)
    out = bytearray(offset)
    struct.pack_into(">II", out, 0, 0xCAFEBABE, len(slices))
    for index, (cpu_type, cpu_subtype, slice_offset, size, align, _) in enumerate(placements):
        struct.pack_into(
            ">IIIII", out, 8 + 20 * index, cpu_type, cpu_subtype, slice_offset, size, align
        )
    for _, _, slice_offset, _, _, image in placements:
        out[slice_offset : slice_offset + len(image)] = image
    return bytes(out)


def _slice_security_properties(metadata: dict) -> list[dict]:
    return [entry["security_properties"] for entry in metadata.get("slices") or []]


def _wx_pe_binary() -> bytes:
    """A minimal PE32+ image whose second section is mapped W+X."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, 0x0022)
    optional = bytearray(0xF0)
    struct.pack_into("<H", optional, 0, 0x20B)  # PE32+ magic
    struct.pack_into("<I", optional, 32, 4)
    struct.pack_into("<III", optional, 36, 0x200000, 0x100000, 0x200000)
    struct.pack_into("<H", optional, 68, 3)  # subsystem: console
    struct.pack_into("<I", optional, 92, 16)  # numberOfRvaAndSizes

    def section(name, va, raw_ptr, characteristics):
        return struct.pack(
            "<8sIIIIIIHHI", name.encode(), 0x200, va, 0x200, raw_ptr, 0, 0, 0, 0, characteristics
        )

    sections = [
        section(".text", 0x1000, 0x200, 0x60000020),  # R+X
        section(".rwx", 0x2000, 0x400, 0xE0000040),  # R+W+X
    ]
    return b"".join([bytes(dos), b"PE\x00\x00", coff, bytes(optional)] + sections).ljust(
        0x600, b"\x00"
    )


def test_parse_collects_wx_elf_load_segments(tmp_path):
    exe_file = tmp_path / "wx.elf"
    exe_file.write_bytes(_wx_elf_binary(0x7))  # R+W+X
    metadata = parse(str(exe_file))

    assert metadata["wx_segments"] == [
        {"name": "PT_LOAD[1]", "permissions": "rwx", "virtual_address": "0x401000"}
    ]
    assert metadata["security_properties"]["w_xor_x"] is False


def test_parse_reports_no_wx_elf_load_segments_without_them(tmp_path):
    exe_file = tmp_path / "ok.elf"
    exe_file.write_bytes(_wx_elf_binary(0x6))  # R+W
    metadata = parse(str(exe_file))

    assert metadata["wx_segments"] == []
    assert metadata["security_properties"]["w_xor_x"] is True


def test_parse_collects_wx_macho_segments_from_initial_protection(tmp_path):
    exe_file = tmp_path / "wx.macho"
    exe_file.write_bytes(_wx_macho_binary(0x7))  # initprot R+W+X
    metadata = parse(str(exe_file))

    assert metadata["wx_segments"] == [
        {"name": "__DATA", "permissions": "rwx", "virtual_address": "0x100001000"}
    ]


def test_parse_ignores_permissive_macho_max_protection(tmp_path):
    # max_protection only describes what the segment may be remapped to, so a
    # writable-executable maximum over a read-write mapping is not a finding.
    exe_file = tmp_path / "maxprot.macho"
    exe_file.write_bytes(_wx_macho_binary(0x3, 0x7))  # initprot R+W, maxprot R+W+X
    metadata = parse(str(exe_file))

    assert metadata["wx_segments"] == []


def test_parse_reports_no_wx_macho_segments_for_standard_images(tmp_path):
    exe_file = tmp_path / "ok.macho"
    exe_file.write_bytes(_wx_macho_binary(0x3))  # initprot R+W
    metadata = parse(str(exe_file))

    assert metadata["wx_segments"] == []
    assert metadata["security_properties"]["w_xor_x"] is True


def test_macho_security_properties_are_computed_not_defaulted(tmp_path):
    # Mach-O security_properties used to read ELF-only metadata keys and
    # default every miss into a confident-sounding negative answer. The format
    # branch must compute what Mach-O can carry and omit what it cannot.
    exe_file = tmp_path / "thin.macho"
    exe_file.write_bytes(_wx_macho_binary(0x3))  # no symtab, no signature
    metadata = parse(str(exe_file))

    properties = metadata["security_properties"]
    # relro is an ELF concept; reporting it as "no" for Mach-O read as a
    # finding when it was only a vocabulary mismatch.
    assert "relro" not in properties
    # An image with no defined, named symtab symbols is stripped; the old
    # answer derived the same value from an ELF-only "static" key.
    assert properties["stripped"] is True
    assert properties["canary"] is False
    assert properties["is_signed"] is False
    assert properties["nx"] is True
    assert properties["pie"] is metadata["is_pie"]
    # Properties that are computable but not implemented yet are declared,
    # both beside the properties and in the coverage block, so their absence
    # cannot be read as "checked and clean".
    assert metadata["security_properties_gaps"] == ["has_nx_stack", "has_nx_heap"]
    assert metadata["analysis_coverage"]["security_properties_gaps"] == [
        "has_nx_stack",
        "has_nx_heap",
    ]


def test_macho_symtab_name_helpers():
    # The strip discriminator: undefined imports and strip survivors
    # (__mh_execute_header, radr:// linker notes) are not name evidence.
    assert (
        binary_module._macho_symtab_has_names(
            [{"category": "CATEGORY.UNDEFINED", "short_name": "_printf"}]
        )
        is False
    )
    assert (
        binary_module._macho_symtab_has_names(
            [{"category": "CATEGORY.EXTERNAL", "short_name": "__mh_execute_header"}]
        )
        is False
    )
    assert (
        binary_module._macho_symtab_has_names(
            [{"category": "CATEGORY.LOCAL", "short_name": "radr://5614542"}]
        )
        is False
    )
    assert (
        binary_module._macho_symtab_has_names(
            [{"category": "CATEGORY.LOCAL", "short_name": "_main"}]
        )
        is True
    )
    # Canary evidence: the stack-protector runtime symbols, in either the
    # ELF or the Mach-O spelling.
    assert binary_module._macho_symtab_has_canary([{"short_name": "___stack_chk_fail"}]) is True
    assert binary_module._macho_symtab_has_canary([{"short_name": "___stack_chk_guard"}]) is True
    # Negative fixture: ordinary imports prove nothing.
    assert (
        binary_module._macho_symtab_has_canary(
            [{"short_name": "_printf"}, {"short_name": "__stack_chk_smash"}]
        )
        is False
    )


def test_parse_universal_macho_summarizes_every_slice(tmp_path):
    # lief.parse auto-selects one slice of a fat binary; every slice
    # must be summarized, and hardening present in only one slice (PAC on the
    # arm64e slice here) must stay attributable to that slice.
    exe_file = tmp_path / "universal.macho"
    exe_file.write_bytes(
        _macho_fat_image(
            [
                (MACHO_CPU_X86_64, 3, _wx_macho_binary(0x3), 12),
                (
                    MACHO_CPU_ARM64,
                    MACHO_CPU_ARM64E_SUBTYPE,
                    _wx_macho_binary(
                        0x3, cpu_type=MACHO_CPU_ARM64, cpu_subtype=MACHO_CPU_ARM64E_SUBTYPE
                    ),
                    14,
                ),
            ]
        )
    )
    metadata = parse(str(exe_file))

    assert metadata["is_universal"] is True
    slices = metadata["slices"]
    assert [entry["index"] for entry in slices] == [0, 1]
    assert [entry["cpu_type"] for entry in slices] == ["X86_64", "ARM64"]
    assert [entry["arch"] for entry in slices] == ["x86_64", "arm64e"]
    # The first slice stays the primary: existing consumers read the
    # top-level keys, so they must keep describing that slice.
    assert [entry["is_primary"] for entry in slices] == [True, False]
    assert metadata["cpu_type"] == "X86_64"
    # PAC comes from the arm64e slice and only from it.
    assert "pac" not in slices[0]["security_properties"]
    assert slices[1]["security_properties"]["pac"] is True
    # Every slice was really parsed: the counters are present and the
    # per-slice properties are complete. The arm64e slice additionally
    # carries pac.
    for entry, expected in (
        (
            slices[0],
            # No allocator is imported, so typed allocation is no question.
            {"nx", "w_xor_x", "pie", "canary", "stripped", "is_signed"},
        ),
        (
            slices[1],
            {
                "nx",
                "w_xor_x",
                "pie",
                "canary",
                "stripped",
                "is_signed",
                "pac",
            },
        ),
    ):
        assert set(entry["security_properties"]) == expected
        assert entry["symbols"] == 0  # minimal fixture carries no symtab
        assert entry["functions"] >= 0
    # Top-level properties describe the primary slice; only "packed" is
    # added afterwards from the (primary) entropy pass.
    top_level = dict(metadata["security_properties"])
    top_level_packed = top_level.pop("packed", None)
    assert top_level == slices[0]["security_properties"]
    assert top_level_packed is not None
    coverage_slices = metadata["analysis_coverage"]["slices"]
    assert coverage_slices == {"total": 2, "summarized": 2, "failed": 0}
    # The top-level summary speaks for one slice, so it must say so: without
    # this, a fat binary whose PAC lives on its arm64e slice reads at a
    # glance exactly like one that was checked and found to lack PAC — the
    # original harm, surviving in the block consumers actually read.
    assert metadata["security_properties_scope"] == "primary_slice"
    assert metadata["security_properties_slice_variance"] == ["pac"]
    assert metadata["analysis_coverage"]["security_properties_slice_variance"] == ["pac"]


def test_universal_slice_variance_omitted_when_slices_agree(tmp_path):
    """No disagreement, no variance key — the signal must mean something."""
    exe_file = tmp_path / "agreeing.macho"
    exe_file.write_bytes(
        _macho_fat_image(
            [
                (MACHO_CPU_X86_64, 3, _wx_macho_binary(0x3), 12),
                (
                    MACHO_CPU_ARM64,
                    0,
                    _wx_macho_binary(0x3, cpu_type=MACHO_CPU_ARM64, cpu_subtype=0),
                    14,
                ),
            ]
        )
    )
    metadata = parse(str(exe_file))

    assert metadata["is_universal"] is True
    assert [entry["arch"] for entry in metadata["slices"]] == ["x86_64", "arm64"]
    # Scope is still stated — the answer is still one slice's — but there is
    # nothing to disagree about.
    assert metadata["security_properties_scope"] == "primary_slice"
    assert "security_properties_slice_variance" not in metadata
    assert "security_properties_slice_variance" not in metadata["analysis_coverage"]


def test_parse_thin_macho_has_no_slice_block(tmp_path):
    exe_file = tmp_path / "thin.macho"
    exe_file.write_bytes(_wx_macho_binary(0x3))
    metadata = parse(str(exe_file))

    assert "is_universal" not in metadata
    assert "slices" not in metadata
    assert "slices" not in metadata["analysis_coverage"]


def test_parse_universal_slice_failure_is_isolated(tmp_path, monkeypatch):
    # One slice failing its summary must not abort the file: the remaining
    # slice is still summarized and the failure lands in analysis_coverage.
    exe_file = tmp_path / "universal.macho"
    exe_file.write_bytes(
        _macho_fat_image(
            [
                (MACHO_CPU_X86_64, 3, _wx_macho_binary(0x3), 12),
                (
                    MACHO_CPU_ARM64,
                    0,
                    _wx_macho_binary(0x3, cpu_type=MACHO_CPU_ARM64),
                    14,
                ),
            ]
        )
    )

    real_summary = macho_module._macho_slice_summary

    def _fail_on_arm64(exe_file, parsed_slice, index, is_primary):
        if index == 1:
            raise ValueError("boom")
        return real_summary(exe_file, parsed_slice, index, is_primary)

    monkeypatch.setattr(macho_module, "_macho_slice_summary", _fail_on_arm64)
    metadata = parse(str(exe_file))

    assert metadata["is_universal"] is True
    assert [entry["index"] for entry in metadata["slices"]] == [0]
    coverage_slices = metadata["analysis_coverage"]["slices"]
    assert coverage_slices["total"] == 2
    assert coverage_slices["summarized"] == 1
    assert coverage_slices["failed"] == 1
    assert coverage_slices["errors"][0]["index"] == 1
    assert coverage_slices["errors"][0]["exception_type"] == "ValueError"
    assert "slice_summary_failed" in metadata["analysis_coverage"]["degradations"]


_DARWIN_SLICE_SRC = """
#include <string.h>
#include <stdio.h>
int main(int argc, char **argv) {
    char buf[64];
    if (argc > 1) {
        strncpy(buf, argv[1], sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = 0;
        puts(buf);
    }
    return 0;
}
"""


def _compile_darwin_binary(tmp_path: Path, name: str, flags: list[str]) -> str:
    """Compile a Mach-O with the host Apple toolchain, or skip the test.

    Returns the artifact path. Skipping (not failing) when the host cannot
    build Mach-O slices keeps the suite runnable on Linux CI, where the
    synthetic fat fixtures above carry the same assertions.
    """
    if sys.platform != "darwin":
        pytest.skip("host is not macOS")
    missing = [tool for tool in ("cc", "strip", "lipo") if shutil.which(tool) is None]
    if missing:
        pytest.skip(f"host toolchain missing: {', '.join(missing)}")
    source = tmp_path / f"{name}.c"
    artifact = str(tmp_path / name)
    source.write_text(_DARWIN_SLICE_SRC)
    result = subprocess.run(
        ["cc", *flags, "-O2", "-o", artifact, str(source)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"host cc cannot build {flags}: {result.stderr.strip()}")
    return artifact


def test_universal_binary_attributes_properties_per_slice(tmp_path):
    # Gate: a real two-arch universal binary built by the host compiler, with
    # a property (stripped) planted in exactly one slice via strip(1). The
    # property must be attributable to that slice and never merge into the
    # other slice's answer.
    thin_arm64 = _compile_darwin_binary(tmp_path, "thin-arm64", ["-arch", "arm64"])
    thin_x86 = _compile_darwin_binary(tmp_path, "thin-x86_64", ["-arch", "x86_64"])
    subprocess.run(["strip", thin_arm64], check=True, capture_output=True)
    universal = str(tmp_path / "universal")
    result = subprocess.run(
        ["lipo", "-create", "-output", universal, thin_x86, thin_arm64],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"lipo -create failed: {result.stderr.strip()}")

    metadata = parse(universal)
    assert metadata["is_universal"] is True
    by_arch = {entry["arch"]: entry for entry in metadata["slices"]}
    assert set(by_arch) == {"x86_64", "arm64"}
    # The planted property: stripped arm64 slice, unstripped x86_64 slice.
    assert by_arch["arm64"]["security_properties"]["stripped"] is True
    assert by_arch["x86_64"]["security_properties"]["stripped"] is False
    # strip keeps the undefined imports, so canary evidence survives on both.
    assert by_arch["arm64"]["security_properties"]["canary"] is True
    assert by_arch["x86_64"]["security_properties"]["canary"] is True
    # Both slices were really analyzed.
    for entry in metadata["slices"]:
        assert entry["symbols"] > 0
        assert entry["imports"] > 0
    # Top-level describes the primary slice and agrees with its summary.
    primary = next(entry for entry in metadata["slices"] if entry["is_primary"])
    top_level = dict(metadata["security_properties"])
    top_level.pop("packed", None)
    assert top_level == primary["security_properties"]
    assert metadata["cpu_type"] == primary["cpu_type"]


def test_macho_canary_detected_from_symtab(tmp_path):
    # The canary property needs both directions: a build with the stack
    # protector reports it, and a -fno-stack-protector build of the same
    # source must not (rule 11's negative fixture).
    hardened = _compile_darwin_binary(
        tmp_path, "canary-on", ["-arch", "arm64", "-fstack-protector-all"]
    )
    unprotected = _compile_darwin_binary(
        tmp_path, "canary-off", ["-arch", "arm64", "-fno-stack-protector"]
    )
    on_metadata = parse(hardened)
    off_metadata = parse(unprotected)
    assert on_metadata["security_properties"]["canary"] is True
    assert off_metadata["security_properties"]["canary"] is False


# ---------------------------------------------------------------------------
# Embedded code-signature SuperBlob parsing
# ---------------------------------------------------------------------------
def _synthetic_signature(
    identifier="com.example.synth",
    team_id="TEAM1234AB",
    flags=0x2,  # adhoc
    entitlements=None,
    cms_der=None,
) -> tuple[bytes, bytes]:
    """A SuperBlob plus its primary CodeDirectory blob (for cdhash math)."""
    cd = _code_directory(identifier=identifier, team_id=team_id, flags=flags)
    entries = [(0, cd)]
    if entitlements is not None:
        entries.append((7, _entitlements_blob(_der_entitlements(entitlements), der=True)))
    if cms_der is not None:
        entries.append(
            (0x10000, struct.pack(">II", CSMAGIC_BLOBWRAPPER, 8 + len(cms_der)) + cms_der)
        )
    return _superblob(entries), cd


def test_parse_synthetic_signed_macho(tmp_path):
    # The full wiring: an LC_CODE_SIGNATURE naming an appended SuperBlob is
    # parsed into semantic detail, feeds security_properties, and stays
    # cache-safe (plain JSON types).
    entitlements = {"get-task-allow": True, "com.apple.security.cs.allow-jit": True}
    blob, cd = _synthetic_signature(
        flags=0x2 | 0x10000 | 0x4,  # adhoc + hardened runtime + get-task-allow
        entitlements=entitlements,
    )
    exe_file = tmp_path / "signed.macho"
    exe_file.write_bytes(_wx_macho_binary(0x3, signature_blob=blob))
    metadata = parse(str(exe_file))

    signature = metadata["code_signature"]
    assert signature["available"] is True
    assert signature["parse_status"] == "parsed"
    assert signature["blob_source"] == "lief_content"
    assert signature["data_offset"] > 0
    # The legacy keys keep their values and types: size is the load command,
    # data_size the blob size. "data" (which used to hold the load command
    # bytes under a signature-data name) is gone — explicit rule-15 exception.
    assert signature["size"] == "16"
    assert signature["data_size"] == str(len(blob))
    assert "data" not in signature
    superblob = signature["superblob"]
    assert superblob["provenance"] == "adhoc"
    directory = superblob["code_directories"][0]
    assert directory["identifier"] == "com.example.synth"
    assert directory["team_id"] == "TEAM1234AB"
    assert directory["cdhash"] == hashlib.sha256(cd).hexdigest()[:40]
    assert superblob["entitlements_der"] == entitlements

    properties = metadata["security_properties"]
    assert properties["is_signed"] is True
    assert properties["hardened_runtime"] is True
    assert properties["get_task_allow"] is True
    assert properties["library_validation"] is False
    assert metadata["security_properties_gaps"] == ["has_nx_stack", "has_nx_heap"]
    assert metadata["analysis_coverage"]["degradations"] == []


def test_parse_unsigned_macho_signature_block(tmp_path):
    # Bucket discipline: an unsigned binary is "computed: absent" — is_signed
    # False, parse_status absent, no signature-derived security properties.
    exe_file = tmp_path / "unsigned.macho"
    exe_file.write_bytes(_wx_macho_binary(0x3))
    metadata = parse(str(exe_file))
    assert metadata["code_signature"] == {"available": False, "parse_status": "absent"}
    assert metadata["security_properties"]["is_signed"] is False
    assert "hardened_runtime" not in metadata["security_properties"]
    assert metadata["security_properties_gaps"] == ["has_nx_stack", "has_nx_heap"]


def test_parse_garbage_signature_blob_records_gap(tmp_path):
    # A garbage SuperBlob must not raise and must not read as
    # "unsigned" or "no entitlements": is_signed stays True (the blob is
    # there), the parse failure is a declared gap and a degradation.
    exe_file = tmp_path / "garbage-sig.macho"
    exe_file.write_bytes(_wx_macho_binary(0x3, signature_blob=b"\xde\xad\xbe\xef" + b"\x00" * 60))
    metadata = parse(str(exe_file))

    signature = metadata["code_signature"]
    assert signature["available"] is True
    assert signature["parse_status"] == "parse_failed"
    assert signature["parse_error"]
    assert "superblob" not in signature
    assert metadata["security_properties"]["is_signed"] is True
    assert "hardened_runtime" not in metadata["security_properties"]
    assert metadata["security_properties_gaps"] == [
        "has_nx_stack",
        "has_nx_heap",
        "code_signature_detail",
    ]
    assert metadata["analysis_coverage"]["security_properties_gaps"] == [
        "has_nx_stack",
        "has_nx_heap",
        "code_signature_detail",
    ]
    assert "code_signature_parse_failed" in metadata["analysis_coverage"]["degradations"]


def test_parse_truncated_signature_blob_records_gap(tmp_path):
    # Gate 5, truncated variant: the SuperBlob header declares more than the
    # blob holds. The parse must fail loudly in band, never raise.
    blob, _cd = _synthetic_signature()
    exe_file = tmp_path / "truncated-sig.macho"
    exe_file.write_bytes(_wx_macho_binary(0x3, signature_blob=blob[: len(blob) - 24]))
    metadata = parse(str(exe_file))
    assert metadata["code_signature"]["parse_status"] == "parse_failed"
    assert metadata["code_signature"]["parse_error"]
    assert metadata["security_properties"]["is_signed"] is True
    assert "code_signature_detail" in metadata["security_properties_gaps"]


def test_universal_slices_carry_own_signatures_and_variance(tmp_path):
    # Rule 21 with signatures: each slice signs itself. Two slices with
    # different entitlements and different cdhashes must surface per slice,
    # with the variance named and the top-level block declared as the
    # primary slice's answer.
    entitlements_a = {"com.example.a": True}
    entitlements_b = {"com.example.b": True, "get-task-allow": True}
    blob_a, cd_a = _synthetic_signature(
        identifier="com.example.a",
        flags=0x2 | 0x10000,  # adhoc + hardened runtime, no get-task-allow
        entitlements=entitlements_a,
    )
    blob_b, cd_b = _synthetic_signature(
        identifier="com.example.b", flags=0x2 | 0x4, entitlements=entitlements_b
    )
    exe_file = tmp_path / "universal-signed.macho"
    exe_file.write_bytes(
        _macho_fat_image(
            [
                (MACHO_CPU_X86_64, 3, _wx_macho_binary(0x3, signature_blob=blob_a), 12),
                (
                    MACHO_CPU_ARM64,
                    MACHO_CPU_ARM64E_SUBTYPE,
                    _wx_macho_binary(
                        0x3,
                        cpu_type=MACHO_CPU_ARM64,
                        cpu_subtype=MACHO_CPU_ARM64E_SUBTYPE,
                        signature_blob=blob_b,
                    ),
                    14,
                ),
            ]
        )
    )
    metadata = parse(str(exe_file))

    assert metadata["code_signature_scope"] == "primary_slice"
    variance = metadata["code_signature_slice_variance"]
    assert "entitlements" in variance or "entitlements_der" in variance
    assert "cdhash" in variance
    assert "identifier" in variance
    by_arch = {entry["arch"]: entry for entry in metadata["slices"]}
    assert by_arch["x86_64"]["code_signature"]["cdhash"] == hashlib.sha256(cd_a).hexdigest()[:40]
    assert by_arch["arm64e"]["code_signature"]["cdhash"] == hashlib.sha256(cd_b).hexdigest()[:40]
    assert by_arch["x86_64"]["code_signature"]["entitlements_der"] == entitlements_a
    assert by_arch["arm64e"]["code_signature"]["entitlements_der"] == entitlements_b
    # Signature-derived security properties are per slice, never merged.
    assert by_arch["x86_64"]["security_properties"]["hardened_runtime"] is True
    assert by_arch["arm64e"]["security_properties"]["hardened_runtime"] is False
    assert by_arch["x86_64"]["security_properties"]["get_task_allow"] is False
    assert by_arch["arm64e"]["security_properties"]["get_task_allow"] is True
    assert "hardened_runtime" in metadata["security_properties_slice_variance"]
    # Top-level block: the primary (slice 0, x86_64) answer, declared as such.
    assert (
        metadata["code_signature"]["superblob"]["code_directories"][0]["identifier"]
        == "com.example.a"
    )
    assert metadata["analysis_coverage"]["code_signature_scope"] == "primary_slice"
    assert metadata["analysis_coverage"]["code_signature_slice_variance"] == variance


def test_universal_signature_agreement_has_no_variance(tmp_path):
    # The negative fixture: slices signed identically must not
    # report variance — the scope declaration alone remains.
    blob, _cd = _synthetic_signature()
    exe_file = tmp_path / "universal-same-sig.macho"
    exe_file.write_bytes(
        _macho_fat_image(
            [
                (MACHO_CPU_X86_64, 3, _wx_macho_binary(0x3, signature_blob=blob), 12),
                (
                    MACHO_CPU_ARM64,
                    0,
                    _wx_macho_binary(0x3, cpu_type=MACHO_CPU_ARM64, signature_blob=blob),
                    14,
                ),
            ]
        )
    )
    metadata = parse(str(exe_file))
    assert metadata["code_signature_scope"] == "primary_slice"
    assert "code_signature_slice_variance" not in metadata


def test_codesign_system_binary_matches_ground_truth(tmp_path):
    # Assert against codesign, not against blint's own parser. The
    # Apple-signed system binary's identifier, team, flags and per-slice
    # cdhashes must match `codesign -dvvv` output exactly.
    if sys.platform != "darwin" or shutil.which("codesign") is None:
        pytest.skip("codesign is macOS-only")
    system_binary = "/usr/bin/git"
    if not os.path.exists(system_binary):
        pytest.skip("/usr/bin/git not present on this system")

    metadata = parse(system_binary)
    signature = metadata["code_signature"]
    assert signature["parse_status"] == "parsed"

    def codesign_details(arch=None):
        command = ["codesign", "-dvvv"]
        if arch:
            command += ["--arch", arch]
        command.append(system_binary)
        result = subprocess.run(command, capture_output=True, text=True)
        return result.stderr

    details = codesign_details()
    identifier = next(
        line.split("=", 1)[1] for line in details.splitlines() if line.startswith("Identifier=")
    )
    team_line = next(line for line in details.splitlines() if line.startswith("TeamIdentifier="))
    flags_line = next(line for line in details.splitlines() if "flags=0x" in line)
    expected_flags = int(flags_line.split("flags=0x")[1].split("(")[0], 16)

    primary = signature["superblob"]["code_directories"][0]
    assert primary["identifier"] == identifier
    assert primary["flags_raw"] == expected_flags
    expected_team = None if team_line.endswith("not set") else team_line.split("=", 1)[1]
    assert primary.get("team_id") == expected_team

    # Per-slice cdhashes: every slice's cdhash matches codesign's
    # answer for that architecture, and a fat binary's slices differ.
    for entry in metadata.get("slices", []):
        arch_details = codesign_details(entry["arch"])
        expected_cdhash = next(
            line.split("=", 1)[1].split(" ")[0].lower()
            for line in arch_details.splitlines()
            if line.startswith("CDHash=")
        )
        assert entry["code_signature"]["cdhash"] == expected_cdhash
    if metadata.get("is_universal"):
        cdhashes = {entry["code_signature"]["cdhash"] for entry in metadata.get("slices", [])}
        if len(metadata.get("slices", [])) > 1:
            assert len(cdhashes) > 1


def test_codesign_cms_signer_chain_is_named_on_a_real_signature():
    # Regression: the CMS certificate walk used to be handed the Certificate
    # SEQUENCE content while expecting TBSCertificate content, so every name
    # and serial came back None on real Apple binaries — and the synthetic
    # fixture encoded the same missing wrapper, so the suite stayed green.
    # Only a genuine signature can catch that, hence this test.
    if sys.platform != "darwin" or shutil.which("codesign") is None:
        pytest.skip("codesign is macOS-only")
    system_binary = "/usr/bin/git"
    if not os.path.exists(system_binary):
        pytest.skip("/usr/bin/git not present on this system")

    cms = parse(system_binary)["code_signature"]["superblob"]["cms"]
    assert cms["parse_error"] is None
    assert cms["content_type"] == "signedData"
    assert cms["trust_validation"] == "not_performed"
    assert cms["certificates"]
    assert all(entry["subject_cn"] for entry in cms["certificates"])
    assert all(entry["serial"] for entry in cms["certificates"])
    # The signer is picked by issuerAndSerialNumber, so it must be the leaf
    # codesign names first, not merely the first certificate in the blob.
    details = subprocess.run(
        ["codesign", "-dvvv", system_binary], capture_output=True, text=True
    ).stderr
    authority = next(
        line.split("=", 1)[1] for line in details.splitlines() if line.startswith("Authority=")
    )
    assert cms["signer_cn"] == authority
    assert cms["signer_cn"] != cms["certificates"][0]["subject_cn"]


def test_codesign_file_range_fallback_reads_the_right_slice(tmp_path):
    # Regression: the direct-read fallback seeked to the load command's
    # slice-relative dataoff, which is the wrong file offset for every slice
    # of a universal binary. It is unreachable while LIEF's ``content`` works,
    # so it is exercised here explicitly against per-slice ground truth.
    if sys.platform != "darwin":
        pytest.skip("Mach-O universal binaries are macOS-only")
    system_binary = "/usr/bin/git"
    if not os.path.exists(system_binary):
        pytest.skip("/usr/bin/git not present on this system")

    fat = lief.MachO.parse(system_binary)
    if len(fat) < 2:
        pytest.skip("/usr/bin/git is not universal on this system")
    for index in range(len(fat)):
        parsed_slice = fat.at(index)
        signature = parsed_slice.code_signature

        class _NoContent:
            content = None
            data = b""
            data_offset = int(signature.data_offset)
            data_size = int(signature.data_size)

        blob, source = _macho_signature_blob(system_binary, parsed_slice, _NoContent())
        assert source == "file_range", source
        detail = parse_superblob(blob)
        assert detail["parse_status"] == "parsed"
        expected = parse_superblob(bytes(fat.at(index).code_signature.content))
        assert detail["code_directories"][0]["cdhash"] == expected["code_directories"][0]["cdhash"]


def test_codesign_adhoc_binary_matches_ground_truth(tmp_path):
    # An ad-hoc signed binary (`codesign -s -`) must classify as
    # adhoc and carry the exact cdhash codesign reports.
    if sys.platform != "darwin" or shutil.which("codesign") is None:
        pytest.skip("codesign is macOS-only")
    missing = [tool for tool in ("cc", "codesign") if shutil.which(tool) is None]
    if missing:
        pytest.skip(f"host toolchain missing: {', '.join(missing)}")
    artifact = _compile_darwin_binary(tmp_path, "adhoc-target", ["-arch", platform.machine()])
    result = subprocess.run(
        ["codesign", "--sign", "-", "--force", artifact],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"codesign could not re-sign: {result.stderr.strip()}")

    metadata = parse(artifact)
    signature = metadata["code_signature"]
    assert signature["parse_status"] == "parsed"
    assert signature["superblob"]["provenance"] == "adhoc"

    details = subprocess.run(
        ["codesign", "-dvvv", artifact], capture_output=True, text=True
    ).stderr
    expected_cdhash = next(
        line.split("=", 1)[1].strip().lower()
        for line in details.splitlines()
        if line.startswith("CDHash=")
    )
    primary = signature["superblob"]["code_directories"][0]
    assert primary["cdhash"] == expected_cdhash
    assert metadata["security_properties"]["is_signed"] is True


def test_codesign_entitlements_match_ground_truth(tmp_path):
    # Entitlements blint reports must equal what codesign reports
    # for the same binary, key by key.
    if sys.platform != "darwin" or shutil.which("codesign") is None:
        pytest.skip("codesign is macOS-only")
    artifact = _compile_darwin_binary(tmp_path, "entitle-target", ["-arch", platform.machine()])
    entitlements = {
        "get-task-allow": True,
        "com.apple.security.cs.allow-jit": True,
        "com.example.custom": "value",
        "com.example.groups": ["one", "two"],
    }
    plist_file = tmp_path / "ent.plist"
    plist_file.write_bytes(plistlib.dumps(entitlements))
    result = subprocess.run(
        ["codesign", "--sign", "-", "--force", "--entitlements", str(plist_file), artifact],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"codesign could not sign with entitlements: {result.stderr.strip()}")

    metadata = parse(artifact)
    signature = metadata["code_signature"]
    assert signature["parse_status"] == "parsed"
    parsed = signature["superblob"]["entitlements_der"] or signature["superblob"]["entitlements"]
    assert parsed == entitlements
    # codesign's own view of the same blob, as ground truth.
    reported = subprocess.run(
        ["codesign", "-d", "--entitlements", ":-", artifact],
        capture_output=True,
        text=True,
    ).stdout
    assert plistlib.loads(reported.encode()) == entitlements
    # Security flag properties follow the CodeDirectory flags codesign
    # actually wrote (verified empirically: codesign does not set
    # CS_TASK_ALLOW for an ad-hoc signature just because the entitlement is
    # present), not the entitlement dict.
    details = subprocess.run(
        ["codesign", "-dvvv", artifact], capture_output=True, text=True
    ).stderr
    flags_line = next(line for line in details.splitlines() if "flags=0x" in line)
    expected_flags = int(flags_line.split("flags=0x")[1].split("(")[0], 16)
    assert signature["superblob"]["code_directories"][0]["flags_raw"] == expected_flags
    assert metadata["security_properties"]["get_task_allow"] is bool(expected_flags & 0x4)


def test_codesign_universal_slices_with_differing_entitlements(tmp_path):
    # A real fat binary whose slices carry different entitlements.
    # The variance must say so; no slice's answer may pass for the binary's.
    if sys.platform != "darwin" or shutil.which("codesign") is None:
        pytest.skip("codesign is macOS-only")
    missing = [tool for tool in ("cc", "codesign", "lipo") if shutil.which(tool) is None]
    if missing:
        pytest.skip(f"host toolchain missing: {', '.join(missing)}")

    def compile_and_sign(name, arch, entitlements):
        artifact = _compile_darwin_binary(tmp_path, name, ["-arch", arch])
        plist_file = tmp_path / f"{name}.plist"
        plist_file.write_bytes(plistlib.dumps(entitlements))
        result = subprocess.run(
            ["codesign", "--sign", "-", "--force", "--entitlements", str(plist_file), artifact],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            pytest.skip(f"codesign failed for {name}: {result.stderr.strip()}")
        return artifact

    # A fat binary needs two distinct architectures; signing each slice
    # separately is what gives them differing entitlements and cdhashes.
    thin_a = compile_and_sign("slice-a", "x86_64", {"com.example.slice-a": True})
    thin_b = compile_and_sign(
        "slice-b", "arm64", {"com.example.slice-b": True, "get-task-allow": True}
    )
    universal = str(tmp_path / "universal")
    result = subprocess.run(
        ["lipo", "-create", "-output", universal, thin_a, thin_b],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"lipo -create failed: {result.stderr.strip()}")

    metadata = parse(universal)
    assert metadata["code_signature_scope"] == "primary_slice"
    variance = metadata["code_signature_slice_variance"]
    assert "entitlements" in variance or "entitlements_der" in variance
    assert "cdhash" in variance
    summaries = {entry["arch"]: entry["code_signature"] for entry in metadata["slices"]}
    entitlement_views = [
        summary.get("entitlements_der") or summary.get("entitlements") or {}
        for summary in summaries.values()
    ]
    assert any("com.example.slice-a" in view for view in entitlement_views)
    assert any("com.example.slice-b" in view for view in entitlement_views)


def test_parse_collects_wx_pe_sections(tmp_path):
    exe_file = tmp_path / "wx.exe"
    exe_file.write_bytes(_wx_pe_binary())
    metadata = parse(str(exe_file))

    assert metadata["wx_segments"] == [
        {"name": ".rwx", "permissions": "rwx", "virtual_address": "0x2000"}
    ]
    assert metadata["security_properties"]["w_xor_x"] is False


def test_parse_wasm_flags_omit_strings_and_call_graph():
    wasm_file = TEST_DATA_DIR / "strings_secrets.wasm"
    metadata = parse(str(wasm_file), wasm_strings=False, wasm_call_graph=False)

    report = metadata["wasm_report"]
    assert report["strings"] == []
    assert report["call_graph"] == {}
    assert metadata["wasm_strings_summary"]["detected"] is False
    assert metadata["wasm_call_graph_summary"]["node_count"] == 0
    # The string-derived finding disappears with its evidence source.
    findings = {f["id"] for f in report["analysis"]["findings"]}
    assert "WASM-STR-007" not in findings


def test_trim_wasm_instruction_streams_bounds_total_budget(monkeypatch):
    monkeypatch.setattr(wasm_module, "BLINT_MAX_WASM_INSTRUCTIONS", 120)

    def fake_fn(name, count, fill):
        return {
            "name": name,
            "instruction_count": count,
            "instructions": [{"text": f"{fill}{i}"} for i in range(count)],
        }

    report = {
        "functions": [fake_fn("a", 100, "a"), fake_fn("b", 100, "b")],
        "component": {
            "core_modules": [{"functions": [fake_fn("c", 50, "c")]}],
            "nested_components": [],
        },
    }
    dropped = binary_module.trim_wasm_instruction_streams(report)

    # The 120-instruction budget is divided max-min fair across all three
    # streams rather than spent on whichever comes first in walk order.
    assert dropped == 130
    for fn in (report["functions"][0], report["functions"][1]):
        assert len(fn["instructions"]) == 40
        assert fn["instructions_truncated"] == 60
        assert fn["instruction_count"] == 100
    core_fn = report["component"]["core_modules"][0]["functions"][0]
    assert len(core_fn["instructions"]) == 40
    assert core_fn["instructions_truncated"] == 10
    # The artifact records its own truncation, so a reader does not depend on
    # the log line to tell a small module from a trimmed large one.
    assert report["blint_truncation"] == {
        "instruction_budget": 120,
        "instructions_dropped": 130,
        "functions_truncated": 3,
    }


def test_trim_wasm_instruction_streams_redistributes_unused_share(monkeypatch):
    """A stream under its equal share releases the remainder to longer ones."""
    monkeypatch.setattr(wasm_module, "BLINT_MAX_WASM_INSTRUCTIONS", 90)
    short = {"instruction_count": 10, "instructions": [{"text": i} for i in range(10)]}
    long_a = {"instruction_count": 80, "instructions": [{"text": i} for i in range(80)]}
    long_b = {"instruction_count": 80, "instructions": [{"text": i} for i in range(80)]}
    report = {"functions": [short, long_a, long_b]}

    assert binary_module.trim_wasm_instruction_streams(report) == 80
    # An equal split would be 30 each, truncating the 10-instruction stream to
    # nothing it needed; instead it keeps all 10 and the other two get 40 each.
    assert len(short["instructions"]) == 10
    assert "instructions_truncated" not in short
    assert len(long_a["instructions"]) == 40
    assert len(long_b["instructions"]) == 40
    assert report["blint_truncation"]["functions_truncated"] == 2


def test_trim_wasm_instruction_streams_records_nothing_when_under_budget(monkeypatch):
    """An untrimmed report carries no truncation block at all."""
    monkeypatch.setattr(wasm_module, "BLINT_MAX_WASM_INSTRUCTIONS", 100)
    report = {"functions": [{"instruction_count": 5, "instructions": [{"text": 1}] * 5}]}
    assert binary_module.trim_wasm_instruction_streams(report) == 0
    assert "blint_truncation" not in report


def test_trim_wasm_instruction_streams_walks_nested_components(monkeypatch):
    monkeypatch.setattr(wasm_module, "BLINT_MAX_WASM_INSTRUCTIONS", 10)
    # Nested component entries keep their core modules at top level.
    report = {
        "functions": [],
        "component": {
            "core_modules": [],
            "nested_components": [
                {
                    "core_modules": [
                        {
                            "functions": [
                                {
                                    "instruction_count": 12,
                                    "instructions": [{"text": i} for i in range(12)],
                                }
                            ]
                        }
                    ]
                }
            ],
        },
    }
    dropped = binary_module.trim_wasm_instruction_streams(report)

    assert dropped == 2
    nested_fn = report["component"]["nested_components"][0]["core_modules"][0]["functions"][0]
    assert len(nested_fn["instructions"]) == 10
    assert nested_fn["instructions_truncated"] == 2
    assert nested_fn["instruction_count"] == 12


def test_trim_wasm_instruction_streams_walks_doubly_nested_components(monkeypatch):
    """A nested component nests further at its own top level, not under "component"."""
    monkeypatch.setattr(wasm_module, "BLINT_MAX_WASM_INSTRUCTIONS", 4)
    deep_fn = {"instruction_count": 6, "instructions": [{"text": i} for i in range(6)]}
    report = {
        "component": {
            "nested_components": [
                {"nested_components": [{"core_modules": [{"functions": [deep_fn]}]}]}
            ]
        }
    }
    assert binary_module.trim_wasm_instruction_streams(report) == 2
    assert len(deep_fn["instructions"]) == 4
    assert deep_fn["instructions_truncated"] == 2


def test_trim_wasm_instruction_streams_visits_aliased_functions_once(monkeypatch):
    """The same dict reachable twice is charged once and keeps a truthful count."""
    monkeypatch.setattr(wasm_module, "BLINT_MAX_WASM_INSTRUCTIONS", 4)
    shared_fn = {"instruction_count": 6, "instructions": [{"text": i} for i in range(6)]}
    report = {
        "functions": [shared_fn],
        "component": {"core_modules": [{"functions": [shared_fn]}]},
    }
    assert binary_module.trim_wasm_instruction_streams(report) == 2
    assert shared_fn["instructions_truncated"] == 2


def test_trim_wasm_instruction_streams_zero_disables(monkeypatch):
    monkeypatch.setattr(wasm_module, "BLINT_MAX_WASM_INSTRUCTIONS", 0)
    report = {
        "functions": [{"instruction_count": 5, "instructions": [{"text": i} for i in range(5)]}]
    }
    assert binary_module.trim_wasm_instruction_streams(report) == 0
    assert len(report["functions"][0]["instructions"]) == 5
    assert "instructions_truncated" not in report["functions"][0]


def wasm_module_ids(wasm_report):
    nodes = (wasm_report.get("call_graph") or {}).get("nodes") or []
    return [node["module_id"] for node in nodes if node.get("module_id") is not None]


def test_build_wasm_callgraph_converts_component_graph():
    wasm_file = TEST_DATA_DIR / "component_minimal.wasm"
    metadata = parse(str(wasm_file))

    callgraph = build_wasm_callgraph(metadata["wasm_report"])

    assert callgraph["version"] == 2
    assert callgraph["node_count"] == len(callgraph["nodes"]) == 2
    assert callgraph["edge_count"] == len(callgraph["edges"]) == 2
    # wasm-tools 2.2 tags component nodes with a core module id, which blint
    # shows as a "module[<id>]::" name prefix.
    prefix = "module[0]::" if wasm_module_ids(metadata["wasm_report"]) else ""
    assert {node["name"] for node in callgraph["nodes"]} == {
        f"{prefix}func[0]",
        f"{prefix}complex_flow",
    }
    exported = next(node for node in callgraph["nodes"] if node["exported"])
    assert exported["name"] == f"{prefix}complex_flow"
    assert exported["address"].startswith("0x")
    kinds = {edge["kind"] for edge in callgraph["edges"]}
    assert kinds == {"direct", "indirect-approx"}
    for edge in callgraph["edges"]:
        assert edge["confidence"] == ("high" if edge["kind"] == "direct" else "low")


def test_build_wasm_callgraph_maps_imports_to_external():
    wasm_report = {
        "functions": [
            {"index": 1, "offset": 64, "name": "main"},
            {"index": 2, "name": "helper"},
        ],
        "call_graph": {
            "nodes": [
                {
                    "index": 0,
                    "name": "",
                    "imported": True,
                    "exported": False,
                    "module": "env",
                    "import_name": "log",
                },
                {"index": 1, "name": "main", "imported": False, "exported": True},
                {"index": 2, "name": "helper", "imported": False, "exported": False},
            ],
            "edges": [
                {"from": 1, "to": 0, "kind": "direct", "offset": 10},
                {"from": 1, "to": 2, "kind": "direct", "offset": 14},
                {"from": 2, "to": 1, "kind": "indirect-approx", "offset": 20},
                {"from": 2, "to": 1, "kind": "indirect-approx", "offset": 30},
            ],
            "node_count": 3,
            "edge_count": 4,
        },
    }

    callgraph = build_wasm_callgraph(wasm_report)

    assert callgraph["node_count"] == 2
    assert [node["name"] for node in callgraph["nodes"]] == ["main", "helper"]
    assert callgraph["nodes"][0]["key"] == "0x40::main"
    assert callgraph["nodes"][0]["exported"] is True
    # Both call sites from helper to main collapse into one counted edge.
    assert callgraph["edges"] == [
        {"src": 0, "dst": 1, "count": 1, "kind": "direct", "confidence": "high"},
        {"src": 1, "dst": 0, "count": 2, "kind": "indirect-approx", "confidence": "low"},
    ]
    # The imported host function becomes an external target, not a node.
    assert callgraph["external"] == [
        {"src": 0, "target": "env::log", "count": 1, "reason": "import", "confidence": "high"}
    ]


def test_build_wasm_callgraph_empty_inputs():
    assert build_wasm_callgraph({}) == {}
    assert build_wasm_callgraph({"call_graph": {}}) == {}
    assert build_wasm_callgraph({"call_graph": {"nodes": [{"index": 0, "imported": True}]}}) == {}


def test_is_shared_library_handles_objects_without_format_attribute():
    class _FakeCoffObject:
        pass

    assert is_shared_library(_FakeCoffObject()) is False


def test_construct_llvm_target_tuple_maps_windows_arm64_aliases():
    metadata = {"binary_type": "PE", "machine_type": "ARM64EC"}

    assert construct_llvm_target_tuple(metadata) == "aarch64-pc-windows-msvc"


def test_parse_skips_disassembly_for_unsupported_lief_objects(monkeypatch, tmp_path):
    fixture = tmp_path / "sample.obj"
    fixture.write_bytes(b"coff")

    class _FakeCoffObject:
        pass

    monkeypatch.setattr("blint.lib.binary.lief.is_oat", lambda _path: False)
    monkeypatch.setattr("blint.lib.binary.lief.is_pe", lambda _path: False)
    monkeypatch.setattr("blint.lib.binary.lief.parse", lambda _path: _FakeCoffObject())

    def _unexpected_disassembly(*_args, **_kwargs):
        raise AssertionError("disassemble_functions should not be called")

    monkeypatch.setattr("blint.lib.binary.disassemble_functions", _unexpected_disassembly)

    metadata = parse(str(fixture), disassemble=True)

    assert metadata["is_shared_library"] is False
    assert "disassembled_functions" not in metadata
    assert metadata["hashes"]["sha256"]


def test_parse_informative_strings_extracts_and_deduplicates_network_hints():
    class _FakeParsed:
        strings = [
            "BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB",
            "bpf_sock_ops_active_established_cb",
            "IP_HDRINCL",
            "harmless_string",
            "127.0.0.1:53",
            "shadow",
            "sniper",
        ]

    informative = parse_informative_strings(_FakeParsed())
    values = [entry["value"] for entry in informative]

    assert "BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB" in values
    assert "IP_HDRINCL" in values
    assert "127.0.0.1:53" in values
    assert "harmless_string" not in values
    assert "shadow" not in values
    assert "sniper" not in values
    assert len(values) == 3


def test_parse_informative_strings_matches_punctuated_indicators_once():
    class _FakeParsed:
        strings = [
            " DNS-over-HTTPS ",
            "dns-over-https",
            "/dev/net/tun0",
            "dns-query endpoint",
            "",
            None,
        ]

    informative = parse_informative_strings(_FakeParsed())
    values = [entry["value"] for entry in informative]

    assert values == ["DNS-over-HTTPS", "/dev/net/tun0", "dns-query endpoint"]
    assert all(entry["category"] == "network_evasion_hint" for entry in informative)


def test_parse_informative_strings_detects_windows_local_elevation_hints():
    class _FakeParsed:
        strings = [
            "NtQuerySystemInformationEx",
            "PsInitialSystemProcess",
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "OpenProcessToken",
            "harmless string",
        ]

    informative = parse_informative_strings(_FakeParsed())

    assert [entry["value"] for entry in informative] == [
        "NtQuerySystemInformationEx",
        "PsInitialSystemProcess",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "OpenProcessToken",
    ]
    assert all(entry["category"] == "windows_local_elevation_hint" for entry in informative)


def test_parse_informative_strings_detects_apple_local_elevation_hints():
    class _FakeParsed:
        strings = [
            "CVE-2026-28952",
            "_zalloc_ro_mut",
            "ucred",
            "cr_uid",
            "TPIDR_EL1",
            "Secure Page Table Monitor",
            "harmless string",
        ]

    informative = parse_informative_strings(_FakeParsed())

    assert [entry["value"] for entry in informative] == [
        "_zalloc_ro_mut",
        "ucred",
        "cr_uid",
        "TPIDR_EL1",
    ]
    assert all(entry["category"] == "apple_local_elevation_hint" for entry in informative)


def test_parse_informative_strings_detects_miniplasma_cloudfilter_hints():
    class _FakeParsed:
        strings = [
            "CfAbortOperation",
            "cldapi.dll",
            r"\\Registry\\User\\.DEFAULT\\Software\\Policies\\Microsoft\\CloudFiles\\BlockedApps",
            "Volatile Environment",
            "MiniPlasmaWERPipe",
            "QueueReporting",
            "harmless CloudFilesBackupSuffix",
        ]

    informative = parse_informative_strings(_FakeParsed())

    assert [entry["value"] for entry in informative] == [
        "CfAbortOperation",
        "cldapi.dll",
        r"\\Registry\\User\\.DEFAULT\\Software\\Policies\\Microsoft\\CloudFiles\\BlockedApps",
        "Volatile Environment",
        "MiniPlasmaWERPipe",
        "QueueReporting",
    ]
    assert all(entry["category"] == "windows_local_elevation_hint" for entry in informative)


def test_parse_informative_strings_reuses_prepared_matchers(monkeypatch):
    class _FakeParsed:
        strings = ["IP_HDRINCL"]

    def _fail_if_recompiled(_catalogs):
        raise AssertionError("informative string catalogs should be reused")

    monkeypatch.setattr(
        binary_module,
        "_prepare_informative_string_catalogs",
        _fail_if_recompiled,
    )

    informative = parse_informative_strings(_FakeParsed())

    assert informative == [{"value": "IP_HDRINCL", "category": "network_evasion_hint"}]


def test_parse_wasm_detects_dos_growth_loop_finding():
    wasm_file = TEST_DATA_DIR / "dos_growth_loop.wasm"
    metadata = parse(str(wasm_file))

    findings = (metadata.get("wasm_analysis") or {}).get("findings") or []
    finding_ids = {finding.get("id") for finding in findings}
    assert "WASM-DOS-003" in finding_ids


def test_parse_macho_symbols_export_info_symbol_is_json_safe():
    class _FakeExportInfo:
        symbol = object()
        kind = "regular"
        flags = "FLAG_A"
        node_offset = 0x10
        address = 0x20

    class _FakeSymbol:
        has_binding_info = False
        value = 0x1000
        demangled_name = "macho_symbol"
        name = "macho_symbol"
        has_export_info = True
        export_info = _FakeExportInfo()
        category = "N_SECT"
        type = "TYPE"
        numberof_sections = 1
        description = "desc"
        origin = "ORIGIN"

    symbols, _ = parse_macho_symbols([_FakeSymbol()])

    assert symbols
    export_info = symbols[0]["export_info"]
    assert export_info
    assert export_info["symbol"] == "macho_symbol"


def test_parse_macho_symbols_records_import_and_export_flags():
    """Undefined symbols are imports, export-trie symbols are exports.

    Regression for the false CHECK_UNUSED_DEPENDENCIES finding on every
    Mach-O in /usr/bin: the parser recorded neither flag, so the dependency
    graph's ``is_imported`` gate silently dropped every Mach-O import and
    link hygiene reported each declared dylib unused. The flags are the
    LIEF category / export-info signals the import-hash path already read.
    """

    def fake_symbol(symbol_category, has_export):
        class _FakeExportInfo:
            symbol = "sym"
            kind = "regular"
            flags = "FLAG_A"
            node_offset = 0x10
            address = 0x20

        class _FakeSymbol:
            has_binding_info = False
            value = 0x1000
            demangled_name = "sym"
            name = "sym"
            has_export_info = has_export
            export_info = _FakeExportInfo() if has_export else None
            category = symbol_category
            type = "TYPE"
            numberof_sections = 1
            description = "desc"
            origin = "ORIGIN"

        return _FakeSymbol()

    symbols, _ = parse_macho_symbols(
        [
            fake_symbol("CATEGORY.UNDEFINED", False),
            fake_symbol("CATEGORY.LOCAL", False),
            fake_symbol("CATEGORY.EXTERNAL", True),
        ]
    )

    assert symbols[0]["is_imported"] is True
    assert symbols[0]["is_exported"] is False
    # Locals are neither.
    assert symbols[1]["is_imported"] is False
    assert symbols[1]["is_exported"] is False
    # EXTERNAL with export info is an export, not an import
    # (__mh_execute_header's shape).
    assert symbols[2]["is_imported"] is False
    assert symbols[2]["is_exported"] is True


@pytest.mark.skipif(
    not (sys.platform == "darwin" and os.path.exists("/usr/bin/git")),
    reason="needs a real Mach-O binary so parse() takes the Mach-O branch",
)
def test_parse_drops_the_private_sdk_map_even_when_a_later_step_raises(monkeypatch, tmp_path):
    """The full SDK attribution map must never reach exported metadata.

    It rides a private key so the dependency graph sees every symbol while
    the exported ``sdk_tbd`` block keeps a capped sample. The in-flow pop was
    on the success path only, but everything from the dependency graph
    onward runs inside ``parse()``'s ``(AttributeError, TypeError,
    ValueError)`` guard -- so a failure there returned metadata still
    carrying the private map, which then gets exported and cached.
    """
    fake_sdk = tmp_path / "SDK"
    (fake_sdk / "usr" / "lib").mkdir(parents=True)
    (fake_sdk / "usr" / "lib" / "libstub.tbd").write_text(
        "--- !tapi-tbd\n"
        "tbd-version:     4\n"
        "targets:         [ arm64-macos ]\n"
        "install-name:    '/usr/lib/libstub.dylib'\n"
        "exports:\n"
        "  - targets:         [ arm64-macos ]\n"
        "    symbols:         [ _stub_export ]\n"
    )

    def _enrich(metadata, _sdk_path):
        metadata["sdk_tbd"] = {"attributed_symbol_count": 1}
        metadata[SDK_ATTRIBUTIONS_KEY] = {"_stub_export": "/usr/lib/libstub.dylib"}
        return metadata["sdk_tbd"]

    def _raise(_metadata):
        raise ValueError("simulated dependency-graph failure")

    monkeypatch.setattr(binary_module, "enrich_macho_sdk_attribution", _enrich)
    monkeypatch.setattr(binary_module, "analyze_import_deps", _raise)

    metadata = binary_module.parse("/usr/bin/git", sdk_path=str(fake_sdk))

    assert SDK_ATTRIBUTIONS_KEY not in metadata
    # The capped public block still survives the failure.
    assert metadata["sdk_tbd"]["attributed_symbol_count"] == 1


def test_build_disassembly_callgraph_metadata_counts_and_external():
    metadata = {
        "disassembled_functions": {
            "0x20::beta": {
                "name": "beta",
                "address": "0x20",
                "direct_calls": [],
            },
            "0x10::alpha": {
                "name": "alpha",
                "address": "0x10",
                "direct_calls": ["beta", "beta", "ext::io", "dup"],
            },
            "0x30::dup": {
                "name": "dup",
                "address": "0x30",
                "direct_calls": [],
            },
            "0x40::dup": {
                "name": "dup",
                "address": "0x40",
                "direct_calls": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["version"] == 2
    assert graph["node_count"] == 4
    assert graph["edge_count"] == 1
    assert graph["nodes"][0]["name"] == "alpha"
    assert graph["nodes"][1]["name"] == "beta"
    assert graph["edges"] == [
        {
            "src": 0,
            "dst": 1,
            "count": 2,
            "kind": "direct",
            "confidence": "high",
        }
    ]
    assert graph["external"] == [
        {
            "src": 0,
            "target": "dup",
            "count": 1,
            "reason": "ambiguous_name",
            "confidence": "low",
        },
        {
            "src": 0,
            "target": "ext::io",
            "count": 1,
            "reason": "symbol_only_miss",
            "confidence": "low",
        },
    ]


def test_build_disassembly_callgraph_metadata_deterministic_for_input_order():
    metadata_a = {
        "disassembled_functions": {
            "0x20::beta": {
                "name": "beta",
                "address": "0x20",
                "direct_calls": [],
            },
            "0x10::alpha": {
                "name": "alpha",
                "address": "0x10",
                "direct_calls": ["beta"],
            },
        }
    }
    metadata_b = {
        "disassembled_functions": {
            "0x10::alpha": {
                "name": "alpha",
                "address": "0x10",
                "direct_calls": ["beta"],
            },
            "0x20::beta": {
                "name": "beta",
                "address": "0x20",
                "direct_calls": [],
            },
        }
    }

    graph_a = build_disassembly_callgraph_metadata(metadata_a)
    graph_b = build_disassembly_callgraph_metadata(metadata_b)

    assert graph_a == graph_b


def test_build_disassembly_callgraph_metadata_prefers_address_targets():
    metadata = {
        "disassembled_functions": {
            "0x10::foo": {
                "name": "foo",
                "address": "0x10",
                "direct_calls": [],
                "direct_call_targets": [
                    {
                        "target_name": "dup",
                        "target_address": "0x30",
                        "raw_operand": "0x30",
                    },
                    {
                        "target_name": "",
                        "target_address": "",
                        "raw_operand": "std::rt::lang_start",
                    },
                ],
            },
            "0x20::dup": {
                "name": "dup",
                "address": "0x20",
                "direct_calls": [],
            },
            "0x30::dup": {
                "name": "dup",
                "address": "0x30",
                "direct_calls": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["edge_count"] == 1
    assert graph["edges"] == [
        {
            "src": 0,
            "dst": 2,
            "count": 1,
            "kind": "direct",
            "confidence": "high",
        }
    ]
    assert graph["external"] == [
        {
            "src": 0,
            "target": "std::rt::lang_start",
            "count": 1,
            "reason": "unresolved",
            "confidence": "low",
        }
    ]


def test_build_disassembly_callgraph_metadata_handles_none_target_name_and_rva():
    metadata = {
        "image_base": 0x100000000,
        "disassembled_functions": {
            "0x100000010::foo": {
                "name": "foo",
                "address": "0x100000010",
                "direct_call_targets": [
                    {
                        "target_name": None,
                        "target_address": "0x30",
                        "raw_operand": "#48",
                    }
                ],
            },
            "0x100000030::bar": {
                "name": "bar",
                "address": "0x100000030",
                "direct_call_targets": [],
            },
        },
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["edge_count"] == 1
    assert graph["edges"] == [
        {
            "src": 0,
            "dst": 1,
            "count": 1,
            "kind": "direct",
            "confidence": "high",
        }
    ]
    assert graph["external"] == []


def test_build_disassembly_callgraph_metadata_preserves_edge_kind():
    metadata = {
        "disassembled_functions": {
            "0x10::foo": {
                "name": "foo",
                "address": "0x10",
                "direct_call_targets": [
                    {
                        "target_name": "bar",
                        "target_address": "0x20",
                        "raw_operand": "0x20",
                        "kind": "tailcall",
                    },
                    {
                        "target_name": "",
                        "target_address": "",
                        "raw_operand": "jmp_target",
                        "kind": "tailcall",
                    },
                ],
            },
            "0x20::bar": {
                "name": "bar",
                "address": "0x20",
                "direct_call_targets": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["edges"] == [
        {
            "src": 0,
            "dst": 1,
            "count": 1,
            "kind": "tailcall",
            "confidence": "medium",
        }
    ]
    assert graph["external"] == [
        {
            "src": 0,
            "target": "jmp_target",
            "count": 1,
            "reason": "unresolved:tailcall",
            "confidence": "low",
        }
    ]


def test_build_disassembly_callgraph_metadata_indirect_hint_reason_and_edge():
    metadata = {
        "disassembled_functions": {
            "0x10::caller": {
                "name": "caller",
                "address": "0x10",
                "direct_call_targets": [
                    {
                        "target_name": "callee",
                        "target_address": "0x20",
                        "target_address_candidates": ["0x20"],
                        "raw_operand": "rax",
                        "kind": "indirect_hint",
                    },
                    {
                        "target_name": "",
                        "target_address": "",
                        "target_address_candidates": [],
                        "raw_operand": "unknown_reg",
                        "kind": "indirect_hint",
                    },
                ],
            },
            "0x20::callee": {
                "name": "callee",
                "address": "0x20",
                "direct_call_targets": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["edges"] == [
        {
            "src": 0,
            "dst": 1,
            "count": 1,
            "kind": "indirect_hint",
            "confidence": "low",
        }
    ]
    assert graph["external"] == [
        {
            "src": 0,
            "target": "unknown_reg",
            "count": 1,
            "reason": "unresolved:indirect_hint",
            "confidence": "low",
        }
    ]


def test_build_disassembly_callgraph_metadata_indirect_hint_links_plt_alias_to_internal():
    metadata = {
        "disassembled_functions": {
            "0x10::caller": {
                "name": "caller",
                "address": "0x10",
                "direct_call_targets": [
                    {
                        "target_name": "callee@plt",
                        "target_address": "",
                        "target_address_candidates": [],
                        "raw_operand": "qword ptr [rip + 0x10]",
                        "kind": "indirect_hint",
                    }
                ],
            },
            "0x20::callee": {
                "name": "callee",
                "address": "0x20",
                "direct_call_targets": [],
            },
            "0x20::callee@plt": {
                "name": "callee@plt",
                "address": "0x20",
                "direct_call_targets": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["edges"] == [
        {
            "src": 0,
            "dst": 1,
            "count": 1,
            "kind": "indirect_hint",
            "confidence": "low",
        }
    ]
    assert graph["external"] == []


def test_build_disassembly_callgraph_metadata_indirect_hint_plt_alias_ambiguity_is_external():
    metadata = {
        "disassembled_functions": {
            "0x10::caller": {
                "name": "caller",
                "address": "0x10",
                "direct_call_targets": [
                    {
                        "target_name": "puts@plt",
                        "target_address": "",
                        "target_address_candidates": [],
                        "raw_operand": "qword ptr [rip + 0x10]",
                        "kind": "indirect_hint",
                    }
                ],
            },
            "0x20::puts_one": {
                "name": "puts",
                "address": "0x20",
                "direct_call_targets": [],
            },
            "0x30::puts_two": {
                "name": "puts",
                "address": "0x30",
                "direct_call_targets": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["edges"] == []
    assert graph["external"] == [
        {
            "src": 0,
            "target": "qword ptr [rip + 0x10]",
            "count": 1,
            "reason": "ambiguous_address:indirect_hint",
            "confidence": "low",
        }
    ]


def test_build_disassembly_callgraph_metadata_collapses_same_address_aliases():
    metadata = {
        "disassembled_functions": {
            "0x10::foo_alias": {
                "name": "foo_alias",
                "address": "0x10",
                "direct_call_targets": [
                    {
                        "target_name": "bar",
                        "target_address": "0x20",
                        "target_address_candidates": ["0x20"],
                        "raw_operand": "0x20",
                        "kind": "direct",
                    }
                ],
            },
            "0x10::foo_main": {
                "name": "foo_main",
                "address": "0x10",
                "direct_call_targets": [],
            },
            "0x20::bar": {
                "name": "bar",
                "address": "0x20",
                "direct_call_targets": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["node_count"] == 2
    assert graph["edges"] == [
        {
            "src": 0,
            "dst": 1,
            "count": 1,
            "kind": "direct",
            "confidence": "high",
        }
    ]
    assert graph["nodes"][0]["aliases"] == ["foo_alias", "foo_main"]


def test_build_disassembly_callgraph_metadata_resolves_target_inside_function_range():
    metadata = {
        "disassembled_functions": {
            "0x10::caller": {
                "name": "caller",
                "address": "0x10",
                "direct_call_targets": [
                    {
                        "target_name": "",
                        "target_address": "0x25",
                        "target_address_candidates": ["0x25"],
                        "raw_operand": "0x25",
                        "kind": "direct",
                    }
                ],
            },
            "0x20::callee": {
                "name": "callee",
                "address": "0x20",
                "direct_call_targets": [],
            },
            "0x30::next_fn": {
                "name": "next_fn",
                "address": "0x30",
                "direct_call_targets": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["edges"] == [
        {
            "src": 0,
            "dst": 1,
            "count": 1,
            "kind": "direct",
            "confidence": "high",
        }
    ]


def test_build_disassembly_callgraph_metadata_canonical_alias_is_deterministic():
    metadata_a = {
        "disassembled_functions": {
            "0x10::zzz": {"name": "zzz", "address": "0x10", "direct_call_targets": []},
            "0x10::aaa": {"name": "aaa", "address": "0x10", "direct_call_targets": []},
        }
    }
    metadata_b = {
        "disassembled_functions": {
            "0x10::aaa": {"name": "aaa", "address": "0x10", "direct_call_targets": []},
            "0x10::zzz": {"name": "zzz", "address": "0x10", "direct_call_targets": []},
        }
    }

    graph_a = build_disassembly_callgraph_metadata(metadata_a)
    graph_b = build_disassembly_callgraph_metadata(metadata_b)

    assert graph_a == graph_b
    assert graph_a["nodes"][0]["name"] == "aaa"
    assert graph_a["nodes"][0]["aliases"] == ["aaa", "zzz"]


def test_build_disassembly_callgraph_metadata_keeps_tied_address_candidates_ambiguous():
    metadata = {
        "disassembled_functions": {
            "0x10::caller": {
                "name": "caller",
                "address": "0x10",
                "direct_call_targets": [
                    {
                        "target_name": "",
                        "target_address": "",
                        "target_address_candidates": ["0x1000", "0x2000"],
                        "raw_operand": "0x1000",
                        "kind": "direct",
                    }
                ],
            },
            "0x1000::func_a": {
                "name": "func_a",
                "address": "0x1000",
                "direct_call_targets": [],
            },
            "0x2000::func_b": {
                "name": "func_b",
                "address": "0x2000",
                "direct_call_targets": [],
            },
        }
    }

    graph = build_disassembly_callgraph_metadata(metadata)

    assert graph["edges"] == []
    assert graph["external"] == [
        {
            "src": 0,
            "target": "0x1000",
            "count": 1,
            "reason": "ambiguous_address",
            "confidence": "low",
        }
    ]


def test_parse_adds_callgraph_when_disassembly_results_exist(monkeypatch):
    if not os.path.exists("/bin/ls"):
        pytest.skip("/bin/ls not available on this host")

    fake_disassembly = {
        "0x10::core::main": {
            "name": "core::main",
            "address": "0x10",
            "direct_calls": ["helper"],
        },
        "0x20::helper": {
            "name": "helper",
            "address": "0x20",
            "direct_calls": [],
        },
    }

    def _fake_disassemble_functions(_parsed_obj, _metadata):
        return fake_disassembly

    monkeypatch.setattr("blint.lib.binary.disassemble_functions", _fake_disassemble_functions)

    metadata = parse("/bin/ls", disassemble=True)

    assert metadata.get("disassembled_functions") == fake_disassembly
    assert metadata.get("callgraph")
    assert metadata["callgraph"]["edge_count"] == 1


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic is not available on windows")
def test_demangle():
    assert (
        demangle_symbolic_name(".rdata$.refptr.__mingw_initltsdrot_force")
        == "__declspec(dllimport) __mingw_initltsdrot_force"
    )
    assert (
        demangle_symbolic_name(
            "_ZN4core3ptr79drop_in_place$LT$alloc..vec..Vec$LT$wast..component..types..VariantCase$GT$$GT$17h41b828a7ca01b8c4E.llvm.12153207245666130899"
        )
        == "core::ptr::drop_in_place<alloc::vec::Vec<wast::component::types::VariantCase>>"
    )
    assert (
        demangle_symbolic_name(
            "_ZN5tokio7runtime4task7harness20Harness$LT$T$C$S$GT$8complete17h79b950493dfd179dE.llvm.3144946739014404372"
        )
        == "tokio::runtime::task::harness::Harness<T,S>::complete"
    )
    assert (
        demangle_symbolic_name(
            "_ZN4core3ptr252drop_in_place$LT$core..result..Result$LT$$LP$alloc..collections..vec_deque..VecDeque$LT$core..result..Result$LT$tokio..fs..read_dir..DirEntry$C$std..io..error..Error$GT$$GT$$C$std..fs..ReadDir$C$bool$RP$$C$tokio..runtime..task..error..JoinError$GT$$GT$17hb2a9b81fd7c41483E.llvm.17332334537075604262"
        )
        == "core::ptr::drop_in_place<core::result::Result<(alloc::collections::vec_deque::VecDeque<core::result::Result<tokio::fs::read_dir::DirEntry,std::io::error::Error>>,std::fs::ReadDir,bool),tokio::runtime::task::error::JoinError>>"
    )
    assert (
        demangle_symbolic_name(
            "_ZN6anyhow5error31_$LT$impl$u20$anyhow..Error$GT$9construct17h41b87edbd45e0d86E.llvm.16823983138386609681"
        )
        == "anyhow::error::<impl anyhow::Error>::construct"
    )
    assert (
        demangle_symbolic_name(".refptr._pcre2_ucd_records_8")
        == "__declspec(dllimport) _pcre2_ucd_records_8"
    )
    assert (
        demangle_symbolic_name(
            "_<alloc::string::String as core::ops::index::Index<core::ops::range::RangeFrom<usize>>>::index::h4be97e660083a1bb"
        )
        == "_<alloc::string::String as core::ops::index::Index<core::ops::range::RangeFrom<usize>>>::index"
    )
    assert (
        demangle_symbolic_name(
            "core::ptr::drop_in_place<&core::option::Option<usize>>::hb70d68c80e72fe43"
        )
        == "core::ptr::drop_in_place<&core::option::Option<usize>>"
    )


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic is not available on windows")
def test_demangle_batch_matches_per_symbol():
    # The batch path must be a pure optimisation: every distinct name resolves
    # to exactly what demangle_symbolic_name would have produced alone. The
    # inputs below cover each branch -- demangler hit, hygiene-only fallback,
    # stacked COFF decoration, and a duplicate that must fan out.
    symbols = [
        "_ZN4core3fmt5Debug3fmt17h1234567890abcdefE",
        "malloc",
        ".rdata$.refptr.__mingw_initltsdrot_force",
        ".refptr._pcre2_ucd_records_8",
        "GCC_except_table42",
        "@feat.00",
        "malloc",
    ]
    demangled = demangle_symbolic_names(symbols)
    assert demangled == {symbol: demangle_symbolic_name(symbol) for symbol in symbols}
    # Duplicates collapse into a single map entry.
    assert len(demangled) == len(set(symbols))


def test_demangle_batch_handles_empty_input():
    assert demangle_symbolic_names([]) == {}


class _StubSymbol:
    """Minimal stand-in for a LIEF COFF/PE symbol."""

    def __init__(self, name="sym", **attributes):
        self.name = name
        self.section = None
        self.value = 0
        self.size = 0
        self.base_type = None
        self.complex_type = None
        self.storage_class = None
        for key, value in attributes.items():
            setattr(self, key, value)


def test_format_symbol_section_index_reads_modern_and_legacy_attributes():
    """LIEF 1.0 renamed COFF Symbol.section_number to section_idx."""
    from blint.lib.binary import format_symbol_section_index

    assert format_symbol_section_index(_StubSymbol(section_idx=3)) == "section<3>"
    # Older LIEF releases only expose the legacy name.
    assert format_symbol_section_index(_StubSymbol(section_number=3)) == "section<3>"
    # section_idx wins when both are present.
    assert (
        format_symbol_section_index(_StubSymbol(section_idx=1, section_number=9)) == "section<1>"
    )
    # Absolute/debug indices are negative but still valid.
    assert format_symbol_section_index(_StubSymbol(section_idx=-2)) == "section<-2>"


def test_format_symbol_section_index_returns_empty_for_unusable_values():
    from blint.lib.binary import format_symbol_section_index

    assert format_symbol_section_index(_StubSymbol()) == ""
    assert format_symbol_section_index(_StubSymbol(section_idx=None)) == ""
    assert format_symbol_section_index(_StubSymbol(section_idx="1")) == ""
    # A bool is an int subclass but is never a section index.
    assert format_symbol_section_index(_StubSymbol(section_idx=True)) == ""


def test_parse_pe_symbols_populates_section_id_without_a_named_section():
    """Regression: every symbol lacking a named section got an empty id.

    On a real Windows binary this silently emptied the id of all 30k symbols
    while logging one caught AttributeError each.
    """
    from blint.lib.binary import parse_pe_symbols

    symbols_list, _ = parse_pe_symbols([_StubSymbol(name="main", section_idx=1)])
    assert symbols_list[0]["id"] == "section<1>"


def test_coerce_to_text_decodes_bytes_strings():
    """LIEF returns bytes for strings that are not valid UTF-8."""
    from blint.lib.utils import coerce_to_text

    assert coerce_to_text("already text") == "already text"
    assert coerce_to_text(b"plain ascii") == "plain ascii"
    assert coerce_to_text("café".encode()) == "café"
    # Undecodable bytes must survive via latin-1 rather than being dropped.
    assert coerce_to_text(b"\xf1\xf9value") == "\xf1\xf9value"
    assert coerce_to_text(bytearray(b"abcdef")) == "abcdef"
    assert coerce_to_text(None) == ""
    assert coerce_to_text(123) == ""


def test_parse_strings_keeps_byte_entries():
    """Regression: 93% of ELF strings were bytes and were silently discarded.

    `"[]" not in s` raises TypeError on bytes, and the per-entry except dropped
    every such string.
    """
    from blint.lib.binary import parse_strings

    class _Stub:
        # High entropy (> SECRET_MIN_ENTROPY) so it survives the value filter,
        # and undecodable as UTF-8 so it arrives as bytes.
        strings = [b"\xf1aB3$xY9-zQ7!mN2#pL5&", "plain-text-value"]

    values = {entry["value"] for entry in parse_strings(_Stub())}
    assert any("aB3$xY9-zQ7" in v for v in values), values


def test_is_string_bearing_section_excludes_code_and_debug():
    from blint.lib.binary import is_string_bearing_section

    class _Section:
        def __init__(self, name):
            self.name = name

    for name in (".rdata", ".data", "__cstring", "__const", ".rodata", "__objc_methname"):
        assert is_string_bearing_section(_Section(name)), name
    # Executable code and DWARF debug sections produce only noise.
    for name in (".text", "__text", ".debug_info", "__debug_str", "/19", ".pdata", ""):
        assert not is_string_bearing_section(_Section(name)), name


def test_binary_strings_falls_back_to_section_scan_without_strings_property():
    """PE and Mach-O have no `strings` property; only ELF does."""
    from blint.lib.binary import binary_strings

    class _Section:
        name = ".rdata"
        content = b"\x00\x01\\\\.\\ThrottleStop\x00short\x00another-visible-string\x00"

    class _PEStub:
        sections = [_Section()]

    values = binary_strings(_PEStub())
    assert "\\\\.\\ThrottleStop" in values
    assert "another-visible-string" in values
    # Below the minimum length, so excluded.
    assert "short" not in values


def test_binary_strings_prefers_the_lief_strings_property():
    from blint.lib.binary import binary_strings

    class _ELFStub:
        strings = ["from-lief"]
        sections = []

    assert binary_strings(_ELFStub()) == ["from-lief"]


def test_binary_strings_extracts_utf16le_windows_text():
    from blint.lib.binary import binary_strings

    class _Section:
        name = ".rdata"
        content = "\\\\.\\ThrottleStop".encode("utf-16-le")

    class _PEStub:
        sections = [_Section()]

    assert "\\\\.\\ThrottleStop" in binary_strings(_PEStub())


def test_coerce_to_text_never_raises_for_any_byte_sequence():
    """The latin-1 fallback must be total, so no decode error reaches a caller.

    latin-1 maps all 256 byte values to codepoints and therefore cannot fail;
    this pins that guarantee against a future change to a lossy codec.
    """
    import itertools

    from blint.lib.utils import coerce_to_text

    for value in range(256):
        assert isinstance(coerce_to_text(bytes([value])), str)
    # Two-byte sequences cover truncated multi-byte UTF-8 introducers.
    for pair in itertools.product((0x00, 0x7F, 0x80, 0xC3, 0xE0, 0xF0, 0xF8, 0xFF), repeat=2):
        assert isinstance(coerce_to_text(bytes(pair)), str)
    # The result must be JSON-serialisable: latin-1 never yields lone surrogates.
    import orjson

    orjson.dumps({"value": coerce_to_text(bytes(range(256)))})


class _FakeLoadConfig:
    def __init__(self, cookie_unused: bool):
        self._cookie_unused = cookie_unused

    def has(self, _flag) -> bool:
        return self._cookie_unused


class _FakePE:
    """Just enough of lief.PE.Binary for _pe_has_canary's two probes."""

    def __init__(self, has_configuration: bool, cookie_unused: bool = False):
        self._has_configuration = has_configuration
        self._load_configuration = _FakeLoadConfig(cookie_unused)

    @property
    def has_configuration(self) -> bool:
        return self._has_configuration

    @property
    def load_configuration(self) -> _FakeLoadConfig:
        return self._load_configuration


def test_pe_has_canary_symbol_evidence_beats_the_guard_flag():
    # An imported stack-protector runtime proves the fact even if the
    # load-config guard flag claims the cookie is unused: the import table
    # is the whole surface a dynamically linked build can call.
    metadata = {"imports": [{"short_name": "__stack_chk_fail"}]}
    assert binary_module._pe_has_canary(_FakePE(False), metadata) is True
    # x86 decorated spelling survives the substring match.
    metadata = {"imports": [{"name": "vcruntime140.dll::@__security_check_cookie@8"}]}
    assert binary_module._pe_has_canary(_FakePE(False), metadata) is True
    # A .symtab definition is not evidence: mingw-w64 links the check
    # functions into every image statically, whether or not any function
    # uses them, so a defined symbol falls through to the load-config
    # source. The call-counting verdict under --disassemble is the
    # evidence path for statically linked runtimes.
    metadata = {"symtab_symbols": [{"short_name": "__security_check_cookie"}]}
    assert binary_module._pe_has_canary(_FakePE(True, True), metadata) is False


def test_pe_has_canary_load_config_verdicts():
    # SECURITY_COOKIE_UNUSED set: a cookie is present but never checked, so
    # the verdict is an explicit False — this is what CHECK_CANARY fires on.
    assert binary_module._pe_has_canary(_FakePE(True, True), {}) is False
    # Guard flag clear: the image performs cookie checks.
    assert binary_module._pe_has_canary(_FakePE(True, False), {}) is True


def test_pe_has_canary_no_evidence_is_none_not_clean():
    # No load configuration and no marker symbol: unknown, deliberately not
    # False and not True, so the rule engine neither fires nor vouches.
    assert binary_module._pe_has_canary(_FakePE(False), {}) is None


class _FakePEImportEntry:
    def __init__(self, name):
        self.name = name
        self.data = 0
        self.iat_value = 0
        self.hint = 0
        self.iat_address = 0


class _FakePEImport:
    def __init__(self, name, entry_names):
        self.name = name
        self.entries = [_FakePEImportEntry(n) for n in entry_names]


def test_pe_dynamic_entries_keep_the_import_directory_order():
    """``dynamic_entries`` must not depend on PYTHONHASHSEED.

    The DLL names were collected in a set, so their order came straight from
    set iteration: two runs of the same blint over the same PE produced
    different metadata bytes and different SBOM dependency refs. It only
    showed on Windows, where a binary links enough sibling DLLs for an order
    to exist at all. First-seen order is the import directory's own.
    """
    imports = [
        _FakePEImport("zeta.dll", ["a", "b"]),
        _FakePEImport("alpha.dll", ["c"]),
        _FakePEImport("mid.dll", ["d"]),
    ]
    _symbols, dll_list = binary_module.parse_pe_imports(imports, 0)
    assert [d["name"] for d in dll_list] == ["zeta.dll", "alpha.dll", "mid.dll"]
    assert all(d["tag"] == "NEEDED" for d in dll_list)


def test_pe_dynamic_entries_deduplicate_at_first_sight():
    # A DLL named by two import descriptors appears once, in the position it
    # was first seen — dropping the dedupe would be a different bug.
    imports = [
        _FakePEImport("zeta.dll", ["a"]),
        _FakePEImport("alpha.dll", ["b"]),
        _FakePEImport("zeta.dll", ["c"]),
    ]
    _symbols, dll_list = binary_module.parse_pe_imports(imports, 0)
    assert [d["name"] for d in dll_list] == ["zeta.dll", "alpha.dll"]


class _FakeELFSymbol:
    def __init__(self, name):
        self.name = name


class _FakeELF:
    """Just enough of lief.ELF.Binary for _elf_has_canary's one probe."""

    def __init__(self, names):
        self.symbols = [_FakeELFSymbol(name) for name in names]


def test_elf_has_canary_marker_symbol_is_true():
    assert binary_module._elf_has_canary(_FakeELF(["main", "__stack_chk_fail"])) is True
    # ICC's cookie object counts as the same evidence.
    assert binary_module._elf_has_canary(_FakeELF(["__intel_security_cookie"])) is True


def test_elf_has_canary_symbols_without_the_marker_are_an_explicit_false():
    """The verdict CHECK_CANARY actually fires on.

    The previous code only assigned ``has_canary`` on a hit — LIEF returns
    None for a missing symbol, so a `-fno-stack-protector` ELF left the key
    unset and the rule, which fires only on an explicit False, read it as
    protected. Every ELF was reported canary-protected.
    """
    assert binary_module._elf_has_canary(_FakeELF(["main", "printf", "puts"])) is False


def test_elf_has_canary_no_symbols_is_none_not_clean():
    # A fully stripped static ELF: nothing to read, so no verdict. Unknown is
    # reported as absent, not as clean.
    assert binary_module._elf_has_canary(_FakeELF([])) is None
    # Entries with no usable name are not evidence that a search happened.
    assert binary_module._elf_has_canary(_FakeELF(["", "   ", None])) is None


# --- Go buildinfo toolchain version -----------------------------------------


def _find_go_toolchain():
    """Locate a Go toolchain or return None.

    ``go`` is frequently absent from non-interactive PATHs (observed on both
    macOS hosts backing this repo, where it only exists at
    /opt/homebrew/bin/go), so the PATH probe is backed up by the known
    install roots rather than trusting one lookup.
    """
    found = shutil.which("go")
    if found:
        return found
    for candidate in (
        "/opt/homebrew/bin/go",
        "/usr/local/bin/go",
        "/usr/local/go/bin/go",
    ):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


_GO_HELLO_SRC = """package main

import "fmt"

func main() {
	fmt.Println("hello, blint")
}
"""

_GO_MODULE_MAIN_SRC = """package main

import (
	"fmt"

	"example.com/blint-fixture/greet"
)

func main() {
	fmt.Println(greet.Hello())
}
"""

_GO_PATHFUL_MAIN_SRC = """package main

import (
	"fmt"

	"example.com/blint-fixture/jsonpath"
)

func main() {
	fmt.Println(jsonpath.Match())
}
"""

_GO_REPLACED_MAIN_SRC = """package main

import (
	"fmt"

	"example.com/blint-fixture/greet"
	"example.com/blint-fixture/upstream"
)

func main() {
	fmt.Println(greet.Hello(), upstream.Name())
}
"""


def _go_build_env():
    """A hermetic environment for fixture builds: no network, no workspace."""
    env = os.environ.copy()
    env.update(
        {
            "GOPROXY": "off",
            "GOWORK": "off",
            "GOFLAGS": "-mod=mod",
        }
    )
    return env


def _go_version_of_toolchain(go_exe, binary):
    """External ground truth: Go's own reference reader, not blint's."""
    result = subprocess.run([go_exe, "version", str(binary)], capture_output=True, text=True)
    line = result.stdout.strip()
    if result.returncode != 0 or ": " not in line:
        pytest.skip(f"go version refused the fixture: {line or result.stderr.strip()}")
    return line.split(": ", 1)[1]


def _go_buildinfo_identity(go_exe, binary):
    """The build's own path and module as `go version -m` reports them."""
    result = subprocess.run([go_exe, "version", "-m", str(binary)], capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"go version -m refused the fixture: {result.stderr.strip()}")
    path = module = None
    for line in result.stdout.splitlines():
        parts = [part for part in line.split("\t") if part]
        if parts[:1] == ["path"] and len(parts) > 1:
            path = parts[1]
        elif parts[:1] == ["mod"] and len(parts) > 1:
            module = parts[1]
    if path is None or module is None:
        pytest.skip(f"go version -m reported no path/module for {binary}")
    return path, module


def _go_version_m_modules(go_exe, binary):
    """The modules in the binary as `go version -m` reports them: replaced
    modules as their replacement, and directories without a version."""
    result = subprocess.run([go_exe, "version", "-m", str(binary)], capture_output=True, text=True)
    if result.returncode != 0:
        pytest.skip(f"go version -m refused the fixture: {result.stderr.strip()}")
    modules = []
    for line in result.stdout.splitlines():
        fields = line.removeprefix("\t").split("\t")
        if fields[0] == "dep":
            modules.append((fields[1], fields[2]))
        elif fields[0] == "=>" and fields[2] == "(devel)":
            modules[-1] = (modules[-1][0], None)
        elif fields[0] == "=>":
            modules[-1] = (fields[1], fields[2])
    return modules


# cmd/go/internal/modload's framing sentinels, used by the synthetic blob
# builder so hand-built fixtures match what a real linker emits.
_GO_INFO_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
_GO_INFO_END = bytes.fromhex("f932433186182072008242104116d8f2")


def _go_uvarint(value):
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def _go_inline_blob(version, modinfo_text):
    """A buildinfo blob in go/src/debug/buildinfo's >= 1.18 inline layout."""
    header = bytearray(b"\xff Go buildinf:")
    header.append(8)  # ptrSize
    header.append(0x2)  # flags: version + modinfo inline
    header += b"\x00" * 16
    framed = _GO_INFO_START + modinfo_text + _GO_INFO_END
    return bytes(header) + _go_uvarint(len(version)) + version + _go_uvarint(len(framed)) + framed


@pytest.fixture(scope="module")
def go_fixtures(tmp_path_factory):
    """Real Go binaries built by the host toolchain, or skip.

    Rule 22: a hand-built byte blob cannot validate a parser of a real
    format, so every positive assertion here runs against binaries the
    installed toolchain produced. The host toolchain also embeds its own
    version, which `go version <binary>` reads back as independent ground
    truth. Skipping when no toolchain exists means the gate did not run on
    that host — it must be reported as skipped, never as passing.
    """
    go_exe = _find_go_toolchain()
    if not go_exe:
        pytest.skip("no Go toolchain available for the buildinfo fixtures")
    env = _go_build_env()
    workdir = Path(tmp_path_factory.mktemp("go-buildinfo"))

    # Module build with one dependency satisfied by a local replace
    # directive, so no network is ever needed.
    module_dir = workdir / "module"
    (module_dir / "greet").mkdir(parents=True)
    (module_dir / "go.mod").write_text(
        "module example.com/blint-fixture\n\n"
        "go 1.18\n\n"
        "require example.com/blint-fixture/greet v1.0.0\n\n"
        "replace example.com/blint-fixture/greet => ./greet\n",
        encoding="utf-8",
    )
    (module_dir / "main.go").write_text(_GO_MODULE_MAIN_SRC, encoding="utf-8")
    (module_dir / "greet" / "go.mod").write_text(
        "module example.com/blint-fixture/greet\n\ngo 1.18\n", encoding="utf-8"
    )
    (module_dir / "greet" / "greet.go").write_text(
        'package greet\n\nfunc Hello() string { return "hi" }\n', encoding="utf-8"
    )
    module_bin = module_dir / "hello-bin"
    result = subprocess.run(
        [go_exe, "build", "-o", str(module_bin), "."],
        cwd=module_dir,
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"host go cannot build the module fixture: {result.stderr.strip()}")

    # Module build with a dependency whose name ends in "path". The buildinfo
    # dep line ("dep\t…/jsonpath\tv1.0.0") used to win over the real path
    # entry under the substring match; a plain fixture module has no such
    # dependency, so this case is constructed deliberately rather than hoped
    # for from a hello-world.
    pathful_dir = workdir / "pathful"
    (pathful_dir / "jsonpath").mkdir(parents=True)
    (pathful_dir / "go.mod").write_text(
        "module example.com/blint-fixture/pathful\n\n"
        "go 1.18\n\n"
        "require example.com/blint-fixture/jsonpath v1.0.0\n\n"
        "replace example.com/blint-fixture/jsonpath => ./jsonpath\n",
        encoding="utf-8",
    )
    (pathful_dir / "main.go").write_text(_GO_PATHFUL_MAIN_SRC, encoding="utf-8")
    (pathful_dir / "jsonpath" / "go.mod").write_text(
        "module example.com/blint-fixture/jsonpath\n\ngo 1.18\n", encoding="utf-8"
    )
    (pathful_dir / "jsonpath" / "jsonpath.go").write_text(
        "package jsonpath\n\nfunc Match() bool { return true }\n", encoding="utf-8"
    )
    pathful_bin = pathful_dir / "pathful-bin"
    result = subprocess.run(
        [go_exe, "build", "-o", str(pathful_bin), "."],
        cwd=pathful_dir,
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"host go cannot build the pathful fixture: {result.stderr.strip()}")

    # Module build with one dependency replaced by another module at another
    # version and one replaced by a directory. The replacement comes from a
    # module proxy on disk, so this needs no network either.
    fork = "example.com/blint-fixture/fork"
    fork_mod = f"module {fork}\n\ngo 1.18\n"
    proxy_dir = workdir / "proxy" / fork / "@v"
    proxy_dir.mkdir(parents=True)
    (proxy_dir / "v1.2.3.info").write_text('{"Version":"v1.2.3"}', encoding="utf-8")
    (proxy_dir / "v1.2.3.mod").write_text(fork_mod, encoding="utf-8")
    with zipfile.ZipFile(proxy_dir / "v1.2.3.zip", "w") as module_zip:
        module_zip.writestr(f"{fork}@v1.2.3/go.mod", fork_mod)
        module_zip.writestr(
            f"{fork}@v1.2.3/upstream.go",
            'package upstream\n\nfunc Name() string { return "fork" }\n',
        )
    replaced_dir = workdir / "replaced"
    shutil.copytree(module_dir / "greet", replaced_dir / "greet")
    (replaced_dir / "go.mod").write_text(
        "module example.com/blint-fixture/replaced\n\n"
        "go 1.18\n\n"
        "require (\n"
        "\texample.com/blint-fixture/greet v1.0.0\n"
        "\texample.com/blint-fixture/upstream v1.9.0\n"
        ")\n\n"
        "replace example.com/blint-fixture/greet => ./greet\n\n"
        f"replace example.com/blint-fixture/upstream => {fork} v1.2.3\n",
        encoding="utf-8",
    )
    (replaced_dir / "main.go").write_text(_GO_REPLACED_MAIN_SRC, encoding="utf-8")
    replaced_bin = replaced_dir / "replaced-bin"
    result = subprocess.run(
        [go_exe, "build", "-modcacherw", "-o", str(replaced_bin), "."],
        cwd=replaced_dir,
        env={
            **env,
            "GOPROXY": (workdir / "proxy").as_uri(),
            "GOSUMDB": "off",
            "GOMODCACHE": str(workdir / "modcache"),
        },
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"host go cannot build the replaced fixture: {result.stderr.strip()}")

    # Module-less build: `go build file.go` outside any module.
    bare_dir = workdir / "bare"
    bare_dir.mkdir()
    (bare_dir / "main.go").write_text(_GO_HELLO_SRC, encoding="utf-8")
    bare_bin = bare_dir / "hello-bare"
    result = subprocess.run(
        [go_exe, "build", "-o", str(bare_bin), "main.go"],
        cwd=bare_dir,
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"host go cannot build the bare fixture: {result.stderr.strip()}")

    # Cross-compiled PE: the Windows layout keeps the blob inside .data, so
    # this is the only fixture that reaches the PE branch of the parser.
    pe_bin = workdir / "hello.exe"
    result = subprocess.run(
        [go_exe, "build", "-o", str(pe_bin), "main.go"],
        cwd=bare_dir,
        env={**env, "GOOS": "windows"},
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"host go cannot cross-compile the PE fixture: {result.stderr.strip()}")

    return {
        "go_exe": go_exe,
        "module_bin": module_bin,
        "pathful_bin": pathful_bin,
        "replaced_bin": replaced_bin,
        "bare_bin": bare_bin,
        "pe_bin": pe_bin,
    }


def test_go_buildinfo_toolchain_version_module_build(go_fixtures):
    deps, formulation = parse_go_buildinfo(lief.parse(str(go_fixtures["module_bin"])))
    ground_truth = _go_version_of_toolchain(go_fixtures["go_exe"], go_fixtures["module_bin"])
    assert formulation["go_version"] == ground_truth
    assert formulation["go_version"].startswith("go")
    assert formulation["path"] == "example.com/blint-fixture"
    assert deps["example.com/blint-fixture/greet"]["version"] == "v1.0.0"


def test_go_buildinfo_toolchain_version_module_less_build(go_fixtures):
    # The old extractor reported "command-line-arguments" here — the path
    # token — because the version glues onto the path entry in the
    # NUL-stripped text.
    deps, formulation = parse_go_buildinfo(lief.parse(str(go_fixtures["bare_bin"])))
    ground_truth = _go_version_of_toolchain(go_fixtures["go_exe"], go_fixtures["bare_bin"])
    assert formulation["go_version"] == ground_truth
    assert formulation["path"] == "command-line-arguments"
    assert deps == {}


def test_go_buildinfo_toolchain_version_pe_cross_compile(go_fixtures):
    deps, formulation = parse_go_buildinfo(lief.parse(str(go_fixtures["pe_bin"])))
    ground_truth = _go_version_of_toolchain(go_fixtures["go_exe"], go_fixtures["pe_bin"])
    assert formulation["go_version"] == ground_truth
    # A bare-file build has no module path; the settings text still parses.
    assert formulation["path"] == "command-line-arguments"
    assert deps == {}
    # `go version -m` reports no mod line for a module-less build, so the
    # module key must not exist at all — absent, not empty.
    assert "module" not in formulation


def test_go_buildinfo_module_matches_oracle_module_build(go_fixtures):
    # The module line is "mod\t<path>\t<version>\t<hash>"; the version and
    # hash used to be glued onto the module name by the remainder-taking
    # split. Assert the identity fields against `go version -m` as oracle.
    deps, formulation = parse_go_buildinfo(lief.parse(str(go_fixtures["module_bin"])))
    path, module = _go_buildinfo_identity(go_fixtures["go_exe"], go_fixtures["module_bin"])
    assert formulation["path"] == path
    assert formulation["module"] == module


def test_go_buildinfo_path_survives_dependency_ending_in_path(go_fixtures):
    # The defect needed a dependency whose name ends in "path": the real
    # path line plus "dep …/jsonpath …" all matched `"path " in line`, and
    # with no break the last match won, so path held the dependency's
    # version and hash. The fixture above deliberately builds one.
    deps, formulation = parse_go_buildinfo(lief.parse(str(go_fixtures["pathful_bin"])))
    path, module = _go_buildinfo_identity(go_fixtures["go_exe"], go_fixtures["pathful_bin"])
    assert formulation["path"] == path
    assert formulation["module"] == module
    assert deps["example.com/blint-fixture/jsonpath"]["version"] == "v1.0.0"


def test_go_buildinfo_keeps_replacements(go_fixtures):
    deps, _ = parse_go_buildinfo(lief.parse(str(go_fixtures["replaced_bin"])))
    assert set(deps) == {"example.com/blint-fixture/greet", "example.com/blint-fixture/upstream"}
    greet = deps["example.com/blint-fixture/greet"]
    assert greet["version"] == "v1.0.0"
    assert greet["replace"] == {
        "path": "./greet",
        "version": None,
        "hash": None,
        "local": True,
    }
    upstream = deps["example.com/blint-fixture/upstream"]
    assert upstream["version"] == "v1.9.0"
    assert upstream["replace"]["path"] == "example.com/blint-fixture/fork"
    assert upstream["replace"]["version"] == "v1.2.3"
    assert upstream["replace"]["hash"].startswith("h1:")


@pytest.mark.parametrize("fixture", ["module_bin", "pathful_bin", "replaced_bin"])
def test_go_components_match_go_version_m(go_fixtures, fixture):
    # The SBOM names what was compiled in, which for a replaced module is the
    # replacement and not the version that go.mod required.
    deps, _ = parse_go_buildinfo(lief.parse(str(go_fixtures[fixture])))
    components = [c.model_dump(mode="json") for c in process_go_dependencies(deps)]
    assert [(c["name"], c["version"]) for c in components] == _go_version_m_modules(
        go_fixtures["go_exe"], go_fixtures[fixture]
    )


def test_go_buildinfo_fallback_when_blob_unreadable(go_fixtures, tmp_path):
    # Force the flattened-text fallback on a real artifact: clear
    # the inline flag byte so the blob reader refuses the section, exactly
    # as a pre-1.18 pointer-layout blob would. Dependencies and build
    # settings still come back from the flattened text, while path, module
    # and go_version stay absent — the identity fields cannot be recovered
    # from flattened text, and absent is the fail-closed answer.
    patched = tmp_path / go_fixtures["pathful_bin"].name
    patched.write_bytes(go_fixtures["pathful_bin"].read_bytes())
    parsed = lief.parse(str(patched))
    section = None
    for name in ("__go_buildinfo", ".go.buildinfo"):
        section = parsed.get_section(name)
        if section and section.size:
            break
    if not (section and section.size):
        pytest.skip("fixture has no readable buildinfo section to patch")
    data = bytearray(patched.read_bytes())
    data[section.offset + 15] &= ~0x2
    patched.write_bytes(bytes(data))
    deps, formulation = parse_go_buildinfo(lief.parse(str(patched)))
    assert deps["example.com/blint-fixture/jsonpath"]["version"] == "v1.0.0"
    assert deps["example.com/blint-fixture/jsonpath"]["replace"] == {
        "path": "./jsonpath",
        "version": None,
        "hash": None,
        "local": True,
    }
    assert "GOARCH" in formulation
    assert "path" not in formulation
    assert "module" not in formulation
    assert "go_version" not in formulation


def test_go_buildinfo_absent_on_non_go_binary(tmp_path):
    # Negative control on a real non-Go binary: no buildinfo section, so no
    # go_version and an empty formulation — the key must not exist at all.
    compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        pytest.skip("no host C compiler available for the non-Go negative fixture")
    source = tmp_path / "plain.c"
    source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    suffix = ".exe" if os.name == "nt" else ""
    binary = tmp_path / f"plain{suffix}"
    result = subprocess.run(
        [compiler, "-O1", "-o", str(binary), str(source)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(f"host cc cannot build the negative fixture: {result.stderr.strip()}")
    deps, formulation = parse_go_buildinfo(lief.parse(str(binary)))
    assert deps == {}
    assert "go_version" not in formulation
    assert formulation == {}


def test_parse_go_toolchain_version_fails_closed_on_unusable_input():
    # The helper, not the format, is under test here: every malformed input
    # must return None so callers leave go_version absent. The
    # positive path against a real artifact is covered by the go_fixtures
    # tests; this synthetic blob only pins the documented byte layout so the
    # fail-closed branches stay exercised on hosts with no Go toolchain.
    version = b"go1.27.1"
    modinfo = b"\x00" * 16 + b"path\texample.com/x\nmod\texample.com/x\tv1.0.0\n" + b"\x00" * 16
    header = bytearray(b"\xff Go buildinf:")
    header.append(8)  # ptrSize
    header.append(0x2)  # flags: version + modinfo inline
    header += b"\x00" * 16  # reserved / former pointer slots
    good = bytes(header)
    good += bytes([len(version)]) + version
    assert len(modinfo) < 128
    good += bytes([len(modinfo)]) + modinfo
    assert parse_go_toolchain_version(good) == "go1.27.1"

    assert parse_go_toolchain_version(b"") is None
    # No magic anywhere: arbitrary section content.
    assert parse_go_toolchain_version(b"not a go binary at all" * 4) is None
    # Pre-1.18 pointer layout: flags bit clear, pointers instead of inline
    # strings. The version lives outside the blob, so the answer is None.
    pointer_layout = bytearray(b"\xff Go buildinf:")
    pointer_layout.append(8)
    pointer_layout.append(0x0)
    pointer_layout += b"\x00\x00\x01\x04\xab\xcd\x00\x00"
    pointer_layout += b"\x00" * 8
    assert parse_go_toolchain_version(bytes(pointer_layout)) is None
    # Truncated header: magic present, less than 32 bytes follow.
    assert parse_go_toolchain_version(good[:20]) is None
    # Truncated content: the length prefix promises more than the buffer
    # holds — cut inside the version string itself.
    assert parse_go_toolchain_version(good[:37]) is None
    # A buffer truncated inside the modinfo tail still yields the version:
    # it is fully contained before the modinfo begins.
    assert parse_go_toolchain_version(good[:-3]) == "go1.27.1"
    # Over-long length prefix: a misread header must not allocate or return
    # garbage.
    absurd = bytearray(good)
    absurd[len(header)] = 0xFF
    absurd[len(header) + 1] = 0xFF
    absurd[len(header) + 2] = 0xFF
    absurd[len(header) + 3] = 0xFF
    assert parse_go_toolchain_version(bytes(absurd)) is None
    # Content that is not a version shape (binary noise after a valid header).
    garbage = bytearray(good)
    garbage[len(header)] = 8
    garbage[len(header) + 1 : len(header) + 9] = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    assert parse_go_toolchain_version(bytes(garbage)) is None


def test_read_go_inline_blob_recovers_framed_modinfo():
    # The synthetic blob pins the documented layout so the framing and field
    # mechanics stay exercised on hosts with no Go toolchain; the
    # go_fixtures tests above are the real-artifact validation. The modinfo
    # text deliberately includes the shapes that were mishandled by the
    # flattened-text reader: a module named "…/mod" (the old split on
    # "mod " kept its version), a dependency named "…/jsonpath", a build
    # value containing "=", and dep lines with missing/empty hash fields.
    version = b"go1.27.1"
    modinfo_text = (
        b"path\texample.com/blint-fixture/pathful\n"
        b"mod\texample.com/mod\tv1.2.3\th1:abcdef\n"
        b"dep\texample.com/Intevation/jsonpath\tv0.0.0-20210407135951-1de76d718b3f\th1:Wl78ApPPB2Wvf\n"
        b"dep\texample.com/no-hash\tv1.0.0\n"
        b"dep\texample.com/empty-hash\tv1.0.0\t\n"
        b"dep\texample.com/lonely\n"
        b"=>\t./local\t(devel)\t\n"
        b"build\t-trimpath=true\n"
        b"build\tDefaultGODEBUG=tracebacklabels=0,x509sslcertoverrideplatform=0\n"
        b"build\tbroken-no-equals\n"
        b"build\t=novalue\n"
        b"mod\t\n"
        b"path\t\n"
    )
    blob = _go_inline_blob(version, modinfo_text)
    got_version, got_modinfo = _read_go_inline_blob(blob)
    assert got_version == "go1.27.1"
    assert got_modinfo == modinfo_text.decode()

    deps = {}
    formulation = {}
    _parse_go_modinfo(got_modinfo, deps, formulation)
    # Identity fields take their own column, never the remainder.
    assert formulation["path"] == "example.com/blint-fixture/pathful"
    assert formulation["module"] == "example.com/mod"
    assert deps["example.com/Intevation/jsonpath"] == {
        "version": "v0.0.0-20210407135951-1de76d718b3f",
        "hash": "h1:Wl78ApPPB2Wvf",
    }
    assert deps["example.com/no-hash"] == {"version": "v1.0.0", "hash": None}
    assert deps["example.com/empty-hash"] == {"version": "v1.0.0", "hash": None}
    # A replacement line belongs to the dependency before it and is not a
    # dependency of its own.
    assert deps["example.com/lonely"] == {
        "version": None,
        "hash": None,
        "replace": {"path": "./local", "version": None, "hash": None, "local": True},
    }
    assert "./local" not in deps
    # The build value is cut at the first "=" only, dash-keys keep the
    # historical "-"-stripped spelling, and malformed lines are skipped.
    assert formulation["DefaultGODEBUG"] == "tracebacklabels=0,x509sslcertoverrideplatform=0"
    assert formulation["trimpath"] == "true"
    assert "broken-no-equals" not in formulation
    assert "novalue" not in formulation


def test_read_go_inline_blob_modinfo_fails_closed():
    # Every unusable modinfo yields None while the version — which precedes
    # it in the blob — still resolves (each field fails on its own).
    version = b"go1.27.1"
    text = b"path\texample.com/x\nmod\texample.com/x\tv1.0.0\n"
    blob = _go_inline_blob(version, text)
    assert _read_go_inline_blob(blob) == ("go1.27.1", text.decode())

    # Framing check: the byte before the end sentinel must be a newline.
    unframed = _GO_INFO_START + b"path\texample.com/x" + _GO_INFO_END
    assert _read_go_inline_blob(_go_inline_blob(version, unframed)) == ("go1.27.1", None)
    # Too short to carry both sentinels and one content byte.
    tiny = _GO_INFO_START + _GO_INFO_END
    assert _read_go_inline_blob(_go_inline_blob(version, tiny)) == ("go1.27.1", None)
    # Content that strips to the empty string is treated as absent.
    newline_only = _GO_INFO_START + b"\n" + _GO_INFO_END
    assert _read_go_inline_blob(_go_inline_blob(version, newline_only)) == ("go1.27.1", None)
    # Truncated inside the modinfo string: the length prefix promises more
    # than the buffer holds, so modinfo is None but the version survives.
    assert _read_go_inline_blob(blob[:-8]) == ("go1.27.1", None)
    # An absurd modinfo length prefix must not be trusted.
    absurd = bytearray(blob)
    absurd[41] = 0xFF
    absurd[42] = 0xFF
    absurd[43] = 0xFF
    absurd[44] = 0xFF
    assert _read_go_inline_blob(bytes(absurd)) == ("go1.27.1", None)


def test_parse_go_buildinfo_text_fallback_is_anchored_and_hardened():
    # The fallback parses only dep and build lines, anchored on their
    # keyword, and must survive malformed lines that used to raise
    # IndexError (a dep with no version, a build line with no "=").
    text = (
        "path example.com/keep-out\n"
        "mod example.com/keep-out v1.0.0 h1:x\n"
        "dep example.com/Intevation/jsonpath v0.0.0-20210407135951-1de76d718b3f h1:Wl78Ap\n"
        "dep example.com/lonely\n"
        "=> ../local dir (devel) \n"
        "build DefaultGODEBUG=tracebacklabels=0,x509sslcertoverrideplatform=0\n"
        "build broken-no-equals\n"
        "build =novalue"
    )
    deps = {}
    formulation = {}
    _parse_go_buildinfo_text(text, deps, formulation)
    assert deps == {
        "example.com/Intevation/jsonpath": {
            "version": "v0.0.0-20210407135951-1de76d718b3f",
            "hash": "h1:Wl78Ap",
        },
        "example.com/lonely": {
            "version": None,
            "hash": None,
            "replace": {"path": "../local dir", "version": None, "hash": None, "local": True},
        },
    }
    # No identity fields from flattened text, ever.
    assert "path" not in formulation
    assert "module" not in formulation
    assert formulation == {"DefaultGODEBUG": "tracebacklabels=0,x509sslcertoverrideplatform=0"}


def test_add_derived_attributes_omits_unrecoverable_go_version():
    # build_info.go_version is absent, not null, when the formulation has no
    # recoverable toolchain version; a determined value is copied through.
    metadata = {"file_path": __file__, "go_formulation": {"path": "example.com/x"}}
    assert "go_version" not in add_derived_attributes(metadata, None)["build_info"]
    metadata["go_formulation"]["go_version"] = "go1.27.1"
    assert add_derived_attributes(metadata, None)["build_info"]["go_version"] == "go1.27.1"


def _pe64_image(machine: int = 0x8664, dll_characteristics: int = 0, subsystem: int = 3) -> bytes:
    """A minimal PE32+ image with parameterized COFF machine, subsystem and
    DLL characteristics, for assertions against blint's own decoders."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", machine, 2, 0, 0, 0, 0xF0, 0x0022)
    optional = bytearray(0xF0)
    struct.pack_into("<H", optional, 0, 0x20B)  # PE32+ magic
    struct.pack_into("<I", optional, 32, 4)
    struct.pack_into("<III", optional, 36, 0x200000, 0x100000, 0x200000)
    struct.pack_into("<H", optional, 68, subsystem)
    struct.pack_into("<H", optional, 70, dll_characteristics)
    struct.pack_into("<I", optional, 92, 16)  # numberOfRvaAndSizes
    return b"".join([bytes(dos), b"PE\x00\x00", coff, bytes(optional)]).ljust(0x400, b"\x00")


def test_parse_pe_dll_characteristics_structured_block(tmp_path):
    # V1: the bitfield decodes through blint's PE-spec table; the value 352
    # is the tier-0 python313.dll bitfield LIEF 1.0 rendered as integers.
    exe_file = tmp_path / "hardened.exe"
    exe_file.write_bytes(_pe64_image(dll_characteristics=352))
    metadata = parse(str(exe_file))

    assert metadata["dll_characteristics_structured"] == {
        "value": 352,
        "flags": ["HIGH_ENTROPY_VA", "DYNAMIC_BASE", "NX_COMPAT"],
        "source": "optional_header",
    }
    # Compat alias: joined form of flags under the long-standing key.
    assert metadata["dll_characteristics"] == "HIGH_ENTROPY_VA, DYNAMIC_BASE, NX_COMPAT"
    assert metadata["machine_type"] == "AMD64"
    assert metadata["machine_type_value"] == 0x8664
    assert metadata["subsystem"] == "WINDOWS_CUI"
    assert metadata["subsystem_value"] == 3
    # aslr no longer contradicts is_pie on a DYNAMIC_BASE image (V1).
    assert metadata["security_properties"]["aslr"] is True
    assert metadata["security_properties"]["pie"] is True


def test_parse_pe_dll_characteristics_absent_flags(tmp_path):
    exe_file = tmp_path / "nosec.exe"
    exe_file.write_bytes(_pe64_image(dll_characteristics=0))
    metadata = parse(str(exe_file))

    assert metadata["dll_characteristics_structured"] == {
        "value": 0,
        "flags": [],
        "source": "optional_header",
    }
    assert metadata["dll_characteristics"] == ""
    assert metadata["security_properties"]["aslr"] is False


def test_parse_pe_dll_characteristics_wdm_driver(tmp_path):
    exe_file = tmp_path / "wdm.sys"
    exe_file.write_bytes(_pe64_image(dll_characteristics=0x2000, subsystem=1))
    metadata = parse(str(exe_file))

    assert metadata["dll_characteristics_structured"]["flags"] == ["WDM_DRIVER"]
    assert metadata["is_driver"] is True
    assert metadata["subsystem"] == "NATIVE"
    assert metadata["subsystem_value"] == 1


def test_parse_pe_machine_type_arm64(tmp_path):
    exe_file = tmp_path / "arm64.exe"
    exe_file.write_bytes(_pe64_image(machine=0xAA64))
    metadata = parse(str(exe_file))

    assert metadata["machine_type"] == "ARM64"
    assert metadata["machine_type_value"] == 0xAA64


def _pe64_image_with_load_config(
    guard_flags: int = 0x100,
    security_cookie: int = 0x180001000,
    ex_dllcharacteristics: int | None = None,
    dll_characteristics: int = 0,
    machine: int = 0x8664,
) -> bytes:
    """A PE32+ image carrying a real load configuration and, optionally, an
    EX_DLLCHARACTERISTICS debug entry — laid out per the naturally-aligned
    IMAGE_LOAD_CONFIG_DIRECTORY64 the Windows SDK headers declare and the
    tier-0 python313.dll bytes confirm (SecurityCookie at +0x58, GuardFlags
    at +0x90)."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 0xF0, 0x0022)
    optional = bytearray(0xF0)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<I", optional, 16, 0x1000)  # AddressOfEntryPoint: into .text
    struct.pack_into("<I", optional, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", optional, 36, 0x200)  # FileAlignment
    struct.pack_into("<H", optional, 68, 3)  # Subsystem: console
    struct.pack_into("<H", optional, 70, dll_characteristics)
    section_raw, section_rva = 0x400, 0x1000
    struct.pack_into("<I", optional, 56, section_rva + section_raw)  # SizeOfImage
    struct.pack_into("<I", optional, 60, section_raw)  # SizeOfHeaders
    struct.pack_into("<Q", optional, 24, 0x180000000)  # ImageBase
    struct.pack_into("<I", optional, 108, 16)  # NumberOfRvaAndSizes
    # Data directories (each 8 bytes, RVA+size) start at optional+112:
    # index 6 = debug, index 10 = load config.
    struct.pack_into("<II", optional, 112 + 6 * 8, section_rva + 0x160, 28)
    struct.pack_into("<II", optional, 112 + 10 * 8, section_rva, 0x140)
    sec_header = struct.pack(
        "<8sIIIIIIHHI", b".text\0\0\0", 0x400, section_rva, 0x400, section_raw, 0, 0, 0, 0,
        0x60000020,
    )
    image = b"".join([bytes(dos), b"PE\x00\x00", coff, bytes(optional), sec_header])
    image = image.ljust(section_raw, b"\x00")

    body = bytearray(section_raw)
    # IMAGE_LOAD_CONFIG_DIRECTORY64, naturally aligned; Size at +0x00.
    struct.pack_into("<I", body, 0x00, 0x140)
    struct.pack_into("<Q", body, 0x58, security_cookie)
    struct.pack_into("<I", body, 0x90, guard_flags)
    if ex_dllcharacteristics is not None:
        # EX_DLLCHARACTERISTICS payload at RVA+0x140, then one
        # IMAGE_DEBUG_DIRECTORY entry (type 20) at RVA+0x160.
        struct.pack_into("<I", body, 0x140, ex_dllcharacteristics)
        struct.pack_into(
            "<IIHHIIII",
            body,
            0x160,
            0, 0, 0, 0,  # Characteristics, TimeDateStamp, versions
            20,  # IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
            4,  # SizeOfData
            section_rva + 0x140,  # AddressOfRawData
            section_raw + 0x140,  # PointerToRawData
        )
    return image + bytes(body)


def test_parse_pe_security_properties_empty_image_records_gaps(tmp_path):
    """Ground rule 32, empty case: an image with no load configuration, no
    debug directory and no signature reports honestly — bitfield answers as
    False, sourced answers omitted, and the blind spots named in
    security_properties_gaps rather than defaulted."""
    exe_file = tmp_path / "empty.exe"
    exe_file.write_bytes(_pe64_image(dll_characteristics=0))
    metadata = parse(str(exe_file))
    properties = metadata["security_properties"]

    # Optional-header answers are computed (False, not omitted).
    assert properties["aslr"] is False
    assert properties["high_entropy_va"] is False
    assert properties["dep"] is False
    assert properties["force_integrity"] is False
    # Load-config, debug-directory and signature answers are omitted.
    for absent in ("cfg", "xfg", "rfg", "gs_canary", "cet_shadow_stack", "debug_info",
                   "enclave", "authenticode_scope"):
        assert absent not in properties, absent
    assert "relro" not in properties
    assert "stripped" not in properties
    gaps = metadata["security_properties_gaps"]
    for gap in ("load_configuration", "debug_info", "cet_shadow_stack",
                "authenticode_scope", "signed_page_hashes"):
        assert gap in gaps, gap

    # And the finding, not just the metadata: the least hardened PE reports
    # every mandatory DLL characteristic.
    from blint.lib.analysis import run_checks

    metadata["exe_type"] = "PE64"
    ids = {r["id"] for r in run_checks(str(exe_file), metadata)}
    assert "CHECK_DLL_CHARACTERISTICS" in ids


def test_parse_pe_security_properties_load_config_guard_flags(tmp_path):
    exe_file = tmp_path / "guarded.exe"
    exe_file.write_bytes(
        _pe64_image_with_load_config(
            guard_flags=0x100 | 0x400 | 0x800000, security_cookie=0x180001000
        )
    )
    properties = parse(str(exe_file))["security_properties"]

    assert properties["cfg"] is True
    assert properties["control_flow_guard"] is True
    assert properties["xfg"] is True
    assert properties["forward_edge_cfi"] is True
    assert properties["rfg"] is False
    assert properties["gs_canary"] is True
    assert properties["canary"] is True
    assert "load_configuration" not in metadata_gaps(parse(str(exe_file)))


def test_parse_pe_security_properties_all_have_a_diff_polarity(tmp_path):
    """Every property the PE path emits must be classified in diff.py.

    A key missing from HARDENING_POLARITY is reported as an unclassified
    change, so losing CastGuard or delay-load IAT protection between two
    builds would read as noise rather than as a hardening regression. The
    fully featured image is the fixture precisely because it emits the widest
    key set; the sparse fixtures above cannot catch an unclassified key.
    """
    from blint.lib.diff import HARDENING_POLARITY

    exe_file = tmp_path / "wide.exe"
    exe_file.write_bytes(
        _pe64_image_with_load_config(
            guard_flags=0x100 | 0x400 | 0x800 | 0x1000 | 0x8000 | 0x800000 | 0x1000000,
            security_cookie=0x180001000,
            ex_dllcharacteristics=0x03,
        )
    )
    properties = parse(str(exe_file))["security_properties"]
    assert len(properties) > 15
    unclassified = sorted(set(properties) - set(HARDENING_POLARITY))
    assert not unclassified


def test_parse_pe_security_properties_gs_canary_cookie_unused(tmp_path):
    """A non-zero cookie with SECURITY_COOKIE_UNUSED set is a computed False,
    not a gap: the source was read and said no."""
    exe_file = tmp_path / "cookie-unused.exe"
    exe_file.write_bytes(
        _pe64_image_with_load_config(guard_flags=0x800, security_cookie=0x1234)
    )
    properties = parse(str(exe_file))["security_properties"]
    assert properties["gs_canary"] is False


def test_parse_pe_security_properties_cet_from_debug_directory(tmp_path):
    """User-mode CET shadow stacks are declared in the EX_DLLCHARACTERISTICS
    debug entry (winnt.h IMAGE_DEBUG_TYPE 20), never in GuardFlags — the
    /guard:ehcont bit blint used to read as CET is a different feature."""
    exe_file = tmp_path / "cet.exe"
    exe_file.write_bytes(_pe64_image_with_load_config(ex_dllcharacteristics=0x03))
    metadata = parse(str(exe_file))
    properties = metadata["security_properties"]

    assert metadata["ex_dllcharacteristics"] == ["CET_COMPAT", "CET_COMPAT_STRICT_MODE"]
    assert properties["cet_shadow_stack"] is True
    assert properties["cet_shadow_stack_strict"] is True

    # A directory without the entry is a computed False: the image makes no
    # CET claim.
    exe_file = tmp_path / "no-cet.exe"
    exe_file.write_bytes(_pe64_image_with_load_config())
    assert parse(str(exe_file))["security_properties"]["cet_shadow_stack"] is False


def test_parse_pe_security_properties_seh_is_x86_only(tmp_path):
    exe_file = tmp_path / "x86.exe"
    exe_file.write_bytes(_pe64_image(machine=0x014C, dll_characteristics=0))
    properties = parse(str(exe_file))["security_properties"]
    assert properties["seh"] is True  # NO_SEH clear: the image uses SEH

    exe_file = tmp_path / "x86-noseh.exe"
    exe_file.write_bytes(_pe64_image(machine=0x014C, dll_characteristics=0x0400))
    properties = parse(str(exe_file))["security_properties"]
    assert properties["seh"] is False

    # ARM64 carries no SafeSEH question at all.
    exe_file = tmp_path / "arm64.exe"
    exe_file.write_bytes(_pe64_image(machine=0xAA64, dll_characteristics=0))
    assert "seh" not in parse(str(exe_file))["security_properties"]


def test_parse_pe_overlay_signature_only_overlay_is_not_evidence(tmp_path):
    """V3 end to end: a signed-shaped image whose overlay is entirely a
    certificate table reports no overlay, low packing likelihood and no
    file_overlay finding; an appended zip classifies and still does not
    raise the likelihood on its own."""
    exe_file = tmp_path / "signed.exe"
    image = _pe64_image_with_load_config()
    # The certificate table at the overlay start: pad the image, then append.
    cert = b"---AUTHENTICODE-PADDING---" * 400
    exe_file.write_bytes(image + cert)
    metadata = parse(str(exe_file))

    overlay_info = metadata["overlay_info"]
    assert overlay_info["security_directory"] is None  # no security directory
    assert overlay_info["size"] == len(cert)
    assert overlay_info["classification"] == "unknown_low_entropy"
    packing = metadata["entropy"]["packing"]
    assert packing["packed_likelihood"] == "low"
    assert "file_overlay" in packing["findings"]
    assert metadata["security_properties"]["packed"] is False

    # A real installer payload (7z SFX magic) classifies and stays
    # non-evidence: the file_overlay finding is reported, the likelihood
    # does not move.
    exe_file = tmp_path / "sfx.exe"
    exe_file.write_bytes(image + b"7z\xbc\xaf'\x1c" + b"\x00" * 8192)
    metadata = parse(str(exe_file))
    packing = metadata["entropy"]["packing"]
    assert packing["overlay_classification"] == "sfx_7z"
    assert packing["packed_likelihood"] == "low"
    assert metadata["security_properties"]["packed"] is False


def metadata_gaps(metadata: dict) -> list:
    return metadata.get("security_properties_gaps") or []


def test_check_packed_fires_on_upx_evidence_and_not_on_classified_overlay():
    """The W0.2 gate, at the check layer: UPX packing evidence still fires
    CHECK_PACKED; a classified overlay alone leaves the check silent."""
    from blint.lib.checks import check_packed

    upx_metadata = {
        "entropy": {
            "packing": {
                "packed_likelihood": "high",
                "packers": ["UPX"],
                "findings": ["packer_section:UPX0", "high_entropy_exec_with_few_imports"],
            }
        }
    }
    result = check_packed("packed.exe", upx_metadata, rule_obj={})
    assert isinstance(result, str) and "UPX" in result

    overlay_only = {
        "entropy": {
            "packing": {
                "packed_likelihood": "low",
                "packers": [],
                "overlay_classification": "zip",
                "findings": ["file_overlay"],
            }
        }
    }
    assert check_packed("installer.exe", overlay_only, rule_obj={}) is True


# --- F1a.1: file-class facts the PIE applicability gate reads ----------------


def test_elf_metadata_exposes_header_type():
    """elf_type names the ELF header type (F1a: PIE/NX applicability)."""
    metadata = parse(str(TEST_DATA_DIR / "fortified-libc-demo.elf"))
    assert metadata.get("elf_type") == "DYN"
    assert metadata.get("interpreter", "").startswith("/lib/ld-")


@pytest.mark.skipif(sys.platform != "darwin", reason="Mach-O filetype probe needs a macOS host binary")
def test_macho_metadata_exposes_filetype():
    metadata = parse("/bin/ls")
    assert metadata.get("macho_filetype") == "EXECUTE"
    # libSystem.B.dylib is a cache stub on modern macOS; libgmalloc is a
    # real on-disk dylib.
    metadata_dylib = parse("/usr/lib/libgmalloc.dylib")
    assert metadata_dylib.get("macho_filetype") == "DYLIB"


def test_macho_arm64_subtypes_keep_distinct_slice_names():
    """macOS 27 system binaries carry an arm64e.x1 slice (subtype 12) beside
    arm64e; it must not be named arm64, and an unknown subtype must not
    collapse into another slice's name."""
    from blint.lib.binary_macho import _macho_arch_name

    assert _macho_arch_name("ARM64", 0) == "arm64"
    assert _macho_arch_name("ARM64", 2) == "arm64e"
    # High bits carry the ABI/ptrauth flags and do not change the name.
    assert _macho_arch_name("ARM64", 0x80000002) == "arm64e"
    assert _macho_arch_name("ARM64", 12) == "arm64e.x1"
    assert _macho_arch_name("ARM64", 7) == "arm64.subtype7"
    assert _macho_arch_name("X86_64", 3) == "x86_64"
    assert _macho_arch_name("X86_64", 8) == "x86_64h"


def test_macho_pac_recognises_the_ptrauth_abi_flag_beyond_lief():
    """LIEF only knows arm64e (subtype 2); arm64e.x1 (12) carries the same
    CPU_SUBTYPE_PTRAUTH_ABI flag and is a PAC slice."""
    from types import SimpleNamespace

    from blint.lib.binary_macho import _macho_has_pac

    def slice_(subtype, lief_says=False, cpu="CPU_TYPE.ARM64"):
        return SimpleNamespace(
            support_arm64_ptr_auth=lief_says,
            header=SimpleNamespace(cpu_type=cpu, cpu_subtype=subtype),
        )

    assert _macho_has_pac(slice_(0x80000002, lief_says=True))
    assert _macho_has_pac(slice_(0x8000000C))
    # The subtype without the ptrauth-ABI flag, plain arm64, and x86_64 are not PAC.
    assert not _macho_has_pac(slice_(0x0000000C))
    assert not _macho_has_pac(slice_(0x0))
    assert not _macho_has_pac(slice_(0x80000003, cpu="CPU_TYPE.X86_64"))


@pytest.mark.skipif(
    sys.platform != "darwin" or shutil.which("codesign") is None, reason="codesign is macOS-only"
)
@pytest.mark.parametrize(
    "system_binary",
    [
        # x86_64 + x86_64h + arm64e + arm64e.x1 on macOS 27
        "/usr/bin/uuidgen",
        # SHA-1 slot-0 CodeDirectory plus a SHA-256 alternate
        "/System/Applications/Automator.app/Contents/MacOS/Automator",
        "/usr/sbin/kextfind",
    ],
)
def test_every_slice_cdhash_matches_codesign_for_that_arch(system_binary):
    """Each slice is addressable by its own arch name, and its cdhash is the
    one codesign reports for that arch in the same run."""
    if not os.path.exists(system_binary):
        pytest.skip(f"{system_binary} not present on this system")
    lipo_archs = subprocess.run(
        ["lipo", "-archs", system_binary], capture_output=True, text=True
    ).stdout.split()
    slices = parse(system_binary).get("slices") or []
    assert sorted(entry["arch"] for entry in slices) == sorted(lipo_archs)
    for entry in slices:
        details = subprocess.run(
            ["codesign", "-dvvv", "--arch", entry["arch"], system_binary],
            capture_output=True,
            text=True,
        ).stderr
        expected = next(
            line.split("=", 1)[1].strip().lower()
            for line in details.splitlines()
            if line.startswith("CDHash=")
        )
        assert entry["code_signature"]["cdhash"] == expected, entry["arch"]


@pytest.mark.skipif(
    sys.platform != "darwin" or shutil.which("codesign") is None, reason="codesign is macOS-only"
)
def test_thin_arm64e_x1_slice_signature_and_disassembly(tmp_path):
    """A thin arm64e.x1 image (lipo -thin from a macOS 27 system binary):
    its effective cdhash matches codesign, and PAuth_LR prologues decode."""
    source = "/System/Applications/Automator.app/Contents/MacOS/Automator"
    if not os.path.exists(source) or "arm64e.x1" not in subprocess.run(
        ["lipo", "-archs", source], capture_output=True, text=True
    ).stdout.split():
        pytest.skip("no arm64e.x1 slice on this system")
    thin = tmp_path / "automator-x1"
    subprocess.run(["lipo", "-thin", "arm64e.x1", source, "-output", str(thin)], check=True)
    expected = next(
        line.split("=", 1)[1].strip().lower()
        for line in subprocess.run(
            ["codesign", "-dvvv", str(thin)], capture_output=True, text=True
        ).stderr.splitlines()
        if line.startswith("CDHash=")
    )
    metadata = parse(str(thin))
    assert metadata["code_signature"]["superblob"]["effective_cdhash"] == expected
    assert metadata["security_properties"]["pac"] is True
    from blint.lib.disassembler import NYXSTONE_AVAILABLE

    if not NYXSTONE_AVAILABLE:
        return
    deep = parse(str(thin), disassemble=True)
    decoded = [
        v for v in (deep.get("disassembled_functions") or {}).values() if v.get("instruction_count")
    ]
    # A function that fails to decode never enters disassembled_functions, so
    # coverage is measured against the function list: without +pauth-lr two
    # thirds failed at their first instruction (pacibsppc) and were dropped.
    assert len(decoded) >= 0.9 * len(deep.get("functions") or [])
