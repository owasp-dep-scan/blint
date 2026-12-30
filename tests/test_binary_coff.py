"""COFF object parsing and Beacon Object File recognition."""

import json
import random
import struct

import pytest

from blint.config import BlintOptions
from blint.lib.analysis import load_default_rules, run_checks
from blint.lib.binary import parse
from blint.lib.binary_coff import (
    SymbolTableReader,
    import_entry,
    read_coff_header,
    read_section_headers,
    recognise_bof,
    split_dynamic_resolution_name,
)
from blint.lib.memsafe.runner import analyze_binary
from blint.lib.review_runner import ReviewRunner
from blint.lib.runners import run_default_mode, run_sbom_mode
from tests.coff_fixtures import (
    AMD64,
    ARM64,
    BSS_FLAGS,
    COMDAT,
    DATA_FLAGS,
    FILE,
    FUNCTION,
    I386,
    NRELOC_OVFL,
    RDATA_FLAGS,
    STATIC,
    TEXT_FLAGS,
    WEAK_EXTERNAL,
    Section,
    Symbol,
    build_coff,
    undefined,
)

RET = {AMD64: b"\xc3", I386: b"\xc3", ARM64: b"\xc0\x03\x5f\xd6"}


@pytest.fixture(autouse=True)
def _rules():
    load_default_rules()


@pytest.fixture
def parse_bytes(tmp_path):
    def run(data: bytes, name: str = "sample.obj", **kwargs) -> dict:
        path = tmp_path / name
        path.write_bytes(data)
        return parse(str(path), **kwargs)

    return run


def _object(machine: int, *imports: str, entry: str = "", bigobj: bool = False) -> bytes:
    symbols = [Symbol(entry, section=1, type=FUNCTION)] if entry else []
    return build_coff(
        machine, [Section(".text", RET[machine])], symbols + undefined(*imports), bigobj
    )


def _names(entries: list[dict]) -> list[str]:
    return [entry["name"] for entry in entries]


# Parsing


@pytest.mark.parametrize(
    "machine, machine_type, triple",
    [
        (AMD64, "AMD64", "x86_64-pc-windows-msvc"),
        (I386, "I386", "i686-pc-windows-msvc"),
        (ARM64, "ARM64", "aarch64-pc-windows-msvc"),
    ],
)
def test_object_identity(parse_bytes, machine, machine_type, triple):
    metadata = parse_bytes(_object(machine, "external_fn", entry="local_fn"))
    assert metadata["binary_type"] == "COFF"
    assert metadata["exe_type"] == "coffobject"
    assert metadata["machine_type"] == machine_type
    assert metadata["machine_type_value"] == machine
    assert metadata["llvm_target_tuple"] == triple
    assert metadata["is_bigobj"] is False
    assert metadata["num_sections"] == 1
    assert metadata["num_symbols"] == 2
    assert metadata["time_date_stamps"] == 0x5F000000
    assert metadata["binary_composition"]["linking_type"] == "relocatable"
    assert metadata["analysis_coverage"]["degradations"] == []
    assert "coff_table_status" not in metadata
    assert "bof" not in metadata


def test_sections_functions_and_imports(parse_bytes):
    sections = [
        Section(".text", b"\x90" * 16 + b"\xc3", relocations=[(1, 7, 4)]),
        Section(".text$mn", b"\xc3", TEXT_FLAGS | COMDAT),
        Section(".a_long_section_name", b"abcd", RDATA_FLAGS),
        Section(".bss", b"", BSS_FLAGS, uninitialized_size=64),
    ]
    symbols = [
        Symbol(".file", section=-2, storage=FILE, aux=(b"sample.c",)),  # records 0 and 1
        Symbol("first", section=1, type=FUNCTION),
        Symbol("second", section=1, value=16, type=FUNCTION, storage=STATIC),
        # Assemblers leave the type out.
        Symbol("untyped", section=2),
        Symbol("table", section=3),
        Symbol("shared", value=8),  # a common block, defined by this object
        Symbol("wanted", type=FUNCTION),
        # A weak reference whose default is "wanted", which is undefined too.
        Symbol("optional", storage=WEAK_EXTERNAL, aux=(b"\x07",)),
    ]
    metadata = parse_bytes(build_coff(AMD64, sections, symbols))
    assert [
        (s["name"], s["raw_size"], s["relocation_count"], s["alignment"])
        for s in metadata["sections"]
    ] == [
        (".text", 17, 1, 16),
        (".text$mn", 1, 0, 16),
        (".a_long_section_name", 4, 0, 4),
        (".bss", 64, 0, 4),
    ]
    assert metadata["sections"][0]["characteristics"] == ["CNT_CODE", "MEM_EXECUTE", "MEM_READ"]
    assert metadata["functions"] == [
        {"index": 0, "name": "first", "section": ".text", "section_index": 1, "section_offset": 0},
        {
            "index": 1,
            "name": "second",
            "section": ".text",
            "section_index": 1,
            "section_offset": 16,
        },
        {
            "index": 2,
            "name": "untyped",
            "section": ".text$mn",
            "section_index": 2,
            "section_offset": 0,
        },
    ]
    assert metadata["imports"] == [
        {"name": "wanted", "short_name": "wanted", "raw_name": "wanted"},
        {"name": "optional", "short_name": "optional", "raw_name": "optional", "weak": True},
    ]
    assert _names(metadata["symtab_symbols"]) == [
        ".file",
        "first",
        "second",
        "untyped",
        "table",
        "shared",
        "wanted",
        "optional",
    ]
    assert metadata["num_symbols"] == 10
    assert metadata["analysis_coverage"]["degradations"] == []


def test_no_offset_is_presented_as_an_image_address(parse_bytes):
    metadata = parse_bytes(_object(AMD64, entry="local_fn"))
    for key in ("sections", "functions", "symtab_symbols"):
        for entry in metadata[key]:
            assert not {"address", "virtual_address", "rva"} & entry.keys()


def test_cpp_names_are_demangled(parse_bytes):
    metadata = parse_bytes(_object(AMD64, "?close@File@@QEAAXXZ", entry="?open@File@@QEAAHH@Z"))
    function = metadata["functions"][0]
    assert function["raw_name"] == "?open@File@@QEAAHH@Z"
    assert "File::open" in function["name"]
    # The import name keeps the linkage spelling: "::" in it means a module.
    assert metadata["imports"][0]["name"] == "?close@File@@QEAAXXZ"
    assert "File::close" in metadata["imports"][0]["short_name"]


def test_names_that_share_the_tail_of_another(parse_bytes):
    """LLVM points ``BeaconPrintf`` into the entry of ``__imp_BeaconPrintf``."""
    data = bytearray(_object(AMD64, "__imp_BeaconPrintf", "SHARED_NAME"))
    strings = len(data) - struct.unpack_from("<I", data, len(data) - 35)[0]
    # 4 + len("__imp_BeaconPrintf\0") + len("SHARED_NAME\0")
    assert strings == len(data) - 35
    struct.pack_into("<I", data, strings - 18 + 4, 4 + len("__imp_"))
    metadata = parse_bytes(bytes(data))
    assert _names(metadata["imports"]) == ["BeaconPrintf", "BeaconPrintf"]
    assert metadata["imports"][1]["raw_name"] == "BeaconPrintf"
    assert "coff_table_status" not in metadata


def test_bigobj(parse_bytes):
    metadata = parse_bytes(_object(AMD64, "__imp_BeaconPrintf", entry="go", bigobj=True))
    assert metadata["binary_type"] == "COFF"
    assert metadata["machine_type"] == "AMD64"
    assert metadata["is_bigobj"] is True
    assert _names(metadata["functions"]) == ["go"]
    assert metadata["bof"]["loader_api"] == ["BeaconPrintf"]
    assert metadata["analysis_coverage"]["degradations"] == []


def test_more_than_65535_relocations(parse_bytes):
    section = Section(".text", RET[AMD64], relocations=[(0, 0, 0)] * 70_000)
    metadata = parse_bytes(build_coff(AMD64, [section], undefined("external_fn")))
    assert metadata["sections"][0]["relocation_count"] == 70_000
    assert metadata["analysis_coverage"]["degradations"] == []


# Image-only properties


@pytest.mark.parametrize("machine", [AMD64, I386, ARM64])
def test_no_hardening_check_reads_an_object(parse_bytes, tmp_path, machine):
    metadata = parse_bytes(
        _object(machine, "__imp_KERNEL32$VirtualAlloc", "__imp_BeaconPrintf", entry="go")
    )
    assert metadata["security_properties"] == {}
    assert metadata["security_properties_scope"] == "relocatable_object"
    assert run_checks(str(tmp_path / "sample.obj"), metadata) == []


def test_disassembly_is_reported_as_not_done(parse_bytes):
    metadata = parse_bytes(_object(AMD64, entry="local_fn"), disassemble=True)
    assert metadata["disassembly_skipped"] == "coff_disassembly_not_supported"
    assert "disassembled_functions" not in metadata
    assert metadata["analysis_coverage"]["degradations"] == ["coff_disassembly_not_supported"]


def test_memory_safety_records_an_object_as_not_assessed(parse_bytes, tmp_path):
    metadata = parse_bytes(_object(AMD64, "strcpy", entry="local_fn"))
    report = analyze_binary(str(tmp_path / "sample.obj"), metadata)
    assert report is not None
    (record,) = report.coverage
    assert record.binary.format == "coff"
    assert record.functions_known == 1
    assert record.functions_analysed == 0
    assert record.not_assessed[0].reason.value == "platform-not-claimed"
    assert report.findings == ()


# Malformed input


def _parse_must_not_raise(parse_bytes, data: bytes) -> dict:
    metadata = parse_bytes(data, disassemble=True)
    assert isinstance(metadata, dict)
    return metadata


def test_truncated_symbol_table_is_named(parse_bytes):
    data = _object(AMD64, "first_external", "second_external", entry="local_fn")
    # The string table and the last symbol record go.
    metadata = _parse_must_not_raise(parse_bytes, data[: 20 + 40 + 1 + 18 * 2])
    assert metadata["binary_type"] == "COFF"
    assert metadata["machine_type"] == "AMD64"
    assert metadata["coff_table_status"] == {"symbols": "partial"}
    assert "coff_symbols_partial" in metadata["analysis_coverage"]["degradations"]


def test_missing_relocations_are_named(parse_bytes):
    data = bytearray(build_coff(AMD64, [Section(".text", b"\xc3")], undefined("external_fn")))
    # The section claims 400 relocations that start at the last byte.
    struct.pack_into("<I", data, 20 + 24, len(data) - 1)
    struct.pack_into("<H", data, 20 + 32, 400)
    metadata = _parse_must_not_raise(parse_bytes, bytes(data))
    assert metadata["binary_type"] == "COFF"
    assert metadata["coff_table_status"] == {"relocations": "partial"}
    assert "coff_relocations_partial" in metadata["analysis_coverage"]["degradations"]


def test_an_overflowed_relocation_count_beyond_the_file_is_named(parse_bytes):
    data = bytearray(
        build_coff(AMD64, [Section(".text", b"\xc3" * 8, relocations=[(0, 0, 4)] * 3)], [])
    )
    # The first record claims 0xFFFFFFFF relocations.
    struct.pack_into("<I", data, struct.unpack_from("<I", data, 20 + 24)[0], 0xFFFFFFFF)
    struct.pack_into("<H", data, 20 + 32, 0xFFFF)
    struct.pack_into("<I", data, 20 + 36, TEXT_FLAGS | NRELOC_OVFL)
    metadata = _parse_must_not_raise(parse_bytes, bytes(data))
    assert metadata["coff_table_status"] == {"relocations": "partial"}


def test_section_headers_are_cut_at_the_end_of_the_file(tmp_path):
    data = bytearray(
        build_coff(AMD64, [Section(".text", b"\xc3" * 4, relocations=[(0, 0, 4)] * 3)], [])
    )
    struct.pack_into("<I", data, 20 + 16, 0xFFFFFFFF)
    struct.pack_into("<H", data, 20 + 32, 0xFFFF)
    path = tmp_path / "claims.obj"
    path.write_bytes(data)
    (header,) = read_section_headers(str(path))
    # The data starts at byte 60. Behind it are 4 + 30 bytes and the empty
    # string table's 4.
    assert (header.raw_size, header.available_size) == (0xFFFFFFFF, 38)
    assert (header.relocation_count, header.available_relocations) == (0xFFFF, 3)


@pytest.mark.parametrize("machine", [AMD64, I386, ARM64])
def test_no_prefix_of_an_object_raises(parse_bytes, machine):
    data = build_coff(
        machine,
        [
            Section(".text", RET[machine], relocations=[(0, 2, 4)]),
            Section(".data", b"x" * 9, DATA_FLAGS),
        ],
        [
            Symbol("go", section=1, type=FUNCTION),
            *undefined("__imp_BeaconPrintf", "KERNEL32$Sleep"),
        ],
    )
    for length in range(len(data)):
        _parse_must_not_raise(parse_bytes, data[:length])


def test_corrupted_bytes_never_raise(parse_bytes):
    data = _object(AMD64, "__imp_BeaconPrintf", "KERNEL32$Sleep", entry="go")
    generator = random.Random(20)
    for _ in range(150):
        damaged = bytearray(data)
        for _ in range(4):
            damaged[generator.randrange(2, len(damaged))] = generator.randrange(256)
        _parse_must_not_raise(parse_bytes, bytes(damaged))


def test_shared_relocation_run_is_refused_from_the_header(parse_bytes):
    """400 sections that all claim the same 65535 records would cost gigabytes."""
    header = struct.pack("<HHIIIHH", AMD64, 400, 0, 0, 0, 0, 0)
    table_end = 20 + 40 * 400
    section = struct.pack(
        "<8sIIIIIIHHI", b".text", 0, 0, 0, 0, table_end, 0, 0xFFFF, 0, TEXT_FLAGS
    )
    data = header + section * 400 + b"\0" * (10 * 0xFFFF)
    metadata = _parse_must_not_raise(parse_bytes, data)
    assert metadata["binary_type"] == "COFF"
    assert metadata["num_sections"] == 400
    assert metadata["sections"] == []
    assert {"coff_sections_unreadable", "coff_symbols_unreadable"} <= set(
        metadata["analysis_coverage"]["degradations"]
    )


@pytest.mark.parametrize(
    "data",
    [
        b"L\x01 is how this line of text starts, and it is not an object.\n",
        struct.pack("<HHIIIHH", AMD64, 0, 0, 0, 0, 0, 0),
        # An optional header belongs to an image.
        struct.pack("<HHIIIHH", AMD64, 1, 0, 0, 0, 0xF0, 0) + b"\0" * 400,
    ],
    ids=["text", "no_sections", "optional_header"],
)
def test_data_with_a_machine_magic_is_not_an_object(parse_bytes, data):
    metadata = parse_bytes(data)
    assert metadata.get("exe_type") != "coffobject"
    assert metadata.get("binary_type") != "COFF"


def test_machine_without_a_name(parse_bytes):
    """MIPS little-endian parses, and no architecture-specific claim follows."""
    metadata = parse_bytes(
        build_coff(0x0166, [Section(".text", b"\0" * 4)], [Symbol("f", section=1, type=FUNCTION)]),
        disassemble=True,
    )
    assert isinstance(metadata, dict)
    assert "disassembled_functions" not in metadata or not metadata["disassembled_functions"]


# Names


@pytest.mark.parametrize(
    "raw_name, i386, expected",
    [
        ("__imp_SECUR32$LsaConnectUntrusted", False, "SECUR32.dll::LsaConnectUntrusted"),
        ("KERNEL32$VirtualAlloc", False, "KERNEL32.dll::VirtualAlloc"),
        ("__imp_ntdll.dll$NtClose", False, "ntdll.dll::NtClose"),
        ("__imp_winspool.drv$OpenPrinterA", False, "winspool.drv::OpenPrinterA"),
        (
            "__imp_api-ms-win-core-file-l1-1-0$CreateFileW",
            False,
            "api-ms-win-core-file-l1-1-0.dll::CreateFileW",
        ),
        ("__imp__KERNEL32$VirtualAlloc@16", True, "KERNEL32.dll::VirtualAlloc"),
        ("_MSVCRT$printf", True, "MSVCRT.dll::printf"),
        ("__imp_@NTDLL$RtlFast@8", True, "NTDLL.dll::RtlFast"),
    ],
)
def test_dynamic_resolution_names(raw_name, i386, expected):
    entry = import_entry(raw_name, i386)
    module, _, function = expected.partition("::")
    assert entry == {
        "name": expected,
        "short_name": function,
        "raw_name": raw_name,
        "module": module,
        "dynamic_function_resolution": True,
    }


@pytest.mark.parametrize(
    "name",
    [
        "$LN3",
        "$unwind$main",
        ".text$mn",
        "__ehhandler$_main",
        "state$1",
        "A$B$C",
        "KERNEL32$",
        "_ZN4core3fmt9Formatter9alternate17h0a1b2c$LT$",
        "?f@?1??g@@YAHXZ@4HA",
        "VirtualAlloc",
    ],
)
def test_names_that_resolve_no_module(name):
    assert split_dynamic_resolution_name(name) is None


@pytest.mark.parametrize(
    "raw_name, i386, expected",
    [
        ("__imp_CreateFileW", False, "CreateFileW"),
        ("__imp__CreateFileW@28", True, "CreateFileW"),
        ("_puts", True, "puts"),
        ("vector@@16", True, "vector"),
        ("_exit", False, "_exit"),
        ("f@8", False, "f@8"),
    ],
)
def test_ordinary_import_names(raw_name, i386, expected):
    entry = import_entry(raw_name, i386)
    assert entry == {"name": expected, "short_name": expected, "raw_name": raw_name}


# Recognition


@pytest.mark.parametrize(
    "machine, imports, entry",
    [
        (AMD64, ("__imp_SECUR32$LsaConnectUntrusted", "__imp_BeaconPrintf"), "go"),
        (I386, ("__imp__SECUR32$LsaConnectUntrusted@4", "__imp__BeaconPrintf"), "_go"),
        (ARM64, ("__imp_SECUR32$LsaConnectUntrusted", "__imp_BeaconPrintf"), "go"),
    ],
)
def test_beacon_object_file(parse_bytes, machine, imports, entry):
    metadata = parse_bytes(_object(machine, *imports, entry=entry))
    assert metadata["bof"] == {
        "basis": ["loader_api", "dynamic_function_resolution"],
        "loader_api": ["BeaconPrintf"],
        "resolved_modules": ["SECUR32.dll"],
        "resolved_function_count": 1,
        "entry_function": entry,
    }
    assert metadata["import_dependencies"]["libraries"]["SECUR32.dll"]["imported_symbols"] == [
        "LsaConnectUntrusted"
    ]
    assert metadata["import_dependencies"]["unattributed_symbol_count"] == 1


@pytest.mark.parametrize(
    "imports, entry, basis",
    [
        (("__imp_BeaconPrintf",), "", ["loader_api"]),
        (("AxDownloadMemory",), "", ["loader_api"]),
        (("__imp_KERNEL32$Sleep",), "", ["dynamic_function_resolution"]),
        (("KERNEL32$Sleep",), "go", ["dynamic_function_resolution"]),
        (("KERNEL32$Sleep", "BeaconOutput"), "", ["loader_api", "dynamic_function_resolution"]),
    ],
)
def test_minimum_evidence(parse_bytes, imports, entry, basis):
    assert parse_bytes(_object(AMD64, *imports, entry=entry))["bof"]["basis"] == basis


@pytest.mark.parametrize(
    "imports, entry",
    [
        ((), "go"),
        (("puts", "__imp_CreateFileW"), "go"),
        # A MODULE$Function name alone could be an identifier with a dollar sign.
        (("KERNEL32$Sleep",), "main"),
        (("toWideChar",), "go"),
        (("BeaconPrintfEx", "beaconprintf", "MyBeaconPrintf", "BeaconLight"), "go"),
        (("state$1", "A$B$C"), "go"),
    ],
)
def test_near_misses_are_not_beacon_object_files(parse_bytes, imports, entry):
    metadata = parse_bytes(_object(AMD64, *imports, entry=entry))
    assert "bof" not in metadata
    assert "BEACON_OBJECT_FILE" not in ReviewRunner().run_review(metadata)


def test_a_loader_that_defines_the_api_is_not_a_beacon_object_file(parse_bytes):
    assert "bof" not in parse_bytes(_object(AMD64, "puts", entry="BeaconPrintf"))


def test_an_i386_entry_point_needs_its_decoration():
    metadata = {
        "machine_type": "I386",
        "imports": [import_entry("_KERNEL32$Sleep@4", True)],
        "functions": [{"name": "go"}],
    }
    assert recognise_bof(metadata) is None
    metadata["functions"] = [{"name": "_go"}]
    assert recognise_bof(metadata)["basis"] == ["dynamic_function_resolution"]


# Reviews


def test_pe_import_rules_apply_to_a_beacon_object_file(parse_bytes):
    metadata = parse_bytes(
        _object(
            AMD64,
            "__imp_KERNEL32$VirtualAllocEx",
            "__imp_KERNEL32$WriteProcessMemory",
            "__imp_KERNEL32$CreateRemoteThread",
            "__imp_KERNEL32$CreateFileW",
            entry="go",
        )
    )
    reviews = ReviewRunner().run_review(metadata)
    assert reviews["BEACON_OBJECT_FILE"] == [
        {"basis": "dynamic_function_resolution", "module": "KERNEL32.dll"},
        {"basis": "entry_function", "function": "go"},
    ]
    assert reviews["WIN_BASE_IO_API"] == [
        {"pattern": "CreateFile", "function": "KERNEL32.dll::CreateFileW"}
    ]
    assert reviews["PROCESS_INJECTION_PRIMITIVES"][0]["stages"] == {
        "remote_allocation": ["virtualallocex"],
        "remote_write": ["writeprocessmemory"],
        "remote_execution": ["createremotethread"],
    }


def test_import_rules_apply_to_a_plain_object(parse_bytes):
    metadata = parse_bytes(_object(I386, "__imp__CreateFileW@28", entry="_local_fn"))
    reviews = ReviewRunner().run_review(metadata)
    assert reviews["WIN_BASE_IO_API"] == [{"pattern": "CreateFile", "function": "CreateFileW"}]
    assert "BEACON_OBJECT_FILE" not in reviews


# Other consumers


def test_crypto_reads_each_symbol_once(parse_bytes):
    metadata = parse_bytes(_object(AMD64, "AES_encrypt", entry="EVP_sha256"))
    records = [(record["name"], record["evidence"]) for record in metadata["crypto"]["algorithms"]]
    assert sorted(records) == [("AES_encrypt", "import"), ("EVP_sha256", "symbol")]


def test_default_mode_and_sbom(tmp_path):
    source = tmp_path / "in"
    source.mkdir()
    (source / "task.obj").write_bytes(
        _object(AMD64, "__imp_SECUR32$LsaConnectUntrusted", "__imp_BeaconPrintf", entry="go")
    )
    reports = tmp_path / "reports"
    run_default_mode(
        BlintOptions(
            src_dir_image=[str(source)],
            reports_dir=str(reports),
            no_reviews=False,
            quiet_mode=True,
        )
    )
    metadata = json.loads((reports / "task.obj-metadata.json").read_text(encoding="utf-8"))
    assert metadata["bof"]["resolved_modules"] == ["SECUR32.dll"]
    reviews = json.loads((reports / "reviews.json").read_text(encoding="utf-8"))["reviews"]
    assert "BEACON_OBJECT_FILE" in {review["id"] for review in reviews}
    assert not (reports / "findings.json").exists()

    output = tmp_path / "bom.json"
    run_sbom_mode(
        BlintOptions(
            src_dir_image=[str(source)],
            sbom_mode=True,
            sbom_output=str(output),
            sbom_output_dir=str(tmp_path),
        )
    )
    bom = json.loads(output.read_text(encoding="utf-8"))
    component = bom["metadata"]["component"]
    assert component["name"] == "task.obj"
    assert {(p["name"], p["value"]) for p in component["properties"]} >= {
        ("internal:binary_type", "COFF"),
        ("internal:machine_type", "AMD64"),
    }


def test_a_section_name_that_is_not_utf8_keeps_the_sections_after_it(parse_bytes):
    data = build_coff(
        AMD64,
        [Section(".text$long_name", b"\xc3"), Section(".rdata", b"abcd", RDATA_FLAGS)],
        [Symbol("go", section=1, type=FUNCTION)],
    ).replace(b".text$long_name", b".text$l\xffng_name")
    metadata = parse_bytes(data)
    assert [section["name"] for section in metadata["sections"]] == [
        ".text$l\\xffng_name",
        ".rdata",
    ]
    assert [function["name"] for function in metadata["functions"]] == ["go"]
    assert "coff_table_status" not in metadata


def _shared_name_object(count: int, length: int, step: int) -> bytes:
    """Symbols whose names all lie in one long string, ``step`` bytes apart."""
    data = bytearray(
        build_coff(
            AMD64,
            [Section(".text", b"\xc3")],
            [Symbol("x" * length)] + [Symbol("abc") for _ in range(count)],
        )
    )
    table = struct.unpack_from("<I", data, 8)[0]
    for index in range(1, count + 1):
        struct.pack_into("<II", data, table + 18 * index, 0, 4 + step * index)
    return bytes(data)


def _listed_name_bytes(metadata: dict) -> int:
    return sum(
        len(entry["name"])
        for key in ("sections", "symtab_symbols", "imports")
        for entry in metadata[key]
    )


@pytest.mark.parametrize("step", [0, 1])
def test_symbols_that_share_a_long_name_are_bounded(parse_bytes, step):
    metadata = parse_bytes(_shared_name_object(4000, 400_000, step))
    assert metadata["coff_table_status"] == {"symbols": "truncated"}
    assert metadata["analysis_coverage"]["degradations"] == ["coff_symbols_truncated"]
    assert max(len(entry["name"]) for entry in metadata["symtab_symbols"]) == 65536
    # Eight times the string table of 400,005 bytes and 4 MiB, for the symbol
    # table and the imports each.
    assert _listed_name_bytes(metadata) <= 2 * (8 * 400_005 + 4 * 1024 * 1024)


def test_sections_that_share_a_long_name_are_bounded(parse_bytes):
    sections = [Section(".text", b"\xc3")] + [Section("/4", b"") for _ in range(4000)]
    metadata = parse_bytes(build_coff(AMD64, sections, [Symbol("y" * 400_000), Symbol("short")]))
    assert metadata["coff_table_status"] == {"sections": "truncated", "symbols": "truncated"}
    assert len(metadata["sections"]) == 4001
    assert _listed_name_bytes(metadata) <= 2 * (8 * 400_005 + 4 * 1024 * 1024)
    # A name that needs no string table is still listed.
    assert [entry["name"] for entry in metadata["imports"]] == ["short"]


def test_a_name_at_the_length_bound_is_whole(parse_bytes):
    metadata = parse_bytes(
        build_coff(AMD64, [Section(".text", b"\xc3")], undefined("z" * 65536, "last_symbol"))
    )
    assert "coff_table_status" not in metadata
    assert [len(entry["name"]) for entry in metadata["imports"]] == [65536, 11]


def test_long_section_name_references(tmp_path):
    path = tmp_path / "names.obj"
    path.write_bytes(build_coff(AMD64, [Section(".text", b"\xc3")], [Symbol("long_section_name")]))
    reader = SymbolTableReader(str(path), read_coff_header(str(path)))
    assert reader.section_name(".text") == ".text"
    assert reader.section_name("/4") == "long_section_name"
    # Base64 with the most significant digit first: E is 4.
    assert reader.section_name("//AAAAAE") == "long_section_name"
    assert reader.section_name("//AAAAAR") == "name"
    assert reader.section_name("/absent") == "/absent"


def _weak(name: str, default: int) -> Symbol:
    """A weak external. Characteristics 3 is IMAGE_WEAK_EXTERN_SEARCH_ALIAS."""
    return Symbol(name, storage=WEAK_EXTERNAL, aux=(struct.pack("<II", default, 3),))


def test_a_weak_definition_is_no_import(parse_bytes):
    metadata = parse_bytes(
        build_coff(
            AMD64,
            [Section(".text", b"\xc3" * 16 + b"\xc3")],
            [
                Symbol("caller", section=1, type=FUNCTION),
                _weak("BeaconPrintf", 3),
                Symbol(".weak.BeaconPrintf.default.caller", section=1, value=16, type=FUNCTION),
            ],
        )
    )
    assert metadata["imports"] == []
    assert "bof" not in metadata
    assert [(f["name"], f["section"], f["section_offset"]) for f in metadata["functions"]] == [
        ("caller", ".text", 0),
        ("BeaconPrintf", ".text", 16),
    ]
    assert [entry["is_imported"] for entry in metadata["symtab_symbols"]] == [False] * 3


def test_a_weak_reference_stays_an_import(parse_bytes):
    metadata = parse_bytes(
        build_coff(
            AMD64,
            [Section(".text", b"\xc3")],
            [
                _weak("BeaconPrintf", 2),
                Symbol(".weak.BeaconPrintf.default.caller", section=-1),
                # A default that is itself undefined, and one that names itself.
                _weak("weak_alias", 5),
                Symbol("strong_external"),
                _weak("circular", 6),
            ],
        )
    )
    assert [(entry["name"], entry.get("weak")) for entry in metadata["imports"]] == [
        ("BeaconPrintf", True),
        ("weak_alias", True),
        ("strong_external", None),
        ("circular", True),
    ]
    assert metadata["bof"]["loader_api"] == ["BeaconPrintf"]


@pytest.mark.parametrize(
    "name",
    [
        "OBJC_CLASS_$_NSObject",
        "OBJC_METACLASS_$_NSObject",
        "OBJC_IVAR_$_NSObject",
        "OBJC_EHTYPE_$_NSObject",
    ],
)
def test_objective_c_symbols_name_no_module(parse_bytes, name):
    assert split_dynamic_resolution_name(name) is None
    metadata = parse_bytes(_object(AMD64, f"__imp_{name}"))
    assert metadata["imports"][0]["name"] == name
    assert "bof" not in metadata
