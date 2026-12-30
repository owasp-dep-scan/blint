"""Relocation arithmetic, layout and disassembly of COFF objects.

The expected values of the arithmetic tests are worked out by hand from the
relocation tables in Microsoft's "PE Format" specification.
"""

import struct

import lief
import pytest

from blint.lib.analysis import load_default_rules
from blint.lib.binary import parse
from blint.lib.binary_coff import add_coff_metadata
from blint.lib.coff_image import (
    IMAGE_BASE,
    CoffImage,
    RelocationError,
    _Target,
    apply_relocation,
    stated_convention,
)
from blint.lib.memsafe.runner import analyze_binary
from blint.lib.review_runner import ReviewRunner
from tests.coff_fixtures import (
    AMD64,
    ARM64,
    BSS_FLAGS,
    COMDAT,
    DATA_FLAGS,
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

BASE = 0x2B000000
SITE = 0x2B002010
TARGET = _Target(0x2B003456, 7, 0x456)


def test_image_base():
    assert IMAGE_BASE == BASE


def _apply(machine, kind, field: bytes, target=TARGET, site=SITE) -> bytes:
    data = bytearray(b"\xee\xee" + field + b"\xee\xee")
    apply_relocation(machine, kind, data, 2, site, target)
    assert data[:2] == data[-2:] == b"\xee\xee"
    return bytes(data[2:-2])


def _word(value: int) -> bytes:
    return struct.pack("<I", value & 0xFFFFFFFF)


# Relocation arithmetic


@pytest.mark.parametrize(
    "machine, kind, field, expected",
    [
        # AMD64
        (AMD64, 0x01, struct.pack("<Q", 0x10), struct.pack("<Q", 0x2B003466)),  # ADDR64
        (AMD64, 0x02, _word(0x10), _word(0x2B003466)),  # ADDR32
        (AMD64, 0x03, _word(0x10), _word(0x3466)),  # ADDR32NB
        # 0x2B003456 - (0x2B002010 + 4) = 0x1442
        (AMD64, 0x04, _word(0), _word(0x1442)),  # REL32
        (AMD64, 0x04, _word(-4), _word(0x143E)),
        (AMD64, 0x05, _word(0), _word(0x1441)),  # REL32_1
        (AMD64, 0x06, _word(0), _word(0x1440)),  # REL32_2
        (AMD64, 0x07, _word(0), _word(0x143F)),  # REL32_3
        (AMD64, 0x08, _word(0), _word(0x143E)),  # REL32_4
        (AMD64, 0x09, _word(0), _word(0x143D)),  # REL32_5
        (AMD64, 0x0A, b"\0\0", b"\x07\0"),  # SECTION
        (AMD64, 0x0B, _word(4), _word(0x45A)),  # SECREL
        # I386
        (I386, 0x06, _word(8), _word(0x2B00345E)),  # DIR32
        (I386, 0x07, _word(8), _word(0x345E)),  # DIR32NB
        (I386, 0x0A, b"\0\0", b"\x07\0"),  # SECTION
        (I386, 0x0B, _word(0), _word(0x456)),  # SECREL
        (I386, 0x14, _word(0), _word(0x1442)),  # REL32
        # ARM64
        (ARM64, 0x01, _word(2), _word(0x2B003458)),  # ADDR32
        (ARM64, 0x02, _word(2), _word(0x3458)),  # ADDR32NB
        (ARM64, 0x08, _word(0), _word(0x456)),  # SECREL
        (ARM64, 0x0D, b"\0\0", b"\x07\0"),  # SECTION
        (ARM64, 0x0E, struct.pack("<Q", 2), struct.pack("<Q", 0x2B003458)),  # ADDR64
        (ARM64, 0x11, _word(0), _word(0x1442)),  # REL32
    ],
)
def test_data_and_x86_relocations(machine, kind, field, expected):
    assert _apply(machine, kind, field) == expected


@pytest.mark.parametrize(
    "kind, word, target, expected",
    [
        # bl to 0x2B003450: (0x3450 - 0x2010) / 4 = 0x510
        (0x03, 0x94000000, 0x2B003450, 0x94000510),  # BRANCH26
        # An addend of one instruction.
        (0x03, 0x94000001, 0x2B003450, 0x94000511),
        # Backwards: (0x2000 - 0x2010) / 4 = -4
        (0x03, 0x94000000, 0x2B002000, 0x97FFFFFC),
        # cbz x1: the 19-bit field starts at bit 5, 0x510 << 5 = 0xA200
        (0x0F, 0xB4000001, 0x2B003450, 0xB400A201),  # BRANCH19
        # tbz w2, #0: the 14-bit field starts at bit 5
        (0x10, 0x36000002, 0x2B003450, 0x3600A202),  # BRANCH14
        # adrp x0: 0x2B003 - 0x2B002 = 1 page, low bits in 30:29
        (0x04, 0x90000000, 0x2B003450, 0xB0000000),  # PAGEBASE_REL21
        # adrp with an addend of 0xC00 bytes: 0x2B004050 is 2 pages on
        (0x04, 0x90006000, 0x2B003450, 0xD0000000),
        # adr x0: 0x3450 - 0x2010 = 0x1440 = 0b1_0100_0100_0000
        (0x05, 0x10000000, 0x2B003450, 0x1000A200),  # REL21
        # add x0, x0, #0x450, bits 21:10
        (0x06, 0x91000000, 0x2B003450, 0x91114000),  # PAGEOFFSET_12A
        # add with addend 0xC00: 0x450 + 0xC00 = 0x1050, low 12 bits 0x050
        (0x06, 0x91300000, 0x2B003450, 0x91014000),
        # ldr x0, [x0, #0x450]: scaled by 8, 0x8A
        (0x07, 0xF9400000, 0x2B003450, 0xF9422800),  # PAGEOFFSET_12L
        # ldrb w0: not scaled
        (0x07, 0x39400000, 0x2B003451, 0x39514400),
        # ldr q0: scaled by 16, 0x45
        (0x07, 0x3DC00000, 0x2B003450, 0x3DC11400),
    ],
)
def test_arm64_instruction_relocations(kind, word, target, expected):
    assert _apply(ARM64, kind, _word(word), _Target(target)) == _word(expected)


@pytest.mark.parametrize(
    "kind, word, expected",
    [
        (0x09, 0x91000000, 0x911E0000),  # SECREL_LOW12A: 0x780
        (0x0A, 0x91400000, 0x91404800),  # SECREL_HIGH12A: 0x12
        (0x0B, 0xF9400000, 0xF943C000),  # SECREL_LOW12L: 0x780 / 8 = 0xF0
    ],
)
def test_arm64_section_relative_relocations(kind, word, expected):
    target = _Target(0x2B014780, 3, 0x12780)
    assert _apply(ARM64, kind, _word(word), target) == _word(expected)


@pytest.mark.parametrize(
    "machine, kind, target, reason",
    [
        (AMD64, 0x0D, TARGET, "unknown_type"),  # TOKEN
        (AMD64, 0x7777, TARGET, "unknown_type"),
        (I386, 0x04, TARGET, "unknown_type"),
        (AMD64, 0x02, _Target(0x1_0000_0000), "out_of_range"),
        (AMD64, 0x04, _Target(0x2_0000_0000), "out_of_range"),
        (AMD64, 0x0B, _Target(0x2B001000), "target_unavailable"),
        (ARM64, 0x03, _Target(SITE + (1 << 27)), "out_of_range"),
        (ARM64, 0x0F, _Target(SITE + (1 << 20)), "out_of_range"),
        (ARM64, 0x10, _Target(SITE + (1 << 15)), "out_of_range"),
        (ARM64, 0x03, _Target(SITE + 2), "out_of_range"),
        (ARM64, 0x05, _Target(SITE + (1 << 20)), "out_of_range"),
    ],
)
def test_relocations_that_cannot_be_applied(machine, kind, target, reason):
    data = bytearray(8)
    with pytest.raises(RelocationError, match=reason):
        apply_relocation(machine, kind, data, 0, SITE, target)
    assert data == bytearray(8)


def test_a_misaligned_load_offset_is_not_rounded():
    data = bytearray(_word(0xF9400000))
    with pytest.raises(RelocationError, match="out_of_range"):
        apply_relocation(ARM64, 0x07, data, 0, SITE, _Target(0x2B003454))


@pytest.mark.parametrize("offset", [-1, 5, 6, 1 << 31])
def test_a_site_outside_its_section(offset):
    data = bytearray(8)
    with pytest.raises(RelocationError, match="site_outside_section"):
        apply_relocation(AMD64, 0x04, data, offset, SITE, TARGET)


def test_absolute_type_does_nothing():
    assert _apply(AMD64, 0, b"\x01\x02\x03\x04") == b"\x01\x02\x03\x04"


@pytest.mark.parametrize(
    "raw_name, expected",
    [
        ("__imp__ReadFile@20", {"decorated_name": "_ReadFile@20", "callee_pop_bytes": 20}),
        ("_SECUR32$LsaClose@4", {"decorated_name": "_SECUR32$LsaClose@4", "callee_pop_bytes": 4}),
        # The callee of f(int) pops nothing, and the callee of f(float) pops
        # four bytes. Both are named @f@4, and f(__int64) is @f@8.
        ("@f@4", {"decorated_name": "@f@4"}),
        ("@f@8", {"decorated_name": "@f@8"}),
        ("__imp_@f@12", {"decorated_name": "@f@12"}),
        ("@f@0", {"decorated_name": "@f@0", "callee_pop_bytes": 0}),
        # vectorcall passes in registers too, and the name does not say what.
        ("vector@@16", {"decorated_name": "vector@@16"}),
        ("_vector@@16", {"decorated_name": "_vector@@16"}),
        ("_printf", {"callee_pop_bytes": 0}),
        ("?f@@YAXXZ", {}),
        ("plain", {}),
        ("plain@8", {}),
    ],
)
def test_what_a_decorated_name_states(raw_name, expected):
    assert stated_convention(raw_name) == expected


# Layout


@pytest.fixture
def lay_out(tmp_path):
    def run(data: bytes) -> tuple[CoffImage, dict]:
        path = tmp_path / "layout.obj"
        path.write_bytes(data)
        parsed = lief.parse(str(path))
        metadata = add_coff_metadata(str(path), {}, parsed)
        return CoffImage(str(path), metadata), metadata

    return run


def _read(image: CoffImage, address: int, size: int) -> bytes:
    return bytes(image.binary.get_content_from_virtual_address(address, size))


def test_sections_get_their_own_addresses(lay_out):
    image, _ = lay_out(
        build_coff(
            AMD64,
            [
                Section(".text$a", b"\xc3" * 5, TEXT_FLAGS | COMDAT),
                Section(".rdata", b"text\0", RDATA_FLAGS),
                Section(".text$b", b"\xc3" * 5, TEXT_FLAGS | COMDAT),
                Section(".bss", b"", BSS_FLAGS, uninitialized_size=32),
                # Directives are for the linker and are not loaded.
                Section(".drectve", b"/DEFAULTLIB:x", 0x00100A00),
            ],
            [],
        )
    )
    layout = image.describe()
    assert layout["synthetic_addresses"] is True
    assert layout["image_base"] == "0x2b000000"
    assert layout["sections"] == [
        {"section_index": 1, "address": "0x2b001000", "size": 5},
        {"section_index": 2, "address": "0x2b002000", "size": 5},
        {"section_index": 3, "address": "0x2b001010", "size": 5},
        {"section_index": 4, "address": "0x2b003000", "size": 32},
    ]
    assert layout["relocations_skipped"] == {}
    # The gap is filled with breakpoints, not with zeros that decode as code.
    assert _read(image, 0x2B001000, 21) == b"\xc3" * 5 + b"\xcc" * 11 + b"\xc3" * 5


def test_skipped_relocations_are_counted_and_leave_the_bytes(lay_out):
    code = b"\xe8\0\0\0\0" * 5 + b"\xc3"
    image, _ = lay_out(
        build_coff(
            AMD64,
            [
                Section(
                    ".text",
                    code,
                    relocations=[
                        (1, 0, 0x04),  # applied
                        (6, 0, 0x55),  # no such type
                        (24, 0, 0x04),  # runs past the end of the section
                        (11, 99, 0x04),  # no such symbol
                        (16, 1, 0x04),  # a section that is not there
                    ],
                )
            ],
            [Symbol("external"), Symbol("lost", section=9)],
        )
    )
    layout = image.describe()
    assert layout["relocations_applied"] == 1
    assert layout["relocations_skipped"] == {
        "site_outside_section": 1,
        "target_unavailable": 2,
        "unknown_type": 1,
    }
    assert _read(image, 0x2B002005, 21) == code[5:]


def test_more_than_65535_relocations(lay_out):
    """The first record of an overflowing table holds the count, not a site."""
    count = 70_000
    section = Section(
        ".data",
        b"\0" * (8 * count),
        RDATA_FLAGS,
        relocations=[(8 * n, 0, 0x01) for n in range(count)],
    )
    image, _ = lay_out(
        build_coff(AMD64, [section], [Symbol("start", section=1, value=8, storage=STATIC)])
    )
    assert image.describe()["relocations_applied"] == count
    assert image.describe()["relocations_skipped"] == {}
    assert _read(image, 0x2B001000 + 8 * (count - 1), 8) == struct.pack("<Q", 0x2B001008)


def test_common_symbols_and_absolute_values(lay_out):
    image, _ = lay_out(
        build_coff(
            AMD64,
            [Section(".data", b"\0" * 24, RDATA_FLAGS, [(0, 0, 1), (8, 1, 1), (16, 2, 1)])],
            [
                Symbol("shared", value=40),
                Symbol("other", value=8),
                Symbol("constant", section=-1, value=0x1234),
            ],
        )
    )
    # .bss follows .data, and the second block starts at the next 16 bytes.
    assert struct.unpack("<QQQ", _read(image, 0x2B001000, 24)) == (0x2B002000, 0x2B002030, 0x1234)
    assert image.imports == {}


# Disassembly


@pytest.fixture
def disassemble(tmp_path):
    def run(data: bytes) -> dict:
        path = tmp_path / "code.obj"
        path.write_bytes(data)
        return parse(str(path), disassemble=True)

    return run


def _records(metadata: dict) -> dict[str, dict]:
    return {record["name"]: record for record in metadata["disassembled_functions"].values()}


def _arguments(metadata: dict) -> list[tuple]:
    return [
        (entry["callee"], entry["argument"], entry["value"], entry.get("string"))
        for entry in metadata.get("call_site_arguments", [])
    ]


LOOKUP = "SECUR32.dll::LsaLookupAuthenticationPackage"

AMD64_CALLER = (
    b"\x48\x83\xec\x28"  # sub rsp, 40
    b"\x31\xc9"  # xor ecx, ecx
    b"\x48\x8d\x15\0\0\0\0"  # lea rdx, [rip + "Kerberos"]
    b"\xff\x15\0\0\0\0"  # call [rip + __imp_SECUR32$...]
    b"\xb9\x07\0\0\0"  # mov ecx, 7
    b"\xe8\0\0\0\0"  # call helper
    b"\xe8\0\0\0\0"  # call external_fn
    b"\x48\x83\xc4\x28"  # add rsp, 40
    b"\xc3"  # ret
)
I386_CALLER = (
    b"\x6a\0"  # push 0
    b"\x68\0\0\0\0"  # push offset "Kerberos"
    b"\x6a\0"  # push 0
    b"\xff\x15\0\0\0\0"  # call [__imp__SECUR32$...@12]
    b"\x6a\x07"  # push 7
    b"\xe8\0\0\0\0"  # call _helper
    b"\x83\xc4\x04"  # add esp, 4
    b"\xe8\0\0\0\0"  # call _external_fn
    b"\xc3"  # ret
)
ARM64_CALLER = struct.pack(
    "<12I",
    0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
    0xD2800000,  # mov x0, #0
    0x90000001,  # adrp x1, "Kerberos"
    0x91000021,  # add x1, x1, :lo12:"Kerberos"
    0x90000008,  # adrp x8, __imp_SECUR32$...
    0xF9400108,  # ldr x8, [x8, :lo12:__imp_SECUR32$...]
    0xD63F0100,  # blr x8
    0x528000E0,  # mov w0, #7
    0x94000000,  # bl helper
    0x94000000,  # bl external_fn
    0xA8C17BFD,  # ldp x29, x30, [sp], #16
    0xD65F03C0,  # ret
)

# Per machine: the caller, its relocations against symbols 1 to 4, a helper
# that only returns, and the symbol prefix of C names.
CALLERS = {
    AMD64: (
        AMD64_CALLER,
        [(9, 1, 0x04), (15, 2, 0x04), (25, 3, 0x04), (30, 4, 0x04)],
        b"\xc3",
        "",
    ),
    I386: (
        I386_CALLER,
        [(3, 1, 0x06), (11, 2, 0x06), (18, 3, 0x14), (26, 4, 0x14)],
        b"\xc3",
        "_",
    ),
    ARM64: (
        ARM64_CALLER,
        [(8, 1, 0x04), (12, 1, 0x06), (16, 2, 0x04), (20, 2, 0x07), (32, 3, 0x03), (36, 4, 0x03)],
        b"\xc0\x03\x5f\xd6",
        "",
    ),
}


def _caller_object(machine: int) -> bytes:
    """A caller and a helper in COMDAT sections of their own, and a string."""
    code, relocations, helper, prefix = CALLERS[machine]
    suffix = "@12" if machine == I386 else ""
    return build_coff(
        machine,
        [
            Section(".text", code, TEXT_FLAGS | COMDAT, relocations),
            Section(".text", helper, TEXT_FLAGS | COMDAT),
            Section(".rdata", b"\0\0\0\0Kerberos\0", RDATA_FLAGS),
        ],
        [
            Symbol(f"{prefix}go", section=1, type=FUNCTION),
            Symbol("$SG1", section=3, value=4, storage=STATIC),
            Symbol(f"__imp_{prefix}SECUR32$LsaLookupAuthenticationPackage{suffix}"),
            Symbol(f"{prefix}helper", section=2, type=FUNCTION),
            Symbol(f"{prefix}external_fn", type=FUNCTION),
        ],
    )


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("machine", [AMD64, I386, ARM64])
def test_calls_and_strings_resolve(disassemble, machine):
    metadata = disassemble(_caller_object(machine))
    prefix = "_" if machine == I386 else ""
    records = _records(metadata)
    assert set(records) == {f"{prefix}go", f"{prefix}helper"}
    caller, helper = records[f"{prefix}go"], records[f"{prefix}helper"]
    assert (caller["section"], caller["section_index"], caller["section_offset"]) == (
        ".text",
        1,
        0,
    )
    assert (helper["section"], helper["section_index"], helper["section_offset"]) == (
        ".text",
        2,
        0,
    )
    assert caller["address"] != helper["address"]
    assert set(caller["direct_calls"]) == {LOOKUP, f"{prefix}helper", "external_fn"}
    assert (LOOKUP, 1, 0x2B003004, "Kerberos") in _arguments(metadata)
    assert (f"{prefix}helper", 0, 7, None) in _arguments(metadata)

    callgraph = metadata["callgraph"]
    names = [node["name"] for node in callgraph["nodes"]]
    assert [(names[e["src"]], names[e["dst"]]) for e in callgraph["edges"]] == [
        (f"{prefix}go", f"{prefix}helper")
    ]
    assert {entry["target"] for entry in callgraph["external"]} == {LOOKUP, "external_fn"}
    assert metadata["analysis_coverage"]["degradations"] == []
    assert metadata["analysis_coverage"]["functions"]["disassembled"] == 2
    assert "disassembly_skipped" not in metadata


@pytest.mark.needs_disassembler
def test_stdcall_import_takes_the_arguments_its_name_states(disassemble):
    """Without the count, words left on the stack would read as arguments."""
    metadata = disassemble(_caller_object(I386))
    positions = sorted(a for callee, a, _, _ in _arguments(metadata) if callee == LOOKUP)
    assert positions == [0, 1, 2]


@pytest.mark.needs_disassembler
def test_functions_end_at_the_next_symbol_and_padding_is_dropped(disassemble):
    code = b"\x31\xc0\xc3" + b"\xcc" * 13 + b"\x90\xc3"
    metadata = disassemble(
        build_coff(
            AMD64,
            [Section(".text", code)],
            [
                Symbol("first", section=1, type=FUNCTION),
                Symbol("second", section=1, value=16, type=FUNCTION),
            ],
        )
    )
    records = _records(metadata)
    assert records["first"]["assembly"].split("\n") == ["xor eax, eax", "ret"]
    assert records["second"]["assembly"].split("\n") == ["nop", "ret"]
    assert "discovered_functions" not in metadata


@pytest.mark.needs_disassembler
def test_a_jump_table_after_a_function_is_not_decoded(disassemble):
    """MSVC places the table in the code section, behind the function."""
    code = b"\x31\xc0\xc3\x90" + b"\0" * 16
    metadata = disassemble(
        build_coff(
            AMD64,
            [Section(".text", code, relocations=[(4 + 4 * n, 0, 0x03) for n in range(4)])],
            [Symbol("dispatch", section=1, type=FUNCTION)],
        )
    )
    assert _records(metadata)["dispatch"]["assembly"].split("\n")[:2] == ["xor eax, eax", "ret"]
    assert _records(metadata)["dispatch"]["instruction_count"] == 2


@pytest.mark.needs_disassembler
def test_skipped_relocations_reach_the_coverage_block(disassemble):
    metadata = disassemble(
        build_coff(
            AMD64,
            [Section(".text", b"\xe8\0\0\0\0\xc3", relocations=[(1, 1, 0x55)])],
            [Symbol("go", section=1, type=FUNCTION), Symbol("external_fn")],
        )
    )
    assert metadata["coff_layout"]["relocations_skipped"] == {"unknown_type": 1}
    assert metadata["analysis_coverage"]["degradations"] == ["coff_relocations_skipped"]
    assert "external_fn" not in _records(metadata)["go"]["direct_calls"]


@pytest.mark.needs_disassembler
def test_function_rules_apply_and_memory_safety_does_not(disassemble, tmp_path):
    load_default_rules()
    metadata = disassemble(_caller_object(AMD64))
    assert "INDIRECT_EXECUTION" in ReviewRunner().run_review(metadata)
    report = analyze_binary(str(tmp_path / "code.obj"), metadata)
    (record,) = report.coverage
    assert (record.functions_known, record.functions_analysed) == (2, 0)
    assert record.not_assessed[0].reason.value == "platform-not-claimed"


@pytest.mark.parametrize("machine", [0x01C4, 0xA641])  # ARMNT, ARM64EC
def test_other_machines_are_named_as_not_supported(disassemble, machine):
    metadata = disassemble(
        build_coff(machine, [Section(".text", b"\0" * 4)], [Symbol("f", section=1, type=FUNCTION)])
    )
    assert metadata["disassembly_skipped"] == "coff_machine_not_supported"
    assert metadata["analysis_coverage"]["degradations"] == ["coff_machine_not_supported"]
    assert "disassembled_functions" not in metadata


def test_an_object_without_code_has_nothing_missing(disassemble):
    metadata = disassemble(
        build_coff(AMD64, [Section(".rdata", b"abcd", RDATA_FLAGS)], undefined("unused"))
    )
    assert metadata["analysis_coverage"]["degradations"] == []


def test_a_failed_disassembler_is_named(disassemble, monkeypatch):
    monkeypatch.setattr("blint.lib.disassembler.NYXSTONE_AVAILABLE", False)
    metadata = disassemble(_caller_object(AMD64))
    assert metadata["analysis_coverage"]["degradations"] == ["disassembly_unavailable"]


def test_dir32_wraps_around_the_address_space():
    """``table[i - 0x40000000]`` of four-byte entries has this addend."""
    # 0x2B003456 - 0x40000000 = -0x14FFCBAA, which is 0xEB003456 modulo 2**32.
    assert _apply(I386, 0x06, _word(-0x40000000)) == _word(0xEB003456)


@pytest.mark.parametrize("machine, kind", [(I386, 0x07), (AMD64, 0x02), (ARM64, 0x01)])
def test_other_absolute_types_do_not_wrap(machine, kind):
    with pytest.raises(RelocationError, match="out_of_range"):
        apply_relocation(machine, kind, bytearray(_word(-0x40000000)), 0, SITE, TARGET)


def test_relocation_offsets_are_relative_to_the_section_address(lay_out):
    code = b"\xe8\0\0\0\0\xc3"
    data = bytearray(
        build_coff(
            AMD64,
            [Section(".text", code, relocations=[(0x1001, 1, 0x04), (0x0FFF, 1, 0x04)])],
            [
                Symbol("go", section=1, type=FUNCTION),
                Symbol("end", section=1, value=5, storage=STATIC),
            ],
        )
    )
    struct.pack_into("<I", data, 20 + 12, 0x1000)
    image, _ = lay_out(bytes(data))
    assert _read(image, 0x2B001000, 6) == b"\xe8\0\0\0\0\xc3"
    assert image.describe()["relocations_applied"] == 1
    assert image.describe()["relocations_skipped"] == {"site_outside_section": 1}


class _CountingFile:
    """A file whose reads are refused beyond the size of the file."""

    def __init__(self, handle, size):
        self._handle, self._size = handle, size

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._handle.close()

    def seek(self, offset):
        return self._handle.seek(offset)

    def read(self, size=-1):
        assert size <= self._size, f"a read of {size} bytes from a file of {self._size}"
        return self._handle.read(size)


@pytest.mark.parametrize("overflow", [False, True])
def test_reads_are_no_larger_than_the_file(tmp_path, monkeypatch, overflow):
    data = bytearray(
        build_coff(
            AMD64,
            [Section(".text", b"\xc3" * 100, relocations=[(0, 0, 0)] * 3)],
            [Symbol("go", section=1, type=FUNCTION)],
        )
    )
    struct.pack_into("<I", data, 20 + 16, 0xFFFFFFF0)
    struct.pack_into("<H", data, 20 + 32, 0xFFFF)
    if overflow:
        struct.pack_into("<I", data, struct.unpack_from("<I", data, 20 + 24)[0], 0xFFFFFFFF)
        struct.pack_into("<I", data, 20 + 36, TEXT_FLAGS | NRELOC_OVFL)
    path = tmp_path / "claims.obj"
    path.write_bytes(data)
    metadata = add_coff_metadata(str(path), {}, lief.parse(str(path)))

    def counting_open(*args, **kwargs):
        return _CountingFile(open(*args, **kwargs), len(data))

    monkeypatch.setattr("blint.lib.coff_image.open", counting_open, raising=False)
    monkeypatch.setattr("blint.lib.binary_coff.open", counting_open, raising=False)
    layout = CoffImage(str(path), metadata).describe()
    assert layout["short_sections"] == 1


# Gaps that the coverage block names


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("flag", [0x02000000, 0x00000800, 0x00000200])
def test_code_the_linker_would_drop_is_still_decoded(disassemble, flag):
    """MEM_DISCARDABLE, LNK_REMOVE and LNK_INFO say nothing to a loader."""
    metadata = disassemble(
        build_coff(
            AMD64,
            [Section(".text", b"\x31\xc0\xc3", TEXT_FLAGS | flag), Section(".text", b"\xc3")],
            [Symbol("go", section=1, type=FUNCTION), Symbol("other", section=2, type=FUNCTION)],
        )
    )
    assert _records(metadata)["go"]["assembly"].split("\n") == ["xor eax, eax", "ret"]
    assert metadata["analysis_coverage"]["degradations"] == []


@pytest.mark.needs_disassembler
def test_functions_without_bytes_in_the_file_are_named(disassemble):
    data = bytearray(
        build_coff(
            AMD64,
            [
                Section(".text", b"\xc3"),
                Section(".text", b"\xc3"),
                Section(".data", b"x" * 8, DATA_FLAGS),
            ],
            [
                Symbol("kept", section=1, type=FUNCTION),
                Symbol("empty", section=1, value=1, type=FUNCTION),
                Symbol("beyond", section=1, value=500, type=FUNCTION),
                Symbol("outside", section=2, type=FUNCTION),
                Symbol("in_data", section=3, type=FUNCTION),
            ],
        )
    )
    # The raw data of the second section starts behind the end of the file.
    struct.pack_into("<I", data, 20 + 40 + 20, len(data) + 100)
    metadata = disassemble(bytes(data))
    assert set(_records(metadata)) == {"kept"}
    assert metadata["coff_layout"]["short_sections"] == 1
    assert metadata["coff_layout"]["functions_not_decoded"] == 3
    assert metadata["analysis_coverage"]["degradations"] == [
        "coff_functions_not_decoded",
        "coff_sections_short",
    ]


@pytest.mark.needs_disassembler
def test_a_section_that_runs_past_the_file_is_named(disassemble):
    data = bytearray(
        build_coff(AMD64, [Section(".text", b"\xc3")], [Symbol("go", section=1, type=FUNCTION)])
    )
    struct.pack_into("<I", data, 20 + 16, 4096)
    metadata = disassemble(bytes(data))
    assert "go" in _records(metadata)
    assert metadata["coff_layout"]["short_sections"] == 1
    assert metadata["analysis_coverage"]["degradations"] == ["coff_sections_short"]


@pytest.mark.needs_disassembler
def test_the_bound_on_searched_sections_is_named(disassemble, monkeypatch):
    monkeypatch.setattr("blint.lib.coff_image.MAX_PROLOGUE_CANDIDATES", 3)
    metadata = disassemble(
        build_coff(AMD64, [Section(".text", b"\xc3") for _ in range(5)], [Symbol("unused")])
    )
    assert metadata["coff_layout"]["code_sections_not_searched"] == 2
    assert metadata["analysis_coverage"]["degradations"] == ["coff_code_sections_not_searched"]


X86_LEAF = b"\x31\xc0\xc3" + b"\xcc" * 13 + b"\x90\xc3"  # two functions and padding
ARM64_LEAF = struct.pack("<8I", 0x52800000, 0xD65F03C0, *[0] * 4, 0xD503201F, 0xD65F03C0)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    "machine, code, second, listing",
    [
        (AMD64, X86_LEAF, 16, [["xor eax, eax", "ret"], ["nop", "ret"]]),
        (ARM64, ARM64_LEAF, 24, [["mov w0, #0", "ret"], ["nop", "ret"]]),
    ],
)
@pytest.mark.parametrize("named_section", [False, True])
def test_code_without_function_symbols_is_searched(
    disassemble, machine, code, second, listing, named_section
):
    sections, symbols = [Section(".text", code)], [Symbol("unused")]
    if named_section:
        # A function in another section, which must not change the result.
        sections.append(Section(".text", code[-8:] if machine == ARM64 else b"\xc3"))
        symbols.append(Symbol("named", section=2, type=FUNCTION))
    metadata = disassemble(build_coff(machine, sections, symbols))
    found = metadata["discovered_functions"]
    assert [(f["section_index"], f["section_offset"]) for f in found] == [(1, 0), (1, second)]
    assert found[0]["source"] == "section-start"
    records = _records(metadata)
    assert [records[f["name"]]["assembly"].split("\n")[:2] for f in found] == listing
    assert metadata["analysis_coverage"]["degradations"] == []


# Conventions, weak definitions and pointer variables


def _i386_call(name: str, code: bytes, *relocations: tuple[int, int, int]) -> bytes:
    return build_coff(
        I386,
        [Section(".text", code, relocations=list(relocations))],
        [Symbol("_go", section=1, type=FUNCTION), Symbol(name), Symbol("_two@8")],
    )


FASTCALL_CODE = (
    b"\xb9\x2c\0\0\0"  # mov ecx, 44
    b"\xba\x37\0\0\0"  # mov edx, 55
    b"\x6a\x42"  # push 66
    b"\xe8\0\0\0\0"  # call the callee
    b"\xc3"  # ret
)


@pytest.mark.needs_disassembler
def test_an_imported_fastcall_takes_its_first_arguments_in_registers(disassemble):
    metadata = disassemble(_i386_call("@ext@12", FASTCALL_CODE, (13, 1, 0x14)))
    assert _arguments(metadata) == [
        ("ext", 0, 44, None),
        ("ext", 1, 55, None),
        ("ext", 2, 66, None),
    ]


@pytest.mark.needs_disassembler
def test_a_vectorcall_has_no_arguments(disassemble):
    """The stack word would otherwise read as the first cdecl argument."""
    metadata = disassemble(_i386_call("ext@@12", FASTCALL_CODE, (13, 1, 0x14)))
    assert _records(metadata)["_go"]["direct_calls"] == ["ext"]
    assert _arguments(metadata) == []


@pytest.mark.needs_disassembler
def test_a_fastcall_of_eight_bytes_states_no_pop(disassemble):
    """``void __fastcall ll(__int64)`` takes its argument on the stack."""
    code = (
        b"\x68\x44\x33\x22\x11"  # push 0x11223344
        b"\x68\x88\x77\x66\x55"  # push 0x55667788
        b"\xe8\0\0\0\0"  # call @ll@8
        b"\x6a\x02\x6a\x01"  # push 2, push 1
        b"\xe8\0\0\0\0"  # call _two@8
        b"\xc3"  # ret
    )
    metadata = disassemble(_i386_call("@ll@8", code, (11, 1, 0x14), (20, 2, 0x14)))
    first, second = _records(metadata)["_go"]["direct_call_targets"]
    assert first["decorated_name"] == "@ll@8" and "callee_pop_bytes" not in first
    assert (second["decorated_name"], second["callee_pop_bytes"]) == ("_two@8", 8)
    assert _arguments(metadata) == [("two", 0, 1, None), ("two", 1, 2, None)]


@pytest.mark.needs_disassembler
def test_a_call_to_a_weak_definition_stays_in_the_object(disassemble):
    metadata = disassemble(
        build_coff(
            AMD64,
            [
                Section(
                    ".text", b"\xe8\0\0\0\0\xc3" + b"\xcc" * 10 + b"\xc3", relocations=[(1, 1, 4)]
                )
            ],
            [
                Symbol("caller", section=1, type=FUNCTION),
                Symbol("BeaconPrintf", storage=WEAK_EXTERNAL, aux=(struct.pack("<II", 3, 3),)),
                Symbol(".weak.BeaconPrintf.default.caller", section=1, value=16, type=FUNCTION),
            ],
        )
    )
    assert "import_call_addresses" not in metadata
    assert _records(metadata)["caller"]["direct_calls"] == ["BeaconPrintf"]
    assert _records(metadata)["BeaconPrintf"]["section_offset"] == 16
    assert metadata["callgraph"]["external"] == []
    assert len(metadata["callgraph"]["edges"]) == 1


# Each calls ext by its address, then through the variable fp, and then
# through the import slot of imp, all by way of a register.
INDIRECT_CALLS = {
    AMD64: (
        (
            b"\x48\x8d\x3d\0\0\0\0\xff\xd7"  # lea rdi, [rip + ext]; call rdi
            b"\x48\x8b\x35\0\0\0\0\xff\xd6"  # mov rsi, [rip + fp]; call rsi
            b"\x48\x8b\x1d\0\0\0\0\xff\xd3\xc3"  # mov rbx, [rip + __imp_imp]; call rbx
        ),
        [(3, 1, 4), (12, 2, 4), (21, 3, 4)],
        "",
    ),
    I386: (
        (
            b"\xbf\0\0\0\0\xff\xd7"  # mov edi, offset _ext; call edi
            b"\x8b\x35\0\0\0\0\xff\xd6"  # mov esi, [_fp]; call esi
            b"\x8b\x1d\0\0\0\0\xff\xd3\xc3"  # mov ebx, [__imp__imp]; call ebx
        ),
        [(1, 1, 6), (9, 2, 6), (17, 3, 6)],
        "_",
    ),
    ARM64: (
        struct.pack(
            "<10I",
            *(0x90000008, 0x91000108, 0xD63F0100),  # adrp, add x8, :lo12:ext; blr x8
            *(0x90000009, 0xF9400129, 0xD63F0120),  # adrp, ldr x9, [fp]; blr x9
            *(0x9000000A, 0xF940014A, 0xD63F0140),  # adrp, ldr x10, [__imp_imp]; blr x10
            0xD65F03C0,
        ),
        [(0, 1, 4), (4, 1, 6), (12, 2, 4), (16, 2, 7), (24, 3, 4), (28, 3, 7)],
        "",
    ),
}


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("machine", [AMD64, I386, ARM64])
def test_a_call_through_a_pointer_variable_names_no_callee(disassemble, machine):
    code, relocations, prefix = INDIRECT_CALLS[machine]
    metadata = disassemble(
        build_coff(
            machine,
            [Section(".text", code, relocations=relocations)],
            [
                Symbol(f"{prefix}go", section=1, type=FUNCTION),
                Symbol(f"{prefix}ext"),
                Symbol(f"{prefix}fp"),
                Symbol(f"__imp_{prefix}imp"),
            ],
        )
    )
    record = _records(metadata)[f"{prefix}go"]
    assert record["direct_calls"] == ["ext", "imp"]
    assert [target["target_name"] for target in record["direct_call_targets"]] == [
        "ext",
        "",
        "imp",
    ]
    assert "fp" not in {entry["target"] for entry in metadata["callgraph"]["external"]}


@pytest.mark.needs_disassembler
def test_a_memory_operand_of_a_pointer_variable_names_no_callee(disassemble):
    """``extern void (*fp)(int); fp(7);`` as clang compiles it."""
    code = b"\xb9\x07\0\0\0\xff\x15\0\0\0\0\xff\x25\0\0\0\0"
    metadata = disassemble(
        build_coff(
            AMD64,
            [Section(".text", code, relocations=[(7, 1, 4), (13, 1, 4)])],
            [Symbol("go", section=1, type=FUNCTION), Symbol("fp")],
        )
    )
    assert _records(metadata)["go"]["direct_calls"] == []
    assert _arguments(metadata) == []
