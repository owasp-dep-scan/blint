"""The memory-safety rules on unlinked COFF objects.

Every object is written in memory by ``tests/coff_fixtures.py``. The functions
copy from their parameter to ``[rsp + 32]`` in a frame of 56 bytes, so 24 bytes
lie between the destination and the return address: a copy of 64 bytes is a
defect and a copy of 16 bytes is not.
"""

import json
import re

import pytest

from blint.lib.binary import parse
from blint.lib.coff_image import CoffImage
from blint.lib.memsafe import summaries
from blint.lib.memsafe.apis import MemoryReader
from blint.lib.memsafe.model import (
    Finding,
    NotAssessedReason,
    SectionPlace,
)
from blint.lib.memsafe.objects import load_object
from blint.lib.memsafe.output import memory_safety_document
from blint.lib.memsafe.registry import (
    MEASURED_PLATFORMS,
    platform_of,
    rules_for_objects,
    select_rules,
)
from blint.lib.memsafe.runner import analyze_binary
from blint.lib.sarif import build_sarif
from tests.coff_fixtures import (
    AMD64,
    BSS_FLAGS,
    DATA_FLAGS,
    FUNCTION,
    I386,
    RDATA_FLAGS,
    WEAK_EXTERNAL,
    Section,
    Symbol,
    build_coff,
)
from tests.test_memsafe_schema import assert_valid, validator  # noqa: F401

COPY, UNBOUNDED = "BLINT-MS-COPY-001", "BLINT-MS-COPY-003"
ADDR64, ADDR32, ADDR32NB, REL32, SECTION, SECREL = 1, 2, 3, 4, 10, 11
MEMCPY = "__imp_MSVCRT$memcpy"

# sub rsp, 56; mov rdx, rcx; lea rcx, [rsp + 32]
PROLOGUE = bytes.fromhex("4883ec38 4889ca 488d4c2420")
# call qword ptr [rip + slot]; nop; add rsp, 56; ret
CALL_AND_RETURN = bytes.fromhex("ff1500000000 90 4883c438 c3")
# Version 1, a prologue of 4 bytes, one code: 56 bytes allocated at offset 4.
UNWIND = bytes.fromhex("01040100 04620000")

CODE_SYMBOLS = [Symbol(".text", 1, storage=3), Symbol(".xdata", 2, storage=3)]


def _copy(length: int) -> bytes:
    """32 bytes of code that copy ``length`` bytes. The slot field is at 20."""
    load = b"\x41\xb8" + length.to_bytes(4, "little")  # mov r8d, length
    return (PROLOGUE + load + CALL_AND_RETURN).ljust(32, b"\xcc")


# sub rsp, 56; lea rdx, [rip + x]; lea rcx, [rsp + 32]: the fields are at 7 and 18.
COPY_STRING = (bytes.fromhex("4883ec38 488d1500000000 488d4c2420") + CALL_AND_RETURN).ljust(
    32, b"\xcc"
)


def _object(code: bytes, relocations, symbols, sections=(), machine=AMD64) -> bytes:
    """An object with ``code`` in functions of 32 bytes, with unwind records."""
    names = [name for name, _ in symbols if name.startswith("copy")]
    records = b"".join(
        n.to_bytes(4, "little") for i in range(len(names)) for n in (32 * i, 32 * i + 31, 0)
    )
    fields = [(12 * i + at, int(at == 8), ADDR32NB) for i in range(len(names)) for at in (0, 4, 8)]
    return build_coff(
        machine,
        [
            Section(".text", code, relocations=relocations),
            Section(".xdata", UNWIND, RDATA_FLAGS),
            Section(".pdata", records, RDATA_FLAGS, fields),
            *sections,
        ],
        [*CODE_SYMBOLS, *(symbol for _, symbol in symbols)],
    )


def _function(name: str, index: int):
    return name, Symbol(name, 1, 32 * index, FUNCTION)


def _two_copies(import_name: str = MEMCPY) -> bytes:
    """``copy64``, which overflows, and its safe twin ``copy16`` behind it."""
    return _object(
        _copy(64) + _copy(16),
        [(20, 4, REL32), (52, 4, REL32)],
        [_function("copy64", 0), _function("copy16", 1), ("import", Symbol(import_name))],
    )


@pytest.fixture
def analyse(tmp_path):
    def run(data: bytes, rules="all", name="code.obj", **options):
        path = tmp_path / name
        path.write_bytes(data)
        metadata = parse(str(path), disassemble=True)
        return analyze_binary(str(path), metadata, rules=rules, **options)

    return run


def _ids(report) -> list[str]:
    return [finding.rule_id for finding in report.findings]


def test_only_an_explicit_selection_claims_objects():
    assert rules_for_objects("default") == []
    assert rules_for_objects(None) == []
    assert platform_of("coff", {}) == "coff-windows"
    assert "coff-windows" not in MEASURED_PLATFORMS
    assert not any("coff" in (rule.formats or ()) for rule in select_rules("all") if rule.formats)
    mixed = {
        rule.metadata.rule_id: "coff-windows" in rule.platforms
        for rule in rules_for_objects("default,BLINT-MS-INT-004")
    }
    assert mixed.pop("BLINT-MS-INT-004") is True
    assert mixed and not any(mixed.values())


@pytest.mark.needs_disassembler
def test_the_default_rules_do_not_run_on_an_object(analyse):
    (record,) = analyse(_two_copies(), rules="default").coverage
    assert (record.functions_known, record.functions_analysed) == (2, 0)
    (entry,) = record.not_assessed
    assert (entry.scope, entry.reason) == ("binary", NotAssessedReason.PLATFORM_NOT_CLAIMED)
    assert entry.detail == "no rule claims relocatable COFF objects"


@pytest.mark.needs_disassembler
def test_a_default_rule_runs_when_it_is_also_named(analyse):
    report = analyse(_two_copies(), rules=f"default,{COPY}")
    assert _ids(report) == [COPY]
    (record,) = report.coverage
    assert record.rules_run == (COPY,)
    assert (record.functions_known, record.functions_analysed) == (2, 2)
    others = {rule.metadata.rule_id for rule in select_rules("default")} - {COPY}
    assert {item.name for item in record.not_assessed} == others
    assert {(item.scope, item.detail) for item in record.not_assessed} == {
        ("rule", "no measured precision on coff-windows")
    }


@pytest.mark.needs_disassembler
def test_memcpy_of_a_named_library_overflows_and_its_twin_does_not(analyse):
    report = analyse(_two_copies(), rules=COPY)
    (finding,) = report.findings
    assert finding.function.name == "copy64"
    assert finding.function.place == SectionPlace(".text", 1, 0)
    assert finding.place == SectionPlace(".text", 1, 18)
    assert [(str(step.place), step.role.value, step.instruction) for step in finding.trace] == [
        (".text[1]+0x7", "buffer-origin", "lea rcx, [rsp + 32]"),
        (".text[1]+0x7", "extent", "lea rcx, [rsp + 32]"),
        (".text[1]+0xc", "length", "mov r8d, 64"),
        (".text[1]+0x12", "sink", "call qword ptr [MSVCRT.dll::memcpy]"),
    ]
    (record,) = report.coverage
    assert record.functions_analysed == 2
    assert record.not_assessed == ()


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("name", ["memcpy", "__imp_memcpy"])
def test_memcpy_without_a_library_is_found_as_well(analyse, name):
    if name == "memcpy":
        # call memcpy; two nops take the place of the longer indirect call.
        code = _copy(64).replace(bytes.fromhex("ff1500000000"), bytes.fromhex("e80000000090"))
        data = _object(code, [(19, 3, REL32)], [_function("copy64", 0), ("i", Symbol(name))])
    else:
        data = _two_copies(name)
    (finding,) = analyse(data, rules=COPY).findings
    assert finding.place == SectionPlace(".text", 1, 18)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(("release", "rules"), [("_ZdlPv", ["BLINT-MS-HEAP-005"]), ("_ZdaPv", [])])
def test_the_allocation_operators_of_mingw_are_known(analyse, release, rules):
    """``new[]`` takes an unsigned long long there, which the name says."""
    # sub rsp, 40; mov ecx, 16; call new; mov rcx, rax; call delete; add rsp, 40; ret
    code = bytes.fromhex("4883ec28 b910000000 e800000000 4889c1 e800000000 4883c428 c3")
    data = build_coff(
        AMD64,
        [Section(".text", code, relocations=[(10, 1, REL32), (18, 2, REL32)])],
        [Symbol("make", 1, 0, FUNCTION), Symbol("_Znay"), Symbol(release)],
    )
    report = analyse(data, rules="BLINT-MS-HEAP-005")
    assert _ids(report) == rules
    if rules:
        assert report.findings[0].trace[-1].instruction == f"call {release}"
        assert "call _Znay" in [step.instruction for step in report.findings[0].trace]


@pytest.mark.needs_disassembler
def test_a_variable_with_a_library_functions_name_is_not_that_function(analyse):
    """The call goes through a pointer that an undefined variable holds."""
    assert analyse(_two_copies("memcpy")).findings == ()


@pytest.mark.needs_disassembler
def test_the_output_has_places_and_no_address(analyse, validator):  # noqa: F811
    report = analyse(_two_copies(), rules=COPY)
    document = json.loads(json.dumps(memory_safety_document(report)))
    assert_valid(validator, document)
    (finding,) = document["findings"]
    assert finding["address"] is None
    assert finding["section_location"] == {
        "section": ".text",
        "section_index": 1,
        "section_offset": 18,
        "synthetic_address": "0x2b002012",
    }
    assert finding["function"]["start"] is None
    assert finding["trace"][0]["function_start"] is None
    assert Finding.from_dict(finding) == report.findings[0]
    ratios = document["coverage"][0]["mitigation_coverage"]["ratios"]
    assert [ratios[name]["state"] for name in ("cfg", "landing_pads")] == ["not_applicable"] * 2
    # The layout's base is 0x2b000000. No number of that range is left
    # anywhere but under the key that says what it is.
    text = re.sub(r'"synthetic_address": "[^"]*"', "", json.dumps(document))
    assert not re.search(r"2b00[0-9a-f]{4}|sub_|7215\d{5}", text)


@pytest.mark.needs_disassembler
def test_sarif_has_a_section_and_no_absolute_address(analyse):
    report = analyse(_two_copies(), rules=COPY)
    (run,) = build_sarif([], memory_safety=[report])["runs"]
    assert run["addresses"] == [
        {"kind": "section", "name": ".text", "properties": {"sectionIndex": 1}},
        {
            "kind": "function",
            "fullyQualifiedName": ".text[1]+0x0",
            "offsetFromParent": 0,
            "parentIndex": 0,
            "name": "copy64",
        },
    ]
    (result,) = run["results"]
    assert result["message"]["text"].endswith("in copy64 at .text[1]+0x12")
    assert result["properties"]["instructionAddress"] == ".text[1]+0x12"
    address = result["locations"][0]["physicalLocation"]["address"]
    assert address == {
        "kind": "instruction",
        "fullyQualifiedName": ".text[1]+0x12",
        "offsetFromParent": 18,
        "parentIndex": 1,
    }
    results = json.dumps([run["addresses"], run["results"]])
    assert "absoluteAddress" not in results
    assert "0x2b00" not in results


@pytest.mark.needs_disassembler
def test_the_finding_id_follows_the_file_and_not_the_layout(analyse, monkeypatch):
    first = analyse(_two_copies(), rules=COPY).findings[0]
    assert first.finding_id == analyse(_two_copies(), rules=COPY).findings[0].finding_id
    monkeypatch.setattr("blint.lib.coff_image.IMAGE_BASE", 0x35000000)
    monkeypatch.setattr(CoffImage, "start", 0x35000000)
    moved = analyse(_two_copies(), rules=COPY).findings[0]
    assert (moved.address, first.address) == (0x35002012, 0x2B002012)
    assert (moved.finding_id, moved.fingerprint) == (first.finding_id, first.fingerprint)


def _copy_from(symbol: Symbol, *sections: Section) -> bytes:
    return _object(
        COPY_STRING,
        [(7, 3, REL32), (18, 4, REL32)],
        [_function("copy", 0), ("text", symbol), ("import", Symbol("__imp_MSVCRT$strcpy"))],
        sections,
    )


@pytest.mark.needs_disassembler
def test_data_the_object_does_not_know_is_not_read_as_an_empty_string(analyse):
    """Only a string in read-only data is known to fit the destination."""
    zeros = bytes(8)
    constant = _copy_from(Symbol("s", 4), Section(".rdata", b"fits\0\0\0\0", RDATA_FLAGS))
    assert analyse(constant, rules=UNBOUNDED).findings == ()
    unknown = {
        "undefined": _copy_from(Symbol("s")),
        "common": _copy_from(Symbol("s", 0, 8)),
        "bss": _copy_from(Symbol("s", 4), Section(".bss", flags=BSS_FLAGS, uninitialized_size=8)),
        "writable": _copy_from(Symbol("s", 4), Section(".data", zeros, DATA_FLAGS)),
        # The linker stores something in this constant, of which the file has
        # a placeholder only. 0x55 is no relocation type that blint knows.
        "unapplied": _copy_from(
            Symbol("s", 4), Section(".rdata", zeros, RDATA_FLAGS, [(0, 0, 0x55)])
        ),
    }
    for name, data in unknown.items():
        (finding,) = analyse(data, rules=UNBOUNDED).findings
        assert str(finding.place) == ".text[1]+0x10", name


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("size", [0, 8])
def test_an_undefined_or_common_pointer_is_not_null(analyse, size):
    # mov rax, qword ptr [rip + p]; mov dword ptr [rax], 1; ret
    code = bytes.fromhex("488b0500000000 c70001000000 c3")
    symbols = [Symbol("store", 1, 0, FUNCTION), Symbol("p", 0, size)]
    data = build_coff(AMD64, [Section(".text", code, relocations=[(3, 1, REL32)])], symbols)
    report = analyse(data, min_confidence="low")
    assert report.findings == ()
    assert report.coverage[0].functions_analysed == 1


@pytest.mark.needs_disassembler
def test_a_function_with_an_unapplied_relocation_is_not_analysed(analyse):
    data = _object(
        _copy(64) + _copy(64),
        [(20, 4, REL32), (52, 4, REL32), (46, 4, 0x55)],
        [_function("copy64", 0), _function("copyx", 1), ("import", Symbol(MEMCPY))],
    )
    report = analyse(data, rules=COPY)
    assert [finding.function.name for finding in report.findings] == ["copy64"]
    (record,) = report.coverage
    assert (record.functions_known, record.functions_analysed) == (2, 1)
    (entry,) = record.not_assessed
    assert (entry.name, str(entry.place)) == ("copyx", ".text[1]+0x20")
    assert entry.reason is NotAssessedReason.UNSUPPORTED_INSTRUCTION
    assert entry.detail == (
        "the relocation at .text[1]+0x2e was not applied, so an operand is unknown"
    )


@pytest.mark.needs_disassembler
def test_a_function_without_code_is_listed_by_its_place(analyse):
    data = build_coff(
        AMD64,
        [
            Section(".text", _copy(64), relocations=[(20, 2, REL32)]),
            Section(".bss", flags=BSS_FLAGS, uninitialized_size=16),
        ],
        [Symbol("copy64", 1, 0, FUNCTION), Symbol("ghost", 2, 8, FUNCTION), Symbol(MEMCPY)],
    )
    (record,) = analyse(data, rules=COPY).coverage
    assert (record.functions_known, record.functions_analysed) == (2, 1)
    (entry,) = record.not_assessed
    assert (entry.name, entry.address, str(entry.place)) == ("ghost", None, ".bss[2]+0x8")
    assert entry.reason is NotAssessedReason.NOT_DISASSEMBLED


def _with_line_table(
    code: bytes, machine=AMD64, call=(20, 3, REL32), secrel=SECREL, address64=ADDR64, name=MEMCPY
) -> bytes:
    """``code`` as one function at offset 0, whose code from 18 on is line 7 of a.c.

    The DWARF 4 sections have what the compiler leaves to the linker: the
    addresses of the function and the offsets of the other sections.
    """
    abbreviations = bytes.fromhex("01 11 00 1017 1101 1206 0308 0000 00")
    unit = b"\x04\0" + bytes(4) + b"\x08" + b"\x01" + bytes(4) + bytes(8)
    unit += len(code).to_bytes(4, "little") + b"a.c\0"
    header = b"\x01\x01\x01\xfb\x0e\x0d" + bytes.fromhex("000101010100000001000001")
    header += b"\0" + b"a.c\0\0\0\0" + b"\0"
    # Set the address, line 5, 18 bytes on line 7, end of the function.
    program = b"\0\x09\x02" + bytes(8) + b"\x03\x04\x01"
    program += b"\x02\x12\x03\x02\x01" + bytes([2, len(code) - 18]) + b"\0\x01\x01"
    lines = b"\x04\0" + len(header).to_bytes(4, "little") + header
    address = 4 + len(lines) + 3
    lines += program
    debug = 0x42100040  # CNT_INITIALIZED_DATA | ALIGN_1BYTES | MEM_DISCARDABLE | MEM_READ
    return build_coff(
        machine,
        [
            Section(".text", code, relocations=[call]),
            Section(".debug_abbrev", b"\0" + abbreviations, debug),
            Section(
                ".debug_info",
                len(unit).to_bytes(4, "little") + unit,
                debug,
                [(6, 1, secrel), (12, 2, secrel), (16, 0, address64)],
            ),
            Section(
                ".debug_line",
                b"\0" + len(lines).to_bytes(4, "little") + lines,
                debug,
                [(1 + address, 0, address64)],
            ),
        ],
        [
            Symbol("copy64", 1, 0, FUNCTION),
            Symbol("abbrev", 2, 1, storage=3),
            Symbol("line", 4, 1, storage=3),
            Symbol(name),
        ],
    )


@pytest.mark.needs_disassembler
def test_the_source_line_comes_from_the_relocated_dwarf_sections(analyse):
    (finding,) = analyse(_with_line_table(_copy(64)), rules=COPY).findings
    assert finding.source is not None
    assert (finding.source.file, finding.source.line) == ("a.c", 7)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("machine", "name"), [(I386, "i386"), (0xA641, "arm64ec"), (0xA64E, "arm64x")]
)
def test_objects_for_other_machines_stay_not_assessed(analyse, machine, name):
    data = build_coff(machine, [Section(".text", b"\xc3")], [Symbol("f", 1, 0, FUNCTION)])
    (record,) = analyse(data, rules="all").coverage
    assert (record.functions_known, record.functions_analysed) == (1, 0)
    (entry,) = record.not_assessed
    assert (entry.scope, entry.reason) == ("binary", NotAssessedReason.PLATFORM_NOT_CLAIMED)
    assert entry.detail == (f"only x86_64 and aarch64 COFF objects can be analysed, not {name}")


@pytest.mark.needs_disassembler
def test_the_same_code_in_a_pe_keeps_its_addresses(analyse, tmp_path, monkeypatch, validator):  # noqa: F811
    """The object's image, written to a file, is a PE and is reported as one."""
    path = tmp_path / "code.obj"
    path.write_bytes(_two_copies())
    images = []
    parse_image = CoffImage._parse
    monkeypatch.setattr(
        CoffImage,
        "_parse",
        staticmethod(lambda data, unwind: images.append(data) or parse_image(data, unwind)),
    )
    CoffImage(str(path), parse(str(path)), for_analysis=True)
    report = analyse(images[-1], name="code.dll", rules=COPY)
    (finding,) = report.findings
    assert (finding.rule_id, finding.address, finding.place) == (COPY, 0x2B002012, None)
    assert finding.trace[-1].instruction == "call qword ptr [rip - 4064]"
    document = json.loads(json.dumps(memory_safety_document(report)))
    assert_valid(validator, document)
    assert document["findings"][0]["address"] == "0x2b002012"
    assert "section_location" not in json.dumps(document)


def _length_from(load: str, at: int, kind: int, symbol: Symbol, *sections: Section) -> bytes:
    """A copy whose length ``load`` computes, with a relocated field at ``at``."""
    code = PROLOGUE + bytes.fromhex(load) + CALL_AND_RETURN
    call = len(code) - len(CALL_AND_RETURN) + 2
    return _object(
        code.ljust(48, b"\xcc"),
        [(12 + at, 3, kind), (call, 4, REL32)],
        [_function("copy", 0), ("length", symbol), ("import", Symbol(MEMCPY))],
        sections,
    )


UNDEFINED, COMMON, DEFINED = Symbol("s"), Symbol("s", 0, 64), Symbol("s", 4, 64)
MOVE = ("41b800000000", 2)  # mov r8d, s
LEA = ("4c8d0500000000", 3)  # lea r8, [rip + s]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("load", "at", "kind", "symbols"),
    [
        (*MOVE, ADDR32, [UNDEFINED, COMMON, DEFINED]),
        (*MOVE, ADDR32NB, [UNDEFINED, COMMON, DEFINED]),
        (*MOVE, SECREL, [DEFINED]),
        (*LEA, REL32, [UNDEFINED, COMMON, DEFINED]),
        # movabs r8, s
        ("49b80000000000000000", 2, ADDR64, [UNDEFINED, COMMON, DEFINED]),
        # xor r8d, r8d; mov r8w, s
        ("4531c0 6641b80000", 6, SECTION, [Symbol("s", 43)]),
        # lea r8, [s]
        ("4c8d042500000000", 4, ADDR32, [UNDEFINED, COMMON, DEFINED]),
        ("4c8d042500000000", 4, ADDR32NB, [UNDEFINED, COMMON, DEFINED]),
        # xor r8d, r8d; lea r8, [r8 + s]
        ("4531c0 4d8d8000000000", 6, ADDR32, [UNDEFINED, COMMON, DEFINED]),
        # xor r8d, r8d; add r8d, s
        ("4531c0 4181c000000000", 6, ADDR32, [UNDEFINED, COMMON, DEFINED]),
        ("4531c0 4181c000000000", 6, SECREL, [DEFINED]),
        # mov r8d, 8; imul r8d, r8d, s
        ("41b808000000 4569c000000000", 9, ADDR32, [UNDEFINED, COMMON, DEFINED]),
        # mov r8d, 64; sub r8d, s
        ("41b840000000 4181e800000000", 9, ADDR32, [UNDEFINED, COMMON, DEFINED]),
        # mov dword ptr [rsp + 48], s; mov r8d, dword ptr [rsp + 48]
        ("c744243000000000 448b442430", 4, ADDR32, [UNDEFINED, COMMON, DEFINED]),
        # push s; pop r8
        ("6800000000 4158", 1, ADDR32, [UNDEFINED, COMMON, DEFINED]),
    ],
)
def test_an_address_of_the_layout_is_not_a_length(analyse, load, at, kind, symbols):
    # Section 43 is the last one, so its number would be a length of 43.
    sections = [Section(".rdata", bytes(128), RDATA_FLAGS) for _ in range(40)]
    for symbol in symbols:
        report = analyse(_length_from(load, at, kind, symbol, *sections), rules=COPY)
        assert report.findings == ()
        assert report.coverage[0].functions_analysed == 1


@pytest.mark.needs_disassembler
def test_a_number_stays_a_length(analyse):
    """An absolute symbol is a number, and so is an immediate with no relocation."""
    (finding,) = analyse(_length_from(*MOVE, ADDR32, Symbol("s", -1, 64)), rules=COPY).findings
    assert finding.trace[2].instruction == "mov r8d, 64"
    # The function is at 0x2b002000 in the layout, and its call is at
    # 0x2b002012.
    for number in (0x2B002000, 0x2B002012):
        data = _object(
            _copy(number),
            [(20, 3, REL32)],
            [_function("copy", 0), ("import", Symbol(MEMCPY))],
        )
        (finding,) = analyse(data, rules=COPY).findings
        assert finding.trace[2].instruction == f"mov r8d, {number}"


# sub rsp, 56; lea rcx, [rsp + 32], in front of the instruction that loads rdx.
_BUFFER = bytes.fromhex("4883ec38 488d4c2420")


def _string_from(load: str, at: int, kind: int, symbol: Symbol, *sections: Section) -> bytes:
    code = _BUFFER + bytes.fromhex(load) + CALL_AND_RETURN
    call = len(code) - len(CALL_AND_RETURN) + 2
    return _object(
        code.ljust(48, b"\xcc"),
        [(9 + at, 3, kind), (call, 4, REL32)] if kind else [(call, 4, REL32)],
        [_function("copy", 0), ("s", symbol), ("import", Symbol("__imp_MSVCRT$strcpy"))],
        sections,
    )


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("load", "at", "kind"),
    [
        ("ba00000000", 1, ADDR32),  # mov edx, s
        ("48ba0000000000000000", 2, ADDR64),  # movabs rdx, s
        ("488d1500000000", 3, REL32),  # lea rdx, [rip + s]
        ("488d142500000000", 4, ADDR32),  # lea rdx, [s]
    ],
)
def test_an_address_of_the_layout_is_a_pointer(analyse, load, at, kind):
    fits = Section(".rdata", b"fits\0\0\0\0", RDATA_FLAGS)
    data = _string_from(load, at, kind, Symbol("s", 4), fits)
    report = analyse(data, rules=UNBOUNDED)
    assert report.findings == ()
    assert report.coverage[0].functions_analysed == 1


@pytest.mark.needs_disassembler
def test_a_number_equal_to_an_address_is_not_a_pointer_into_the_layout(analyse):
    # mov edx, 0x2b003014, which is where the layout has the string.
    data = _string_from(
        "ba1430002b", 1, 0, Symbol("s", 4), Section(".rdata", b"fits\0\0\0\0", RDATA_FLAGS)
    )
    assert _ids(analyse(data, rules=UNBOUNDED)) == [UNBOUNDED]


@pytest.mark.needs_disassembler
def test_a_string_with_a_relocated_byte_is_not_known(analyse):
    """Only the bytes up to the terminator count."""
    text = b"ab" + bytes(14)
    lea = ("488d1500000000", 3, REL32)
    known = Section(".rdata", text, RDATA_FLAGS, [(3, 3, ADDR64)])
    assert analyse(_string_from(*lea, Symbol("s", 4), known), rules=UNBOUNDED).findings == ()
    unknown = Section(".rdata", text, RDATA_FLAGS, [(2, 3, ADDR64)])
    assert _ids(analyse(_string_from(*lea, Symbol("s", 4), unknown), rules=UNBOUNDED)) == [
        UNBOUNDED
    ]


@pytest.mark.needs_disassembler
def test_the_api_summaries_do_not_read_a_relocated_string(tmp_path):
    section = Section(".rdata", b"ab" + bytes(14), RDATA_FLAGS, [(3, 1, ADDR64)])
    unit = _loaded(tmp_path, build_coff(AMD64, [section], [Symbol("s", 1), Symbol("t")]))
    start = unit.image.address_of(1, 0)
    assert start == 0x2B002000
    reader = MemoryReader(unit.parsed_obj, unit.memory)
    assert reader.string_at(start) == b"ab"
    assert unit.memory.immutable_bytes(start, 3) == b"ab\0"
    assert unit.memory.immutable_bytes(start, 4) is None
    assert reader.string_at(start + 4) is None


def _loaded(tmp_path, data: bytes):
    path = tmp_path / "text.obj"
    path.write_bytes(data)
    return load_object(str(path), parse(str(path), disassemble=True))


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("load", "at", "kind", "symbol", "text", "expected"),
    [
        (*MOVE, 0, UNDEFINED, "mov r8d, 721428480", "mov r8d, 721428480"),
        (*MOVE, ADDR32NB, DEFINED, "mov r8d, 12372", "mov r8d, imagerel(.rdata[4]+0x40)"),
        (*MOVE, ADDR32, DEFINED, "mov r8d, 721432660", "mov r8d, .rdata[4]+0x40"),
        (*MOVE, SECREL, DEFINED, "mov r8d, 64", "mov r8d, secrel(.rdata[4]+0x40)"),
        (*LEA, REL32, DEFINED, "lea r8, [rip + 4161]", "lea r8, [.rdata[4]+0x40]"),
        # mov r8d, dword ptr [rcx + 4*rax + s]
        (
            "448b848100000000",
            4,
            ADDR32NB,
            DEFINED,
            "mov r8d, dword ptr [rcx + 4*rax + 12372]",
            "mov r8d, dword ptr [rcx + 4*rax + imagerel(.rdata[4]+0x40)]",
        ),
        # mov dword ptr [rcx + 64], s: the displacement has the same value.
        (
            "c7414000000000",
            3,
            SECREL,
            DEFINED,
            "mov dword ptr [rcx + 64], 64",
            "mov dword ptr [rcx + 64], secrel(.rdata[4]+0x40)",
        ),
        # mov dword ptr [rcx + s], 64
        (
            "c7810000000040000000",
            2,
            SECREL,
            DEFINED,
            "mov dword ptr [rcx + 64], 64",
            "mov dword ptr [rcx + secrel(.rdata[4]+0x40)], 64",
        ),
    ],
)
def test_only_a_relocated_number_is_named(tmp_path, load, at, kind, symbol, text, expected):
    data = _length_from(load, at, kind, symbol, Section(".rdata", bytes(128), RDATA_FLAGS))
    unit = _loaded(tmp_path, data)
    assert unit.rewrite_instruction(text, 0x2B00200C) == expected
    # The instruction in front of it holds no relocated field.
    if "rip" not in text:
        assert unit.rewrite_instruction(text, 0x2B002007) == text


@pytest.mark.needs_disassembler
def test_a_jump_table_of_image_relative_addresses_is_followed(analyse, tmp_path):
    # sub rsp, 56; cmp ecx, 1; ja 0x2c; mov eax, ecx; lea rdx, [rip + __ImageBase]
    # mov ecx, dword ptr [rdx + 4*rax + table]; add rcx, rdx; jmp rcx
    code = bytes.fromhex(
        "4883ec38 83f901 7723 89c8 488d1500000000 8b8c8200000000 4801d1 ffe1"
        # At 0x1e and 0x25: mov eax, n; jmp 0x2c
        "b801000000 eb07 b802000000 eb00 4883c438 c3"
    )
    data = build_coff(
        AMD64,
        [
            Section(".text", code, relocations=[(14, 2, REL32), (21, 1, ADDR32NB)]),
            Section(
                ".rdata",
                bytes([0x1E, 0, 0, 0, 0x25, 0, 0, 0]),
                RDATA_FLAGS,
                [(0, 3, ADDR32NB), (4, 3, ADDR32NB)],
            ),
        ],
        [
            Symbol("choose", 1, 0, FUNCTION),
            Symbol("table", 2, storage=3),
            Symbol("__ImageBase"),
            Symbol(".text", 1, storage=3),
        ],
    )
    (record,) = analyse(data).coverage
    assert (record.functions_known, record.functions_analysed) == (1, 1)
    unit = _loaded(tmp_path, data)
    assert unit.rewrite_instruction("lea rdx, [rip - 8210]", 0x2B00200B) == (
        "lea rdx, [__ImageBase]"
    )
    assert unit.rewrite_instruction("mov ecx, dword ptr [rdx + 4*rax + 12288]", 0x2B002012) == (
        "mov ecx, dword ptr [rdx + 4*rax + imagerel(.rdata[2]+0x0)]"
    )


def test_the_unwind_table_is_built_with_one_pass_over_the_failed_relocations(tmp_path):
    class Counted(list):
        passes = 0

        def __iter__(self):
            Counted.passes += 1
            return super().__iter__()

    record = b"".join(n.to_bytes(4, "little") for n in (0, 32, 0))
    fields = [(0, 0, ADDR32NB), (4, 0, ADDR32NB), (8, 1, ADDR32NB)]
    path = tmp_path / "code.obj"
    path.write_bytes(
        build_coff(
            AMD64,
            [
                Section(".text", _copy(64)),
                Section(".xdata", UNWIND, RDATA_FLAGS),
                *[Section(".pdata", record, RDATA_FLAGS, fields) for _ in range(50)],
                Section(".pdata", record, RDATA_FLAGS, [(0, 0, 0x55)]),
            ],
            CODE_SYMBOLS,
        )
    )
    image = CoffImage(str(path), parse(str(path)), for_analysis=True)
    assert len(image.skipped_sites) == 1
    image.skipped_sites = Counted(image.skipped_sites)
    table = image._unwind_table()
    assert Counted.passes <= 1
    # The section with the failed relocation is left out.
    assert len(table) == 50 * 12


def test_places_are_found_among_many_sections_and_symbols(tmp_path):
    sections = [Section(".text", bytes(16 + n)) for n in range(40)]
    fields = [(8 * n, 41 + n, ADDR64) for n in range(6)]
    path = tmp_path / "code.obj"
    path.write_bytes(
        build_coff(
            AMD64,
            [*sections, Section(".data", bytes(48), DATA_FLAGS, fields)],
            [
                *[Symbol(f"f{n}", n + 1, 0, FUNCTION) for n in range(41)],
                *[Symbol(name) for name in ("a", "b", "c")],
                *[Symbol(f"common{n}", 0, 8 + n) for n in range(3)],
            ],
        )
    )
    image = CoffImage(str(path), parse(str(path)), for_analysis=True)
    for number in range(1, 41):
        start = image.address_of(number, 0)
        assert start is not None
        assert image.place(start) == (number, 0)
        assert image.place(start + 14 + number) == (number, 14 + number)
        assert image.address_of(number, 15 + number) is None
        if (15 + number) % 16:
            # The next section starts at the next multiple of 16.
            assert image.place(start + 15 + number) is None
    assert image.place(0x2B000000) is None
    targets = [
        int.from_bytes(
            image.binary.get_content_from_virtual_address(image.address_of(41, 8 * n), 8), "little"
        )
        for n in range(6)
    ]
    assert [image.describe_address(target) for target in targets] == [
        "a",
        "b",
        "c",
        "common0",
        "common1",
        "common2",
    ]
    assert image.describe_address(targets[5] + 9) == "common2+0x9"


def test_only_the_slots_of_variables_lose_their_name(tmp_path):
    """The lookup table and the address table of a module agree on it."""
    code = bytes.fromhex("ff1500000000 488b0500000000 ff1500000000 488b0500000000 c3")
    path = tmp_path / "code.obj"
    path.write_bytes(
        build_coff(
            AMD64,
            [Section(".text", code, relocations=[(2, 1, 4), (9, 2, 4), (15, 3, 4), (22, 4, 4)])],
            [
                Symbol("f", 1, 0, FUNCTION),
                Symbol("__imp_MSVCRT$memcpy"),
                Symbol("strcpy"),
                Symbol("__imp_USER32$MessageBoxA"),
                Symbol("memmove"),
            ],
        )
    )
    image = CoffImage(str(path), parse(str(path)), for_analysis=True)
    found = [
        (entry.is_ordinal, "" if entry.is_ordinal else entry.name, entry.ilt_value)
        for module in image.binary.imports
        for entry in module.entries
    ]
    assert sorted(name for ordinal, name, _ in found if not ordinal) == ["MessageBoxA", "memcpy"]
    ordinals = [lookup for ordinal, _, lookup in found if ordinal]
    assert len(ordinals) == 2
    assert all(lookup >> 63 for lookup in ordinals)


@pytest.mark.needs_disassembler
def test_a_function_at_the_end_of_a_section_is_not_the_next_function(analyse):
    data = build_coff(
        AMD64,
        [
            Section(".text", _copy(16), relocations=[(20, 3, REL32)]),
            Section(".text$b", _copy(64), relocations=[(20, 3, REL32)]),
        ],
        [
            Symbol("empty", 1, 32, FUNCTION),
            Symbol("copy16", 1, 0, FUNCTION),
            Symbol("copy64", 2, 0, FUNCTION),
            Symbol(MEMCPY),
        ],
    )
    report = analyse(data, rules=COPY)
    assert [finding.function.name for finding in report.findings] == ["copy64"]
    (record,) = report.coverage
    assert (record.functions_known, record.functions_analysed) == (3, 2)
    (entry,) = record.not_assessed
    assert (entry.name, str(entry.place)) == ("empty", ".text[1]+0x20")
    assert entry.reason is NotAssessedReason.NOT_DISASSEMBLED


@pytest.mark.needs_disassembler
def test_a_relocation_outside_its_section_says_nothing_about_the_next_one(analyse):
    data = build_coff(
        AMD64,
        [
            # The second field would be at offset 14 of the next section.
            Section(".text", _copy(64), relocations=[(20, 2, REL32), (46, 2, REL32)]),
            Section(".text$b", _copy(64), relocations=[(20, 2, REL32)]),
        ],
        [Symbol("first", 1, 0, FUNCTION), Symbol("second", 2, 0, FUNCTION), Symbol(MEMCPY)],
    )
    report = analyse(data, rules=COPY)
    assert [finding.function.name for finding in report.findings] == ["first", "second"]
    assert report.coverage[0].functions_analysed == 2
    assert report.coverage[0].not_assessed == ()


def _weak(name: str, default: int) -> Symbol:
    """A weak external symbol whose default is the symbol of an index."""
    record = default.to_bytes(4, "little") + (3).to_bytes(4, "little") + bytes(10)
    return Symbol(name, storage=WEAK_EXTERNAL, aux=(record,))


@pytest.mark.needs_disassembler
def test_the_contents_of_a_weak_default_are_not_known(analyse):
    def data(symbol: Symbol) -> bytes:
        code = COPY_STRING
        return build_coff(
            AMD64,
            [
                Section(".text", code, relocations=[(7, 3, REL32), (18, 2, REL32)]),
                Section(".rdata", b"fits\0\0\0\0", RDATA_FLAGS),
            ],
            [
                Symbol("copy", 1, 0, FUNCTION),
                Symbol("default", 2),
                Symbol("__imp_MSVCRT$strcpy"),
                symbol,
            ],
        )

    assert analyse(data(Symbol("s", 2)), rules=UNBOUNDED).findings == ()
    assert _ids(analyse(data(_weak("s", 1)), rules=UNBOUNDED)) == [UNBOUNDED]


@pytest.mark.needs_disassembler
def test_a_weak_function_does_not_act_as_its_default(analyse):
    def data(symbol: Symbol) -> bytes:
        # mov r8d, 64; call w; nop; add rsp, 56; ret, and jmp memcpy at 48.
        load = bytes.fromhex("41b840000000 e800000000 90 4883c438 c3")
        code = (PROLOGUE + load).ljust(48, b"\xcc") + bytes.fromhex("ff2500000000")
        return build_coff(
            AMD64,
            [Section(".text", code, relocations=[(19, 3, REL32), (50, 2, REL32)])],
            [
                Symbol("copy64", 1, 0, FUNCTION),
                Symbol("default", 1, 48, FUNCTION),
                Symbol(MEMCPY),
                symbol,
            ],
        )

    assert _ids(analyse(data(Symbol("w", 1, 48, FUNCTION)), rules=COPY)) == [COPY]
    report = analyse(data(_weak("w", 1)), rules=COPY)
    assert report.findings == ()
    assert report.coverage[0].functions_analysed == 2


@pytest.mark.needs_disassembler
def test_equal_offsets_in_two_sections_are_two_places(analyse):
    """Both sections have one name, as the sections of inline functions do."""
    data = build_coff(
        AMD64,
        [Section(".text$x", _copy(64), relocations=[(20, 2, REL32)]) for _ in range(2)],
        [Symbol("one", 1, 0, FUNCTION), Symbol("two", 2, 0, FUNCTION), Symbol(MEMCPY)],
    )
    report = analyse(data, rules=COPY)
    first, second = report.findings
    assert (first.function.place.key, second.function.place.key) == (0x1_0000_0000, 0x2_0000_0000)
    assert (first.place.key, second.place.key) == (0x1_0000_0012, 0x2_0000_0012)
    assert first.finding_id != second.finding_id
    (run,) = build_sarif([], memory_safety=[report])["runs"]
    sections = [entry for entry in run["addresses"] if entry["kind"] == "section"]
    assert sections == [
        {"kind": "section", "name": ".text$x", "properties": {"sectionIndex": 1}},
        {"kind": "section", "name": ".text$x", "properties": {"sectionIndex": 2}},
    ]
    functions = [entry for entry in run["addresses"] if entry["kind"] == "function"]
    parents = [run["addresses"][entry["parentIndex"]] for entry in functions]
    assert parents == sections


@pytest.mark.needs_disassembler
def test_functions_without_a_symbol_are_named_by_their_place(analyse):
    # sub rsp, 8192; call other; nop; add rsp, 8192; ret: no page is touched.
    code = bytes.fromhex("4881ec00200000 e800000000 90 4881c400200000 c3").ljust(32, b"\xcc")
    data = build_coff(
        AMD64,
        [
            Section(".text", code, relocations=[(8, 0, REL32)]),
            Section(".text$y", code, relocations=[(8, 0, REL32)]),
            Section(".text$z", _copy(64), relocations=[(20, 1, REL32)]),
        ],
        # A program may name a function like this itself.
        [Symbol("other"), Symbol(MEMCPY), Symbol("sub_10", 2, 0, FUNCTION)],
    )
    report = analyse(data)
    probes = report.coverage[0].mitigation_coverage["ratios"]["stack_clash"]
    assert probes["unprotected"] == ["sub_10", ".text[1]+0x0"]
    (finding,) = [item for item in report.findings if item.rule_id == COPY]
    assert finding.function.name is None
    assert str(finding.function.place) == ".text$z[3]+0x0"
    assert "sub_2" not in json.dumps(memory_safety_document(report))


@pytest.mark.needs_disassembler
def test_an_object_has_no_program_entry(analyse, monkeypatch):
    searched = []
    monkeypatch.setattr(
        summaries, "program_entry_function", lambda *args, **options: searched.append(args)
    )
    analyse(_two_copies())
    assert searched == []


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(("kind", "stored"), [(REL32, -4), (REL32 + 4, 0)])
def test_an_immediate_behind_a_relative_operand_does_not_move_it(tmp_path, analyse, kind, stored):
    """Compilers state the four bytes in the relocation's type or in the field."""
    # sub rsp, 56; mov ecx, 16; call malloc; mov qword ptr [rsp + 40], rax
    # mov dword ptr [rip + s], 1; mov rax, qword ptr [rsp + 40]
    # mov qword ptr [rax], 5; add rsp, 56; ret
    code = bytearray.fromhex(
        "4883ec38 b910000000 e800000000 4889442428 c7050000000001000000"
        "488b442428 48c70005000000 4883c438 c3"
    )
    code[21:25] = stored.to_bytes(4, "little", signed=True)
    data = build_coff(
        AMD64,
        [
            Section(".text", bytes(code), relocations=[(10, 1, REL32), (21, 2, kind)]),
            Section(".bss", flags=BSS_FLAGS, uninitialized_size=4),
        ],
        [Symbol("store", 1, 0, FUNCTION), Symbol("malloc"), Symbol("s", 2)],
    )
    unit = _loaded(tmp_path, data)
    assert unit.rewrite_instruction("mov dword ptr [rip + 4067], 1", 0x2B002013) == (
        "mov dword ptr [.bss[2]+0x0], 1"
    )
    # The store reaches the variable only, so the pointer in the frame, which
    # may be null, is still known when the program loads it.
    assert _ids(analyse(data, rules="BLINT-MS-NULL-001")) == ["BLINT-MS-NULL-001"]
