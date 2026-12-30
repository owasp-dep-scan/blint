"""How output about a COFF object says where something is.

Nothing in an object has an address. The disassembler reads a layout that
blint makes up, so evidence names the section and offset, and an address of
the layout appears only where it is labelled as synthetic.
"""

import json
import re
import struct

import pytest

from blint.lib.analysis import (
    _build_gexf_tree,
    _build_graphml_tree,
    _build_mermaid_callgraph_text,
    load_default_rules,
)
from blint.lib.binary import parse
from blint.lib.callgraph.match import build_report, match_callgraphs
from blint.lib.callgraph.model import load_binary_callgraph
from blint.lib.coff_image import CoffImage
from blint.lib.coff_places import label_layout_addresses
from blint.lib.review_runner import ReviewRunner
from blint.lib.sarif import build_sarif
from tests.coff_fixtures import (
    AMD64,
    ARM64,
    DATA_FLAGS,
    FUNCTION,
    I386,
    RDATA_FLAGS,
    STATIC,
    TEXT_FLAGS,
    Section,
    Symbol,
    build_coff,
)

BASE = 0x2B000000
DIR32, REL32_I386 = 0x06, 0x14
ADDR32NB, REL32 = 0x03, 0x04
LAYOUT_NUMBER = re.compile(r"2b00[0-9a-f]{4}|7214\d{5}", re.IGNORECASE)

pytestmark = pytest.mark.needs_disassembler


@pytest.fixture
def disassemble(tmp_path):
    def run(data: bytes, name: str = "code.obj") -> dict:
        path = tmp_path / name
        path.write_bytes(data)
        return parse(str(path), disassemble=True)

    return run


def _records(metadata: dict) -> dict[str, dict]:
    return {record["name"]: record for record in metadata["disassembled_functions"].values()}


def _place(section: str, index: int, offset: int, address: int) -> dict:
    return {
        "section": section,
        "section_index": index,
        "section_offset": offset,
        "synthetic_address": hex(address),
    }


def _unlabelled(value, path: str = "") -> list[str]:
    """The paths of layout numbers that nothing marks as synthetic."""
    if isinstance(value, dict):
        if value.get("synthetic_addresses"):
            return []
        return [
            found
            for key, item in value.items()
            if not key.startswith("synthetic_")
            for found in [
                *([f"{path}.{key}"] if LAYOUT_NUMBER.search(key) else []),
                *_unlabelled(item, f"{path}.{key}"),
            ]
        ]
    if isinstance(value, list):
        return [found for item in value for found in _unlabelled(item, f"{path}[]")]
    return [path] if LAYOUT_NUMBER.search(str(value)) else []


def _suspicious_object() -> bytes:
    """Two functions in one section. The second makes a system call."""
    code = (
        b"\xc3".ljust(16, b"\xcc")
        + b"\x4c\x8b\xd1"  # mov r10, rcx
        + b"\x0f\x05"  # syscall
        + b"\xff\xd0"  # call rax
        + b"\xc3"  # ret
    )
    return build_coff(
        AMD64,
        [Section(".data", b"\0" * 8, DATA_FLAGS), Section(".text$x", code)],
        [
            Symbol("leaf", section=2, type=FUNCTION),
            Symbol("sysc", section=2, value=16, type=FUNCTION),
        ],
    )


SYSC = _place(".text$x", 2, 16, BASE + 0x1010)


def _reviews(metadata: dict) -> list[dict]:
    load_default_rules()
    runner = ReviewRunner()
    runner.run_review(metadata)
    return runner.process_review("code.obj", "code.obj")


def test_review_evidence_names_the_section_and_offset(disassemble):
    evidence = {r["id"]: r["evidence"] for r in _reviews(disassemble(_suspicious_object()))}
    assert evidence["INDIRECT_EXECUTION"] == [
        {
            "function": "sysc",
            "address": None,
            "section_location": SYSC,
            "snippet": "mov r10, rcx",
        }
    ]
    # Evidence can hold a list of functions one level down.
    (syscall,) = evidence["USERMODE_DIRECT_SYSCALL"]
    assert syscall["functions"] == [
        {"function": "sysc", "address": None, "section_location": SYSC}
    ]
    assert _unlabelled(list(evidence.values())) == []


def test_sarif_of_a_review_has_no_absolute_address(disassemble):
    reviews = _reviews(disassemble(_suspicious_object()))
    log = build_sarif([], reviews=reviews)
    assert _unlabelled(log) == []
    assert "absoluteAddress" not in json.dumps(log)
    results = {result["ruleId"]: result for result in log["runs"][0]["results"]}
    (evidence,) = results["INDIRECT_EXECUTION"]["properties"]["evidence"]
    assert evidence["section_location"] == SYSC


def test_a_made_up_name_is_the_place_of_its_function(disassemble):
    """``sub_1000`` would give the reader an address that nothing has.

    The name has the number of the section and the offset, and review evidence
    shows the place itself.
    """
    code = b"\x48\x89\xc8\xff\xd0\xc3"  # mov rax, rcx; call rax; ret
    metadata = disassemble(build_coff(AMD64, [Section(".text", code)], [Symbol("unused")]))
    assert [entry["name"] for entry in metadata["discovered_functions"]] == ["sub_1_0"]
    assert [node["name"] for node in metadata["callgraph"]["nodes"]] == ["sub_1_0"]
    assert list(metadata["disassembled_functions"]) == [f"{BASE + 0x1000:#x}::sub_1_0"]
    evidence = {r["id"]: r["evidence"] for r in _reviews(metadata)}
    assert evidence["INDIRECT_EXECUTION"][0]["function"] == ".text[1]+0x0"


def test_the_quoted_instruction_names_its_operand(disassemble):
    code = b"\xa1\0\0\0\0\xff\xd0\xc3"  # mov eax, [__imp__ext]; call eax; ret
    metadata = disassemble(
        build_coff(
            I386,
            [Section(".text", code, relocations=[(1, 1, DIR32)])],
            [Symbol("_go", section=1, type=FUNCTION), Symbol("__imp__ext")],
        )
    )
    evidence = {r["id"]: r["evidence"] for r in _reviews(metadata)}
    assert evidence["INDIRECT_EXECUTION"][0]["snippet"] == "mov eax, dword ptr [ext]"


def test_callgraph_exports_show_places(disassemble):
    callgraph = disassemble(_suspicious_object())["callgraph"]
    assert callgraph["nodes"][1]["section_location"] == SYSC
    assert 'N1["sysc (.text$x[2]+0x10)"]' in _build_mermaid_callgraph_text(callgraph)
    for tree in (_build_graphml_tree(callgraph), _build_gexf_tree(callgraph)):
        texts = [*(e.text or "" for e in tree.iter()), *(e.get("label", "") for e in tree.iter())]
        assert "sysc (.text$x[2]+0x10)" in texts
        assert not any(LAYOUT_NUMBER.search(text) for text in texts)


def test_callgraph_matches_show_places(disassemble):
    metadata = disassemble(_suspicious_object())
    source = load_binary_callgraph(metadata)
    binary = load_binary_callgraph(metadata)
    report = build_report(source, binary, match_callgraphs(source, binary))
    found = [entry.get("section_location") for entry in report["matches"]]
    assert found and all(found)
    assert {entry["address"] for entry in report["matches"]} == {None}


# Numbers in the listing


def _i386_object(code: bytes, relocations: list, data: bytes = b"\0\0\0\0Kerberos\0") -> bytes:
    return build_coff(
        I386,
        [Section(".text", code, relocations=relocations), Section(".rdata", data, RDATA_FLAGS)],
        [
            Symbol("_go", section=1, type=FUNCTION),
            Symbol("_text", section=2, value=4, storage=STATIC),
            Symbol("_ext"),
            Symbol("_fp"),
        ],
    )


KERBEROS = _place(".rdata", 2, 4, BASE + 0x3004)


def _arguments(metadata: dict) -> list[dict]:
    keys = ("callee", "argument", "value", "string", "section_location", "symbol_location")
    return [
        {key: entry[key] for key in keys if key in entry}
        for entry in metadata.get("call_site_arguments", [])
    ]


TEXT_ARGUMENT = {
    "callee": "ext",
    "argument": 0,
    "value": None,
    "string": "Kerberos",
    "section_location": KERBEROS,
}


@pytest.mark.parametrize(
    "setup, field",
    [
        # clang -O0: lea eax, [text]; mov [esp], eax
        (b"\x83\xec\x04\x8d\x05%s\x89\x04\x24", 5),
        # mov ecx, offset text; push ecx
        (b"\xb9%s\x51", 1),
        # push offset text
        (b"\x68%s", 1),
        # sub esp, 4; mov dword ptr [esp], offset text
        (b"\x83\xec\x04\xc7\x04\x24%s", 6),
        # xor eax, eax; add eax, offset text; push eax
        (b"\x31\xc0\x05%s\x50", 3),
        # xor ecx, ecx; lea eax, [ecx + text]; push eax
        (b"\x31\xc9\x8d\x81%s\x50", 4),
    ],
)
def test_an_i386_pointer_argument_needs_a_relocation(disassemble, setup, field):
    def run(stored: int, relocations: list) -> list[dict]:
        code = setup % struct.pack("<I", stored)
        call = [(len(code) + 1, 2, REL32_I386)]
        return _arguments(
            disassemble(_i386_object(code + b"\xe8\0\0\0\0\xc3", relocations + call))
        )

    assert run(0, [(field, 1, DIR32)]) == [TEXT_ARGUMENT]
    # The same number without a relocation is a constant of the program, or
    # nothing that is known when a register is loaded with an address.
    address = BASE + 0x3004
    constant = [{"callee": "ext", "argument": 0, "value": address}]
    is_absolute_lea = setup.startswith(b"\x83\xec\x04\x8d")
    assert run(address, []) == ([] if is_absolute_lea else constant)


def test_a_constant_and_a_pointer_of_the_same_value_are_two_entries(disassemble):
    code = (
        b"\x68\0\0\0\0\xe8\0\0\0\0"  # push offset text; call ext
        b"\x68" + struct.pack("<I", BASE + 0x3004) + b"\xe8\0\0\0\0\xc3"
    )
    relocations = [(1, 1, DIR32), (6, 2, REL32_I386), (16, 2, REL32_I386)]
    found = _arguments(disassemble(_i386_object(code, relocations)))
    constant = {"callee": "ext", "argument": 0, "value": BASE + 0x3004}
    assert len(found) == 2
    assert TEXT_ARGUMENT in found and constant in found


def test_a_pointer_to_an_undefined_symbol_names_it(disassemble):
    code = b"\x68\0\0\0\0\xe8\0\0\0\0\xc3"  # push offset _fp; call ext
    metadata = disassemble(_i386_object(code, [(1, 3, DIR32), (6, 2, REL32_I386)]))
    (argument,) = _arguments(metadata)
    slot = next(a for a, n in metadata["coff_layout"]["import_slots"].items() if n == "fp")
    assert argument == {
        "callee": "ext",
        "argument": 0,
        "value": None,
        "symbol_location": {"symbol": "fp", "synthetic_address": slot},
    }


def test_operands_of_the_listing_are_named(disassemble):
    # mov dword ptr [_text], number; call [_fp]; ret. The immediate has the
    # value of the displacement and is the program's own.
    number = struct.pack("<I", BASE + 0x3004)
    code = b"\xc7\x05\0\0\0\0" + number + b"\xff\x15\0\0\0\0\xc3"
    metadata = disassemble(_i386_object(code, [(2, 1, DIR32), (12, 3, DIR32)]))
    record = _records(metadata)["_go"]
    store, call = record["relocated_operands"]
    assert store == {
        "line": 0,
        "operands": [{"operand": ".rdata[2]+0x4", "synthetic_address": hex(BASE + 0x3004)}],
        "instruction": f"mov dword ptr [.rdata[2]+0x4], {BASE + 0x3004}",
    }
    assert call["instruction"] == "call dword ptr [fp]"
    (target,) = record["direct_call_targets"]
    assert target["raw_operand"] == "dword ptr [fp]"
    assert [e["target"] for e in metadata["callgraph"]["external"]] == ["dword ptr [fp]"]


def test_an_image_relative_number_is_no_address(disassemble):
    code = b"\x8b\x80\0\0\0\0\xc3"  # mov eax, [eax + text@imagerel]; ret
    record = _records(disassemble(_i386_object(code, [(2, 1, 0x07)])))["_go"]
    assert record["relocated_operands"] == [
        {
            "line": 0,
            "operands": [{"operand": "imagerel(.rdata[2]+0x4)", "synthetic_offset": "0x2004"}],
            "instruction": "mov eax, dword ptr [eax + imagerel(.rdata[2]+0x4)]",
        }
    ]


def test_every_layout_number_in_the_metadata_is_labelled(disassemble):
    code = (
        b"\x68\0\0\0\0\xe8\0\0\0\0"  # push offset text; call ext
        b"\xff\x15\0\0\0\0\xc3"  # call [_fp]; ret
    )
    relocations = [(1, 1, DIR32), (6, 2, REL32_I386), (12, 3, DIR32)]
    metadata = disassemble(_i386_object(code, relocations))
    assert LAYOUT_NUMBER.search(json.dumps(metadata, default=str))
    metadata["disassembled_functions"] = list(metadata["disassembled_functions"].values())
    assert _unlabelled(metadata) == []


# Where a pointer points: the section of its relocation counts

ADDR64, ADDR32 = 0x01, 0x02
CALLS = {
    # push offset, or a register loaded with the address; then call ext.
    I386: (b"\x68\0\0\0\0\xe8\0\0\0\0\xc3", [(1, 1, DIR32), (6, 2, REL32_I386)]),
    AMD64: (b"\x48\x8d\x0d\0\0\0\0\xe8\0\0\0\0\xc3", [(3, 1, REL32), (8, 2, REL32)]),
    ARM64: (
        struct.pack("<4I", 0x90000000, 0x91000000, 0x94000000, 0xD65F03C0),
        [(0, 1, 4), (4, 1, 6), (8, 2, 3)],
    ),
}


def _pointer_object(machine: int, distance: int) -> bytes:
    """``ext(table + distance)``, with a string right behind the table."""
    code, relocations = CALLS[machine]
    code = bytearray(code)
    if machine == ARM64:
        for at, shift in ((0, None), (4, 10)):
            word = int.from_bytes(code[at : at + 4], "little")
            if shift is None:
                word |= (distance & 3) << 29 | (distance >> 2 & 0x7FFFF) << 5
            else:
                word |= (distance & 0xFFF) << shift
            code[at : at + 4] = word.to_bytes(4, "little")
    else:
        at = relocations[0][0]
        code[at : at + 4] = struct.pack("<i", distance)
    return build_coff(
        machine,
        [
            Section(".text", bytes(code), TEXT_FLAGS, relocations),
            Section(".rdata", b"\1" * 16, RDATA_FLAGS),
            Section(".rdata", b"neighbour\0", RDATA_FLAGS),
        ],
        [
            Symbol("_go" if machine == I386 else "go", section=1, type=FUNCTION),
            Symbol("table", section=2, storage=STATIC),
            Symbol("_ext" if machine == I386 else "ext"),
        ],
    )


@pytest.mark.parametrize("machine", CALLS)
@pytest.mark.parametrize("distance", [0, 16, 20, -4])
def test_a_pointer_counts_from_the_section_of_its_relocation(disassemble, machine, distance):
    """The end of the table has the address at which the string starts."""
    metadata = disassemble(_pointer_object(machine, distance))
    assert _arguments(metadata) == [
        {
            "callee": "ext",
            "argument": 0,
            "value": None,
            "section_location": _place(".rdata", 2, distance, BASE + 0x3000 + distance),
        }
    ]


def _x64(code: bytes, relocations: list) -> bytes:
    call = [(len(code) + 1, 2, REL32)]
    return build_coff(
        AMD64,
        [
            Section(".text", code + b"\xe8\0\0\0\0\xc3", TEXT_FLAGS, relocations + call),
            Section(".rdata", b"\0\0\0\0Kerberos\0", RDATA_FLAGS),
        ],
        [
            Symbol("go", section=1, type=FUNCTION),
            Symbol("text", section=2, value=4, storage=STATIC),
            Symbol("ext"),
            Symbol("__ImageBase"),
            Symbol("__imp___ImageBase"),
        ],
    )


@pytest.mark.parametrize(
    "code, relocations",
    [
        (b"\xb9\0\0\0\0", [(1, 1, ADDR32)]),  # mov ecx, offset text
        (b"\x48\xb9" + b"\0" * 8, [(2, 1, ADDR64)]),  # movabs rcx, offset text
        (b"\x48\x8d\x0c\x25\0\0\0\0", [(4, 1, ADDR32)]),  # lea rcx, [text]
        # xor ecx, ecx; add rcx, offset text
        (b"\x31\xc9\x48\x81\xc1\0\0\0\0", [(5, 1, ADDR32)]),
        # xor ecx, ecx; lea rcx, [rcx + text]
        (b"\x31\xc9\x48\x8d\x89\0\0\0\0", [(5, 1, ADDR32)]),
        # mov eax, offset text; mov ecx, eax
        (b"\xb8\0\0\0\0\x89\xc1", [(1, 1, ADDR32)]),
        # lea rdx, [rip + __ImageBase]; lea rcx, [rdx + text@imagerel]
        (
            b"\x48\x8d\x15\0\0\0\0\x48\x8d\x8a\0\0\0\0",
            [(3, 3, REL32), (10, 1, ADDR32NB)],
        ),
    ],
)
def test_every_way_to_load_an_address_on_x64(disassemble, code, relocations):
    found = [e for e in _arguments(disassemble(_x64(code, relocations))) if e["argument"] == 0]
    assert found == [TEXT_ARGUMENT]


@pytest.mark.parametrize("kind", [ADDR32NB, 0x0B])
def test_an_offset_that_a_relocation_wrote_is_no_constant(disassemble, kind):
    """A linker writes another number there, whatever this one is."""
    code = b"\xb9\0\0\0\0"  # mov ecx, offset text@imagerel, or @secrel32
    assert _arguments(disassemble(_x64(code, [(1, 1, kind)]))) == []
    plain = b"\xb9\x04\x30\0\0"
    assert [e["value"] for e in _arguments(disassemble(_x64(plain, [])))] == [0x3004]


def test_the_image_base_has_its_name_and_its_slot_is_another_place(disassemble):
    def symbol(index: int) -> dict:
        code = b"\x48\x8d\x0d\0\0\0\0"  # lea rcx, [rip + symbol]
        (argument,) = _arguments(disassemble(_x64(code, [(3, index, REL32)])))
        return argument["symbol_location"]

    assert symbol(3) == {"symbol": "__ImageBase", "synthetic_address": hex(BASE)}
    # __imp___ImageBase is a slot like that of any other import.
    assert int(symbol(4)["synthetic_address"], 16) > BASE


def test_a_pointer_beyond_a_symbol_says_how_far(disassemble):
    code = b"\x68" + struct.pack("<I", 0x200) + b"\xe8\0\0\0\0\xc3"
    (argument,) = _arguments(disassemble(_i386_object(code, [(1, 3, DIR32), (6, 2, REL32_I386)])))
    assert argument["symbol_location"]["symbol"] == "fp+0x200"


@pytest.mark.parametrize(
    "setup, field",
    [
        (b"\xb8\0\1\0\0\x2d%s\x50", 6),  # mov eax, 256; sub eax, offset; push eax
        (b"\xb8\xff\0\0\0\x25\x25%s\x50", 6),  # mov eax, 255; and eax, offset; push eax
        (b"\xb8\xff\0\0\0\x0d%s\x50", 6),  # mov eax, 255; or eax, offset; push eax
    ],
)
def test_arithmetic_that_makes_no_pointer_is_unknown(disassemble, setup, field):
    code = setup % b"\0\0\0\0"
    relocations = [(field, 1, DIR32), (len(code) + 1, 2, REL32_I386)]
    assert _arguments(disassemble(_i386_object(code + b"\xe8\0\0\0\0\xc3", relocations))) == []


def test_the_difference_of_two_addresses_is_unknown(disassemble):
    code = b"\xb8\0\0\0\0\x2d\x02\0\0\0\x50\xe8\0\0\0\0\xc3"
    relocations = [(1, 1, DIR32), (6, 1, DIR32), (12, 2, REL32_I386)]
    assert _arguments(disassemble(_i386_object(code, relocations))) == []


def test_an_index_in_a_cleared_register_makes_a_pointer(disassemble):
    code = b"\x31\xc0\x0d\0\0\0\0\x50\xe8\0\0\0\0\xc3"  # xor eax, eax; or eax, offset text
    found = _arguments(disassemble(_i386_object(code, [(3, 1, DIR32), (9, 2, REL32_I386)])))
    assert found == [TEXT_ARGUMENT]


# Numbers of the program that have the value of an address of the layout


@pytest.mark.parametrize(
    "machine, code",
    [
        (I386, b"\xb8" + struct.pack("<I", BASE + 0x2000) + b"\xff\xd0\xc3"),
        (AMD64, b"\x48\xb8" + struct.pack("<Q", BASE + 0x2000) + b"\xff\xd0\xc3"),
    ],
)
def test_a_call_through_a_constant_names_no_callee(disassemble, machine, code):
    data = build_coff(
        machine,
        [Section(".text", code + b"\xe8\0\0\0\0", TEXT_FLAGS, [(len(code) + 1, 1, REL32)])],
        [Symbol("go", section=1, type=FUNCTION), Symbol("ext")],
    )
    if machine == I386:
        data = data.replace(
            struct.pack("<IIH", len(code) + 1, 1, REL32),
            struct.pack("<IIH", len(code) + 1, 1, REL32_I386),
        )
    record = next(iter(disassemble(data)["disassembled_functions"].values()))
    target = record["direct_call_targets"][0]
    assert (target["target_name"], target["target_address"]) == ("", "")
    assert "operand_address" not in target


def test_a_call_through_the_address_of_a_slot_needs_a_relocation(disassemble):
    def target(stored: int, relocations: list) -> tuple[dict, dict]:
        code = b"\xff\x15" + struct.pack("<I", stored) + b"\xe8\0\0\0\0\xc3"
        data = build_coff(
            I386,
            [Section(".text", code, relocations=[*relocations, (7, 1, REL32_I386)])],
            [Symbol("_go", section=1, type=FUNCTION), Symbol("__imp__ext")],
        )
        metadata = disassemble(data)
        return metadata, _records(metadata)["_go"]["direct_call_targets"][0]

    metadata, through_slot = target(0, [(2, 1, DIR32)])
    assert through_slot["target_name"] == "ext"
    (slot,) = metadata["coff_layout"]["import_slots"]
    _, through_constant = target(int(slot, 16), [])
    assert (through_constant["target_name"], through_constant["target_address"]) == ("", "")


def test_an_operand_is_named_by_its_line(disassemble):
    """The first number is an address, the equal one in the call is not."""
    number = struct.pack("<I", BASE + 0x3004)
    code = b"\x68\0\0\0\0\xe8\0\0\0\0\xb8" + number + b"\xff\xd0\xff\x15\0\0\0\0\xc3"
    relocations = [(1, 1, DIR32), (6, 2, REL32_I386), (19, 3, DIR32)]
    metadata = disassemble(_i386_object(code, relocations))
    raw = [t["raw_operand"] for t in _records(metadata)["_go"]["direct_call_targets"]]
    assert raw[1:] == [str(BASE + 0x3004), "dword ptr [fp]"]


def test_a_relocated_immediate_is_picked_over_an_equal_displacement(disassemble):
    # mov dword ptr [number], offset text; ret
    code = b"\xc7\x05" + struct.pack("<I", BASE + 0x2004) + b"\0\0\0\0\xc3"
    record = _records(disassemble(_i386_object(code, [(6, 1, DIR32)])))["_go"]
    (line,) = record["relocated_operands"]
    assert line["operands"][0]["synthetic_address"] == hex(BASE + 0x2004)
    assert line["instruction"] == f"mov dword ptr [{BASE + 0x2004}], .rdata[2]+0x4"


def test_a_jump_table_at_a_constant_is_not_followed(disassemble):
    def graph(stored: int, relocations: list) -> dict:
        code = (
            b"\x8b\x44\x24\x04\x83\xf8\x01\x77\x07"  # eax = argument; if over 1, skip
            b"\xff\x24\x85" + struct.pack("<I", stored) + b"\xc3\x90\xc3"  # jmp [table + eax * 4]
        )
        entries = struct.pack("<II", 16, 18)
        return _records(
            disassemble(
                build_coff(
                    I386,
                    [
                        Section(".text", code, TEXT_FLAGS, relocations),
                        Section(".rdata", entries, RDATA_FLAGS, [(0, 2, DIR32), (4, 2, DIR32)]),
                    ],
                    [
                        Symbol("_go", section=1, type=FUNCTION),
                        Symbol("_table", section=2, storage=STATIC),
                        Symbol(".text", section=1, storage=STATIC),
                    ],
                )
            )
        )["_go"]["cfg"]

    (table,) = graph(0, [(12, 1, DIR32)])["jump_tables"]
    address = int(table["address"], 16)
    assert table["section_location"] == _place(".rdata", 2, 0, address)
    constant = graph(address, [])
    assert constant["jump_tables"] == []
    (jump,) = constant["unresolved_indirect_jumps"]
    # The number is the program's own, so it is at no place of the object.
    assert jump["table"] == hex(address) and "section_location" not in jump


def test_call_targets_and_unresolved_jumps_have_places(disassemble):
    # call leaf; mov eax, [esp + 4]; jmp [table + eax * 4]; leaf: ret
    code = b"\xe8\x0b\0\0\0\x8b\x44\x24\x04\xff\x24\x85\0\0\0\0\xc3"
    metadata = disassemble(
        build_coff(
            I386,
            [
                Section(".text", code, relocations=[(12, 2, DIR32)]),
                Section(".rdata", b"\0" * 8, RDATA_FLAGS),
            ],
            [
                Symbol("_go", section=1, type=FUNCTION),
                Symbol("_leaf", section=1, value=16, type=FUNCTION),
                Symbol("_table", section=2, storage=STATIC),
            ],
        )
    )
    record = _records(metadata)["_go"]
    target = record["direct_call_targets"][0]
    assert target["section_location"] == _place(".text", 1, 16, BASE + 0x1010)
    (jump,) = record["cfg"]["unresolved_indirect_jumps"]
    assert jump["section_location"] == _place(".rdata", 2, 0, BASE + 0x2000)


def test_control_flow_and_decoded_string_evidence_is_placed(tmp_path):
    path = tmp_path / "code.obj"
    path.write_bytes(_suspicious_object())
    metadata = parse(str(path))
    image = CoffImage(str(path), metadata)
    start = hex(BASE + 0x1010)
    nested = {
        "flattening": {"header": start, "state": {"kind": "stack"}},
        "interpreter_dispatch": {
            "dispatch_addresses": [start],
            "table_address": hex(BASE + 0x2000),
        },
        "opaque_predicates": [{"address": start, "outcome": "never_taken"}],
    }
    metadata |= {
        "control_flow_evidence": [{"function": "sysc", "address": start, "nested": nested}],
        "decoded_strings": [{"value": "x", "source": hex(BASE + 0x2000), "at": start}],
        "stack_strings": [{"value": "0x10", "address": start}],
    }
    label_layout_addresses(image, metadata)
    data = _place(".data", 1, 0, BASE + 0x2000)
    assert metadata["control_flow_evidence"] == [
        {
            "function": "sysc",
            "address": None,
            "section_location": SYSC,
            "nested": {
                "flattening": {
                    "header": None,
                    "header_section_location": SYSC,
                    "state": {"kind": "stack"},
                },
                "interpreter_dispatch": {
                    "dispatch_addresses": None,
                    "dispatch_section_locations": [SYSC],
                    "table_address": None,
                    "table_section_location": data,
                },
                "opaque_predicates": [
                    {"address": None, "section_location": SYSC, "outcome": "never_taken"}
                ],
            },
        }
    ]
    assert metadata["decoded_strings"] == [
        {
            "value": "x",
            "source": None,
            "source_section_location": data,
            "at": None,
            "at_section_location": SYSC,
        }
    ]
    assert metadata["stack_strings"] == [
        {"value": "0x10", "address": None, "section_location": SYSC}
    ]


def test_crypto_evidence_has_no_address(disassemble):
    metadata = disassemble(
        build_coff(
            AMD64,
            [Section(".text", b"\x31\xc0\xc3".ljust(16, b"\xcc") + b"\xc3")],
            [
                Symbol("leaf", section=1, type=FUNCTION),
                Symbol("AES_encrypt", section=1, value=16, type=FUNCTION),
            ],
        )
    )
    (record,) = metadata["crypto"]["algorithms"]
    assert record["address"] is None
    assert record["section_location"] == {
        "section": ".text",
        "section_index": 1,
        "section_offset": 16,
        "synthetic_address": None,
    }


@pytest.mark.parametrize("is_pointer", [True, False])
def test_an_rpc_interface_is_read_through_its_place(disassemble, is_pointer):
    guid = bytes.fromhex("112233445566778899aabbccddeeff01")
    code = b"\x68" + struct.pack("<I", 0 if is_pointer else BASE + 0x3000) + b"\xe8\0\0\0\0\xc3"
    pointer = [(1, 1, DIR32)] if is_pointer else []
    metadata = disassemble(
        build_coff(
            I386,
            [
                Section(".text", code, relocations=[*pointer, (6, 2, REL32_I386)]),
                Section(".rdata", b"\x44\0\0\0" + guid, RDATA_FLAGS),
            ],
            [
                Symbol("_go", section=1, type=FUNCTION),
                Symbol("_interface", section=2, storage=STATIC),
                Symbol("_RpcServerRegisterIf"),
            ],
        )
    )
    if not is_pointer:
        assert "rpc_interfaces" not in metadata
        return
    (interface,) = metadata["rpc_interfaces"]["interfaces"]
    assert interface["uuid"].startswith("{44332211-")


# Jump tables relative to the start of the image

X64_SWITCH = bytes.fromhex(
    "4883ec38"  # sub rsp, 56
    "83f901"  # cmp ecx, 1
    "7723"  # ja past the cases
    "89c8"  # mov eax, ecx
    "488d1500000000"  # lea rdx, [rip + __ImageBase]
    "8b8c8200000000"  # mov ecx, [rdx + 4*rax + table@imagerel]
    "4801d1"  # add rcx, rdx
    "ffe1"  # jmp rcx
    "b801000000eb07"  # case 0
    "b802000000eb00"  # case 1
    "4883c438c3"
)
ARM64_SWITCH = struct.pack(
    "<18I",
    0x71000C1F,  # cmp w0, #3
    0x540001E8,  # b.hi past the cases
    0x2A0003E8,  # mov w8, w0
    0x90000009,  # adrp x9, table
    0x91000129,  # add x9, x9, :lo12:table
    0xB868792A,  # ldr w10, [x9, x8, lsl #2]
    0x9000000B,  # adrp x11, __ImageBase
    0x9100016B,  # add x11, x11, :lo12:__ImageBase
    0x8B0A016A,  # add x10, x11, x10
    0xD61F0140,  # br x10
    *(word for n in (1, 2, 3, 4) for word in (0x52800000 | n << 5, 0xD65F03C0)),
)


@pytest.mark.parametrize(
    "machine, code, relocations, cases, kind",
    [
        (AMD64, X64_SWITCH, [(14, 2, REL32), (21, 1, ADDR32NB)], (0x1E, 0x25), ADDR32NB),
        (
            ARM64,
            ARM64_SWITCH,
            [(12, 1, 4), (16, 1, 6), (24, 2, 4), (28, 2, 6)],
            (40, 48, 56, 64),
            2,
        ),
    ],
)
def test_a_jump_table_relative_to_the_image_base_is_followed(
    disassemble, machine, code, relocations, cases, kind
):
    table = Section(
        ".rdata",
        struct.pack(f"<{len(cases)}I", *cases),
        RDATA_FLAGS,
        [(4 * n, 3, kind) for n in range(len(cases))],
    )
    metadata = disassemble(
        build_coff(
            machine,
            [Section(".text", code, TEXT_FLAGS, relocations), table],
            [
                Symbol("choose", section=1, type=FUNCTION),
                Symbol("table", section=2, storage=STATIC),
                Symbol("__ImageBase"),
                Symbol(".text", section=1, storage=STATIC),
            ],
        )
    )
    graph = _records(metadata)["choose"]["cfg"]
    assert graph["jump_table_unresolved_count"] == 0
    (found,) = graph["jump_tables"]
    assert found["entries"] == len(cases)
    assert found["section_location"] == _place(".rdata", 2, 0, int(found["address"], 16))
    starts = {int(block["start"], 16) - BASE - 0x2000 for block in graph["blocks"]}
    assert set(cases) <= starts
