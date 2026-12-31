"""C++ landing pads: the exception tables, the graph fields and value recovery.

The parser tests build their tables byte by byte. The expected pads, kinds and
calls of the committed programs come from ``tests/data/landing-pads/truth``,
which is derived from the compilers' assembly and never from blint.
"""

from __future__ import annotations

import bisect
import json
import random
from functools import cache
from pathlib import Path

import pytest

from blint.lib.absint import (
    recover_call_site_arguments_with_method,
    recover_function_stack_strings_with_method,
)
from blint.lib.binary import parse
from blint.lib.cfg import build_function_cfg
from blint.lib.landing_pads import (
    LandingPads,
    PadRange,
    add_landing_pads,
    parse_lsda,
    read_landing_pads,
)
from blint.lib.memsafe.cfa import (
    CfiError,
    EncodedPointer,
    _parse_cfi_section,
    resolve_eh_pointer,
)
from blint.lib.memsafe.isa.model import Instruction, InstructionKind
from blint.lib.similarity import function_cfg_hash

DATA = Path(__file__).parent / "data" / "landing-pads"
PROGRAMS = [
    "x86_64/gcc-O2",
    "x86_64/clang-O2",
    "x86_64/gcc-O2-noncall",
    "x86_64/lpstart",
    "aarch64/gcc-O2",
    "aarch64/clang-O0",
]
NEW_FIELDS = {
    "landing_pads",
    "landing_pad_count",
    "exception_edges",
    "exception_only_block_count",
    "unplaced_landing_pad_count",
}

BASE = 0x5000  # where the test section sits
START, END = 0x1000, 0x1100


def _no_word(_address):
    return None


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _rows(*rows: tuple[int, int, int, int]) -> bytes:
    return b"".join(_uleb(field) for row in rows for field in row)


def _lsda(rows: bytes, actions: bytes = b"", *, lpstart: bytes = b"\xff", encoding: int = 1) -> bytes:
    return lpstart + b"\xff" + bytes([encoding]) + _uleb(len(rows)) + rows + actions


def _parse(data: bytes, **options):
    return parse_lsda(data, BASE, BASE, START, END, 8, _no_word, **options)


# -- the table ---------------------------------------------------------------


def test_rows_count_from_the_function_and_zero_means_no_pad():
    data = _lsda(_rows((0x10, 5, 0x40, 0), (0x20, 8, 0, 0), (0x30, 5, 0x50, 0)))
    ranges, count, whole = _parse(data)
    assert ranges == [
        PadRange(0x1010, 0x1015, 0x1040, "cleanup"),
        PadRange(0x1030, 0x1035, 0x1050, "cleanup"),
    ]
    assert (count, whole) == (3, True)


@pytest.mark.parametrize(
    ("encoding", "size"), [(0x02, 2), (0x03, 4), (0x04, 8), (0x0A, 2), (0x0B, 4), (0x0C, 8), (0, 8)]
)
def test_fixed_width_rows(encoding, size):
    row = b"".join(value.to_bytes(size, "little") for value in (0x10, 5, 0x40)) + b"\x00"
    ranges, _count, whole = _parse(_lsda(row, encoding=encoding))
    assert ranges == [PadRange(0x1010, 0x1015, 0x1040, "cleanup")]
    assert whole


@pytest.mark.parametrize(
    "lpstart",
    [
        # pc-relative: the field sits one byte into the section.
        b"\x1b" + (0x3000 - (BASE + 1)).to_bytes(4, "little", signed=True),
        b"\x10" + (0x3000 - (BASE + 1)).to_bytes(8, "little", signed=True),
        # absolute, and relative to the function
        b"\x03" + (0x3000).to_bytes(4, "little"),
        b"\x43" + (0x2000).to_bytes(4, "little"),
    ],
)
def test_pads_count_from_an_explicit_start(lpstart):
    ranges, _count, whole = _parse(_lsda(_rows((0x10, 5, 0x40, 0)), lpstart=lpstart))
    assert ranges == [PadRange(0x1010, 0x1015, 0x3040, "cleanup")]
    assert whole


@pytest.mark.parametrize(
    ("actions", "first", "kind"),
    [
        (b"\x01\x00", 1, "catch"),
        (b"\x7f\x00", 1, "filter"),  # filter -1
        (b"\x00\x00", 1, "cleanup"),
        # A cleanup whose chain goes on to a catch, forwards and backwards.
        (b"\x00\x01\x02\x00", 1, "catch"),
        (b"\x02\x00\x00\x7d", 3, "catch"),
        (b"\x7f\x01\x00\x00", 1, "filter"),
    ],
)
def test_action_chains_say_what_a_pad_is(actions, first, kind):
    ranges, _count, whole = _parse(_lsda(_rows((0, 5, 0x40, first)), actions))
    assert [item.kind for item in ranges] == [kind]
    assert whole


@pytest.mark.parametrize(
    ("actions", "first"),
    [
        (b"\x00\x7f", 1),  # links to itself
        (b"\x00\x70", 1),  # links in front of the table
        (b"", 1),  # behind the section
        (b"\x00\x00", 1 << 40),
        (b"\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80", 1),  # an endless SLEB128
    ],
)
def test_an_unreadable_action_ends_the_table(actions, first):
    ranges, _count, whole = _parse(_lsda(_rows((0, 5, 0x40, 0), (8, 5, 0x50, first)), actions))
    assert ranges == [PadRange(0x1000, 0x1005, 0x1040, "cleanup")]
    assert not whole


@pytest.mark.parametrize(
    "second",
    [
        (0x0F, 5, 0x50, 0),  # starts inside the first
        (0x00, 5, 0x50, 0),  # in front of it
        (0xFE, 5, 0x50, 0),  # leaves the function
        (0x200, 5, 0x50, 0),
        (1 << 62, 1 << 62, 0x50, 0),
    ],
)
def test_a_row_out_of_place_ends_the_table(second):
    ranges, _count, whole = _parse(_lsda(_rows((0x0C, 5, 0x40, 0), second, (0x40, 5, 0x60, 0))))
    assert ranges == [PadRange(0x100C, 0x1011, 0x1040, "cleanup")]
    assert not whole


@pytest.mark.parametrize("encoding", [0x11, 0x81, 0x05, 0xFF])
def test_unsupported_row_encodings_give_nothing(encoding):
    assert _parse(_lsda(_rows((0, 5, 0x40, 0)), encoding=encoding)) == ([], 0, False)


def test_every_truncation_keeps_a_prefix():
    data = _lsda(_rows((0x10, 5, 0x90, 1), (0x20, 5, 0xA0, 1)), b"\x01\x00")
    whole = _parse(data)[0]
    assert len(whole) == 2
    for length in range(len(data)):
        ranges, _count, _whole = _parse(data[:length])
        assert ranges == whole[: len(ranges)]


def test_an_address_outside_the_section_is_not_read():
    data = _lsda(_rows((0, 5, 0x40, 0)))
    for address in (BASE - 1, BASE + len(data), 0, 1 << 70):
        assert parse_lsda(data, BASE, address, START, END, 8, _no_word) == ([], 0, False)


def test_rows_are_capped():
    data = _lsda(_rows(*[(index, 1, 0x80, 0) for index in range(40)]))
    ranges, count, whole = _parse(data, limit=7)
    assert (len(ranges), count, whole) == (7, 7, False)


def test_random_tables_never_raise():
    generator = random.Random(7)
    for _ in range(3000):
        data = bytes(generator.choices((0, 1, 5, 0x1B, 0x7F, 0x80, 0xFF, 0x9B), k=48))
        for item in _parse(data)[0]:
            assert START <= item.begin < item.end <= END


# -- the frame entry ---------------------------------------------------------


def _eh_frame(encoding: int, field: bytes) -> bytes:
    """A zPLR entry, its function at 0x1000, and an LSDA field."""
    cie = (
        bytes(4) + b"\x01zPLR\x00\x01\x78\x10" + _uleb(7) + b"\x03" + bytes(4) + bytes([encoding])
        + b"\x03" + b"\x00"
    )
    cie = len(cie).to_bytes(4, "little") + cie
    fde = (len(cie) + 4).to_bytes(4, "little") + START.to_bytes(4, "little")
    fde += (END - START).to_bytes(4, "little") + _uleb(len(field)) + field
    return cie + len(fde).to_bytes(4, "little") + fde


# The CIE is 4 + 22 bytes, and the field sits 17 bytes into the FDE.
_FIELD = 0x9000 + 26 + 17


@pytest.mark.parametrize(
    ("encoding", "field"),
    [
        (0x1B, (BASE - _FIELD).to_bytes(4, "little", signed=True)),
        (0x1C, (BASE - _FIELD).to_bytes(8, "little", signed=True)),
        (0x03, BASE.to_bytes(4, "little")),
        (0x00, BASE.to_bytes(8, "little")),
        (0x3B, (BASE - 0x7000).to_bytes(4, "little", signed=True)),  # data-relative
        (0x9B, (0x8000 - _FIELD).to_bytes(4, "little", signed=True)),  # through a word
    ],
)
def test_the_frame_entry_names_its_table(encoding, field):
    (fde,) = _parse_cfi_section(_eh_frame(encoding, field), 0x9000, "eh_frame", 8, "X86_64")
    assert (fde.start, fde.end) == (START, END)
    words = {0x8000: BASE}
    assert resolve_eh_pointer(fde.lsda, 8, words.get, {0x30: 0x7000}) == BASE


def test_a_pointer_that_cannot_be_read_costs_no_frame_facts():
    for encoding, field in ((0xFF, b""), (0x1B, bytes(4)), (0x1B, b"\x01"), (0x05, bytes(8))):
        (fde,) = _parse_cfi_section(_eh_frame(encoding, field), 0x9000, "eh_frame", 8, "X86_64")
        assert (fde.start, fde.end, fde.lsda) == (START, END, None)


def test_missing_bases_and_words_are_refused():
    for encoding in (0x23, 0x33, 0x43, 0x83):
        with pytest.raises(CfiError):
            resolve_eh_pointer(EncodedPointer(0x10, encoding, 0), 8, _no_word)


def test_overlapping_ranges_keep_the_first():
    table = LandingPads(
        [PadRange(20, 30, 90, "catch"), PadRange(10, 25, 80, "cleanup"), PadRange(30, 40, 80, "catch")]
    )
    assert [item.begin for item in table.ranges] == [10, 30]
    assert [item.begin for item in table.ranges_in(24, 30)] == [10]
    assert [item.begin for item in table.ranges_in(25, 31)] == [30]
    assert [item.begin for item in table.ranges_entering(80, 81)] == [10, 30]


def test_a_file_that_cannot_be_read_has_no_pads():
    assert read_landing_pads(None) is None
    assert read_landing_pads(object()) is None


# -- the graph ---------------------------------------------------------------


def _record(address: int, kind=InstructionKind.OTHER, **fields) -> Instruction:
    fields = {"size": 4, "parsed": True, **fields}
    return Instruction(
        address=address, bytes=bytes(fields["size"]), mnemonic="x", operand_text="",
        arch="x86_64", kind=kind, **fields,
    )


def _small_function(**fields) -> list[Instruction]:
    """A call, a return, and a pad at 0x1010 that jumps back to the return."""
    return [
        _record(0x1000),
        _record(0x1004, InstructionKind.CALL, target=0x9000),
        _record(0x1008, **fields),
        _record(0x100C, InstructionKind.RETURN),
        _record(0x1010),
        _record(0x1014, InstructionKind.JUMP, target=0x100C),
    ]


def _graph(records, *ranges) -> dict:
    cfg = build_function_cfg(records, records[0].address)
    add_landing_pads(cfg, records, LandingPads(list(ranges)))
    return cfg


def test_an_exception_edge_leaves_the_ordinary_graph_alone():
    records = _small_function()
    plain = build_function_cfg(records, 0x1000)
    cfg = _graph(records, PadRange(0x1004, 0x1008, 0x1010, "catch"))
    # Blocks: 0x1000 to the instruction in front of the return, the return, the pad.
    assert cfg["landing_pads"] == [
        {"address": "0x1010", "block": 2, "kind": "catch", "calls": ["0x1004"]}
    ]
    assert cfg["exception_edges"] == [{"src": 0, "dst": 2, "kind": "exception"}]
    assert cfg["landing_pad_count"] == 1
    assert cfg["exception_only_block_count"] == 1
    assert {key: value for key, value in cfg.items() if key not in NEW_FIELDS} == plain
    assert plain["unreachable_block_count"] == 1
    assert function_cfg_hash(cfg) == function_cfg_hash(plain)


def test_a_pad_outside_the_listing_gets_no_edge():
    cfg = _graph(_small_function(), PadRange(0x1004, 0x1008, 0x2000, "catch"))
    assert cfg["unplaced_landing_pad_count"] == 1
    assert not NEW_FIELDS - {"unplaced_landing_pad_count"} & cfg.keys()


def test_a_pad_off_the_instruction_grid_gets_no_edge():
    cfg = _graph(_small_function(), PadRange(0x1004, 0x1008, 0x1012, "catch"))
    assert cfg["unplaced_landing_pad_count"] == 1
    assert "exception_edges" not in cfg


def test_a_pad_entered_from_another_part_says_so():
    cfg = _graph(_small_function(), PadRange(0x3004, 0x3008, 0x1010, "cleanup"))
    assert cfg["landing_pads"] == [
        {"address": "0x1010", "block": 2, "kind": "cleanup", "calls": [], "unlisted_entry": True}
    ]
    assert "exception_edges" not in cfg
    assert cfg["exception_only_block_count"] == 1


@pytest.mark.parametrize("fields", [{}, {"parsed": False}])
def test_a_range_that_may_throw_without_a_call_says_so(fields):
    """The second range holds an instruction that is no call, or is not known."""
    cfg = _graph(
        _small_function(**fields),
        PadRange(0x1004, 0x1008, 0x1010, "catch"),
        PadRange(0x1008, 0x100C, 0x1010, "catch"),
    )
    (pad,) = cfg["landing_pads"]
    assert pad["calls"] == ["0x1004"]
    assert pad["unlisted_entry"] is True


def test_a_pad_inside_a_block_does_not_cut_it():
    records = _small_function()
    cfg = _graph(records, PadRange(0x1004, 0x1008, 0x1008, "cleanup"))
    assert cfg["landing_pads"] == [
        {"address": "0x1008", "block": 0, "kind": "cleanup", "calls": ["0x1004"], "starts_block": False}
    ]
    assert "exception_edges" not in cfg
    assert cfg["blocks"] == build_function_cfg(records, 0x1000)["blocks"]


@cache
def _metadata(program: str) -> dict:
    return parse(str(DATA / program), True)


def _graphs(program: str):
    for name, function in _metadata(program)["disassembled_functions"].items():
        cfg = function["cfg"]
        if cfg["blocks"]:
            low = int(cfg["blocks"][0]["start"], 16)
            high = int(cfg["blocks"][-1]["end"], 16)
            yield name, function, low, high


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("program", PROGRAMS)
def test_pads_and_edges_match_the_compilers_tables(program):
    truth = json.loads((DATA / "truth" / f"{program.replace('/', '-')}.json").read_text())
    pads: dict[int, tuple[set, set]] = {}
    for row in truth["ranges"]:
        kinds, calls = pads.setdefault(int(row["pad"], 16), (set(), set()))
        kinds.add(row["kind"])
        calls.update(int(call, 16) for call in row["calls"])
    assert _metadata(program)["exception_tables"] == {
        "table_count": truth["tables"],
        "landing_pad_count": len(pads),
    }
    seen = set()
    for name, function, low, high in _graphs(program):
        cfg = function["cfg"]
        listed = {int(pad["address"], 16): pad for pad in cfg.get("landing_pads", [])}
        assert set(listed) == {pad for pad in pads if low <= pad < high}, name
        seen |= set(listed)
        starts = [int(block["start"], 16) for block in cfg["blocks"]]
        edges = set()
        for address, pad in listed.items():
            kinds, calls = pads[address]
            inside = {call for call in calls if low <= call < high}
            assert pad["kind"] in kinds
            assert {int(call, 16) for call in pad["calls"]} == inside, name
            if inside != calls:
                assert pad["unlisted_entry"] is True
            if address in starts:
                edges |= {
                    (bisect.bisect_right(starts, call) - 1, starts.index(address)) for call in inside
                }
        found = {(edge["src"], edge["dst"]) for edge in cfg.get("exception_edges", [])}
        assert found == edges, name
    assert seen == set(pads)


@pytest.mark.needs_disassembler
def test_pads_counted_from_the_cold_part_are_not_placed_in_the_hot_part():
    graphs = {
        name.split("::")[1]: function["cfg"]
        for name, function, _low, _high in _graphs("x86_64/lpstart")
    }
    assert graphs["split_pads"]["unplaced_landing_pad_count"] == 2
    assert "landing_pads" not in graphs["split_pads"]
    cold = graphs["split_pads.cold"]["landing_pads"]
    assert [pad["unlisted_entry"] for pad in cold] == [True, True]
    assert "exception_edges" not in graphs["split_pads.cold"]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("program", PROGRAMS)
def test_hash_and_complexity_do_not_depend_on_the_pads(program, monkeypatch):
    monkeypatch.setattr("blint.lib.disassembler.read_landing_pads", lambda _parsed: None)
    without = parse(str(DATA / program), True)["disassembled_functions"]
    count = 0
    for name, function in _metadata(program)["disassembled_functions"].items():
        cfg = dict(function["cfg"])
        count += len(NEW_FIELDS & cfg.keys())
        cfg = {key: value for key, value in cfg.items() if key not in NEW_FIELDS}
        assert {**function, "cfg": cfg} == without[name]
    assert count


# -- value recovery ----------------------------------------------------------


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("program", ["x86_64/clang-O2", "aarch64/gcc-O2", "aarch64/clang-O0"])
def test_values_built_in_a_handler_are_recovered(program, monkeypatch):
    def found(metadata):
        strings = {entry["value"] for entry in metadata.get("stack_strings", [])}
        arguments = {
            (entry["callee"], entry["argument"], entry.get("string", entry["value"]))
            for entry in metadata["call_site_arguments"]
        }
        return strings, arguments

    handler = {("take2", 0, 4242), ("take2", 1, "text passed by the handler")}
    strings, arguments = found(_metadata(program))
    assert strings == {"caught-pad"}
    assert handler <= arguments
    # The compilers put these handlers where no branch leads.
    monkeypatch.setattr("blint.lib.disassembler.read_landing_pads", lambda _parsed: None)
    before, arguments_before = found(parse(str(DATA / program), True))
    assert not before
    assert not handler & arguments_before
    assert arguments_before <= arguments


_X86_THROW = [
    "mov ebx, 1",  # callee-saved, kept
    "mov esi, 5",  # caller-saved, lost at the call
    "mov dword ptr [rsp + 8], 7",
    "call 100",
    "mov ebx, 2",  # runs only when nothing was thrown
    "ret",
    "mov edi, ebx",  # the pad
    "call 200",
    "ret",
]
_A64_THROW = [
    "mov w19, #1",
    "mov w1, #5",
    "str wzr, [sp, #8]",
    "bl #100",
    "mov w19, #2",
    "ret",
    "mov w0, w19",
    "bl #200",
    "ret",
]


def _throwing_function(lines: list[str], landing_pads: list[dict]) -> dict:
    """Two blocks, four bytes to an instruction, and a pad at the second."""
    return {
        "assembly": "\n".join(lines),
        "instruction_lengths": [4] * len(lines),
        "direct_call_targets": [],
        "cfg": {
            "blocks": [
                {"start": "0x1000", "end": "0x1018", "instructions": 6},
                {"start": "0x1018", "end": "0x1024", "instructions": 3},
            ],
            "edges": [],
            "landing_pads": landing_pads,
        },
    }


@pytest.mark.parametrize(
    ("lines", "target"),
    [(_X86_THROW, "x86_64-unknown-linux-gnu"), (_A64_THROW, "aarch64-unknown-linux-gnu")],
)
def test_a_pad_starts_with_the_state_of_the_call(lines, target):
    pad = {"address": "0x1018", "block": 1, "kind": "catch", "calls": ["0x100c"]}

    def second_call(pads):
        records, method = recover_call_site_arguments_with_method(
            _throwing_function(lines, pads), target, "ELF"
        )
        assert method == "dataflow"
        return next((r["arguments"] for r in records if r["line"] == 7), None)

    assert second_call([]) is None
    arguments = second_call([pad])
    # The preserved register has the value of the call, not of the block's end.
    assert arguments[0] == 1
    # The caller-saved register does not hold what the call was given.
    assert not any(arguments[1:])
    # Nothing is known where something else may enter as well.
    assert not any(second_call([{**pad, "unlisted_entry": True}]))


def test_a_handler_that_rejoins_the_function_keeps_only_common_values():
    lines = [
        "mov ebx, 1", "mov r12d, 9", "call 100",
        "mov edi, ebx", "mov esi, r12d", "call 200", "ret",
        "mov ebx, 2", "jmp -20",
    ]
    function = _throwing_function(lines, [
        {"address": "0x101c", "block": 2, "kind": "catch", "calls": ["0x1008"]}
    ])
    function["cfg"]["blocks"] = [
        {"start": "0x1000", "end": "0x100c", "instructions": 3},
        {"start": "0x100c", "end": "0x101c", "instructions": 4},
        {"start": "0x101c", "end": "0x1024", "instructions": 2},
    ]
    function["cfg"]["edges"] = [
        {"src": 0, "dst": 1, "kind": "fallthrough"}, {"src": 2, "dst": 1, "kind": "jump"}
    ]
    records, _method = recover_call_site_arguments_with_method(
        function, "x86_64-unknown-linux-gnu", "ELF"
    )
    assert next(r["arguments"][:2] for r in records if r["line"] == 5) == [None, 9]


def test_a_string_is_harvested_from_an_unlisted_pad():
    text = b"caught!\0"
    lines = ["ret"] * 6 + [
        f"mov dword ptr [rsp + 8], {int.from_bytes(text[:4], 'little')}",
        f"mov dword ptr [rsp + 12], {int.from_bytes(text[4:], 'little')}",
        "ret",
    ]
    pad = {"address": "0x1018", "block": 1, "kind": "catch", "calls": []}
    function = _throwing_function(lines, [{**pad, "unlisted_entry": True}])
    entries, method = recover_function_stack_strings_with_method(function)
    assert method == "dataflow"
    assert [entry["value"] for entry in entries] == ["caught!"]
    assert recover_function_stack_strings_with_method(_throwing_function(lines, [pad]))[0] == []
