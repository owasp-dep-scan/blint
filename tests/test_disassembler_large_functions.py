"""How the listing and the operand records of a long function are built.

The bytes are decoded a piece at a time, equal instructions share their text
and their record, and a function that is too long is cut. None of that may show
in the output of an ordinary function.
"""

import dataclasses
import json
import struct
from pathlib import Path

import lief
import pytest

from blint.lib import disassembler, sanitize_facts
from blint.lib.binary import parse
from blint.lib.utils import cleanup_dict_lief_errors, cleanup_list_lief_errors
from tests.coff_fixtures import AMD64, FUNCTION, Section, Symbol, build_coff

DATA = Path(__file__).parent / "data"
# One file for each way of decoding: x86-64, i386, AArch64, Thumb with IT
# blocks beside ARM, MIPS and PowerPC, as ELF, PE and Mach-O.
FILES = [
    "android/liba10_gap_x86_64.so",
    "android/liba10_gap_x86.so",
    "android/liba10_gap_arm64-v8a.so",
    "android/liba4a_r1_thumb.so",
    "android/liba4a_r1_arm.so",
    "elf-triples/mips64el-xhash.so",
    "elf-triples/ppc64le-traceback.so",
    "languages/librlib-checked.dylib",
]

pytestmark = pytest.mark.needs_disassembler


@pytest.fixture
def output(monkeypatch):
    """The metadata of a file and the operand records it was made from."""
    build = disassembler._operand_model_records
    records: list[dict] = []

    def keep(*args, **kwargs):
        built = build(*args, **kwargs)
        records.extend(dataclasses.asdict(record) for record in built)
        return built

    monkeypatch.setattr(disassembler, "_operand_model_records", keep)

    def run(name: str) -> tuple[str, list[dict]]:
        records.clear()
        metadata = parse(str(DATA / name), disassemble=True)
        assert metadata["disassembled_functions"] and records
        return json.dumps(metadata, default=str), list(records)

    return run


# A piece of five would end between the ``it`` and the ``bxne`` of the Thumb file.
@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("chunk", [5, 64])
def test_the_size_of_a_piece_does_not_show(monkeypatch, output, name, chunk):
    whole = output(name)
    monkeypatch.setattr(disassembler, "_DECODE_CHUNK", chunk)
    assert output(name) == whole


@pytest.mark.parametrize("name", FILES)
def test_a_shared_record_equals_one_of_its_own(monkeypatch, output, name):
    """Without room for templates, every record is built from its own decode."""
    shared = output(name)
    monkeypatch.setattr(disassembler, "_MAX_TEMPLATES", 0)
    assert output(name) == shared


def _push_object(tmp_path, count: int) -> dict:
    path = tmp_path / "long.obj"
    code = b"\x50" * count + b"\xc3"  # push rax, repeated; ret
    path.write_bytes(
        build_coff(AMD64, [Section(".text", code)], [Symbol("go", section=1, type=FUNCTION)])
    )
    return parse(str(path), disassemble=True)


def test_a_function_that_is_too_long_is_cut_and_named(monkeypatch, tmp_path):
    monkeypatch.setattr(disassembler, "MAX_FUNCTION_INSTRUCTIONS", 64)
    monkeypatch.setattr(disassembler, "_DECODE_CHUNK", 16)
    metadata = _push_object(tmp_path, 100)
    (record,) = metadata["disassembled_functions"].values()
    assert record["instruction_count"] == 64
    assert record["decode_limit_reached"] is True
    coverage = metadata["analysis_coverage"]
    assert coverage["degradations"] == ["function_decode_limit_reached"]
    assert coverage["functions"]["decode_limit_reached"] == 1


def test_a_window_that_is_too_small_is_named(monkeypatch, tmp_path):
    monkeypatch.setattr(disassembler, "MAX_DISASSEMBLY_WINDOW", 64)
    metadata = _push_object(tmp_path, 100)
    (record,) = metadata["disassembled_functions"].values()
    assert record["instruction_count"] == 64
    assert record["decode_limit_reached"] is True


def test_an_ordinary_function_has_no_limit_field(tmp_path):
    metadata = _push_object(tmp_path, 100)
    (record,) = metadata["disassembled_functions"].values()
    assert record["instruction_count"] == 101
    assert "decode_limit_reached" not in record
    assert metadata["analysis_coverage"]["degradations"] == []
    assert "decode_limit_reached" not in metadata["analysis_coverage"]["functions"]


def test_a_function_of_exactly_the_most_instructions_is_complete(monkeypatch, tmp_path):
    monkeypatch.setattr(disassembler, "MAX_FUNCTION_INSTRUCTIONS", 101)
    metadata = _push_object(tmp_path, 100)
    (record,) = metadata["disassembled_functions"].values()
    assert record["instruction_count"] == 101
    assert "decode_limit_reached" not in record


def _symbols_elf(machine: int, code: bytes, symbols: list[tuple[str, int, int, int]]) -> bytes:
    """A static 32-bit ELF file with one code section and ``(name, value, size, type)``."""
    names, entries = b"\0", b"\0" * 16
    for name, value, size, kind in symbols:
        entries += struct.pack("<IIIBBH", len(names), 0x10000 + value, size, kind, 0, 1)
        names += name.encode() + b"\0"
    labels = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    contents = [code, entries, names, labels]
    offsets = [0x100]
    for content in contents:
        offsets.append((offsets[-1] + len(content) + 15) & ~15)
    first = sum(kind & 0xF0 == 0 for *_, kind in symbols) + 1
    sections = [
        (0,) * 10,
        (1, 1, 6, 0x10000, offsets[0], len(code), 0, 0, 4, 0),
        (7, 2, 0, 0, offsets[1], len(entries), 3, first, 4, 16),
        (15, 3, 0, 0, offsets[2], len(names), 0, 0, 1, 0),
        (23, 3, 0, 0, offsets[3], len(labels), 0, 0, 1, 0),
    ]
    flags = 0x05000000 if machine == 40 else 0
    header = b"\x7fELF\1\1\1".ljust(16, b"\0") + struct.pack(
        "<HHIIIII6H", 2, machine, 1, 0x10000, 52, offsets[4], flags, 52, 32, 1, 40, 5, 4
    )
    header += struct.pack("<8I", 1, offsets[0], 0x10000, 0x10000, len(code), len(code), 5, 4)
    body = b"".join(
        content.ljust(end - start, b"\0")
        for content, start, end in zip(contents, offsets, offsets[1:])
    )
    return header.ljust(0x100, b"\0") + body + b"".join(struct.pack("<10I", *s) for s in sections)


def _records(tmp_path, data: bytes) -> dict[str, dict]:
    path = tmp_path / "code.elf"
    path.write_bytes(data)
    functions = parse(str(path), disassemble=True)["disassembled_functions"]
    return {record["name"]: record for record in functions.values()}


def test_a_function_that_ends_before_the_limit_is_complete(monkeypatch, tmp_path):
    """Its size is a guess: the next symbol is far behind its return."""
    monkeypatch.setattr(disassembler, "MAX_DISASSEMBLY_WINDOW", 64)
    code = b"\x31\xc0\xc3" + b"\x90" * 200 + b"\xc3"  # xor eax, eax; ret; nops; ret
    symbols = [("near", 0, 0, 0x12), ("far", 203, 1, 0x12)]
    near = _records(tmp_path, _symbols_elf(3, code, symbols))["near"]
    assert near["instruction_count"] == 2
    assert "decode_limit_reached" not in near
    # A stated size says that there is more behind the return.
    symbols[0] = ("near", 0, 203, 0x12)
    near = _records(tmp_path, _symbols_elf(3, code, symbols))["near"]
    assert near["decode_limit_reached"] is True


@pytest.mark.parametrize("limit, count, is_cut", [(13, 13, False), (12, 12, True), (6, 6, True)])
def test_the_spans_of_an_arm_function_share_one_limit(monkeypatch, tmp_path, limit, count, is_cut):
    """Four instructions and a literal, three times, then a return."""
    monkeypatch.setattr(disassembler, "MAX_FUNCTION_INSTRUCTIONS", limit)
    add = struct.pack("<I", 0xE2800001)  # add r0, r0, #1
    code = (add * 4 + b"\xff" * 4) * 3 + struct.pack("<I", 0xE12FFF1E)  # bx lr
    labels = [(name, 20 * n + at, 0, 0) for n in range(3) for name, at in (("$a", 0), ("$d", 16))]
    symbols = [*labels, ("$a", 60, 0, 0), ("go", 0, len(code), 0x12)]
    record = _records(tmp_path, _symbols_elf(40, code, symbols))["go"]
    assert record["instruction_count"] == count
    assert record.get("decode_limit_reached", False) is is_cut


def test_a_lock_prefix_reaches_a_shared_record(monkeypatch, tmp_path):
    """The record behind ``lock`` is locked, an equal one without it is not."""
    seen: list = []
    build = disassembler._operand_model_records

    def keep(*args, **kwargs):
        seen[:] = build(*args, **kwargs)
        return seen

    monkeypatch.setattr(disassembler, "_operand_model_records", keep)
    increment = b"\xff\x07"  # inc dword ptr [rdi]
    code = increment + b"\xf0" + increment + increment + b"\xf0" + increment + b"\xc3"
    path = tmp_path / "code.obj"
    path.write_bytes(
        build_coff(AMD64, [Section(".text", code)], [Symbol("go", section=1, type=FUNCTION)])
    )
    parse(str(path), disassemble=True)
    assert [r.extras.locked for r in seen if r.mnemonic == "inc"] == [False, True, False, True]


def test_no_decode_returns_more_than_one_piece(monkeypatch, tmp_path):
    """nyxstone's own objects take far more memory than what blint keeps."""
    returned = []
    decode = disassembler._try_disassemble

    def count(*args, **kwargs):
        found = decode(*args, **kwargs)
        returned.append(len(found or ()))
        return found

    monkeypatch.setattr(disassembler, "_try_disassemble", count)
    metadata = _push_object(tmp_path, 3 * disassembler._DECODE_CHUNK)
    (record,) = metadata["disassembled_functions"].values()
    assert record["instruction_count"] == 3 * disassembler._DECODE_CHUNK + 1
    assert max(returned) == disassembler._DECODE_CHUNK


def test_lief_errors_are_removed_without_copying_the_rest():
    clean = {"a": [1, {"b": 2}], "c": {"d": []}}
    assert cleanup_dict_lief_errors(clean) is clean
    error = lief.lief_errors.not_found
    mixed = {"keep": clean, "gone": error, "list": [error, 1, {"x": error, "y": 2}]}
    cleaned = cleanup_dict_lief_errors(mixed)
    assert cleaned == {"keep": clean, "list": [1, {"y": 2}]}
    assert cleaned["keep"] is clean
    assert list(mixed) == ["keep", "gone", "list"] and len(mixed["list"]) == 3
    assert cleanup_list_lief_errors([error]) == []


def test_the_trap_scan_of_an_elf_file_decodes_in_pieces(monkeypatch):
    """The count of ubsantrap checks reads the same long functions again."""
    trap = b"\x67\x0f\xb9\x40\x05"  # ud1 eax, dword ptr [eax + 5]
    data = b"\x90" * 10 + trap + b"\x06" + b"\x90" * 9 + trap
    expected = [(0x1000 + 10, 5), (0x1000 + 25, 5)]
    returned = []
    decode = disassembler._try_disassemble

    def count(*args, **kwargs):
        found = decode(*args, **kwargs)
        returned.append(len(found or ()))
        return found

    monkeypatch.setattr(disassembler, "_try_disassemble", count)
    for chunk in (sanitize_facts._SCAN_CHUNK, 4):
        monkeypatch.setattr(sanitize_facts, "_SCAN_CHUNK", chunk)
        returned.clear()
        traps: list = []
        region = [(0x1000, 0x1000 + len(data))]
        assert sanitize_facts._scan_x86("x86_64", data, 0x1000, region, traps) is None
        assert traps == expected
        assert max(returned) <= chunk
