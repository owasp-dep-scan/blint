"""Hand-built inputs for the build-record and sanitizer-fact readers.

Every ELF here is assembled byte by byte in this file, so the expected
values are written from the formats' definitions (the GNU build attribute
note layout, the x86 and AArch64 trap encodings, the ELF structures), not
from the readers' output.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import lief
import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent))

from blint.lib import build_records as br
from blint.lib import sanitize_facts as sf

EM_386, EM_ARM, EM_X86_64, EM_AARCH64 = 3, 40, 62, 183
ET_EXEC, ET_DYN = 2, 3


def build_elf(
    sections: list[tuple[bytes, int, bytes]],
    *,
    bits: int = 64,
    big: bool = False,
    machine: int = EM_X86_64,
    etype: int = ET_DYN,
    text_address: int = 0x1000,
    symbols: list[tuple[str, int, int, int]] | None = None,
    note_align: int = 4,
    note_segment: bytes | None = None,
) -> bytes:
    """A minimal ELF from ``(name, sh_type, data)`` sections.

    ``.text`` (if named) is placed at ``text_address``. ``symbols`` are
    ``(name, value, size, type)`` entries for a ``.symtab``. Section
    names are raw bytes, so a name that is not UTF-8 can be written.
    ``note_segment`` names a section a PT_NOTE program header covers.
    """
    end = ">" if big else "<"
    all_sections = list(sections)
    if symbols is not None:
        strtab = b"\0"
        symtab = b"\0" * (16 if bits == 32 else 24)
        for name, value, size, kind in symbols:
            offset = len(strtab)
            strtab += name.encode() + b"\0"
            info = (1 << 4) | kind
            if bits == 32:
                symtab += struct.pack(end + "IIIBBH", offset, value, size, info, 0, 1)
            else:
                symtab += struct.pack(end + "IBBHQQ", offset, info, 0, 1, value, size)
        all_sections += [(b".symtab", 2, symtab), (b".strtab", 3, strtab)]
    names = b"\0"
    name_offsets = []
    for name, _type, _data in all_sections:
        name_offsets.append(len(names))
        names += name + b"\0"
    shstr_name = len(names)
    names += b".shstrtab\0"
    all_sections.append((b".shstrtab", 3, names))
    name_offsets.append(shstr_name)

    header_size = 52 if bits == 32 else 64
    blob = b""
    placed = []
    phsize = (32 if bits == 32 else 56) if note_segment else 0
    offset = header_size + phsize
    for index, (name, sh_type, data) in enumerate(all_sections):
        align = 8 if sh_type == 7 and note_align == 8 else 4
        pad = (-offset) % align
        blob += b"\0" * pad
        offset += pad
        placed.append((index, name, sh_type, offset, len(data)))
        blob += data
        offset += len(data)
    pad = (-offset) % 8
    blob += b"\0" * pad
    offset += pad
    shoff = offset
    phdr = b""
    for _i, name, _t, off, size in placed:
        if name == note_segment:
            if bits == 32:
                phdr = struct.pack(end + "IIIIIIII", 4, off, 0, 0, size, size, 4, 8)
            else:
                phdr = struct.pack(end + "IIQQQQQQ", 4, 4, off, 0, 0, size, size, 8)
    sh_entries = b"\0" * (40 if bits == 32 else 64)
    for index, name, sh_type, off, size in placed:
        is_text = name == b".text"
        flags = 0x6 if is_text else 0
        address = text_address if is_text else 0
        align = 8 if sh_type == 7 and note_align == 8 else 4
        link = 0
        entsize = 0
        if sh_type == 2:
            link = [n for _i, n, *_ in placed].index(b".strtab") + 1
            entsize = 16 if bits == 32 else 24
        if bits == 32:
            sh_entries += struct.pack(
                end + "IIIIIIIIII",
                name_offsets[index], sh_type, flags, address, off, size, link, 1 if sh_type == 2 else 0, align, entsize,
            )
        else:
            sh_entries += struct.pack(
                end + "IIQQQQIIQQ",
                name_offsets[index], sh_type, flags, address, off, size, link, 1 if sh_type == 2 else 0, align, entsize,
            )
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 2 if big else 1, 1]) + b"\0" * 9
    shnum = len(all_sections) + 1
    if bits == 32:
        header = ident + struct.pack(
            end + "HHIIIIIHHHHHH", etype, machine, 1, 0, header_size if phdr else 0, shoff, 0, 52,
            32 if phdr else 0, 1 if phdr else 0, 40, shnum, shnum - 1
        )
    else:
        header = ident + struct.pack(
            end + "HHIQQQIHHHHHH", etype, machine, 1, 0, header_size if phdr else 0, shoff, 0, 64,
            56 if phdr else 0, 1 if phdr else 0, 64, shnum, shnum - 1
        )
    return header + phdr + blob + sh_entries


def note(
    name: bytes,
    note_type: int,
    desc: bytes,
    *,
    big: bool = False,
    align: int = 4,
    desc_align: int | None = None,
) -> bytes:
    """One ELF note; ``name`` is the whole name field, trailing NUL included."""
    end = ">" if big else "<"
    desc_align = desc_align or align
    return (
        struct.pack(end + "III", len(name), len(desc), note_type)
        + name
        + b"\0" * ((-len(name)) % align)
        + desc
        + b"\0" * ((-len(desc)) % desc_align)
    )


def parse_elf(tmp_path: Path, data: bytes, name: str = "sample") -> tuple[lief.ELF.Binary, str]:
    path = tmp_path / name
    path.write_bytes(data)
    parsed = lief.parse(str(path))
    assert isinstance(parsed, lief.ELF.Binary)
    return parsed, str(path)


# --- the GNU build attribute note layout -----------------------------------


def test_numeric_note_with_a_predefined_id_and_a_64_bit_range():
    desc = struct.pack("<QQ", 0x1000, 0x2000)
    entries = br._parse_classic_notes(note(b"GA*\x02\x03\0", 0x100, desc))
    assert entries == [
        {
            "type": "open",
            "name": "stack_prot",
            "setting": "stack_prot",
            "kind": "numeric",
            "value": 3,
            "ranges": ["0x1000-0x2000"],
        }
    ]


def test_note_in_a_32_bit_big_endian_file():
    desc = struct.pack(">II", 0x8000, 0x8040)
    # The value bytes stay little-endian: 0x00 0x10 is 0x1000.
    data = note(b"GA*\x04\x00\x10\0", 0x101, desc, big=True)
    entries = br._parse_classic_notes(data, addr_size=4, byteorder="big")
    assert len(entries) == 1
    assert entries[0]["type"] == "func"
    assert entries[0]["setting"] == "stack_size"
    assert entries[0]["value"] == 0x1000
    assert entries[0]["ranges"] == ["0x8000-0x8040"]
    # Read as 64-bit the 8-byte description would be one wrong range, so
    # the address size is what keeps the range right.
    wrong = br._parse_classic_notes(data, addr_size=8, byteorder="big")
    assert wrong[0].get("ranges") != entries[0]["ranges"]


def test_named_numeric_bool_and_string_notes():
    data = b"".join(
        [
            note(b"GA*FORTIFY\0\x02\0", 0x100, b""),
            note(b"GA+GLIBCXX_ASSERTIONS\0", 0x100, b""),
            note(b"GA!stack_clash\0", 0x101, b""),
            note(b"GA$\x05gcc 14.2.1\0", 0x100, b""),
            note(b"GA*\x04\x00\x01\0", 0x100, b""),
            note(b"GA*\x07\0\0", 0x100, b""),
        ]
    )
    entries = br._parse_classic_notes(data)
    by_name = {(e["name"], e["kind"]): e["value"] for e in entries}
    assert by_name[("FORTIFY", "numeric")] == 2
    assert by_name[("GLIBCXX_ASSERTIONS", "bool")] is True
    assert by_name[("stack_clash", "bool")] is False
    assert by_name[("tool", "string")] == "gcc 14.2.1"
    # A value with a zero byte inside it is read to the end of the name.
    assert by_name[("stack_size", "numeric")] == 0x100
    # Value zero is written as one zero byte before the terminator.
    assert by_name[("pic", "numeric")] == 0
    assert all("ranges" not in e for e in entries)


def test_eight_byte_note_alignment():
    # A nine-byte name pads to 12 bytes at 4-byte alignment and 16 at 8.
    data = note(b"GA+stack\0", 0x100, b"", align=8) + note(b"GA!stack\0", 0x100, b"", align=8)
    four = br._parse_classic_notes(data, align=4)
    eight = br._parse_classic_notes(data, align=8)
    assert [e["value"] for e in eight] == [True, False]
    assert [e["value"] for e in four] != [True, False]


def test_malformed_notes_do_not_raise_and_unknown_names_are_dropped():
    good = note(b"GA*\x02\x03\0", 0x100, b"")
    assert br._parse_classic_notes(good[:-3]) == []  # the description is cut off
    assert br._parse_classic_notes(good[:9]) == []
    assert br._parse_classic_notes(note(b"XY*\x02\x03\0", 0x100, b"")) == []
    assert br._parse_classic_notes(note(b"GA?\x02\0", 0x100, b"")) == []
    assert br._parse_classic_notes(note(b"GA*\0", 0x100, b"")) == []
    huge = struct.pack("<III", 0xFFFFFFFF, 0, 0x100) + b"GA*"
    assert br._parse_classic_notes(huge) == []
    # A note before a truncated one still comes through.
    assert len(br._parse_classic_notes(good + good[:10])) == 1


def test_build_attribute_notes_of_a_32_bit_big_endian_elf_reach_the_summary(tmp_path):
    desc = struct.pack(">II", 0, 0x100)
    section = note(b"GA*\x02\x03\0", 0x100, desc, big=True) + note(
        b"GA*FORTIFY\0\x02\0", 0x100, desc, big=True
    )
    elf = build_elf(
        [(b".gnu.build.attributes", 7, section)], bits=32, big=True, machine=8, etype=ET_EXEC
    )
    parsed, path = parse_elf(tmp_path, elf)
    notes = br.read_annobin_notes(parsed)
    assert notes is not None and notes["note_count"] == 2
    metadata: dict = {}
    br.attach_build_records(metadata, parsed, path, None)
    facts = metadata["build_records"]["summary"]["facts"]
    assert facts["stack_protector"] == {"value": "strong", "source": "record", "origin": "annobin_notes"}
    assert facts["fortify"] == {"value": 2, "source": "record", "origin": "annobin_notes"}


def test_classic_note_facts_state_only_values_they_map():
    notes = {
        "notes": [
            {"setting": "stack_prot", "kind": "numeric", "value": 9},
            {"setting": "FORTIFY", "kind": "numeric", "value": 0xFE},
            {"setting": "stack_clash", "kind": "bool", "value": False},
            {"setting": "GLIBCXX_ASSERTIONS", "kind": "bool", "value": True},
            {"setting": "cf_protection", "kind": "numeric", "value": 3},
        ]
    }
    assert br._classic_note_facts(notes) == {
        "stack_clash": {"false": 1},
        "glibcxx_assertions": {"true": 1},
    }


# --- section names that are not UTF-8 --------------------------------------


def test_non_utf8_section_names_do_not_drop_the_build_records(tmp_path):
    elf = build_elf(
        [
            (b".comm\x87nt", 1, b"GCC: (GNU) 14.2.0\0"),
            (b".GCC.command.line", 1, b"-O2 -D_FORTIFY_SOURCE=2 -fPIE\0"),
            (b".gnu.build.attr\xecbutes", 7, note(b"GA*\x02\x03\0", 0x100, b"")),
            (b".annobin.notes", 1, b"FL:3 a.c\0"),
        ]
    )
    parsed, path = parse_elf(tmp_path, elf)
    assert any(isinstance(s.name, bytes) for s in parsed.sections)
    metadata: dict = {}
    br.attach_build_records(metadata, parsed, path, None)
    records = metadata["build_records"]
    assert "gcc_command_line" in records["sources"]
    facts = records["summary"]["facts"]
    # The command line says 2 and the string note says 3: no value, both listed.
    assert facts["fortify"]["value"] is None
    assert facts["fortify"]["detail"]["conflicting_values"] == {
        "2": ["gcc_command_line"],
        "3": ["annobin_strings"],
    }
    assert facts["optimization"]["value"] == "2"
    assert br.read_comment(parsed) is None  # the .comment name is not valid UTF-8 text


def test_a_failing_attach_does_not_drop_the_others(tmp_path, monkeypatch):
    from blint.lib import binary

    def boom(*_args, **_kwargs):
        raise RuntimeError("broken")

    monkeypatch.setattr(binary, "attach_sanitize_facts", boom)
    monkeypatch.setattr(binary, "attach_gpu_objects", boom)
    probe = TESTS / "data" / "memory-safety" / "probes" / "gcc-x86_64-gcc-hardened"
    metadata = binary.parse(str(probe), False)
    assert "build_records" in metadata


# --- the summary contract --------------------------------------------------


def _summary(**kwargs):
    kwargs.setdefault("annobin", None)
    kwargs.setdefault("command_line", None)
    kwargs.setdefault("unit_records", [])
    kwargs.setdefault("disassembly_facts", None)
    return br.summarize_facts(kwargs.pop("metadata", {}), **kwargs)


def test_records_that_agree_state_the_value_and_all_their_origins():
    units = [{"switches": {"optimization": "2"}}, {"switches": {"optimization": "2"}}]
    summary = _summary(
        unit_records=units, command_line="-O2 -fstack-protector-strong", metadata={"has_canary": False}
    )
    assert summary["facts"]["optimization"] == {
        "value": "2",
        "source": "record",
        "origin": "gcc_command_line",
        "detail": {"origins": ["gcc_command_line", "producer_switches"]},
    }
    assert summary["facts"]["stack_protector"]["value"] == "strong"
    assert "conflicts" not in summary


def test_records_that_disagree_leave_the_fact_not_determined_with_the_values():
    units = [{"switches": {"optimization": "2"}}, {"switches": {"optimization": "0"}}]
    summary = _summary(unit_records=units)
    fact = summary["facts"]["optimization"]
    assert fact["value"] is None and fact["source"] == "not determined"
    assert fact["detail"]["conflicting_values"] == {
        "2": ["producer_switches"],
        "0": ["producer_switches"],
    }
    assert "optimization" in summary["conflicts"]


def test_a_command_line_and_a_note_that_disagree_do_not_pick_one():
    annobin = {"notes": [{"setting": "stack_prot", "kind": "numeric", "value": 0}]}
    summary = _summary(annobin=annobin, command_line="-fstack-protector-strong")
    fact = summary["facts"]["stack_protector"]
    assert fact["value"] is None
    assert fact["detail"]["conflicting_values"] == {
        "none": ["annobin_notes"],
        "strong": ["gcc_command_line"],
    }
    # Canary symbols do not override a conflict among records.
    again = _summary(
        annobin=annobin, command_line="-fstack-protector-strong", metadata={"has_canary": True}
    )
    assert again["facts"]["stack_protector"]["value"] is None


def test_each_recorded_command_line_is_its_own_record():
    summary = _summary(
        command_line="-O2 -O0", command_lines=["-O2", "-O0"]
    )
    assert summary["facts"]["optimization"]["value"] is None
    assert set(summary["facts"]["optimization"]["detail"]["conflicting_values"]) == {"2", "0"}


def test_gcc_command_line_switches_state_the_facts():
    line = (
        "-mtune=generic -O2 -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong"
        " -fstack-clash-protection -fcf-protection=full -fPIE -ftrivial-auto-var-init=zero"
    )
    facts = _summary(command_line=line, command_lines=[line])["facts"]
    for name, value in {
        "optimization": "2",
        "fortify": 3,
        "glibcxx_assertions": True,
        "stack_protector": "strong",
        "stack_clash": True,
        "cf_protection": "full",
        "pic": "independent",
        "auto_var_init": "zero",
    }.items():
        assert facts[name] == {"value": value, "source": "record", "origin": "gcc_command_line"}, name


def test_switch_order_and_cancellation():
    sw = br.producer_switches
    assert sw("gcc -D_FORTIFY_SOURCE=2 -U_FORTIFY_SOURCE")["fortify"] == "0"
    assert sw("gcc -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3")["fortify"] == "3"
    assert sw("gcc -D_FORTIFY_SOURCE")["fortify"] == "1"
    assert sw("gcc -D_GLIBCXX_ASSERTIONS -U_GLIBCXX_ASSERTIONS")["glibcxx_assertions"] == "false"
    assert sw("gcc -fstack-protector-all -fno-stack-protector")["stack_protector"] == "none"
    assert sw("gcc -fno-stack-protector -fstack-protector-strong")["stack_protector"] == "strong"
    assert sw("gcc -fstack-clash-protection -fno-stack-clash-protection")["stack_clash"] == "false"
    assert sw("gcc -O")["optimization"] == "1"
    assert sw("gcc -O2 -O0")["optimization"] == "0"
    assert sw("gcc -O3 -Os")["optimization"] == "s"
    assert sw("gcc -fcf-protection -fcf-protection=none")["cf_protection"] == "none"
    assert sw("gcc -fPIC -fno-pic")["pic"] == "none"
    assert sw("gcc -fhardened")["hardened"] == "true"
    assert "hardened" not in sw("gcc -fhardenedx")


def test_cf_protection_enum_values_are_not_guessed_from_notes():
    notes = {"notes": [{"setting": "cf_protection", "kind": "numeric", "value": 3}]}
    assert _summary(annobin=notes)["facts"]["cf_protection"]["value"] is None
    strings = {"string_notes": [{"code": "CF", "value": "3", "fact": None}]}
    assert _summary(annobin=strings)["facts"]["cf_protection"]["value"] is None
    assert "CF" not in br._STRING_NOTE_FACTS and "GW" not in br._STRING_NOTE_FACTS


def test_the_x86_property_note_is_a_record_only_when_it_is_there():
    absent = _summary(property_note=None)["facts"]["cf_protection"]
    assert absent == {"value": None, "source": "not determined"}
    empty = _summary(property_note={"ibt": False, "shstk": False})["facts"]["cf_protection"]
    assert empty == {"value": "none", "source": "record", "origin": "gnu_property_note"}
    for bits, value in (
        ({"ibt": True, "shstk": True}, "full"),
        ({"ibt": True, "shstk": False}, "branch"),
        ({"ibt": False, "shstk": True}, "return"),
    ):
        assert _summary(property_note=bits)["facts"]["cf_protection"]["value"] == value
    # A command line that says full while the linked output carries no bits.
    clash = _summary(
        property_note={"ibt": False, "shstk": False},
        command_line="-fcf-protection=full",
    )
    assert clash["facts"]["cf_protection"]["value"] is None
    assert clash["facts"]["cf_protection"]["detail"]["conflicting_values"] == {
        "none": ["gnu_property_note"],
        "full": ["gcc_command_line"],
    }


def test_the_x86_property_note_of_a_built_elf(tmp_path):
    # NT_GNU_PROPERTY_TYPE_0 holding X86_FEATURE_1_AND with IBT (1) and SHSTK (2).
    def property_note(bits: int) -> bytes:
        prop = struct.pack("<III", 0xC0000002, 4, bits) + b"\0" * 4
        return note(b"GNU\0", 5, prop, align=4, desc_align=8)

    for bits, expected in ((0, {"ibt": False, "shstk": False}), (3, {"ibt": True, "shstk": True})):
        elf = build_elf(
            [(b".note.gnu.property", 7, property_note(bits))],
            note_align=8,
            note_segment=b".note.gnu.property",
        )
        parsed, _path = parse_elf(tmp_path, elf, f"prop{bits}")
        assert br._x86_property_note(parsed) == expected
    # A note that lists only the ISA level (GCC's usual output) is still a note.
    isa = note(b"GNU\0", 5, struct.pack("<III", 0xC0008002, 4, 1) + b"\0" * 4, desc_align=8)
    elf = build_elf(
        [(b".note.gnu.property", 7, isa)], note_align=8, note_segment=b".note.gnu.property"
    )
    parsed, _path = parse_elf(tmp_path, elf, "isa")
    assert br._x86_property_note(parsed) == {"ibt": False, "shstk": False}
    # The same note on AArch64 says nothing about x86 CET.
    elf = build_elf(
        [(b".note.gnu.property", 7, isa)],
        note_align=8,
        note_segment=b".note.gnu.property",
        machine=EM_AARCH64,
    )
    parsed, _path = parse_elf(tmp_path, elf, "aarch")
    assert br._x86_property_note(parsed) is None
    parsed, _path = parse_elf(tmp_path, build_elf([(b".comment", 1, b"gcc\0")]), "none")
    assert br._x86_property_note(parsed) is None


def test_pie_is_stated_only_from_a_computed_executable_answer():
    pie = br._pie_fact
    assert pie({"is_pie": True, "elf_type": "DYN"})["value"] is True
    assert pie({"is_pie": False, "elf_type": "EXEC"}) == {
        "value": False,
        "source": "record",
        "origin": "elf_type",
    }
    # A shared object is not a non-PIE executable.
    assert pie({"is_pie": False, "elf_type": "DYN"})["value"] is None
    assert pie({"elf_type": "EXEC"})["value"] is None
    assert pie({})["source"] == "not determined"


# --- the alternate debug file link -----------------------------------------


def _debug_tree(tmp_path: Path, link: bytes, build_id: bytes, alt_build_id: bytes):
    debug = tmp_path / "usr" / "lib" / "debug"
    main_dir = debug / ".build-id" / "ab"
    (debug / ".dwz").mkdir(parents=True)
    main_dir.mkdir(parents=True)
    pool = b"\0GNU C17 14.2.0 -O2\0"
    alt = build_elf(
        [
            (b".note.gnu.build-id", 7, note(b"GNU\0", 3, alt_build_id)),
            (b".debug_str", 1, pool),
        ]
    )
    (debug / ".dwz" / "alt.debug").write_bytes(alt)
    main = main_dir / "cdef.debug"
    main.write_bytes(build_elf([(b".gnu_debugaltlink", 1, link + b"\0" + build_id)]))
    return main, pool


def test_the_alternate_file_is_used_when_the_link_and_the_build_id_check_out(tmp_path):
    build_id = bytes(range(20))
    main, pool = _debug_tree(tmp_path, b"../../.dwz/alt.debug", build_id, build_id)
    assert br._alt_debug_strings(str(main)) == pool


def test_the_alternate_file_is_refused_on_a_build_id_mismatch(tmp_path):
    main, _pool = _debug_tree(tmp_path, b"../../.dwz/alt.debug", bytes(range(20)), bytes(range(1, 21)))
    assert br._alt_debug_strings(str(main)) is None


def test_the_alternate_link_may_not_be_absolute_or_leave_the_debug_tree(tmp_path):
    build_id = bytes(range(20))
    cases = {
        # The file is there, but an absolute link is never followed.
        "absolute": lambda root: str(root / "usr" / "lib" / "debug" / ".dwz" / "alt.debug"),
        "above_tree": lambda root: "../../../../../planted.debug",
        "beside_dwz": lambda root: "../../../planted.debug",
        "dotdot_after_dwz": lambda root: "../../.dwz/../../planted.debug",
        "drive_path": lambda root: "C:\\debug\\alt.debug",
    }
    for label, make_link in cases.items():
        root = tmp_path / label
        main, _pool = _debug_tree(root, make_link(root).encode(), build_id, build_id)
        alt_copy = (main.parents[2] / ".dwz" / "alt.debug").read_bytes()
        for planted in (main.parents[3] / "planted.debug", main.parents[5] / "planted.debug"):
            planted.write_bytes(alt_copy)
        assert br._alt_debug_strings(str(main)) is None, label


# --- trap decoding ---------------------------------------------------------


def _checks(parsed, metadata=None):
    return sf.trap_checks_from_disassembly(metadata or {"disassembled_functions": {}}, parsed)


UD1_OOB = b"\x67\x0f\xb9\x40\x12"  # ud1l 0x12(%eax),%eax: out_of_bounds
UD1_ADD = b"\x67\x0f\xb9\x00"  # ud1l (%eax),%eax: add_overflow
FUNC = 2


@pytest.mark.needs_disassembler
def test_x86_64_traps_are_read_from_instructions_inside_function_extents(tmp_path):
    # f: nop; ud1 oob; ud1 add; ret.  g: mov eax, imm32 whose bytes hold
    # 0f b9 40 05 (no instruction); a ud1 with a 32-bit displacement and a
    # register form, neither of which the compiler emits for a check; ret.
    f = b"\x90" + UD1_OOB + UD1_ADD + b"\xc3"
    g = b"\xb8\x0f\xb9\x40\x05" + b"\x0f\xb9\x80\x05\x00\x00\x00" + b"\x0f\xb9\xc0" + b"\xc3"
    text = f + g
    elf = build_elf(
        [(b".text", 1, text)],
        symbols=[("f", 0x1000, len(f), FUNC), ("g", 0x1000 + len(f), len(g), FUNC)],
    )
    parsed, _path = parse_elf(tmp_path, elf)
    answer = _checks(parsed)
    assert answer["determined"] is True
    assert answer["kinds"] == {"add_overflow": 1, "out_of_bounds": 1}
    assert answer["bounds_checks"] == 1
    assert answer["overflow_checks"] == 1
    assert answer["traps_outside_function_extents"] == 0
    assert answer["per_function"]["f"]["kinds"] == {"add_overflow": 1, "out_of_bounds": 1}
    assert "g" not in answer["per_function"]


@pytest.mark.needs_disassembler
def test_a_trap_in_the_gap_after_a_function_counts_outside_its_extent(tmp_path):
    f = b"\x90\xc3"
    text = f + b"\xcc\xcc" + UD1_OOB  # the cold block sits past f's size
    elf = build_elf([(b".text", 1, text)], symbols=[("f", 0x1000, len(f), FUNC)])
    parsed, _path = parse_elf(tmp_path, elf)
    answer = _checks(parsed)
    assert answer["determined"] is True
    assert answer["kinds"] == {"out_of_bounds": 1}
    assert answer["traps_outside_function_extents"] == 1
    assert answer["per_function"] == {}


@pytest.mark.needs_disassembler
def test_i386_traps_in_a_32_bit_elf(tmp_path):
    f = b"\x0f\xb9\x40\x05" + b"\xc3"  # ud1l 0x5(%eax),%eax without the 0x67 prefix
    elf = build_elf(
        [(b".text", 1, f)], bits=32, machine=EM_386, etype=ET_EXEC, symbols=[("f", 0x1000, len(f), FUNC)]
    )
    parsed, _path = parse_elf(tmp_path, elf)
    answer = _checks(parsed)
    assert answer["determined"] is True
    assert answer["kinds"] == {"kind_0x05": 1}


@pytest.mark.needs_disassembler
def test_undecodable_bytes_in_the_extents_are_not_a_count(tmp_path):
    # push es is invalid in 64-bit mode; hundreds of them cannot be read.
    f = b"\x06" * 600 + b"\xc3"
    elf = build_elf([(b".text", 1, f)], symbols=[("f", 0x1000, len(f), FUNC)])
    parsed, _path = parse_elf(tmp_path, elf)
    answer = _checks(parsed)
    assert answer["determined"] is False
    assert "do not decode" in answer["reason"]
    assert "bounds_checks" not in answer


def _word(immediate: int) -> bytes:
    return struct.pack("<I", 0xD4200000 | (immediate << 5))


NOP = struct.pack("<I", 0xD503201F)
RET = struct.pack("<I", 0xD65F03C0)


def test_aarch64_counts_brk_words_in_functions_and_skips_literal_pools(tmp_path):
    # Before the first function: a brk word that is not inside any function.
    stray = _word(0x5513)
    f = NOP + _word(0x5512) + RET + _word(0x5516)  # ends with a pool word
    kcfi = _word(0x8123) + RET
    text = stray + f + kcfi
    base = 0x1000
    elf = build_elf(
        [(b".text", 1, text)],
        machine=EM_AARCH64,
        symbols=[
            ("f", base + 4, len(f), FUNC),
            ("$d", base + 4 + 12, 0, 0),
            ("$x", base + 4 + 16, 0, 0),
            ("k", base + 4 + len(f), len(kcfi), FUNC),
        ],
    )
    parsed, _path = parse_elf(tmp_path, elf)
    answer = _checks(parsed)
    assert answer["determined"] is True
    assert answer["kinds"] == {"kcfi": 1, "out_of_bounds": 1}
    assert answer["kcfi_checks"] == 1
    assert answer["bounds_checks"] == 1
    assert answer["per_function"]["f"]["kinds"] == {"out_of_bounds": 1}
    assert answer["per_function"]["k"]["kcfi"] == 1


def test_aarch64_in_a_big_endian_elf_still_reads_little_endian_instructions(tmp_path):
    f = _word(0x5500) + RET
    elf = build_elf(
        [(b".text", 1, f)], big=True, machine=EM_AARCH64, symbols=[("f", 0x1000, len(f), FUNC)]
    )
    parsed, _path = parse_elf(tmp_path, elf)
    assert _checks(parsed)["kinds"] == {"add_overflow": 1}


def test_unreadable_architectures_and_layouts_are_not_determined_not_zero(tmp_path):
    # Debian armhf: 32-bit ARM is not decoded at all.
    arm = build_elf(
        [(b".text", 1, b"\0" * 16)], bits=32, machine=EM_ARM, symbols=[("f", 0x1000, 16, FUNC)]
    )
    parsed, _path = parse_elf(tmp_path, arm, "arm")
    answer = _checks(parsed)
    assert answer["determined"] is False
    assert "ARM" in answer["reason"]
    assert not {"bounds_checks", "overflow_checks", "kcfi_checks", "kinds"} & set(answer)
    # No function extents at all: the bytes cannot be told from data.
    bare = build_elf([(b".text", 1, _word(0x5512) + RET)], machine=EM_AARCH64)
    parsed, _path = parse_elf(tmp_path, bare, "bare")
    answer = _checks(parsed)
    assert answer["determined"] is False and "extents" in answer["reason"]
    # No .text.
    notext = build_elf([(b".comment", 1, b"x\0")], machine=EM_AARCH64)
    parsed, _path = parse_elf(tmp_path, notext, "notext")
    assert _checks(parsed)["determined"] is False


def test_other_formats_report_not_determined_with_a_lower_bound():
    functions = {
        "0x10::a": {"assembly": "mov x0, x1\nbrk #0x5512\nret"},
        "0x20::b": {"assembly": "brk #0x5513\nbrk #0x8001\nret"},
    }
    answer = sf.trap_checks_from_disassembly({"disassembled_functions": functions}, None)
    assert answer["determined"] is False
    assert "bounds_checks" not in answer
    bound = answer["lower_bound"]
    assert bound["kinds"] == {"kcfi": 1, "out_of_bounds": 1, "pointer_overflow": 1}
    # The first function's counts are kept beside the later ones.
    assert bound["per_function"]["0x10::a"] == {
        "kinds": {"out_of_bounds": 1},
        "bounds": 1,
        "overflow": 0,
        "kcfi": 0,
    }
    assert bound["per_function"]["0x20::b"]["kcfi"] == 1
    empty = sf.trap_checks_from_disassembly({"disassembled_functions": {}}, None)
    assert empty["determined"] is False and "lower_bound" not in empty


def test_trap_checks_has_one_shape_without_disassembly():
    metadata = {"memory_safety": {}}
    sf.attach_sanitize_facts(metadata, None)
    traps = metadata["memory_safety"]["sanitizer_checks"]["trap_checks"]
    assert isinstance(traps, dict) and traps["determined"] is False
    assert "--disassemble" in traps["reason"]


def test_real_function_sizes_come_from_the_instruction_lengths():
    metadata = {
        "disassembled_functions": {
            "0x100::f": {"name": "f", "address": "0x100", "instruction_lengths": [4, 4, 4]},
            "0x200::g": {"name": "g", "address": "0x200", "assembly": "nop\nnop\nnop\nnop"},
        }
    }
    assert sf._disassembled_extents(metadata) == [(0x100, 0x10C, "f")]
    inside, named = sf._traps_inside_functions(metadata, [(0x108, 0x12), (0x10C, 0x12)])
    assert inside == 1 and list(named) == ["f"]


def test_the_kind_table_follows_clang_s_handler_order():
    names = sf._UBSAN_KIND_NAMES
    assert names[0] == "add_overflow" and names[10] == "load_invalid_value"
    assert names[16] == "nonnull_arg" and names[18] == "out_of_bounds"
    assert names[19] == "pointer_overflow" and names[22] == "type_mismatch"
    assert names[25] == "bounds_safety" and len(names) == 25
    assert 5 not in names
    assert sf._BOUNDS_KINDS == {18, 25}
    assert sf._OVERFLOW_KINDS == {0, 3, 12, 13, 21}
