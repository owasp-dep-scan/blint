"""The memory-safety rules on unlinked ARM64 COFF objects.

The functions copy from their parameter to ``[sp, #16]`` in a frame of 64 bytes
that keeps the return address in its upper 16 bytes, so 32 bytes lie between the
destination and the saved registers: a copy of 64 bytes is a defect and a copy
of 16 bytes is not. ``tests/test_memsafe_coff.py`` has the tests of what does
not depend on the machine.
"""

import json

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.coff_image import CoffImage
from blint.lib.memsafe.frames import StackPoint, _Machine, _operand_offset
from blint.lib.memsafe.isa.model import LayoutPageOffset, MemoryAccess, RegisterUse
from blint.lib.memsafe.isa.structured import decode_binary_function
from blint.lib.memsafe.model import NotAssessedReason, SectionPlace
from blint.lib.memsafe.objects import load_object
from blint.lib.memsafe.output import memory_safety_document
from blint.lib.memsafe.runner import analyze_binary
from tests.coff_fixtures import (
    ARM64,
    BSS_FLAGS,
    DATA_FLAGS,
    FUNCTION,
    RDATA_FLAGS,
    Section,
    Symbol,
    build_coff,
)
from tests.test_memsafe_coff import _with_line_table
from tests.test_memsafe_schema import assert_valid, validator  # noqa: F401

COPY, UNBOUNDED, NULL = "BLINT-MS-COPY-001", "BLINT-MS-COPY-003", "BLINT-MS-NULL-001"
ADDR32, ADDR32NB, BRANCH26, PAGE, REL21, LOW_A, LOW_L, SECREL = 1, 2, 3, 4, 5, 6, 7, 8
SECREL_LOW_A, SECREL_HIGH_A, SECREL_LOW_L, SECTION = 9, 10, 11, 13
ADDR64, BRANCH19, BRANCH14, REL32 = 14, 15, 16, 17

# sub sp, sp, #64; stp x29, x30, [sp, #48]; mov x1, x0; add x0, sp, #16
PROLOGUE = "ff0301d1 fd7b03a9 e10300aa e0430091"
# bl; ldp x29, x30, [sp, #48]; add sp, sp, #64; ret
CALL_AND_RETURN = "00000094 fd7b43a9 ff030191 c0035fd6"
ADRP_X2, ADRP_X8 = "02000090", "08000090"
ADD_X2, ADD_X2_X8, ADD_X8 = "42000091", "02010091", "08010091"
MOV_X9 = "e9008052"  # mov w9, #7


def _object(body: str, relocations, symbols, *sections: Section, callee: str = "memcpy") -> bytes:
    """A function whose ``body`` sets the arguments of a call to ``callee``.

    ``relocations`` counts in instructions of the body. Symbol 0 is the
    function, symbol 1 the callee, and ``symbols`` follow.
    """
    code = bytes.fromhex(PROLOGUE + body + CALL_AND_RETURN)
    call = len(code) - 16
    fields = [(16 + 4 * at, 2 + index, kind) for at, index, kind in relocations]
    return build_coff(
        ARM64,
        [Section(".text", code, relocations=[*fields, (call, 1, BRANCH26)]), *sections],
        [Symbol("copy", 1, 0, FUNCTION), Symbol(callee), *symbols],
    )


@pytest.fixture
def analyse(tmp_path):
    def run(data: bytes, rules="all", name="code.obj", **options):
        path = tmp_path / name
        path.write_bytes(data)
        metadata = parse(str(path), disassemble=True)
        return analyze_binary(str(path), metadata, rules=rules, **options)

    return run


def _loaded(tmp_path, data: bytes):
    path = tmp_path / "text.obj"
    path.write_bytes(data)
    return load_object(str(path), parse(str(path), disassemble=True))


def _ids(report) -> list[str]:
    return [finding.rule_id for finding in report.findings]


@pytest.mark.needs_disassembler
def test_an_overflow_is_found_and_its_safe_twin_is_not(analyse, validator):  # noqa: F811
    report = analyse(_object("020880d2", [], []), rules=COPY)  # mov x2, #64
    (finding,) = report.findings
    assert finding.place == SectionPlace(".text", 1, 0x14)
    assert [step.instruction for step in finding.trace][-2:] == ["mov x2, #64", "bl memcpy"]
    document = json.loads(json.dumps(memory_safety_document(report)))
    assert_valid(validator, document)
    assert document["findings"][0]["address"] is None
    report = analyse(_object("020280d2", [], []), rules=COPY)  # mov x2, #16
    assert report.findings == ()
    assert report.coverage[0].functions_analysed == 1


@pytest.mark.needs_disassembler
def test_a_function_called_through_its_import_address_is_known(analyse):
    # sub sp, sp, #64; stp x29, x30, [sp, #48]; mov x1, x0; add x0, sp, #16
    # mov x2, #64; adrp x8; ldr x8, [x8]; blr x8; ldp; add; ret
    code = PROLOGUE + "020880d2 08000090 080140f9 00013fd6" + CALL_AND_RETURN[9:]
    data = build_coff(
        ARM64,
        [Section(".text", bytes.fromhex(code), relocations=[(20, 1, PAGE), (24, 1, LOW_L)])],
        [Symbol("copy", 1, 0, FUNCTION), Symbol("__imp_MSVCRT$memcpy")],
    )
    (finding,) = analyse(data, rules=COPY).findings
    assert finding.place == SectionPlace(".text", 1, 0x1C)


UNDEFINED, COMMON, DEFINED = Symbol("s"), Symbol("s", 0, 64), Symbol("s", 2, 64)
EVERY = [UNDEFINED, COMMON, DEFINED]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("body", "kinds", "symbols"),
    [
        # adrp x2, s: the page alone
        (ADRP_X2, [(0, PAGE)], EVERY),
        # adrp x2, s; add x2, x2, :lo12:s
        (ADRP_X2 + ADD_X2, [(0, PAGE), (1, LOW_A)], EVERY),
        # adrp x8, s; mov w9, #7; add x2, x8, :lo12:s
        (ADRP_X8 + MOV_X9 + ADD_X2_X8, [(0, PAGE), (2, LOW_A)], EVERY),
        # mov x2, #0; add x2, x2, :lo12:s: the low 12 bits alone
        ("020080d2" + ADD_X2, [(1, LOW_A)], EVERY),
        # mov w2, wzr; add w2, w2, :lo12:s
        ("e2031f2a 42000011", [(1, LOW_A)], EVERY),
        # adrp x2, s; and x2, x2, #0xfff
        (ADRP_X2 + "422c4092", [(0, PAGE)], EVERY),
        # adrp x2, s; add x2, x2, :lo12:s; and x2, x2, #0xff
        (ADRP_X2 + ADD_X2 + "421c4092", [(0, PAGE), (1, LOW_A)], EVERY),
        # adrp x2, s; lsr x2, x2, #12: the page number
        (ADRP_X2 + "42fc4cd3", [(0, PAGE)], EVERY),
        # adr x2, s
        ("02000010", [(0, REL21)], EVERY),
        # adrp x2, s; add x2, x2, :lo12:s; adrp x8, copy; sub x2, x2, x8
        (ADRP_X2 + ADD_X2 + ADRP_X8 + "420008cb", [(0, PAGE), (1, LOW_A)], EVERY),
        # adrp x2, s; str x2, [sp, #8]; ldr x2, [sp, #8]
        (ADRP_X2 + "e20700f9 e20740f9", [(0, PAGE)], EVERY),
        # mov x2, #0; add x2, x2, secrel_lo12 / secrel_hi12
        ("020080d2" + ADD_X2, [(1, SECREL_LOW_A)], [DEFINED]),
        ("020080d2 42004091", [(1, SECREL_HIGH_A)], [Symbol("s", 2, 0x1010)]),
    ],
)
def test_no_part_of_a_layout_address_is_a_length(analyse, body, kinds, symbols):
    section = Section(".rdata", bytes(0x1100), RDATA_FLAGS)
    for symbol in symbols:
        data = _object(body, [(at, 0, kind) for at, kind in kinds], [symbol], section)
        report = analyse(data, rules=COPY)
        assert report.findings == ()
        assert report.coverage[0].functions_analysed == 1


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("body", [ADRP_X2, "02000010"])  # adrp x2, #0; adr x2, #0
def test_a_distance_without_a_relocation_is_no_length_either(analyse, body):
    assert analyse(_object(body, [], []), rules=COPY).findings == ()


@pytest.mark.needs_disassembler
def test_the_distance_between_two_pages_is_not_known(analyse):
    """Whether two symbols share a page is up to the linker.

    The page of one, minus the page of the other, plus 64, would be a copy of
    64 bytes if the layout's own pages counted.
    """
    # adrp x2, s; adrp x8, t; sub x2, x2, x8; add x2, x2, #64
    body = ADRP_X2 + ADRP_X8 + "420008cb 42000191"
    section = Section(".rdata", bytes(64), RDATA_FLAGS)
    symbols = [Symbol("s", 2, 0), Symbol("t", 2, 8)]
    data = _object(body, [(0, 0, PAGE), (1, 1, PAGE)], symbols, section)
    assert analyse(data, rules=COPY).findings == ()


@pytest.mark.needs_disassembler
def test_a_number_that_the_program_has_stays_a_length(analyse):
    # movz w2, #0x2000; movk w2, #0x2b00, lsl #16: where the function is in
    # the layout.
    (finding,) = analyse(_object("02008452 0260a572", [], []), rules=COPY).findings
    assert finding.place == SectionPlace(".text", 1, 0x18)
    assert finding.trace[2].instruction == "movk w2, #11008, lsl #16"
    # mov x2, #0; add x2, x2, s, with an absolute symbol
    body = "020080d2" + ADD_X2
    data = _object(body, [(1, 0, LOW_A)], [Symbol("s", -1, 64)])
    (finding,) = analyse(data, rules=COPY).findings
    assert finding.trace[2].instruction == "add x2, x2, #64"


# The string is in the last argument; x1 is loaded behind ``mov x1, x0``.
ADRP_X1, ADD_X1 = "01000090", "21000091"
FITS = Section(".rdata", b"fits\0\0\0\0", RDATA_FLAGS)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("body", "fields"),
    [
        # adrp x1, s; add x1, x1, :lo12:s
        (ADRP_X1 + ADD_X1, [(0, 0, PAGE), (1, 0, LOW_A)]),
        # adrp x1, s; mov w9, #7; nop; add x1, x1, :lo12:s
        (ADRP_X1 + MOV_X9 + "1f2003d5" + ADD_X1, [(0, 0, PAGE), (3, 0, LOW_A)]),
        # adr x1, s
        ("01000010", [(0, 0, REL21)]),
    ],
)
def test_the_two_parts_together_are_a_pointer(analyse, body, fields):
    def scan(section):
        data = _object(body, fields, [Symbol("s", 2)], section, callee="strcpy")
        return _ids(analyse(data, rules=UNBOUNDED))

    assert scan(FITS) == []
    assert scan(Section(".rdata", b"ab\0" + bytes(5), RDATA_FLAGS, [(1, 0, ADDR32)])) == [
        UNBOUNDED
    ]


@pytest.mark.needs_disassembler
def test_a_page_and_the_offset_of_another_symbol_are_no_address(analyse, tmp_path):
    """The sum of the layout's numbers would be a place that neither names."""
    fields = [(0, 0, PAGE), (1, 1, LOW_A)]
    data = _object(
        ADRP_X1 + ADD_X1,
        fields,
        [Symbol("s", 2), Symbol("t", 3, 8)],
        Section(".rdata", b"x" * 0x18 + b"fits".ljust(0xFF8, b"\0"), RDATA_FLAGS),
        Section(".rdata", b"x" * 64, RDATA_FLAGS),
        callee="strcpy",
    )
    image = _loaded(tmp_path, data).image
    assert (image.address_of(2, 0), image.address_of(3, 8)) == (0x2B003000, 0x2B004018)
    assert _ids(analyse(data, rules=UNBOUNDED)) == [UNBOUNDED]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("body", "fields", "value", "is_length"),
    [
        # adrp x2, a; add x2, x2, :lo12:a
        (ADRP_X2 + ADD_X2, [(0, PAGE), (1, LOW_A)], 16, False),
        (ADRP_X2 + ADD_X2, [(0, PAGE), (1, LOW_A)], 64, True),
        (ADRP_X2 + ADD_X2, [(0, PAGE), (1, LOW_A)], 4096, True),
        (ADRP_X2 + ADD_X2, [(0, PAGE), (1, LOW_A)], 4112, True),
        (ADRP_X2 + ADD_X2, [(0, PAGE), (1, LOW_A)], 4160, True),
        # adrp x2, a: only the page of the value
        (ADRP_X2, [(0, PAGE)], 64, False),
        (ADRP_X2, [(0, PAGE)], 4160, True),
        # adrp x2, a+48; add x2, x2, :lo12:a+48
        ("82010090 42c00091", [(0, PAGE), (1, LOW_A)], 16, True),
    ],
)
def test_the_value_of_an_absolute_symbol_is_a_length(analyse, body, fields, value, is_length):
    fields = [(at, 0, kind) for at, kind in fields]
    report = analyse(_object(body, fields, [Symbol("a", -1, value)]), rules=COPY)
    assert _ids(report) == [COPY] * is_length


@pytest.mark.needs_disassembler
def test_the_value_of_an_absolute_symbol_is_exact(tmp_path):
    # adrp x2, a+48; add x2, x2, :lo12:a+48; adr x2, b, which reaches 1 MiB
    fields = [(0, 0, PAGE), (1, 0, LOW_A), (2, 1, REL21)]
    symbols = [Symbol("a", -1, 0x2FF0), Symbol("b", -1, 0x2B003004)]
    unit = _loaded(tmp_path, _object("82010090 42c00091 02000010", fields, symbols))
    records = decode_binary_function(
        unit.parsed_obj, address=0x2B002010, size=12, arch_target="aarch64"
    )
    numbers = [ins.immediates[-1].value for ins in unit.memory.resolve_operands(records)]
    # 0x2ff0 + 48 is 0x3020.
    assert numbers == [0x3000, 0x20, 0x2B003004]


@pytest.mark.needs_disassembler
def test_an_absolute_symbol_equal_to_an_address_is_no_pointer_into_the_layout(analyse):
    fields = [(0, 0, PAGE), (1, 0, LOW_A)]
    data = _object(ADRP_X1 + ADD_X1, fields, [Symbol("a", -1, 0x2B003000)], FITS, callee="strcpy")
    assert _ids(analyse(data, rules=UNBOUNDED)) == [UNBOUNDED]


# ``fits`` is 0x40, 0x1008 and 0x1040 bytes into the section in the cases below.
def _string_at(offset: int, size: int = 0x1100) -> Section:
    return Section(".rdata", (b"x" * offset + b"fits\0").ljust(size, b"x"), RDATA_FLAGS)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("page", "low", "symbols", "at"),
    [
        # adrp x1, s+64; add x1, x1, :lo12:s+64
        ("01020090", "21000191", [Symbol("s", 2)], 0x40),
        # The same with a symbol for the section itself.
        ("01020090", "21000191", [Symbol(".rdata", 2, 0, storage=3)], 0x40),
        # adrp x1, s+0x1008: the add has the low 12 bits of that.
        ("41800090", "21200091", [Symbol("s", 2)], 0x1008),
        # adrp x1, s; add x1, x1, :lo12:s+8, with one page for two places
        ("01000090", "21200091", [Symbol("s", 2, 0x38)], 0x40),
        # adrp x1, s-8; add x1, x1, :lo12:s-8
        ("c1ffff90", "21e03f91", [Symbol("s", 2, 0x48)], 0x40),
    ],
)
def test_one_symbol_with_addends_is_an_address(analyse, page, low, symbols, at):
    fields = [(0, 0, PAGE), (1, 0, LOW_A)]
    data = _object(page + low, fields, symbols, _string_at(at), callee="strcpy")
    assert _ids(analyse(data, rules=UNBOUNDED)) == []


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("body", "fields", "symbols", "at"),
    [
        # Two symbols of one section, on two pages and on one.
        (ADRP_X1 + ADD_X1, [(0, 0, PAGE), (1, 1, LOW_A)], [(2, 0), (2, 0x1040)], 0x40),
        (ADRP_X1 + ADD_X1, [(0, 0, PAGE), (1, 1, LOW_A)], [(2, 0), (2, 0x40)], 0x40),
        # adrp x1, s; add x1, x1, :lo12:s+0x50, where s+0x50 is on the next page
        (ADRP_X1 + "21400191", [(0, 0, PAGE), (1, 0, LOW_A)], [(2, 0xFF0)], 0x40),
        # sub x1, x1, :lo12:s and add w1, w1, :lo12:s are no address.
        (ADRP_X1 + "210000d1", [(0, 0, PAGE), (1, 0, LOW_A)], [(2, 0)], 0),
        (ADRP_X1 + "21000011", [(0, 0, PAGE), (1, 0, LOW_A)], [(2, 0)], 0),
    ],
)
def test_parts_that_do_not_belong_together_are_no_address(analyse, body, fields, symbols, at):
    symbols = [Symbol(f"s{n}", *symbol) for n, symbol in enumerate(symbols)]
    data = _object(body, fields, symbols, _string_at(at), callee="strcpy")
    assert _ids(analyse(data, rules=UNBOUNDED)) == [UNBOUNDED]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("body", "kinds", "value"),
    [
        # adrp x1, t-8; add x1, x1, :lo12:t
        ("c1ffff90 21000091", [PAGE, LOW_A], 0),
        # adr x1, s+12, where s has 8 bytes and t follows it
        ("61000010", [REL21], 12),
        # adrp x1, s; add x1, x1, :lo12:s+12
        ("01000090 21300091", [PAGE, LOW_A], 12),
    ],
)
def test_an_addend_that_leaves_the_section_names_nothing(analyse, body, kinds, value):
    """What lies next to a section in the layout is up to the linker."""
    sections = [
        Section(".rdata", b"x" * 8, RDATA_FLAGS),
        Section(".rdata", b"fits\0fits\0", RDATA_FLAGS),
    ]
    index = 0 if value else 1
    fields = [(at, index, kind) for at, kind in enumerate(kinds)]
    symbols = [Symbol("s", 2), Symbol("t", 3)]
    data = _object(body, fields, symbols, *sections, callee="strcpy")
    assert _ids(analyse(data, rules=UNBOUNDED)) == [UNBOUNDED]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("word", "symbol", "is_known"),
    [("02000058", 1, True), ("42000058", 0, False)],  # ldr x2, t; ldr x2, s+8
)
def test_a_literal_is_in_the_section_of_its_symbol(analyse, word, symbol, is_known):
    """Both words are the same place in the layout, and only one names it."""
    # mov x2, #64; adrp x8, t; str x2, [x8, :lo12:t]
    body = "020880d2 08000090 020100f9" + word
    sections = [Section(".data", bytes(4), DATA_FLAGS), Section(".data", bytes(12), DATA_FLAGS)]
    fields = [(1, 1, PAGE), (2, 1, LOW_L), (3, symbol, BRANCH19)]
    data = _object(body, fields, [Symbol("s", 2), Symbol("t", 3, 4)], *sections)
    assert _ids(analyse(data, rules=COPY)) == [COPY] * is_known


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(("offset", "is_known"), [(0, True), (16, False)])
def test_a_store_behind_an_undefined_symbol_is_a_store_to_nothing_known(analyse, offset, is_known):
    """The next slots of the layout belong to other symbols."""
    # mov x2, #64; adrp x8, g; str x2, [x8, :lo12:g]; adrp x9, u
    # str xzr, [x9, :lo12:u+offset]; ldr x2, [x8, :lo12:g]
    store = {0: "3f0100f9", 16: "3f0900f9"}[offset]
    body = "020880d2 08000090 020100f9 09000090" + store + "020140f9"
    fields = [(1, 3, PAGE), (2, 3, LOW_L), (3, 0, PAGE), (4, 0, LOW_L), (5, 3, LOW_L)]
    data = _object(body, fields, [Symbol(name) for name in ("u", "v", "w", "g")])
    assert _ids(analyse(data, rules=COPY)) == [COPY] * is_known


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(("kind", "is_known"), [(0, True), (SECREL_LOW_L, False)])
def test_a_load_at_an_offset_that_the_linker_sets_is_not_known(analyse, kind, is_known):
    # mov x2, #64; adrp x8, g; add x8, x8, :lo12:g; str x2, [x8]; ldr x2, [x8, secrel_lo12 s]
    body = "020880d2 08000090 08010091 020100f9 020140f9"
    fields = [(1, 0, PAGE), (2, 0, LOW_A), *([(4, 1, kind)] if kind else [])]
    section = Section(".data", bytes(16), DATA_FLAGS)
    data = _object(body, fields, [Symbol("g", 2), Symbol("s", 2)], section)
    assert _ids(analyse(data, rules=COPY)) == [COPY] * is_known


def test_the_low_bits_of_an_address_are_no_offset_into_the_frame():
    x8 = RegisterUse(name="x8", family="x8", width=64)
    point = StackPoint(delta=-64, registers=(("x8", -48),))
    machine = _Machine("aarch64", "sp", 8, frozenset(), False)
    assert _operand_offset(MemoryAccess(base=x8), point, machine, allow_implicit=False) == -48
    access = MemoryAccess(base=x8, layout_part=LayoutPageOffset(0, 8, 1))
    assert _operand_offset(access, point, machine, allow_implicit=False) is None


@pytest.mark.needs_disassembler
def test_a_page_and_the_offset_of_another_symbol_name_no_import(analyse, tmp_path):
    # adrp x8, __imp_memcpy; ldr x8, [x8, :lo12:t]; blr x8
    code = PROLOGUE + "020880d2 08000090 080140f9 00013fd6" + CALL_AND_RETURN[9:]

    def scan(offset):
        fields = [(20, 1, PAGE), (24, 2, LOW_L)]
        data = build_coff(
            ARM64,
            [
                Section(".text", bytes.fromhex(code), relocations=fields),
                Section(".rdata", bytes(0x1000), RDATA_FLAGS),
            ],
            [
                Symbol("copy", 1, 0, FUNCTION),
                Symbol("__imp_MSVCRT$memcpy"),
                Symbol("t", 2, offset),
            ],
        )
        return data

    ((slot, entry),) = _loaded(tmp_path, scan(0)).image.imports.items()
    assert slot == 1
    assert analyse(scan(entry.slot % 0x1000), rules=COPY).findings == ()


@pytest.mark.needs_disassembler
def test_the_page_of_one_import_and_the_offset_of_another_name_neither(analyse):
    # mov x2, #64; adrp x8, page; ldr x8, [x8, low]; blr x8
    code = bytes.fromhex(PROLOGUE + "020880d2 08000090 080140f9 00013fd6" + CALL_AND_RETURN[9:])

    def scan(page, low, kind=PAGE):
        section = Section(".text", code, relocations=[(20, page, kind), (24, low, LOW_L)])
        names = ["__imp_MSVCRT$memcpy", "__imp_MSVCRT$memmove"]
        data = build_coff(ARM64, [section], [Symbol("copy", 1, 0, FUNCTION), *map(Symbol, names)])
        return _ids(analyse(data, rules=COPY))

    assert (scan(1, 1), scan(2, 2)) == ([COPY], [COPY])
    assert (scan(1, 2), scan(2, 1)) == ([], [])
    # adr x8, __imp_memcpy is the whole address, with nothing to add to it.
    code = code.replace(bytes.fromhex(ADRP_X8), bytes.fromhex("08000010"))
    assert scan(1, 1, REL21) == []


@pytest.mark.needs_disassembler
def test_a_number_equal_to_an_address_is_not_a_pointer_into_the_layout(analyse, tmp_path):
    # movz w1; movk w1: 0x2b003000, which is where the layout has the string.
    body = "01008652 0160a572"
    data = _object(body, [], [Symbol("s", 2)], FITS, callee="strcpy")
    assert _loaded(tmp_path, data).image.address_of(2, 0) == 0x2B003000
    assert _ids(analyse(data, rules=UNBOUNDED)) == [UNBOUNDED]


@pytest.mark.needs_disassembler
def test_a_store_through_the_two_parts_reaches_only_its_variable(analyse):
    """The pointer that malloc returned is still known behind the store."""
    # sub sp, sp, #64; stp x29, x30, [sp, #48]; mov x0, #16; bl malloc
    # str x0, [sp, #8]; adrp x8, s; mov w9, #7; str w9, [x8, :lo12:s]
    # ldr x8, [sp, #8]; str w9, [x8]; ldp x29, x30, [sp, #48]; add sp; ret
    code = bytes.fromhex(
        "ff0301d1 fd7b03a9 000280d2 00000094 e00700f9 08000090 e9008052 090100b9"
        "e80740f9 090100b9 fd7b43a9 ff030191 c0035fd6"
    )
    data = build_coff(
        ARM64,
        [
            Section(".text", code, relocations=[(12, 1, 3), (20, 2, PAGE), (28, 2, LOW_L)]),
            Section(".bss", flags=BSS_FLAGS, uninitialized_size=4),
        ],
        [Symbol("store", 1, 0, FUNCTION), Symbol("malloc"), Symbol("s", 2)],
    )
    (finding,) = analyse(data, rules=NULL).findings
    assert finding.place == SectionPlace(".text", 1, 0x24)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("word", "kind", "symbol", "text", "expected"),
    [
        # A stored addend counts, and the low 12 bits of one wrap.
        ("02000090", PAGE, DEFINED, "adrp x2, #4096", "adrp x2, page(.rdata[2]+0x40)"),
        ("42000091", LOW_A, DEFINED, "add x2, x2, #64", "add x2, x2, pageoffset(.rdata[2]+0x40)"),
        ("42200091", LOW_A, DEFINED, "add x2, x2, #72", "add x2, x2, pageoffset(.rdata[2]+0x48)"),
        ("42f03f91", LOW_A, DEFINED, "add x2, x2, #60", "add x2, x2, pageoffset(.rdata[2]+0x3c)"),
        # ldr x2, [x8, #8]: the immediate counts in units of the access.
        (
            "020540f9",
            LOW_L,
            DEFINED,
            "ldr x2, [x8, #72]",
            "ldr x2, [x8, pageoffset(.rdata[2]+0x48)]",
        ),
        # ldr q2, [x8, #16]
        (
            "0205c03d",
            LOW_L,
            DEFINED,
            "ldr q2, [x8, #80]",
            "ldr q2, [x8, pageoffset(.rdata[2]+0x50)]",
        ),
        # The layout's offset is zero, so the text has none.
        (
            "020140f9",
            LOW_L,
            Symbol("s", 2),
            "ldr x2, [x8]",
            "ldr x2, [x8, pageoffset(.rdata[2]+0x0)]",
        ),
        ("02000010", REL21, DEFINED, "adr x2, #4144", "adr x2, .rdata[2]+0x40"),
        ("00000094", BRANCH26, UNDEFINED, "bl #-4096", "bl s"),
        ("00000094", BRANCH26, Symbol("s", 1, 4), "bl #-12", "bl .text[1]+0x4"),
        ("40000054", BRANCH19, Symbol("s", 1, 4), "b.eq #-4", "b.eq .text[1]+0xc"),
        (
            "42000091",
            SECREL_LOW_A,
            DEFINED,
            "add x2, x2, #64",
            "add x2, x2, secrel_low(.rdata[2]+0x40)",
        ),
        (
            "42004091",
            SECREL_HIGH_A,
            DEFINED,
            "add x2, x2, #0, lsl #12",
            "add x2, x2, secrel_high(.rdata[2]+0x40), lsl #12",
        ),
        (
            "42044091",
            SECREL_HIGH_A,
            DEFINED,
            "add x2, x2, #1, lsl #12",
            "add x2, x2, secrel_high(.rdata[2]+0x1040), lsl #12",
        ),
        (
            "020140f9",
            SECREL_LOW_L,
            DEFINED,
            "ldr x2, [x8, #64]",
            "ldr x2, [x8, secrel_low(.rdata[2]+0x40)]",
        ),
        ("42000036", BRANCH14, Symbol("s", 1, 4), "tbz w2, #0, #-4", "tbz w2, #0, .text[1]+0xc"),
        ("00000000", ADDR32, DEFINED, "udf #0", ".rdata[2]+0x40"),
        ("00000000", ADDR32NB, DEFINED, "udf #0", "imagerel(.rdata[2]+0x40)"),
        ("00000000", SECREL, DEFINED, "udf #0", "secrel(.rdata[2]+0x40)"),
        ("00000000", SECTION, DEFINED, "udf #0", "section(.rdata[2]+0x40)"),
        ("00000000", REL32, DEFINED, "udf #0", ".rdata[2]+0x40"),
        # Without a relocation only a distance follows from the layout.
        ("020880d2", 0, UNDEFINED, "mov x2, #64", "mov x2, #64"),
        ("02008452", 0, UNDEFINED, "mov w2, #8192", "mov w2, #8192"),
        ("0260a572", 0, UNDEFINED, "movk w2, #11008, lsl #16", "movk w2, #11008, lsl #16"),
        ("020540f9", 0, UNDEFINED, "ldr x2, [x8, #8]", "ldr x2, [x8, #8]"),
        ("42000091", 0, UNDEFINED, "tbz w3, #8, #8", "tbz w3, #8, .text[1]+0x18"),
        ("42000091", 0, UNDEFINED, "cbz x2, #-16", "cbz x2, .text[1]+0x0"),
        ("42000091", 0, UNDEFINED, "ldr x2, #8", "ldr x2, .text[1]+0x18"),
        ("42000091", 0, UNDEFINED, "adrp x2, #4096", "adrp x2, page(.rdata[2]+0x0)"),
        ("42000091", LOW_A, Symbol("s", -1, 64), "add x2, x2, #64", "add x2, x2, #64"),
    ],
)
def test_only_numbers_of_the_layout_are_named(tmp_path, word, kind, symbol, text, expected):
    section = Section(".rdata", bytes(128), RDATA_FLAGS)
    data = _object(word, [(0, 0, kind)] if kind else [], [symbol], section)
    unit = _loaded(tmp_path, data)
    assert unit.rewrite_instruction(text, 0x2B002010) == expected


def test_a_variable_defined_elsewhere_is_not_a_function(tmp_path):
    """A slot keeps the name of a function, and that of a variable does not."""
    code = bytes.fromhex(
        # adrp x8, strcpy; ldr x2, [x8, :lo12:strcpy]
        "08000090 020140f9"
        # adrp x8, memmove; add x8, x8, :lo12:memmove; mov w9, #7; str w9, [x8]
        "08000090 08010091 e9008052 090100b9"
        # adrp x0, memcpy; add x0, x0, :lo12:memcpy; bl call: only its address
        "00000090 00000091 00000094"
        # adrp x8, __imp_strlen; ldr x8, [x8, :lo12:__imp_strlen]; blr x8; ret
        "08000090 080140f9 00013fd6 c0035fd6"
    )
    fields = [(0, 1, PAGE), (4, 1, LOW_L), (8, 2, PAGE), (12, 2, LOW_A), (24, 3, PAGE)]
    fields += [(28, 3, LOW_A), (32, 4, BRANCH26), (36, 5, PAGE), (40, 5, LOW_L)]
    names = ["strcpy", "memmove", "memcpy", "call", "__imp_MSVCRT$strlen"]
    path = tmp_path / "code.obj"
    path.write_bytes(
        build_coff(
            ARM64,
            [Section(".text", code, relocations=fields)],
            [Symbol("f", 1, 0, FUNCTION), *(Symbol(name) for name in names)],
        )
    )
    image = CoffImage(str(path), parse(str(path)), for_analysis=True)
    entries = [entry for module in image.binary.imports for entry in module.entries]
    assert sorted(entry.name for entry in entries if not entry.is_ordinal) == [
        "call",
        "memcpy",
        "strlen",
    ]
    assert sum(entry.is_ordinal for entry in entries) == 2


def _is_variable(tmp_path, code: str, at: int = 4) -> bool:
    """Whether ``s``, whose low 12 bits the instruction at ``at`` has, is one."""
    data = build_coff(
        ARM64,
        [Section(".text", bytes.fromhex(code), relocations=[(0, 1, PAGE), (at, 1, LOW_A)])],
        [Symbol("f", 1, 0, FUNCTION), Symbol("s")],
    )
    path = tmp_path / "code.obj"
    path.write_bytes(data)
    return bool(CoffImage(str(path), parse(str(path)), for_analysis=True).variable_slots())


LDR_X9_X8 = "090140f9"  # ldr x9, [x8]


@pytest.mark.parametrize(
    ("behind", "expected"),
    [
        ("", True),
        ("1f2003d5", True),  # nop
        ("090080d2 290140f9", True),  # mov x9, #0; ldr x9, [x9]
        ("00000094", False),  # bl
        ("09010058", True),  # ldr x9, #32, whose distance has the bits of x8
        # Instructions with x8 in some field, which do not write it.
        ("1f2000a9", True),  # stp xzr, x8, [x0]
        ("280000f9", True),  # str x8, [x1]
        ("28801ff8", True),  # stur x8, [x1, #-8]
        ("286822f8", True),  # str x8, [x1, x2]
        ("28fc9fc8", True),  # stlr x8, [x1]
        ("287c09c8", True),  # stxr w9, x8, [x1]
        ("287ca9c8", True),  # cas x9, x8, [x1]
        ("280040fd", True),  # ldr d8, [x1]
        ("2920406d", True),  # ldp d9, d8, [x1]
        ("0800005c", True),  # ldr d8, #0
        ("280080f9", True),  # prfm plil1keep, [x1]
        ("080000d8", True),  # prfm plil1keep, #0
        ("0820601e", True),  # fcmp d0, #0.0
        ("080041fa", True),  # ccmp x0, x1, #8, eq
        ("0800629e", True),  # scvtf d8, x0
        ("0828611e", True),  # fadd d8, d0, d1
        ("08e4006f", True),  # movi v8.2d, #0
        ("1f0008eb", True),  # cmp x0, x8
        ("48d01bd5", True),  # msr tpidr_el0, x8
        # Instructions that write x8.
        ("080080d2", False),  # mov x8, #0
        ("09010058 080080d2", False),  # ldr x9, #32; mov x8, #0
        ("28050091", False),  # add x8, x9, #1
        ("08000058", False),  # ldr x8, #0
        ("288440f8", False),  # ldr x8, [x1], #8
        ("286862f8", False),  # ldr x8, [x1, x2]
        ("280480b9", False),  # ldrsw x8, [x1, #4]
        ("280040d9", False),  # ldapur x8, [x1]
        ("2824c1a8", False),  # ldp x8, x9, [x1], #16
        ("292040a9", False),  # ldp x9, x8, [x1]
        ("29204069", False),  # ldpsw x9, x8, [x1]
        ("287c5fc8", False),  # ldxr x8, [x1]
        ("29207fc8", False),  # ldxp x9, x8, [x1]
        ("297c08c8", False),  # stxr w8, x9, [x1]
        ("297ca8c8", False),  # cas x8, x9, [x1]
        ("280029f8", False),  # ldadd x9, x8, [x1]
        ("280420f8", False),  # ldraa x8, [x1]
        ("48d03bd5", False),  # mrs x8, tpidr_el0
        ("0800669e", False),  # fmov x8, d0
        ("0800789e", False),  # fcvtzs x8, d0
        ("08f0181e", False),  # fcvtzs w8, s0, #4
        ("0800649e", False),  # fcvtas x8, d0
        ("083c040e", False),  # umov w8, v0.s[0]
        ("082c044e", False),  # smov x8, v0.s[0]
    ],
)
def test_an_access_behind_the_address_makes_a_variable(tmp_path, behind, expected):
    # adrp x8, s; add x8, x8, :lo12:s
    code = ADRP_X8 + ADD_X8 + behind + LDR_X9_X8 + "c0035fd6"
    assert _is_variable(tmp_path, code) is expected


@pytest.mark.parametrize(
    "access",
    [
        "0929c1a8",  # ldp x9, x10, [x8], #16
        "0929bfa9",  # stp x9, x10, [x8, #-16]!
        "080140f9",  # ldr x8, [x8]
        "000140fd",  # ldr d0, [x8]
        "090140f8",  # ldur x9, [x8]
    ],
)
def test_every_kind_of_access_makes_a_variable(tmp_path, access):
    assert _is_variable(tmp_path, ADRP_X8 + ADD_X8 + access + "c0035fd6") is True


def test_an_access_through_a_register_that_was_written_again_makes_no_variable(tmp_path):
    # adrp x9, s; add x9, x9, :lo12:s; casp x8, x9, x2, x3, [x1]; ldr x10, [x9]; ret
    code = "09000090 29010091 227c2848 2a0140f9 c0035fd6"
    assert _is_variable(tmp_path, code) is False


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("use", ["090140f9", "1f2003d5"])  # ldr x9, [x8]; nop
def test_a_symbol_that_the_code_calls_is_a_function(analyse, use):
    """A double free is found whatever else the code does with ``free``."""
    # stp x29, x30, [sp, #-32]!; str x19, [sp, #16]; adrp x8, free
    # add x8, x8, :lo12:free; use; mov x0, #16; bl malloc; mov x19, x0; bl free
    # mov x0, x19; bl free; ldr x19, [sp, #16]; ldp x29, x30, [sp], #32; ret
    code = bytes.fromhex(
        "fd7bbea9 f30b00f9 08000090 08010091" + use + "000280d2 00000094 f30300aa 00000094"
        "e00313aa 00000094 f30b40f9 fd7bc2a8 c0035fd6"
    )
    fields = [
        (8, 2, PAGE),
        (12, 2, LOW_A),
        (24, 1, BRANCH26),
        (32, 2, BRANCH26),
        (40, 2, BRANCH26),
    ]
    data = build_coff(
        ARM64,
        [Section(".text", code, relocations=fields)],
        [Symbol("f", 1, 0, FUNCTION), Symbol("malloc"), Symbol("free")],
    )
    (finding,) = analyse(data, rules="BLINT-MS-HEAP-002").findings
    assert finding.place == SectionPlace(".text", 1, 0x28)


def test_a_relocation_behind_the_code_makes_no_variable(tmp_path):
    assert _is_variable(tmp_path, ADRP_X8 + "c0035fd6", at=8) is False


@pytest.mark.needs_disassembler
def test_the_unwind_records_are_not_turned_into_a_table(tmp_path):
    """The engine reads none of a linked ARM64 image, whose records have 8 bytes."""
    # Three records with packed unwind data, as long as two x86-64 records.
    words = (bytes(4) + (0x00C00025).to_bytes(4, "little")) * 3
    pdata = Section(".pdata", words, RDATA_FLAGS, [(8 * n, 0, ADDR32NB) for n in range(3)])
    data = _object("020880d2", [], [], pdata)
    path = tmp_path / "code.obj"
    path.write_bytes(data)
    metadata = parse(str(path), disassemble=True)
    binary = CoffImage(str(path), metadata, for_analysis=True).binary
    directory = binary.data_directory(lief.PE.DataDirectory.TYPES.EXCEPTION_TABLE)
    assert (directory.rva, directory.size) == (0, 0)
    (record,) = analyze_binary(str(path), metadata, rules="all").coverage
    assert (record.functions_known, record.functions_analysed) == (1, 1)


@pytest.mark.needs_disassembler
def test_a_word_that_a_relocation_fills_is_not_an_instruction(analyse):
    # The bytes of mov w2, #64 are the addend, and the symbol's offset is zero,
    # so the linker's result would be this instruction again.
    report = analyse(_object("02088052", [(0, 0, SECREL)], [Symbol("s", 1)]), rules=COPY)
    assert report.findings == ()
    assert report.coverage[0].functions_analysed == 1


@pytest.mark.needs_disassembler
def test_a_jump_table_in_read_only_data_is_followed(analyse):
    """The copy of 64 bytes is reached only through the table."""
    # sub sp, sp, #64; stp x29, x30, [sp, #48]; mov x1, x0; cmp w3, #1; b.hi 0x40
    # mov w8, w3; adrp x9, table; add x9, x9, :lo12:table; adr x10, 0x30
    # ldrb w11, [x9, x8]; add x10, x10, x11, lsl #2; br x10
    # 0x30: add x0, sp, #16; mov x2, #64; bl memcpy; nop
    # 0x40: ldp x29, x30, [sp, #48]; add sp, sp, #64; ret
    code = bytes.fromhex(
        "ff0301d1 fd7b03a9 e10300aa 7f040071 88010054 e803032a 09000090 29010091 8a000010"
        "2b696838 4a090b8b 40011fd6 e0430091 020880d2 00000094 1f2003d5"
        "fd7b43a9 ff030191 c0035fd6"
    )
    data = build_coff(
        ARM64,
        [
            Section(".text", code, relocations=[(24, 2, PAGE), (28, 2, LOW_A), (56, 1, BRANCH26)]),
            Section(".rdata", bytes([4, 0]), RDATA_FLAGS),
        ],
        [Symbol("copy", 1, 0, FUNCTION), Symbol("memcpy"), Symbol("table", 2)],
    )
    (finding,) = analyse(data, rules=COPY).findings
    assert finding.place == SectionPlace(".text", 1, 0x38)


@pytest.mark.needs_disassembler
def test_the_default_rules_do_not_run_on_an_arm64_object(analyse):
    (record,) = analyse(_object("020880d2", [], []), rules="default").coverage
    assert (record.functions_known, record.functions_analysed) == (1, 0)
    (entry,) = record.not_assessed
    assert (entry.scope, entry.reason) == ("binary", NotAssessedReason.PLATFORM_NOT_CLAIMED)


@pytest.mark.needs_disassembler
def test_the_mitigations_of_an_object_that_a_linker_adds_do_not_apply(analyse):
    ratios = analyse(_object("020880d2", [], [])).coverage[0].mitigation_coverage["ratios"]
    states = {name: ratio["state"] for name, ratio in ratios.items()}
    assert states == {
        "canary": "no_candidates",
        "fortify": "measured",
        "landing_pads": "not_applicable",
        "return_protection": "measured",
        "cfg": "not_applicable",
        "stack_clash": "no_candidates",
    }


@pytest.mark.needs_disassembler
def test_the_source_line_comes_from_the_relocated_dwarf_sections(analyse):
    code = bytes.fromhex(PROLOGUE + "020880d2" + CALL_AND_RETURN)
    data = _with_line_table(code, ARM64, (20, 3, BRANCH26), SECREL, ADDR64, "memcpy")
    (finding,) = analyse(data, rules=COPY).findings
    assert finding.source is not None
    assert (finding.source.file, finding.source.line) == ("a.c", 7)


@pytest.mark.needs_disassembler
def test_the_debug_information_names_the_machine(tmp_path):
    code = bytes.fromhex(PROLOGUE + "020880d2" + CALL_AND_RETURN)
    data = _with_line_table(code, ARM64, (20, 3, BRANCH26), SECREL, ADDR64, "memcpy")
    assert _loaded(tmp_path, data).debug_info.arch == "ARM64"
