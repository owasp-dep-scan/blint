"""Hand-checked rows for the z/Architecture operand model, run through both builders.

Each row is a CPACF instruction or one of the ordinary forms a crypto
function is built from, with its bytes as llvm-mc 23 encodes them for
``-triple=s390x-unknown-linux-gnu`` (the Message-Security-Assist extensions
the z17 CPU implies) and the fields checked against the z/Architecture
Principles of Operation: the function code in general register 0 and the
parameter block pointer in general register 1 are inputs (``kmac`` writes
its flag bits back into register 0), and the even-odd register pairs
the R fields name are read and updated as address and length (see
``test_memsafe_isa_expected``).
"""

from __future__ import annotations

import pytest

from blint.lib.memsafe.isa import Instruction, decode_function_bytes, parse_instruction
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection
from tests.test_memsafe_isa_rmp import Mem, Row, _assert_row

S390X = "s390x-unknown-linux-gnu"

K = InstructionKind
R = MemoryDirection.READ
W = MemoryDirection.WRITE

# The registers the printer omits, by row label: the CPACF function code
# register 0 and the parameter block register 1.
IMPLICIT_REGISTERS: dict[str, tuple[str, ...]] = {
    "s390x_km": ("r0", "r1"),
    "s390x_kmc": ("r0", "r1"),
    "s390x_kmf": ("r0", "r1"),
    "s390x_kmo": ("r0", "r1"),
    "s390x_ppno": ("r0", "r1"),
    "s390x_kmctr": ("r0", "r1"),
    "s390x_kma": ("r0", "r1"),
    "s390x_kimd": ("r0", "r1"),
    "s390x_kimd_option": ("r0", "r1"),
    "s390x_klmd": ("r0", "r1"),
    "s390x_klmd_option": ("r0", "r1"),
    "s390x_kmac": ("r0", "r1"),
    "s390x_kdsa": ("r0", "r1"),
    "s390x_pcc": ("r0", "r1"),
    "s390x_pckmo": ("r0", "r1"),
}

ROWS: tuple[Row, ...] = (
    # The buffer forms: every printed register names a buffer the
    # instruction reads and updates, the second one an address and length
    # pair (r4 and r5), and the condition code the fork lists on top stays
    # outside the model.
    Row(
        "s390x_km",
        S390X,
        0x1000,
        "b92e0024",
        "km %r2, %r4",
        reads=("r0", "r1", "r2", "r4", "r5"),
        writes=("r2", "r4", "r5"),
    ),
    Row(
        "s390x_kmc",
        S390X,
        0x1000,
        "b92f0024",
        "kmc %r2, %r4",
        reads=("r0", "r1", "r2", "r4", "r5"),
        writes=("r2", "r4", "r5"),
    ),
    Row(
        "s390x_kmf",
        S390X,
        0x1000,
        "b92a0024",
        "kmf %r2, %r4",
        reads=("r0", "r1", "r2", "r4", "r5"),
        writes=("r2", "r4", "r5"),
    ),
    Row(
        "s390x_kmo",
        S390X,
        0x1000,
        "b92b0024",
        "kmo %r2, %r4",
        reads=("r0", "r1", "r2", "r4", "r5"),
        writes=("r2", "r4", "r5"),
    ),
    Row(
        "s390x_ppno",
        S390X,
        0x1000,
        "b93c0024",
        "ppno %r2, %r4",
        reads=("r0", "r1", "r2", "r3", "r4", "r5"),
        writes=("r2", "r3", "r4", "r5"),
    ),
    # The three-register buffer forms add the counter address (kmctr) or
    # the additional authenticated data pair (kma, r6 and r7).
    Row(
        "s390x_kmctr",
        S390X,
        0x1000,
        "b92d4026",
        "kmctr %r2, %r4, %r6",
        reads=("r0", "r1", "r2", "r4", "r5", "r6"),
        writes=("r2", "r4", "r5", "r6"),
    ),
    Row(
        "s390x_kma",
        S390X,
        0x1000,
        "b9294026",
        "kma %r2, %r4, %r6",
        reads=("r0", "r1", "r2", "r4", "r5", "r6", "r7"),
        writes=("r2", "r4", "r5", "r6", "r7"),
    ),
    # The pair forms read both registers and update the second, which
    # names the address and length pair the instruction processed; the
    # option form of kimd and klmd adds an immediate function selection and
    # writes both. kmac writes the HMAC flag bits back into register 0.
    # klmd also reads and may update the r2/r3 output pair, which its SHAKE
    # functions advance (Principles of Operation, KLMD).
    Row(
        "s390x_kimd",
        S390X,
        0x1000,
        "b93e0024",
        "kimd %r2, %r4",
        reads=("r0", "r1", "r2", "r4", "r5"),
        writes=("r4", "r5"),
    ),
    Row(
        "s390x_kimd_option",
        S390X,
        0x1000,
        "b93e1024",
        "kimd %r2, %r4, 1",
        reads=("r0", "r1", "r2", "r4", "r5"),
        writes=("r2", "r4", "r5"),
        imms=(1,),
    ),
    Row(
        "s390x_klmd",
        S390X,
        0x1000,
        "b93f0024",
        "klmd %r2, %r4",
        reads=("r0", "r1", "r2", "r3", "r4", "r5"),
        writes=("r2", "r3", "r4", "r5"),
    ),
    Row(
        "s390x_klmd_option",
        S390X,
        0x1000,
        "b93f1024",
        "klmd %r2, %r4, 1",
        reads=("r0", "r1", "r2", "r3", "r4", "r5"),
        writes=("r2", "r3", "r4", "r5"),
        imms=(1,),
    ),
    Row(
        "s390x_kmac",
        S390X,
        0x1000,
        "b91e0024",
        "kmac %r2, %r4",
        reads=("r0", "r1", "r2", "r4", "r5"),
        writes=("r0", "r4", "r5"),
    ),
    Row(
        "s390x_kdsa",
        S390X,
        0x1000,
        "b93a0024",
        "kdsa %r2, %r4",
        reads=("r0", "r1", "r2", "r4", "r5"),
        writes=("r4", "r5"),
    ),
    # pcc and pckmo work on the parameter block alone and write no
    # register.
    Row("s390x_pcc", S390X, 0x1000, "b92c0000", "pcc", reads=("r0", "r1")),
    Row("s390x_pckmo", S390X, 0x1000, "b9280000", "pckmo", reads=("r0", "r1")),
    # Ordinary forms. llihf and llilh write the shifted value the register
    # receives, as the PowerPC lis row does for its halfword.
    Row("s390x_lghi", S390X, 0x1000, "a7090012", "lghi %r0, 18", writes=("r0",), imms=(18,)),
    Row(
        "s390x_llihf",
        S390X,
        0x1000,
        "c02e00001000",
        "llihf %r2, 4096",
        writes=("r2",),
        imms=(4096 << 32,),
    ),
    Row(
        "s390x_llilh",
        S390X,
        0x1000,
        "a52e1000",
        "llilh %r2, 4096",
        writes=("r2",),
        imms=(4096 << 16,),
    ),
    Row(
        "s390x_aghi",
        S390X,
        0x1000,
        "a72bfff8",
        "aghi %r2, -8",
        reads=("r2",),
        writes=("r2",),
        imms=(-8,),
    ),
    Row(
        "s390x_agr",
        S390X,
        0x1000,
        "b9080023",
        "agr %r2, %r3",
        reads=("r2", "r3"),
        writes=("r2",),
    ),
    Row("s390x_lgr", S390X, 0x1000, "b9040023", "lgr %r2, %r3", reads=("r3",), writes=("r2",)),
    # The 32-bit lr replaces the low word and keeps the high word of r2, so
    # it reads r2; the load-and-test ltgr replaces the whole register.
    Row("s390x_lr", S390X, 0x1000, "1823", "lr %r2, %r3", reads=("r2", "r3"), writes=("r2",)),
    Row("s390x_ltgr", S390X, 0x1000, "b9020023", "ltgr %r2, %r3", reads=("r3",), writes=("r2",)),
    Row(
        "s390x_lg",
        S390X,
        0x1000,
        "e32030080004",
        "lg %r2, 8(%r3)",
        reads=("r3",),
        writes=("r2",),
        mem=(Mem("r3", 8, 8, R),),
    ),
    Row(
        "s390x_st",
        S390X,
        0x1000,
        "502030f0",
        "st %r2, 240(%r3)",
        reads=("r2", "r3"),
        mem=(Mem("r3", 240, 4, W),),
    ),
    Row(
        "s390x_stg",
        S390X,
        0x1000,
        "e32030f00024",
        "stg %r2, 240(%r3)",
        reads=("r2", "r3"),
        mem=(Mem("r3", 240, 8, W),),
    ),
    Row(
        "s390x_tmhh",
        S390X,
        0x1000,
        "a722c000",
        "tmhh %r2, 49152",
        reads=("r2",),
        imms=(49152,),
    ),
    Row("s390x_nop", S390X, 0x1000, "47000000", "nop"),
    Row("s390x_nopr", S390X, 0x1000, "0700", "nopr"),
    # br %r14 is the return; through any other register an indirect branch.
    Row("s390x_br_return", S390X, 0x1000, "07fe", "br %r14", K.RETURN, reads=("r14",)),
    Row(
        "s390x_br_indirect",
        S390X,
        0x1000,
        "07f2",
        "br %r2",
        K.INDIRECT_JUMP,
        reads=("r2",),
    ),
    Row(
        "s390x_basr_call",
        S390X,
        0x1000,
        "0de3",
        "basr %r14, %r3",
        K.INDIRECT_CALL,
        reads=("r3",),
        writes=("r14",),
    ),
    # A return address saved in register 0 is not returned through, so the
    # transfer is a jump; register 0 still receives the address.
    Row(
        "s390x_basr_jump",
        S390X,
        0x1000,
        "0d03",
        "basr %r0, %r3",
        K.INDIRECT_JUMP,
        reads=("r3",),
        writes=("r0",),
    ),
    # basr with the constant 0 only saves the next address.
    Row("s390x_basr_get_pc", S390X, 0x1000, "0de0", "basr %r14, 0", writes=("r14",)),
    # brasl writes the return address into its link register.
    Row(
        "s390x_brasl",
        S390X,
        0x1000,
        "c0e500000007",
        "brasl %r14, 14",
        K.CALL,
        writes=("r14",),
        imms=(14,),
        target=0x100E,
    ),
    Row(
        "s390x_bras",
        S390X,
        0x1000,
        "a7e50004",
        "bras %r14, 8",
        K.CALL,
        writes=("r14",),
        imms=(8,),
        target=0x1008,
    ),
    # The targets print as offsets from the branch itself.
    Row(
        "s390x_j",
        S390X,
        0x1000,
        "a7f4fffe",
        "j -4",
        K.JUMP,
        imms=(-4,),
        target=0xFFC,
    ),
    Row(
        "s390x_jg",
        S390X,
        0x1000,
        "c0f400000001",
        "jg 2",
        K.JUMP,
        imms=(2,),
        target=0x1002,
    ),
    Row(
        "s390x_je",
        S390X,
        0x1000,
        "a7840006",
        "je 12",
        K.COND_BRANCH,
        imms=(12,),
        target=0x100C,
    ),
)


def check_s390x_row(row: Row, ins: Instruction) -> None:
    """Assert the model fields, plus the omitted CPACF registers."""
    _assert_row(row, ins)
    implicit = {reg.name for reg in (*ins.regs_read, *ins.regs_written) if reg.implicit}
    assert implicit == set(IMPLICIT_REGISTERS.get(row.label, ())), row.label


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r.label)
def test_rows_parse_from_text(row: Row) -> None:
    raw = bytes.fromhex(row.raw_hex)
    ins = parse_instruction(row.text, arch=row.triple, address=row.address, raw_bytes=raw)
    check_s390x_row(row, ins)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize("row", ROWS, ids=lambda r: r.label)
def test_rows_decode_from_bytes(row: Row, source: str) -> None:
    raw = bytes.fromhex(row.raw_hex)
    decoded = decode_function_bytes(
        raw, address=row.address, arch_target=row.triple, source=source
    )
    assert len(decoded) == 1
    ins = decoded[0]
    assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == " ".join(row.text.split())
    check_s390x_row(row, ins)


@pytest.mark.needs_disassembler
def test_s390x_functions_carry_no_block_graph() -> None:
    """The partial s390x table builds no block graph from a real build.

    good_strncpy_dest_size in the call-forms fixture is straight-line code
    (lgr, lghi, stmg, lay, la, two brasl calls, lmg, br); stmg, lay, la, mvi
    and lmg are outside the table, and a graph cut at each of them would
    leave five blocks unreachable.
    """
    from pathlib import Path

    from blint.lib.binary import parse

    fixture = Path(__file__).parent / "data" / "call-forms" / "s390x-plt.so"
    metadata = parse(str(fixture), disassemble=True)
    entry = next(
        value
        for key, value in metadata["disassembled_functions"].items()
        if key.endswith("::good_strncpy_dest_size")
    )
    assert entry["assembly"].split("\n")[-1] == "br %r14"
    assert entry["cfg"]["incomplete_reasons"] == ["cfg_not_modelled"]
    assert entry["cfg"]["blocks"] == []
