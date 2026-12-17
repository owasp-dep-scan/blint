"""Hand-checked expected values, run through both operand-model builders.

Every byte-carrying row of the operand-model test modules (the recorded
corpus rows of ``test_memsafe_isa.py``, the x86, ARM and
RISC-V/MIPS/PowerPC tables, and the per-instruction-set tables in the
``test_memsafe_isa_expected_*`` modules) carries expected register,
memory, immediate and control-flow fields checked against the
instruction set manuals. Each row is decoded from its bytes by the text
builder and by the structured builder, and each record is compared with
the row's own fields. Neither builder's output is the reference.

Two tables record how a builder may differ from a row:

* ``SOURCE_DIFFERENCES`` maps ``(row id, source)`` to the fields that
  differ and the reason, for a form where the builder cannot or must not
  produce the row's value (the value given is the correct one).
* ``EXPECTED_REFUSALS`` maps a row id to the detail of the not-parsed
  record the structured builder returns on purpose, with the reason; the
  text builder must still parse the row correctly.
"""

from __future__ import annotations

import dataclasses

import pytest

import tests.test_memsafe_isa as _corpus
import tests.test_memsafe_isa_arm as _arm
import tests.test_memsafe_isa_expected_aarch64 as _x_aarch64
import tests.test_memsafe_isa_expected_arm32 as _x_arm32
import tests.test_memsafe_isa_expected_crypto as _x_crypto
import tests.test_memsafe_isa_expected_crypto_x86 as _x_crypto_x86
import tests.test_memsafe_isa_expected_mips as _x_mips
import tests.test_memsafe_isa_expected_ppc64 as _x_ppc64
import tests.test_memsafe_isa_expected_riscv as _x_riscv
import tests.test_memsafe_isa_expected_x86 as _x_x86
import tests.test_memsafe_isa_rmp as _rmp
import tests.test_memsafe_isa_x86 as _x86
from blint.lib.memsafe.isa import decode_function_bytes

pytestmark = pytest.mark.needs_disassembler

SOURCES = ("text", "structured")

# (row id, source) -> (fields of the row that differ, reason).
SOURCE_DIFFERENCES: dict[tuple[str, str], tuple[dict, str]] = {
    **_x_x86.DIFFERENCES,
}

# row id -> (detail substring of the structured refusal, reason). The
# rows are the forms the fork reports incompletely or wrongly; the
# structured builder leaves them not parsed instead of working around
# the fork.
_UNDECOMPOSED = "memory access not decomposed"
EXPECTED_REFUSALS: dict[str, tuple[str, str]] = {}
EXPECTED_REFUSALS.update(_x_x86.REFUSALS)
EXPECTED_REFUSALS.update(_x_aarch64.REFUSALS)
EXPECTED_REFUSALS.update(_x_ppc64.REFUSALS)
EXPECTED_REFUSALS.update(_x_arm32.REFUSALS)
EXPECTED_REFUSALS.update(_x_crypto.REFUSALS)
EXPECTED_REFUSALS.update(_x_crypto_x86.REFUSALS)
SOURCE_DIFFERENCES.update(_x_aarch64.SOURCE_DIFFERENCES)
SOURCE_DIFFERENCES.update(_x_arm32.SOURCE_DIFFERENCES)
SOURCE_DIFFERENCES.update(_x_crypto.SOURCE_DIFFERENCES)
SOURCE_DIFFERENCES.update(_x_crypto_x86.DIFFERENCES)


def _x86_triple(arch: str) -> str:
    return "x86_64-unknown-linux-gnu" if arch == _x86.X64 else "i686-unknown-linux-gnu"


def _collect() -> list[tuple]:
    """(id, row, check, triple, mode, address, raw_hex, printed text)."""
    cases: list[tuple] = []

    def add(prefix, rows, check, triple, mode, address, text):
        for row in rows:
            raw = getattr(row, "raw_hex", None)
            if not raw:
                continue
            cases.append(
                (
                    f"{prefix(row)}{row.label}",
                    row,
                    check,
                    triple(row),
                    mode(row),
                    address(row),
                    raw,
                    text(row),
                )
            )

    add(
        lambda r: "",
        _corpus.ALL_CORPUS_ROWS,
        _corpus.check_corpus_row,
        lambda r: r.triple,
        lambda r: r.mode,
        lambda r: r.address,
        lambda r: r.nyxstone,
    )
    for rows in (_x86.ROWS, _x_x86.ROWS, _x_crypto_x86.ROWS):
        add(
            lambda r: "x86_",
            rows,
            _x86.check_x86_row,
            lambda r: _x86_triple(r.arch),
            lambda r: None,
            lambda r: _x86.ADDR,
            lambda r: r.text,
        )
    for rows in (_arm.ALL_ROWS, _x_aarch64.ROWS, _x_arm32.ROWS):
        add(
            lambda r: f"{r.arch}_",
            rows,
            _arm.check_arm_row,
            lambda r: _arm._TRIPLES[r.arch],
            lambda r: r.mode,
            lambda r: _arm.ADDR,
            lambda r: r.text,
        )
    add(
        lambda r: f"{r.arch}_",
        [r for r in _x_crypto.ROWS if isinstance(r, _arm.Row)],
        _arm.check_arm_row,
        lambda r: _arm._TRIPLES[r.arch],
        lambda r: r.mode,
        lambda r: _arm.ADDR,
        lambda r: r.text,
    )
    for rows in (_rmp.ROWS, _x_mips.ROWS, _x_riscv.ROWS):
        add(
            lambda r: "",
            rows,
            lambda row, ins: _rmp._assert_row(row, ins),
            lambda r: r.triple,
            lambda r: None,
            lambda r: r.address,
            lambda r: r.text,
        )
    add(
        lambda r: "",
        [r for r in _x_crypto.ROWS if isinstance(r, _rmp.Row)],
        lambda row, ins: _rmp._assert_row(row, ins),
        lambda r: r.triple,
        lambda r: None,
        lambda r: r.address,
        lambda r: r.text,
    )
    add(
        lambda r: "",
        _x_ppc64.ROWS,
        _x_ppc64.check_ppc_row,
        lambda r: r.triple,
        lambda r: None,
        lambda r: r.address,
        lambda r: r.text,
    )
    return cases


CASES = _collect()


def _row_id(case: tuple) -> str:
    return case[0]


def test_row_ids_are_unique() -> None:
    ids = [case[0] for case in CASES]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize("case", CASES, ids=_row_id)
def test_builder_matches_the_hand_checked_row(case: tuple, source: str) -> None:
    row_id, row, check, triple, mode, address, raw_hex, printed = case
    decoded = decode_function_bytes(
        bytes.fromhex(raw_hex),
        address=address,
        arch_target=triple,
        mode=mode,
        source=source,
    )
    assert len(decoded) == 1, f"{row_id}: {len(decoded)} records"
    ins = decoded[0]
    assert ins.source == source
    if source == "structured" and row_id in EXPECTED_REFUSALS:
        detail, _reason = EXPECTED_REFUSALS[row_id]
        assert ins.parsed is False, f"{row_id}: the refusal is documented but the row parsed"
        assert detail in (ins.not_parsed_detail or ""), ins.not_parsed_detail
        return
    if "\n" not in printed:
        assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == " ".join(
            printed.split()
        ), row_id
    override = SOURCE_DIFFERENCES.get((row_id, source))
    if override is not None:
        row = dataclasses.replace(row, **override[0])
    check(row, ins)


@pytest.mark.parametrize("case", [c for c in CASES if c[0] in EXPECTED_REFUSALS], ids=_row_id)
def test_refused_rows_still_parse_on_the_text_path(case: tuple) -> None:
    row_id, row, check, triple, mode, address, raw_hex, _printed = case
    ins = decode_function_bytes(
        bytes.fromhex(raw_hex), address=address, arch_target=triple, mode=mode, source="text"
    )[0]
    check(row, ins)
