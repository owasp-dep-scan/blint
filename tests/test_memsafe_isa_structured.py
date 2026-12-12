"""Structured-builder behaviour tests.

The row-by-row checks against hand-verified expected values, for both
builders, live in ``test_memsafe_isa_expected.py``. This module covers the builder selection (structured by default, text
when the structured API is missing), the ``source`` field, and the rule
that the two builders never mix within one function. They need the
disassembler and carry ``needs_disassembler``; ``appthreat-nyxstone`` is
installed in every CI job, Windows included.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import tests.test_memsafe_isa_rmp as _rmp_module
from blint.lib.memsafe.isa import (
    UNSUPPORTED_INSTRUCTION_REASON,
    decode_binary_function,
    decode_function_bytes,
)

pytestmark = pytest.mark.needs_disassembler


def test_structured_default_source_is_structured(monkeypatch) -> None:
    """The default builder is structured; without the API it is text."""
    decoded = decode_function_bytes(
        bytes.fromhex("55"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu",
    )
    assert decoded[0].source == "structured"

    from blint.lib.disassembler import Nyxstone

    monkeypatch.delattr(Nyxstone, "disassemble_to_structured", raising=False)
    decoded = decode_function_bytes(
        bytes.fromhex("55"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu",
    )
    assert decoded[0].source == "text"
    monkeypatch.undo()
    decoded = decode_function_bytes(
        bytes.fromhex("55"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu",
        source="structured",
    )
    assert decoded[0].source == "structured"


def test_explicit_text_source_stays_text() -> None:
    decoded = decode_function_bytes(
        bytes.fromhex("55"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu",
        source="text",
    )
    assert decoded[0].source == "text"


def test_structured_not_parsed_carries_the_reason() -> None:
    """A builder refusal, not undecodable data, gives a not-parsed record with its detail."""
    decoded = decode_function_bytes(
        bytes.fromhex("d8e86c41"),
        address=0x1000,
        arch_target="armv7-unknown-linux-gnueabihf",
        mode="arm",
        source="structured",
    )
    assert len(decoded) == 1
    assert decoded[0].parsed is False
    assert decoded[0].not_parsed_reason == UNSUPPORTED_INSTRUCTION_REASON
    assert "UNPREDICTABLE" in (decoded[0].not_parsed_detail or "")


def test_structured_and_text_agree_on_a_real_function() -> None:
    """The two builders produce the same record for the same instruction.

    gcc/linux-x86_64-gnu/plain-O2 binary__bin01_libc_call_sizes.so:
    the rip-relative canary-style load. Only ``source`` may differ.
    """
    raw = bytes.fromhex("488b05c52f0000")
    text_records = decode_function_bytes(
        raw,
        address=0x1004,
        arch_target="x86_64-unknown-linux-gnu",
        source="text",
    )
    structured_records = decode_function_bytes(
        raw,
        address=0x1004,
        arch_target="x86_64-unknown-linux-gnu",
        source="structured",
    )
    assert len(text_records) == len(structured_records) == 1
    text = text_records[0]
    structured = structured_records[0]
    assert text.source == "text"
    assert structured.source == "structured"
    for field in (
        "address",
        "size",
        "bytes",
        "mnemonic",
        "operand_text",
        "arch",
        "parsed",
        "kind",
        "regs_read",
        "regs_written",
        "memory",
        "immediates",
        "target",
        "pc_relative_target",
        "conditional",
        "address_operand",
        "extras",
    ):
        assert getattr(text, field) == getattr(structured, field), field


# The decode-level behaviors the text path implements, exercised through
# the structured builder.

def test_structured_lock_prefix_folds_like_the_text_path() -> None:
    """``f0 01 07`` is the lock record then the folded, locked add."""
    insns = decode_function_bytes(
        bytes.fromhex("f00107"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu",
        source="structured",
    )
    assert [(i.mnemonic, i.parsed, i.extras.locked) for i in insns] == [
        ("lock", True, False),
        ("add", True, True),
    ]
    assert insns[1].memory[0].direction == __import__("blint.lib.memsafe.isa.model", fromlist=["MemoryDirection"]).MemoryDirection.READ_WRITE


@pytest.mark.parametrize(
    "case", _rmp_module.AUIPC_CASES, ids=lambda c: c[0]
)
def test_structured_riscv_auipc_pairs(case) -> None:
    """The auipc pairing works on the structured path."""
    _label, raw_hex, address, idx, kind, target, pcrel, mem_addr = case
    insns = decode_function_bytes(
        bytes.fromhex(raw_hex), address=address, arch_target=_rmp_module.RV, source="structured"
    )
    assert [i.parsed for i in insns] == [True, True]
    ins = insns[idx]
    assert ins.kind == kind
    assert ins.conditional is False
    assert ins.target == target
    assert ins.pc_relative_target == pcrel
    if mem_addr is None:
        assert all(m.pc_relative_address is None for m in ins.memory)
    else:
        assert len(ins.memory) == 1
        assert ins.memory[0].pc_relative_address == mem_addr


def test_structured_ppc64_inline_jump_table_keeps_the_code_after_it() -> None:
    """The run handling and the traceback cut work on the structured path."""
    raw = bytes.fromhex(
        "a603297d"  # mtctr 9
        "2004804e"  # bctr
        "0c000000"  # jump table
        "10000000"
        "14000000"
        "01006038"  # li 3, 1
        "2000804e"  # blr
        "00000000"  # traceback table
        "00000001"
        "80000000"
    )
    insns = decode_function_bytes(raw, address=0x2000, arch_target=_rmp_module.PPC, source="structured")
    assert [(i.address, i.size, i.parsed, i.mnemonic) for i in insns] == [
        (0x2000, 4, True, "mtctr"),
        (0x2004, 4, True, "bctr"),
        (0x2008, 12, False, ".bytes"),
        (0x2014, 4, True, "li"),
        (0x2018, 4, True, "blr"),
    ]
    assert insns[2].not_parsed_reason == UNSUPPORTED_INSTRUCTION_REASON


def test_structured_arm32_d_data_spans_are_skipped() -> None:
    """decode_binary_function skips the tbb table's data span."""
    import lief

    so = Path(__file__).parent / "data" / "android" / "liba4a_r2.so"
    if not so.exists():
        pytest.skip("arm32 fixture not present")
    parsed = lief.parse(str(so))
    # thumb_table_jump holds the tbb byte table at 0x1480 (16 bytes of
    # data the mapping symbols name $d).
    insns = decode_binary_function(parsed, address=0x1460, size=0x40, arch_target="armv7-linux-gnueabihf")
    assert insns, "the structured decode produced no records"
    assert all(
        not (ins.address < 0x1490 and ins.address + ins.size > 0x1480)
        for ins in insns
    )
    assert all(ins.source == "structured" for ins in insns)


# One test per fact the builders layer from the tables and the printed
# operands, decoded from recorded corpus bytes on the structured path.


def test_structured_sign_extending_load_marks_the_access_signed() -> None:
    ins = decode_function_bytes(
        bytes.fromhex("0fbe07"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu",
        source="structured",
    )[0]
    assert ins.memory[0].signed is True
    assert ins.memory[0].width == 1


def test_structured_mips_lwl_merges_up_to_the_earlier_end() -> None:
    ins = decode_function_bytes(
        bytes.fromhex("03008288"),
        address=0x1000,
        arch_target=_rmp_module.MIPS64EL,
        source="structured",
    )[0]
    assert (ins.mnemonic, ins.operand_text) == ("lwl", "$2, 3($4)")
    mem = ins.memory[0]
    assert mem.width == 4
    assert mem.partial_word == "to-ea"


def test_structured_x86_prefetch_is_a_prefetch_access() -> None:
    from blint.lib.memsafe.isa.model import MemoryDirection

    ins = decode_function_bytes(
        bytes.fromhex("0f180f"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu",
        source="structured",
    )[0]
    assert ins.memory[0].direction == MemoryDirection.PREFETCH
    assert ins.memory[0].width == 1


@pytest.mark.parametrize("source", ("text", "structured"))
def test_aarch64_prefetch_is_a_widthless_prefetch(source: str) -> None:
    from blint.lib.memsafe.isa.model import MemoryDirection

    ins = decode_function_bytes(
        bytes.fromhex("000480f9"),
        address=0x1000,
        arch_target="aarch64-linux-gnu",
        source=source,
    )[0]
    assert (ins.mnemonic, ins.operand_text) == ("prfm", "pldl1keep, [x0, #8]")
    assert ins.parsed is True
    assert ins.memory[0].direction == MemoryDirection.PREFETCH
    assert ins.memory[0].width is None
    assert ins.memory[0].displacement == 8


def test_structured_arm32_prefetch_names_no_width() -> None:
    from blint.lib.memsafe.isa.model import MemoryDirection

    ins = decode_function_bytes(
        bytes.fromhex("40f0d0f5"),
        address=0x1000,
        arch_target="armv7-linux-gnueabihf",
        mode="arm",
        source="structured",
    )[0]
    assert ins.parsed is True, ins.not_parsed_detail
    assert (ins.mnemonic, ins.operand_text) == ("pld", "[r0, #64]")
    assert len(ins.memory) == 1
    access = ins.memory[0]
    assert access.direction == MemoryDirection.PREFETCH
    assert access.base is not None and access.base.family == "r0"
    assert access.index is None
    assert access.width is None
    assert access.displacement == 64
    assert access.writeback.name == "NONE"
    assert [r.family for r in ins.regs_read] == ["r0"]
    assert not ins.regs_written


def test_structured_mips_prefetch_carries_the_hint() -> None:
    from blint.lib.memsafe.isa.model import MemoryDirection

    ins = decode_function_bytes(
        bytes.fromhex("080085cc"),
        address=0x1000,
        arch_target=_rmp_module.MIPS64EL,
        source="structured",
    )[0]
    assert (ins.mnemonic, ins.operand_text) == ("pref", "5, 8($4)")
    assert ins.memory[0].direction == MemoryDirection.PREFETCH
    assert ins.memory[0].width is None
    assert ins.memory[0].base.name == "$4"
    assert ins.memory[0].displacement == 8
    assert [reg.name for reg in ins.regs_read] == ["$4"]
    assert [im.value for im in ins.immediates] == [5]


def test_structured_riscv_prefetch_carries_the_offset() -> None:
    from blint.lib.memsafe.isa.model import MemoryDirection

    ins = decode_function_bytes(
        bytes.fromhex("13601502"),
        address=0x1000,
        arch_target=_rmp_module.RV,
        source="structured",
    )[0]
    assert ins.memory[0].direction == MemoryDirection.PREFETCH
    assert ins.memory[0].displacement == 32


def test_structured_rep_movsb_counts_with_rcx() -> None:
    ins = decode_function_bytes(
        bytes.fromhex("f3a4"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu",
        source="structured",
    )[0]
    assert len(ins.memory) == 2
    for mem in ins.memory:
        assert mem.count_register is not None
        assert mem.count_register.family == "rcx"


def test_structured_register_offset_post_index_names_the_offset_register() -> None:
    ins = decode_function_bytes(
        bytes.fromhex("00ece24d"),
        address=0x1000,
        arch_target="aarch64-linux-gnu",
        source="structured",
    )[0]
    mem = ins.memory[0]
    assert mem.writeback.name == "POST"
    assert mem.offset_register is not None
    assert mem.offset_register.family == "x2"
    assert mem.index is None


def test_structured_arm_pc_read_carries_the_pc_value() -> None:
    ins = decode_function_bytes(
        bytes.fromhex("00008fe0"),
        address=0x1000,
        arch_target="armv7-linux-gnueabihf",
        mode="arm",
        source="structured",
    )[0]
    assert ins.extras.pc_value == 0x1008
    assert any(reg.family == "pc" for reg in ins.regs_read)


def test_structured_it_block_carries_the_mask() -> None:
    ins = decode_function_bytes(
        bytes.fromhex("08bf"),
        address=0x1000,
        arch_target="armv7-linux-gnueabihf",
        mode="thumb",
        source="structured",
    )[0]
    assert (ins.mnemonic, ins.operand_text) == ("it", "eq")
    assert ins.extras.it_mask == "t"
    assert ins.extras.isa_mode == "thumb"


@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize(
    ("raw_hex", "operands", "writeback", "offset", "disp"),
    [
        ("202ca0d9", "x0, [x1, #32]!", "PRE", 32, 32),
        ("41f43fd9", "x1, [x2], #-16", "POST", -16, 0),
    ],
)
def test_mte_tag_store_writeback(source, raw_hex, operands, writeback, offset, disp) -> None:
    ins = decode_function_bytes(
        bytes.fromhex(raw_hex),
        address=0x1000,
        arch_target="aarch64-linux-gnu",
        source=source,
    )[0]
    mem = ins.memory[0]
    assert ins.operand_text == operands
    assert mem.tag_only is True
    assert mem.width == (32 if ins.mnemonic == "st2g" else 16)
    assert mem.writeback.name == writeback
    assert mem.writeback_offset == offset
    assert mem.displacement == disp


@pytest.mark.parametrize(
    "arch_target, raw_hex, width, offset",
    [
        ("x86_64-unknown-linux-gnu", "0fa0", 8, -8),  # push fs
        ("x86_64-unknown-linux-gnu", "0fa8", 8, -8),  # push gs
        ("x86_64-unknown-linux-gnu", "0fa1", 8, 8),  # pop fs
        ("x86_64-unknown-linux-gnu", "660fa0", 2, -2),  # push fs with the operand-size prefix
        ("i386-unknown-linux-gnu", "0fa0", 4, -4),
        ("i386-unknown-linux-gnu", "0fa9", 4, 4),  # pop gs
        ("i386-unknown-linux-gnu", "660fa8", 2, -2),
    ],
)
def test_structured_segment_push_and_pop_move_by_the_operand_size(arch_target, raw_hex, width, offset) -> None:
    # Without a prefix the segment push and pop move the stack pointer
    # by the stack width; the 0x66 prefix makes it a 16-bit operation,
    # which moves it by 2. The assembler writes "push fs" with the
    # prefix, so a 2-byte step from assembled text is the right answer.
    ins = decode_function_bytes(
        bytes.fromhex(raw_hex), address=0x1000, arch_target=arch_target, source="structured"
    )[0]
    assert [(m.width, m.writeback_offset) for m in ins.memory] == [(width, offset)]
