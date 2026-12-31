"""The unresolved indirect jumps a block graph lists, and the bases it can follow.

Records are built by hand where only the reason rules matter. The byte
tests decode x86-64 and AArch64 code whose instruction text is in the
comment beside each part.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.cfg import build_function_cfg, not_modelled_cfg
from blint.lib.memsafe.isa.model import Immediate, InstructionKind
from blint.lib.memsafe.isa.structured import decode_function_bytes
from tests.test_cfg_blocks import (
    _FakeMemory,
    _mem,
    _record,
    _switch_records_x86,
    _switch_table_x86,
)

needs_disassembler = pytest.mark.needs_disassembler

_JUMP = InstructionKind.INDIRECT_JUMP


def _listed(records, memory=None, start: int = 0x1000) -> list[dict]:
    return build_function_cfg(records, start, memory=memory)["unresolved_indirect_jumps"]


def _jmp(address: int = 0x1000, register: str | None = "rax", **kwargs):
    reads = (register,) if register else ()
    return _record(address, 4, _JUMP, mnemonic="jmp", regs_read=reads, **kwargs)


class TestSlotAndComputedJumps:
    def test_jump_through_a_constant_slot(self):
        records = [_jmp(register=None, memory=(_mem(pc_relative_address=0x4000, width=8),))]
        cfg = build_function_cfg(records, 0x1000, memory=_FakeMemory({}))
        assert cfg["unresolved_indirect_jumps"] == [
            {"at": "0x1000", "kind": "tail_call_slot", "reason": "slot_target", "slot": "0x4000"}
        ]
        assert cfg["jump_table_unresolved_count"] == 0
        assert cfg["complete"] is True

    def test_register_loaded_from_a_constant_slot(self):
        records = [
            _record(0x1000, mnemonic="mov", regs_written=("rax",),
                    memory=(_mem(pc_relative_address=0x4000, width=8),)),
            _jmp(0x1004),
        ]
        assert _listed(records)[0]["kind"] == "tail_call_slot"
        assert _listed(records)[0]["slot"] == "0x4000"

    def test_arithmetic_on_a_slot_is_not_a_slot_jump(self):
        records = [
            _record(0x1000, mnemonic="add", regs_read=("rax",), regs_written=("rax",),
                    memory=(_mem(pc_relative_address=0x4000, width=8),)),
            _jmp(0x1004),
        ]
        assert _listed(records) == [
            {"at": "0x1004", "kind": "computed", "reason": "value_unknown"}
        ]

    def test_slot_of_an_unknown_object_is_computed(self):
        records = [_jmp(register="rax", memory=(_mem(base="rax", displacement=8, width=8),))]
        assert _listed(records) == [
            {"at": "0x1000", "kind": "computed", "reason": "value_unknown"}
        ]

    def test_register_from_a_call_is_unknown(self):
        records = [_record(0x1000, 4, InstructionKind.CALL, target=0x9000), _jmp(0x1004)]
        assert _listed(records)[0]["reason"] == "value_unknown"

    def test_register_holding_a_constant(self):
        records = [
            _record(0x1000, mnemonic="lea", regs_written=("rax",),
                    address_operand=_mem(pc_relative_address=0x8000, width=None)),
            _jmp(0x1004),
        ]
        assert _listed(records) == [
            {"at": "0x1004", "kind": "computed",
             "reason": "target_constant"}
        ]


class TestTableReasons:
    def _one(self, records, memory) -> dict:
        (entry,) = _listed(records, memory)
        return entry

    def test_resolved_table_lists_nothing(self):
        assert _listed(_switch_records_x86(), _FakeMemory(_switch_table_x86())) == []

    def test_unbounded_index(self):
        records = _switch_records_x86()[2:]
        assert self._one(records, _FakeMemory(_switch_table_x86())) == {
            "at": "0x1016",
            "kind": "table_dispatch",
            "reason": "index_not_bounded",
            "table": "0x558",
            "entry_width": 4,
        }

    def test_no_memory_view(self):
        assert self._one(_switch_records_x86(), None) == {
            "at": "0x1016",
            "kind": "table_dispatch",
            "reason": "no_memory_view",
            "table": "0x558",
            "entry_width": 4,
            "bound": 7,
        }

    def test_writable_table(self):
        memory = _FakeMemory(_switch_table_x86(), writable={0x558})
        assert self._one(_switch_records_x86(), memory)["reason"] == "table_writable"

    def test_unreadable_table(self):
        assert self._one(_switch_records_x86(), _FakeMemory({}))["reason"] == "table_unreadable"

    @pytest.mark.parametrize(
        "target,reason",
        [(0x9000, "target_outside_function"), (0x1017, "target_not_instruction_start"),
         (0x1005, "target_reenters_check")],
    )
    def test_bad_entry(self, target, reason):
        memory = _FakeMemory({0x558: struct.pack("<7i", *[target - 0x558] * 7)})
        entry = self._one(_switch_records_x86(), memory)
        assert (entry["kind"], entry["reason"], entry["bound"]) == ("table_dispatch", reason, 7)

    @pytest.mark.parametrize(
        "limit,reason", [(0, "too_few_entries"), (4096, "too_many_entries")]
    )
    def test_table_size(self, limit, reason):
        records = _switch_records_x86()
        records[0] = _record(0x1000, 3, mnemonic="cmp", regs_read=("rdi",),
                             immediates=(Immediate(value=limit),))
        entry = self._one(records, _FakeMemory(_switch_table_x86()))
        assert (entry["reason"], entry["bound"]) == (reason, limit + 1)

    def test_table_address_not_constant(self):
        records = [
            _jmp(register=None, memory=(_mem(base="rbx", index="rcx", scale=8, width=8),)),
        ]
        assert self._one(records, _FakeMemory({})) == {
            "at": "0x1000", "kind": "table_dispatch", "reason": "table_not_constant"
        }

    def test_entry_width_the_module_does_not_read(self):
        records = [_jmp(register=None, memory=(_mem(index="rcx", scale=4, width=4),))]
        assert self._one(records, _FakeMemory({}))["reason"] == "table_form_not_read"

    def test_architecture_without_table_reader(self):
        records = [
            _record(0x1000, mnemonic="ld", regs_read=("t0", "t1"), regs_written=("t2",),
                    memory=(_mem(base="t0", index="t1", scale=8, width=8),), arch="riscv64"),
            _record(0x1004, 4, _JUMP, mnemonic="jr", regs_read=("t2",), arch="riscv64"),
        ]
        assert self._one(records, _FakeMemory({}))["reason"] == "architecture_not_read"


class TestListShape:
    def test_sorted_and_cut_at_the_limit(self):
        records = [
            _record(0x1000 + 4 * n, 4, _JUMP, mnemonic="br", conditional=True,
                    regs_read=("x0",), arch="aarch64")
            for n in range(300)
        ]
        cfg = build_function_cfg(records, 0x1000)
        listed = cfg["unresolved_indirect_jumps"]
        assert [entry["at"] for entry in listed[:2]] == ["0x1000", "0x1004"]
        assert len(listed) == 256
        assert cfg["unresolved_indirect_jumps_truncated"] == 44

    def test_no_count_when_not_cut(self):
        cfg = build_function_cfg([_jmp()], 0x1000)
        assert "unresolved_indirect_jumps_truncated" not in cfg

    def test_not_modelled_record_has_the_empty_list(self):
        assert not_modelled_cfg()["unresolved_indirect_jumps"] == []


def _x86_loop_switch(
    *, base: str = "r15", case: bytes = b"", skip_load: bool = False, before_loop: bytes = b""
) -> tuple[list, _FakeMemory]:
    """A switch inside a loop, the table base loaded ahead of the loop.

    ``push r15; lea base, [rip+0x2000]; loop: call out; lea ecx, [rax-1];
    cmp ecx, 1; ja done; movsxd rax, [base+rcx*4]; add rax, base;
    jmp rax; <case> jmp loop; jmp loop; done: pop r15; ret``.
    ``skip_load`` puts ``test edi, edi; je loop`` ahead of the ``lea``, and
    ``before_loop`` runs between the ``lea`` and the loop.
    """
    lea, load, add = {
        "r15": ("4c8d3d", "4963048f", "4c01f8"),
        "rsi": ("488d35", "4863048e", "4801f0"),
    }[base]
    head = bytes.fromhex("4157")
    if skip_load:
        head += bytes.fromhex("85ff" "7407")  # test edi, edi; je over the lea
    lea_at = 0x1000 + len(head)
    loop = lea_at + 7 + len(before_loop)
    table = lea_at + 7 + 0x2000
    body = bytes.fromhex(lea) + struct.pack("<i", 0x2000) + before_loop
    body += b"\xe8" + struct.pack("<i", 0x5000 - (loop + 5))
    body += bytes.fromhex("8d48ff" "83f901")
    case0 = loop + 5 + 6 + 2 + len(bytes.fromhex(load + add)) + 2
    case1 = case0 + len(case) + 2
    done = case1 + 2
    body += bytes([0x77, done - (loop + 13)]) + bytes.fromhex(load + add + "ffe0")
    body += case + bytes([0xEB, (loop - (case1)) & 0xFF])
    body += bytes([0xEB, (loop - done) & 0xFF]) + bytes.fromhex("415fc3")
    records = decode_function_bytes(
        head + body, address=0x1000, arch_target="x86_64-unknown-linux-gnu"
    )
    memory = _FakeMemory({table: struct.pack("<2i", case0 - table, case1 - table)})
    return records, memory


@needs_disassembler
class TestBaseLoadedAheadOfTheChain:
    def test_base_in_a_preserved_register_survives_the_call(self):
        records, memory = _x86_loop_switch()
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x101d", "address": "0x3009", "entries": 2, "width": 4}
        ]
        assert cfg["unresolved_indirect_jumps"] == []
        assert cfg["complete"] is True

    def _assert_base_unknown(self, **variant):
        records, memory = _x86_loop_switch(**variant)
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == []
        assert [entry["reason"] for entry in cfg["unresolved_indirect_jumps"]] == [
            "table_not_constant"
        ]
        assert cfg["jump_table_unresolved_count"] == 1

    def test_caller_saved_base_across_the_call(self):
        self._assert_base_unknown(base="rsi")

    def test_preserved_base_overwritten_on_one_path_to_the_loop(self):
        # test edi, edi; je +3; mov r15, rdi
        self._assert_base_unknown(before_loop=bytes.fromhex("85ff" "7403" "4989ff"))

    def test_preserved_base_overwritten_on_the_way_round_the_loop(self):
        self._assert_base_unknown(case=bytes.fromhex("4989ff"))  # mov r15, rdi

    def test_path_that_skips_the_load(self):
        self._assert_base_unknown(skip_load=True)


def _a64_clamped_switch(csel: str) -> tuple[list, _FakeMemory]:
    """``cmp x16, #2; csel; adr x17, table; ldrsw; adr x17, .; add; br x16; ret x3``."""
    code = bytes.fromhex(
        "1f0a00f1" + csel + "11010010" "307ab0b8" "11000010" "3002108b" "00021fd6"
        + "c0035fd6" * 3
    )
    records = decode_function_bytes(code, address=0x1000, arch_target="aarch64-linux-gnu")
    table = struct.pack("<3i", *(target - 0x1010 for target in (0x101C, 0x1020, 0x1024)))
    return records, _FakeMemory({0x1028: table})


@needs_disassembler
class TestSelectClamp:
    @pytest.mark.parametrize(
        "csel,entries",
        [("10929f9a", 3), ("10329f9a", 2)],  # csel x16, x16, xzr, ls / lo
    )
    def test_clamped_index_is_bounded(self, csel, entries):
        records, memory = _a64_clamped_switch(csel)
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert [table["entries"] for table in cfg["jump_tables"]] == [entries]
        assert cfg["unresolved_indirect_jumps"] == []

    @pytest.mark.parametrize(
        "csel",
        [
            "f093909a",  # csel x16, xzr, x16, ls keeps the out-of-range value
            "1092819a",  # csel x16, x16, x1, ls
            "10829f9a",  # csel x16, x16, xzr, hi
        ],
    )
    def test_other_selects_bound_nothing(self, csel):
        records, memory = _a64_clamped_switch(csel)
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == []
        assert [entry["reason"] for entry in cfg["unresolved_indirect_jumps"]] == [
            "index_not_bounded"
        ]


_I386 = "i386-unknown-linux-gnu"
_TABLE = 0x3000


def _i386_records(code: str) -> list:
    return decode_function_bytes(bytes.fromhex(code), address=0x1000, arch_target=_I386)


def _words(*values: int) -> _FakeMemory:
    return _FakeMemory({_TABLE: struct.pack(f"<{len(values)}I", *values)})


@needs_disassembler
class TestEntryAddedToARegister:
    """``add reg, [table+index*4]`` adds to ``reg``; it does not load the entry."""

    def test_unknown_base_draws_no_edge_from_the_raw_entries(self):
        # mov esi, [esp+4]; cmp eax, 1; ja done; add esi, [eax*4+0x3000];
        # jmp esi; ret; ret; done: ret. The words are the addresses of
        # the two cases, which are not where the jump goes.
        records = _i386_records(
            "8b742404" "83f801" "770b" "03348500300000" "ffe6" "c3c3c3"
        )
        cfg = build_function_cfg(records, 0x1000, memory=_words(0x1012, 0x1013))
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1
        assert cfg["unresolved_indirect_jumps"] == [
            {"at": "0x1010", "kind": "table_dispatch", "reason": "target_base_not_constant"}
        ]

    def test_position_independent_base(self):
        # call next; next: pop esi; cmp eax, 1; ja done; add esi,
        # [eax*4+0x3000]; jmp esi; ret; ret; done: ret.
        records = _i386_records(
            "e800000000" "5e" "83f801" "770b" "03348500300000" "ffe6" "c3c3c3"
        )
        memory = _words(0x1014 - 0x1005, 0x1015 - 0x1005)
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1012", "address": "0x3000", "entries": 2, "width": 4}
        ]
        cases = [cfg["blocks"][e["dst"]]["start"] for e in cfg["edges"] if e["kind"] == "jump_table"]
        assert cases == ["0x1014", "0x1015"]

    @pytest.mark.parametrize(
        "last_case,resolved",
        [
            ("c3", True),  # ret
            ("ebef", False),  # jmp back to the compare with the sum in esi
        ],
    )
    def test_base_loaded_ahead_of_a_chain_that_overwrites_it(self, last_case, resolved):
        # call next; pop esi; jmp check; check: cmp eax, 1; ja done;
        # add esi, [eax*4+0x3000]; jmp esi; ret; <last case>; done: ret.
        done = 0x1016 + len(last_case) // 2
        records = _i386_records(
            "e800000000" "5e" "eb00" "83f801"
            + f"77{done - 0x100d:02x}"
            + "03348500300000" "ffe6" "c3" + last_case + "c3"
        )
        memory = _words(0x1016 - 0x1005, 0x1017 - 0x1005)
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert [t["entries"] for t in cfg["jump_tables"]] == ([2] if resolved else [])
        assert [e["reason"] for e in cfg["unresolved_indirect_jumps"]] == (
            [] if resolved else ["target_base_not_constant"]
        )

    def test_add_from_a_bounded_slot_is_not_a_copy_of_it(self):
        # cmp dword [ebp-4], 1; ja done; add eax, [ebp-4];
        # jmp [eax*4+0x3000]; ret; ret; done: ret.
        records = _i386_records("837dfc01" "770c" "0345fc" "ff248500300000" "c3c3c3")
        cfg = build_function_cfg(records, 0x1000, memory=_words(0x1010, 0x1011))
        assert cfg["jump_tables"] == []
        assert [e["reason"] for e in cfg["unresolved_indirect_jumps"]] == ["index_not_bounded"]


def _x86_absolute_switch(
    before: str, after: str = "", *, jump: str = "ff24c500300000", flags: str = ""
) -> tuple[list, _FakeMemory]:
    """``before; flags; ja done; after; jmp [8*rax+0x3000]; ret; ret; ret; done: ret``.

    The table has an entry for each of the three ``ret`` cases and nothing
    behind them, so any other number of cases reads no table.
    """
    tail = bytes.fromhex(after + jump)
    head = bytes.fromhex(before + flags) + bytes([0x77, len(tail) + 3])
    cases = 0x1000 + len(head) + len(tail)
    records = decode_function_bytes(
        head + tail + b"\xc3" * 4, address=0x1000, arch_target="x86_64-unknown-linux-gnu"
    )
    return records, _FakeMemory({_TABLE: struct.pack("<3Q", cases, cases + 1, cases + 2)})


_CMP_AL, _CMP_AH, _CMP_AX = "3c02", "80fc02", "6683f802"  # cmp al/ah/ax, 2
_ZEXT_AL, _ZEXT_AH, _ZEXT_AX = "0fb6c0", "0fb6c4", "0fb7c0"  # movzx eax, al/ah/ax


def _assert_three_cases(records, memory, table: str = "0x3000") -> None:
    cfg = build_function_cfg(records, 0x1000, memory=memory)
    assert [(t["address"], t["entries"]) for t in cfg["jump_tables"]] == [(table, 3)]
    assert len([edge for edge in cfg["edges"] if edge["kind"] == "jump_table"]) == 3
    assert cfg["unresolved_indirect_jumps"] == []


def _assert_unresolved(records, memory, reason: str = "index_not_bounded") -> None:
    cfg = build_function_cfg(records, 0x1000, memory=memory)
    assert cfg["jump_tables"] == []
    assert not [edge for edge in cfg["edges"] if edge["kind"] == "jump_table"]
    assert [entry["reason"] for entry in cfg["unresolved_indirect_jumps"]] == [reason]
    assert cfg["complete"] is False


@needs_disassembler
class TestNarrowBounds:
    """A bound on an 8- or 16-bit register and the zero extension that follows it."""

    @pytest.mark.parametrize(
        "variant",
        [
            {"before": _CMP_AL, "after": _ZEXT_AL},
            {"before": _CMP_AX, "after": _ZEXT_AX},
            # The flags survive the extension, which comes before the branch.
            {"before": _CMP_AL, "flags": _ZEXT_AL},
            # movzx ecx, al; jmp [8*rcx+0x3000]
            {"before": _CMP_AL, "after": "0fb6c8", "jump": "ff24cd00300000"},
            # movzx ecx, al; mov eax, ecx
            {"before": _CMP_AL, "after": "0fb6c8" "89c8"},
            # A value of at most 2 in ax has the same value in al.
            {"before": _CMP_AX, "after": _ZEXT_AL},
            # movzx eax, byte [rdi]; cmp al, 2: the upper bits are zero already.
            {"before": "0fb607" + _CMP_AL},
            # cmp byte [rdi], 2; ja; movzx eax, byte [rdi]
            {"before": "803f02", "after": "0fb607"},
            # and al, 2; movzx eax, al
            {"before": "2402" + _ZEXT_AL},
            # movzx eax, al; mov rax, [8*rax+0x3000]; jmp rax
            {"before": _CMP_AL, "after": _ZEXT_AL, "jump": "488b04c500300000" "ffe0"},
        ],
    )
    def test_bound_carries_through_a_zero_extension(self, variant):
        _assert_three_cases(*_x86_absolute_switch(**variant))

    @pytest.mark.parametrize(
        "variant",
        [
            {"before": _CMP_AL},  # rax keeps unknown bits above al
            {"before": _CMP_AL, "after": _ZEXT_AH},
            {"before": _CMP_AH, "after": _ZEXT_AL},
            {"before": "80e402" + _ZEXT_AL},  # and ah, 2
            {"before": _CMP_AL, "after": "88c8" + _ZEXT_AL},  # mov al, cl
            {"before": _CMP_AX, "after": "88cc" + _ZEXT_AX},  # mov ah, cl
            {"before": _CMP_AL, "after": "89c8" + _ZEXT_AL},  # mov eax, ecx
            {"before": _CMP_AL, "after": _ZEXT_AL + "89c8"},
            {"before": _CMP_AL, "after": "0fb6c3"},  # movzx eax, bl
            {"before": _CMP_AL, "after": "0fbec0"},  # movsx eax, al
            {"before": _CMP_AL, "after": _ZEXT_AX},  # the bound is too narrow
            {"before": _CMP_AL, "after": "660fb6c0"},  # movzx ax, al
            {"before": "663d2b01", "after": _ZEXT_AL},  # cmp ax, 299 allows any al
            {"before": _CMP_AL, "after": "0fb607"},  # movzx eax, byte [rdi]
            # cmp byte [rdi], 2; ja; mov [rsi], cl; movzx eax, byte [rdi]
            {"before": "803f02", "after": "880e" "0fb607"},
            {"before": "803f02", "after": "0fbe07"},  # movsx eax, byte [rdi]
            # mov [rsp-8], ah; cmp byte [rsp-8], 2; ja; movzx eax, al
            {"before": "886424f8" "807c24f802", "after": _ZEXT_AL},
            # movbe [rsp-8], ax; cmp word [rsp-8], 2; ja; movzx eax, ax
            {"before": "660f38f14424f8" "66837c24f802", "after": _ZEXT_AX},
            {"before": "", "after": "0fb607"},  # an opcode fetch with no compare
        ],
    )
    def test_look_alikes_bound_nothing(self, variant):
        _assert_unresolved(*_x86_absolute_switch(**variant))

    def test_shift_of_a_byte_register_scales_no_whole_register(self):
        # lea rdx, [rip+0x1ff9]; cmp al, 2; ja; shl al, 3; mov rax, [rdx+rax]; jmp rax
        records, memory = _x86_absolute_switch(
            "488d15f91f0000" + _CMP_AL, "c0e003", jump="488b0402" "ffe0"
        )
        _assert_unresolved(records, memory, "table_form_not_read")

    def test_path_that_skips_the_compare(self):
        # test edi, edi; je extend; cmp al, 2; ja done; extend: movzx eax, al
        _assert_unresolved(*_x86_absolute_switch("85ff" "7404" + _CMP_AL, _ZEXT_AL))


@needs_disassembler
class TestAbsoluteTables:
    """``jmp [8*index + table]`` with the address of the table in the displacement."""

    _CMP_EAX = "83f802"

    @pytest.mark.parametrize("prefix", ["", "3e", "2e"])  # none, ds or notrack, cs
    def test_segments_without_a_base(self, prefix):
        records, memory = _x86_absolute_switch(
            self._CMP_EAX, "89c0", jump=prefix + "ff24c500300000"
        )
        _assert_three_cases(records, memory)

    @pytest.mark.parametrize("prefix", ["64", "65"])  # fs, gs
    def test_segments_with_a_base(self, prefix):
        records, memory = _x86_absolute_switch(
            self._CMP_EAX, "89c0", jump=prefix + "ff24c500300000"
        )
        _assert_unresolved(records, memory, "table_form_not_read")

    def test_notrack_interpreter_dispatch_stays_unresolved(self):
        # movzx eax, byte [rdi]; notrack jmp [8*rax+0x3000]
        records = decode_function_bytes(
            bytes.fromhex("0fb607" "3eff24c500300000" "c3c3"),
            address=0x1000,
            arch_target="x86_64-unknown-linux-gnu",
        )
        _assert_unresolved(records, _FakeMemory({_TABLE: struct.pack("<2Q", 0x100B, 0x100C)}))

    @pytest.mark.parametrize("prefix,resolved", [("3e", True), ("65", False)])
    def test_i386_segments(self, prefix, resolved):
        # cmp eax, 1; ja done; jmp [4*eax+0x3000]; ret; ret; done: ret
        records = _i386_records("83f801" "770a" + prefix + "ff248500300000" "c3c3c3")
        cfg = build_function_cfg(records, 0x1000, memory=_words(0x100D, 0x100E))
        assert len(cfg["jump_tables"]) == resolved


def _a64_switch(first: str, second: str) -> tuple[list, _FakeMemory]:
    """``first; cmp w8, #2; b.hi done; second; adrp x9, 0x3000; ldr; br x8; ret...``."""
    code = bytes.fromhex(
        first + "1f090071" "28010054" + second + "090000d0" "297968f8" "20011fd6" + "c0035fd6" * 4
    )
    records = decode_function_bytes(code, address=0x1000, arch_target="aarch64-linux-gnu")
    return records, _FakeMemory({_TABLE: struct.pack("<3Q", 0x101C, 0x1020, 0x1024)})


def _arm_switch(second: str) -> tuple[list, _FakeMemory]:
    """``uxtb r3, r0; cmp r3, #2; bhi done; second; ldr pc, [pc, r0, lsl #2]; bx lr...``."""
    code = bytes.fromhex(
        "7030efe6" "020053e3" "0400008a" + second + "00f19fe7" + "1eff2fe1" * 4
    )
    records = decode_function_bytes(
        code, address=0x1000, arch_target="armv7-unknown-linux-gnueabihf", mode="arm"
    )
    return records, _FakeMemory({0x1018: struct.pack("<3I", 0x1014, 0x1018, 0x101C)})


@needs_disassembler
class TestArmExtensions:
    @pytest.mark.parametrize(
        "first,second",
        [
            ("081c0012", "081c4092"),  # and w8, w0, #0xff; and x8, x0, #0xff
            ("081c0053", "081c0053"),  # uxtb w8, w0, twice
            ("083c0053", "083c0053"),  # uxth w8, w0, twice
            ("083c0853", "083c48d3"),  # ubfx w8, w0, #8, #8; ubfx x8, x0, #8, #8
        ],
    )
    def test_aarch64_second_copy_of_the_compared_field(self, first, second):
        _assert_three_cases(*_a64_switch(first, second))

    @pytest.mark.parametrize(
        "second",
        [
            "083c0053",  # uxth w8, w0 keeps more bits than were compared
            "083c48d3",  # ubfx x8, x0, #8, #8 is another byte
            "081c4093",  # sxtb x8, w0
        ],
    )
    def test_aarch64_other_fields(self, second):
        _assert_unresolved(*_a64_switch("081c0053", second))

    def test_aarch64_field_of_an_overwritten_register(self):
        # uxtb w8, w0; cmp; b.hi; mov w0, w1; uxtb w8, w0. The branch
        # skips one instruction more.
        records, _memory = _a64_switch("081c0053", "e003012a" "081c0053")
        memory = _FakeMemory({_TABLE: struct.pack("<3Q", 0x1020, 0x1024, 0x1028)})
        _assert_unresolved(records, memory)

    def test_arm32_second_copy_of_the_compared_byte(self):
        _assert_three_cases(*_arm_switch("7000efe6"), table="0x1018")  # uxtb r0, r0

    @pytest.mark.parametrize(
        "second",
        [
            "7004efe6",  # uxtb r0, r0, ror #8
            "7000ffe6",  # uxth r0, r0
            "7000afe6",  # sxtb r0, r0
            "7000ef16",  # uxtbne r0, r0
        ],
    )
    def test_arm32_other_fields(self, second):
        _assert_unresolved(*_arm_switch(second))


_TABLE_FIXTURES = Path(__file__).parent / "data" / "cfg-jump-tables"
_TABLE_TRUTH = json.loads((_TABLE_FIXTURES / "truth.json").read_text(encoding="utf-8"))
# The switch of ``sw_loop`` loads its table ahead of the loop. GCC keeps the
# address in r9, which the call in the loop may change under the ABI, and the
# byte table that Clang addresses through x22 has an index without a scale,
# which starts no search for the base.
_BASE_NOT_PROVEN = {"x86_64-gcc-Os-pie": {"0xe55"}, "aarch64-clang-Os-pie": {"0x12e0"}}


@needs_disassembler
class TestCompiledSwitches:
    """The tables of whole programs against the compiler's own assembly output.

    ``truth.json`` is derived from the assembly and the linker's symbols
    (see the README beside it), never from blint.
    """

    @pytest.mark.parametrize("name", sorted(_TABLE_TRUTH))
    def test_every_bounded_switch_and_nothing_else(self, name):
        metadata = parse(str(_TABLE_FIXTURES / "bin" / name), disassemble=True)
        found, unresolved = {}, {}
        for function in metadata["disassembled_functions"].values():
            cfg = function["cfg"]
            unresolved |= {e["at"]: e["reason"] for e in cfg["unresolved_indirect_jumps"]}
            for table in cfg["jump_tables"]:
                at = int(table["at"], 16)
                source = next(
                    number
                    for number, block in enumerate(cfg["blocks"])
                    if int(block["start"], 16) <= at < int(block["end"], 16)
                )
                targets = {
                    cfg["blocks"][edge["dst"]]["start"]
                    for edge in cfg["edges"]
                    if edge["src"] == source and edge["kind"] == "jump_table"
                }
                found[table["at"]] = (table["address"], table["entries"], table["width"], targets)
        expected = {
            jump["at"]: (jump["address"], jump["entries"], jump["width"], set(jump["targets"]))
            for jump in _TABLE_TRUTH[name]
            if jump["bounded"] and jump["at"] not in _BASE_NOT_PROVEN.get(name, ())
        }
        assert found == expected
        assert set(unresolved) == {
            jump["at"] for jump in _TABLE_TRUTH[name] if jump["at"] not in expected
        }
