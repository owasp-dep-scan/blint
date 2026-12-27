"""The unresolved indirect jumps a block graph lists, and the bases it can follow.

Records are built by hand where only the reason rules matter. The byte
tests decode x86-64 and AArch64 code whose instruction text is in the
comment beside each part.
"""

from __future__ import annotations

import struct

import pytest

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
