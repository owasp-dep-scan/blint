"""Block-graph tests over the operand model.

The algorithm tests build ``Instruction`` records by hand so every
expected block and edge is worked out from the record itself. The
end-to-end tests disassemble committed bytes (or a committed fixture)
through the structured builder; every byte sequence was checked against
nyxstone's own reading before the expectation was written down, and the
comment beside it names the instruction text the bytes carry.
"""

from __future__ import annotations

import struct

import pytest

from blint.lib.cfg import build_function_cfg, not_modelled_cfg
from blint.lib.memsafe.isa.model import (
    ArchExtras,
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
)
from blint.lib.memsafe.isa.structured import decode_function_bytes

needs_disassembler = pytest.mark.needs_disassembler

FUNC_START = 0x1000


def _record(
    address: int,
    size: int = 4,
    kind: InstructionKind = InstructionKind.OTHER,
    *,
    target: int | None = None,
    conditional: bool = False,
    noreturn: bool | None = None,
    parsed: bool = True,
    has_delay_slot: bool = False,
    annuls_delay_slot: bool = False,
    mnemonic: str = "mov",
    arch: str = "x86_64",
    condition: str | None = None,
    in_it_block: bool = False,
    isa_mode: str | None = None,
    memory: tuple[MemoryAccess, ...] = (),
    immediates: tuple[Immediate, ...] = (),
    address_operand: MemoryAccess | None = None,
    regs_read: tuple[str, ...] = (),
    regs_written: tuple[str, ...] = (),
    pc_relative_target: int | None = None,
) -> Instruction:
    """One operand-model record for the algorithm tests.

    ``flags`` in ``regs_written`` is the flag write (width 0); a ``cmp``
    writes it as the model's records do.
    """
    if mnemonic == "cmp" and "flags" not in regs_written:
        regs_written = (*regs_written, "flags")
    return Instruction(
        address=address,
        size=size,
        bytes=b"\x00" * size,
        mnemonic=mnemonic,
        operand_text="",
        arch=arch,
        parsed=parsed,
        kind=kind,
        target=target,
        conditional=conditional,
        noreturn=noreturn,
        memory=memory,
        immediates=immediates,
        address_operand=address_operand,
        regs_read=tuple(RegisterUse(family=name, name=name, width=64) for name in regs_read),
        regs_written=tuple(
            RegisterUse(family=name, name=name, width=0 if name == "flags" else 64)
            for name in regs_written
        ),
        pc_relative_target=pc_relative_target,
        extras=ArchExtras(
            has_delay_slot=has_delay_slot,
            annuls_delay_slot=annuls_delay_slot,
            condition=condition,
            in_it_block=in_it_block,
            isa_mode=isa_mode,
        ),
    )


def _unparsed(address: int, arch: str = "x86_64") -> Instruction:
    return Instruction.not_parsed(
        address=address,
        size=1,
        raw_bytes=b"\x00",
        mnemonic="bad",
        operand_text="",
        arch=arch,
        detail="unsupported mnemonic: bad",
    )


def _mem(
    *,
    base: str | None = None,
    index: str | None = None,
    scale: int = 1,
    displacement: int = 0,
    width: int | None = 4,
    direction: MemoryDirection = MemoryDirection.READ,
    pc_relative_address: int | None = None,
    signed: bool = False,
    shift_op: str | None = None,
    offset_subtract: bool = False,
) -> MemoryAccess:
    return MemoryAccess(
        base=RegisterUse(name=base or "", family=base or "", width=64) if base else None,
        index=RegisterUse(name=index or "", family=index or "", width=64) if index else None,
        scale=scale,
        displacement=displacement,
        width=width,
        direction=direction,
        pc_relative_address=pc_relative_address,
        signed=signed,
        shift_op=shift_op,
        offset_subtract=offset_subtract,
    )


class _FakeMemory:
    """A memory view over a few regions, with chosen writable ones."""

    def __init__(self, regions: dict[int, bytes], writable: set[int] | None = None) -> None:
        self.regions = regions
        self.writable = writable or set()

    def read_memory(self, address: int, size: int) -> bytes | None:
        for start, data in self.regions.items():
            if start <= address < start + len(data):
                offset = address - start
                chunk = data[offset : offset + size]
                return chunk if len(chunk) == size else None
        return None

    def is_read_only(self, address: int, size: int = 1) -> bool:
        for start, data in self.regions.items():
            if start <= address and address + size <= start + len(data):
                return start not in self.writable
        return False


class TestBlockGraph:
    def test_straight_line(self):
        records = [_record(0x1000, 3), _record(0x1003, 1, InstructionKind.RETURN)]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 1
        assert cfg["cyclomatic_complexity"] == 1
        assert cfg["loop_count"] == 0
        assert cfg["edge_count"] == 0
        assert cfg["complete"] is True
        assert cfg["blocks"] == [{"start": "0x1000", "end": "0x1004", "instructions": 2}]

    def test_conditional_branch_and_loop(self):
        # 0x1000 mov; 0x1003 jne 0x1000; 0x1005 ret
        records = [
            _record(0x1000, 3),
            _record(0x1003, 2, InstructionKind.COND_BRANCH, target=0x1000),
            _record(0x1005, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 2
        assert cfg["loop_count"] == 1
        assert cfg["cyclomatic_complexity"] == 2
        kinds = {(edge["src"], edge["dst"], edge["kind"]) for edge in cfg["edges"]}
        assert (0, 0, "conditional") in kinds
        assert (0, 1, "fallthrough") in kinds

    def test_conditional_branch_out_of_window(self):
        # 0x1000 jne 0x90000: no taken edge, counted separately, but the
        # not-taken path continues.
        records = [
            _record(0x1000, 2, InstructionKind.COND_BRANCH, target=0x90000),
            _record(0x1002, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["out_of_window_branch_count"] == 1
        assert cfg["edge_count"] == 1
        assert cfg["edges"][0]["kind"] == "fallthrough"
        assert cfg["block_count"] == 2

    def test_returning_call_does_not_split(self):
        records = [
            _record(0x1000, 5, InstructionKind.CALL, target=0x2000),
            _record(0x1005, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 1
        assert cfg["noreturn_call_count"] == 0
        assert cfg["complete"] is True

    def test_no_return_call_ends_block_without_fallthrough(self):
        records = [
            _record(0x1000, 5, InstructionKind.CALL, target=0x2000, noreturn=True),
            _record(0x1005, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 2
        assert cfg["edge_count"] == 0
        assert cfg["noreturn_call_count"] == 1
        assert cfg["unreachable_block_count"] == 1
        assert cfg["complete"] is True

    def test_guarded_no_return_call_keeps_fallthrough(self):
        # bne abort: the call only kills the taken path, so the block
        # continues to the code after it. The decision itself is counted
        # at the conditional branch that guards the call.
        records = [
            _record(0x1000, 5, InstructionKind.CALL, target=0x2000, noreturn=True,
                    conditional=True),
            _record(0x1005, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 1
        assert cfg["edge_count"] == 0

    def test_conditional_return_falls_through(self):
        # bxeq lr: ARM32 conditional return inside an IT block.
        records = [
            _record(0x1000, 2, InstructionKind.RETURN, conditional=True,
                    in_it_block=True, arch="arm32"),
            _record(0x1002, 2, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 2
        assert cfg["cyclomatic_complexity"] == 2
        assert cfg["edges"][0]["kind"] == "fallthrough"

    def test_trap_ends_block(self):
        # ud2; ret
        records = [
            _record(0x1000, 2, InstructionKind.TRAP),
            _record(0x1002, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 2
        assert cfg["edge_count"] == 0
        assert cfg["unreachable_block_count"] == 1

    def test_conditional_trap_falls_through(self):
        # MIPS teq traps only when the registers compare unequal.
        records = [
            _record(0x1000, 4, InstructionKind.TRAP, conditional=True, arch="mips32"),
            _record(0x1004, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 2
        assert cfg["edge_count"] == 1
        assert cfg["unreachable_block_count"] == 0

    def test_indirect_jump_has_no_invented_successor(self):
        # A register jump that is not a table dispatch (a tail call through
        # a pointer) has no known successor: the block after it is only
        # reachable if something else branches there, and every listed
        # edge is a real one.
        records = [
            _record(0x1000, 2, InstructionKind.INDIRECT_JUMP, mnemonic="jmp",
                    regs_read=("rax",)),
            _record(0x1002, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["indirect_branch_count"] == 1
        assert cfg["edge_count"] == 0
        assert cfg["unreachable_block_count"] == 1
        assert cfg["loop_count"] == 0
        assert cfg["complete"] is True

    def test_out_of_window_jump_counts_tail_call_only_in_final_block(self):
        mid = [
            _record(0x1000, 2, InstructionKind.JUMP, target=0x90000),
            _record(0x1002, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(mid, FUNC_START)
        assert cfg["out_of_window_branch_count"] == 1
        assert cfg["tail_call_count"] == 0
        final = [
            _record(0x1000, 3),
            _record(0x1003, 2, InstructionKind.JUMP, target=0x90000),
        ]
        cfg = build_function_cfg(final, FUNC_START)
        assert cfg["tail_call_count"] == 1

    def test_direct_jump_edge(self):
        records = [
            _record(0x1000, 3, InstructionKind.OTHER),
            _record(0x1003, 2, InstructionKind.JUMP, target=0x1005),
            _record(0x1005, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 2
        kinds = {(edge["src"], edge["dst"], edge["kind"]) for edge in cfg["edges"]}
        assert (0, 1, "jump") in kinds  # the jump block targets the return block

    def test_mips_delay_slot_belongs_to_branch_block(self):
        # 0x1000 b 0x1008 (delay slot); 0x1004 nop (slot); 0x1008 ret
        records = [
            _record(0x1000, 4, InstructionKind.JUMP, target=0x1008, has_delay_slot=True,
                    mnemonic="b", arch="mips32"),
            _record(0x1004, 4, mnemonic="nop", arch="mips32"),
            _record(0x1008, 4, InstructionKind.RETURN, arch="mips32"),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        # The slot ends the branch's block; the ret block follows.
        assert cfg["block_count"] == 2
        assert cfg["blocks"][0] == {"start": "0x1000", "end": "0x1008", "instructions": 2}
        assert cfg["edge_count"] == 1
        assert cfg["edges"][0]["kind"] == "jump"

    def test_mips_delay_slot_return_leaves_next_block_unreachable(self):
        # 0x1000 jr $ra (delay slot); 0x1004 nop; 0x1008 ret
        records = [
            _record(0x1000, 4, InstructionKind.RETURN, has_delay_slot=True, mnemonic="jr",
                    arch="mips32"),
            _record(0x1004, 4, mnemonic="nop", arch="mips32"),
            _record(0x1008, 4, InstructionKind.RETURN, arch="mips32"),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["block_count"] == 2
        assert cfg["edge_count"] == 0
        assert cfg["unreachable_block_count"] == 1

    def test_branch_likely_slot_runs_only_when_taken(self):
        # 0x1000 beql 0x100c; 0x1004 addiu (slot, annulled when not taken);
        # 0x1008 mov; 0x100c ret
        records = [
            _record(0x1000, 4, InstructionKind.COND_BRANCH, target=0x100C,
                    has_delay_slot=True, annuls_delay_slot=True, mnemonic="beql",
                    arch="mips32"),
            _record(0x1004, 4, mnemonic="addiu", arch="mips32"),
            _record(0x1008, 4, mnemonic="mov", arch="mips32"),
            _record(0x100C, 4, InstructionKind.RETURN, arch="mips32"),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["annulling_slot_branches"] == 1
        assert cfg["cyclomatic_complexity"] == 2
        assert [block["start"] for block in cfg["blocks"]] == [
            "0x1000", "0x1004", "0x1008", "0x100c"
        ]
        edges = {(edge["src"], edge["dst"], edge["kind"]) for edge in cfg["edges"]}
        # Taken: the slot block, then the target. Not taken: past the slot.
        assert edges == {
            (0, 1, "conditional"),
            (0, 2, "fallthrough"),
            (1, 3, "jump"),
            (2, 3, "fallthrough"),
        }
        assert cfg["unreachable_block_count"] == 0

    def test_conditional_call_is_not_branch_likely(self):
        # bgezal is a conditional call with an ordinary delay slot.
        records = [
            _record(0x1000, 4, InstructionKind.CALL, target=0x9000, conditional=True,
                    has_delay_slot=True, mnemonic="bgezal", arch="mips32"),
            _record(0x1004, 4, mnemonic="nop", arch="mips32"),
            _record(0x1008, 4, InstructionKind.RETURN, arch="mips32"),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["annulling_slot_branches"] == 0
        assert cfg["block_count"] == 1

    def test_returning_call_before_a_leader_falls_through(self):
        # call; nop; jmp back to the nop: the nop is a leader, so the call
        # ends its block, and the call returns.
        records = [
            _record(0x1000, 5, InstructionKind.CALL, target=0x1000),
            _record(0x1005, 1, mnemonic="nop"),
            _record(0x1006, 2, InstructionKind.JUMP, target=0x1005),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        edges = {(edge["src"], edge["dst"], edge["kind"]) for edge in cfg["edges"]}
        assert edges == {(0, 1, "fallthrough"), (1, 1, "jump")}
        assert cfg["noreturn_call_count"] == 0
        assert cfg["unreachable_block_count"] == 0

    def test_mips_call_slot_before_a_leader_falls_through(self):
        # jal; nop (slot); a branch back to the instruction after the slot.
        records = [
            _record(0x1000, 4, InstructionKind.CALL, target=0x9000, has_delay_slot=True,
                    mnemonic="jal", arch="mips32"),
            _record(0x1004, 4, mnemonic="nop", arch="mips32"),
            _record(0x1008, 4, mnemonic="nop", arch="mips32"),
            _record(0x100C, 4, InstructionKind.JUMP, target=0x1008, has_delay_slot=True,
                    mnemonic="b", arch="mips32"),
            _record(0x1010, 4, mnemonic="nop", arch="mips32"),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        edges = {(edge["src"], edge["dst"], edge["kind"]) for edge in cfg["edges"]}
        assert (0, 1, "fallthrough") in edges
        assert cfg["noreturn_call_count"] == 0
        assert cfg["unreachable_block_count"] == 0

    def test_conditional_indirect_jump_falls_through(self):
        # Thumb: it ne; bxne r3; bx lr.
        records = [
            _record(0x1000, 2, mnemonic="it", arch="arm32", isa_mode="thumb"),
            _record(0x1002, 2, InstructionKind.INDIRECT_JUMP, conditional=True,
                    condition="ne", in_it_block=True, mnemonic="bxne", regs_read=("r3",),
                    arch="arm32", isa_mode="thumb"),
            _record(0x1004, 2, InstructionKind.RETURN, mnemonic="bx", arch="arm32",
                    isa_mode="thumb"),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["edges"] == [{"src": 0, "dst": 1, "kind": "fallthrough"}]
        assert cfg["cyclomatic_complexity"] == 2

    def test_thumb_parity_retry_is_arm32_only(self):
        # x86: a jump into the middle of an instruction names no start.
        records = [
            _record(0x1000, 5, mnemonic="mov"),
            _record(0x1005, 2, InstructionKind.JUMP, target=0x1001),
            _record(0x1007, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["loop_count"] == 0
        assert cfg["out_of_window_branch_count"] == 0
        assert not any(edge["kind"] == "jump" for edge in cfg["edges"])
        assert cfg["incomplete_reasons"] == ["target_not_instruction_start"]

    def test_branch_into_delay_slot_is_incomplete(self):
        records = [
            _record(0x1000, 4, InstructionKind.JUMP, target=0x1010, has_delay_slot=True,
                    mnemonic="b", arch="mips32"),
            _record(0x1004, 4, mnemonic="nop", arch="mips32"),
            _record(0x1008, 4, InstructionKind.JUMP, target=0x1004, has_delay_slot=False,
                    mnemonic="b", arch="mips32"),
            _record(0x1010, 4, InstructionKind.RETURN, arch="mips32"),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert "branch_into_delay_slot" in cfg["incomplete_reasons"]
        assert cfg["complete"] is False

    def test_unparsed_record_ends_block_with_reason(self):
        records = [
            _record(0x1000, 3),
            _unparsed(0x1003),
            _record(0x1004, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        # Block one ends at the unparsed record; the return block after
        # it has no entering edge.
        assert cfg["block_count"] == 2
        assert cfg["complete"] is False
        assert cfg["not_parsed_instructions"] == 1
        assert cfg["incomplete_reasons"] == ["unsupported_instruction"]
        assert cfg["unreachable_block_count"] == 1

    def test_unresolved_dispatch_marks_incomplete(self):
        records = [
            _record(0x1000, 2, InstructionKind.INDIRECT_JUMP,
                    memory=(_mem(base=None, index="rax", scale=8,
                                 pc_relative_address=0x558),)),
            _record(0x1002, 1, InstructionKind.RETURN),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert cfg["jump_table_unresolved_count"] == 1
        assert cfg["complete"] is False
        assert cfg["incomplete_reasons"] == ["jump_table_unresolved"]

    def test_not_modelled_record(self):
        cfg = not_modelled_cfg()
        assert cfg["complete"] is False
        assert cfg["incomplete_reasons"] == ["cfg_not_modelled"]
        assert cfg["blocks"] == []

    def test_deterministic(self):
        records = [
            _record(0x1000, 3),
            _record(0x1003, 2, InstructionKind.COND_BRANCH, target=0x1000),
            _record(0x1005, 1, InstructionKind.RETURN),
        ]
        assert build_function_cfg(records, FUNC_START) == build_function_cfg(
            records, FUNC_START
        )

    def test_empty(self):
        assert build_function_cfg([], FUNC_START) == {}


class TestNoReturnNaming:
    def test_known_no_return_names(self):
        from blint.lib.call_names import is_noreturn_call_name

        assert is_noreturn_call_name("abort") is True
        assert is_noreturn_call_name("_abort") is True  # Mach-O spelling
        assert is_noreturn_call_name("__stack_chk_fail") is True
        assert is_noreturn_call_name("exit") is True
        assert is_noreturn_call_name("_exit") is True
        assert is_noreturn_call_name("__assert_rtn") is True
        assert is_noreturn_call_name("_Unwind_Resume") is True
        assert is_noreturn_call_name("__Unwind_Resume") is True  # Mach-O spelling
        assert is_noreturn_call_name("ExitProcess") is True
        assert is_noreturn_call_name("__fastfail") is True
        assert is_noreturn_call_name("abort@GLIBC_2.4") is True
        assert is_noreturn_call_name("__ubsan_handle_add_overflow_abort") is True
        assert is_noreturn_call_name("__chk_fail") is True

    def test_returning_look_alikes_stay_silent(self):
        from blint.lib.call_names import is_noreturn_call_name

        assert is_noreturn_call_name("printf") is False
        assert is_noreturn_call_name("my_abort") is False
        assert is_noreturn_call_name("exit_code") is False
        assert is_noreturn_call_name("abortion") is False
        # The recoverable sanitizer handlers return and are not marked.
        assert is_noreturn_call_name("__ubsan_handle_add_overflow") is False
        assert is_noreturn_call_name("__ubsan_handle_type_mismatch_v1") is False
        assert is_noreturn_call_name("exit_process") is False
        assert is_noreturn_call_name("") is False
        assert is_noreturn_call_name(None) is False

    def test_fill_only_import_named_targets(self):
        from blint.lib.call_names import ImportName
        from blint.lib.disassembler import _fill_noreturn_calls

        lookup = {
            0x2000: ImportName(name="printf"),
            0x2100: ImportName(name="abort"),
        }
        records = [
            _record(0x1000, 5, InstructionKind.CALL, target=0x2000),
            _record(0x1005, 5, InstructionKind.CALL, target=0x2100),
            _record(0x100A, 5, InstructionKind.INDIRECT_CALL),
        ]
        _fill_noreturn_calls(records, lookup, thumb=False)
        assert records[0].noreturn is None
        assert records[1].noreturn is True
        assert records[2].noreturn is None

    @needs_disassembler
    def test_call_through_an_import_slot_is_named(self):
        # call qword ptr [rip + slot] (the -fno-plt and PE IAT form) reads
        # its target from the slot the import tables name.
        from blint.lib.call_names import ImportName
        from blint.lib.disassembler import _fill_noreturn_calls

        code = b"\xff\x15" + struct.pack("<i", 0x3000 - 0x1006) + b"\xc3"
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        _fill_noreturn_calls(records, {0x3000: ImportName(name="ExitProcess")}, thumb=False)
        assert records[0].kind == InstructionKind.INDIRECT_CALL
        assert records[0].noreturn is True
        cfg = build_function_cfg(records, 0x1000)
        assert cfg["noreturn_call_count"] == 1
        assert cfg["edges"] == []

    def test_terminate_process_returns(self):
        from blint.lib.call_names import is_noreturn_call_name

        # TerminateProcess returns when the handle names another process.
        assert not is_noreturn_call_name("TerminateProcess")

    def test_records_that_do_not_match_the_listing_are_not_parsed(self):
        from types import SimpleNamespace

        from blint.lib.disassembler import _operand_model_records

        listing = [
            SimpleNamespace(address=0x1000, bytes=b"\x90", assembly="nop"),
            SimpleNamespace(address=0x1001, bytes=b"\xc3", assembly="ret"),
        ]
        records = _operand_model_records(
            listing,
            instance_for=lambda _mode: (None, "x86_64"),
            arm32_line_modes=None,
            default_mode=None,
        )
        assert [record.address for record in records] == [0x1000, 0x1001]
        assert not any(record.parsed for record in records)
        cfg = build_function_cfg(records, 0x1000)
        assert cfg["complete"] is False
        assert cfg["incomplete_reasons"] == ["unsupported_instruction"]


def _switch_records_x86() -> list[Instruction]:
    """The PIC dispatch clang emits at -O2: bound, base, load, combine, jmp."""
    return [
        _record(0x1000, 3, mnemonic="cmp", immediates=(Immediate(value=6),),
                regs_read=("rdi",)),
        _record(0x1003, 2, InstructionKind.COND_BRANCH, target=0x1030, mnemonic="ja"),
        _record(0x1005, 2, mnemonic="mov", regs_read=("rdi",), regs_written=("rax",)),
        _record(0x1007, 7, mnemonic="lea", regs_written=("rcx",),
                address_operand=_mem(pc_relative_address=0x558, width=None)),
        _record(0x100E, 5, mnemonic="movsxd", memory=(_mem(base="rcx", index="rax", scale=4),),
                regs_read=("rcx", "rax"), regs_written=("rax",)),
        _record(0x1013, 3, mnemonic="add", regs_read=("rax", "rcx"), regs_written=("rax",)),
        _record(0x1016, 3, InstructionKind.INDIRECT_JUMP, mnemonic="jmp",
                regs_read=("rax",)),
    ] + [_record(address, 1, InstructionKind.RETURN) for address in _X86_CASES]


_X86_CASES = (0x1019, 0x101A, 0x101B, 0x101C, 0x101D, 0x101E, 0x101F)


def _switch_table_x86() -> dict[int, bytes]:
    return {0x558: struct.pack("<7i", *(target - 0x558 for target in _X86_CASES))}


class TestJumpTableX86:
    def test_pic_dispatch_resolves(self):
        records = _switch_records_x86()
        memory = _FakeMemory(_switch_table_x86())
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1016", "address": "0x558", "entries": 7, "width": 4}
        ]
        jump_edges = [(edge["src"], edge["dst"]) for edge in cfg["edges"]
                      if edge["kind"] == "jump_table"]
        assert len(jump_edges) == 7
        assert cfg["complete"] is True

    def test_writable_table_stays_unresolved(self):
        records = _switch_records_x86()
        memory = _FakeMemory(_switch_table_x86(), writable={0x558})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    def test_unbounded_index_stays_unresolved(self):
        records = _switch_records_x86()[2:]  # no compare, no bound branch
        memory = _FakeMemory(_switch_table_x86())
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    def test_bound_on_other_register_stays_unresolved(self):
        records = _switch_records_x86()
        # The compare binds rsi, the dispatch reads rdi's value: no proof.
        records[0] = _record(0x1000, 3, mnemonic="cmp", immediates=(Immediate(value=6),),
                             regs_read=("rsi",))
        memory = _FakeMemory(_switch_table_x86())
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == []

    def test_entries_off_instruction_starts_stay_unresolved(self):
        records = _switch_records_x86()
        table = {0x558: struct.pack("<7i", 0x9000, 0x9000, 0x9000, 0x9000, 0x9000,
                                    0x9000, 0x9000)}
        memory = _FakeMemory(table)
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == []

    def test_without_memory_view_no_table_resolves(self):
        records = _switch_records_x86()
        cfg = build_function_cfg(records, FUNC_START, memory=None)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1



def _gcc_o0_switch_bytes(between: bytes = b"", table: int = 0x2000) -> bytes:
    """The gcc -O0 x86-64 dispatch, assembled at 0x1000.

    ``cmp dword [rbp-0x24], 6; ja default; <between>; mov eax, [rbp-0x24];
    lea rdx, [4*rax]; lea rax, [rip+table]; mov eax, [rdx+rax]; cdqe;
    lea rdx, [rip+table]; add rax, rdx; jmp rax`` and seven one-byte
    ``ret`` cases. The bound reads the frame slot and the dispatch
    reloads it, the scale lives in its own ``lea``, and ``cdqe`` widens
    the entry before the add.
    """
    head = bytes.fromhex("837ddc06")
    after_ja = between + bytes.fromhex("8b45dc" "488d148500000000")
    start = 0x1000 + len(head) + 2
    lea_rax = start + len(after_ja)
    body = after_ja + b"\x48\x8d\x05" + struct.pack("<i", table - (lea_rax + 7))
    body += bytes.fromhex("8b0402" "4898")
    lea_rdx = start + len(body)
    body += b"\x48\x8d\x15" + struct.pack("<i", table - (lea_rdx + 7))
    body += bytes.fromhex("4801d0" "ffe0")
    cases = b"\xc3" * 7
    default = start + len(body) + 6
    return head + bytes([0x77, default - start]) + body + cases


def _gcc_o0_switch_memory(code: bytes, table: int = 0x2000) -> _FakeMemory:
    first_case = 0x1000 + len(code) - 7
    targets = [first_case + i for i in range(7)]
    return _FakeMemory({table: struct.pack("<7i", *(t - table for t in targets))})


class TestJumpTableX86Bytes:
    @needs_disassembler
    def test_gcc_o0_dispatch_resolves(self):
        code = _gcc_o0_switch_bytes()
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        cfg = build_function_cfg(records, 0x1000, memory=_gcc_o0_switch_memory(code))
        assert [table["entries"] for table in cfg["jump_tables"]] == [7]
        assert cfg["complete"] is True
        assert cfg["unreachable_block_count"] == 0
        assert len([e for e in cfg["edges"] if e["kind"] == "jump_table"]) == 7

    @needs_disassembler
    def test_slot_rewritten_after_the_compare_stays_unresolved(self):
        # add dword ptr [rbp-0x24], 100 between the bound and the reload.
        code = _gcc_o0_switch_bytes(between=bytes.fromhex("8345dc64"))
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        cfg = build_function_cfg(records, 0x1000, memory=_gcc_o0_switch_memory(code))
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1
        assert cfg["complete"] is False

    @needs_disassembler
    def test_register_redefined_after_the_compare_stays_unresolved(self):
        # cmp edi, 6; ja; mov rdi, [rsi]; lea rcx, [rip+T];
        # movsxd rax, [rcx+rdi*4]; add rax, rcx; jmp rax.
        code = bytes.fromhex("83ff06" "7700" "488b3e")
        lea = 0x1000 + len(code)
        code += b"\x48\x8d\x0d" + struct.pack("<i", 0x2000 - (lea + 7))
        code += bytes.fromhex("486304b9" "4801c8" "ffe0") + b"\xc3" * 7
        code = code[:4] + bytes([len(code) - 1 - 5]) + code[5:]
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        cfg = build_function_cfg(records, 0x1000, memory=_gcc_o0_switch_memory(code))
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    @needs_disassembler
    def test_byte_compare_does_not_bound_the_register(self):
        # cmp dil, 6 bounds only the low byte of rdi.
        code = bytes.fromhex("4080ff06" "7700" "89f8")
        lea = 0x1000 + len(code)
        code += b"\x48\x8d\x0d" + struct.pack("<i", 0x2000 - (lea + 7))
        code += bytes.fromhex("48630481" "4801c8" "ffe0") + b"\xc3" * 7
        code = code[:5] + bytes([len(code) - 1 - 6]) + code[6:]
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        cfg = build_function_cfg(records, 0x1000, memory=_gcc_o0_switch_memory(code))
        assert cfg["jump_tables"] == []

    @needs_disassembler
    def test_zero_extended_copy_of_the_compared_register_resolves(self):
        # The same shape with cmp edi, 6: mov eax, edi zero-extends.
        code = bytes.fromhex("83ff06" "7700" "89f8")
        lea = 0x1000 + len(code)
        code += b"\x48\x8d\x0d" + struct.pack("<i", 0x2000 - (lea + 7))
        code += bytes.fromhex("48630481" "4801c8" "ffe0") + b"\xc3" * 7
        code = code[:4] + bytes([len(code) - 1 - 5]) + code[5:]
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        cfg = build_function_cfg(records, 0x1000, memory=_gcc_o0_switch_memory(code))
        assert [table["entries"] for table in cfg["jump_tables"]] == [7]

    @needs_disassembler
    def test_call_between_bound_and_dispatch_stays_unresolved(self):
        # A call may change every caller-saved register and the frame.
        code = bytes.fromhex("83ff06" "7700" "89f8" "e800000000")
        lea = 0x1000 + len(code)
        code += b"\x48\x8d\x0d" + struct.pack("<i", 0x2000 - (lea + 7))
        code += bytes.fromhex("48630481" "4801c8" "ffe0") + b"\xc3" * 7
        code = code[:4] + bytes([len(code) - 1 - 5]) + code[5:]
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        cfg = build_function_cfg(records, 0x1000, memory=_gcc_o0_switch_memory(code))
        assert cfg["jump_tables"] == []

    @needs_disassembler
    def test_i386_pic_dispatch_through_the_pc_thunk_resolves(self):
        # call thunk; add ebx, GOT-delta; mov eax, [esp+4]; cmp eax, 6; ja;
        # mov eax, [ebx+4*eax+disp]; add eax, ebx; jmp eax; cases; and the
        # thunk itself: mov ebx, [esp]; ret.
        got = 0x3000
        table = 0x2000
        code = bytearray(bytes.fromhex("e800000000"))
        after_call = 0x1005
        code += b"\x81\xc3" + struct.pack("<i", got - after_call)
        code += bytes.fromhex("8b442404" "83f806" "7700")
        ja_end = 0x1000 + len(code)
        code += b"\x8b\x84\x83" + struct.pack("<i", table - got)
        code += bytes.fromhex("01d8" "ffe0")
        first_case = 0x1000 + len(code)
        code += b"\xc3" * 7
        thunk = 0x1000 + len(code)
        code += bytes.fromhex("8b1c24c3")
        code[1:5] = struct.pack("<i", thunk - after_call)
        code[ja_end - 0x1000 - 1] = first_case + 6 - ja_end
        code = bytes(code)
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="i686-unknown-linux-gnu")
        targets = [first_case + i for i in range(7)]
        memory = _FakeMemory({
            table: struct.pack("<7i", *(t - got for t in targets)),
            0x1000: code,
        })
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": hex(first_case - 2), "address": hex(table), "entries": 7, "width": 4}
        ]


def _switch_records_aarch64() -> list[Instruction]:
    """cmp; b.hi; adr x8 (table); ldrsw x9, [x8, x0, lsl #2]; add; br x9."""
    return [
        _record(0x1000, 4, mnemonic="cmp", immediates=(Immediate(value=2),),
                regs_read=("x0",), arch="aarch64"),
        _record(0x1004, 4, InstructionKind.COND_BRANCH, target=0x1040, mnemonic="b.hi",
                arch="aarch64"),
        _record(0x1008, 4, mnemonic="adr", regs_written=("x8",),
                pc_relative_target=0x1028, arch="aarch64"),
        _record(0x100C, 4, mnemonic="ldrsw", memory=(_mem(base="x8", index="x0", scale=4, signed=True, shift_op="lsl"),),
                regs_read=("x8", "x0"), regs_written=("x9",), arch="aarch64"),
        _record(0x1010, 4, mnemonic="add", regs_read=("x9", "x8"), regs_written=("x9",),
                arch="aarch64"),
        _record(0x1014, 4, InstructionKind.INDIRECT_JUMP, mnemonic="br",
                regs_read=("x9",), arch="aarch64"),
        _record(0x1018, 4, mnemonic="b", arch="aarch64"),
        _record(0x1020, 4, mnemonic="b", arch="aarch64"),
        _record(0x1024, 4, mnemonic="b", arch="aarch64"),
    ]


class TestJumpTableAArch64:
    def test_adr_ldrsw_dispatch_resolves(self):
        records = _switch_records_aarch64()
        table = {0x1028: struct.pack("<3i", 0x1018 - 0x1028, 0x1020 - 0x1028,
                                     0x1024 - 0x1028)}
        memory = _FakeMemory(table)
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1014", "address": "0x1028", "entries": 3, "width": 4}
        ]
        assert cfg["complete"] is True

    def test_index_copied_from_the_bound_register_resolves(self):
        # cmp w0; b.hi; mov x8, x0; adr x9 (table); ldrsw x10, [x9, x8, lsl #2];
        # add x10, x9, x10; br x10. The load's index is the copy of the
        # bound register, and the combine pairs the load with the table
        # base before the br.
        records = [
            _record(0x1000, 4, mnemonic="cmp", immediates=(Immediate(value=2),),
                    regs_read=("x0",), arch="aarch64"),
            _record(0x1004, 4, InstructionKind.COND_BRANCH, target=0x1050,
                    mnemonic="b.hi", arch="aarch64"),
            _record(0x1008, 4, mnemonic="mov", regs_read=("x0",), regs_written=("x8",),
                    arch="aarch64"),
            _record(0x100C, 4, mnemonic="adr", regs_written=("x9",),
                    pc_relative_target=0x1030, arch="aarch64"),
            _record(0x1010, 4, mnemonic="ldrsw",
                    memory=(_mem(base="x9", index="x8", scale=4, signed=True, shift_op="lsl"),),
                    regs_read=("x9", "x8"), regs_written=("x10",), arch="aarch64"),
            _record(0x1014, 4, mnemonic="add", regs_read=("x10", "x9"),
                    regs_written=("x10",), arch="aarch64"),
            _record(0x1018, 4, InstructionKind.INDIRECT_JUMP, mnemonic="br",
                    regs_read=("x10",), arch="aarch64"),
            _record(0x101C, 4, mnemonic="b", arch="aarch64"),
            _record(0x1024, 4, mnemonic="b", arch="aarch64"),
            _record(0x1028, 4, mnemonic="b", arch="aarch64"),
            _record(0x1050, 4, InstructionKind.RETURN, arch="aarch64"),
        ]
        table = {0x1030: struct.pack("<3i", 0x101C - 0x1030, 0x1024 - 0x1030,
                                     0x1028 - 0x1030)}
        memory = _FakeMemory(table)
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1018", "address": "0x1030", "entries": 3, "width": 4}
        ]

    def test_unbounded_dispatch_stays_unresolved(self):
        records = _switch_records_aarch64()[2:]  # drop the cmp/b.hi pair
        memory = _FakeMemory({0x1028: struct.pack("<3i", 0, 0, 0)})
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1


def _tbb_records() -> list[Instruction]:
    """cmp r0, #2; bhi default; tbb [pc, r0]: the Thumb-2 byte table."""
    return [
        _record(0x1000, 2, mnemonic="cmp", immediates=(Immediate(value=2),),
                regs_read=("r0",), arch="arm32"),
        _record(0x1002, 2, InstructionKind.COND_BRANCH, target=0x100E, mnemonic="bhi",
                arch="arm32"),
        _record(0x1004, 2, InstructionKind.INDIRECT_JUMP, mnemonic="tbb",
                memory=(_mem(base="pc", index="r0", width=1),), isa_mode="thumb",
                arch="arm32"),
        _record(0x100A, 2, mnemonic="b", arch="arm32"),
        _record(0x100C, 2, mnemonic="b", arch="arm32"),
        _record(0x100E, 2, InstructionKind.RETURN, arch="arm32"),
    ]


class TestJumpTableARM32:
    def test_tbb_resolves(self):
        records = _tbb_records()
        # The PC the tbb reads is 0x1008; each byte entry scales by two.
        memory = _FakeMemory({0x1008: bytes([3, 1, 2])})
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1004", "address": "0x1008", "entries": 3, "width": 1}
        ]
        assert cfg["complete"] is True
        jump_edges = [(edge["src"], edge["dst"]) for edge in cfg["edges"]
                      if edge["kind"] == "jump_table"]
        assert len(jump_edges) == 3

    def test_unbounded_tbb_stays_unresolved(self):
        records = _tbb_records()[:1] + _tbb_records()[2:]  # drop the compare
        memory = _FakeMemory({0x1008: bytes([3, 1, 2])})
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    def test_ldr_pc_table_resolves(self):
        # ARM state: cmp r0, #1; bhi; ldr pc, [pc, r0, lsl #2]; word table.
        records = [
            _record(0x0FF8, 4, mnemonic="cmp", immediates=(Immediate(value=1),),
                    regs_read=("r0",), arch="arm32"),
            _record(0x0FFC, 4, InstructionKind.COND_BRANCH, target=0x1018,
                    mnemonic="bhi", arch="arm32"),
            _record(0x1000, 4, InstructionKind.INDIRECT_JUMP, mnemonic="ldr",
                    memory=(_mem(base="pc", index="r0", scale=4, width=4),),
                    isa_mode="arm", arch="arm32"),
            _record(0x1004, 4, mnemonic="b", arch="arm32"),
            _record(0x1010, 4, mnemonic="b", arch="arm32"),
            _record(0x1014, 4, mnemonic="b", arch="arm32"),
            _record(0x1018, 4, InstructionKind.RETURN, arch="arm32"),
        ]
        # The PC the ldr reads is 0x1008; entries are absolute targets.
        memory = _FakeMemory({0x1008: struct.pack("<2I", 0x1010, 0x1014)})
        cfg = build_function_cfg(records, 0x0FF8, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1000", "address": "0x1008", "entries": 2, "width": 4}
        ]

    def test_register_dispatch_resolves_through_thumb_parity(self):
        """The gcc thumb shape: adr, ldr.w, add, bx.

        The table entries carry the interworking parity bit, so every
        case edge must land on the aligned instruction start.
        """
        table_addr = 0x1008
        records = [
            _record(0x0FE0, 2, mnemonic="str",
                    memory=(_mem(base="r7", displacement=4,
                                 direction=MemoryDirection.WRITE),),
                    regs_read=("r7", "r0"), isa_mode="thumb", arch="arm32"),
            _record(0x0FE2, 2, mnemonic="ldr",
                    memory=(_mem(base="r7", displacement=4),), regs_read=("r7",),
                    regs_written=("r3",), isa_mode="thumb", arch="arm32"),
            _record(0x0FE4, 2, mnemonic="cmp", immediates=(Immediate(value=6),),
                    regs_read=("r3",), isa_mode="thumb", arch="arm32"),
            _record(0x0FE6, 2, InstructionKind.COND_BRANCH, target=0x1030,
                    mnemonic="bhi", isa_mode="thumb", arch="arm32"),
            _record(0x0FE8, 2, mnemonic="adr", regs_written=("r2",),
                    pc_relative_target=table_addr, isa_mode="thumb", arch="arm32"),
            _record(0x0FEA, 4, mnemonic="ldr.w",
                    memory=(_mem(base="r2", index="r3", scale=4, width=4),),
                    regs_read=("r2", "r3"), regs_written=("r3",),
                    isa_mode="thumb", arch="arm32"),
            _record(0x0FEE, 2, mnemonic="add", regs_read=("r3", "r2"),
                    regs_written=("r2",), isa_mode="thumb", arch="arm32"),
            _record(0x0FF0, 2, InstructionKind.INDIRECT_JUMP, mnemonic="bx",
                    regs_read=("r2",), isa_mode="thumb", arch="arm32"),
            _record(0x0FF2, 2, mnemonic="b", isa_mode="thumb", arch="arm32"),
            _record(0x1000, 2, mnemonic="b", isa_mode="thumb", arch="arm32"),
            _record(0x1010, 2, mnemonic="b", isa_mode="thumb", arch="arm32"),
            _record(0x1020, 2, mnemonic="b", isa_mode="thumb", arch="arm32"),
            _record(0x1030, 2, InstructionKind.RETURN, isa_mode="thumb", arch="arm32"),
        ]
        case_starts = [0x1000, 0x1010, 0x1020, 0x1030, 0x0FF2, 0x1000, 0x1010]
        memory = _FakeMemory({
            table_addr: struct.pack("<7i", *(start - table_addr | 1 for start in case_starts))
        })
        cfg = build_function_cfg(records, 0x0FE0, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0xff0", "address": "0x1008", "entries": 7, "width": 4}
        ]
        assert cfg["complete"] is True
        # Seven entries, five distinct case blocks: one edge per block.
        jump_edges = [edge for edge in cfg["edges"] if edge["kind"] == "jump_table"]
        assert len(jump_edges) == 5

    def test_register_dispatch_bound_on_other_register_stays_unresolved(self):
        records = [
            _record(0x0FE2, 2, mnemonic="ldr",
                    memory=(_mem(base="r7", displacement=4),), regs_read=("r7",),
                    regs_written=("r3",), isa_mode="thumb", arch="arm32"),
            _record(0x0FE4, 2, mnemonic="cmp", immediates=(Immediate(value=6),),
                    regs_read=("r4",), isa_mode="thumb", arch="arm32"),
            _record(0x0FE6, 2, InstructionKind.COND_BRANCH, target=0x1030,
                    mnemonic="bhi", isa_mode="thumb", arch="arm32"),
            _record(0x0FE8, 2, mnemonic="adr", regs_written=("r2",),
                    pc_relative_target=0x1008, isa_mode="thumb", arch="arm32"),
            _record(0x0FEA, 4, mnemonic="ldr.w",
                    memory=(_mem(base="r2", index="r3", scale=4, width=4),),
                    regs_read=("r2", "r3"), regs_written=("r3",),
                    isa_mode="thumb", arch="arm32"),
            _record(0x0FEE, 2, mnemonic="add", regs_read=("r3", "r2"),
                    regs_written=("r2",), isa_mode="thumb", arch="arm32"),
            _record(0x0FF0, 2, InstructionKind.INDIRECT_JUMP, mnemonic="bx",
                    regs_read=("r2",), isa_mode="thumb", arch="arm32"),
            _record(0x0FF2, 2, mnemonic="b", isa_mode="thumb", arch="arm32"),
        ]
        memory = _FakeMemory({0x1008: struct.pack("<7i", 1, 1, 1, 1, 1, 1, 1)})
        cfg = build_function_cfg(records, 0x0FE2, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    def test_tbh_records_the_table_form(self):
        records = [
            _record(0x1000, 2, mnemonic="cmp", immediates=(Immediate(value=0),),
                    regs_read=("r0",), arch="arm32"),
            _record(0x1002, 2, InstructionKind.COND_BRANCH, target=0x1010,
                    mnemonic="bhi", arch="arm32"),
            _record(0x1004, 2, InstructionKind.INDIRECT_JUMP, mnemonic="tbh",
                    memory=(_mem(base="pc", index="r0", scale=2, width=2),),
                    isa_mode="thumb", arch="arm32"),
            _record(0x100A, 2, mnemonic="b", arch="arm32"),
        ]
        memory = _FakeMemory({0x1008: struct.pack("<1H", 1)})
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_table_unresolved_count"] == 1  # entry misses a start


class TestModelKindsFromBytes:
    """The model kinds the disassembled committed bytes carry, per form."""

    @needs_disassembler
    def test_x86_forms(self):
        cases = [
            ("75 fd", "jne", "cond-branch"),
            ("e800000000", "call", "call"),
            ("ffe0", "jmp", "indirect-jump"),
            ("0f0b", "ud2", "trap"),
            ("c3", "ret", "return"),
        ]
        for hex_bytes, mnemonic, kind in cases:
            records = decode_function_bytes(
                bytes.fromhex(hex_bytes), address=0x1000,
                arch_target="x86_64-unknown-linux-gnu",
            )
            assert records[0].parsed is True, hex_bytes
            assert records[0].mnemonic == mnemonic, hex_bytes
            assert records[0].kind.value == kind, hex_bytes

    @needs_disassembler
    def test_aarch64_forms(self):
        cases = [
            ("41000054", "b.ne", "cond-branch", "#8"),
            ("400000b4", "cbz", "cond-branch", "x0, #8"),
            ("01000094", "bl", "call", "#4"),
            ("c0035fd6", "ret", "return", ""),
            ("200020d4", "brk", "trap", None),
            ("00011fd6", "br", "indirect-jump", "x8"),
        ]
        for hex_bytes, mnemonic, kind, operand in cases:
            records = decode_function_bytes(
                bytes.fromhex(hex_bytes), address=0x1000,
                arch_target="aarch64-unknown-linux-gnu",
            )
            assert records[0].mnemonic == mnemonic, hex_bytes
            assert records[0].kind.value == kind, hex_bytes
            if operand is not None:
                assert records[0].operand_text == operand, hex_bytes

    @needs_disassembler
    def test_arm32_thumb_forms(self):
        cases = [
            ("7047", "bx", "return", "lr"),
            ("02d1", "bne", "cond-branch", "#4"),
            ("08bd", "pop", "return", "{r3, pc}"),
            ("01b1", "cbz", "cond-branch", "r1, #0"),
            ("dfe801f0", "tbb", "indirect-jump", "[pc, r1]"),
        ]
        for hex_bytes, mnemonic, kind, operand in cases:
            records = decode_function_bytes(
                bytes.fromhex(hex_bytes), address=0x1000,
                arch_target="armv7-unknown-linux-gnueabihf", mode="thumb",
            )
            assert records[0].mnemonic == mnemonic, hex_bytes
            assert records[0].kind.value == kind, hex_bytes
            assert records[0].operand_text == operand, hex_bytes

    @needs_disassembler
    def test_arm32_it_block_guarded_return(self):
        # it eq; bxeq lr; bx lr: the guarded return is conditional and
        # keeps fall-through to the unconditional return that follows.
        records = decode_function_bytes(
            bytes.fromhex("08bf7047" + "7047"), address=0x1000,
            arch_target="armv7-unknown-linux-gnueabihf", mode="thumb",
        )
        guarded = records[1]
        assert guarded.mnemonic == "bxeq"
        assert guarded.kind.value == "return"
        assert guarded.conditional is True
        assert guarded.extras.condition == "eq"
        assert guarded.extras.in_it_block is True
        cfg = build_function_cfg(records, 0x1000)
        assert cfg["block_count"] == 2
        assert cfg["edge_count"] == 1
        assert cfg["edges"][0]["kind"] == "fallthrough"

    @needs_disassembler
    def test_riscv_forms(self):
        cases = [
            ("ef000000", "jal", "call"),
            ("67800000", "ret", "return"),
            ("8280", "ret", "return"),  # c.jr ra
            ("63050500", "beqz", "cond-branch"),
            ("01a1", "j", "jump"),  # c.j
        ]
        for hex_bytes, mnemonic, kind in cases:
            records = decode_function_bytes(
                bytes.fromhex(hex_bytes), address=0x1000,
                arch_target="riscv64-unknown-linux-gnu",
            )
            assert records[0].mnemonic == mnemonic, hex_bytes
            assert records[0].kind.value == kind, hex_bytes

    @needs_disassembler
    def test_riscv_tail_call_jr_is_not_a_return(self):
        # c.jr t0: the compressed register jump without ra is no return.
        records = decode_function_bytes(
            bytes.fromhex("0282"), address=0x1000,
            arch_target="riscv64-unknown-linux-gnu",
        )
        assert records[0].kind.value == "indirect-jump"

    @needs_disassembler
    def test_mips_delay_slot_forms(self):
        cases = [
            # (bytes, mnemonic, kind, conditional, has_delay_slot)
            ("0800e003", "jr", "return", False, True),  # jr $ra
            ("08002003", "jr", "indirect-jump", False, True),  # jr $t9
            ("02000911", "beq", "cond-branch", False, True),
            ("03000951", "beql", "cond-branch", False, True),
            ("0004000c", "jal", "call", False, True),
            ("00001105", "bgezal", "call", True, True),
            ("34002801", "teq", "trap", True, False),
        ]
        for hex_bytes, mnemonic, kind, conditional, delay_slot in cases:
            records = decode_function_bytes(
                bytes.fromhex(hex_bytes), address=0x1000,
                arch_target="mipsel-unknown-linux-gnu", cpu="mips32r2",
            )
            assert records[0].mnemonic == mnemonic, hex_bytes
            assert records[0].extras.has_delay_slot is delay_slot, hex_bytes
            assert records[0].kind.value == kind, hex_bytes
            assert records[0].conditional is conditional, hex_bytes

    @needs_disassembler
    def test_mips_delay_slot_block_shape(self):
        # jr $ra; nop: the slot ends the return's block, nothing follows.
        records = decode_function_bytes(
            bytes.fromhex("0800e003" + "00000000" + "00000000"), address=0x1000,
            arch_target="mipsel-unknown-linux-gnu", cpu="mips32r2",
        )
        cfg = build_function_cfg(records, 0x1000)
        assert cfg["block_count"] == 2
        assert cfg["blocks"][0]["instructions"] == 2
        assert cfg["edge_count"] == 0

    @needs_disassembler
    def test_ppc64_forms(self):
        cases = [
            ("2000804e", "blr", "return", None),
            ("2004804e", "bctr", "indirect-jump", None),
            ("00000048", "b", "jump", ".+0"),
            ("01000048", "bl", "call", ".+0"),
            ("2000204c", "bclr", "return", "1, 0"),  # bnelr: conditional return
        ]
        for hex_bytes, mnemonic, kind, operand in cases:
            records = decode_function_bytes(
                bytes.fromhex(hex_bytes), address=0x1000,
                arch_target="ppc64le-linux-gnu", cpu="pwr8",
            )
            assert records[0].mnemonic == mnemonic, hex_bytes
            assert records[0].kind.value == kind, hex_bytes
            if operand is not None:
                assert records[0].operand_text == operand, hex_bytes

    @needs_disassembler
    def test_ppc64_conditional_return_falls_through(self):
        records = decode_function_bytes(
            bytes.fromhex("2000204c" + "2000804e"), address=0x1000,
            arch_target="ppc64le-linux-gnu", cpu="pwr8",
        )
        cfg = build_function_cfg(records, 0x1000)
        assert cfg["block_count"] == 2
        assert cfg["edge_count"] == 1
        assert cfg["edges"][0]["kind"] == "fallthrough"


class TestFixtureGraphs:
    """The committed fixtures, parsed and judged end to end."""

    @needs_disassembler
    def test_x86_64_switch_resolves_and_connects(self):
        from blint.lib.binary import parse

        metadata = parse(
            "tests/data/memory-safety/bin/zig/linux-x86_64-gnu/plain-O2/"
            "binary__bin07_compiler_idioms.so",
            disassemble=True,
        )
        record = next(
            record
            for record in metadata["disassembled_functions"].values()
            if record.get("name") == "good_switch_slots"
        )
        cfg = record["cfg"]
        assert cfg["complete"] is True
        assert cfg["jump_tables"], "the switch dispatch table resolves"
        assert cfg["unreachable_block_count"] == 0

    @needs_disassembler
    def test_no_return_calls_end_blocks(self):
        from blint.lib.binary import parse

        metadata = parse("tests/data/plain-libc-demo.elf", disassemble=True)
        main = next(
            record
            for record in metadata["disassembled_functions"].values()
            if record.get("name") == "main"
        )
        cfg = main["cfg"]
        assert cfg["noreturn_call_count"] >= 1
        assert cfg["complete"] is True

    @needs_disassembler
    def test_arm32_jump_table_connects(self):
        from blint.lib.binary import parse

        metadata = parse("tests/data/android/liba4a_r2.so", disassemble=True)
        record = next(
            record
            for record in metadata["disassembled_functions"].values()
            if record.get("name") == "thumb_table_jump"
        )
        cfg = record["cfg"]
        assert cfg["jump_tables"], "the tbb table resolves"
        assert cfg["unreachable_block_count"] == 0


class TestGuardedArmTable:
    @needs_disassembler
    def test_ldrls_pc_table_resolves_from_its_own_condition(self):
        # ARM state: cmp r0, #2; ldrls pc, [pc, r0, lsl #2]; b default;
        # an inline three-word table (a $d span, so not in the listing);
        # three cases and the default.
        arch = "armv7-unknown-linux-gnueabihf"
        head = decode_function_bytes(bytes.fromhex("020050e3" "00f19f97" "030000ea"),
                                     address=0x1000, arch_target=arch, mode="arm")
        cases = decode_function_bytes(bytes.fromhex("1eff2fe1" * 4), address=0x1018,
                                      arch_target=arch, mode="arm")
        records = head + cases
        assert records[1].conditional and records[1].extras.condition == "ls"
        memory = _FakeMemory({0x100C: struct.pack("<3I", 0x1018, 0x101C, 0x1020)})
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1004", "address": "0x100c", "entries": 3, "width": 4}
        ]
        edges = {(edge["src"], edge["dst"], edge["kind"]) for edge in cfg["edges"]}
        # The guarded load falls through to the default branch when out of
        # range.
        assert (0, 1, "fallthrough") in edges
        assert cfg["complete"] is True

    @needs_disassembler
    def test_ldrhi_pc_is_not_an_in_range_guard(self):
        arch = "armv7-unknown-linux-gnueabihf"
        # ldrhi runs when the index is above the bound: no proof.
        head = decode_function_bytes(bytes.fromhex("020050e3" "00f19f87" "030000ea"),
                                     address=0x1000, arch_target=arch, mode="arm")
        cases = decode_function_bytes(bytes.fromhex("1eff2fe1" * 4), address=0x1018,
                                      arch_target=arch, mode="arm")
        memory = _FakeMemory({0x100C: struct.pack("<3I", 0x1018, 0x101C, 0x1020)})
        cfg = build_function_cfg(head + cases, 0x1000, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1


class TestCfgMemoryView:
    def test_elf_permissions(self):
        import lief

        from blint.lib.disassembler import _CfgMemoryView

        binary = lief.parse(
            "tests/data/memory-safety/bin/zig/linux-x86_64-gnu/plain-O2/"
            "binary__bin07_compiler_idioms.so"
        )
        view = _CfgMemoryView(binary)
        # Sections that are not loaded (the ELF header region at address 0
        # names .comment, .symtab and the debug sections) are never
        # read-only data.
        assert not view.is_read_only(0x10)
        rodata = binary.get_section(".rodata")
        assert view.is_read_only(rodata.virtual_address, 4)
        # A range that runs past the end of the section is not covered.
        assert not view.is_read_only(rodata.virtual_address, rodata.size + 4096 * 16)
        # .got.plt is written by the loader; .data.rel.ro is relocated.
        assert not view.is_read_only(binary.get_section(".got.plt").virtual_address)
        assert not view.is_read_only(binary.get_section(".data.rel.ro").virtual_address)

    def test_macho_page_zero_and_data_const(self):
        import lief

        from blint.lib.disassembler import _CfgMemoryView

        binary = lief.parse(
            "tests/data/memory-safety/bin/apple/macos-arm64/plain-O2/"
            "binary__bin07_compiler_idioms.dylib"
        )
        view = _CfgMemoryView(binary)
        text = binary.get_segment("__TEXT")
        assert view.is_read_only(text.virtual_address + 0x100)
        data_const = binary.get_segment("__DATA_CONST")
        if data_const is not None:
            assert not view.is_read_only(data_const.virtual_address)


def _decode(hex_bytes: str, arch: str, mode: str | None = None, drop: int = 0) -> list[Instruction]:
    """Decode bytes at FUNC_START, leaving out ``drop`` trailing records (table data)."""
    records = decode_function_bytes(bytes.fromhex(hex_bytes), address=FUNC_START,
                                    arch_target=arch, mode=mode)
    return records[: len(records) - drop] if drop else records


_A64 = "aarch64-unknown-linux-gnu"
_ARM = "armv7-unknown-linux-gnueabihf"
_THUMB = "thumbv7-unknown-linux-gnueabihf"


class TestBoundProofs:
    """The compare that bounds an index, read only as the hardware does."""

    @needs_disassembler
    def test_flagless_sub_keeps_the_compare(self):
        # cmp w0, #2; sub w1, w0, #100; b.hi default; adr x8, T;
        # ldrsw x9, [x8, w0, uxtw #2]; add x9, x8, x9; br x9; three cases;
        # default; T is the trailing word.
        records = _decode(
            "1f080071" "01900151" "08010054" "08010010" "0959a0b8" "0901098b" "20011fd6"
            "c0035fd6" "c0035fd6" "c0035fd6" "c0035fd6" "1f2003d5", _A64, drop=1)
        memory = _FakeMemory({0x102C: struct.pack("<3i", -16, -12, -8)})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1018", "address": "0x102c", "entries": 3, "width": 4}
        ]

    @needs_disassembler
    def test_flag_setting_subs_replaces_the_compare(self):
        # The same with subs w1, w0, #100: b.hi now tests w0 > 100.
        records = _decode(
            "1f080071" "01900171" "08010054" "08010010" "0959a0b8" "0901098b" "20011fd6"
            "c0035fd6" "c0035fd6" "c0035fd6" "c0035fd6" "1f2003d5", _A64, drop=1)
        memory = _FakeMemory({0x102C: struct.pack("<3i", -16, -12, -8)})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    @needs_disassembler
    def test_shifted_immediate_compare_is_read_shifted(self):
        # cmp x0, #1, lsl #12 bounds x0 by 4096, not by 1.
        records = _decode(
            "1f0440f1" "e8000054" "e8000010" "0979a0b8" "0901098b" "20011fd6"
            "c0035fd6" "c0035fd6" "c0035fd6" "1f2003d5", _A64, drop=1)
        assert records[0].extras.operand_shift == ("lsl", 12)
        memory = _FakeMemory({0x1024: struct.pack("<2i", -12, -8)})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    @needs_disassembler
    def test_ppc_sldi_amount_comes_first(self):
        from blint.lib.cfg import _step, _Values

        (record,) = _decode("64178378", "powerpc64le-unknown-linux-gnu")
        assert [i.value for i in record.immediates] == [2, 61]
        values = _Values(64)
        source = values.get("r4")
        _step(values, record, "ppc64le", None)
        assert values.scaled[values.reg["r3"]] == (source, 64, 4)


class TestArm32TableForms:
    @needs_disassembler
    def test_addls_pc_computed_branch_table(self):
        # cmp r0, #2; addls pc, pc, r0, lsl #2; b default; b c0; b c1; b c2;
        # c0..c2: bx lr; default: bx lr.
        records = _decode(
            "020050e3" "00f18f90" "050000ea" "010000ea" "010000ea" "010000ea"
            "1eff2fe1" "1eff2fe1" "1eff2fe1" "1eff2fe1", _ARM, "arm")
        cfg = build_function_cfg(records, FUNC_START, memory=_FakeMemory({}))
        assert cfg["jump_tables"] == [
            {"at": "0x1004", "address": "0x100c", "entries": 3, "width": 4}
        ]
        assert cfg["complete"] is True
        assert cfg["unreachable_block_count"] == 0

    @needs_disassembler
    def test_addhi_pc_is_not_an_in_range_guard(self):
        records = _decode(
            "020050e3" "00f18f80" "050000ea" "010000ea" "010000ea" "010000ea"
            "1eff2fe1" "1eff2fe1" "1eff2fe1" "1eff2fe1", _ARM, "arm")
        cfg = build_function_cfg(records, FUNC_START, memory=_FakeMemory({}))
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    @needs_disassembler
    def test_ldr_pc_through_an_adr_base(self):
        # cmp r0, #2; bhi default; adr r3, T; ldr pc, [r3, r0, lsl #2];
        # three cases; default; T.
        records = _decode(
            "020050e3" "0400008a" "10308fe2" "00f193e7"
            "1eff2fe1" "1eff2fe1" "1eff2fe1" "1eff2fe1" "00f020e3", _ARM, "arm", drop=1)
        memory = _FakeMemory({0x1020: struct.pack("<3I", 0x1010, 0x1014, 0x1018)})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x100c", "address": "0x1020", "entries": 3, "width": 4}
        ]

    @needs_disassembler
    def test_tbb_through_an_adr_base(self):
        # cmp r0, #2; bhi default; adr.w r3, T; tbb [r3, r0]; three cases;
        # default; T. The branch is relative to the tbb, not to the table.
        records = _decode(
            "0228" "06d8" "0ff20c03" "d3e800f0" "7047" "7047" "7047" "7047" "00bf" "00bf",
            _THUMB, "thumb", drop=2)
        memory = _FakeMemory({0x1014: bytes([0, 1, 2])})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x1008", "address": "0x1014", "entries": 3, "width": 1}
        ]
        assert cfg["unreachable_block_count"] == 0

    def test_subtracted_or_rotated_index_is_not_a_table(self):
        from blint.lib.cfg import _entry_load, _Values

        values = _Values(32)
        values.const[values.get("r3")] = 0x2000
        record = _record(0x1000, mnemonic="ldr", arch="arm32")
        assert _entry_load(values, record, _mem(base="r3", index="r0", scale=4)) is not None
        assert _entry_load(values, record, _mem(base="r3", index="r0", scale=4,
                                                offset_subtract=True)) is None
        assert _entry_load(values, record, _mem(base="r3", index="r0", scale=4,
                                                shift_op="ror")) is None


class TestFactInvalidation:
    @needs_disassembler
    def test_bit_test_store_clears_frame_slots(self):
        # bts dword ptr [rbp-0x40], eax may write anywhere from rbp-0x40
        # on, the bounded slot at rbp-0x24 included.
        code = _gcc_o0_switch_bytes(between=bytes.fromhex("0fab45c0"))
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        assert records[2].memory[0].address_unknown
        cfg = build_function_cfg(records, 0x1000, memory=_gcc_o0_switch_memory(code))
        assert cfg["jump_tables"] == []

    @needs_disassembler
    def test_syscall_forgets_registers_and_slots(self):
        code = _gcc_o0_switch_bytes(between=bytes.fromhex("0f05"))
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="x86_64-unknown-linux-gnu")
        cfg = build_function_cfg(records, 0x1000, memory=_gcc_o0_switch_memory(code))
        assert cfg["jump_tables"] == []

    @needs_disassembler
    def test_read_only_table_leaving_the_function_stays_unresolved(self):
        # cmp rdi, 2; ja +7; jmp [rdi*8 + 0x2000]; ret. The entries point
        # outside the function, so the jump is reported, not dropped.
        records = _decode("4883ff02" "7707" "ff24fd00200000" "c3", "x86_64-unknown-linux-gnu")
        memory = _FakeMemory({0x2000: struct.pack("<3Q", 0x5000, 0x5010, 0x5020)})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1
        assert cfg["complete"] is False

    def test_call_into_the_window_starts_a_block(self):
        records = [
            _record(0x1000, 4, InstructionKind.CALL, target=0x1008, mnemonic="call"),
            _record(0x1004, 4, mnemonic="mov"),
            _record(0x1008, 4, mnemonic="mov"),
            _record(0x100C, 4, InstructionKind.RETURN, mnemonic="ret"),
        ]
        cfg = build_function_cfg(records, FUNC_START)
        assert [block["start"] for block in cfg["blocks"]] == ["0x1000", "0x1008"]
        edges = {(edge["src"], edge["dst"], edge["kind"]) for edge in cfg["edges"]}
        assert edges == {(0, 1, "fallthrough")}


def _i386_pic_through_indirect(writer: str) -> tuple[list[Instruction], _FakeMemory]:
    """call thunk; add ebx, GOT; test ecx, ecx; je chain; jmp edx; <writer>;
    jmp chain; chain: mov eax, [esp+4]; cmp eax, 2; ja default;
    mov eax, [ebx+4*eax-0x1000]; add eax, ebx; jmp eax; cases; thunk."""
    if writer == "mov ebx, 0":
        hex_bytes = ("e82a000000" "81c3fb1f0000" "85c9" "7409" "ffe2" "bb00000000" "eb00"
                     "8b442404" "83f802" "770d" "8b848300f0ffff" "01d8" "ffe0" "c3c3c3"
                     "8b1c24c3")
        first_case = 0x102C
    else:
        hex_bytes = ("e826000000" "81c3fb1f0000" "85c9" "7405" "ffe2" "90" "eb00"
                     "8b442404" "83f802" "770d" "8b848300f0ffff" "01d8" "ffe0" "c3c3c3"
                     "8b1c24c3")
        first_case = 0x1028
    code = bytes.fromhex(hex_bytes)
    records = decode_function_bytes(code, address=0x1000, arch_target="i686-unknown-linux-gnu")
    got = 0x3000
    memory = _FakeMemory({
        0x2000: struct.pack("<3i", *(first_case + i - got for i in range(3))),
        0x1000: code,
    })
    return records, memory


class TestI386PicSeed:
    @needs_disassembler
    def test_seed_survives_an_unrelated_indirect_jump(self):
        records, memory = _i386_pic_through_indirect("nop")
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert [table["entries"] for table in cfg["jump_tables"]] == [3]

    @needs_disassembler
    def test_writer_reached_only_through_an_indirect_jump_drops_the_seed(self):
        # ``mov ebx, 0`` is reachable only through ``jmp edx``; the base
        # is no longer proven when the chain runs.
        records, memory = _i386_pic_through_indirect("mov ebx, 0")
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1

    @needs_disassembler
    def test_call_next_pop_base_resolves(self):
        # clang: call next; pop ebx; add ebx, GOT-delta; cmp ecx, 2; ja;
        # mov ecx, [ebx+4*ecx-0x1000]; add ecx, ebx; jmp ecx; three cases.
        code = bytes.fromhex("e800000000" "5b" "81c3fb1f0000" "83f902" "770d"
                             "8b8c8b00f0ffff" "01d9" "ffe1" "c3c3c3")
        records = decode_function_bytes(code, address=0x1000,
                                        arch_target="i686-unknown-linux-gnu")
        got = 0x1005 + 0x1FFB
        memory = _FakeMemory({0x2000: struct.pack("<3i", *(0x101C + i - got for i in range(3)))})
        cfg = build_function_cfg(records, 0x1000, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x101a", "address": "0x2000", "entries": 3, "width": 4}
        ]
        # The call's target is its own fall-through, not a block entry.
        assert cfg["blocks"][0]["start"] == "0x1000"
        assert cfg["unreachable_block_count"] == 0


class TestMipsReflexiveTrap:
    @needs_disassembler
    def test_teq_zero_zero_always_traps(self):
        # teq $zero, $zero (gcc's __builtin_trap); teq $zero, $5; jr $ra; nop.
        records = _decode("34000000" "34000500" "0800e003" "00000000",
                          "mips64el-unknown-linux-gnuabi64")
        assert not records[0].conditional
        assert records[1].conditional
        cfg = build_function_cfg(records, FUNC_START)
        # The first trap has no successor; the conditional one falls
        # through to the return, and both are unreachable from the entry.
        edges = {(edge["src"], edge["dst"], edge["kind"]) for edge in cfg["edges"]}
        assert edges == {(1, 2, "fallthrough")}
        assert cfg["unreachable_block_count"] == 2

    def test_text_parser_agrees(self):
        from blint.lib.memsafe.isa.mips_parser import parse_mips

        assert not parse_mips("teq\t$zero, $zero", arch="mips64el").conditional
        assert not parse_mips("tge\t$5, $5, 7", arch="mips64el").conditional
        assert parse_mips("teq\t$zero, $5", arch="mips64el").conditional
        assert parse_mips("tne\t$zero, $zero", arch="mips64el").conditional


class TestMipsWindowEnd:
    class _Line:
        def __init__(self, text: str) -> None:
            self.assembly = text

    def test_delay_slot_nop_stays_in_the_window(self):
        from blint.lib.disassembler import _find_function_end_index

        line = self._Line
        # ld $25; bal terminate; nop (the slot); nop (padding).
        body = [line("ld $25, -32472($gp)"), line("bal 1672"), line("nop"), line("nop")]
        arch = "mips64el-unknown-linux-gnuabi64"
        assert _find_function_end_index(body, has_exact_size=True, arch_target=arch) == 2
        returning = [line("move $sp, $fp"), line("jr $ra"), line("nop"), line("nop")]
        assert _find_function_end_index(returning, has_exact_size=False, arch_target=arch) == 2
        # Elsewhere a trailing nop is padding as before.
        x86 = [line("call 0x10"), line("ret"), line("nop")]
        assert _find_function_end_index(x86, has_exact_size=True, arch_target="x86_64") == 1


class TestZeroExtendedIndex:
    @needs_disassembler
    def test_32_bit_bound_covers_the_zero_extended_register(self):
        # movzx edx, [rax+1]; add edx, -65; cmp edx, 2; ja default;
        # lea rsi, [rip+T]; movsxd rdx, [rsi+4*rdx]; add rdx, rsi; jmp rdx.
        # The 32-bit add clears the upper half of rdx, so edx <= 2 bounds rdx.
        records = _decode(
            "0fb65001" "83c2bf" "83fa02" "7713" "488d350d000000" "48631496" "4801f2" "ffe2"
            "c3c3c3c3" "90", "x86_64-unknown-linux-gnu", drop=1)
        memory = _FakeMemory({0x1020: struct.pack("<3i", -4, -3, -2)})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == [
            {"at": "0x101a", "address": "0x1020", "entries": 3, "width": 4}
        ]

    @needs_disassembler
    def test_16_bit_write_keeps_the_upper_bits(self):
        # add dx, -65 leaves bits 16..63 of rdx as they were.
        records = _decode(
            "0fb65001" "6683c2bf" "6683fa02" "7713" "488d350d000000" "48631496" "4801f2" "ffe2"
            "c3c3c3c3" "90", "x86_64-unknown-linux-gnu", drop=1)
        # The lea names 0x1022; the cases are 0x101e..0x1020.
        assert records[4].address_operand.pc_relative_address == 0x1022
        memory = _FakeMemory({0x1022: struct.pack("<3i", -4, -3, -2)})
        cfg = build_function_cfg(records, FUNC_START, memory=memory)
        assert cfg["jump_tables"] == []
        assert cfg["jump_table_unresolved_count"] == 1
