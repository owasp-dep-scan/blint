from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import lief
import pytest

from blint.lib import disassembler as disassembler_module
from blint.lib.binary import parse
from blint.lib.disassembler import (
    _analyze_instructions,
    _classify_function,
    _extract_register_usage,
    _is_macos_system_symbol_name,
    _macho_layout,
    _macho_names_no_code,
    _resolve_direct_calls,
    _should_skip_symbol_list_for_disassembly,
    _to_nyxstone_triple,
    disassemble_functions,
)


@pytest.mark.parametrize(
    "triple,expected",
    [
        # MachO / PE triples are remapped to an ELF-compatible triple because
        # Nyxstone only initializes the ELF MC layer.
        ("aarch64-apple-macosx", "aarch64-unknown-linux-gnu"),
        ("arm64-apple-ios", "arm64-unknown-linux-gnu"),
        ("x86_64-apple-macosx", "x86_64-unknown-linux-gnu"),
        ("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"),
        ("i686-pc-windows-msvc", "i686-unknown-linux-gnu"),
        ("aarch64-apple-macosx-macho", "aarch64-unknown-linux-gnu"),
        # ELF triples and bare architectures pass through unchanged.
        ("aarch64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"),
        ("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"),
        ("aarch64", "aarch64"),
        ("mipsel-unknown-linux-musl", "mipsel-unknown-linux-musl"),
        ("aarch64-unknown-linux-android", "aarch64-unknown-linux-android"),
        ("", ""),
    ],
)
def test_to_nyxstone_triple(triple, expected):
    assert _to_nyxstone_triple(triple) == expected


def test_extract_register_usage_mov():
    instr_asm = "mov rax, rbx"
    regs_read, regs_written = _extract_register_usage(instr_asm)
    assert set(regs_read) == {"rbx"}
    assert set(regs_written) == {"rax"}


def test_extract_register_usage_arith():
    instr_asm = "add rax, rcx"
    regs_read, regs_written = _extract_register_usage(instr_asm)
    assert set(regs_read) == {"rax", "rcx"}
    assert set(regs_written) == {"rax"}


def test_extract_register_usage_cmp():
    instr_asm = "cmp rdi, 5"
    regs_read, regs_written = _extract_register_usage(instr_asm, None, "x86_64")
    assert set(regs_read) == {"rdi"}
    assert set(regs_written) == set()


def test_extract_register_usage_lea():
    instr_asm = "lea r8, [rbx + r9 * 2 + 10]"
    regs_read, regs_written = _extract_register_usage(instr_asm)
    assert set(regs_read) == {"rbx", "r9"}
    assert set(regs_written) == {"r8"}


def test_extract_register_usage_mixed_case_percent_prefixed():
    instr_asm = "MOV %RAX, %RBX"
    regs_read, regs_written = _extract_register_usage(instr_asm)
    assert set(regs_read) == {"rbx"}
    assert set(regs_written) == {"rax"}


def test_extract_register_usage_push_pop():
    instr_asm_push = "push rax"
    regs_read_push, regs_written_push = _extract_register_usage(instr_asm_push, {}, "x86_64")
    assert "rsp" in regs_read_push
    assert "rsp" in regs_written_push
    instr_asm_pop = "pop rbx"
    regs_read_pop, regs_written_pop = _extract_register_usage(instr_asm_pop, {}, "x86_64")
    assert "rsp" in regs_read_pop
    assert "rsp" in regs_written_pop


def test_extract_register_usage_call():
    instr_asm = "call 0x123456"
    regs_read, regs_written = _extract_register_usage(instr_asm, {}, "x86_64")
    cc_regs = {"rsi", "rcx", "r9", "r10", "rax", "rdi", "r8", "r11", "rdx"}
    assert set(regs_written) == cc_regs
    assert set(regs_read) == set()
    instr_asm_indirect = "blr x12"
    regs_read_indirect, regs_written_indirect = _extract_register_usage(
        instr_asm_indirect, {}, "aarch64"
    )
    assert "x12" in regs_read_indirect
    assert set(regs_written_indirect) == {"x30"}
    instr_asm_pop = "pop ebx"
    regs_read_pop, regs_written_pop = _extract_register_usage(instr_asm_pop, {}, "x86")
    assert "esp" in regs_read_pop
    assert "esp" in regs_written_pop


def test_extract_register_usage_invalid():
    regs_read, regs_written = _extract_register_usage("")
    assert regs_read == []
    assert regs_written == []
    regs_read, regs_written = _extract_register_usage(None)
    assert regs_read == []
    assert regs_written == []
    instr_asm = "??? invalid_instruction ???"
    regs_read, regs_written = _extract_register_usage(instr_asm)
    assert regs_read == []
    assert regs_written == []


@pytest.fixture
def mock_instructions():
    instrs = []
    instr1 = MagicMock()
    instr1.assembly = "mov rax, 10"
    instr1.address = 0x1000
    instrs.append(instr1)
    instr2 = MagicMock()
    instr2.assembly = "add rax, rbx"
    instr2.address = 0x1003
    instrs.append(instr2)
    instr3 = MagicMock()
    instr3.assembly = "call 0x2000"
    instr3.address = 0x1006
    instrs.append(instr3)
    instr4 = MagicMock()
    instr4.assembly = "call rcx"
    instr4.address = 0x100B
    instrs.append(instr4)
    instr5 = MagicMock()
    instr5.assembly = "ret"
    instr5.address = 0x1010
    instrs.append(instr5)
    instr6 = MagicMock()
    instr6.assembly = "je 0xFF0"
    instr6.address = 0x1011
    instrs.append(instr6)
    instr7 = MagicMock()
    instr7.assembly = "bl #977140"
    instr7.address = 0x1017
    instrs.append(instr7)
    return instrs


def test_analyze_instructions_basic(mock_instructions):
    instr_addresses = [i.address for i in mock_instructions]
    func_addr = 0x1000
    next_func_addr_in_sec = 0x2000
    (
        metrics,
        _mnemonics,
        has_indirect_call,
        _has_loop,
        regs_read,
        regs_written,
        instrs_with_regs,
        _,
        _,
        _,
        _,
    ) = _analyze_instructions(
        mock_instructions,
        func_addr,
        next_func_addr_in_sec,
        instr_addresses,
        {},
        "x86_64",
    )
    assert metrics["call_count"] == 2
    assert metrics["arith_count"] == 1
    assert metrics["ret_count"] == 1
    assert metrics["conditional_jump_count"] == 1
    assert "rax" in regs_read
    assert "rbx" in regs_read
    assert "rcx" in regs_read
    assert "rax" in regs_written
    assert has_indirect_call == True
    assert len(instrs_with_regs) == 5
    assert "rax" in instrs_with_regs[0]["regs_written"]
    assert instrs_with_regs[1]["regs_read"] == ["rax", "rbx"]
    assert "rcx" in instrs_with_regs[3]["regs_read"]
    cc_regs = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
    assert cc_regs.issubset(set(instrs_with_regs[3]["regs_written"]))


def _printed(address, assembly, size):
    """A record shaped as nyxstone returns it: text, address and encoding."""
    instr = MagicMock()
    instr.assembly = assembly
    instr.address = address
    instr.bytes = bytes(size)
    return instr


@pytest.mark.parametrize(
    "arch, listing, expected",
    [
        # x86 prints the distance from the end of the branch.
        ("x86_64", [(0x1000, "inc eax", 2), (0x1002, "jne -4", 2)], True),
        ("x86_64", [(0x1000, "inc eax", 2), (0x1002, "jmp -4", 2)], True),
        ("x86_64", [(0x1000, "jmp -2", 2)], True),
        ("x86_64", [(0x1000, "je 2", 2), (0x1002, "inc eax", 2), (0x1004, "ret", 1)], False),
        # Two bytes back from the end of the branch is its own start, but
        # three lands between instructions.
        ("x86_64", [(0x1000, "inc eax", 2), (0x1002, "jne -3", 2)], False),
        ("x86_64", [(0x1000, "inc eax", 2), (0x1002, "jne -64", 2)], False),
        ("x86_64", [(0x1000, "inc eax", 2), (0x1002, "jmp rax", 2)], False),
        # AArch64 prints the distance from the start of the branch.
        ("aarch64", [(0x1000, "sub w1, w1, #1", 4), (0x1004, "cbnz w1, #-4", 4)], True),
        ("aarch64", [(0x1000, "nop", 4), (0x1004, "tbnz w0, #3, #-4", 4)], True),
        ("aarch64", [(0x1000, "nop", 4), (0x1004, "b.le #-4", 4)], True),
        ("aarch64", [(0x1000, "nop", 4), (0x1004, "b #-4", 4)], True),
        ("aarch64", [(0x1000, "cbz x0, #8", 4), (0x1004, "nop", 4), (0x1008, "ret", 4)], False),
        ("aarch64", [(0x1000, "nop", 4), (0x1004, "bl #-4", 4)], False),
    ],
)
def test_analyze_instructions_loop_detection(arch, listing, expected):
    instrs = [_printed(*entry) for entry in listing]
    result = _analyze_instructions(
        instrs, 0x1000, 0x1100, [i.address for i in instrs], arch_target=arch
    )
    assert result[3] is expected


@pytest.mark.parametrize(
    "mnemonic",
    ["b.eq", "b.ne", "b.hs", "b.lo", "b.mi", "b.vs", "b.hi", "b.ge", "b.lt", "b.gt"]
    + ["b.le", "b.al", "bc.eq", "beq", "cbz", "tbnz"],
)
def test_aarch64_conditional_branches_are_counted(mnemonic):
    instr = _printed(0x1000, f"{mnemonic} #8", 4)
    metrics = _analyze_instructions(
        [instr], 0x1000, 0x1100, [0x1000], arch_target="aarch64"
    )[0]
    assert metrics["conditional_jump_count"] == 1
    assert metrics["jump_count"] == 0


@pytest.mark.parametrize(
    "assembly", ["b #8", "bl #8", "br x8", "bic x0, x1, x2", "bfi w0, w1, #0, #8", "brk #1"]
)
def test_aarch64_other_b_mnemonics_are_not_conditional(assembly):
    metrics = _analyze_instructions(
        [_printed(0x1000, assembly, 4)], 0x1000, 0x1100, [0x1000], arch_target="aarch64"
    )[0]
    assert metrics["conditional_jump_count"] == 0


def _macho_with_layout():
    """__TEXT with a header gap, __text, a custom section and constants, then __DATA."""

    def section(address, size, flags=0):
        return SimpleNamespace(virtual_address=address, size=size, flags=flags)

    def segment(address, size, protection, sections):
        return SimpleNamespace(
            virtual_address=address,
            virtual_size=size,
            init_protection=protection,
            sections=sections,
        )

    return SimpleNamespace(
        segments=[
            segment(
                0x100000000,
                0x1000,
                5,
                [section(0x100000400, 0x100, 0x80000400), section(0x100000500, 0x100)],
            ),
            segment(0x100001000, 0x1000, 3, [section(0x100001000, 0x100)]),
            segment(0x100002000, 0x1000, 5, []),
            segment(0x100003000, 0x1000, 1, []),
        ]
    )


@pytest.mark.parametrize(
    "address, names_no_code",
    [
        # The Mach-O header, and the padding after the last section.
        (0x100000000, True),
        (0x100000800, True),
        # A data symbol in a segment that cannot execute.
        (0x100001000, True),
        (0x100003000, True),
        # __text, and a custom code section without instruction flags.
        (0x100000400, False),
        (0x100000500, False),
        # An executable segment without sections, and an unmapped address.
        (0x100002000, False),
        (0x200000000, False),
    ],
)
def test_macho_addresses_that_cannot_start_a_function(address, names_no_code):
    layout = _macho_layout(_macho_with_layout())
    assert _macho_names_no_code(layout, address) is names_no_code


def test_apple_proprietary_instruction_detection():
    func_addr = 0x1000
    next_func_addr_in_sec = 0x2000
    instr1_corrected = MagicMock()
    instr1_corrected.assembly = ".inst 0x00201420"
    instr1_corrected.address = 0x1000
    instr1_corrected.bytes = (0x00201420).to_bytes(4, "little")
    instrs_corrected = [instr1_corrected]
    instr_addresses_corrected = [0x1000]
    mock_macho = MagicMock(spec=lief.MachO.Binary)
    (
        _metrics,
        _mnemonics,
        _has_indirect_call,
        _has_loop,
        _,
        _,
        _,
        _,
        proprietary_instructions,
        _,
        _,
    ) = _analyze_instructions(
        instrs_corrected,
        func_addr,
        next_func_addr_in_sec,
        instr_addresses_corrected,
        parsed_obj=mock_macho,
        arch_target="aarch64",
    )
    assert proprietary_instructions == ["GuardedMode"]


def test_apple_sreg_interaction_msr():
    func_addr = 0x1000
    next_func_addr_in_sec = 0x2000
    instr = MagicMock()
    instr.assembly = "msr s3_6_c15_c1_0, x0"
    instr.address = 0x1004
    instr.bytes = b"\x00\x00\x00\x00"
    instructions = [instr]
    instr_addresses = [instr.address]
    mock_macho = MagicMock(spec=lief.MachO.Binary)
    (_, _, _, _, _, _, _, _, proprietary_instructions, sreg_interactions, _) = (
        _analyze_instructions(
            instructions,
            func_addr,
            next_func_addr_in_sec,
            instr_addresses,
            parsed_obj=mock_macho,
            arch_target="aarch64",
        )
    )
    assert proprietary_instructions == []
    assert sreg_interactions == ["SPRR_CONTROL"]


def test_apple_sreg_interaction_mrs():
    func_addr = 0x1000
    next_func_addr_in_sec = 0x2000
    instr = MagicMock()
    instr.assembly = "mrs x1, s3_6_c15_c1_0"
    instr.address = 0x1008
    instr.bytes = b"\x00\x00\x00\x00"
    instructions = [instr]
    instr_addresses = [instr.address]
    mock_macho = MagicMock(spec=lief.MachO.Binary)
    (_, _, _, _, _, _, _, _, proprietary_instructions, sreg_interactions, _) = (
        _analyze_instructions(
            instructions,
            func_addr,
            next_func_addr_in_sec,
            instr_addresses,
            parsed_obj=mock_macho,
            arch_target="aarch64",
        )
    )
    assert proprietary_instructions == []
    assert sreg_interactions == ["SPRR_CONTROL"]


def test_classify_function_plt_thunk():
    metrics = {
        "jump_count": 1,
        "conditional_jump_count": 0,
        "call_count": 0,
        "ret_count": 0,
        "arith_count": 0,
        "shift_count": 0,
        "xor_count": 0,
    }
    instruction_count = 3
    plain_assembly_text = "jmp qword ptr [rip + 0x1234]\npush 0x1\njmp 0x123456"
    has_system_call = False
    has_indirect_call = False

    ftype = _classify_function(
        metrics,
        instruction_count,
        plain_assembly_text,
        has_system_call,
        has_indirect_call,
    )
    assert ftype == "PLT_Thunk"


def test_classify_function_simple_return():
    metrics = {
        "jump_count": 0,
        "conditional_jump_count": 0,
        "call_count": 0,
        "ret_count": 1,
        "arith_count": 0,
        "shift_count": 0,
        "xor_count": 0,
    }
    instruction_count = 1
    plain_assembly_text = "ret"
    has_system_call = False
    has_indirect_call = False

    ftype = _classify_function(
        metrics,
        instruction_count,
        plain_assembly_text,
        has_system_call,
        has_indirect_call,
    )
    assert ftype == "Simple_Return"


def test_classify_function_has_syscalls():
    metrics = {
        "jump_count": 0,
        "conditional_jump_count": 0,
        "call_count": 0,
        "ret_count": 0,
        "arith_count": 0,
        "shift_count": 0,
        "xor_count": 0,
    }
    instruction_count = 10
    plain_assembly_text = "mov rax, 1\nsyscall"
    has_system_call = True
    has_indirect_call = False

    ftype = _classify_function(
        metrics,
        instruction_count,
        plain_assembly_text,
        has_system_call,
        has_indirect_call,
    )
    assert ftype == "Has_Syscalls"


def test_classify_function_has_indirect_calls():
    metrics = {
        "jump_count": 0,
        "conditional_jump_count": 0,
        "call_count": 0,
        "ret_count": 0,
        "arith_count": 0,
        "shift_count": 0,
        "xor_count": 0,
    }
    instruction_count = 5
    plain_assembly_text = "call rax\nmov rbx, 1"
    has_system_call = False
    has_indirect_call = True

    ftype = _classify_function(
        metrics,
        instruction_count,
        plain_assembly_text,
        has_system_call,
        has_indirect_call,
    )
    assert ftype == "Has_Indirect_Calls"


def test_classify_function_has_conditional_jumps():
    metrics = {
        "jump_count": 0,
        "conditional_jump_count": 2,
        "call_count": 0,
        "ret_count": 0,
        "arith_count": 0,
        "shift_count": 0,
        "xor_count": 0,
    }
    instruction_count = 15
    plain_assembly_text = "cmp rax, rbx\nje label\n..."
    has_system_call = False
    has_indirect_call = False

    ftype = _classify_function(
        metrics,
        instruction_count,
        plain_assembly_text,
        has_system_call,
        has_indirect_call,
    )
    assert ftype == "Has_Conditional_Jumps"


def test_classify_function_unknown():
    metrics = {
        "jump_count": 0,
        "conditional_jump_count": 0,
        "call_count": 1,
        "ret_count": 1,
        "arith_count": 2,
        "shift_count": 0,
        "xor_count": 0,
    }
    instruction_count = 20
    plain_assembly_text = "mov rax, rbx\nadd rax, 1\n..."
    has_system_call = False
    has_indirect_call = False

    ftype = _classify_function(
        metrics,
        instruction_count,
        plain_assembly_text,
        has_system_call,
        has_indirect_call,
    )
    assert ftype == ""


def test_resolve_direct_calls_supports_callq_and_symbol_decorations():
    instr = MagicMock()
    instr.assembly = "callq 0x2000 <helper@plt>"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls([instr], {0x2000: "helper"}, "x86_64")

    assert direct_calls == ["helper"]
    assert direct_targets == [
        {
            "target_name": "helper",
            "target_address": "0x2000",
            "target_address_candidates": ["0x2000"],
            "raw_operand": "0x2000",
            "kind": "direct",
            # The emitting instruction's line index, so the call-site
            # recovery can resolve by site where operand text collides.
            "site_index": 0,
        }
    ]


def test_resolve_direct_calls_preserves_unresolved_raw_target():
    instr = MagicMock()
    instr.assembly = "callq std::rt::lang_start"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls([instr], {}, "x86_64")

    assert direct_calls == ["std::rt::lang_start"]
    assert direct_targets == [
        {
            "target_name": "std::rt::lang_start",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "std::rt::lang_start",
            "kind": "direct",
            "site_index": 0,
        }
    ]


def test_resolve_direct_calls_extracts_symbol_from_bracket_annotation():
    instr = MagicMock()
    instr.assembly = "callq qword ptr [rip + 0x10] <std::panicking::begin_panic_handler>"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls([instr], {}, "x86_64")

    assert direct_calls == []
    assert direct_targets[0]["target_name"] == "std::panicking::begin_panic_handler"


def test_resolve_direct_calls_tailcall_from_final_jump():
    call_instr = MagicMock()
    call_instr.assembly = "callq 0x2000 <helper>"
    call_instr.address = 0x1000
    call_instr.bytes = b"\x90\x90"

    tail_instr = MagicMock()
    tail_instr.assembly = "jmp 0x3000 <tail_target>"
    tail_instr.address = 0x1002
    tail_instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [call_instr, tail_instr], {0x2000: "helper", 0x3000: "tail_target"}, "x86_64"
    )

    assert "helper" in direct_calls
    assert any(t.get("kind") == "tailcall" for t in direct_targets)


def test_resolve_direct_calls_indirect_hint_from_register_tracking():
    load_instr = MagicMock()
    load_instr.assembly = "mov rax, 0x2000 <helper>"
    load_instr.address = 0x1000
    load_instr.bytes = b"\x90\x90"

    call_instr = MagicMock()
    call_instr.assembly = "call rax"
    call_instr.address = 0x1002
    call_instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [load_instr, call_instr], {0x2000: "helper"}, "x86_64"
    )

    assert direct_calls == []
    assert any(t.get("kind") == "indirect_hint" for t in direct_targets)


def test_resolve_direct_calls_does_not_treat_register_as_symbol():
    instr = MagicMock()
    instr.assembly = "call rcx"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls([instr], {}, "x86_64")

    assert direct_calls == []
    assert direct_targets == []


def test_disassemble_functions_skips_unknown_windows_target_before_nyxstone(
    monkeypatch,
):
    monkeypatch.setattr(disassembler_module, "NYXSTONE_AVAILABLE", True)

    def _unexpected_nyxstone(*_args, **_kwargs):
        raise AssertionError("Nyxstone should not be initialized for unknown targets")

    monkeypatch.setattr(disassembler_module, "Nyxstone", _unexpected_nyxstone, raising=False)

    result = disassemble_functions(None, {"llvm_target_tuple": "unknown-pc-windows-msvc"})

    assert result == {}


def test_extract_register_usage_cmov():
    instr_asm = "cmovne rax, rbx"
    regs_read, regs_written = _extract_register_usage(instr_asm)
    assert set(regs_read) == {"rbx"}
    assert set(regs_written) == {"rax"}


def test_extract_register_usage_xadd():
    instr_asm = "xadd rcx, rdx"
    regs_read, regs_written = _extract_register_usage(instr_asm)
    assert set(regs_read) == {"rcx", "rdx"}
    assert set(regs_written) == {"rcx", "rdx"}


def test_extract_register_usage_bsf():
    instr_asm = "bsf eax, [rsi]"
    regs_read, regs_written = _extract_register_usage(instr_asm)
    assert set(regs_read) == {"rsi"}
    assert set(regs_written) == {"eax"}


def test_extract_register_usage_mips_addiu():
    instr_asm = "addiu $sp, $sp, -32"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == {"$sp"}
    assert set(regs_written) == {"$sp"}


def test_extract_register_usage_mips_sw():
    instr_asm = "sw $ra, 28($sp)"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == {"$ra", "$sp"}
    assert set(regs_written) == set()


def test_extract_register_usage_mips_lw():
    instr_asm = "lw $gp, 24($sp)"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == {"$sp"}
    assert set(regs_written) == {"$gp"}


def test_extract_register_usage_mips_move():
    instr_asm = "move $t9, $ra"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == {"$ra"}
    assert set(regs_written) == {"$t9"}


def test_extract_register_usage_aarch64_store_pair_writeback():
    instr_asm = "stp x29, x30, [sp, #-16]!"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="aarch64")
    assert set(regs_read) == {"sp", "x29", "x30"}
    assert set(regs_written) == {"sp"}


def test_extract_register_usage_mips_3_operand():
    instr_asm = "addu $v0, $t0, $t1"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == {"$t0", "$t1"}
    assert set(regs_written) == {"$v0"}


def test_extract_register_usage_mips_branch():
    instr_asm = "bne $a0, $a1, 0x1234"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == {"$a0", "$a1"}
    assert set(regs_written) == set()


def test_extract_register_usage_mips_implicit():
    instr_asm = "jal 0x400000"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == set()
    assert set(regs_written) == {"$ra"}

    instr_asm = "jr $ra"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == {"$ra"}
    assert set(regs_written) == set()

    instr_asm = "mflo $v0"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert "lo" in regs_read
    assert "$v0" in regs_written

    instr_asm = "mult $a0, $a1"
    regs_read, regs_written = _extract_register_usage(instr_asm, arch_target="mipsel")
    assert set(regs_read) == {"$a0", "$a1"}
    assert set(regs_written) == {"hi", "lo"}


def test_analyze_instructions_pac_detection():
    func_addr = 0x1000
    next_func_addr_in_sec = 0x2000
    instrs = []
    instr1 = MagicMock()
    instr1.assembly = "pacibsp"
    instr1.address = 0x1000
    instrs.append(instr1)
    instr_addresses = [i.address for i in instrs]
    (*_, has_pac) = _analyze_instructions(
        instrs, func_addr, next_func_addr_in_sec, instr_addresses, {}, "aarch64"
    )
    assert has_pac is True
    instrs = []
    instr1 = MagicMock()
    instr1.assembly = "mov x0, x1"
    instr1.address = 0x1000
    instrs.append(instr1)
    instr_addresses = [i.address for i in instrs]
    (*_, has_pac) = _analyze_instructions(
        instrs, func_addr, next_func_addr_in_sec, instr_addresses, {}, "aarch64"
    )
    assert has_pac is False


def test_resolve_direct_calls_x86_decimal_operand_prefers_relative_target():
    instr = MagicMock()
    instr.assembly = "call 16"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls([instr], {0x1012: "helper"}, "x86_64")

    assert direct_calls == ["helper"]
    assert direct_targets == [
        {
            "target_name": "helper",
            "target_address": "0x1012",
            "target_address_candidates": ["0x1012", "0x10"],
            "raw_operand": "16",
            "kind": "direct",
            "site_index": 0,
        }
    ]


def test_resolve_direct_calls_memory_operand_is_indirect_hint():
    instr = MagicMock()
    instr.assembly = "callq qword ptr [rip + 0x10]"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls([instr], {}, "x86_64")

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [rip + 0x10]",
            "kind": "indirect_hint",
            "site_index": 0,
        }
    ]


def test_resolve_direct_calls_memory_operand_recovers_rip_slot_symbol():
    instr = MagicMock()
    instr.assembly = "callq qword ptr [rip + 0x10]"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls([instr], {0x1012: "puts"}, "x86_64")

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "puts",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [rip + 0x10]",
            "kind": "indirect_hint",
            "site_index": 0,
        }
    ]


def test_resolve_direct_calls_memory_operand_recovers_rip_slot_symbol_without_spaces():
    instr = MagicMock()
    instr.assembly = "callq qword ptr [rip+0x10]"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls([instr], {0x1012: "puts"}, "x86_64")

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "puts",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [rip+0x10]",
            "kind": "indirect_hint",
            "site_index": 0,
        }
    ]


def test_resolve_direct_calls_memory_operand_recovers_symbol_from_register_plus_disp():
    mov_instr = MagicMock()
    mov_instr.assembly = "mov rax, qword ptr [rip + 0x10]"
    mov_instr.address = 0x1000
    mov_instr.bytes = b"\x90\x90"

    call_instr = MagicMock()
    call_instr.assembly = "callq qword ptr [rax + 0x8]"
    call_instr.address = 0x1002
    call_instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [mov_instr, call_instr], {0x101A: "puts"}, "x86_64-pc-windows-msvc"
    )

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "puts",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [rax + 0x8]",
            "kind": "indirect_hint",
            "site_index": 1,
        }
    ]


def test_resolve_direct_calls_memory_operand_recovers_symbol_from_percent_register_base():
    mov_instr = MagicMock()
    mov_instr.assembly = "mov rax, 0x2000 <helper>"
    mov_instr.address = 0x1000
    mov_instr.bytes = b"\x90\x90"

    call_instr = MagicMock()
    call_instr.assembly = "callq qword ptr [%rax]"
    call_instr.address = 0x1002
    call_instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [mov_instr, call_instr], {0x2000: "helper"}, "x86_64-pc-windows-msvc"
    )

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "helper",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [%rax]",
            "kind": "indirect_hint",
            "site_index": 1,
        }
    ]


def test_resolve_direct_calls_memory_operand_recovers_symbol_from_r12_plus_disp():
    mov_instr = MagicMock()
    mov_instr.assembly = "mov r12, qword ptr [rip + 0x20]"
    mov_instr.address = 0x2000
    mov_instr.bytes = b"\x90\x90"

    call_instr = MagicMock()
    call_instr.assembly = "callq qword ptr [r12 + 72]"
    call_instr.address = 0x2002
    call_instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [mov_instr, call_instr], {0x206A: "dispatch_target"}, "x86_64-pc-windows-msvc"
    )

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "dispatch_target",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [r12 + 72]",
            "kind": "indirect_hint",
            "site_index": 1,
        }
    ]


def test_resolve_direct_calls_windows_propagates_two_hop_memory_chain_before_call():
    mov_rax = MagicMock()
    mov_rax.assembly = "mov rax, qword ptr [rip + 0x10]"
    mov_rax.address = 0x1000
    mov_rax.bytes = b"\x90\x90"

    mov_rcx = MagicMock()
    mov_rcx.assembly = "mov rcx, qword ptr [rax + 0x8]"
    mov_rcx.address = 0x1002
    mov_rcx.bytes = b"\x90\x90"

    mov_rdx = MagicMock()
    mov_rdx.assembly = "mov rdx, qword ptr [rcx + 0x10]"
    mov_rdx.address = 0x1004
    mov_rdx.bytes = b"\x90\x90"

    call_rdx = MagicMock()
    call_rdx.assembly = "callq qword ptr [rdx + 0x20]"
    call_rdx.address = 0x1006
    call_rdx.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [mov_rax, mov_rcx, mov_rdx, call_rdx],
        {0x104A: "virt_func"},
        "x86_64-pc-windows-msvc",
    )

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "virt_func",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [rdx + 0x20]",
            "kind": "indirect_hint",
            "site_index": 3,
        }
    ]


def test_resolve_direct_calls_windows_stops_memory_chain_after_two_hops():
    mov_rax = MagicMock()
    mov_rax.assembly = "mov rax, qword ptr [rip + 0x10]"
    mov_rax.address = 0x1000
    mov_rax.bytes = b"\x90\x90"

    mov_rcx = MagicMock()
    mov_rcx.assembly = "mov rcx, qword ptr [rax + 0x8]"
    mov_rcx.address = 0x1002
    mov_rcx.bytes = b"\x90\x90"

    mov_rdx = MagicMock()
    mov_rdx.assembly = "mov rdx, qword ptr [rcx + 0x10]"
    mov_rdx.address = 0x1004
    mov_rdx.bytes = b"\x90\x90"

    mov_r8 = MagicMock()
    mov_r8.assembly = "mov r8, qword ptr [rdx + 0x18]"
    mov_r8.address = 0x1006
    mov_r8.bytes = b"\x90\x90"

    call_r8 = MagicMock()
    call_r8.assembly = "callq qword ptr [r8 + 0x20]"
    call_r8.address = 0x1008
    call_r8.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [mov_rax, mov_rcx, mov_rdx, mov_r8, call_r8],
        {0x1062: "should_not_resolve"},
        "x86_64-pc-windows-msvc",
    )

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [r8 + 0x20]",
            "kind": "indirect_hint",
            "site_index": 4,
        }
    ]


def test_resolve_direct_calls_tailcall_windows_decimal_operand_prefers_relative_target():
    instr = MagicMock()
    instr.assembly = "jmp -16"
    instr.address = 0x2000
    instr.bytes = b"\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [instr], {0x1FF2: "tail"}, "x86_64-pc-windows-msvc"
    )

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "tail",
            "target_address": "0x1ff2",
            "target_address_candidates": ["0x1ff2"],
            "raw_operand": "-16",
            "kind": "tailcall",
            "site_index": 0,
        }
    ]


@pytest.mark.parametrize("triple", ["x86_64-unknown-linux-android", "x86_64-apple-macosx"])
def test_resolve_direct_calls_tailcall_decimal_operand_resolves_relative(triple):
    # nyxstone prints a tail `jmp imm` as the end-relative delta `call`
    # uses. liba7_fire_x86_64_Oz.so's a7_anti_debug ends in `jmp 917` at
    # 0x4d5a, which lands on ptrace@plt.
    instr = MagicMock()
    instr.assembly = "jmp 917"
    instr.address = 0x4D5A
    instr.bytes = b"\x90" * 5

    direct_calls, direct_targets = _resolve_direct_calls(
        [instr], {0x395: "absolute_reading", 0x50F4: "ptrace"}, triple
    )

    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "ptrace",
            "target_address": "0x50f4",
            "target_address_candidates": ["0x50f4"],
            "raw_operand": "917",
            "kind": "tailcall",
            "site_index": 0,
        }
    ]


def test_resolve_direct_calls_aarch64_bl_immediate_is_pc_relative():
    """nyxstone prints bl's operand as a byte offset from the instruction, in
    decimal by default (Automator arm64e: bl #146012 at 0x100001478 is
    otool's bl 0x1000261c4 - the page layout differs per slice, the rule
    does not). The exact target is the first candidate."""
    instr = MagicMock()
    instr.assembly = "bl #146012"
    instr.address = 0x100001478
    instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [instr], {0x100001478 + 146012: "target_fn"}, "aarch64-apple-macosx"
    )

    assert direct_calls == ["target_fn"]
    assert direct_targets[0]["target_address"] == hex(0x100001478 + 146012)
    assert direct_targets[0]["target_address_candidates"][0] == hex(0x100001478 + 146012)


def test_resolve_direct_calls_aarch64_hex_style_bl_is_still_pc_relative():
    instr = MagicMock()
    instr.assembly = "bl #0x23a5c"
    instr.address = 0x100001478
    instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [instr], {0x100001478 + 0x23A5C: "target_fn"}, "aarch64-apple-macosx"
    )

    assert direct_calls == ["target_fn"]
    assert direct_targets[0]["target_address"] == hex(0x100001478 + 0x23A5C)


def test_resolve_direct_calls_aarch64_unsigned_immediate_adds_relative_candidates():
    instr = MagicMock()
    instr.assembly = "bl #600"
    instr.address = 0x1000
    instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [instr], {0x1258: "rel_target"}, "aarch64-unknown-linux-gnu"
    )

    assert direct_calls == ["rel_target"]
    assert direct_targets == [
        {
            "target_name": "rel_target",
            "target_address": "0x1258",
            "target_address_candidates": ["0x1258", "0x125c", "0x258"],
            "raw_operand": "#600",
            "kind": "direct",
            "site_index": 0,
        }
    ]


def test_resolve_direct_calls_aarch64_ldr_chain_recovers_blr_target_from_base_register():
    # nyxstone's real form: adrp's operand is a decimal delta from the
    # instruction's 4 KiB page (0x100001000 + 266240 = 0x100042000).
    adrp_instr = MagicMock()
    adrp_instr.assembly = "adrp x8, #266240"
    adrp_instr.address = 0x100001460
    adrp_instr.bytes = b"\x90\x90\x90\x90"

    add_instr = MagicMock()
    add_instr.assembly = "add x8, x8, #32"
    add_instr.address = 0x100001464
    add_instr.bytes = b"\x90\x90\x90\x90"

    ldr_instr = MagicMock()
    ldr_instr.assembly = "ldr x16, [x8, #24]"
    ldr_instr.address = 0x100001468
    ldr_instr.bytes = b"\x90\x90\x90\x90"

    blr_instr = MagicMock()
    blr_instr.assembly = "blr x16"
    blr_instr.address = 0x10000146C
    blr_instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [adrp_instr, add_instr, ldr_instr, blr_instr],
        {0x100042038: "dispatch_target"},
        "aarch64-apple-macosx",
    )

    assert direct_calls == []
    assert direct_targets[-1]["target_name"] == "dispatch_target"
    assert direct_targets[-1]["target_address"] == "0x100042038"
    assert direct_targets[-1]["raw_operand"] == "[x8, #24]"
    assert direct_targets[-1]["kind"] == "indirect_hint"


def test_resolve_direct_calls_aarch64_ldr_post_index_preserves_tail_displacement():
    adrp_instr = MagicMock()
    adrp_instr.assembly = "adrp x8, #266240"
    adrp_instr.address = 0x100001460
    adrp_instr.bytes = b"\x90\x90\x90\x90"

    add_instr = MagicMock()
    add_instr.assembly = "add x8, x8, #32"
    add_instr.address = 0x100001464
    add_instr.bytes = b"\x90\x90\x90\x90"

    ldr_instr = MagicMock()
    ldr_instr.assembly = "ldr x16, [x8], #24"
    ldr_instr.address = 0x100001468
    ldr_instr.bytes = b"\x90\x90\x90\x90"

    blr_instr = MagicMock()
    blr_instr.assembly = "blr x16"
    blr_instr.address = 0x10000146C
    blr_instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [adrp_instr, add_instr, ldr_instr, blr_instr],
        {0x100042038: "dispatch_target"},
        "aarch64-apple-macosx",
    )

    assert direct_calls == []
    assert direct_targets[-1]["target_name"] == "dispatch_target"
    assert direct_targets[-1]["target_address"] == "0x100042038"
    assert direct_targets[-1]["kind"] == "indirect_hint"


def test_resolve_direct_calls_aarch64_br_tailcall_uses_register_target_tracking():
    adrp_instr = MagicMock()
    adrp_instr.assembly = "adrp x16, #266240"
    adrp_instr.address = 0x100001460
    adrp_instr.bytes = b"\x90\x90\x90\x90"

    add_instr = MagicMock()
    add_instr.assembly = "add x16, x16, #136"
    add_instr.address = 0x100001464
    add_instr.bytes = b"\x90\x90\x90\x90"

    tail_instr = MagicMock()
    tail_instr.assembly = "br x16"
    tail_instr.address = 0x100001468
    tail_instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [adrp_instr, add_instr, tail_instr],
        {0x100042088: "tail_target"},
        "aarch64-apple-macosx",
    )

    assert direct_calls == []
    assert direct_targets[-1]["target_name"] == "tail_target"
    assert direct_targets[-1]["target_address"] == "0x100042088"
    assert direct_targets[-1]["kind"] == "tailcall"


def test_resolve_direct_calls_aarch64_pac_branch_call_uses_first_register_operand():
    mov_instr = MagicMock()
    mov_instr.assembly = "mov x16, 0x410000 <dispatch_target>"
    mov_instr.address = 0x1000
    mov_instr.bytes = b"\x90\x90\x90\x90"

    call_instr = MagicMock()
    call_instr.assembly = "blraa x16, x17"
    call_instr.address = 0x1004
    call_instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [mov_instr, call_instr],
        {0x410000: "dispatch_target"},
        "aarch64-pc-windows-msvc",
    )

    assert direct_calls == []
    assert direct_targets[-1] == {
        "target_name": "dispatch_target",
        "target_address": "0x410000",
        "target_address_candidates": ["0x410000"],
        "raw_operand": "0x410000",
        "kind": "indirect_hint",
        "site_index": 1,
    }


def test_resolve_direct_calls_windows_arm64_ignores_indexed_ldr_chain_for_indirect_targets():
    adrp_instr = MagicMock()
    adrp_instr.assembly = "adrp x9, #0x400000"
    adrp_instr.address = 0x2000
    adrp_instr.bytes = b"\x90\x90\x90\x90"

    ldr_indexed_instr = MagicMock()
    ldr_indexed_instr.assembly = "ldr x8, [x9, x10, lsl #3]"
    ldr_indexed_instr.address = 0x2004
    ldr_indexed_instr.bytes = b"\x90\x90\x90\x90"

    blr_instr = MagicMock()
    blr_instr.assembly = "blr x8"
    blr_instr.address = 0x2008
    blr_instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [adrp_instr, ldr_indexed_instr, blr_instr],
        {0x400000: "should_not_resolve"},
        "aarch64-pc-windows-msvc",
    )

    assert direct_calls == []
    assert direct_targets == []


def test_resolve_direct_calls_windows_arm64_drops_noncanonical_register_target_candidates():
    mov_instr = MagicMock()
    mov_instr.assembly = "mov x9, #9223372036854775807"
    mov_instr.address = 0x3000
    mov_instr.bytes = b"\x90\x90\x90\x90"

    ldr_instr = MagicMock()
    ldr_instr.assembly = "ldr x9, [x9, #24]"
    ldr_instr.address = 0x3004
    ldr_instr.bytes = b"\x90\x90\x90\x90"

    blr_instr = MagicMock()
    blr_instr.assembly = "blr x9"
    blr_instr.address = 0x3008
    blr_instr.bytes = b"\x90\x90\x90\x90"

    direct_calls, direct_targets = _resolve_direct_calls(
        [mov_instr, ldr_instr, blr_instr], {}, "aarch64-pc-windows-msvc"
    )

    # The non-canonical candidates are dropped; the dispatch itself stays on
    # record as unresolved, carrying only its load operand.
    assert direct_calls == []
    assert direct_targets == [
        {
            "target_name": "",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "[x9, #24]",
            "kind": "indirect_hint",
            "site_index": 2,
        }
    ]


def test_macos_system_symbol_name_detection():
    assert _is_macos_system_symbol_name("/usr/lib/libSystem.B.dylib::_close") is True
    assert (
        _is_macos_system_symbol_name("/System/Library/Frameworks/AppKit.framework/AppKit::NSApp")
        is True
    )
    assert _is_macos_system_symbol_name("core::fmt::write") is False


def test_should_skip_symbol_list_for_disassembly_macho_and_pe():
    mock_macho = MagicMock(spec=lief.MachO.Binary)
    mock_pe = MagicMock(spec=lief.PE.Binary)

    assert _should_skip_symbol_list_for_disassembly(mock_macho, "symtab_symbols") is True
    assert _should_skip_symbol_list_for_disassembly(mock_macho, "dynamic_symbols") is True
    assert _should_skip_symbol_list_for_disassembly(mock_macho, "imports") is True
    assert _should_skip_symbol_list_for_disassembly(mock_macho, "functions") is False

    assert _should_skip_symbol_list_for_disassembly(mock_pe, "imports") is True
    assert _should_skip_symbol_list_for_disassembly(mock_pe, "functions") is False


def test_disassembly_feature_defaults_per_architecture():
    from blint.lib.disassembler import _default_disassembly_features, _merge_features

    aarch64 = _default_disassembly_features("arm64e-apple-macosx").split(",")
    for feature in ("+pauth", "+pauth-lr", "+lse", "+aes", "+sve2", "+sme2", "+mte", "+cssc", "+cpa"):
        assert feature in aarch64
    riscv = _default_disassembly_features("riscv64-unknown-linux-gnu").split(",")
    for feature in ("+c", "+d", "+v", "+zcb"):
        assert feature in riscv
    # Encodings that collide with C+D and V are never enabled.
    for feature in ("+zcmp", "+zcmt", "+xtheadvector"):
        assert feature not in riscv
    assert _default_disassembly_features("x86_64-unknown-linux-gnu") == ""
    # Caller features are kept and appended after the defaults, once.
    assert _merge_features("+a,+b", "+b,-a") == "+a,+b,-a"


@pytest.mark.skipif(not disassembler_module.NYXSTONE_AVAILABLE, reason="nyxstone not installed")
@pytest.mark.parametrize(
    "triple, word, mnemonic",
    [
        # Words that failed to decode in the measurement, one per missing
        # extension family, taken from shipped binaries.
        ("aarch64-unknown-linux-gnu", "41fce0c8", "casal"),  # LSE, Android app libs
        ("aarch64-unknown-linux-gnu", "2000e0b8", "ldaddal"),  # LSE, Android system libs
        ("aarch64-unknown-linux-gnu", "404a284e", "aese"),  # AES
        ("aarch64-unknown-linux-gnu", "fea7c1da", "pacibsppc"),  # PAuth_LR, arm64e.x1
        ("aarch64-unknown-linux-gnu", "086dc99a", "umin"),  # CSSC, arm64e.x1
        ("aarch64-unknown-linux-gnu", "8022089a", "addpt"),  # CPA, arm64e.x1
        ("aarch64-unknown-linux-gnu", "21099a69", "stgp"),  # MTE
        ("riscv64-unknown-linux-gnu", "797106f4", "addi"),  # C, wasm-tools riscv64
        ("riscv64-unknown-linux-gnu", "06ec22e8", "sd"),  # C
    ],
)
def test_measured_extension_gaps_now_decode(triple, word, mnemonic):
    from nyxstone import Nyxstone

    from blint.lib.disassembler import _default_disassembly_features

    nyx = Nyxstone(triple, features=_default_disassembly_features(triple))
    decoded = nyx.disassemble_to_instructions(list(bytes.fromhex(word)), 0, 1)
    assert decoded[0].assembly.split()[0] == mnemonic


@pytest.mark.parametrize("arch", ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"])
def test_tail_jump_through_rip_slot_is_named_from_the_slot(arch):
    """jmp qword ptr [rip + N] (PLT, -fno-plt, PE import thunks) in the form
    nyxstone prints: the slot names the callee; the slot address is never
    offered as the callee's address, and an unnamed slot records nothing."""
    instr = MagicMock()
    instr.assembly = "jmp qword ptr [rip + 1234]"
    instr.address = 0x401000
    instr.bytes = b"\x90" * 6

    _, targets = _resolve_direct_calls([instr], {0x401000 + 6 + 1234: "memcpy"}, arch)
    assert targets == [
        {
            "target_name": "memcpy",
            "target_address": "",
            "target_address_candidates": [],
            "raw_operand": "qword ptr [rip + 1234]",
            "kind": "tailcall",
            "site_index": 0,
        }
    ]
    assert _resolve_direct_calls([instr], {}, arch)[1] == []


def _arm64(assembly, address):
    instr = MagicMock()
    instr.assembly = assembly
    instr.address = address
    instr.bytes = b"\x90\x90\x90\x90"
    return instr


@pytest.mark.parametrize(
    "clobber",
    [
        # The trait-object dispatch shape from the aarch64-macos fixture:
        # x8 is loaded from the heap by the second slot of a pair load.
        "ldp x0, x8, [x27, #40]",
        "csel x8, x9, x10, eq",
        "orr x8, xzr, #1",
        "ldur x8, [x29, #-8]",
    ],
)
def test_register_written_by_an_unmodelled_instruction_forgets_its_target(clobber):
    """A register the tracker cannot model after a write must not keep the
    address an earlier adrp gave it (the stale-target false edge)."""
    seq = [
        _arm64("adrp x8, #266240", 0x100001460),
        _arm64(clobber, 0x100001464),
        _arm64("blr x8", 0x100001468),
    ]
    _, targets = _resolve_direct_calls(seq, {0x100042000: "stale"}, "aarch64-apple-macosx")
    assert all(t.get("target_name") != "stale" for t in targets)
    assert all(t.get("target_address") != "0x100042000" for t in targets)


def test_store_does_not_forget_the_register_it_stores():
    seq = [
        _arm64("adrp x16, #266240", 0x100001460),
        _arm64("str x16, [sp, #8]", 0x100001464),
        _arm64("br x16", 0x100001468),
    ]
    _, targets = _resolve_direct_calls(seq, {0x100042000: "kept"}, "aarch64-apple-macosx")
    assert targets[-1]["target_name"] == "kept"


def test_a_name_without_code_is_recorded_and_not_counted_as_a_missed_function():
    from blint.lib.memsafe.runner import known_functions

    pytest.importorskip("nyxstone")
    library = (
        Path(__file__).resolve().parent
        / "data/memory-safety/bin/apple/macos-arm64/plain-O2/binary__bin20_engine_traps.dylib"
    )
    metadata = parse(str(library), True)
    assert {"name": "_opaque_e20", "address": "0x8040"} in metadata["non_code_names"]
    known = known_functions(metadata, "aarch64")
    assert 0x8040 not in known
    assert 0x13E0 in known
