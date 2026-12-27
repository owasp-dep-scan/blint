"""Function reviews over hand-assembled code, each with a look-alike that must not match.

The function records are built the way ``disassemble_functions`` builds them:
nyxstone decodes the bytes, and the metrics, the block graph and the record
facts come from that one listing.
"""

import pytest

from blint.lib.cfg import build_function_cfg
from blint.lib.disassembler import (
    _analyze_instructions,
    _graph_has_loop,
    _operand_model_records,
)
from blint.lib.function_reviews import _evaluate_function_analysis
from blint.lib.record_facts import record_facts

pytestmark = pytest.mark.needs_disassembler

BASE = 0x1000
TRIPLES = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu"}


def function_record(code: str, arch: str = "x86_64", direct_calls: tuple = ()) -> dict:
    nyxstone = pytest.importorskip("nyxstone")
    triple = TRIPLES[arch]
    disassembler = nyxstone.Nyxstone(target_triple=triple)
    instrs = disassembler.disassemble_to_instructions(list(bytes.fromhex(code)), BASE)
    assert sum(len(i.bytes) for i in instrs) == len(bytes.fromhex(code))
    records = _operand_model_records(
        instrs,
        instance_for=lambda _mode: (disassembler, triple),
        arm32_line_modes=None,
        default_mode=None,
    )
    analysis = _analyze_instructions(
        instrs, BASE, BASE + 0x1000, [i.address for i in instrs], arch_target=arch
    )
    cfg = build_function_cfg(records, BASE)
    record = {
        "name": "sample",
        "assembly": "\n".join(i.assembly for i in instrs),
        "instruction_count": len(instrs),
        "instruction_metrics": analysis[0],
        "has_indirect_call": analysis[2],
        "has_loop": _graph_has_loop(cfg, analysis[3]),
        "direct_calls": list(direct_calls),
        "arch_target": triple,
        "cfg": cfg,
    }
    record.update(record_facts(records, cfg, [(BASE, BASE + 0x1000)]))
    return record


def matches(rule_id: str, record: dict) -> bool:
    return _evaluate_function_analysis(rule_id, record, {}, record["arch_target"], "ELF")[0]


@pytest.mark.parametrize(
    "arch, code",
    [
        # inc eax; jne back to the inc; ret
        ("x86_64", "ffc0 75fc c3"),
        # xor eax, eax; inc eax; cmp eax, edi; jl back to the inc; ret
        ("x86_64", "31c0 ffc0 39f8 7cfa c3"),
        # sub w0, w0, #1; cbnz w0, back; ret
        ("aarch64", "00040051 e0ffff35 c0035fd6"),
        # sub w0, w0, #1; cmp w0, #0; b.ne back; ret
        ("aarch64", "00040051 1f000071 c1ffff54 c0035fd6"),
        # sub w0, w0, #1; tbnz w0, #0, back; ret
        ("aarch64", "00040051 e0ff0737 c0035fd6"),
    ],
)
def test_backward_branches_are_loops(arch, code):
    record = function_record(code.replace(" ", ""), arch)
    assert record["cfg"]["loop_count"] == 1
    assert record["has_loop"] is True


@pytest.mark.parametrize(
    "arch, code",
    [
        # test edi, edi; je over the inc; inc eax; ret
        ("x86_64", "85ff 7402 ffc0 c3"),
        # cbz x0, +8; nop; ret
        ("aarch64", "400000b4 1f2003d5 c0035fd6"),
    ],
)
def test_forward_branches_are_not_loops(arch, code):
    assert function_record(code.replace(" ", ""), arch)["has_loop"] is False


def test_graph_authority():
    assert _graph_has_loop({"loop_count": 1, "complete": False}, False) is True
    complete = {"loop_count": 0, "complete": True, "unreachable_block_count": 0}
    assert _graph_has_loop(complete, True) is False
    assert _graph_has_loop({"loop_count": 0, "complete": False}, True) is True
    assert _graph_has_loop({**complete, "unreachable_block_count": 1}, True) is True


@pytest.mark.parametrize(
    "code",
    [
        # jmp +1 lands inside the following five-byte mov.
        "eb01 b811223344 c3",
        # je and jne, both to the ret.
        "7403 7501 90 c3",
    ],
)
def test_anti_disassembly_positive(code):
    assert matches("ANTI_DISASSEMBLY_TRICKS", function_record(code.replace(" ", "")))


@pytest.mark.parametrize(
    "code",
    [
        # An import thunk: jmp qword ptr [rip + 0x2000].
        "ff2500200000",
        # An adjustor thunk: add rcx, 8; jmp out of the function.
        "4883c108 e900010000",
        # je lock-less entry: jumps one byte past a lock prefix onto the add.
        "7401 f0 830701 c3",
        # jp and jne to one target are not opposite conditions.
        "7a03 7501 90 c3",
    ],
)
def test_anti_disassembly_negative(code):
    assert not matches("ANTI_DISASSEMBLY_TRICKS", function_record(code.replace(" ", "")))


@pytest.mark.parametrize(
    "arch, code",
    [
        # pop rdi; ret
        ("x86_64", "5f c3"),
        # pop rsi; pop r15; ret
        ("x86_64", "5e 415f c3"),
        # xchg rax, rsp; ret
        ("x86_64", "4894 c3"),
        # mov rsp, rax; ret
        ("x86_64", "4889c4 c3"),
        # ldr x0, [sp, #16]; ldp x29, x30, [sp], #32; ret
        ("aarch64", "e00b40f9 fd7bc2a8 c0035fd6"),
        # mov sp, x0; ret
        ("aarch64", "1f000091 c0035fd6"),
    ],
)
def test_rop_gadget_positive(arch, code):
    assert matches("POTENTIAL_ROP_GADGET", function_record(code.replace(" ", ""), arch))


@pytest.mark.parametrize(
    "arch, code",
    [
        # A getter: mov rax, qword ptr [rcx + 8]; ret
        ("x86_64", "488b4108 c3"),
        # push rdi; mov edi, 1; pop rdi; ret
        ("x86_64", "57 bf01000000 5f c3"),
        # A frame epilogue: mov rsp, rbp; pop rbp; ret
        ("x86_64", "4889ec 5d c3"),
        # lea r11, [rsp + 0x20]; mov rsp, r11; pop rdi; pop rbx; ret
        ("x86_64", "4c8d5c2420 4c89dc 5b c3"),
        # ldp x29, x30, [sp], #16; ret
        ("aarch64", "fd7bc1a8 c0035fd6"),
        # str x0, [sp, #8]; ldr x0, [sp, #8]; add sp, sp, #16; ret
        ("aarch64", "e00700f9 e00740f9 ff430091 c0035fd6"),
    ],
)
def test_rop_gadget_negative(arch, code):
    assert not matches("POTENTIAL_ROP_GADGET", function_record(code.replace(" ", ""), arch))


# lea rax, [rip + 0x100]; loop: xor byte ptr [rax], 0x5a; inc rax; dec ecx; jne loop; ret
DECODE_OWN_CODE = "488d0500010000 80305a 48ffc0 ffc9 75f6 c3"
# The same loop over a pointer argument (rdi).
DECODE_ARGUMENT = "80375a 48ffc7 ffc9 75f6 c3"


def test_self_modify_pc_relative_destination_in_executable_section():
    record = function_record(DECODE_OWN_CODE.replace(" ", ""))
    assert record["memory_transform_loop"] == {"writes_executable_section": True}
    assert matches("LOOP_WITH_SELF_MODIFY_HINT", record)


def test_self_modify_load_transform_store_with_executable_memory_call():
    # loop: mov dl, [rdi]; xor dl, 0x5a; mov [rdi], dl; inc rdi; dec ecx; jne loop; ret
    code = "8a17 80f25a 8817 48ffc7 ffc9 75f2 c3".replace(" ", "")
    assert matches("LOOP_WITH_SELF_MODIFY_HINT", function_record(code, direct_calls=("mmap",)))


def test_self_modify_unknown_destination_does_not_match():
    record = function_record(DECODE_ARGUMENT.replace(" ", ""))
    assert record["memory_transform_loop"] == {"writes_executable_section": False}
    assert not matches("LOOP_WITH_SELF_MODIFY_HINT", record)


@pytest.mark.parametrize(
    "code",
    [
        # A counter: add dword ptr [rdi], 1; dec ecx; jne; ret
        "830701 ffc9 75f9 c3",
        # memset with a zeroed register: xor eax, eax; mov [rdi], al; inc rdi; dec ecx; jne
        "31c0 8807 48ffc7 ffc9 75f7 c3",
        # An -O0 local: xor dword ptr [rbp - 4], 5; dec ecx; jne; ret
        "8375fc05 ffc9 75f8 c3",
    ],
)
def test_self_modify_ordinary_loops(code):
    record = function_record(code.replace(" ", ""), direct_calls=("mmap",))
    assert record["has_loop"] is True
    assert not matches("LOOP_WITH_SELF_MODIFY_HINT", record)


# loop: movzx edx, byte ptr [rcx]; ror eax, 13; add eax, edx; inc rcx; test dl, dl; jne loop;
# call rbx; ret
HASH_AND_CALL = "0fb611 c1c80d 01d0 48ffc1 84d2 75f1 ffd3 c3"


def test_dynamic_resolution_hash_loop_and_indirect_call():
    record = function_record(HASH_AND_CALL.replace(" ", ""))
    assert record["hash_like_loop"] is True
    assert matches("DYNAMIC_API_RESOLUTION_HINT", record)


def test_dynamic_resolution_by_name_lookup():
    record = function_record("c3", direct_calls=("GetProcAddress", "LoadLibraryW"))
    assert matches("DYNAMIC_API_RESOLUTION_HINT", record)


@pytest.mark.parametrize(
    "code",
    [
        # xor eax, eax; call rbx; ret
        "31c0 ffd3 c3",
        # A strlen loop before an indirect call: cmp byte ptr [rcx], 0; inc rcx; jne; call rbx
        "803900 48ffc1 75f8 ffd3 c3",
        # A checksum without mixing: movzx edx, byte [rcx]; add eax, edx; inc rcx; dec r8d; jne
        "0fb611 01d0 48ffc1 41ffc8 75f3 ffd3 c3",
    ],
)
def test_dynamic_resolution_negative(code):
    assert not matches("DYNAMIC_API_RESOLUTION_HINT", function_record(code.replace(" ", "")))


@pytest.mark.parametrize(
    "arch, code",
    [
        # mov rax, rcx; xor rax, rdx; ror rax, 7; add rax, 0x10; call rax; ret
        ("x86_64", "4889c8 4831d0 48c1c807 4883c010 ffd0 c3"),
        # eor x8, x0, x1; ror x8, x8, #7; add x8, x8, #16; blr x8; ret
        ("aarch64", "080001ca 081dc893 08410091 00013fd6 c0035fd6"),
    ],
)
def test_computed_indirect_call_positive(arch, code):
    record = function_record(code.replace(" ", ""), arch)
    assert matches("HIGH_ENTROPY_INDIRECT_CALL", record)


@pytest.mark.parametrize(
    "code",
    [
        # sub rsp, 0x28; xor ecx, ecx; xor edx, edx; call rax; add rsp, 0x28; ret
        "4883ec28 31c9 31d2 ffd0 4883c428 c3",
        # Arithmetic on other registers, target loaded from memory:
        # add ecx, 1; shl edx, 2; mov rax, [rbx]; call rax; ret
        "83c101 c1e202 488b03 ffd0 c3",
    ],
)
def test_computed_indirect_call_negative(code):
    record = function_record(code.replace(" ", ""))
    assert not matches("HIGH_ENTROPY_INDIRECT_CALL", record)
