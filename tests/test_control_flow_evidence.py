"""Tests for the control-flow evidence of one function.

Every listing is assembled by nyxstone, decoded back through the
structured builder and given to the block-graph builder, so the analysis
sees the records it sees on a real binary. Each shape that must be
reported has ordinary code of the same shape next to it that must not.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
import yaml

from blint.lib.cfg import build_function_cfg
from blint.lib.control_flow_evidence import (
    MAX_SUMMARY_ENTRIES,
    analyze_control_flow,
    summarize_control_flow,
)
from blint.lib.function_reviews import _evaluate_function_metric
from blint.lib.memsafe.isa.structured import decode_function_bytes

needs_disassembler = pytest.mark.needs_disassembler

BASE = 0x1000
TABLE = 0x3000
X86 = "x86_64-unknown-linux-gnu"
A64 = "aarch64-unknown-linux-gnu"
RULES = (
    Path(__file__).parent.parent
    / "blint"
    / "data"
    / "annotations"
    / "review_control_flow_generic.yml"
)


class _Memory:
    """One read-only table at ``TABLE``."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def read_memory(self, address: int, size: int) -> bytes | None:
        chunk = self.data[address - TABLE : address - TABLE + size] if address >= TABLE else b""
        return chunk if len(chunk) == size else None

    def is_read_only(self, address: int, size: int = 1) -> bool:
        return TABLE <= address and address + size <= TABLE + len(self.data)


def _records(text: str, triple: str) -> list:
    from nyxstone import Nyxstone

    raw = bytes(Nyxstone(triple).assemble(text, BASE))
    return decode_function_bytes(raw, address=BASE, arch_target=triple)


def _analyze(text: str, triple: str = X86, table_after: list[int] | None = None) -> dict:
    """The evidence for ``text``.

    ``table_after`` builds a jump table of absolute addresses: entry ``i``
    is the address following the ``table_after[i]``-th unconditional jump,
    which is where the listings place each case.
    """
    records = _records(text, triple)
    memory = None
    if table_after is not None:
        cases = [
            record.address + record.size for record in records if record.mnemonic in ("jmp", "b")
        ]
        memory = _Memory(b"".join(struct.pack("<Q", cases[i]) for i in table_after))
    cfg = build_function_cfg(records, BASE, memory=memory)
    return analyze_control_flow(records, cfg, memory)


# A compare chain on eax. Every case stores the next state and goes back.
FLATTENED = """
    mov eax, 1
    xor ebx, ebx
head:
    cmp eax, 1
    je s1
    cmp eax, 2
    je s2
    cmp eax, 3
    je s3
    cmp eax, 4
    je s4
    jmp done
s1:
    add ebx, 5
    mov eax, 2
    jmp head
s2:
    imul ebx, ebx, 3
    mov eax, 3
    jmp head
s3:
    cmp ebx, 100
    mov eax, 4
    mov ecx, 1
    cmovg eax, ecx
    jmp head
s4:
    dec ebx
    mov eax, 9
    jmp head
done:
    mov eax, ebx
    ret
"""


@needs_disassembler
class TestFlattening:
    def test_compare_chain_with_register_state(self):
        found = _analyze(FLATTENED)["flattening"]
        # Seven bytes of prologue: a five byte mov and a two byte xor.
        assert found["header"] == "0x1007"
        assert found["state"] == {"kind": "register", "register": "rax"}
        assert found["state_count"] == 4
        assert found["handler_count"] == 4

    def test_stack_state_with_constants_built_before_the_loop(self):
        text = """
            sub sp, sp, #32
            mov w20, #0x1111
            mov w21, #0x2222
            mov w22, #0x3333
            mov w23, #0x4444
            str w20, [sp, #12]
        head:
            ldr w8, [sp, #12]
            cmp w8, w20
            b.eq case1
            cmp w8, w21
            b.eq case2
            cmp w8, w22
            b.eq case3
            cmp w8, w23
            b.eq case4
            b done
        case1:
            add w0, w0, #1
            str w21, [sp, #12]
            b head
        case2:
            lsl w0, w0, #1
            str w22, [sp, #12]
            b head
        case3:
            sub w0, w0, #3
            str w23, [sp, #12]
            b head
        case4:
            str w20, [sp, #12]
            b head
        done:
            add sp, sp, #32
            ret
        """
        found = _analyze(text, A64)["flattening"]
        assert found["state"] == {"kind": "stack", "base": "sp", "offset": 12}
        assert found["state_count"] == 4
        assert found["handler_count"] == 4

    def test_jump_table_on_a_stack_slot(self):
        text = """
            mov dword ptr [rsp + 4], 0
        head:
            mov eax, dword ptr [rsp + 4]
            cmp eax, 3
            ja done
            jmp qword ptr [rax*8 + 0x3000]
            add edi, 1
            mov dword ptr [rsp + 4], 1
            jmp head
            add edi, 2
            mov dword ptr [rsp + 4], 2
            jmp head
            add edi, 3
            mov dword ptr [rsp + 4], 3
            jmp head
            mov dword ptr [rsp + 4], 7
            jmp head
        done:
            mov eax, edi
            ret
        """
        # The first case follows the indirect jump, the others follow the
        # ``jmp head`` of the case before.
        records = _records(text, X86)
        indirect = next(r for r in records if r.kind.value == "indirect-jump")
        jumps = [r for r in records if r.mnemonic == "jmp" and r.kind.value == "jump"]
        cases = [indirect.address + indirect.size] + [r.address + r.size for r in jumps[:3]]
        memory = _Memory(struct.pack("<4Q", *cases))
        cfg = build_function_cfg(records, BASE, memory=memory)
        assert cfg["jump_tables"][0]["entries"] == 4
        found = analyze_control_flow(records, cfg, memory)["flattening"]
        assert found["state"] == {"kind": "stack", "base": "rsp", "offset": 4}
        assert found["state_count"] == 4
        assert found["handler_count"] == 4

    def test_selector_read_from_input_is_a_switch(self):
        text = """
            xor ebx, ebx
        head:
            movzx eax, byte ptr [rsi]
            inc rsi
            cmp eax, 1
            je s1
            cmp eax, 2
            je s2
            cmp eax, 3
            je s3
            cmp eax, 4
            je s4
            jmp done
        s1:
            add ebx, 1
            jmp head
        s2:
            add ebx, 2
            jmp head
        s3:
            add ebx, 3
            jmp head
        s4:
            add ebx, 4
            jmp head
        done:
            ret
        """
        assert "flattening" not in _analyze(text)

    def test_state_machine_in_an_input_loop(self):
        # Every case assigns the state, but the loop tests its own bound
        # and reads its next byte before it dispatches.
        text = """
            xor eax, eax
        head:
            cmp rsi, rdx
            je done
            movzx ecx, byte ptr [rsi]
            inc rsi
            cmp eax, 0
            je s0
            cmp eax, 1
            je s1
            cmp eax, 2
            je s2
            cmp eax, 3
            je s3
            jmp done
        s0:
            mov eax, 1
            jmp head
        s1:
            mov eax, 2
            jmp head
        s2:
            mov eax, 3
            jmp head
        s3:
            mov eax, 0
            jmp head
        done:
            ret
        """
        assert "flattening" not in _analyze(text)

    def test_cases_that_mostly_keep_the_state(self):
        text = """
            xor eax, eax
        head:
            cmp eax, 0
            je s0
            cmp eax, 1
            je s1
            cmp eax, 2
            je s2
            cmp eax, 3
            je s3
            jmp done
        s0:
            cmp byte ptr [rsi], 47
            jne head
            mov eax, 1
            jmp head
        s1:
            cmp byte ptr [rsi], 42
            jne head
            mov eax, 2
            jmp head
        s2:
            cmp byte ptr [rsi], 42
            jne head
            mov eax, 3
            jmp head
        s3:
            cmp byte ptr [rsi], 47
            jne head
            mov eax, 0
            jmp head
        done:
            ret
        """
        assert "flattening" not in _analyze(text)

    def test_state_loaded_once_at_entry(self):
        text = """
            mov eax, dword ptr [rdi]
            cmp eax, 0
            je s0
            cmp eax, 1
            je s1
            cmp eax, 2
            je s2
            cmp eax, 3
            je s3
            ret
        s0:
            mov dword ptr [rdi], 1
            ret
        s1:
            mov dword ptr [rdi], 2
            ret
        s2:
            mov dword ptr [rdi], 3
            ret
        s3:
            mov dword ptr [rdi], 0
            ret
        """
        assert "flattening" not in _analyze(text)


# The opcode byte indexes a table of sixteen handlers.
DISPATCH = """
    xor ebx, ebx
head:
    {fetch}
    {advance}
    cmp eax, 15
    ja done
    jmp qword ptr [rax*8 + 0x3000]
    add ebx, 1
    jmp head
    add ebx, 2
    jmp head
done:
    ret
"""


def _dispatch(fetch: str, advance: str, entries: int = 16) -> dict:
    text = DISPATCH.format(fetch=fetch, advance=advance)
    if entries != 16:
        text = text.replace("cmp eax, 15", f"cmp eax, {entries - 1}")
    records = _records(text, X86)
    indirect = next(r for r in records if r.kind.value == "indirect-jump")
    first_jump = next(r for r in records if r.mnemonic == "jmp" and r.kind.value == "jump")
    cases = [indirect.address + indirect.size, first_jump.address + first_jump.size]
    memory = _Memory(b"".join(struct.pack("<Q", cases[i % 2]) for i in range(entries)))
    cfg = build_function_cfg(records, BASE, memory=memory)
    return analyze_control_flow(records, cfg, memory)


@needs_disassembler
class TestInterpreterDispatch:
    def test_opcode_read_through_an_advancing_pointer(self):
        found = _dispatch("movzx eax, byte ptr [rsi]", "inc rsi")["interpreter_dispatch"]
        assert found["dispatch_count"] == 1
        assert found["virtual_pc"] == {"kind": "register", "register": "rsi"}
        assert found["table_address"] == "0x3000"
        assert found["severity"] == "info"

    def test_opcode_read_from_an_indexed_code_array(self):
        found = _dispatch("movzx eax, byte ptr [rsi + rcx]", "add rcx, 1")
        assert found["interpreter_dispatch"]["virtual_pc"]["register"] == "rcx"

    def test_pointer_that_does_not_advance(self):
        assert _dispatch("movzx eax, byte ptr [rsi]", "nop") == {}

    def test_selector_held_in_a_register(self):
        assert _dispatch("mov eax, edi", "inc rsi") == {}

    def test_small_switch_over_a_string(self):
        assert _dispatch("movzx eax, byte ptr [rsi]", "inc rsi", entries=4) == {}

    def test_threaded_dispatch_with_unresolved_table(self):
        step = """
            movzx eax, byte ptr [rsi]
            inc rsi
            and eax, 7
            jmp qword ptr [rax*8 + 0x3000]
        """
        found = _analyze(f"{step}\nadd ebx, 1\n{step}\nadd ebx, 2\n{step}")
        assert found["interpreter_dispatch"]["dispatch_count"] == 3


# x * (x + 1), reading one stack slot twice.
SQUARED_SLOT = """
    mov eax, dword ptr [rsp + 8]
    mov ecx, eax
    add ecx, 1
    imul ecx, dword ptr [rsp + 8]
    test ecx, 1
"""
# The slot is written between the two reads.
REWRITTEN_SLOT = """
    mov eax, dword ptr [rsp + 4]
    mov dword ptr [rsp + 4], esi
    xor eax, dword ptr [rsp + 4]
"""


def _branch(body: str, jump: str = "jne", triple: str = X86) -> list[dict]:
    text = f"{body}\n{jump} out\nnop\nout:\nret"
    return _analyze(text, triple).get("opaque_predicates", [])


@needs_disassembler
class TestOpaquePredicates:
    @pytest.mark.parametrize(
        ("body", "jump", "outcome"),
        [
            # x * (x + 1) is even.
            ("lea ecx, [rdi + 1]\nimul ecx, edi\ntest ecx, 1", "jne", "never_taken"),
            ("lea rcx, [rdi + 1]\nimul rcx, rdi\ntest cl, 1", "je", "always_taken"),
            # A square is 0 or 1 modulo 4.
            ("imul edi, edi\nand edi, 3\ncmp edi, 2", "je", "never_taken"),
            ("imul edi, edi\nand edi, 3\ncmp edi, 3", "jne", "always_taken"),
            # x ^ x through a copy of x.
            ("mov ecx, edi\nxor ecx, edi", "jne", "never_taken"),
            # x | 1 is not zero.
            ("or edi, 1\ntest edi, edi", "je", "never_taken"),
            # 7 x^2 - 1 is never 3.
            (
                "imul edi, edi\nimul edi, edi, 7\ndec edi\ncmp edi, 3",
                "je",
                "never_taken",
            ),
            # The same stack slot read twice.
            (SQUARED_SLOT, "jne", "never_taken"),
        ],
    )
    def test_identity_is_proven(self, body, jump, outcome):
        found = _branch(body, jump)
        assert [entry["outcome"] for entry in found] == [outcome]

    def test_identity_on_aarch64(self):
        found = _branch("add w8, w0, #1\nmul w8, w8, w0\ntst w8, #1", "b.ne", A64)
        assert [entry["outcome"] for entry in found] == ["never_taken"]
        found = _branch("madd w8, w0, w0, w0", "tbnz w8, #0,", A64)
        assert [entry["outcome"] for entry in found] == ["never_taken"]

    @pytest.mark.parametrize(
        ("body", "jump"),
        [
            ("test edi, 1", "jne"),
            ("cmp edi, 5", "je"),
            ("imul edi, edi\ntest edi, 1", "jne"),
            # Constants with no unknown input are the compiler's own.
            ("mov eax, 5\ncmp eax, 5", "je"),
            ("xor eax, eax\ntest eax, eax", "je"),
            ("mov eax, edi\nxor eax, eax\ntest eax, eax", "jne"),
            # One constant bit, set or cleared and then tested.
            ("and edi, 0xfe\ntest edi, 1", "jne"),
            ("or edi, 0x40\ntest edi, 0x40", "jne"),
            # A constant moved over the byte that is then tested.
            ("mov al, 1\ntest al, al", "jne"),
            # A range that a mask or a load width gives.
            ("and edi, 31\ncmp edi, 31", "ja"),
            ("movzx eax, byte ptr [rdi]\ntest eax, 0x800", "jne"),
            # Both reads may see different values.
            ("mov eax, dword ptr [rdi]\nxor eax, dword ptr [rdi]", "jne"),
            (REWRITTEN_SLOT, "jne"),
            ("mov eax, dword ptr [rsp + 4]\ncall rax\nxor eax, dword ptr [rsp + 4]", "jne"),
            # Two different selects of the same two constants.
            (
                "cmp esi, 9\nsete cl\ncmp edx, 9\nsete al\nxor cl, al",
                "jne",
            ),
        ],
    )
    def test_ordinary_branch_is_silent(self, body, jump):
        assert _branch(body, jump) == []


# x * (x + 1) computed in one block and tested in its only successor.
ACROSS_BLOCKS = """
    lea ecx, [rdi + 1]
    imul ecx, edi
    test esi, esi
    je done
    test ecx, 1
    jne done
    nop
done:
    {leave}
"""


@needs_disassembler
@pytest.mark.parametrize(
    ("leave", "found"),
    [
        ("ret", 1),
        # A jump through one constant slot cannot come back into the function.
        ("jmp qword ptr [rip + 0x100]", 1),
        # A jump to a register may enter the second block without the product.
        ("jmp rax", 0),
    ],
)
def test_predicate_across_blocks_needs_every_entry_known(leave, found):
    result = _analyze(ACROSS_BLOCKS.format(leave=leave))
    assert len(result.get("opaque_predicates", [])) == found


@needs_disassembler
def test_unsupported_architecture_is_silent():
    records = decode_function_bytes(
        b"\x00\x00\x50\xe3\x1e\xff\x2f\x01\x1e\xff\x2f\xe1",
        address=BASE,
        arch_target="armv7-unknown-linux-gnueabi",
    )
    assert analyze_control_flow(records, build_function_cfg(records, BASE)) == {}


def test_empty_input():
    assert analyze_control_flow([], {}) == {}
    assert summarize_control_flow({}) == []


def test_summary_is_ordered_by_address_and_capped():
    dispatch = {"interpreter_dispatch": {"dispatch_count": 2}}
    flat = {"flattening": {"state_count": 5, "handler_count": 4}}
    functions = {
        "0x3000::later": {"address": "0x3000", "name": "later", "control_flow_evidence": flat},
        "0x1000::first": {"address": "0x1000", "name": "first", "control_flow_evidence": dispatch},
        "0x2000::plain": {"address": "0x2000", "name": "plain"},
    }
    assert summarize_control_flow(functions) == [
        {
            "function": "first",
            "address": "0x1000",
            "reasons": ["interpreter_dispatch"],
            "dispatch_count": 2,
        },
        {
            "function": "later",
            "address": "0x3000",
            "reasons": ["control_flow_flattening"],
            "state_count": 5,
            "handler_count": 4,
        },
    ]
    # Past the cap, the neutral entries go first.
    many = {
        f"{address:#x}::f": {"name": "f", "control_flow_evidence": dispatch}
        for address in range(1, MAX_SUMMARY_ENTRIES + 1)
    }
    many["0x9000::hidden"] = {"name": "hidden", "control_flow_evidence": flat}
    summary = summarize_control_flow(many)
    assert len(summary) == MAX_SUMMARY_ENTRIES
    assert summary[-1]["function"] == "hidden"
    assert summary[-2]["address"] == hex(MAX_SUMMARY_ENTRIES - 1)


def test_review_rules_read_the_evidence():
    rules = {rule["id"]: rule for rule in yaml.safe_load(RULES.read_text("utf-8"))["rules"]}
    assert sorted(rules) == [
        "CONTROL_FLOW_FLATTENING",
        "INTERPRETER_DISPATCH",
        "OPAQUE_PREDICATES",
    ]

    def matches(rule: str, evidence: dict) -> bool:
        return _evaluate_function_metric(rules[rule], {"control_flow_evidence": evidence})

    assert matches("CONTROL_FLOW_FLATTENING", {"flattening": {"state_count": 4}})
    assert not matches("CONTROL_FLOW_FLATTENING", {})
    assert matches("OPAQUE_PREDICATES", {"opaque_predicate_count": 3})
    assert not matches("OPAQUE_PREDICATES", {"opaque_predicate_count": 2})
    assert matches("INTERPRETER_DISPATCH", {"interpreter_dispatch": {"dispatch_count": 1}})
    assert rules["INTERPRETER_DISPATCH"]["severity"] == "info"
