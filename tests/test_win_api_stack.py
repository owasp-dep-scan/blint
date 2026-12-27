"""The Windows API stack table and what reads it on 32-bit PE images.

Expected byte counts come from the public prototypes: ``CreateFileW`` takes
seven pointer-sized arguments (28), ``CloseHandle`` one (4), ``MulDiv`` three
(12), ``GetTickCount`` none, ``SetFilePointerEx`` a handle, a LARGE_INTEGER by
value, a pointer and a DWORD (20), ``WindowFromPoint`` a POINT by value (8),
and ``wsprintfW`` is variadic and so ``cdecl``.

The call sites are hand-assembled i386 bytes decoded by nyxstone.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from blint.lib import win_api_stack
from blint.lib.abi import I386_CDECL
from blint.lib.absint import recover_call_site_arguments_with_method

SCRIPT = Path(__file__).resolve().parent / "scripts" / "generate_win_api_stack.py"
ENTRY = 0x401000
# The absolute address the hand-assembled calls go through: `ff 15 00 20 40 00`.
SLOT = 0x402000


@pytest.mark.parametrize(
    ("library", "name", "pop", "count"),
    [
        ("KERNEL32.dll", "CreateFileW", 28, 7),
        ("kernel32", "CloseHandle", 4, 1),
        ("KERNEL32.DLL", "MulDiv", 12, 3),
        ("KERNEL32.dll", "GetTickCount", 0, 0),
        ("KERNEL32.dll", "SetFilePointerEx", 20, 4),
        ("USER32.dll", "WindowFromPoint", 8, 1),
    ],
)
def test_stdcall_imports_pop_their_argument_bytes(library, name, pop, count):
    facts = win_api_stack.lookup(name, library)
    assert (facts.pop_bytes, facts.argument_count, facts.convention) == (pop, count, "stdcall")


def test_a_variadic_import_pops_nothing():
    facts = win_api_stack.lookup("wsprintfW", "USER32.dll")
    assert facts.convention == "cdecl"
    assert facts.pop_bytes == 0
    assert facts.argument_bytes is None and facts.argument_count is None


def test_api_set_contracts_and_ordinals_resolve():
    contract = "api-ms-win-core-file-l1-1-0.dll"
    assert win_api_stack.lookup("CreateFileW", contract).pop_bytes == 28
    # ws2_32 ordinal 23 is socket(af, type, protocol).
    assert win_api_stack.lookup("#23", "WS2_32.dll").pop_bytes == 12


def test_nothing_is_guessed():
    assert win_api_stack.lookup("CreateFileW", "mylib.dll") is None
    assert win_api_stack.lookup("NotAnApiFunction", "KERNEL32.dll") is None
    assert win_api_stack.lookup("NotAnApiFunction", "") is None
    assert win_api_stack.lookup("CreateFileW", "msvcrt.dll") is None
    assert win_api_stack.lookup("#60000", "WS2_32.dll") is None
    # The metadata states no convention for the kernel image's fastcall exports.
    assert win_api_stack.lookup("IofCompleteRequest", "ntoskrnl.exe") is None


def test_an_unstated_module_answers_only_when_every_listing_agrees(monkeypatch):
    tables = {"a": {"Same": [8, 2], "Differs": [4, 1]}, "b": {"Same": [8, 2], "Differs": [8, 2]}}
    monkeypatch.setattr(win_api_stack, "_modules", lambda: tables)
    win_api_stack._by_name.cache_clear()
    try:
        assert win_api_stack.lookup("Same", "").pop_bytes == 8
        assert win_api_stack.lookup("Differs", "") is None
    finally:
        win_api_stack._by_name.cache_clear()


def test_only_a_module_qualified_name_is_an_import():
    assert win_api_stack.lookup_qualified("KERNEL32.dll::CloseHandle").pop_bytes == 4
    assert win_api_stack.lookup_qualified("CloseHandle") is None
    assert win_api_stack.lookup_qualified("Wrapper::CloseHandle") is None
    assert win_api_stack.lookup_qualified(None) is None


def test_the_shipped_table_is_well_formed():
    path = Path(win_api_stack.__file__).resolve().parent.parent / "data" / "win_api_stack.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert path.stat().st_size < 1_000_000
    for source in document["sources"]:
        assert source["package"] and source["version"] and len(source["sha256"]) == 64
    modules = document["modules"]
    assert list(modules) == sorted(modules)
    for module, entries in modules.items():
        assert module == module.lower() and not module.endswith(".dll")
        assert list(entries) == sorted(entries)
        for entry in entries.values():
            assert len(entry) == 2 or (len(entry) == 3 and entry[2] == "c")
            size, count = entry[0], entry[1]
            if size is None:
                assert count is None and len(entry) == 3
                continue
            # Every argument takes at least four bytes; no Win32 function
            # pops more than a few hundred.
            assert size % 4 == 0 and 0 <= 4 * count <= size <= 256


# -- the generator, on synthetic signatures ----------------------------------


@pytest.fixture(scope="module")
def generator():
    spec = importlib.util.spec_from_file_location("generate_win_api_stack", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sizer(generator):
    """A sizer whose TypeDefOrRef indexes 1-4 are made-up types."""
    types = {
        1: ("struct", 8, 4),  # POINT-like
        2: ("struct", 16, 4),
        3: ("enum", 4, 4),
        4: ("pointer", 4, 4),  # an interface
        5: ("struct", 3, 1),
    }
    return generator.TypeSizer(lambda coded: coded >> 2, lambda key: types[key])


def _struct(index):
    return bytes([0x11, index << 2])


def test_generator_sizes_arguments_under_x86_rules(generator):
    sizer = _sizer(generator)
    # (int64, double, char*, short, POINT, enum, interface) -> int
    signature = (
        bytes([0x00, 7, 0x08, 0x0A, 0x0D, 0x0F, 0x04, 0x06])
        + _struct(1)
        + _struct(3)
        + bytes([0x12, 4 << 2])
    )
    assert sizer.stack_facts(signature, 0x0100) == [8 + 8 + 4 + 4 + 8 + 4 + 4, 7]
    assert sizer.stack_facts(signature, 0x0200) == [40, 7, "c"]


def test_generator_adds_the_hidden_result_pointer_only_for_large_structures(generator):
    sizer = _sizer(generator)
    one_int = lambda result: bytes([0x00, 1]) + result + bytes([0x08])
    assert sizer.stack_facts(one_int(_struct(2)), 0x0100) == [8, 1]
    assert sizer.stack_facts(one_int(_struct(5)), 0x0100) == [8, 1]
    assert sizer.stack_facts(one_int(_struct(1)), 0x0100) == [4, 1]


def test_generator_refuses_what_it_cannot_prove(generator):
    sizer = _sizer(generator)
    assert sizer.stack_facts(bytes([0x05, 1, 0x01, 0x08]), 0x0200) == [None, None, "c"]
    with pytest.raises(generator.Unproven):
        sizer.stack_facts(bytes([0x00, 0, 0x01]), 0x0500)  # fastcall
    with pytest.raises(generator.Unproven):
        sizer.stack_facts(bytes([0x00, 1, 0x01, 0x1D, 0x08]), 0x0100)  # SZARRAY by value
    with pytest.raises(generator.Unproven):
        sizer.stack_facts(bytes([0x00, 2, 0x01, 0x08]), 0x0100)  # truncated


def test_generator_lays_out_structures_as_msvc_does(generator):
    # { char; __int64; char } aligns the 64-bit member to 8 by default and to
    # 4 under pack(4); a union is as large as its largest member.
    fields = [(1, 1, None), (8, 8, None), (1, 1, None)]
    assert generator.layout_struct(fields, 0, 0, False) == (24, 8)
    assert generator.layout_struct(fields, 4, 0, False) == (16, 4)
    union = [(4, 4, 0), (8, 8, 0)]
    assert generator.layout_struct(union, 0, 0, True) == (8, 8)
    with pytest.raises(generator.Unproven):
        generator.layout_struct([], 0, 0, False)


# -- call-site argument recovery ----------------------------------------------


def _decode(hex_bytes: str, names: dict[int, str]) -> dict:
    """One straight-line function record, as the disassembler builds it."""
    nyxstone = pytest.importorskip("nyxstone")
    from blint.lib.disassembler import _resolve_direct_calls

    decoder = nyxstone.Nyxstone(target_triple="i686-unknown-linux-gnu", immediate_style=0)
    instructions = decoder.disassemble_to_instructions(list(bytes.fromhex(hex_bytes)), ENTRY)
    lines = [instruction.assembly.strip() for instruction in instructions]
    _, targets = _resolve_direct_calls(instructions, names, "i686-pc-windows-msvc")
    return {
        "name": "caller",
        "address": hex(ENTRY),
        "assembly": "\n".join(lines),
        "instruction_count": len(lines),
        "instruction_lengths": [len(instruction.bytes) for instruction in instructions],
        "cfg": {"blocks": [{"instructions": len(lines)}], "edges": []},
        "direct_call_targets": targets,
    }


def _records(record, triple="i686-pc-windows-msvc", binary_format="PE") -> list[dict]:
    records, method = recover_call_site_arguments_with_method(record, triple, binary_format)
    assert method == "dataflow"
    return records


# mov dword ptr [esp+8], 7 | push 1 | call [SLOT] | mov eax, [esp+8] |
# push eax | call 0x401100
READ_BACK = "c7442408070000006a01ff15002040008b44240850e8e6000000"
LOCAL = {0x401100: "consume"}


def _read_back(callee: str) -> list:
    record = _decode(READ_BACK, {SLOT: callee, **LOCAL})
    return _records(record)[-1]["arguments"]


@pytest.mark.needs_disassembler
def test_a_known_pop_keeps_the_frame_located():
    # CloseHandle pops the 4 bytes pushed for it, so [esp+8] is still the
    # slot the constant was stored in.
    assert _read_back("KERNEL32.dll::CloseHandle") == [7]


@pytest.mark.needs_disassembler
def test_a_cdecl_import_leaves_the_stack_pointer_alone():
    # wsprintfW pops nothing: the pushed word is still on the stack, so the
    # same operand names the slot four bytes lower, which was never written.
    assert _read_back("USER32.dll::wsprintfW") == []


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    "callee",
    ["mylib.dll::CloseHandle", "KERNEL32.dll::NotAnApiFunction", "CloseHandle"],
)
def test_without_a_known_pop_the_frame_is_lost(callee):
    assert _read_back(callee) == []


@pytest.mark.needs_disassembler
def test_the_callers_own_cleanup_still_applies():
    # mov [esp+4], 7 | push 1 | call [SLOT] | add esp, 4 | mov eax, [esp] ...
    # is what a cdecl caller does; [esp] after the cleanup is entry+0, so the
    # value stored at entry+4 reads at [esp+4].
    record = _decode(
        "c7442404070000006a01ff150020400083c4048b44240450e8e3000000",
        {SLOT: "USER32.dll::wsprintfW", **LOCAL},
    )
    assert _records(record)[-1]["arguments"] == [7]


@pytest.mark.needs_disassembler
def test_a_register_call_pops_when_the_register_holds_one_slot():
    # mov esi, [SLOT] | mov [esp+8], 7 | push 1 | call esi | push 2 |
    # call esi | mov eax, [esp+8] | push eax | call 0x401100
    record = _decode(
        "8b3500204000c7442408070000006a01ffd66a02ffd68b44240850e8df000000",
        {SLOT: "KERNEL32.dll::CloseHandle", **LOCAL},
    )
    assert _records(record)[-1]["arguments"] == [7]


@pytest.mark.needs_disassembler
def test_a_register_call_after_a_second_load_is_not_trusted():
    # mov esi, [SLOT] | mov esi, [ebp+8] | mov [esp+8], 7 | push 1 | call esi |
    # mov eax, [esp+8] | push eax | call 0x401100
    record = _decode(
        "8b35002040008b7508c7442408070000006a01ffd68b44240850e8e2000000",
        {SLOT: "KERNEL32.dll::CloseHandle", **LOCAL},
    )
    assert _records(record)[-1]["arguments"] == []


@pytest.mark.needs_disassembler
def test_an_unresolved_indirect_call_loses_the_frame():
    # call eax in place of the import call: nothing names it.
    record = _decode(
        "c7442408070000006a01ffd08b44240850e8ea000000",
        dict(LOCAL),
    )
    assert _records(record)[-1]["arguments"] == []


@pytest.mark.needs_disassembler
def test_a_local_whose_address_was_passed_is_forgotten():
    # mov [esp+8], 7 | lea eax, [esp+K] | push eax | call [SLOT] |
    # mov eax, [esp+8] | push eax | call 0x401100. With K = 8 the callee may
    # have rewritten the slot; with K = 12 it received a slot above it.
    for displacement, expected in (("08", []), ("0c", [7])):
        record = _decode(
            f"c7442408070000008d4424{displacement}50ff15002040008b44240850e8e3000000",
            {SLOT: "KERNEL32.dll::CloseHandle", **LOCAL},
        )
        assert _records(record)[-1]["arguments"] == expected, displacement


@pytest.mark.needs_disassembler
def test_the_parameter_count_bounds_the_stack_arguments():
    # Two words are pushed, CloseHandle takes one; the variadic call takes both.
    for callee, expected in (
        ("KERNEL32.dll::CloseHandle", [1]),
        ("USER32.dll::wsprintfW", [1, 2]),
        ("mylib.dll::CloseHandle", [1, 2]),
    ):
        record = _decode("6a026a01ff1500204000", {SLOT: callee})
        assert _records(record)[0]["arguments"] == expected, callee


@pytest.mark.needs_disassembler
def test_elf_and_x64_never_consult_the_table(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("the table was consulted")

    monkeypatch.setattr(win_api_stack, "lookup", refuse)
    record = _decode("6a026a01ff1500204000", {SLOT: "KERNEL32.dll::CloseHandle"})
    assert _records(record, "i686-unknown-linux-gnu", "ELF")[0]["arguments"] == [1, 2]
    _records(record, "x86_64-pc-windows-msvc", "PE")


# -- the memory-safety engine --------------------------------------------------


def _sp_after_call(import_name, library, *, pe=True, name=None) -> int | None:
    from blint.lib.memsafe.effects import CallSite, call_effect
    from blint.lib.memsafe.transfer import TransferContext, entry_state

    ctx = TransferContext(arch="i386", convention=I386_CDECL, pe_image=pe)
    state = entry_state(ctx)
    call = CallSite(
        address=0x1010,
        target=0x2000,
        name=name or import_name,
        import_name=import_name,
        import_library=library,
    )
    effect = call_effect(state, call=call, ctx=ctx, provider=None)
    offset = effect.state.sp_frame_offset
    value = offset.as_constant()
    return None if value is None else (value - (1 << 32) if value >> 31 else value)


def test_the_engine_moves_the_stack_pointer_by_the_table_count():
    assert _sp_after_call("CreateFileW", "KERNEL32.dll") == 28
    assert _sp_after_call("GetTickCount", "KERNEL32.dll") == 0
    assert _sp_after_call("wsprintfW", "USER32.dll") == 0


def test_the_engine_does_not_guess():
    assert _sp_after_call("CreateFileW", "mylib.dll") is None
    assert _sp_after_call("NotAnApiFunction", "KERNEL32.dll") is None
    # A local function with an API's name has no import name.
    assert _sp_after_call(None, "", name="CreateFileW") is None
    # An ELF import is never looked up.
    assert _sp_after_call("CreateFileW", "", pe=False) is None


@pytest.mark.parametrize(("unwind_delta", "expected"), [(28, 28), (0, 0), (12, None)])
def test_the_unwind_row_keeps_priority_over_the_table(unwind_delta, expected):
    from blint.lib.memsafe.effects import CallSite, call_effect
    from blint.lib.memsafe.frames import CallEffect, FrameLayout
    from blint.lib.memsafe.transfer import TransferContext, entry_state

    frame = FrameLayout(arch="i386", pointer_bytes=4, frame_bottom=None, body_sp_delta=None)
    frame.call_effects[0x1010] = CallEffect(unwind_delta=unwind_delta)
    ctx = TransferContext(arch="i386", convention=I386_CDECL, frame=frame, pe_image=True)
    call = CallSite(address=0x1010, import_name="CreateFileW", import_library="KERNEL32.dll")
    state = call_effect(entry_state(ctx), call=call, ctx=ctx, provider=None).state
    assert state.sp_frame_offset.as_constant() == expected


@pytest.mark.parametrize(
    ("effect", "expected"),
    [
        ({"api_pop": 28}, 12),
        ({"callee_pop": 4, "api_pop": 28}, -12),
        ({"unwind_delta": -16, "api_pop": 28}, -16),
        ({"unwind_delta": 12, "api_pop": 28}, 12),
        ({"unwind_delta": 0, "api_pop": 28}, None),
        ({}, None),
    ],
)
def test_the_frame_pass_orders_the_same_proofs(effect, expected):
    from types import SimpleNamespace

    from blint.lib.memsafe.frames import CallEffect, _delta_after_call, _machine

    machine = _machine("i386", I386_CDECL, {0x1010: CallEffect(**effect)})
    assert _delta_after_call(SimpleNamespace(address=0x1010), -16, machine) == expected
