"""Per-function mitigation coverage ratios and the wasm stack-pointer read.

Every expectation is a fact read from the probes with ``llvm-objdump``
(noted beside each test), never blint's own output:

- ``zig-aarch64-canary-strong``: ``probe_fortify`` at 0x10a84 loads the
  guard with ``adrp x8, 0x21000`` / ``ldr x8, [x8, #0x178]`` / ``ldr x8,
  [x8]``, stores it to the frame and ends in ``bl __stack_chk_fail@plt``.
  The slot 0x21178 is the GOT entry of ``__stack_chk_guard``.
- ``zig-x86_64-canary-strong``: ``__libc_csu_init`` makes one indirect
  call (``callq *(%r12)``) and no direct call; ``main`` calls ``strcpy``,
  ``sprintf`` and ``memcpy`` through the PLT and no ``__*_chk``.
"""

from __future__ import annotations

import sys
from pathlib import Path

import lief
import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent))

from blint.lib.binary import parse
from blint.lib.memsafe.address_taken import address_taken_functions
from blint.lib.memsafe.coverage import (
    coverage_for_function,
    is_crt_glue,
    summarize_coverage,
)
from blint.lib.memsafe.runner import analyze_binary

PROBES = TESTS / "data" / "memory-safety" / "probes"
STRIPPED_AARCH64 = (
    TESTS / "data" / "memory-safety" / "stripped" / "gcc" / "linux-aarch64-gnu"
    / "plain-O2" / "binary__bin21_gcc_stack_clash.so"
)
GLUE = {
    "_start", "_init", "_fini", "__libc_csu_init", "__libc_csu_fini",
    "__do_global_dtors_aux", "register_tm_clones", "deregister_tm_clones",
    "frame_dummy",
}


def _block(path: Path) -> dict:
    if not path.exists():
        pytest.skip(f"{path.name} is missing")
    report = analyze_binary(str(path), parse(str(path), True), rules="all", min_confidence="low")
    block = report.coverage[0].to_dict().get("mitigation_coverage")
    assert block and block.get("ratios"), block
    return block


def _ratios(name: str) -> dict:
    return _block(PROBES / name)["ratios"]


# ---------------------------------------------------------------- canary


@pytest.mark.needs_disassembler
def test_aarch64_canary_strong_reads_five_of_five():
    # The x86_64 build of the same program has the same five risky
    # functions, and the AArch64 build guards all five.
    ratios = _ratios("zig-aarch64-canary-strong")
    assert (ratios["canary"]["protected"], ratios["canary"]["out_of"]) == (5, 5)
    assert ratios["canary"]["unprotected_count"] == 0


@pytest.mark.needs_disassembler
def test_canary_baselines_and_x86_64_unchanged():
    assert _ratios("zig-x86_64-canary-strong")["canary"]["protected"] == 5
    for name in ("zig-x86_64-baseline", "zig-aarch64-baseline"):
        canary = _ratios(name)["canary"]
        assert canary["protected"] == 0
        assert canary["out_of"] > 0


PROBE_FORTIFY_PROLOGUE = """\
sub sp, sp, #144
stp x29, x30, [sp, #96]
add x29, sp, #96
adrp x8, #69632
ldr x8, [x8, #376]
ldr x8, [x8]
stur x8, [x29, #-8]
ret
"""


def _fact(assembly: str, *, arch: str = "aarch64", format: str = "elf", callees=(), start=0x10A84,
          call_names=None) -> dict:
    record = {
        "assembly": assembly,
        "direct_call_targets": [{"target_name": n, "kind": "direct"} for n in callees],
    }
    fact = coverage_for_function(
        name="f", record=record, analysis=None, arch=arch, format=format,
        debug_variables=[], call_names=call_names or {}, start=start,
    )
    assert fact is not None
    return fact


def test_guard_load_through_the_got_slot_is_recognised_by_relocation_name():
    # 0x10a84 + 5 instructions is page 0x10000; adrp adds 0x11000 and the
    # ldr offset 0x178 gives the slot 0x21178 (llvm-objdump).
    names = {0x21178: "__stack_chk_guard"}
    fact = _fact(PROBE_FORTIFY_PROLOGUE, callees=["__stack_chk_fail"], call_names=names)
    assert fact["canary_protected"] is True
    # A guard load with no failure call is not protection.
    assert _fact(PROBE_FORTIFY_PROLOGUE, call_names=names)["canary_protected"] is False
    # An unrelated slot is no guard.
    assert _fact(PROBE_FORTIFY_PROLOGUE, call_names={0x21178: "environ"})["canary_protected"] is None


@pytest.mark.parametrize(
    "callee",
    ["__stack_chk_fail", "__stack_chk_fail_local", "___stack_chk_fail", "__security_check_cookie"],
)
def test_failure_call_alone_counts_as_protected(callee):
    fact = _fact("push rbp\nmov rbp, rsp\nret\n", arch="x86_64", callees=[callee])
    assert fact["canary_protected"] is True


def test_macho_guard_slot_and_tls_canary_are_recognised():
    names = {0x21178: "___stack_chk_guard"}
    fact = _fact(PROBE_FORTIFY_PROLOGUE, format="macho", callees=["___stack_chk_fail"], call_names=names)
    assert fact["canary_protected"] is True
    tls = "mrs x8, tpidr_el0\nldr x8, [x8, #40]\nstr x8, [sp, #8]\nret\n"
    assert _fact(tls, callees=["__stack_chk_fail"])["canary_protected"] is True
    assert _fact(tls)["canary_protected"] is False


@pytest.mark.needs_disassembler
def test_canary_is_a_lower_bound_without_debug_information():
    # The stripped AArch64 object carries no DWARF, so arrays were not
    # recovered; the probes carry it.
    assert _block(STRIPPED_AARCH64)["ratios"]["canary"]["lower_bound"] is True
    assert "lower_bound" not in _ratios("zig-x86_64-canary-strong")["canary"]


# --------------------------------------------------------- applicability


@pytest.mark.needs_disassembler
def test_inapplicable_ratios_are_not_zero_over_n():
    x86 = _ratios("zig-x86_64-baseline")
    for key in ("return_protection", "cfg"):
        assert x86[key]["state"] == "not_applicable"
        assert x86[key]["protected"] is None and x86[key]["out_of"] is None
        assert x86[key]["not_determined"]
    arm = _ratios("zig-aarch64-baseline")
    assert arm["return_protection"]["state"] == "measured"
    assert arm["return_protection"]["out_of"] > 0
    assert arm["cfg"]["state"] == "not_applicable"


def _facts(**over) -> dict:
    base = {
        "name": "f", "address": 0x1000, "crt_glue": False, "canary_protected": None, "canary_risky": False,
        "fortified_calls": 0, "fortifiable_calls": 0, "landing_pad": False,
        "non_leaf": True, "return_protected": False, "guarded_indirect_calls": 0,
        "indirect_calls": 0, "stack_clash_risky": False, "stack_clash_probed": False,
    }
    base.update(over)
    return base


def test_cfg_separates_pe_without_indirect_calls_from_other_formats():
    pe = summarize_coverage([_facts()], indirect_targets=set(), arch="x86_64", format="pe")
    assert pe["ratios"]["cfg"]["state"] == "no_candidates"
    assert pe["ratios"]["cfg"]["out_of"] == 0
    pe = summarize_coverage(
        [_facts(indirect_calls=3, guarded_indirect_calls=2)],
        indirect_targets=set(), arch="x86_64", format="pe",
    )
    assert (pe["ratios"]["cfg"]["protected"], pe["ratios"]["cfg"]["out_of"]) == (2, 3)
    elf = summarize_coverage([_facts()], indirect_targets=set(), arch="x86_64", format="elf")
    assert elf["ratios"]["cfg"]["state"] == "not_applicable"


def test_landing_pads_not_applicable_without_a_landing_pad_instruction():
    block = summarize_coverage([_facts()], indirect_targets={0x1000}, arch="arm32", format="elf")
    assert block["ratios"]["landing_pads"]["state"] == "not_applicable"
    block = summarize_coverage([_facts()], indirect_targets={0x1000}, arch="x86_64", format="elf")
    assert block["ratios"]["landing_pads"]["state"] == "measured"


# --------------------------------------------------- address-taken functions
#
# The expected names come from the sources (each function is called what is
# done with its address) and from the compilers' -S output; the addresses of
# the stripped file come from llvm-nm on the same build before stripping. See
# tests/data/elf-address-taken/README.md.

ADDRESS_TAKEN = TESTS / "data" / "elf-address-taken"
BY_TABLE = {"by_table_a", "by_table_b", "by_table_c"}
BY_CODE = {"by_argument", "by_store", "by_compare"}


def _taken(name: str, arch: str):
    """(AddressTaken, function names by address) without the engine pass."""
    path = str(ADDRESS_TAKEN / name)
    records = {int(r["address"], 16): r for r in parse(path, True)["disassembled_functions"].values()}
    taken = address_taken_functions(lief.parse(path), arch, records, {})
    return taken, {start: record["name"] for start, record in records.items()}


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    "name,arch,table_source,main_source",
    [
        # How the start file refers to main: glibc 2.39 loads its address with
        # lea or mov on x86-64, reads a relocated word on i386, and calls it
        # directly in the position-fixed AArch64 start file.
        ("x86_64/gcc-pie-full", "x86_64", "relocations", "instructions"),
        ("x86_64/clang-nopie-none", "x86_64", "data", "instructions"),
        ("x86_64/gcc-m32-pie-full", "i386", "relocations", "relocations"),
        ("aarch64/gcc-nopie-standard", "aarch64", "data", None),
    ],
)
def test_address_taken_functions_by_source(name, arch, table_source, main_source):
    taken, names = _taken(name, arch)
    expected = {"relocations": set(), "data": set(), "instructions": set(BY_CODE)}
    expected[table_source] |= BY_TABLE
    if main_source:
        expected[main_source].add("main")
    for source, functions in expected.items():
        assert {names[start] for start in getattr(taken, source)} == functions, source
    # never_taken, never_taken_tail, never_taken_switch, dispatch and
    # exported_direct are only called or jumped to; frame_dummy and
    # __do_global_dtors_aux stand in the initializer arrays.
    assert taken.counts() == {
        "functions": 6 + bool(main_source),
        **{source: len(functions) for source, functions in expected.items()},
    }


@pytest.mark.needs_disassembler
def test_jump_table_entries_of_a_stripped_file_are_not_address_taken():
    taken, names = _taken("x86_64/gcc-nopie-full-stripped", "x86_64")
    assert taken.data == {0x4007E0, 0x4007F0, 0x400800}
    assert taken.instructions == {0x400620, 0x400810, 0x400830, 0x400840}
    # The last word of the jump table is the start of never_taken_switch.cold,
    # which the unwind information lists as a function.
    assert names[0x400610] == "sub_400610"


@pytest.mark.needs_disassembler
def test_numbers_that_equal_a_function_start():
    taken, names = _taken("x86_64/gcc-number-STORED", "x86_64")
    assert {names[start] for start in taken.addresses} == {"main"}
    # A number in an argument register is encoded like a pointer.
    taken, names = _taken("x86_64/gcc-number-AS_ARGUMENT", "x86_64")
    assert {names[start] for start in taken.addresses} == {"main", "victim"}


@pytest.mark.needs_disassembler
def test_landing_pad_ratio_counts_address_taken_functions():
    pads = _block(ADDRESS_TAKEN / "x86_64" / "gcc-pie-full")["ratios"]["landing_pads"]
    assert (pads["protected"], pads["out_of"], pads["unprotected"]) == (7, 7, [])
    assert pads["address_taken"] == {
        "functions": 7, "relocations": 3, "data": 0, "instructions": 4,
    }
    assert pads["denominator_note"] == "exported and address-taken functions"
    mixed = _block(ADDRESS_TAKEN / "x86_64" / "gcc-mixed-full")["ratios"]["landing_pads"]
    assert (mixed["protected"], mixed["out_of"], mixed["unprotected"]) == (7, 8, ["asm_helper"])
    none = _block(ADDRESS_TAKEN / "x86_64" / "clang-nopie-none")["ratios"]["landing_pads"]
    assert (none["protected"], none["out_of"]) == (0, 7)
    arm = _block(ADDRESS_TAKEN / "aarch64" / "gcc-nopie-standard")["ratios"]["landing_pads"]
    assert (arm["protected"], arm["out_of"]) == (6, 6)


def _built(assembly: str, arch: str, *, size: int = 4, start: int = 0x10000, fixed: bool = False) -> set[int]:
    from blint.lib.memsafe.address_taken import _built_addresses
    from blint.lib.memsafe.isa.decode import parse_instructions

    lines = assembly.strip().split("\n")
    items = [(line.strip(), start + size * index, size, b"") for index, line in enumerate(lines)]
    return set(_built_addresses(parse_instructions(items, arch=arch), arch, fixed=fixed, got=None))


def test_two_instruction_addresses():
    # adrp gives the page of the instruction plus 0x2000, add the rest.
    assert _built("adrp x0, #8192\nadd x0, x0, #0x340", "aarch64") == {0x12340}
    # A conditional branch in between leaves the page in the register.
    assert _built("adrp x0, #8192\ncbz x1, #16\nadd x2, x0, #0x340", "aarch64") == {0x12340}
    # An overwritten register, a call and code reached from elsewhere do not.
    assert _built("adrp x0, #8192\nmov x0, x1\nadd x0, x0, #0x340", "aarch64") == set()
    assert _built("adrp x0, #8192\nbl #64\nadd x0, x0, #0x340", "aarch64") == set()
    assert _built("adrp x0, #8192\nret\nadd x0, x0, #0x340", "aarch64") == set()
    assert _built("adrp x19, #8192\nbl #64\nadd x0, x19, #0x340", "aarch64") == {0x12340}
    assert _built("auipc a0, 2\naddi a0, a0, 832", "riscv64") == {0x12340}
    assert _built("lui a0, 18\naddi a0, a0, 832", "riscv64") == {0x12340}


def test_x86_operands_that_can_hold_an_address():
    # 0x10000 + 7 + 0x2339 for the instruction-relative form.
    assert _built("lea rdi, [rip + 9017]", "x86_64", size=7) == {0x12340}
    assert _built("mov edi, 74560", "x86_64", fixed=True) == {0x12340}
    assert _built("cmp rdi, 74560", "x86_64", fixed=True) == {0x12340}
    assert _built("push 74560", "i386", fixed=True) == {0x12340}
    # Position-independent code has no absolute addresses in its operands.
    assert _built("mov edi, 74560", "x86_64") == set()
    # Arithmetic, 32-bit variables and direct branches.
    for line in ("add edi, 74560", "mov dword ptr [rsp], 74560", "cmp edi, 74560", "and rax, 74560"):
        assert _built(line, "x86_64", fixed=True) == set(), line
    assert _built("call 9019", "x86_64", size=5, fixed=True) == set()


def test_functions_are_told_apart_by_address_not_by_name():
    # Two static functions called init, of which only the second is exported
    # or address-taken, and the first has the landing pad.
    facts = [_facts(name="init", landing_pad=True), _facts(name="init", address=0x2000)]
    pads = summarize_coverage(facts, indirect_targets={0x2000}, arch="x86_64", format="elf")
    pads = pads["ratios"]["landing_pads"]
    assert (pads["protected"], pads["out_of"], pads["unprotected"]) == (0, 1, ["init"])
    both = summarize_coverage(facts, indirect_targets={0x1000, 0x2000}, arch="x86_64", format="elf")
    both = both["ratios"]["landing_pads"]
    assert (both["protected"], both["out_of"], both["unprotected_count"]) == (1, 2, 1)


# --------------------------------------------------------------- fortify


@pytest.mark.needs_disassembler
def test_fortify_ignores_indirect_call_hints():
    # llvm-objdump: __libc_csu_init has only `callq *(%r12)`; main calls
    # strcpy@plt, sprintf@plt and memcpy@plt directly and no __*_chk.
    fortify = _ratios("zig-x86_64-canary-strong")["fortify"]
    assert "__libc_csu_init" not in fortify["unprotected"]
    assert "main" in fortify["unprotected"]


def test_fortify_counts_functions_and_skips_hints():
    record = {
        "assembly": "ret\n",
        "direct_call_targets": [
            {"target_name": "printf", "kind": "indirect_hint"},
            {"target_name": "memcpy", "kind": "direct"},
            {"target_name": "memcpy", "kind": "direct"},
            {"target_name": "__strcpy_chk", "kind": "direct"},
        ],
    }
    fact = coverage_for_function(
        name="f", record=record, analysis=None, arch="x86_64", format="elf",
        debug_variables=[], call_names={},
    )
    # Distinct callees per function: memcpy and __strcpy_chk, not printf.
    assert fact["fortifiable_calls"] == 2
    assert fact["fortified_calls"] == 1


# ------------------------------------------------------------- CRT glue


def test_glue_names():
    for name in GLUE:
        assert is_crt_glue(name)
    assert is_crt_glue("__x86.get_pc_thunk.bx")
    assert not is_crt_glue("main")
    assert not is_crt_glue("init")
    assert not is_crt_glue("start")
    assert is_crt_glue("_frame_dummy", "macho")


def test_glue_is_outside_every_denominator():
    glue = _facts(
        name="_init", crt_glue=True, canary_risky=True, fortifiable_calls=1,
        stack_clash_risky=True,
    )
    own = _facts(name="work", address=0x2000, canary_risky=True, canary_protected=True)
    block = summarize_coverage([glue, own], indirect_targets={0x1000, 0x2000}, arch="x86_64", format="elf")
    ratios = block["ratios"]
    assert ratios["canary"]["out_of"] == 1
    assert ratios["fortify"]["out_of"] == 0
    assert ratios["landing_pads"]["out_of"] == 1
    assert ratios["stack_clash"]["out_of"] == 0
    assert block["crt_glue_excluded"] == 1


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    "name", ["gcc-x86_64-fortify-2", "zig-x86_64-baseline", "zig-aarch64-baseline"]
)
def test_glue_never_listed_as_unprotected(name):
    for key, ratio in _ratios(name).items():
        assert not GLUE & set(ratio["unprotected"]), (name, key)


# ------------------------------------------------------------------ wasm


def _leb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(out)


def _section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + _leb(len(payload)) + payload


def _name(text: str) -> bytes:
    raw = text.encode()
    return _leb(len(raw)) + raw


def _sleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _global(value: int) -> bytes:
    # i32, mutable, init expr i32.const value, end
    return b"\x7f\x01\x41" + _sleb(value) + b"\x0b"


def _module(*, imported_global=False, globals_=(), names=None, data_at=1024) -> bytes:
    body = b"\x00asm\x01\x00\x00\x00"
    if imported_global:
        body += _section(2, _leb(1) + _name("env") + _name("g") + b"\x03\x7f\x01")
    body += _section(5, b"\x01\x00\x01")
    body += _section(6, _leb(len(globals_)) + b"".join(_global(v) for v in globals_))
    if data_at is not None:
        body += _section(11, b"\x01\x00\x41" + _sleb(data_at) + b"\x0b" + _leb(1) + b"x")
    if names:
        entries = _leb(len(names)) + b"".join(_leb(i) + _name(n) for i, n in names.items())
        sub = b"\x07" + _leb(len(entries)) + entries
        body += _section(0, _name("name") + sub)
    return body


def _placement(tmp_path, **kwargs) -> dict:
    path = tmp_path / "m.wasm"
    path.write_bytes(_module(**kwargs))
    metadata = parse(str(path), False)
    assert not metadata.get("errors"), metadata.get("errors")
    return metadata["wasm_posture"]["stack_placement"]


def test_wasm_named_stack_pointer_wins_over_global_order(tmp_path):
    # Global 0 is the heap base 5000; global 1 is the stack pointer 64.
    placement = _placement(tmp_path, globals_=(5000, 64), names={1: "__stack_pointer"})
    assert placement["stack_pointer_initial"] == 64
    assert placement["stack_pointer_source"] == "name_section"
    assert placement["stack_first"] is True


def test_wasm_two_mutable_globals_without_names_is_not_determined(tmp_path):
    placement = _placement(tmp_path, globals_=(5000, 64))
    assert placement["stack_pointer_initial"] is None
    assert placement["stack_first"] is None


def test_wasm_imported_global_is_not_determined(tmp_path):
    placement = _placement(tmp_path, imported_global=True, globals_=(64,))
    assert placement["stack_pointer_initial"] is None
    assert placement["stack_first"] is None


def test_wasm_imported_named_stack_pointer_is_not_determined(tmp_path):
    # Global 0 is the import, named __stack_pointer: no initial value here.
    placement = _placement(
        tmp_path, imported_global=True, globals_=(64,), names={0: "__stack_pointer"}
    )
    assert placement["stack_pointer_initial"] is None


def test_wasm_sole_mutable_global_without_data_segments(tmp_path):
    placement = _placement(tmp_path, globals_=(16,), data_at=None)
    assert placement["stack_pointer_initial"] == 16
    assert placement["stack_pointer_source"] == "sole_mutable_global"
    assert placement["data_segment_count"] == 0
    assert placement["stack_first"] is None


def test_wasm_probe_fixtures_keep_their_placement_and_limits_keys_run():
    # llvm-objdump of the zig modules: one mutable global, 16777216,
    # below the first data segment at 16777216.
    for name in ("zig-wasm-canary-strong.wasm", "zig-wasm-ubsan-trap.wasm"):
        path = PROBES / name
        if not path.exists():
            pytest.skip(f"{name} is missing")
        posture = parse(str(path), False)["wasm_posture"]
        assert posture["stack_placement"]["stack_pointer_initial"] == 16777216
        assert posture["stack_placement"]["stack_first"] is True
        assert posture["memory64"] is False
        assert posture["shared_memory"] is False
    data = TESTS / "data"
    for path in sorted(data.glob("*.wasm")):
        posture = parse(str(path), False)["wasm_posture"]
        assert posture["memory_count"] >= 0
