"""Stack probe calls and stack guard checks, by name and by their instructions.

The register contracts are the ones Microsoft documents for ``/Gs`` and the
x64 and ARM64 prolog helpers: the size goes in rax (bytes), x15 (units of
16 bytes) or eax (bytes), and only the i386 helper moves the stack pointer.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe.guards import checks_stack_guard, is_cookie_check
from blint.lib.memsafe.isa.structured import decode_function_bytes
from blint.lib.memsafe.probes import is_probe_name, probe_body, stack_probes
from blint.lib.memsafe.runner import analyze_binary
from tests.coff_assembly import assembled

pytestmark = pytest.mark.needs_disassembler

SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety" / "bin"
TRIPLES = {
    "x86_64": "x86_64-linux-gnu",
    "i386": "i386-linux-gnu",
    "aarch64": "aarch64-linux-gnu",
}
BASE, HELPER = 0x1000, 0x8000


def _decoded(arch: str, listing: str, **labels: int):
    from blint.lib.disassembler import Nyxstone

    code = bytes(Nyxstone(TRIPLES[arch]).assemble(listing, BASE, labels))
    return decode_function_bytes(code, address=BASE, arch_target=TRIPLES[arch])


# The loops of the three helpers: a register walks down one page at a time
# and every pass touches the page it reached.
BODIES = {
    "x86_64": """
    push rcx
    push rax
    cmp rax, 4096
    lea rcx, [rsp + 24]
    jb last
    next:
    sub rcx, 4096
    test qword ptr [rcx], rcx
    sub rax, 4096
    cmp rax, 4096
    ja next
    last:
    sub rcx, rax
    test qword ptr [rcx], rcx
    pop rax
    pop rcx
    ret
    """,
    "aarch64": """
    lsl x16, x15, #4
    mov x17, sp
    next:
    sub x17, x17, #1, lsl #12
    subs x16, x16, #4096
    ldr xzr, [x17]
    b.gt next
    ret
    """,
    "i386": """
    push ecx
    cmp eax, 4096
    lea ecx, [esp + 8]
    jb last
    next:
    sub ecx, 4096
    test dword ptr [ecx], ecx
    sub eax, 4096
    cmp eax, 4096
    ja next
    last:
    sub ecx, eax
    test dword ptr [ecx], ecx
    mov eax, esp
    mov esp, ecx
    mov ecx, dword ptr [eax]
    push dword ptr [eax + 4]
    ret
    """,
}


@pytest.mark.parametrize(("arch", "moves"), [("x86_64", False), ("aarch64", False), ("i386", True)])
def test_a_helper_is_known_by_its_page_loop(arch, moves):
    assert probe_body(_decoded(arch, BODIES[arch]), arch) is moves


@pytest.mark.parametrize("arch", ["x86_64", "aarch64", "i386"])
def test_a_loop_that_steps_by_another_amount_or_touches_nothing_is_no_probe(arch):
    body = BODIES[arch]
    assert probe_body(_decoded(arch, body.replace("4096\n    test", "2048\n    test").replace("#1, lsl", "#2, lsl")), arch) is None
    untouched = "\n".join(line for line in body.splitlines() if "[rcx]" not in line and "[ecx]" not in line)
    assert probe_body(_decoded(arch, untouched.replace("ldr xzr, [x17]", "nop")), arch) is None


CALLS = {
    ("x86_64", "mov eax, 40040; call helper; sub rsp, rax; ret"): (40040, False, True),
    ("x86_64", "mov eax, ecx; add rax, 15; and rax, -16; call helper; sub rsp, rax; ret"): (None, False, True),
    ("aarch64", "mov x15, #2501; bl helper; sub sp, sp, x15, lsl #4; ret"): (40016, False, True),
    ("aarch64", "movz x15, #1; movk x15, #1, lsl #16; bl helper; sub sp, sp, x15, lsl #4; ret"): (
        16 * 65537,
        False,
        True,
    ),
    ("i386", "mov eax, 40004; call helper; ret"): (40004, True, False),
    ("i386", "lea eax, [ecx + 3]; and eax, -4; call helper; ret"): (None, True, False),
}


@pytest.mark.parametrize(("arch", "listing"), CALLS)
def test_an_unnamed_helper_is_read_from_its_body(arch, listing):
    amount, adjusts, subtracted = CALLS[arch, listing]
    code = _decoded(arch, listing.replace(";", "\n"), helper=HELPER)
    body = _decoded(arch, BODIES[arch])

    def probes(body_of):
        return list(stack_probes(code, arch, name_of=lambda ins: "sub_8000", body_of=body_of).values())

    (probe,) = probes(lambda address, size: body if address == HELPER else [])
    assert (probe.amount, probe.adjusts, probe.adjustment is not None) == (amount, adjusts, subtracted)
    assert probes(lambda address, size: _decoded(arch, "ret")) == []
    assert probes(None) == []


@pytest.mark.parametrize(
    ("listing", "amount"),
    [
        ("mov eax, 40040; nop; call helper; sub rsp, rax; ret", 40040),
        ("mov eax, 40040; jmp in; mov eax, 8; in: call helper; sub rsp, rax; ret", None),
        ("jmp in; mov eax, 40040; in: nop; call helper; sub rsp, rax; ret", None),
        ("jmp in; mov eax, 40040; call helper; in: sub rsp, rax; ret", None),
    ],
)
def test_a_branch_that_may_bring_another_size_leaves_the_amount_open(listing, amount):
    code = _decoded("x86_64", listing.replace(";", "\n").replace("in:", "in:\n"), helper=HELPER)
    (probe,) = stack_probes(code, "x86_64", name_of=lambda ins: "__chkstk").values()
    assert probe.amount == amount


@pytest.mark.parametrize(
    ("arch", "name", "adjusts"),
    [
        ("i386", "__chkstk", True),
        ("i386", "__alloca_probe", True),
        ("i386", "___chkstk_ms", False),
        ("x86_64", "___chkstk", True),
        ("x86_64", "__chkstk", False),
    ],
)
def test_which_named_helpers_move_the_stack_pointer(arch, name, adjusts):
    code = _decoded(arch, "mov eax, 40040\ncall helper\nret", helper=HELPER)
    (probe,) = stack_probes(code, arch, name_of=lambda ins: name).values()
    assert probe.adjusts is adjusts


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("__chkstk", True),
        ("___chkstk_ms", True),
        ("__alloca_probe", True),
        ("___chkstk_darwin", True),
        ("chkstk", False),
        ("alloca", False),
        ("_malloc", False),
    ],
)
def test_the_names_of_the_helpers(name, expected):
    assert is_probe_name(name) is expected


# -- frames and coverage ----------------------------------------------------------

BIG_FRAMES = {
    ("x86_64", "__chkstk"): "mov eax, 40040; call {probe}; sub rsp, rax; lea rcx, [rsp + 32]; call use; add rsp, 40040; ret",
    ("x86_64", "___chkstk_ms"): "mov eax, 40040; call {probe}; sub rsp, rax; lea rcx, [rsp + 32]; call use; add rsp, 40040; ret",
    ("aarch64", "__chkstk"): (
        "stp x29, x30, [sp, #-16]!; mov x29, sp; mov x15, #2501; bl {probe}; sub sp, sp, x15, lsl #4;"
        "add x0, sp, #8; bl use; mov sp, x29; ldp x29, x30, [sp], #16; ret"
    ),
}


def _scan(tmp_path, arch, functions, rules="all"):
    path = tmp_path / "code.obj"
    path.write_bytes(assembled(arch, functions))
    return analyze_binary(str(path), parse(str(path), True), rules=rules, min_confidence="low")


def _ratio(report, name):
    ratio = report.coverage[0].to_dict()["mitigation_coverage"]["ratios"][name]
    return ratio["protected"], ratio["out_of"]


@pytest.mark.parametrize(("arch", "probe"), BIG_FRAMES)
def test_a_frame_allocated_through_the_probe_is_counted_and_protected(tmp_path, arch, probe):
    listing = BIG_FRAMES[arch, probe]
    small = listing.replace("40040", "104").replace("#2501", "#5")
    report = _scan(tmp_path, arch, {"f": listing.format(probe=probe), "g": small.format(probe=probe)})
    assert _ratio(report, "stack_clash") == (1, 1)


def test_a_large_frame_without_a_probe_is_counted_as_unprotected(tmp_path):
    listing = "sub rsp, 40040; lea rcx, [rsp + 32]; call use; add rsp, 40040; ret"
    assert _ratio(_scan(tmp_path, "x86_64", {"f": listing}), "stack_clash") == (0, 1)


def test_the_extent_of_a_buffer_in_a_probed_frame(tmp_path):
    """The frame is 40024 bytes, so 40016 bytes from [rsp + 32] pass its end."""
    listing = """
    mov eax, 40024
    call __chkstk
    sub rsp, rax
    lea rcx, [rsp + 32]
    xor edx, edx
    mov r8d, {length}
    call memset
    add rsp, 40024
    ret
    """
    for length, expected in ((40100, 1), (39984, 0)):
        report = _scan(tmp_path, "x86_64", {"f": listing.format(length=length)}, rules="BLINT-MS-COPY-001")
        assert len(report.findings) == expected


def test_a_linked_image_without_symbols_counts_its_probed_frames():
    path = str(SUBSET / "zig" / "windows-x86_64-gnu" / "plain-O2" / "binary__bin06_wrappers_alloca.dll")
    assert _ratio(analyze_binary(path, parse(path, True), rules="BLINT-MS-STACK-001"), "stack_clash") == (14, 14)


# -- guard checks ------------------------------------------------------------------

GUARDED = {
    "x86_64": """
    push rsi
    sub rsp, 48
    mov rsi, qword ptr [rip + guard]
    mov rax, qword ptr [rsi]
    xor rax, rsp
    mov qword ptr [rsp + 40], rax
    call use
    mov rcx, qword ptr [rsp + 40]
    xor rcx, rsp
    mov rdx, qword ptr [rsi]
    cmp rdx, rcx
    jne bad
    add rsp, 48
    pop rsi
    ret
    bad:
    call fail
    """,
    "aarch64": """
    sub sp, sp, #48
    stp x29, x30, [sp, #32]
    adrp x8, #147456
    ldr x8, [x8, #112]
    ldr x8, [x8]
    str x8, [sp, #24]
    bl use
    adrp x8, #147456
    ldr x8, [x8, #112]
    ldr x9, [sp, #24]
    ldr x8, [x8]
    cmp x8, x9
    b.ne bad
    ldp x29, x30, [sp, #32]
    add sp, sp, #48
    ret
    bad:
    bl fail
    """,
}
CALLER_SAVED = {
    "x86_64": ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"),
    "aarch64": tuple(f"x{number}" for number in range(19)),
}


# The table slots that hold the guard's address in the two listings.
GUARD_SLOT = {"x86_64": 0x9000, "aarch64": 0x25070}


def _guarded(arch: str, listing: str, named: bool = True) -> bool:
    code = _decoded(arch, listing, use=0x6000, fail=0x7000, guard=0x9000)
    return checks_stack_guard(
        code,
        caller_saved=CALLER_SAVED[arch],
        never_returns=lambda target: target == 0x7000,
        is_guard=lambda address: named and address == GUARD_SLOT[arch],
    )


@pytest.mark.parametrize("arch", GUARDED)
def test_a_guard_check_is_read_from_its_instructions(arch):
    assert _guarded(arch, GUARDED[arch])


def test_an_unnamed_value_is_the_guard_only_with_the_frame_address_in_it():
    # long saved = global; use(); if (saved != global) stop(); compiles to
    # the listings without the two xor instructions.
    assert _guarded("x86_64", GUARDED["x86_64"], named=False)
    plain = GUARDED["x86_64"].replace("xor rax, rsp\n", "").replace("xor rcx, rsp\n", "")
    assert _guarded("x86_64", plain)
    assert not _guarded("x86_64", plain, named=False)
    assert not _guarded("aarch64", GUARDED["aarch64"], named=False)


@pytest.mark.parametrize(
    ("arch", "load", "expected"),
    [
        ("x86_64", "mov rax, qword ptr fs:[40]", True),
        ("x86_64", "mov rax, qword ptr fs:[48]", False),
        ("aarch64", "mrs x8, tpidr_el0; ldr x8, [x8, #40]", True),
        ("aarch64", "mrs x8, tpidr_el0; ldr x8, [x8, #48]", False),
    ],
)
def test_the_thread_slot_of_the_guard_is_known(arch, load, expected):
    if arch == "x86_64":
        listing = f"""
        sub rsp, 40; {load}; mov qword ptr [rsp + 32], rax; call use
        {load}; cmp rax, qword ptr [rsp + 32]; jne bad; add rsp, 40; ret
        bad: call fail
        """
    else:
        listing = f"""
        sub sp, sp, #32; {load}; str x8, [sp, #8]; bl use
        {load}; ldr x9, [sp, #8]; cmp x8, x9; b.ne bad; add sp, sp, #32; ret
        bad: bl fail
        """
    assert _guarded(arch, listing.replace(";", "\n").replace("bad:", "bad:\n"), named=False) is expected


@pytest.mark.parametrize(
    ("arch", "old", "new"),
    [
        # The failing side returns to its caller: an ordinary comparison of a
        # saved global with its present value.
        ("x86_64", "call fail", "call use"),
        ("aarch64", "bl fail", "bl use"),
        # The slot is compared with another value.
        ("x86_64", "mov rdx, qword ptr [rsi]", "mov rdx, qword ptr [rsi + 8]"),
        ("aarch64", "ldr x8, [x8]\n    cmp", "ldr x8, [x8, #8]\n    cmp"),
        # The value is stored after the first call, not in the prologue.
        ("x86_64", "xor rax, rsp\n", "call use\n    mov rax, qword ptr [rsi]\n    xor rax, rsp\n"),
        # Another slot is read back.
        ("aarch64", "ldr x9, [sp, #24]", "ldr x9, [sp, #16]"),
    ],
)
def test_code_that_differs_in_one_place_is_no_guard_check(arch, old, new):
    listing = GUARDED[arch]
    assert old in listing
    assert not _guarded(arch, listing.replace(old, new))


def test_the_microsoft_cookie_routine_is_known_by_the_cookie_it_compares():
    listing = """
    cmp rcx, qword ptr [rip + guard]
    jne bad
    rol rcx, 16
    test cx, -1
    jne bad
    ret
    bad:
    ror rcx, 16
    jmp fail
    """
    code = _decoded("x86_64", listing, guard=0x9000, fail=0x7000)
    cookie = code[0].memory[0].pc_relative_address
    assert is_cookie_check(code, cookie)
    assert not is_cookie_check(code, cookie + 8)


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("ret", True),
        ("bx lr", True),
        ("bxeq lr", True),
        ("pop {r4, pc}", True),
        ("ldm sp!, {r4, pc}", True),
        ("mov pc, lr", True),
        ("bl 0x100", False),
        ("push {r4, lr}", False),
        ("ldr r0, [pc, #4]", False),
        ("udf #0", False),
    ],
)
def test_a_write_of_the_arm32_program_counter_may_return(line, expected):
    from blint.lib.memsafe.runner import _may_return

    assert _may_return(line) is expected
