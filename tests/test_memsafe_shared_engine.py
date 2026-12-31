"""Facts the memory-safety engine reads the same way in every binary format.

Each function below is a short listing assembled into an object, with a
faulty form and a safe form that differ in one place. The expected findings
follow from the listing and from the documented contract of the function it
calls.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe import domain
from blint.lib.memsafe.detectors import intidx_rules
from blint.lib.memsafe.runner import analyze_binary
from blint.lib.memsafe.state import Pointer, Region, RegionKind
from tests.coff_assembly import assembled

FIXTURES = Path(__file__).parent / "data" / "memory-safety"

pytestmark = pytest.mark.needs_disassembler


@pytest.fixture
def scan(tmp_path):
    def run(arch: str, listing: str | dict[str, str], rule: str):
        functions = {"f": listing} if isinstance(listing, str) else listing
        path = tmp_path / "code.obj"
        path.write_bytes(assembled(arch, functions))
        report = analyze_binary(
            str(path), parse(str(path), True), rules=f"BLINT-MS-{rule}", min_confidence="low"
        )
        assert report.coverage[0].functions_analysed == len(functions)
        return [finding.function.name for finding in report.findings]

    return run


# -- stack arguments -------------------------------------------------------------

# p = malloc(64), and a frame slot holds p while another function is called.
WIN64_CALL = """
sub rsp, 120
mov ecx, 64
call malloc
{before}
lea rcx, [rsp + 64]
mov edx, 16
mov r8d, 16
mov r9d, 16
call {callee}
{after}
xor eax, eax
add rsp, 120
ret
"""
READ_BACK = "mov rcx, [rsp + 32]; call free"


@pytest.mark.parametrize(
    ("store", "callee", "after", "expected"),
    [
        # memset has three parameters, so [rsp + 32] is the caller's local.
        ("mov [rsp + 32], rax", "memset", READ_BACK, []),
        # Nothing says how many parameters helper has. A slot the caller reads
        # back is a local, and one it only stores is the fifth argument.
        ("mov [rsp + 32], rax", "helper", READ_BACK, []),
        ("mov [rsp + 32], rax", "helper", "", ["f"]),
        # The sixth position is filled and the fifth is not.
        ("mov [rsp + 40], rax", "helper", "", []),
        # printf takes as many arguments as the caller sets up.
        ("mov [rsp + 32], rax", "printf", "", ["f"]),
        ("mov [rsp + 32], rax", "printf", READ_BACK, []),
    ],
)
def test_a_stack_slot_is_an_argument_only_on_evidence(scan, store, callee, after, expected):
    listing = WIN64_CALL.format(before=store, callee=callee, after=after)
    assert scan("x86_64", listing, "NULL-001") == expected


def test_a_store_before_an_earlier_call_is_no_argument_of_the_next(scan):
    """strlen reads one argument and leaves the slot alone, so it still holds p."""
    listing = """
    sub rsp, 56
    mov [rsp + 48], rcx
    mov ecx, 64
    call malloc
    {early}
    mov rcx, [rsp + 48]
    call strlen
    {late}
    mov rcx, [rsp + 48]
    call helper
    add rsp, 56
    ret
    """
    store = "mov [rsp + 32], rax"
    assert scan("x86_64", listing.format(early=store, late=""), "NULL-001") == []
    late = "mov rax, [rsp + 40]; " + store
    listing = listing.replace("{early}", "mov [rsp + 40], rax")
    assert scan("x86_64", listing.format(late=late), "NULL-001") == ["f"]


# -- index ranges ------------------------------------------------------------------

# int a[10] at sp + 4; if (i > 9 as unsigned) return; a[i] = 1;
ARM64_INDEX = """
sub sp, sp, #64
stp x29, x30, [sp, #48]
bl atoi
str w0, [sp, #4]
{check}
add x8, sp, #8
{store}
out:
ldp x29, x30, [sp, #48]
add sp, sp, #64
ret
"""
UXTW = "mov w9, #1; str w9, [x8, w0, uxtw #2]"
SXTW = "mov w9, #1; str w9, [x8, w0, sxtw #2]"
# Unoptimised code reads the index from its slot again.
RELOADED = "mov w9, #1; ldrsw x10, [sp, #4]; str w9, [x8, x10, lsl #2]"
RELOADED_UNSIGNED = "mov w9, #1; ldr w10, [sp, #4]; str w9, [x8, w10, uxtw #2]"
MOVED = "mov w10, w0; mov w9, #1; str w9, [x8, x10, lsl #2]"


@pytest.mark.parametrize("store", [UXTW, SXTW, MOVED, RELOADED, RELOADED_UNSIGNED])
@pytest.mark.parametrize(
    "check",
    [
        "cmp w0, #9; b.hi out",
        "cmp w0, #10; b.hs out",
        "cmp w0, #10; b.lo in; b out; in:",
        "cmp w0, #9; b.ls in; b out; in:",
        "and w0, w0, #7; str w0, [sp, #4]",
        "cmp w0, #0; ccmp w0, #9, #0, ge; b.gt out",
        "tbnz w0, #31, out; cmp w0, #9; b.gt out",
        "tst w0, #0xfffffff8; b.ne out",
    ],
)
def test_an_index_bounded_on_both_sides_is_not_reported(scan, check, store):
    assert scan("aarch64", ARM64_INDEX.format(check=check, store=store), "IDX-004") == []


@pytest.mark.parametrize("check", ["cmp w0, #9; b.gt out", "cmp w0, #10; b.ge out", "cmp w0, #10; b.lt in; b out; in:"])
def test_an_index_checked_only_from_above_is_reported(scan, check):
    assert scan("aarch64", ARM64_INDEX.format(check=check, store=SXTW), "IDX-004") == ["f"]


X64_INDEX = """
push rbp
sub rsp, 80
lea rbp, [rsp + 80]
call atoi
mov [rbp - 4], eax
{check}
movsxd rax, dword ptr [rbp - 4]
mov dword ptr [rbp + 4*rax - 48], 1
out:
add rsp, 80
pop rbp
ret
"""


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("cmp eax, 9; jg out", ["f"]),
        ("cmp eax, 9; ja out", []),
        ("cmp eax, 10; jae out", []),
        ("test eax, eax; js out; cmp eax, 9; jg out", []),
        ("test eax, -8; jne out", []),
        # A bound on another copy of the value holds for the slot as well.
        ("mov ecx, eax; cmp ecx, 9; ja out", []),
    ],
)
def test_the_x64_bound_checks_of_an_index(scan, check, expected):
    assert scan("x86_64", X64_INDEX.format(check=check), "IDX-004") == expected


def test_a_sign_check_in_a_local_helper_counts(scan):
    # n = read(fd, buf, 16); if (!helper(n)) return; buf[n] = 0;
    caller = """
    sub sp, sp, #48
    stp x29, x30, [sp, #32]
    str x19, [sp, #16]
    mov x1, sp
    mov x2, #15
    bl _read
    mov x19, x0
    bl helper
    cbz w0, out
    strb wzr, [sp, x19]
    out:
    ldr x19, [sp, #16]
    ldp x29, x30, [sp, #32]
    add sp, sp, #48
    ret
    """
    positive = "cmp x0, #0; cset w0, gt; ret"
    other = "cmp x0, #4; cset w0, ne; ret"
    assert scan("aarch64", {"f": caller, "helper": positive}, "IDX-004") == []
    assert scan("aarch64", {"f": caller, "helper": other}, "IDX-004") == ["f"]


@pytest.mark.parametrize(("length", "expected"), [(16, []), (18, ["f"])])
@pytest.mark.parametrize(("callee", "known"), [("strlen", True), ("helper", False)])
def test_a_spilled_buffer_address_is_no_argument_of_a_known_function(scan, callee, known, length, expected):
    """strlen has one parameter, so it cannot reach a buffer through [sp + 8].

    p = malloc(16) lies above the buffer. Unoptimised code spills both
    before the call; an unknown function may take them on the stack.
    """
    listing = f"""
    sub sp, sp, #80
    stp x29, x30, [sp, #64]
    str x0, [sp, #56]
    mov x0, #16
    bl malloc
    add x8, sp, #16
    str x8, [sp, #8]
    str x0, [sp, #48]
    ldr x0, [sp, #56]
    bl {callee}
    ldr x0, [sp, #48]
    ldr x1, [sp, #56]
    mov x2, #{length}
    bl memcpy
    ldp x29, x30, [sp, #64]
    add sp, sp, #80
    ret
    """
    assert scan("aarch64", listing, "COPY-001") == (expected if known else [])


# -- strings, sizes and the heap ------------------------------------------------

# char buf[64]; fgets(buf, 64, stream); n = <callee>(buf); buf[n] = 0;
TERMINATE = """
sub sp, sp, #96
stp x29, x30, [sp, #80]
mov x2, x0
add x0, sp, #8
mov w1, #64
bl fgets
add x0, sp, #8
bl {callee}
add x8, sp, #8
strb wzr, [x8, {index}]
ldp x29, x30, [sp, #80]
add sp, sp, #96
ret
"""


def test_a_string_length_is_not_a_negative_index(scan):
    # buf[strlen(buf)] = 0 writes the terminator over itself, and atoi reads
    # whatever number the line holds.
    assert scan("aarch64", TERMINATE.format(callee="strlen", index="x0"), "IDX-004") == []
    assert scan("aarch64", TERMINATE.format(callee="atoi", index="w0, sxtw"), "IDX-004") == ["f"]


# p = malloc(size); memcpy(p, src, 8);
SIZED = """
stp x29, x30, [sp, #-16]!
mov x29, sp
{size}
bl malloc
cbz x0, none
adr x1, #0
mov x2, #8
bl memcpy
none:
ldp x29, x30, [sp], #16
ret
"""


@pytest.mark.parametrize(
    ("size", "expected"),
    [
        ("lsl x0, x0, #3", ["f"]),
        ("sbfiz x0, x0, #3, #32", ["f"]),
        ("cmp x0, #100; b.hi small; lsl x0, x0, #3; b go; small: mov x0, #8; go:", []),
        ("umulh x8, x0, x1; cbz x8, fits; mov x0, #0; mov x1, #0; fits: mul x0, x0, x1", []),
        # A mask bounds the number, whatever was added to it before.
        ("add x8, x0, #1; and x8, x8, #0xff; lsl x0, x8, #4", []),
        ("and x8, x0, #0xff; lsl x0, x8, #4", []),
    ],
)
def test_a_size_shifted_out_of_a_parameter_can_wrap(scan, size, expected):
    assert scan("aarch64", SIZED.format(size=size), "INT-001") == expected


# p = NULL; if (rand()) p = <allocate>(4); rand(); operator delete(p);
MIXED_FREE = """
sub sp, sp, #32
stp x29, x30, [sp, #16]
str xzr, [sp, #8]
bl rand
cbz w0, none
mov x0, #4
bl {allocate}
str x0, [sp, #8]
none:
bl rand
ldr x0, [sp, #8]
bl _ZdlPv
ldp x29, x30, [sp, #16]
add sp, sp, #32
ret
"""


def test_a_pointer_set_to_null_first_keeps_its_allocation(scan):
    assert scan("aarch64", MIXED_FREE.format(allocate="malloc"), "HEAP-005") == ["f"]
    assert scan("aarch64", MIXED_FREE.format(allocate="_Znwm"), "HEAP-005") == []
    assert scan("aarch64", MIXED_FREE.format(allocate="_Znwy"), "HEAP-005") == []


CONSTRUCTED = """
stp x29, x30, [sp, #-32]!
add x0, sp, #16
bl construct
ldp x29, x30, [sp], #32
ret
"""


def test_an_allocation_the_callee_stores_in_an_object_is_not_discarded(scan):
    construct = """
    stp x29, x30, [sp, #-32]!
    str x0, [sp, #16]
    mov x0, #64
    bl _Znwy
    {keep}
    ldp x29, x30, [sp], #32
    ret
    """
    kept = construct.format(keep="ldr x8, [sp, #16]; str x0, [x8]")
    dropped = construct.format(keep="str x0, [sp, #24]")
    # The object receives the address of a frame slot, not the allocation.
    other_pointer = construct.format(keep="ldr x8, [sp, #16]; add x9, sp, #24; str x9, [x8]")
    assert scan("aarch64", {"f": CONSTRUCTED, "construct": kept}, "HEAP-008") == []
    for construct in (dropped, other_pointer):
        assert "f" in scan("aarch64", {"f": CONSTRUCTED, "construct": construct}, "HEAP-008")


# -- locals addressed through the frame base ----------------------------------------


@pytest.mark.parametrize("frame_base", ["rbp", None])
def test_a_scalar_next_to_an_array_is_its_own_object(scan, monkeypatch, frame_base):
    """Windows Clang points rbp into the middle of the locals.

    The debug information lists ``char data[40]`` at rbp - 48 and names rbp as
    the frame base. A write to rbp - 8, which no variable covers, is a slot
    the compiler laid out, and not an address computed past ``data``.
    """
    from blint.lib.debuginfo.model import (
        DebugInfo,
        FrameLocation,
        LocalVariable,
        Subprogram,
        TypeInfo,
    )

    base = FrameLocation("register", register=6) if frame_base else None
    data = FrameLocation("breg", offset=-48, register=6)

    def read(*_args, **_options):
        info = DebugInfo(path="synthetic", format="coff", arch="x86_64", status="ok")
        low, high = 0x2B001000, 0x2B001040
        info.functions = [Subprogram("f", None, low, high, [(low, high)], base, 4)]
        info.variables = [
            LocalVariable(
                "data", "variable", data, TypeInfo("array", None, 40, 40, 1), function="f", function_ranges=[(low, high)]
            )
        ]
        info.finish()
        return info

    monkeypatch.setattr("blint.lib.debuginfo.reader.read_debug_info", read)
    monkeypatch.setattr("blint.lib.memsafe.objects.read_debug_info", read)
    listing = """
    push rbp
    sub rsp, 112
    lea rbp, [rsp + 80]
    mov qword ptr [rbp - 8], rcx
    mov byte ptr [rbp - 48], 0
    add rsp, 112
    pop rbp
    ret
    """
    assert scan("x86_64", listing, "IDX-001") == ([] if frame_base else ["f"])


# -- Microsoft's bounded printf functions --------------------------------------------

# char text[32], buf[32]; <callee>(buf, count, text, ...);
PRINT = """
sub rsp, 120
lea r8, {format}
lea rcx, [rsp + 80]
mov edx, {count}
call {callee}
add rsp, 120
ret
"""


@pytest.mark.parametrize("callee", ["_snprintf", "_vsnprintf", "_snwprintf", "_vsnwprintf"])
def test_a_format_in_writable_memory_reaches_the_microsoft_printf_functions(scan, callee):
    assert scan("x86_64", PRINT.format(callee=callee, count=32, format="[rsp + 48]"), "FMT-001") == ["f"]


def test_a_count_larger_than_the_buffer_is_reported(scan):
    assert scan("x86_64", PRINT.format(callee="_snprintf", count=200, format="[rip]"), "COPY-002") == ["f"]
    assert scan("x86_64", PRINT.format(callee="_snprintf", count=32, format="[rip]"), "COPY-002") == []


@pytest.mark.parametrize(
    ("name", "terminates", "wide", "failure"),
    [
        ("_snprintf", (), False, "negative"),
        ("_vsnprintf", (), False, "negative"),
        ("_snwprintf", (), True, "negative"),
        ("_vsnwprintf", (), True, "negative"),
        ("vswprintf_s", (0,), True, ""),
        ("_vsnwprintf_s", (0,), True, ""),
        ("snprintf", (0,), False, "negative"),
    ],
)
def test_the_documented_contract_of_each_bounded_printf(name, terminates, wide, failure):
    from blint.lib.memsafe.apis import load

    entry = load().lookup(name, ("ucrt",))
    assert tuple(entry.terminates) == terminates
    assert entry.format.wide is wide
    assert (entry.returns.failure or "") == failure


# -- checks that do not hold what they seem to ---------------------------------------

# int i = atoi(s); <check>; a[i] = 1; with int a[10] in the frame.
A64_CHECKED_INDEX = """
stp x29, x30, [sp, #-80]!
str x19, [sp, #16]
mov x19, x0
bl atoi
{check}
add x8, sp, #32
mov w9, #1
str w9, [x8, w0, sxtw #2]
out:
ldr x19, [sp, #16]
ldp x29, x30, [sp], #80
ret
"""


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        # if (i < 0) return; if (i > 9) return;
        ("tbnz w0, #31, out; cmp w0, #9; b.gt out", []),
        # if (i >= 0) return;
        ("tbz w0, #31, out", ["f"]),
        # if (i < 0) w9 = 0; if (i > 9) return;
        ("tbz w0, #31, on; mov w9, #0; on: cmp w0, #9; b.gt out", ["f"]),
        # if (i < 0 && s[0] == 'x') return; if (i > 9) return;
        ("tbz w0, #31, on; ldrb w8, [x19]; cmp w8, #120; b.eq out; on: cmp w0, #9; b.gt out", ["f"]),
        # if ((unsigned)i <= 9) return; if (i > 9) return;
        ("cmp w0, #9; b.ls out; cmp w0, #9; b.gt out", ["f"]),
        # if ((signed char)i < 0) return; and the same with short.
        ("sxtb w8, w0; tbnz w8, #31, out; cmp w0, #9; b.gt out", ["f"]),
        ("sxth w8, w0; cmp w8, #0; b.lt out; cmp w0, #9; b.gt out", ["f"]),
        # An unsigned comparison with a limit nothing is known about.
        ("ldr w8, [x19]; cmp w0, w8; b.hs out", []),
        ("ldr w8, [x19]; cmp w0, w8; b.lo out", ["f"]),
        ("ldr w8, [x19]; cmp w8, w0; b.ls out", []),
        ("ldr w8, [x19]; cmp w8, w0; b.hi out", ["f"]),
        ("ldr w8, [x19]; cmp w0, w8; b.eq out", ["f"]),
        # if ((i & (i << 1)) < 0) return;
        ("tst w0, w0, lsl #1; b.lt out; cmp w0, #9; b.gt out", ["f"]),
    ],
)
def test_a_sign_check_counts_only_for_the_index_and_on_its_own_edge(scan, check, expected):
    assert scan("aarch64", A64_CHECKED_INDEX.format(check=check), "IDX-004") == expected


@pytest.mark.parametrize(
    ("helper", "branch", "expected"),
    [
        # int helper(int n) { return n < 0; }
        ("lsr w0, w0, #31; ret", "cbnz w0, out", []),
        ("lsr w0, w0, #31; ret", "cbz w0, out", ["f"]),
        ("cmp w0, #0; cset w0, lt; ret", "cbnz w0, out", []),
        ("cmp w0, #0; cset w0, lt; ret", "tbz w0, #0, out", ["f"]),
        # int helper(int n) { return n >= 0; }
        ("mvn w8, w0; lsr w0, w8, #31; ret", "cbz w0, out", []),
        ("mvn w8, w0; lsr w0, w8, #31; ret", "cbnz w0, out", ["f"]),
        # if (n < 0) return 0; return 1;
        ("tbnz w0, #31, no; mov w0, #1; ret; no: mov w0, #0; ret", "cbz w0, out", []),
        # The answer is computed from the low byte alone.
        ("sxtb w0, w0; lsr w0, w0, #31; ret", "cbnz w0, out", ["f"]),
        # The caller looks at the answer and goes on either way.
        ("lsr w0, w0, #31; ret", "cbz w0, on; mov w9, #0; on:", ["f"]),
    ],
)
def test_a_helper_counts_by_what_it_answers_for_a_negative_number(scan, helper, branch, expected):
    caller = f"""
    stp x29, x30, [sp, #-64]!
    str x19, [sp, #16]
    bl atoi
    mov w19, w0
    bl helper
    {branch}
    add x8, sp, #32
    strb wzr, [x8, w19, sxtw]
    out:
    ldr x19, [sp, #16]
    ldp x29, x30, [sp], #64
    ret
    """
    assert scan("aarch64", {"f": caller, "helper": helper}, "IDX-004") == expected


@pytest.mark.parametrize(("branch", "expected"), [("je out", []), ("jne out", ["f"])])
def test_an_x64_helper_is_asked_about_the_extended_index(scan, branch, expected):
    caller = f"""
    push rbx
    sub rsp, 48
    call atoi
    mov ebx, eax
    mov ecx, eax
    call helper
    test eax, eax
    {branch}
    movsxd rax, ebx
    mov byte ptr [rsp + rax + 32], 0
    out:
    add rsp, 48
    pop rbx
    ret
    """
    helper = "mov eax, ecx; not eax; shr eax, 31; ret"
    assert scan("x86_64", {"f": caller, "helper": helper}, "IDX-004") == expected


# void put(char *d, const char *s, size_t n) { <check>; memcpy(d, s, n); }
# char b[16]; put(b, s, 100);
PUT = {
    "x86_64": (
        "sub rsp, 40; {check}; call memcpy; out: add rsp, 40; ret",
        "sub rsp, 72; mov rdx, rcx; lea rcx, [rsp + 32]; mov r8d, 100; call put; add rsp, 72; ret",
    ),
    "aarch64": (
        "stp x29, x30, [sp, #-16]!; {check}; bl memcpy; out: ldp x29, x30, [sp], #16; ret",
        """stp x29, x30, [sp, #-48]!; mov x1, x0; add x0, sp, #32; mov x2, #100; bl put
        ldp x29, x30, [sp], #48; ret""",
    ),
}


@pytest.mark.parametrize(
    ("arch", "check", "expected"),
    [
        ("x86_64", "cmp r8, 4; jb out", ["f"]),
        ("aarch64", "cmp x2, #4; b.lo out", ["f"]),
        # 100 is not below 17 and so never reaches the copy.
        ("x86_64", "cmp r8, 16; ja out", []),
        ("aarch64", "cmp x2, #16; b.hi out", []),
        # Nor does it reach a copy of its low four bits.
        ("aarch64", "and x2, x2, #15; cmp x2, #20; b.hi out", []),
    ],
)
def test_a_helper_that_checks_a_length_writes_what_passes_the_check(scan, arch, check, expected):
    put, caller = PUT[arch]
    assert scan(arch, {"f": caller, "put": put.format(check=check)}, "COPY-002") == expected


@pytest.fixture
def exported(monkeypatch):
    """Every function of an object read as one its caller outside may call."""

    class Every(frozenset):
        def __contains__(self, _address):
            return True

    for module in ("engine", "summaries"):
        monkeypatch.setattr(f"blint.lib.memsafe.{module}.exported_function_addresses", lambda _binary: Every())


X64_SIZED = """
push rbx
sub rsp, 32
mov rbx, rdx
{size}
call malloc
test rax, rax
je none
mov rcx, rax
mov rdx, rbx
mov r8d, 8
call memcpy
none:
add rsp, 32
pop rbx
ret
"""
TIMES_24 = "lea rax, [8*rcx]; lea rcx, [rax + 2*rax]"


@pytest.mark.parametrize(
    ("size", "wraps", "unlimited"),
    [
        (TIMES_24, ["f"], ["f"]),
        # n >= 100 leaves the top open, n <= 1000 does not.
        (f"cmp rcx, 100; jb none; {TIMES_24}", ["f"], ["f"]),
        (f"cmp rcx, 1000; ja none; {TIMES_24}", [], []),
        # A 32-bit product wraps, and the 64-bit product of a 32-bit number
        # cannot, yet it still asks for up to 96 GiB.
        ("mov ecx, ecx; lea eax, [8*rcx]; lea ecx, [rax + 2*rax]", ["f"], ["f"]),
        (f"mov ecx, ecx; {TIMES_24}", [], ["f"]),
    ],
)
def test_a_bounded_parameter_keeps_its_range_through_a_scale(scan, exported, size, wraps, unlimited):
    listing = X64_SIZED.format(size=size)
    assert scan("x86_64", listing, "INT-001") == wraps
    assert scan("x86_64", listing, "INT-004") == unlimited


A64_SIZED = """
stp x29, x30, [sp, #-32]!
str x19, [sp, #16]
mov x19, x0
{before}
{product}
bl malloc
cbz x0, out
strb wzr, [x0]
out:
ldr x19, [sp, #16]
ldp x29, x30, [sp], #32
ret
"""
A64_TIMES_24 = "add x8, x19, x19, lsl #1; lsl x0, x8, #3"


@pytest.mark.parametrize(
    ("before", "product", "expected"),
    [
        # log(n / 10) divides through the high half of a product.
        ("mov x8, #-0x3333333333333334; movk x8, #0xcccd; umulh x8, x0, x8; lsr x0, x8, #3; bl log", A64_TIMES_24, ["f"]),
        # __builtin_mul_overflow(n, 24, &size)
        ("mov w8, #24; umulh x8, x0, x8; cmp xzr, x8; b.ne out", A64_TIMES_24, []),
        ("mov w8, #24; umulh x8, x0, x8; cbnz x8, out", A64_TIMES_24, []),
        ("mov w8, #24; umulh x8, x0, x8; cbnz x8, out", "mov w8, #24; mul x0, x19, x8", []),
        # The high half of another product.
        ("mov w8, #8; umulh x8, x0, x8; cbnz x8, out", A64_TIMES_24, ["f"]),
        ("mov w8, #24; umulh x8, x1, x8; cbnz x8, out", A64_TIMES_24, ["f"]),
        # Nothing branches on the high half.
        ("mov w8, #24; umulh x8, x0, x8; mov x0, x8; cbz x1, out", A64_TIMES_24, ["f"]),
    ],
)
def test_the_high_half_of_a_product_is_a_check_of_that_product(scan, exported, before, product, expected):
    assert scan("aarch64", A64_SIZED.format(before=before, product=product), "INT-004") == expected


# char b[64] in a frame whose next object starts right behind it.
A64_TERMINATED = """
sub sp, sp, #112
stp x29, x30, [sp, #96]
stp x19, x20, [sp, #80]
mov x3, x0
mov x19, x0
add x0, sp, #{start}
{call}
{check}
add x8, sp, #{start}
strb wzr, [x8, x0]
out:
add x0, sp, #{start}
bl use
ldp x19, x20, [sp, #80]
ldp x29, x30, [sp, #96]
add sp, sp, #112
ret
"""


@pytest.mark.parametrize(
    ("call", "check", "expected"),
    [
        # n = fread(b, 1, count, stream); b[n] = 0;
        ("mov x1, #1; mov x2, #64; bl fread", "", ["f"]),
        ("mov x1, #1; mov x2, #63; bl fread", "", []),
        # b[strlen(s)] = 0; and b[strcspn(s, set)] = 0; for the caller's s
        ("mov x0, x19; bl strlen", "", ["f"]),
        ("mov x0, x19; bl strcspn", "", ["f"]),
        ("mov x0, x19; bl strlen", "cmp x0, #63; b.hi out", []),
        # strnlen returns at most its second argument.
        ("mov x0, x19; mov x1, #64; bl strnlen", "", ["f"]),
        ("mov x0, x19; mov x1, #63; bl strnlen", "", []),
        ("mov x0, x19; bl strlen", "cmp x0, x20; b.hs out", []),
        # b[strlen(b)] = 0;
        ("bl strlen", "", []),
    ],
)
def test_a_count_of_the_callers_string_can_leave_the_buffer(scan, call, check, expected):
    listing = A64_TERMINATED.format(start=16, call=call, check=check)
    assert scan("aarch64", listing, "IDX-001") == expected
    assert scan("aarch64", listing, "IDX-004") == []


def test_the_length_of_the_indexed_string_itself_stays_silent(scan):
    # s[strlen(s)] = 0;
    listing = """
    stp x29, x30, [sp, #-32]!; str x19, [sp, #16]; mov x19, x0; bl strlen; strb wzr, [x19, x0]
    ldr x19, [sp, #16]; ldp x29, x30, [sp], #32; ret
    """
    assert scan("aarch64", listing, "IDX-001") == []
    assert scan("aarch64", listing, "IDX-004") == []


def test_an_object_that_keeps_another_allocation_keeps_nothing(scan):
    # object->member = malloc(4); return malloc(100);
    construct = """
    stp x29, x30, [sp, #-32]!
    str x0, [sp, #16]
    mov x0, #4
    bl malloc
    ldr x8, [sp, #16]
    str x0, [x8]
    mov x0, #100
    bl malloc
    ldp x29, x30, [sp], #32
    ret
    """
    assert "f" in scan("aarch64", {"f": CONSTRUCTED, "construct": construct}, "HEAP-008")


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("", ["f"]),
        # Both are lengths once they were compared with one.
        ("cmp r8, 4096; ja out; cmp r9, 64; ja out", []),
        ("cmp r8, 4097; setae al; cmp r9, 65; setae r10b; or r10b, al; jne out", []),
        # A test against NULL leaves a pointer a pointer.
        ("test r8, r8; je out; test r9, r9; je out", ["f"]),
    ],
)
def test_the_difference_of_two_numbers_is_no_pointer_difference(scan, check, expected):
    listing = f"sub rsp, 40; {check}; sub r8, r9; call memcpy; out: add rsp, 40; ret"
    assert scan("x86_64", listing, "PTR-002") == expected


# char b[16]; <print>(b, count, format, s); <check>; strlen(b);
PRINTED = """
sub rsp, 88
mov r8, rdx
mov r9, rcx
lea rcx, [rsp + 48]
mov edx, {count}
call {callee}
{check}
lea rcx, [rsp + 48]
call strlen
out:
add rsp, 88
ret
"""


@pytest.mark.parametrize(
    ("callee", "count", "check", "expected"),
    [
        ("_snprintf", 40, "", ["f"]),
        ("_vsnprintf", 40, "", ["f"]),
        # snprintf always ends its text.
        ("snprintf", 40, "", []),
        ("_snprintf", 40, "mov byte ptr [rsp + 87], 0", []),
        # The result tells whether the text was cut.
        ("_snprintf", 40, "test eax, eax; js out", []),
    ],
)
def test_a_bounded_print_without_a_terminator_is_no_string(scan, callee, count, check, expected):
    assert scan("x86_64", PRINTED.format(callee=callee, count=count, check=check), "STR-002") == expected


def test_the_outgoing_stores_take_one_visit_per_block():
    """A diamond per store: the work grows with the blocks, not with their square."""
    from blint.lib.abi import WIN64
    from blint.lib.memsafe.outgoing import OutgoingStores
    from tests.test_memsafe_branch_bounds import settled

    def steps(diamonds: int) -> int:
        lines = ["sub rsp, 0x8028"]
        for number in range(diamonds):
            lines += [f"mov [rsp + {8 * number}], ecx", f"test ecx, {1 << number % 31}", f"je l{number}"]
            lines += [f"mov [rsp + {8 * number + 4}], edx", f"l{number}:"]
        analysis = settled("x86_64", "\n".join(lines), WIN64)
        stores = OutgoingStores(analysis.fixed_point)
        (call,) = analysis.observations
        # The first four words are the area of the register arguments.
        assert len(stores.filled(call.address)) >= diamonds - 4
        return stores.steps

    # n diamonds are 4n + 3 instructions in 2n + 2 blocks, with 2n stores and
    # one call: each counts once.
    assert (steps(40), steps(80)) == (326, 646)


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("", ["f"]),
        # A check that lets 1000 bytes into 64 is no check of the buffer.
        ("cmp x0, #1000; b.hi out", ["f"]),
        ("cmp x0, #64; b.hi out", []),
    ],
)
def test_a_copy_as_long_as_its_source_needs_a_check_of_the_buffer(scan, check, expected):
    # n = strlen(s); <check>; memcpy(b, s, n); with char b[64]
    listing = f"""
    stp x29, x30, [sp, #-96]!
    str x19, [sp, #16]
    mov x19, x0
    bl strlen
    {check}
    mov x2, x0
    mov x1, x19
    add x0, sp, #32
    bl memcpy
    out:
    ldr x19, [sp, #16]
    ldp x29, x30, [sp], #96
    ret
    """
    assert scan("aarch64", listing, "COPY-004") == expected


@pytest.mark.parametrize("opt", ["O0", "O2"])
def test_the_page_of_an_address_is_no_object(opt):
    # gcc's __do_global_dtors_aux sets its flag through adrp x19, page and
    # strb w0, [x19, #offset], and another symbol starts the page.
    path = FIXTURES / f"bin/gcc/linux-aarch64-gnu/plain-{opt}/binary__bin21_gcc_stack_clash.so"
    report = analyze_binary(str(path), parse(str(path), True), rules="BLINT-MS-IDX-001", min_confidence="low")
    assert report.findings == ()


# A table of 16 words on the stack, stored to through a register that a loop
# counts down from a value computed from the first parameter.
X64_COUNTER = """
push rbp
sub rsp, 112
lea rbp, [rsp + 32]
mov rax, rcx
shr rax, 3
and rcx, rax
mov rax, rcx
{start}
1:
mov dword ptr [rbp + 4*rax], edx
add rax, -1
{test}
lea rcx, [rsp + 32]
call use
add rsp, 112
pop rbp
ret
"""


@pytest.mark.parametrize(
    ("start", "test", "expected"),
    [
        # A size_t counter: nothing reads it as signed.
        ("nop", "test rax, rax\njne 1b", []),
        # The same counter compared as signed, and one extended from an int.
        ("nop", "cmp rax, -9\njg 1b", ["f"]),
        ("movsxd rax, eax", "test rax, rax\njne 1b", ["f"]),
        # The signed test reads another value, at an address rbp gives.
        ("nop", "cmp byte ptr [rbp + 72], 0\njs 1b", []),
    ],
)
def test_a_counter_is_an_index_from_input_only_when_it_is_signed(scan, start, test, expected):
    assert scan("x86_64", X64_COUNTER.format(start=start, test=test), "IDX-004") == expected


@pytest.mark.parametrize("step", ["nop", "mov rax, rcx\nmov rcx, rax"])
def test_an_unchecked_parameter_is_an_index_whatever_its_type(scan, step):
    listing = f"""
sub rsp, 104
{step}
mov dword ptr [rsp + 4*rcx + 32], edx
lea rcx, [rsp + 32]
call use
add rsp, 104
ret
"""
    assert scan("x86_64", listing, "IDX-004") == ["f"]


FRAME_CONTEXT_CODE = """
stp x29, x30, [sp, #-32]!
stp x19, x20, [sp, #16]
mov x29, sp
sub sp, sp, #64
{base}
stp x0, x1, [x19, #16]
add x0, x19, #16
bl use
mov sp, x29
ldp x19, x20, [sp, #16]
ldp x29, x30, [sp], #32
ret
"""


@pytest.mark.parametrize(
    ("base", "computed"),
    [("mov x19, sp", False), ("add x19, sp, #8", True), ("add x19, x29, x2", True)],
)
def test_a_copy_of_the_stack_pointer_is_a_frame_pointer(scan, monkeypatch, base, computed):
    # A function that moves sp keeps its locals behind a second register.
    asked = {}
    walk = intidx_rules._walk_accesses

    def spy(ctx):
        for access in walk(ctx):
            ins = access[0]
            if ins.mnemonic == "stp" and ins.memory[0].base.family == "x19":
                asked[ins.address] = intidx_rules._computed_frame_pointer(ins, ctx)
            yield access

    monkeypatch.setattr(intidx_rules, "_walk_accesses", spy)
    scan("aarch64", FRAME_CONTEXT_CODE.format(base=base), "IDX-001")
    assert list(asked.values()) == [computed]


@pytest.mark.parametrize(
    ("mnemonic", "offset", "neighbour", "paired"),
    [
        ("stp", -112, -104, True),
        ("ldp", -112, -104, True),
        ("stp", -112, -100, False),
        ("str", -112, -104, False),
        # The pair starts where the object ends: one past an array.
        ("stp", -104, -104, False),
    ],
)
def test_a_pair_store_covers_two_neighbouring_locals(mnemonic, offset, neighbour, paired):
    frame = SimpleNamespace(object_at_offset=lambda offset: "next" if offset == neighbour else None)
    ptr = Pointer(Region(RegionKind.FRAME), domain.constant(offset % 2**64, 64))
    ins = SimpleNamespace(mnemonic=mnemonic)
    assert intidx_rules._pair_of_locals(SimpleNamespace(frame=frame), ins, ptr, -104) is paired


def fixture_findings(path, rule):
    report = analyze_binary(str(path), parse(str(path), True), rules=f"BLINT-MS-{rule}", min_confidence="low")
    return {finding.function.name.lstrip("_") for finding in report.findings}


@pytest.mark.parametrize(
    ("limit", "expected"),
    [(8, set()), (32, set()), (33, {"strncat_appends_after_the_string"})],
)
def test_a_loop_over_a_global_is_measured_against_that_global(tmp_path, limit, expected):
    # for (i = 0; i < 8; i++) g_cat[i] = 'a'; with char g_cat[32] at offset
    # 0x18 of its page, behind three smaller objects. The limit is the
    # immediate of subs w8, w8, #8.
    source = FIXTURES / "bin/zig/linux-aarch64-gnu/plain-O0/binary__bin14_api_summaries.so"
    compare = (0x71000108 | 8 << 10).to_bytes(4, "little") + bytes.fromhex("aa010054")
    code = bytearray(source.read_bytes())
    # adrp x8, 0x32000 and add x8, x8, #0x18 follow the comparison.
    (at,) = [at for at in range(0, len(code), 4) if code.startswith(compare, at) and code[at + 20 : at + 24].hex() == "08610091"]
    code[at : at + 4] = (0x71000108 | limit << 10).to_bytes(4, "little")
    path = tmp_path / "patched.so"
    path.write_bytes(code)
    assert fixture_findings(path, "IDX-001") == expected


def test_a_check_for_minus_one_by_adding_one_bounds_the_index():
    # n = readlink(path, buf, 255); if (n == -1) return 0; buf[n] = 0;
    path = FIXTURES / "bin/zig/linux-aarch64-gnu/plain-O0/binary__bin22_return_traps.so"
    assert fixture_findings(path, "IDX-001") == set()


@pytest.mark.parametrize(
    ("offset", "neighbour", "width", "filled"),
    [
        (-112, (-108, 4), 8, True),
        (-112, (-108, 8), 8, False),
        (-112, (-104, 4), 8, False),
        (-112, (-108, 12), 16, False),
        (-112, None, 8, False),
        # The store starts where the object ends: a[4] of an array of four.
        (-108, (-108, 4), 4, False),
    ],
)
def test_one_store_can_fill_two_neighbouring_locals(offset, neighbour, width, filled):
    # int x = 0, y = 0; is one 8-byte store of zero.
    def object_at_offset(offset):
        if neighbour is None or neighbour[0] != offset:
            return None
        return SimpleNamespace(start=neighbour[0], extent=neighbour[1])

    ctx = SimpleNamespace(frame=SimpleNamespace(object_at_offset=object_at_offset, pointer_bytes=8))
    ptr = Pointer(Region(RegionKind.FRAME), domain.constant(offset % 2**64, 64))
    assert intidx_rules._spans_two_locals(ctx, ptr, -108, width) is filled


def test_a_merged_initialisation_of_two_locals_stays_inside():
    path = FIXTURES / "bin/apple/macos-arm64/plain-O2/binary__bin22_return_traps.dylib"
    assert fixture_findings(path, "IDX-001") == set()


def test_a_variable_array_probed_by_chkstk_is_sized_by_its_parameter():
    # char tmp[n + 1] without a check of n, and the same with n checked.
    path = FIXTURES / "bin/apple/macos-arm64/plain-O0/binary__bin06_wrappers_alloca.dylib"
    assert fixture_findings(path, "STACK-001") == {"bad_alloca_unbounded", "bad_vla_unbounded"}
