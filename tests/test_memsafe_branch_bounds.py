"""The range a branch leaves in the compared register and in what shares its bits.

Each listing takes a number in the first argument register and calls ``use``
where the check passed. The expected range is worked out by hand from the
architecture's definition of the flags: AArch64 ``cmp``, ``cmn``, ``tst`` and
``ccmp`` (Arm ARM, C6.2) and x86 ``cmp`` and ``test`` (Intel SDM, volume 2).
"""

from __future__ import annotations

import pytest

from blint.lib.abi import AAPCS32_BASE, AAPCS64, SYSV_X86_64
from blint.lib.memsafe.driver import analyze_cfg
from blint.lib.memsafe.isa.model import InstructionKind
from blint.lib.memsafe.transfer import TransferContext

pytestmark = pytest.mark.needs_disassembler

TARGETS = {
    "arm32": ("armv7-linux-gnueabihf", AAPCS32_BASE, "r0", "bl use"),
    "aarch64": ("aarch64-linux-gnu", AAPCS64, "x0", "bl use"),
    "x86_64": ("x86_64-linux-gnu", SYSV_X86_64, "rdi", "call use"),
}
RETURN = {"arm32": "bx lr"}
BASE = 0x1000
WHOLE = (-(2**31), 2**31 - 1)


def settled(arch: str, listing: str, convention=None):
    """The analysis of a listing that ends with a call of ``use``."""
    from blint.lib.disassembler import Nyxstone
    from blint.lib.memsafe.isa.structured import decode_function_bytes

    triple, default, _argument, call = TARGETS[arch]
    code = Nyxstone(triple).assemble(f"{listing}\n{call}\nout:\n{RETURN.get(arch, 'ret')}".replace(";", "\n"), BASE, {"use": 0x8000})
    decoder = {"arch_target": "arm-linux-gnueabihf", "mode": "arm"} if arch == "arm32" else {"arch_target": triple}
    instructions = decode_function_bytes(bytes(code), address=BASE, **decoder)
    branches = (InstructionKind.COND_BRANCH, InstructionKind.JUMP)
    starts = {BASE}
    for ins in instructions:
        if ins.kind in branches:
            starts |= {ins.address + ins.size, ins.target}
    order = sorted(starts)
    number = {start: index for index, start in enumerate(order)}
    end = instructions[-1].address + instructions[-1].size
    edges = []
    for index, start in enumerate(order):
        stop = order[index + 1] if index + 1 < len(order) else end
        last = [ins for ins in instructions if start <= ins.address < stop][-1]
        if last.kind in branches:
            edges.append((index, number[last.target], "jump" if last.kind is InstructionKind.JUMP else "conditional"))
        if last.kind not in (InstructionKind.JUMP, InstructionKind.RETURN):
            edges.append((index, index + 1, "fallthrough"))
    cfg = {
        "blocks": [
            {"start": f"{start:#x}", "end": f"{stop:#x}"} for start, stop in zip(order, [*order[1:], end], strict=True)
        ],
        "edges": [{"src": src, "dst": dst, "kind": kind} for src, dst, kind in edges],
    }
    return analyze_cfg(instructions, cfg, TransferContext(arch=arch, convention=convention or default))


def _state_at_call(arch: str, listing: str):
    """The engine's state at the only call of a listing."""
    (observation,) = settled(arch, listing).observations
    return observation.state


def _range(arch: str, listing: str, family: str | None = None):
    value = _state_at_call(arch, listing).register_reading(family or TARGETS[arch][2], 32)
    reading = value.signed_reading()
    return reading[:2] if reading is not None else WHOLE


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("cmp w0, #9; b.hi out", (0, 9)),
        ("cmp w0, #9; b.hs out", (0, 8)),
        ("cmp w0, #9; b.gt out", (-(2**31), 9)),
        ("tbnz w0, #31, out", (0, 2**31 - 1)),
        ("tbz w0, #31, out", (-(2**31), -1)),
        # Another bit says nothing about the order of the value.
        ("tbnz w0, #30, out", WHOLE),
        ("cmp w0, #0; b.mi out", (0, 2**31 - 1)),
        ("tst w0, #0xfffffff8; b.ne out", (0, 7)),
        # The mask leaves bits 0 to 3 and 28 to 31 out.
        ("tst w0, #0x0ffffff0; b.ne out", WHOLE),
        # A negative w0 skips the second comparison and leaves gt true.
        ("cmp w0, #0; ccmp w0, #9, #0, ge; b.gt out", (0, 9)),
        ("cmp w0, #0; ccmp w0, #9, #0, ge; b.le in; b out; in:", (0, 9)),
        ("cmp w0, #0; ccmp w0, #9, #8, ge; b.lt out", (9, 2**31 - 1)),
        # With Z set in the fixed flags a negative w0 reaches the call too.
        ("cmp w0, #0; ccmp w0, #9, #4, ge; b.gt out", WHOLE),
        # w0 + 4 has a carry for -4 to -1, and none for anything else.
        ("cmn w0, #4; b.lo out", (-4, -1)),
        ("cmn w0, #1; b.eq in; b out; in:", (-1, -1)),
        ("cmn w0, #0; b.lo out", WHOLE),
        ("sub w8, w0, #1025; cmn w8, #1024; b.lo out", (1, 1024)),
        ("sub w8, w0, #3; cmp w8, #4; b.hi out", (3, 7)),
        # w8 no longer holds w0 - 3, or w0 no longer what w8 was made from.
        ("sub w8, w0, #3; mov w8, w1; cmp w8, #4; b.hi out", WHOLE),
        ("sub w8, w0, #3; mov w0, w1; cmp w8, #4; b.hi out", WHOLE),
    ],
)
def test_aarch64_ranges(check, expected):
    assert _range("aarch64", check) == expected


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("cmp edi, 9; ja out", (0, 9)),
        ("cmp edi, 9; jg out", (-(2**31), 9)),
        ("test edi, edi; js out", (0, 2**31 - 1)),
        ("test edi, edi; jns out", (-(2**31), -1)),
        ("test edi, -8; jne out", (0, 7)),
        ("test edi, 0x7ffffff8; jne out", WHOLE),
        ("mov ecx, edi; cmp ecx, 9; ja out", (0, 9)),
        ("lea ecx, [rdi - 3]; cmp ecx, 4; ja out", (3, 7)),
        ("mov ecx, edi; mov edi, esi; cmp ecx, 9; ja out", WHOLE),
    ],
)
def test_x64_ranges(check, expected):
    assert _range("x86_64", check) == expected


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("tst w0, w0; b.mi out", (0, 2**31 - 1)),
        # Each bit is combined with another bit of the number, so neither
        # flag says anything about the number itself.
        ("tst w0, w0, lsl #4; b.lt out", WHOLE),
        ("tst w0, w0, lsr #4; b.ne out", WHOLE),
        ("ands w8, w0, w0, lsl #1; b.lt out", WHOLE),
    ],
)
def test_a_test_with_a_shifted_copy_says_nothing(check, expected):
    assert _range("aarch64", check) == expected


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        # The sum is zero for one number only.
        ("adds w8, w0, #1; b.eq in; b out; in:", (-1, -1)),
        ("adds w8, w0, #0; b.eq in; b out; in:", (0, 0)),
        ("adds w8, w0, #4095, lsl #12; b.eq in; b out; in:", (-16773120, -16773120)),
        ("adds x8, x0, #1; b.eq in; b out; in:", (-1, -1)),
        ("mov w0, #0x80000000; adds w8, w0, #1; b.eq out", (-(2**31), -(2**31))),
        ("cmn w0, #1; b.lt out; adds w8, w0, #1; b.eq out", (0, 2**31 - 1)),
        ("ldr w0, [sp]; adds w8, w0, #1; b.eq in; b out; in: ldr w0, [sp]", (-1, -1)),
        # The order of the sum says nothing about the number: it may have wrapped.
        ("adds w8, w0, #1; b.lt out", WHOLE),
        ("adds w8, w0, #1; b.ge out", WHOLE),
        ("adds w8, w0, #1; b.hi out", WHOLE),
        ("adds w8, w0, #1; b.lo out", WHOLE),
        ("adds w8, w0, #1; b.mi out", WHOLE),
        # w0 is the sum afterwards, not the number that was compared.
        ("adds w0, w0, #1; b.eq in; b out; in:", WHOLE),
        # The flags belong to another number, or to a sum of two registers.
        ("adds w8, w1, #1; b.eq in; b out; in:", WHOLE),
        ("adds w8, w0, w1; b.eq in; b out; in:", WHOLE),
        ("adds w8, w0, #1; mov w0, w1; b.eq in; b out; in:", WHOLE),
    ],
)
def test_a_sum_is_zero_for_the_negated_constant(check, expected):
    assert _range("aarch64", check) == expected


def test_a_32_bit_sum_leaves_the_upper_half_open():
    state = _state_at_call("aarch64", "adds w8, w0, #1; b.eq in; b out; in:")
    assert state.register_reading("x0", 32).signed_constant() == -1
    assert state.register_reading("x0", 64).as_constant() is None


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("adds r2, r0, #1; beq in; b out; in:", (-1, -1)),
        ("adds r2, r0, #1; blt out", WHOLE),
        ("cmp r0, #9; bhi out", (0, 9)),
        ("tst r0, #0xf0000000; bne out", (0, 2**28 - 1)),
        # bics keeps the bits its mask does not name: r0 & 0x0fffffff is zero.
        ("bics r2, r0, #0xf0000000; bne out", WHOLE),
        # Every bit from 4 up is kept and is zero.
        ("bics r2, r0, #15; bne out", (0, 15)),
        ("subs r0, r0, #0; blt out", (0, 2**31 - 1)),
        # The reverse subtraction from zero turns the number round.
        ("rsbs r0, r0, #0; blt out", WHOLE),
        # r0 | mask and r0 ^ mask are zero for other numbers than r0 & mask.
        ("orrs r2, r0, #0xf0000000; bne out", WHOLE),
        ("eors r2, r0, #0xf0000000; bne out", WHOLE),
    ],
)
def test_arm32_ranges(check, expected):
    assert _range("arm32", check) == expected


@pytest.mark.parametrize(
    ("arch", "listing", "expected"),
    [
        ("aarch64", "sub sp, sp, #16; str w0, [sp, #4]; cmp w0, #9; b.hi out", (0, 9)),
        ("aarch64", "sub sp, sp, #16; str w0, [sp, #4]; ldr w8, [sp, #4]; cmp w8, #9; b.hi out", (0, 9)),
        # The -O0 form of a comparison with zero writes its own operand.
        ("aarch64", "sub sp, sp, #16; str w0, [sp, #4]; ldr w8, [sp, #4]; subs w8, w8, #0; b.le out", (1, 2**31 - 1)),
        ("aarch64", "sub sp, sp, #16; str w0, [sp, #4]; ldr w8, [sp, #4]; subs w8, w8, #4; b.lt out", (4, 2**31 - 1)),
        # The slot changes after the register was loaded from it.
        ("aarch64", "sub sp, sp, #16; str w0, [sp, #4]; ldr w8, [sp, #4]; str w1, [sp, #4]; cmp w8, #9; b.hi out", WHOLE),
        # The register changes instead.
        ("aarch64", "sub sp, sp, #16; str w0, [sp, #4]; ldr w8, [sp, #4]; mov w8, w1; cmp w8, #9; b.hi out", WHOLE),
        ("x86_64", "sub rsp, 24; mov [rsp + 4], edi; mov eax, [rsp + 4]; cmp eax, 9; ja out", (0, 9)),
        ("x86_64", "sub rsp, 24; mov [rsp + 4], edi; mov eax, [rsp + 4]; mov [rsp + 4], esi; cmp eax, 9; ja out", WHOLE),
    ],
)
def test_a_bound_reaches_the_slot_that_holds_the_same_bits(arch, listing, expected):
    from blint.lib.memsafe.domain import Value

    state = _state_at_call(arch, listing)
    # The call of the x64 listing has not pushed its return address yet.
    sp = state.sp_frame_offset.signed_constant()
    cell = state.read_frame_slot(sp + 4, 4)
    reading = cell.signed_reading() if isinstance(cell, Value) else None
    assert (reading[:2] if reading is not None else WHOLE) == expected
