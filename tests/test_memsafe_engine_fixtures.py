"""The engine's states at the labelled sink calls in the memory-safety fixtures.

Each row below was read off the fixture's C source and the build's
disassembly by hand: the destination region and offset, and the
length value set, at every labelled ``memcpy``, ``snprintf``,
``read``, ``fgets`` and ``strncat`` call the truth files still find
at their label address, in the Linux builds. Frame offsets are
relative to the entry stack pointer, which is one slot below where
``push rbp`` puts the frame pointer on x86-64, the base the
``sub sp`` prologue subtracts from on AArch64 and ARM32, and the
slot the call pushed the return address into on i386.

The 32-bit conventions read their arguments differently. ARM32
passes the first four in ``r0`` to ``r3``, and because the zig armhf
builds name no library the engine places only argument 0 in the
observation, so the cells read the remaining positions from the
registers. i386 passes every argument in the outgoing slots at
``sp + 4n``, where a slot holding a buffer address reads as the
pointer it carries and a slot holding a length reads as a plain
value.

Builds where the compiler replaced the call record what happened
instead: the copy was inlined to register or vector moves, the call
became a tail jump, or the allocation pair was rewritten into one
``calloc``. The ``Absent`` rows assert the calls the function still
makes, so a row fails if the engine starts seeing a call that is
really a different instruction, or stops seeing one that is there.

The lengths narrowed through branch conditions are exact ranges on
the paths that reach the call: a length checked only against an
upper bound keeps its negative half, the checked twin does not, and
a clamped or rejected length carries its bound. These ranges come
from the comparison the build actually runs, so the same label can
be an exact range in one build and a parameter-flagged unknown in
another; both are recorded as they are.
"""

from dataclasses import dataclass
from functools import cache

import pytest

pytestmark = pytest.mark.needs_disassembler

import lief

from blint.lib.binary import parse
from blint.lib.debuginfo.reader import read_debug_info
from blint.lib.memsafe.cfa import read_call_frame_info
from blint.lib.memsafe.domain import Value, constant
from blint.lib.memsafe.engine import (
    call_names_for_binary,
)
from blint.lib.memsafe.state import Pointer, Region, RegionKind
from blint.lib.memsafe.summaries import analyze_binary
from blint.lib.memsafe.transfer import promote_base

FIXTURE_DIR = "tests/data/memory-safety"

BUILDS = {
    "x86_64-O0": ("zig/linux-x86_64-gnu", "plain-O0", "x86_64-linux-gnu"),
    "x86_64-O2": ("zig/linux-x86_64-gnu", "plain-O2", "x86_64-linux-gnu"),
    "aarch64-O0": ("zig/linux-aarch64-gnu", "plain-O0", "aarch64-linux-gnu"),
    "aarch64-O2": ("zig/linux-aarch64-gnu", "plain-O2", "aarch64-linux-gnu"),
    "arm32-O0": ("zig/linux-armhf-gnu", "plain-O0", "arm-linux-gnueabihf"),
    "arm32-O2": ("zig/linux-armhf-gnu", "plain-O2", "arm-linux-gnueabihf"),
    "i386-O0": ("zig/linux-i386-gnu", "plain-O0", "i386-linux-gnu"),
    "i386-O2": ("zig/linux-i386-gnu", "plain-O2", "i386-linux-gnu"),
    "riscv64-O0": ("zig/linux-riscv64-gnu", "plain-O0", "riscv64-linux-gnu"),
    "riscv64-O2": ("zig/linux-riscv64-gnu", "plain-O2", "riscv64-linux-gnu"),
}

ARGUMENT_REGISTERS = {
    "x86_64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "aarch64": ("x0", "x1", "x2", "x3", "x4", "x5"),
    "arm32": ("r0", "r1", "r2", "r3"),
    "i386": (),
}

# The argument that receives, and the argument that bounds, per sink.
DEST_POSITION = {"read": 1}
LENGTH_POSITION = {"snprintf": 1, "fgets": 1}

# The i386 outgoing area passes one 4-byte slot per argument, the
# first at the call's stack pointer.
OUTGOING_SLOT_SIZE = 4


@dataclass(frozen=True)
class Present:
    """The engine must see the sink call and report these two values.

    ``dest`` is one of ``("frame", offset)``, ``("param", index,
    offset)``, ``("heap", allocator)`` with the offset named by the
    spec, or ``("unknown",)``, and ``length`` one of ``("const", n)``, ``("unknown",)``,
    ``("param", index, delta)``, ``("signed", low, high)`` or
    ``("unsigned", low, high)``. An ``offset`` or ``delta`` of
    ``None`` means the offset is unknown.
    """

    dest: tuple
    length: tuple


@dataclass(frozen=True)
class Absent:
    """The compiler left no sink call; these are the calls left.

    The tuple names every call the engine observes in the function,
    in any order, with ``""`` for an indirect call.
    """

    calls: tuple


def frame(offset):
    return ("frame", offset)


def param(index, offset=None):
    return ("param", index, offset)


def heap(allocator):
    return ("heap", allocator)


def unknown_dest():
    return ("unknown",)


def const(n):
    return ("const", n)


def unknown():
    return ("unknown",)


def param_value(index, delta=None):
    return ("param", index, delta)


def signed(low, high):
    return ("signed", low, high)


def unsigned(low, high):
    return ("unsigned", low, high)


# One entry per label and build. The four original builds carry the
# same 34 five-sink labels; the truth files mark a label absent where
# the compiler inlined the call away, and those builds appear here as
# an Absent row so the absence itself stays checked. The 32-bit builds
# add their own cells for the binary fixtures; the cwe122 and cwe134
# fixtures build for x86-64 and AArch64 alone and carry no 32-bit
# cells.
ROWS = (
    # bin01_libc_call_sizes: constant sizes against sizeof.
    ("binary__bin01_libc_call_sizes", 24, "memcpy", "bad_memcpy_large_const", {
        "x86_64-O0": Present(frame(-40), const(256)),
        "x86_64-O2": Present(frame(-40), const(256)),
        "aarch64-O0": Present(frame(-40), const(256)),
        "aarch64-O2": Absent(("consume",)),
        "arm32-O0": Present(frame(-28), const(256)),
        "arm32-O2": Present(frame(-32), const(256)),
        "i386-O0": Present(frame(-24), const(256)),
        "i386-O2": Present(frame(-28), const(256)),
    }),
    ("binary__bin01_libc_call_sizes", 31, "memcpy", "bad_memcpy_small_const", {
        "x86_64-O0": Present(frame(-40), const(48)),
        "x86_64-O2": Absent(("consume",)),
        "aarch64-O0": Present(frame(-40), const(48)),
        "aarch64-O2": Absent(("consume",)),
        "arm32-O0": Present(frame(-28), const(48)),
        # The copy became NEON vld1 and vst1 moves; consume still runs.
        "arm32-O2": Absent(("consume",)),
        "i386-O0": Present(frame(-24), const(48)),
        # The copy became movsd moves; consume still runs.
        "i386-O2": Absent(("consume",)),
    }),
    ("binary__bin01_libc_call_sizes", 38, "memcpy", "good_memcpy_exact", {
        "x86_64-O0": Absent(("consume",)),
        "x86_64-O2": Absent(("consume",)),
        "aarch64-O0": Absent(("consume",)),
        # The memcpy became two vector moves and consume a tail jump.
        "aarch64-O2": Absent(("consume",)),
        # The copy became byte stores; consume still runs.
        "arm32-O0": Absent(("consume",)),
        # pop {r11, lr} then b consume@plt: a tail jump.
        "arm32-O2": Absent(("consume",)),
        "i386-O0": Absent(("consume",)),
        "i386-O2": Absent(("consume",)),
    }),
    ("binary__bin01_libc_call_sizes", 73, "snprintf", "good_snprintf_sizeof", {
        "x86_64-O0": Present(frame(-40), const(16)),
        "x86_64-O2": Present(frame(-40), const(16)),
        "aarch64-O0": Present(frame(-44), const(16)),
        "aarch64-O2": Present(frame(-32), const(16)),
        "arm32-O0": Present(frame(-32), const(16)),
        "arm32-O2": Present(frame(-32), const(16)),
        "i386-O0": Present(frame(-28), const(16)),
        "i386-O2": Present(frame(-28), const(16)),
    }),
    ("binary__bin01_libc_call_sizes", 80, "snprintf", "bad_snprintf_size_too_big", {
        "x86_64-O0": Present(frame(-40), const(64)),
        "x86_64-O2": Present(frame(-40), const(64)),
        "aarch64-O0": Present(frame(-40), const(64)),
        "aarch64-O2": Present(frame(-32), const(64)),
        "arm32-O0": Present(frame(-28), const(64)),
        "arm32-O2": Present(frame(-32), const(64)),
        "i386-O0": Present(frame(-24), const(64)),
        "i386-O2": Present(frame(-28), const(64)),
    }),
    ("binary__bin01_libc_call_sizes", 87, "read", "bad_read_count_too_big", {
        "x86_64-O0": Present(frame(-88), const(128)),
        "x86_64-O2": Present(frame(-72), const(128)),
        "aarch64-O0": Present(frame(-84), const(128)),
        "aarch64-O2": Present(frame(-80), const(128)),
        "arm32-O0": Present(frame(-76), const(128)),
        "arm32-O2": Present(frame(-72), const(128)),
        "i386-O0": Present(frame(-72), const(128)),
        "i386-O2": Present(frame(-76), const(128)),
    }),
    ("binary__bin01_libc_call_sizes", 95, "read", "good_read_sizeof", {
        "x86_64-O0": Present(frame(-88), const(64)),
        "x86_64-O2": Present(frame(-72), const(64)),
        "aarch64-O0": Present(frame(-84), const(64)),
        "aarch64-O2": Present(frame(-80), const(64)),
        "arm32-O0": Present(frame(-76), const(64)),
        "arm32-O2": Present(frame(-72), const(64)),
        "i386-O0": Present(frame(-72), const(64)),
        "i386-O2": Present(frame(-76), const(64)),
    }),
    ("binary__bin01_libc_call_sizes", 103, "fgets", "bad_fgets_size_too_big", {
        "x86_64-O0": Present(frame(-56), const(64)),
        "x86_64-O2": Present(frame(-40), const(64)),
        "aarch64-O0": Present(frame(-56), const(64)),
        "aarch64-O2": Present(frame(-48), const(64)),
        "arm32-O0": Present(frame(-44), const(64)),
        "arm32-O2": Present(frame(-40), const(64)),
        "i386-O0": Present(frame(-40), const(64)),
        "i386-O2": Present(frame(-44), const(64)),
    }),
    ("binary__bin01_libc_call_sizes", 110, "fgets", "good_fgets_sizeof", {
        "x86_64-O0": Present(frame(-56), const(32)),
        "x86_64-O2": Present(frame(-40), const(32)),
        "aarch64-O0": Present(frame(-56), const(32)),
        "aarch64-O2": Present(frame(-48), const(32)),
        "arm32-O0": Present(frame(-44), const(32)),
        "arm32-O2": Present(frame(-40), const(32)),
        "i386-O0": Present(frame(-40), const(32)),
        "i386-O2": Present(frame(-44), const(32)),
    }),
    ("binary__bin01_libc_call_sizes", 133, "strncat", "bad_strncat_whole_size", {
        "x86_64-O0": Present(frame(-56), const(32)),
        "x86_64-O2": Present(frame(-56), const(32)),
        "aarch64-O0": Present(frame(-64), const(32)),
        "aarch64-O2": Present(frame(-48), const(32)),
        "arm32-O0": Present(frame(-44), const(32)),
        "arm32-O2": Present(frame(-40), const(32)),
        "i386-O0": Present(frame(-40), const(32)),
        "i386-O2": Present(frame(-44), const(32)),
    }),
    ("binary__bin01_libc_call_sizes", 140, "strncat", "good_strncat_remaining", {
        # The build keeps a copy of &buf at rbp-0x40, below buf. strlen
        # takes one argument, in a register, so the copy is no argument
        # of it, and buf itself is only handed over for the calls after
        # it: the reload of &buf after strlen still names buf.
        "x86_64-O0": Present(frame(-56), signed(-9223372036854775776, 31)),
        "x86_64-O2": Present(frame(-56), signed(-9223372036854775776, 31)),
        # The same at sp+8, below buf at sp+0x10.
        "aarch64-O0": Present(frame(-64), signed(-9223372036854775776, 31)),
        "aarch64-O2": Present(frame(-64), signed(-9223372036854775776, 31)),
        # The reload of &buf from the spill at sp+8 reads unknown after
        # the memcpy before it escaped buf; buf itself is sp+12.
        "arm32-O0": Present(unknown_dest(), unknown()),
        # The -O2 build keeps &buf in r5 and the length is rsb r2, r0, #31.
        "arm32-O2": Present(frame(-48), unknown()),
        # The reload of &buf from its spill at ebp-0x34 reads unknown
        # for the same escape; buf itself is at ebp-0x28.
        "i386-O0": Present(unknown_dest(), signed(-2147483616, 31)),
        # The -O2 build keeps &buf in esi and the length is ecx after
        # movl $0x1f; subl %eax, %ecx.
        "i386-O2": Present(frame(-48), signed(-2147483616, 31)),
    }),
    # bin02_format_strings: the size is a parameter.
    ("binary__bin02_format_strings", 29, "snprintf", "bad_snprintf_param", {
        "x86_64-O0": Present(param(0, 0), param_value(1)),
        # Tail jumps: the arguments are the parameters, untouched.
        "x86_64-O2": Present(param(0, 0), param_value(1)),
        "aarch64-O0": Present(param(0, 0), param_value(1)),
        "aarch64-O2": Present(param(0, 0), param_value(1)),
        "arm32-O0": Present(param(0, 0), param_value(1)),
        # Registers pass straight through: the arguments are the
        # parameters, untouched.
        "arm32-O2": Present(param(0, 0), param_value(1)),
        # The reloads into the outgoing slots read as the parameters.
        "i386-O0": Present(param(0, 0), param_value(1)),
        "i386-O2": Present(param(0, 0), param_value(1)),
    }),
    # bin03_integer_sizes: the length is computed from a parameter.
    ("binary__bin03_integer_sizes", 63, "memcpy", "bad_truncated_length", {
        "x86_64-O0": Present(heap("malloc"), param_value(1)),
        # Tail jumps after malloc(n & 0xffff): the length is the whole n.
        "x86_64-O2": Present(heap("malloc"), param_value(1)),
        "aarch64-O0": Present(heap("malloc"), param_value(1)),
        "aarch64-O2": Present(heap("malloc"), param_value(1)),
        "arm32-O0": Present(heap("malloc"), param_value(1)),
        # The tail jump moves the whole n into r2 after malloc.
        "arm32-O2": Present(heap("malloc"), param_value(1)),
        "i386-O0": Present(heap("malloc"), param_value(1)),
        "i386-O2": Present(heap("malloc"), param_value(1)),
    }),
    ("binary__bin03_integer_sizes", 75, "memcpy", "good_truncated_rejected", {
        "x86_64-O0": Present(heap("malloc"), unsigned(0, 65535)),
        # cmp rsi, 0xffff; ja rejects, so the tail jump sees [0, 65535].
        "x86_64-O2": Present(heap("malloc"), unsigned(0, 65535)),
        # ldrh w8, [sp, #0x16]; mov w2, w8: the 32-bit copy keeps the
        # range of the 16-bit load.
        "aarch64-O0": Present(heap("malloc"), unsigned(0, 65535)),
        # lsr x8, x1, #16; cbnz x8 tests a copy, so x1 keeps no bound.
        "aarch64-O2": Present(heap("malloc"), param_value(1)),
        # strh and ldrh through the spill slot keep the truncated copy,
        # still bound to [0, 65535] after the bls rejection.
        "arm32-O0": Present(heap("malloc"), unsigned(0, 65535)),
        # lsrs r0, r1, #16 tests a copy and the tail jump moves the
        # whole n into r2.
        "arm32-O2": Present(heap("malloc"), param_value(1)),
        # The 16-bit spill drops the parameter link, so the movzwl
        # reload reads as a plain unknown.
        "i386-O0": Present(heap("malloc"), unsigned(0, 65535)),
        # The ja rejection leaves n <= 0xffff, which makes the
        # truncation a no-op: the build passes n itself, narrowed.
        "i386-O2": Present(heap("malloc"), unsigned(0, 65535)),
    }),
    ("binary__bin03_integer_sizes", 83, "memcpy", "bad_signed_length_check", {
        "x86_64-O0": Present(param(0, 0), signed(-2147483648, 64)),
        # cmp edx, 0x40; jle; movsxd rdx, edx; jmp memcpy.
        "x86_64-O2": Present(param(0, 0), signed(-2147483648, 64)),
        # ldrsw x2, [sp, #0xc]: the check ran on a copy in w8, and bounds
        # the slot it was loaded from.
        "aarch64-O0": Present(param(0, 0), signed(-2147483648, 64)),
        # cmp w2, #0x40; b.le; sxtw x2, w2; b memcpy.
        "aarch64-O2": Present(param(0, 0), signed(-2147483648, 64)),
        # The check runs on a copy reloaded from the spill slot and
        # bounds the slot, so the length reload has the bound too.
        "arm32-O0": Present(param(0, 0), signed(-2147483648, 64)),
        # The guard is popgt {r11, pc}, a conditional return, and only
        # branches narrow: the tail jump keeps the raw parameter.
        "arm32-O2": Present(param(0, 0), param_value(2)),
        "i386-O0": Present(param(0, 0), signed(-2147483648, 64)),
        "i386-O2": Present(param(0, 0), signed(-2147483648, 64)),
    }),
    ("binary__bin03_integer_sizes", 90, "memcpy", "good_signed_length_check", {
        "x86_64-O0": Present(param(0, 0), signed(0, 64)),
        # cmp edx, 0x40; jbe; mov edx, edx; jmp memcpy.
        "x86_64-O2": Present(param(0, 0), unsigned(0, 64)),
        # ldrsw x2, [sp, #0xc]: the checks ran on copies in w8.
        "aarch64-O0": Present(param(0, 0), signed(0, 64)),
        # cmp w2, #0x40; b.ls; mov w2, w2; b memcpy.
        "aarch64-O2": Present(param(0, 0), unsigned(0, 64)),
        # The checks run on reloaded copies and bound the slot.
        "arm32-O0": Present(param(0, 0), signed(0, 64)),
        # The guard is pophi {r11, pc}, a conditional return: the tail
        # jump keeps the raw parameter.
        "arm32-O2": Present(param(0, 0), param_value(2)),
        "i386-O0": Present(param(0, 0), signed(0, 64)),
        "i386-O2": Present(param(0, 0), unsigned(0, 64)),
    }),
    # bin06_wrappers_alloca: a thin wrapper, everything is a parameter.
    ("binary__bin06_wrappers_alloca", 12, "memcpy", "copy_bytes", {
        "x86_64-O0": Present(param(0, 0), param_value(2)),
        "x86_64-O2": Present(param(0, 0), param_value(2)),
        "aarch64-O0": Present(param(0, 0), param_value(2)),
        "aarch64-O2": Present(param(0, 0), param_value(2)),
        "arm32-O0": Present(param(0, 0), param_value(2)),
        "arm32-O2": Present(param(0, 0), param_value(2)),
        "i386-O0": Present(param(0, 0), param_value(2)),
        "i386-O2": Present(param(0, 0), param_value(2)),
    }),
    # bin07_compiler_idioms: the negative control keeps its own test below.
    ("binary__bin07_compiler_idioms", 29, "memcpy", "good_inlined_copy", {
        "x86_64-O0": Present(frame(-64), const(48)),
        # The copy became vector moves; checksum is a tail jump.
        "x86_64-O2": Absent(("checksum",)),
        "aarch64-O0": Present(frame(-72), const(48)),
        "aarch64-O2": Absent(("checksum",)),
        "arm32-O0": Present(frame(-60), const(48)),
        # The copy became register moves; checksum a tail jump.
        "arm32-O2": Absent(("checksum",)),
        "i386-O0": Present(frame(-56), const(48)),
        # The copy became inlined moves; checksum runs as a call.
        "i386-O2": Absent(("checksum",)),
    }),
    # bin09_sizes_and_termination: heap objects and overlapping ranges.
    ("binary__bin09_sizes_and_termination", 35, "memcpy", "bad_sizeof_pointer_copy", {
        "x86_64-O0": Absent(("malloc", "memset", "use_packet", "free")),
        "x86_64-O2": Absent(("calloc", "use_packet", "free")),
        "aarch64-O0": Absent(("malloc", "memset", "use_packet", "free")),
        "aarch64-O2": Absent(("calloc", "use_packet", "free")),
        "arm32-O0": Absent(("malloc", "memset", "use_packet", "free")),
        "arm32-O2": Absent(("calloc", "use_packet", "free")),
        "i386-O0": Absent(("malloc", "memset", "use_packet", "free")),
        "i386-O2": Absent(("calloc", "use_packet", "free")),
    }),
    ("binary__bin09_sizes_and_termination", 45, "memcpy", "good_sizeof_object_copy", {
        "x86_64-O0": Present(heap("malloc"), const(64)),
        "x86_64-O2": Absent(("malloc", "use_packet", "free")),
        "aarch64-O0": Present(heap("malloc"), const(64)),
        "aarch64-O2": Absent(("malloc", "use_packet", "free")),
        "arm32-O0": Present(heap("malloc"), const(64)),
        "arm32-O2": Absent(("malloc", "use_packet", "free")),
        "i386-O0": Present(heap("malloc"), const(64)),
        "i386-O2": Absent(("malloc", "use_packet", "free")),
    }),
    ("binary__bin09_sizes_and_termination", 111, "memcpy", "good_strlen_plus_one", {
        "x86_64-O0": Present(heap("malloc"), unsigned(1, 9223372036854775808)),
        "x86_64-O2": Present(heap("malloc"), unsigned(1, 9223372036854775808)),
        "aarch64-O0": Present(heap("malloc"), unsigned(1, 9223372036854775808)),
        "aarch64-O2": Present(heap("malloc"), unsigned(1, 9223372036854775808)),
        "arm32-O0": Present(heap("malloc"), unknown()),
        "arm32-O2": Present(heap("malloc"), unknown()),
        "i386-O0": Present(heap("malloc"), unsigned(1, 2147483648)),
        "i386-O2": Present(heap("malloc"), unknown()),
    }),
    ("binary__bin09_sizes_and_termination", 119, "memcpy", "bad_overlapping_memcpy", {
        "x86_64-O0": Present(param(0, 1), unsigned(7, 18446744073709551614)),
        # mov rdx, rsi happens before cmp rsi, 8, so rdx keeps no bound.
        "x86_64-O2": Present(param(0, 1), param_value(1, -1)),
        "aarch64-O0": Present(param(0, 1), unsigned(7, 18446744073709551614)),
        "aarch64-O2": Present(param(0, 1), unsigned(7, 18446744073709551614)),
        # The check on the reloaded n bounds its slot, and sub r2, r2, #1
        # moves the bound.
        "arm32-O0": Present(param(0, 1), unsigned(7, 4294967294)),
        # The guard is poplo {r11, pc}, so r1 keeps the raw parameter
        # and sub r2, r1, #1 reads n - 1 at offset -1.
        "arm32-O2": Present(param(0, 1), param_value(1, -1)),
        "i386-O0": Present(param(0, 1), unsigned(7, 4294967294)),
        # The build computes buf + 1 with incl and n - 1 with decl, and
        # both fall back to unknown.
        "i386-O2": Present(unknown_dest(), unknown()),
    }),
    # bin10_returns_and_lifetimes: lengths and offsets from call results.
    ("binary__bin10_returns_and_lifetimes", 28, "memcpy", "bad_read_result_as_length", {
        # read returns -1 or at most the 64 bytes asked for.
        "x86_64-O0": Present(param(1, 0), signed(-1, 64)),
        "x86_64-O2": Present(param(1, 0), signed(-1, 64)),
        "aarch64-O0": Present(param(1, 0), signed(-1, 64)),
        "aarch64-O2": Present(param(1, 0), signed(-1, 64)),
        "arm32-O0": Present(param(1, 0), unknown()),
        "arm32-O2": Present(param(1, 0), unknown()),
        "i386-O0": Present(param(1, 0), signed(-1, 64)),
        "i386-O2": Present(param(1, 0), signed(-1, 64)),
    }),
    ("binary__bin10_returns_and_lifetimes", 37, "memcpy", "good_read_result_checked", {
        "x86_64-O0": Present(param(1, 0), signed(1, 64)),
        "x86_64-O2": Present(param(1, 0), signed(1, 64)),
        "aarch64-O0": Present(param(1, 0), signed(1, 64)),
        "aarch64-O2": Present(param(1, 0), signed(1, 64)),
        # got spills and the check runs on its reload, which bounds the
        # spill for the length reload.
        "arm32-O0": Present(param(1, 0), signed(1, 2147483647)),
        # cmp r0, #1 with blt narrows the register the call passes on.
        "arm32-O2": Present(param(1, 0), signed(1, 2147483647)),
        # cmpl $0x0 against the spill slot narrows the slot, so the
        # reload keeps [1, 64].
        "i386-O0": Present(param(1, 0), signed(1, 64)),
        # The guard is testl %eax, %eax with jle.
        "i386-O2": Present(param(1, 0), signed(1, 64)),
    }),
    ("binary__bin10_returns_and_lifetimes", 43, "snprintf", "bad_snprintf_result_as_offset", {
        "x86_64-O0": Present(param(0), param_value(1)),
        "x86_64-O2": Present(param(0), param_value(1)),
        "aarch64-O0": Present(param(0), param_value(1)),
        "aarch64-O2": Present(param(0), param_value(1)),
        "arm32-O0": Present(param(0), param_value(1)),
        "arm32-O2": Present(param(0), param_value(1)),
        "i386-O0": Present(param(0), param_value(1)),
        "i386-O2": Present(param(0), param_value(1)),
    }),
    ("binary__bin10_returns_and_lifetimes", 53, "snprintf", "good_snprintf_result_clamped", {
        "x86_64-O0": Present(param(0), param_value(1)),
        "x86_64-O2": Present(param(0), param_value(1)),
        # Both operands of cap - used are bounded, and their difference
        # may wrap: an unknown that no longer names the parameter.
        "aarch64-O0": Present(param(0), unknown()),
        "aarch64-O2": Present(param(0), param_value(1)),
        "arm32-O0": Present(param(0), unknown()),
        "arm32-O2": Present(param(0), unknown()),
        "i386-O0": Present(param(0), param_value(1)),
        "i386-O2": Present(param(0), param_value(1)),
    }),
    ("binary__bin10_returns_and_lifetimes", 122, "memcpy", "good_buffer_outside_loop", {
        "x86_64-O0": Present(frame(-280), unsigned(0, 255)),
        "x86_64-O2": Present(frame(-312), unknown()),
        "aarch64-O0": Present(frame(-304), unsigned(0, 255)),
        "aarch64-O2": Present(frame(-336), unsigned(0, 255)),
        # The bls edge bounds the spill of strlen, so the reload joins
        # it with the clamped 255.
        "arm32-O0": Present(frame(-280), unsigned(0, 255)),
        "arm32-O2": Present(frame(-296), unknown()),
        # cmpl $0xff against the spill slot narrows the slot, so the
        # reload keeps [0, 255].
        "i386-O0": Present(frame(-264), unsigned(0, 255)),
        "i386-O2": Present(frame(-280), unknown()),
    }),
    # bin11_descriptors_and_pointers: read's destination is argument 1.
    ("binary__bin11_descriptors_and_pointers", 21, "read", "bad_read_after_close", {
        "x86_64-O0": Present(param(1, 0), param_value(2)),
        "x86_64-O2": Present(param(1, 0), param_value(2)),
        "aarch64-O0": Present(param(1, 0), param_value(2)),
        "aarch64-O2": Present(param(1, 0), param_value(2)),
        "arm32-O0": Present(param(1, 0), param_value(2)),
        "arm32-O2": Present(param(1, 0), param_value(2)),
        "i386-O0": Present(param(1, 0), param_value(2)),
        "i386-O2": Present(param(1, 0), param_value(2)),
    }),
    ("binary__bin11_descriptors_and_pointers", 26, "read", "good_read_then_close", {
        "x86_64-O0": Present(param(1, 0), param_value(2)),
        "x86_64-O2": Present(param(1, 0), param_value(2)),
        "aarch64-O0": Present(param(1, 0), param_value(2)),
        "aarch64-O2": Present(param(1, 0), param_value(2)),
        "arm32-O0": Present(param(1, 0), param_value(2)),
        "arm32-O2": Present(param(1, 0), param_value(2)),
        "i386-O0": Present(param(1, 0), param_value(2)),
        "i386-O2": Present(param(1, 0), param_value(2)),
    }),
    # bin12_contracts_and_input: an append at strlen(buf).
    ("binary__bin12_contracts_and_input", 125, "snprintf", "good_sprintf_append", {
        "x86_64-O0": Present(param(0), param_value(1)),
        "x86_64-O2": Present(param(0), param_value(1)),
        "aarch64-O0": Present(param(0), unknown()),
        "aarch64-O2": Present(param(0), param_value(1)),
        "arm32-O0": Present(param(0), param_value(1)),
        "arm32-O2": Present(param(0), param_value(1)),
        "i386-O0": Present(param(0), param_value(1)),
        "i386-O2": Present(param(0), param_value(1)),
    }),
    # cwe122_heap_buffer_overflow: heap objects with exact and unknown sizes.
    ("c__cwe122_heap_buffer_overflow", 10, "memcpy", "bad_fixed_copy", {
        "x86_64-O0": Present(heap("malloc"), const(100)),
        "aarch64-O0": Present(heap("malloc"), const(100)),
    }),
    ("c__cwe122_heap_buffer_overflow", 29, "memcpy", "bad_realloc_shrink", {
        "x86_64-O0": Present(heap("realloc"), const(64)),
        "aarch64-O0": Present(heap("realloc"), const(64)),
    }),
    ("c__cwe122_heap_buffer_overflow", 38, "memcpy", "good_sized", {
        "x86_64-O0": Present(heap("malloc"), unsigned(1, 9223372036854775808)),
        "aarch64-O0": Present(heap("malloc"), unsigned(1, 9223372036854775808)),
    }),
    # cwe134_format_string: the label's call also survives inlined into main.
    ("c__cwe134_format_string", 20, "snprintf", "bad_snprintf", {
        "x86_64-O0": Present(frame(-88), const(64)),
        "x86_64-O2": Present(frame(-72), const(64)),
        "aarch64-O0": Present(frame(-88), const(64)),
        "aarch64-O2": Present(frame(-80), const(64)),
    }),
    ("c__cwe134_format_string", 20, "snprintf", "main", {
        "x86_64-O2": Present(frame(-88), const(64)),
        "aarch64-O2": Present(frame(-96), const(64)),
    }),
)


@cache
def load(fixture, build):
    """The parsed binary, its debug information and the metadata records of one build."""
    target, opt, _ = BUILDS[build]
    path = f"{FIXTURE_DIR}/bin/{target}/{opt}/{fixture}.so"
    parsed = lief.parse(path)
    if parsed is None:
        pytest.fail(f"{path} did not parse")
    meta = parse(path, True)
    debug_info = read_debug_info(path, lief_obj=parsed)
    symbols = {s.name: s for s in parsed.symbols if s.size > 0}
    records = {}
    for record in meta.get("disassembled_functions", {}).values():
        records[record.get("name")] = record
    return parsed, symbols, records, call_names_for_binary(meta, parsed), debug_info


@cache
def call_frame_info(fixture, build):
    """The call-frame information of one build, read once for all its functions."""
    return read_call_frame_info(load(fixture, build)[0])


@cache
def whole_binary(fixture, build):
    """The bottom-up pass over one fixture build, summaries included."""
    parsed, _symbols, _records, binary_names, debug_info = load(fixture, build)
    return analyze_binary(
        parsed,
        arch_target=BUILDS[build][2],
        call_names=binary_names,
        debug_info=debug_info,
        cfi=call_frame_info(fixture, build),
    )


def analysis(fixture, build, function):
    """The engine's result for one function of one build."""
    _parsed, symbols, _records, _names, _debug = load(fixture, build)
    symbol = symbols.get(function)
    if symbol is None:
        pytest.skip(f"{function} is not in this build")
    return whole_binary(fixture, build).analyses[symbol.value]


def call_matches(name, sink):
    """Whether a resolved call name is the sink, ignoring plt decoration."""
    if not name:
        return False
    return name.rsplit("@", 1)[0].lstrip("_").split("@@")[0] == sink


def sink_observation(result, sink):
    """The settled observation at the call to the sink, if there is one."""
    found = None
    for observation in result.observations:
        if call_matches(observation.call_name, sink):
            found = observation
    return found


def assert_dest(observation, position, spec, result, sink):
    """The destination argument reads as the recorded region and offset."""
    assert_dest_pointer(observation.arguments.get(position), spec, result, sink)


def assert_dest_register(observation, position, spec, result, sink):
    """The destination in a core register the observation does not carry.

    The zig armhf builds name no library, so the engine places only
    argument 0 in the observation; a later position reads from its
    register, promoted the way the engine promotes argument 0.
    """
    pointer = observation.arguments.get(position)
    if pointer is None:
        family = ARGUMENT_REGISTERS["arm32"][position]
        pointer = promote_base(observation.state, family, result.fixed_point.ctx)
    assert_dest_pointer(pointer, spec, result, sink)


def assert_dest_pointer(pointer, spec, result, sink):
    """One destination pointer against the recorded region and offset."""
    kind = spec[0]
    if kind == "frame":
        assert isinstance(pointer, Pointer), sink
        assert pointer.region.kind is RegionKind.FRAME, sink
        assert pointer.offset.signed_constant() == spec[1], sink
    elif kind == "param":
        _, index, offset = spec
        assert isinstance(pointer, Pointer), sink
        assert pointer.region == Region(RegionKind.PARAM, index), sink
        if offset is None:
            assert pointer.offset.is_unknown, sink
        else:
            assert pointer.offset.signed_constant() == offset, sink
    elif kind == "unknown":
        assert isinstance(pointer, Pointer), sink
        assert pointer.region.kind is RegionKind.UNKNOWN, sink
    elif kind == "heap":
        allocator = spec[1]
        sites = [
            o.address for o in result.observations
            if call_matches(o.call_name, allocator)
        ]
        assert sites, f"no {allocator} call recorded for {sink}"
        assert isinstance(pointer, Pointer), sink
        assert pointer.region.kind is RegionKind.HEAP, sink
        assert pointer.region.key in sites, sink
    else:
        raise AssertionError(f"unknown dest spec {spec}")


def assert_length(state, arch, position, spec, sink):
    """The length argument reads as the recorded value set."""
    family = ARGUMENT_REGISTERS[arch][position]
    assert_length_cell(state.registers.get(family), spec, sink)


def assert_slot_length(state, position, spec, sink):
    """The length in an i386 outgoing slot at sp + 4n.

    The cdecl outgoing area holds each argument in one slot above the
    call's stack pointer, and the slot's content is the argument
    itself.
    """
    start = state.sp_frame_offset.as_constant()
    assert start is not None, sink
    cell = state.read_frame_slot(start + OUTGOING_SLOT_SIZE * position, OUTGOING_SLOT_SIZE)
    assert_length_cell(cell, spec, sink)


def assert_length_cell(cell, spec, sink):
    """One length cell against the recorded value set."""
    kind = spec[0]
    if kind == "const":
        assert isinstance(cell, Value) and cell.is_constant, sink
        assert cell.signed_constant() == spec[1], sink
    elif kind == "unknown":
        assert cell is not None and cell.is_unknown, sink
    elif kind == "param":
        _, index, delta = spec
        if isinstance(cell, Pointer):
            assert cell.region == Region(RegionKind.PARAM, index), sink
            if delta is None:
                assert cell.offset.is_unknown, sink
            else:
                assert cell.offset.signed_constant() == delta, sink
        else:
            assert isinstance(cell, Value), sink
            assert cell.param_source == index, sink
            if delta is None:
                assert cell.is_unknown, sink
            else:
                assert cell.signed_constant() == delta, sink
    elif kind == "signed":
        assert isinstance(cell, Value), sink
        reading = cell.signed_reading()
        assert reading is not None and reading[:2] == (spec[1], spec[2]), sink
        assert reading[2] == 1, sink
    elif kind == "unsigned":
        assert isinstance(cell, Value), sink
        reading = cell.unsigned_reading()
        assert reading is not None and reading[:2] == (spec[1], spec[2]), sink
        assert reading[2] == 1, sink
    else:
        raise AssertionError(f"unknown length spec {spec}")


@pytest.mark.parametrize(
    "fixture,line,sink,function,expected",
    [(row[0], row[1], row[2], row[3], row[4]) for row in ROWS],
    ids=[f"{row[0]}:{row[1]}-{row[3]}" for row in ROWS],
)
def test_labelled_sink_call(fixture, line, sink, function, expected):
    """One label's destination and length, per build, or its recorded absence."""
    for build, expectation in expected.items():
        result = analysis(fixture, build, function)
        assert result.converged, f"{fixture}:{line} {build}: {result.reason}"
        observation = sink_observation(result, sink)
        if isinstance(expectation, Absent):
            seen = sorted(o.call_name or "" for o in result.observations)
            assert observation is None, f"{fixture}:{line} {build}: {seen}"
            assert seen == sorted(expectation.calls), (
                f"{fixture}:{line} {build}: calls {seen} != {sorted(expectation.calls)}"
            )
            continue
        assert observation is not None, (
            f"{fixture}:{line} {build}: no {sink} call, saw "
            f"{[o.call_name for o in result.observations]}"
        )
        arch = build.split("-")[0]
        dest_position = DEST_POSITION.get(sink, 0)
        length_position = LENGTH_POSITION.get(sink, 2)
        if arch == "arm32":
            assert_dest_register(observation, dest_position, expectation.dest, result, sink)
        else:
            assert_dest(observation, dest_position, expectation.dest, result, sink)
        if arch == "i386":
            assert_slot_length(observation.state, length_position, expectation.length, sink)
        else:
            assert_length(observation.state, arch, length_position, expectation.length, sink)


BIN07_FUNCTIONS = (
    "checksum",
    "good_inlined_copy",
    "good_struct_assign",
    "good_inlined_clear",
    "good_switch_slots",
    "step_a",
    "step_b",
    "good_tail_call",
    "good_indirect_call",
    "good_bounded_loop_copy",
)


MODELLED_BUILDS = sorted(
    build for build in BUILDS if build.split("-")[0] in ("x86_64", "aarch64", "arm32", "i386")
)


@pytest.mark.parametrize("build", MODELLED_BUILDS)
@pytest.mark.parametrize("function", BIN07_FUNCTIONS)
def test_bin07_negative_control_finishes(function, build):
    """Every bin07 function reaches a fixed point in every modelled build.

    This fixture collects the shapes an optimiser turns into
    instructions a value analysis misreads: inlined copies and
    clears, structure assignment, a jump table over frame slots, tail
    calls and a table of function pointers. The engine must finish
    on all of them, which is the control against hangs and budget
    exhaustion on compiler idioms.
    """
    result = analysis("binary__bin07_compiler_idioms", build, function)
    assert result.converged, f"{function} {build}: {result.reason}"


@pytest.mark.parametrize(
    "arch_target",
    (
        "mips-linux-gnu",
        "powerpc64le-linux-gnu",
        "ppc64le-linux-gnu",
    ),
)
def test_unmodelled_architectures_are_not_assessed(arch_target):
    """The architectures no transfer functions model are declined by name.

    MIPS32 and PowerPC 64 LE are still "unknown architecture": the
    engine refuses them before it decodes, never borrows another
    architecture's model, and records nothing. That is the pin the
    i386 and ARM32 work replaced, which the RISC-V 64 and MIPS64 work
    narrowed once more: their builds are modelled now, and these stay
    out until their own semantics land.
    """
    from blint.lib.memsafe.engine import analyze_function, architecture_of

    assert architecture_of(arch_target) is None, arch_target
    result = analyze_function(None, address=0, size=0, arch_target=arch_target)
    assert not result.converged, arch_target
    assert result.reason == "unknown architecture", arch_target
    assert not result.observations, arch_target


def test_bin07_negative_control_states_are_sound():
    """Hand-checked facts from the bin07 disassembly, x86-64 and AArch64 at -O0.

    Every value below was read off the disassembly: the frame offset
    of each object from its ``lea`` or ``add sp`` address, the sizes
    from the immediate or the C ``sizeof``, and the parameter
    positions from the C signatures. The checks fail if a transfer
    function produces a constant the machine code does not have.
    """
    # good_inlined_copy, x86-64 -O0: memcpy(&h, in, 48) then
    # checksum(&h, 48); h lives at rbp - 56, one push below entry sp.
    result = analysis("binary__bin07_compiler_idioms", "x86_64-O0", "good_inlined_copy")
    copy = sink_observation(result, "memcpy")
    assert_dest(copy, 0, frame(-64), result, "memcpy")
    assert copy.arguments.get(1) == Pointer(Region(RegionKind.PARAM, 0), constant(0, 64))
    assert_length(copy.state, "x86_64", 2, const(48), "memcpy")
    checksum = sink_observation(result, "checksum")
    assert_dest(checksum, 0, frame(-64), result, "checksum")
    assert_length(checksum.state, "x86_64", 1, const(48), "checksum")

    # good_struct_assign, x86-64 -O0: the same 48-byte object at the
    # same offset, version written after the copy.
    result = analysis("binary__bin07_compiler_idioms", "x86_64-O0", "good_struct_assign")
    checksum = sink_observation(result, "checksum")
    assert_dest(checksum, 0, frame(-64), result, "checksum")
    assert_length(checksum.state, "x86_64", 1, const(48), "checksum")

    # good_inlined_clear, x86-64 -O0: memset(&h, 0, 48), h at rbp - 52.
    result = analysis("binary__bin07_compiler_idioms", "x86_64-O0", "good_inlined_clear")
    fill = sink_observation(result, "memset")
    assert_dest(fill, 0, frame(-60), result, "memset")
    assert_length(fill.state, "x86_64", 2, const(48), "memset")
    assert fill.state.registers.get("rsi").as_constant() == 0

    # good_switch_slots, x86-64 -O0: checksum(slots, 32), slots at
    # rbp - 48, the switch writing one of eight in-bounds slots.
    result = analysis("binary__bin07_compiler_idioms", "x86_64-O0", "good_switch_slots")
    checksum = sink_observation(result, "checksum")
    assert_dest(checksum, 0, frame(-56), result, "checksum")
    assert_length(checksum.state, "x86_64", 1, const(32), "checksum")

    # good_bounded_loop_copy, x86-64 -O0: checksum(buf, take) with
    # buf at rbp - 80 and take the min of n and 64, which no constant
    # may claim.
    result = analysis("binary__bin07_compiler_idioms", "x86_64-O0", "good_bounded_loop_copy")
    checksum = sink_observation(result, "checksum")
    assert_dest(checksum, 0, frame(-88), result, "checksum")
    take = checksum.arguments.get(1)
    # The join of n and 64 reads as an unknown, carried either as a
    # plain value or as the promoted unknown pointer; no exact value
    # may take its place.
    if isinstance(take, Pointer):
        assert not take.offset.is_constant, "take is min(n, 64)"
    else:
        assert isinstance(take, Value) and not take.is_constant, "take is min(n, 64)"

    # good_tail_call, x86-64 -O0: both steps take the uint32_t
    # parameter on, reloaded by movl -0x8(%rbp), %edi, which is the
    # zero-extended low half and no pointer to parameter 0's object.
    result = analysis("binary__bin07_compiler_idioms", "x86_64-O0", "good_tail_call")
    for name in ("step_a", "step_b"):
        observation = sink_observation(result, name)
        assert observation is not None, name
        value = observation.state.registers.get("rdi")
        assert value.unsigned_reading() == (0, 4294967295, 1), name
        assert value.param_source == 0, name
        assert observation.arguments.get(0).region.kind is RegionKind.UNKNOWN, name

    # good_indirect_call, x86-64 -O0: the table call is observed as
    # indirect, with the uint32_t value parameter it passes, reloaded by
    # movl -0x8(%rbp), %edi as the zero-extended low half of parameter 1.
    result = analysis("binary__bin07_compiler_idioms", "x86_64-O0", "good_indirect_call")
    indirect = [o for o in result.observations if o.call_name is None]
    assert len(indirect) == 1
    value = indirect[0].state.registers.get("rdi")
    assert value.unsigned_reading() == (0, 4294967295, 1)
    assert value.param_source == 1
    assert indirect[0].arguments.get(0).region.kind is RegionKind.UNKNOWN

    # checksum, x86-64 -O0: the widening loop converges, having
    # walked the loop head more than once.
    result = analysis("binary__bin07_compiler_idioms", "x86_64-O0", "checksum")
    assert result.converged
    assert result.visits > 1

    # good_inlined_copy, AArch64 -O0: the same 48-byte object at
    # sp + 24 under a 96-byte prologue.
    result = analysis("binary__bin07_compiler_idioms", "aarch64-O0", "good_inlined_copy")
    copy = sink_observation(result, "memcpy")
    assert_dest(copy, 0, frame(-72), result, "memcpy")
    assert_length(copy.state, "aarch64", 2, const(48), "memcpy")


def test_a_cold_fragment_the_decoder_cannot_read_leaves_the_function_not_assessed(monkeypatch):
    """A fragment that fails to decode would turn the jumps into it into
    exits; the function is not assessed instead."""

    from blint.lib.memsafe import engine
    from tests.memsafe_fixture_analyses import FIXTURE_ROOT

    path = FIXTURE_ROOT / "linux-x86_64-gnu" / "plain-O0" / "binary__bin13_callee_frame_write.so"
    parsed = lief.parse(str(path))
    symbol = next(s for s in parsed.symbols if s.name == "stops_after_direct_call")
    real_decode = engine.decode_binary_function
    fragment_address = symbol.value + 0x1000

    def decode(parsed_obj, *, address, size, arch_target):
        if address == fragment_address:
            raise ValueError("unreadable fragment")
        return real_decode(parsed_obj, address=address, size=size, arch_target=arch_target)

    monkeypatch.setattr(engine, "cold_fragments", lambda *args, **kwargs: [(fragment_address, 16)])
    monkeypatch.setattr(engine, "decode_binary_function", decode)
    analysis = engine.analyze_function(
        parsed, address=symbol.value, size=symbol.size, arch_target="x86_64-linux-gnu"
    )
    assert not analysis.converged
    assert analysis.reason == "decode failure"


# -- the bin17 architecture traps ------------------------------------------
#
# The bin17 fixture pins, per trap, one fact the 32-bit readings get
# wrong. The tests find each trap instruction in the build's own
# disassembly, through the same decoder the engine runs, and assert
# the values the C source and that disassembly carry: the stub writes
# zero into ebx, the literal pool word is 16, the fill value is 'A',
# the conditional memcpy takes the pool's length, and the shifted
# helper reads its source from the incoming stack slot.

BUILDS["thumb-O0"] = ("gcc/linux-armhf-gnu", "plain-O0", "arm-linux-gnueabihf")
BUILDS["thumb-O2"] = ("gcc/linux-armhf-gnu", "plain-O2", "arm-linux-gnueabihf")

BIN17 = "binary__bin17_arch_i386_arm32"

from blint.lib.memsafe.isa.structured import decode_binary_function


def _bin17_symbol(parsed, name):
    """The address and size of one bin17 function or object."""
    found = {(s.value, s.size) for s in parsed.symbols if s.name == name and s.value and s.size > 0}
    assert len(found) == 1, name
    return found.pop()


def _bin17_parsed(build: str, stripped: bool = False):
    target, opt, _triple = BUILDS[build]
    base = "stripped" if stripped else "bin"
    path = f"{FIXTURE_DIR}/{base}/{target}/{opt}/{BIN17}.so"
    parsed = lief.parse(path)
    assert parsed is not None, path
    return parsed, path


@cache
def _bin17_instruction(build: str, function: str, mnemonic: str, needle: str = ""):
    """The one instruction of a bin17 function that matches a shape."""
    from blint.lib.memsafe.isa.structured import decode_binary_function

    target, opt, triple = BUILDS[build]
    parsed, _path = _bin17_parsed(build)
    address, size = _bin17_symbol(parsed, function)
    instructions = decode_binary_function(parsed, address=address, size=size, arch_target=triple)
    found = [
        i for i in instructions
        if i.mnemonic == mnemonic and (not needle or needle in i.operand_text)
    ]
    assert len(found) == 1, (
        build,
        function,
        [f"{i.address:#x} {i.mnemonic} {i.operand_text}" for i in instructions],
    )
    return found[0]


def _bin17_after(build: str, function: str, mnemonic: str, needle: str = ""):
    """The settled state after one instruction, replayed."""
    from blint.lib.memsafe.replay import state_after

    result = analysis(BIN17, build, function)
    assert result.converged, result.reason
    ins = _bin17_instruction(build, function, mnemonic, needle)
    return result, state_after(result.fixed_point, ins.address)


def _bin17_before(build: str, function: str, mnemonic: str, needle: str = ""):
    """The settled state before one instruction, replayed."""
    from blint.lib.memsafe.replay import state_before

    result = analysis(BIN17, build, function)
    assert result.converged, result.reason
    ins = _bin17_instruction(build, function, mnemonic, needle)
    return result, state_before(result.fixed_point, ins.address)


def _bin17_next(build: str, function: str, mnemonic: str):
    """The state before the instruction that follows one match."""
    from blint.lib.memsafe.isa.structured import decode_binary_function
    from blint.lib.memsafe.replay import state_before

    target, opt, triple = BUILDS[build]
    parsed, _path = _bin17_parsed(build)
    address, size = _bin17_symbol(parsed, function)
    instructions = decode_binary_function(parsed, address=address, size=size, arch_target=triple)
    branch = _bin17_instruction(build, function, mnemonic)
    index = next(i for i, ins in enumerate(instructions) if ins.address == branch.address)
    follower = instructions[index + 1]
    result = analysis(BIN17, build, function)
    return result, state_before(result.fixed_point, follower.address)


def _bin17_summary_of(build: str, function: str, stripped: bool = False):
    """The summary of one bin17 function, or None with its reason."""
    from blint.lib.memsafe.summaries import analyze_binary

    target, opt, triple = BUILDS[build]
    parsed, path = _bin17_parsed(build, stripped)
    meta = parse(path, True)
    names = call_names_for_binary(meta, parsed)
    debug = None if stripped else read_debug_info(path, lief_obj=parsed)
    out = analyze_binary(
        parsed, arch_target=triple, call_names=names, debug_info=debug, cfi=read_call_frame_info(parsed)
    )
    address, _size = _bin17_symbol(parsed, function)
    return out.summaries.get(address), out.summary_status.get(address)


def _bin17_target_address(build: str):
    return _bin17_symbol(_bin17_parsed(build)[0], "g_bin17_target")[0]


@pytest.mark.parametrize("build", ("arm32-O0", "arm32-O2", "thumb-O0", "thumb-O2"))
def test_bin17_conditional_store_joins_the_skipped_edge(build):
    """strne leaves r3 as it came in: the join of ran and did not run."""
    function = "thumb_cond_store" if build.startswith("thumb") else "arm_cond_store"
    _result, state = _bin17_after(build, function, "strne")
    assert state is not None
    cell = state.registers.get("r3")
    assert cell is not None and cell.is_unknown, cell
    # The store joins the writes as a bound: strne writes the 4-byte
    # register through argument 0 on the taken edge alone, so the
    # summary carries it at-most and never as an every-path fact.
    summary, status = _bin17_summary_of(build, function)
    assert status == "summarised", status
    write = summary.writes.get(0)
    assert write is not None, summary.writes
    assert write.constant == 4, write
    assert write.bound == "at-most", write.bound


@pytest.mark.parametrize("build", ("arm32-O0", "arm32-O2", "thumb-O0", "thumb-O2"))
@pytest.mark.parametrize("function", ("arm_cond_call", "thumb_cond_call"))
def test_bin17_conditional_call_is_a_may_call(build, function):
    """A conditional bl records the call, applies it, and goes on."""
    if build.startswith("arm32") and function == "thumb_cond_call":
        pytest.skip("the ARM-state build assembles one shape for both users")
    branch = "blxne" if build.startswith("thumb") else "blne"
    _result, state = _bin17_after(build, function, branch)
    assert state is not None
    cell = state.registers.get("r0")
    assert cell is not None and cell.is_unknown, cell
    _result, state = _bin17_next(build, function, branch)
    assert state is not None, "the did-not-run edge is unreachable"


@pytest.mark.parametrize("build", ("arm32-O0", "arm32-O2", "thumb-O0", "thumb-O2"))
def test_bin17_conditional_call_length_from_the_literal_pool(build):
    """The pool word 16 is the length the conditional memcpy reads."""
    _result, state = _bin17_before(
        build, "arm_cond_call", "blxne" if build.startswith("thumb") else "blne"
    )
    assert state is not None
    cell = state.registers.get("r2")
    assert cell is not None and cell.as_constant() == 16, cell
    if build.startswith("thumb"):
        # The gcc build names libc, so the API summary composes the
        # write; the call runs on one edge, so the bound is at-most.
        summary, status = _bin17_summary_of(build, "arm_cond_call")
        assert status == "summarised", status
        write = summary.writes.get(0)
        assert write is not None and write.constant == 16, summary.writes
        assert write.bound == "at-most", write.bound


@pytest.mark.parametrize("build", ("arm32-O0", "arm32-O2", "thumb-O0", "thumb-O2"))
@pytest.mark.parametrize("function", ("arm_cond_return", "thumb_cond_return"))
def test_bin17_conditional_return_keeps_the_fall_through(build, function):
    """The branch returns on one edge; the other runs the mov after it."""
    if build.startswith("arm32") and function == "thumb_cond_return":
        pytest.skip("the ARM-state build assembles one shape for both users")
    _result, state = _bin17_next(build, function, "bxne" if build.startswith("thumb") else "bxeq")
    assert state is not None, "the fall-through after the conditional return is unreachable"


def test_bin17_conditional_pop_leaves_the_entry_sp():
    """The stack pointer at the fall-through free reads entry alone.

    maybe_free at -O2 is ``push {r11, lr}; cmp r0, #0; popeq {r11, pc};
    pop {r11, lr}; b free@plt``. The conditional pop returns on its ran
    edge, so the only execution that reaches the free is the skipped
    one: entry - 8 after the push, still entry - 8 past the pop the
    condition skips, entry again after the unconditional pop. A state
    that carries the ran edge's pop into the fall-through reads 8
    bytes above entry there, which is where no execution stands.
    """
    result = analysis(BIN17, "arm32-O2", "maybe_free")
    assert result.converged, result.reason
    observation = sink_observation(result, "free")
    assert observation is not None
    sp = observation.state.sp_frame_offset.as_constant()
    assert sp == 0, sp


@pytest.mark.parametrize(
    "build,function,family",
    (
        ("arm32-O0", "arm_data_addr", "r0"),
        ("arm32-O2", "arm_data_addr", "r0"),
        ("thumb-O0", "arm_data_addr", "r0"),
        ("thumb-O2", "arm_data_addr", "r0"),
        ("i386-O0", "i386_data_addr", "eax"),
        ("i386-O2", "i386_data_addr", "eax"),
    ),
)
def test_bin17_data_address_is_a_mapped_data_pointer(build, function, family):
    """The accessor returns the object's data address, never an unmapped constant."""
    from blint.lib.memsafe.isa.model import InstructionKind
    from blint.lib.memsafe.replay import state_before
    from blint.lib.memsafe.transfer import promote_base

    result = analysis(BIN17, build, function)
    assert result.converged, result.reason
    parsed, _path = _bin17_parsed(build)
    address, size = _bin17_symbol(parsed, function)
    instructions = decode_binary_function(parsed, address=address, size=size, arch_target=BUILDS[build][2])
    last = [i for i in instructions if i.kind is InstructionKind.RETURN][-1]
    state = state_before(result.fixed_point, last.address)
    assert state is not None
    pointer = promote_base(state, family, result.fixed_point.ctx)
    target = _bin17_target_address(build)
    assert pointer.region.kind is RegionKind.DATA, pointer.region
    assert pointer.region.key == target, (hex(pointer.region.key), hex(target))
    assert pointer.offset.signed_constant() == 0


@pytest.mark.parametrize("build", ("i386-O0", "i386-O2"))
def test_bin17_stack_arguments_read_the_latest_slots(build):
    """The memcpy's outgoing slots hold its own arguments, not the memset's."""
    result = analysis(BIN17, build, "stack_args_overwritten")
    assert result.converged, result.reason
    observation = sink_observation(result, "memcpy")
    assert observation is not None, [o.call_name for o in result.observations]
    assert_dest(observation, 0, ("param", 0, 0), result, "memcpy")
    for position, index in ((1, 1), (2, 2)):
        reading = observation.arguments.get(position)
        assert isinstance(reading, Pointer), (position, reading)
        assert reading.region == Region(RegionKind.PARAM, index), (position, reading.region)


@pytest.mark.parametrize("build", ("i386-O0", "i386-O2"))
def test_bin17_callee_saved_register_the_stub_breaks(build):
    """ebx holds the GOT base before the stub and nothing after it."""
    from blint.lib.memsafe.isa.structured import decode_binary_function
    from blint.lib.memsafe.replay import state_after, state_before

    result = analysis(BIN17, build, "ebx_caller")
    assert result.converged, result.reason
    fx = result.fixed_point
    parsed, _path = _bin17_parsed(build)
    address, size = _bin17_symbol(parsed, "ebx_caller")
    callee, _callee_size = _bin17_symbol(parsed, "i386_clobber_ebx")
    calls = [
        i
        for i in decode_binary_function(parsed, address=address, size=size, arch_target="i386-linux-gnu")
        if i.mnemonic == "call"
    ]
    # The prologue's call-next targets itself; the stub call targets
    # the callee's own address; a sink call, when the build keeps one,
    # is what is left.
    stub = next(i for i in calls if i.target == callee)
    sinks = [i for i in calls if i.target not in (callee, i.address + i.size)]
    state = state_before(fx, stub.address)
    assert state is not None
    base = state.registers.get("ebx").as_constant()
    assert base > 0x1000, base
    state = state_after(fx, stub.address)
    assert state is not None
    assert state.registers.get("ebx").is_unknown
    # The call the ABI keeps ebx through, after the code's own reload
    # restored it: the base survives a well-behaved callee. The -O2
    # build tail-jumps to the sink instead, so it has no such call.
    if sinks:
        state = state_after(fx, sinks[0].address)
        assert state is not None
        assert state.registers.get("ebx").as_constant() == base


@pytest.mark.parametrize("build", ("arm32-O0", "arm32-O2", "thumb-O0", "thumb-O2"))
def test_bin17_pair_copy_reads_its_source_from_the_stack(build):
    """The shifted helper's store goes through the incoming stack slot, not r1."""
    _result, state = _bin17_before(build, "pair_copy", "strb")
    assert state is not None
    source = state.registers.get("r3")
    assert isinstance(source, Value), source
    assert source.from_param and source.param_source == 4, source
    summary, _status = _bin17_summary_of(build, "pair_copy")
    if summary is not None:
        assert not summary.writes.keys() & {1}, "r1 was read as the source"


@pytest.mark.parametrize("build", ("i386-O0", "i386-O2"))
def test_bin17_i386_pair_copy_reads_its_source_from_the_stack(build):
    """pair_copy reads its third argument at 16(%esp), the fourth slot."""
    _result, state = _bin17_before(build, "pair_copy", "mov", "[edx]")
    assert state is not None
    source = state.registers.get("edx")
    assert isinstance(source, Value), source
    assert source.from_param and source.param_source == 3, source


@pytest.mark.parametrize("build", ("arm32-O0", "arm32-O2", "thumb-O0", "thumb-O2"))
def test_bin17_pair_low_test_targets_the_third_argument(build):
    """pair_low_test stores through r2, the argument after the pair."""
    _result, state = _bin17_before(build, "pair_low_test", "strne")
    assert state is not None
    target = state.registers.get("r2")
    assert isinstance(target, Value), target
    assert target.from_param and target.param_source == 2, target


@pytest.mark.parametrize("build", ("arm32-O0", "arm32-O2", "thumb-O0", "thumb-O2"))
def test_bin17_aeabi_helper_arguments(build):
    """__aeabi_memset takes the length before the fill value."""
    from blint.lib.memsafe.isa.model import InstructionKind

    parsed, _path = _bin17_parsed(build)
    address, size = _bin17_symbol(parsed, "aeabi_caller")
    calls = [
        i
        for i in decode_binary_function(parsed, address=address, size=size, arch_target=BUILDS[build][2])
        if i.kind is InstructionKind.CALL
    ]
    # The first call is __aeabi_memset(dst, 16, 'A'), read off the
    # disassembly and the C source.
    memset_call = calls[0]
    from blint.lib.memsafe.replay import state_before

    result = analysis(BIN17, build, "aeabi_caller")
    assert result.converged, result.reason
    state = state_before(result.fixed_point, memset_call.address)
    assert state is not None
    destination = state.registers.get("r0")
    assert isinstance(destination, Value) and destination.from_param and destination.param_source == 0, destination
    assert state.registers.get("r1").as_constant() == 16
    assert state.registers.get("r2").as_constant() == ord("A")
    if build.startswith("thumb"):
        # The gcc build names libc, so the helpers' API summaries
        # compose into the caller's own summary: 16 bytes through the
        # first destination, then 16 through the second.
        summary, status = _bin17_summary_of(build, "aeabi_caller")
        assert status == "summarised", status
        writes = summary.writes
        assert writes.get(0) is not None and writes[0].constant == 16, writes
        # The -O2 build loses the fill call's constant length; the
        # write stays, bounded, through the same argument.
        assert writes.get(1) is not None, writes
        assert writes[1].bound == ("exact" if build.endswith("O0") else "at-most"), writes[1]


@pytest.mark.parametrize(
    "build,freed",
    (("i386-O0", "frees"), ("thumb-O0", "frees"), ("thumb-O2", "may_frees")),
)
def test_bin17_whole_pointer_guard_keeps_the_free(build, freed):
    """The whole-pointer guard keeps the free; pair_zero's pair test guards nothing.

    The builds whose free runs on the fall-through prove a must-free;
    the Thumb-2 -O2 build tail-calls free, so the free is a may-free
    of the same argument, the zero edge returning without it.
    """
    summary, status = _bin17_summary_of(build, "maybe_free")
    assert status == "summarised", status
    held = getattr(summary, freed)
    assert 0 in held, summary
    pair_zero, _status = _bin17_summary_of(build, "pair_zero")
    if pair_zero is not None:
        # pair_zero's own store through its buffer is the only write;
        # the pair compare against zero guards nothing.
        assert set(pair_zero.writes) <= {2}, pair_zero.writes
        assert not pair_zero.frees


@pytest.mark.parametrize("build", ("arm32-O0", "arm32-O2"))
def test_bin17_unnamed_library_keeps_the_guard_at_the_state_level(build):
    """The zig armhf build names no library: the calls stay conservative.

    The guard itself is still read: the branch tests the whole 32-bit
    pointer, and the free's argument holds the parameter at the call.
    """
    result = analysis(BIN17, build, "maybe_free")
    assert result.converged, result.reason
    observation = sink_observation(result, "free")
    assert observation is not None
    pointer = observation.arguments.get(0)
    assert isinstance(pointer, Pointer), pointer
    assert pointer.region == Region(RegionKind.PARAM, 0), pointer.region
    _result, state = _bin17_after(build, "maybe_free", "cmp")
    assert state is not None and state.flags is not None
    assert state.flags.left_loc is not None and state.flags.left_loc.family == "r0"


@pytest.mark.parametrize("build", ("i386-O2", "arm32-O2", "thumb-O2"))
def test_bin17_stripped_twin_carries_the_same_facts(build):
    """The stripped twin reads the same summaries as the unstripped build."""
    if build.startswith("i386"):
        function, position, constant = "stack_args_overwritten", 0, None
    elif build.startswith("arm32"):
        # The zig build names no library: pair_copy's own write to its
        # stack argument is the fact that survives.
        function, position, constant = "pair_copy", 4, 1
    else:
        function, position, constant = "arm_cond_call", 0, 16
    summary, status = _bin17_summary_of(build, function, stripped=True)
    assert status == "summarised", status
    write = summary.writes.get(position)
    assert write is not None, summary.writes
    if constant is not None:
        assert write.constant == constant, write
    summary, _status = _bin17_summary_of(build, "maybe_free", stripped=True)
    assert summary is not None
    assert summary.frees | summary.may_frees


# -- the bin24 RISC-V 64 traps ------------------------------------------------
#
# The bin24 fixture pins, per trap, one fact the RISC-V reading gets
# wrong easily. The tests read the probes off the build's own
# disassembly through the engine's decoder and assert the values the C
# source and that disassembly carry: the compressed prologue saves ra
# and s0 below the entry stack pointer and the frame pointer s0 reads
# the entry offset, the ninth argument of a call sits in the outgoing
# slot at the stack pointer, the free keeps its every-path fact under
# the branch's own zero comparison, and the accessor returns the data
# object the auipc pair built.

BIN24 = "binary__bin24_arch_riscv64"


def _bin24_symbol(parsed, name):
    """The address of one bin24 symbol, or its address and size."""
    found = {(s.value, s.size) for s in parsed.symbols if s.name == name and s.value and s.size > 0}
    assert len(found) == 1, name
    return found.pop()


def _bin24_parsed(build: str, stripped: bool = False):
    target, opt, _triple = BUILDS[build]
    base = "stripped" if stripped else "bin"
    path = f"{FIXTURE_DIR}/{base}/{target}/{opt}/{BIN24}.so"
    parsed = lief.parse(path)
    assert parsed is not None, path
    return parsed, path


def _bin24_summary_of(build: str, function: str, stripped: bool = False):
    """The summary of one bin24 function, or None with its reason."""
    from blint.lib.memsafe.summaries import analyze_binary

    target, opt, _triple = BUILDS[build]
    parsed, path = _bin24_parsed(build, stripped)
    meta = parse(path, True)
    names = call_names_for_binary(meta, parsed)
    debug = None if stripped else read_debug_info(path, lief_obj=parsed)
    out = analyze_binary(
        parsed, arch_target=BUILDS[build][2], call_names=names, debug_info=debug, cfi=read_call_frame_info(parsed)
    )
    address, _size = _bin24_symbol(parsed, function)
    return out.summaries.get(address), out.summary_status.get(address)


def _bin24_target_address(build: str):
    return _bin24_symbol(_bin24_parsed(build)[0], "g_rv_target")[0]


@pytest.mark.parametrize("build", ("riscv64-O0", "riscv64-O2"))
def test_bin24_frame_user_recovers_the_compressed_prologue(build):
    """The prologue's compressed stores save ra and s0, and s0 reads the entry offset.

    The zig prologue is ``addi sp, sp, -0x40; sd ra, 0x38(sp); sd
    s0, 0x30(sp); addi s0, sp, 0x40``, 2-byte encodings printed in
    their base forms. The O2 build saves s1 as well, which the call
    keeps standing. The sink call reads the buffer at s0-0x38, the
    frame offset the disassembly shows.
    """
    result = analysis(BIN24, build, "rv_frame_user")
    assert result.converged, result.reason
    frame = result.frame
    assert frame is not None
    assert frame.ra_slot == -8
    assert frame.fp is not None and frame.fp[0] == "x8" and frame.fp[1] == 0
    # The O2 prologue saves s1 as well, at the slot below s0's.
    assert frame.saved_bottom == (-24 if build.endswith("O2") else -16)
    families = {slot.family for slot in frame.saved_slots}
    assert families == {"x1", "x8"} if build.endswith("O0") else families == {"x1", "x8", "x9"}
    assert frame.cfa_source == "eh_frame" and frame.cfa_agrees is True
    observation = sink_observation(result, "rv_sink")
    assert observation is not None
    destination = observation.arguments.get(0)
    assert isinstance(destination, Pointer) and destination.region.kind is RegionKind.FRAME
    assert destination.offset.signed_constant() == -56


@pytest.mark.parametrize("build", ("riscv64-O0", "riscv64-O2"))
def test_bin24_stack_call_reads_the_ninth_argument(build):
    """The ninth argument of the rv_nine call is the slot at the stack pointer.

    rv_stack_call fills a0-a7 with its first parameter and stores its
    second into the outgoing slot at sp+0, which the disassembly
    shows as ``mv a1, sp; sd a0, 0(a1)``. Positions 0 to 7 read that
    first parameter and position 8 the second, the slot the callee
    reads at its own entry.
    """
    result = analysis(BIN24, build, "rv_stack_call")
    assert result.converged, result.reason
    observation = sink_observation(result, "rv_nine")
    assert observation is not None
    # The -O0 caller fills every register argument with mv from a0;
    # the -O2 caller sets only the three the callee reads and leaves
    # a3-a7 holding what it received, which is what the engine reads.
    filled = 8 if build.endswith("O0") else 3
    for position in range(filled):
        pointer = observation.arguments.get(position)
        assert isinstance(pointer, Pointer) and pointer.region.kind is RegionKind.PARAM
        assert pointer.region.key == 0, (position, pointer)
    ninth = observation.arguments.get(8)
    assert isinstance(ninth, Pointer) and ninth.region.kind is RegionKind.PARAM
    assert ninth.region.key == 1


@pytest.mark.parametrize("build", ("riscv64-O0", "riscv64-O2"))
def test_bin24_maybe_free_keeps_its_must_free(build):
    """The free keeps its every-path fact under the branch's own zero compare.

    ``beqz a0`` compares the register in the instruction itself: the
    taken edge proves the object absent, so the free on the other
    edge is a must-free for the parameter.
    """
    summary, status = _bin24_summary_of(build, "rv_maybe_free")
    assert status == "summarised", status
    assert summary.frees == frozenset({0})
    assert not summary.may_frees


@pytest.mark.parametrize("build", ("riscv64-O0", "riscv64-O2"))
def test_bin24_data_addr_returns_the_built_object(build):
    """The accessor returns the data object the auipc pair built, at its address.

    ``auipc a0, hi; addi a0, a0, lo`` computes the address of
    g_rv_target, which the symbol table and the disassembly agree on;
    the returned pointer names that object exactly.
    """
    from blint.lib.memsafe.replay import state_before

    result = analysis(BIN24, build, "rv_data_addr")
    assert result.converged, result.reason
    parsed, _path = _bin24_parsed(build)
    target = _bin24_target_address(build)
    instructions = decode_binary_function(
        parsed, address=result.analysis_address if hasattr(result, "analysis_address") else next(iter(result.return_states)),
        size=64, arch_target=BUILDS[build][2],
    )
    ret = next(ins for ins in instructions if ins.mnemonic == "ret")
    state = state_before(result.fixed_point, ret.address)
    pointer = state.registers.get("x10")
    assert isinstance(pointer, Pointer) and pointer.region.kind is RegionKind.DATA
    assert pointer.region.key == target
    assert pointer.offset.as_constant() == 0


@pytest.mark.parametrize("build", ("riscv64-O0", "riscv64-O2"))
def test_bin24_ret_ends_the_path_with_the_return_value(build):
    """ret ends the path, and the return register holds the parameter plus one."""
    result = analysis(BIN24, build, "rv_ret")
    assert result.converged, result.reason
    assert result.return_states
    for state in result.return_states.values():
        value = state.registers.get("x10")
        assert isinstance(value, Pointer) and value.region.kind is RegionKind.PARAM
        assert value.region.key == 0 and value.offset.signed_constant() == 1


@pytest.mark.parametrize("build", ("riscv64-O0", "riscv64-O2"))
def test_bin24_callee_saved_survive_and_ra_does_not(build):
    """A call leaves s0 standing and ra gone, at the fixture's own calls.

    The lp64d callee-saved set keeps x8 (s0) over the sink call; ra
    (x1) is caller-saved and reads unknown after it, which is what the
    prologue's save and the epilogue's reload are for.
    """
    from blint.lib.memsafe.replay import state_after

    result = analysis(BIN24, build, "rv_frame_user")
    assert result.converged, result.reason
    parsed, _path = _bin24_parsed(build)
    address, size = _bin24_symbol(parsed, "rv_frame_user")
    instructions = decode_binary_function(
        parsed, address=address, size=size, arch_target=BUILDS[build][2]
    )
    sink = next(ins for ins in instructions if ins.mnemonic == "jalr" and ins.kind is not None)
    after = state_after(result.fixed_point, sink.address)
    assert isinstance(after.registers.get("x8"), Pointer)
    ra = after.registers.get("x1")
    assert ra is None or ra.is_unknown


@pytest.mark.parametrize("build", ("riscv64-O0", "riscv64-O2"))
def test_bin24_stripped_twin_carries_the_same_summaries(build):
    """The stripped twin reads the same summaries as the unstripped build."""
    for function in ("rv_maybe_free", "rv_frame_user", "rv_nine"):
        summary, status = _bin24_summary_of(build, function, stripped=True)
        assert status == "summarised", (function, status)
        unstripped, _status = _bin24_summary_of(build, function)
        assert unstripped is not None
        assert summary.frees == unstripped.frees
        assert summary.may_frees == unstripped.may_frees
        assert summary.writes.keys() == unstripped.writes.keys()
