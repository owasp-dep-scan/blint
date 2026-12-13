"""The engine's states at the labelled sink calls in the memory-safety fixtures.

Each row below was read off the fixture's C source and the build's
disassembly by hand: the destination region and offset, and the
length value set, at every labelled ``memcpy``, ``snprintf``,
``read``, ``fgets`` and ``strncat`` call the truth files still find
at their label address, in the four Linux builds. Frame offsets are
relative to the entry stack pointer, which is one slot below where
``push rbp`` puts the frame pointer on x86-64 and the base the
``sub sp`` prologue subtracts from on AArch64.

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


# One entry per label and build. The four builds carry the same 34
# five-sink labels; the truth files mark a label absent where the
# compiler inlined the call away, and those builds appear here as an
# Absent row so the absence itself stays checked.
ROWS = (
    # bin01_libc_call_sizes: constant sizes against sizeof.
    ("binary__bin01_libc_call_sizes", 24, "memcpy", "bad_memcpy_large_const", {
        "x86_64-O0": Present(frame(-40), const(256)),
        "x86_64-O2": Present(frame(-40), const(256)),
        "aarch64-O0": Present(frame(-40), const(256)),
        "aarch64-O2": Absent(("consume",)),
    }),
    ("binary__bin01_libc_call_sizes", 31, "memcpy", "bad_memcpy_small_const", {
        "x86_64-O0": Present(frame(-40), const(48)),
        "x86_64-O2": Absent(("consume",)),
        "aarch64-O0": Present(frame(-40), const(48)),
        "aarch64-O2": Absent(("consume",)),
    }),
    ("binary__bin01_libc_call_sizes", 38, "memcpy", "good_memcpy_exact", {
        "x86_64-O0": Absent(("consume",)),
        "x86_64-O2": Absent(("consume",)),
        "aarch64-O0": Absent(("consume",)),
        # The memcpy became two vector moves and consume a tail jump.
        "aarch64-O2": Absent(("consume",)),
    }),
    ("binary__bin01_libc_call_sizes", 73, "snprintf", "good_snprintf_sizeof", {
        "x86_64-O0": Present(frame(-40), const(16)),
        "x86_64-O2": Present(frame(-40), const(16)),
        "aarch64-O0": Present(frame(-44), const(16)),
        "aarch64-O2": Present(frame(-32), const(16)),
    }),
    ("binary__bin01_libc_call_sizes", 80, "snprintf", "bad_snprintf_size_too_big", {
        "x86_64-O0": Present(frame(-40), const(64)),
        "x86_64-O2": Present(frame(-40), const(64)),
        "aarch64-O0": Present(frame(-40), const(64)),
        "aarch64-O2": Present(frame(-32), const(64)),
    }),
    ("binary__bin01_libc_call_sizes", 87, "read", "bad_read_count_too_big", {
        "x86_64-O0": Present(frame(-88), const(128)),
        "x86_64-O2": Present(frame(-72), const(128)),
        "aarch64-O0": Present(frame(-84), const(128)),
        "aarch64-O2": Present(frame(-80), const(128)),
    }),
    ("binary__bin01_libc_call_sizes", 95, "read", "good_read_sizeof", {
        "x86_64-O0": Present(frame(-88), const(64)),
        "x86_64-O2": Present(frame(-72), const(64)),
        "aarch64-O0": Present(frame(-84), const(64)),
        "aarch64-O2": Present(frame(-80), const(64)),
    }),
    ("binary__bin01_libc_call_sizes", 103, "fgets", "bad_fgets_size_too_big", {
        "x86_64-O0": Present(frame(-56), const(64)),
        "x86_64-O2": Present(frame(-40), const(64)),
        "aarch64-O0": Present(frame(-56), const(64)),
        "aarch64-O2": Present(frame(-48), const(64)),
    }),
    ("binary__bin01_libc_call_sizes", 110, "fgets", "good_fgets_sizeof", {
        "x86_64-O0": Present(frame(-56), const(32)),
        "x86_64-O2": Present(frame(-40), const(32)),
        "aarch64-O0": Present(frame(-56), const(32)),
        "aarch64-O2": Present(frame(-48), const(32)),
    }),
    ("binary__bin01_libc_call_sizes", 133, "strncat", "bad_strncat_whole_size", {
        "x86_64-O0": Present(frame(-56), const(32)),
        "x86_64-O2": Present(frame(-56), const(32)),
        "aarch64-O0": Present(frame(-64), const(32)),
        "aarch64-O2": Present(frame(-48), const(32)),
    }),
    ("binary__bin01_libc_call_sizes", 140, "strncat", "good_strncat_remaining", {
        # strlen(buf) escapes buf, and the copies of &buf and in that
        # the build keeps at rbp-0x40 and rbp-0x38 sit below buf with no
        # spill slot between. The frame names buf at entry -56 but no
        # second source verifies its extent, so nothing places its low
        # end above those copies: the escape reaches them, and the
        # reload of &buf after the call is unknown.
        "x86_64-O0": Present(unknown_dest(), unknown()),
        "x86_64-O2": Present(frame(-56), unknown()),
        # The same at sp+8 and sp, below buf at sp+0x10.
        "aarch64-O0": Present(unknown_dest(), unknown()),
        "aarch64-O2": Present(frame(-64), unknown()),
    }),
    # bin02_format_strings: the size is a parameter.
    ("binary__bin02_format_strings", 29, "snprintf", "bad_snprintf_param", {
        "x86_64-O0": Present(param(0, 0), param_value(1)),
        # Tail jumps: the arguments are the parameters, untouched.
        "x86_64-O2": Present(param(0, 0), param_value(1)),
        "aarch64-O0": Present(param(0, 0), param_value(1)),
        "aarch64-O2": Present(param(0, 0), param_value(1)),
    }),
    # bin03_integer_sizes: the length is computed from a parameter.
    ("binary__bin03_integer_sizes", 63, "memcpy", "bad_truncated_length", {
        "x86_64-O0": Present(heap("malloc"), param_value(1)),
        # Tail jumps after malloc(n & 0xffff): the length is the whole n.
        "x86_64-O2": Present(heap("malloc"), param_value(1)),
        "aarch64-O0": Present(heap("malloc"), param_value(1)),
        "aarch64-O2": Present(heap("malloc"), param_value(1)),
    }),
    ("binary__bin03_integer_sizes", 75, "memcpy", "good_truncated_rejected", {
        "x86_64-O0": Present(heap("malloc"), unknown()),
        # cmp rsi, 0xffff; ja rejects, so the tail jump sees [0, 65535].
        "x86_64-O2": Present(heap("malloc"), unsigned(0, 65535)),
        # ldrh w8, [sp, #0x16]; mov w2, w8: the 32-bit copy of the
        # truncated n, which no longer passes for the whole n.
        "aarch64-O0": Present(heap("malloc"), unsigned(0, 4294967295)),
        # lsr x8, x1, #16; cbnz x8 tests a copy, so x1 keeps no bound.
        "aarch64-O2": Present(heap("malloc"), param_value(1)),
    }),
    ("binary__bin03_integer_sizes", 83, "memcpy", "bad_signed_length_check", {
        "x86_64-O0": Present(param(0, 0), signed(-2147483648, 64)),
        # cmp edx, 0x40; jle; movsxd rdx, edx; jmp memcpy.
        "x86_64-O2": Present(param(0, 0), signed(-2147483648, 64)),
        # ldrsw x2, [sp, #0xc]: the sign-extended int, the check ran on a copy in w8.
        "aarch64-O0": Present(param(0, 0), signed(-2147483648, 2147483647)),
        # cmp w2, #0x40; b.le; sxtw x2, w2; b memcpy.
        "aarch64-O2": Present(param(0, 0), signed(-2147483648, 64)),
    }),
    ("binary__bin03_integer_sizes", 90, "memcpy", "good_signed_length_check", {
        "x86_64-O0": Present(param(0, 0), signed(0, 64)),
        # cmp edx, 0x40; jbe; mov edx, edx; jmp memcpy.
        "x86_64-O2": Present(param(0, 0), unsigned(0, 64)),
        # ldrsw x2, [sp, #0xc]: the sign-extended int, the checks ran on copies in w8.
        "aarch64-O0": Present(param(0, 0), signed(-2147483648, 2147483647)),
        # cmp w2, #0x40; b.ls; mov w2, w2; b memcpy.
        "aarch64-O2": Present(param(0, 0), unsigned(0, 64)),
    }),
    # bin06_wrappers_alloca: a thin wrapper, everything is a parameter.
    ("binary__bin06_wrappers_alloca", 12, "memcpy", "copy_bytes", {
        "x86_64-O0": Present(param(0, 0), param_value(2)),
        "x86_64-O2": Present(param(0, 0), param_value(2)),
        "aarch64-O0": Present(param(0, 0), param_value(2)),
        "aarch64-O2": Present(param(0, 0), param_value(2)),
    }),
    # bin07_compiler_idioms: the negative control keeps its own test below.
    ("binary__bin07_compiler_idioms", 29, "memcpy", "good_inlined_copy", {
        "x86_64-O0": Present(frame(-64), const(48)),
        # The copy became vector moves; checksum is a tail jump.
        "x86_64-O2": Absent(("checksum",)),
        "aarch64-O0": Present(frame(-72), const(48)),
        "aarch64-O2": Absent(("checksum",)),
    }),
    # bin09_sizes_and_termination: heap objects and overlapping ranges.
    ("binary__bin09_sizes_and_termination", 35, "memcpy", "bad_sizeof_pointer_copy", {
        "x86_64-O0": Absent(("malloc", "memset", "use_packet", "free")),
        "x86_64-O2": Absent(("calloc", "use_packet", "free")),
        "aarch64-O0": Absent(("malloc", "memset", "use_packet", "free")),
        "aarch64-O2": Absent(("calloc", "use_packet", "free")),
    }),
    ("binary__bin09_sizes_and_termination", 45, "memcpy", "good_sizeof_object_copy", {
        "x86_64-O0": Present(heap("malloc"), const(64)),
        "x86_64-O2": Absent(("malloc", "use_packet", "free")),
        "aarch64-O0": Present(heap("malloc"), const(64)),
        "aarch64-O2": Absent(("malloc", "use_packet", "free")),
    }),
    ("binary__bin09_sizes_and_termination", 111, "memcpy", "good_strlen_plus_one", {
        "x86_64-O0": Present(heap("malloc"), unknown()),
        "x86_64-O2": Present(heap("malloc"), unknown()),
        "aarch64-O0": Present(heap("malloc"), unknown()),
        "aarch64-O2": Present(heap("malloc"), unknown()),
    }),
    ("binary__bin09_sizes_and_termination", 119, "memcpy", "bad_overlapping_memcpy", {
        "x86_64-O0": Present(param(0, 1), unsigned(7, 18446744073709551614)),
        # mov rdx, rsi happens before cmp rsi, 8, so rdx keeps no bound.
        "x86_64-O2": Present(param(0, 1), param_value(1, -1)),
        "aarch64-O0": Present(param(0, 1), param_value(1, -1)),
        "aarch64-O2": Present(param(0, 1), unsigned(7, 18446744073709551614)),
    }),
    # bin10_returns_and_lifetimes: lengths and offsets from call results.
    ("binary__bin10_returns_and_lifetimes", 28, "memcpy", "bad_read_result_as_length", {
        "x86_64-O0": Present(param(1, 0), unknown()),
        "x86_64-O2": Present(param(1, 0), unknown()),
        "aarch64-O0": Present(param(1, 0), unknown()),
        "aarch64-O2": Present(param(1, 0), unknown()),
    }),
    ("binary__bin10_returns_and_lifetimes", 37, "memcpy", "good_read_result_checked", {
        "x86_64-O0": Present(param(1, 0), signed(1, 9223372036854775807)),
        "x86_64-O2": Present(param(1, 0), unknown()),
        "aarch64-O0": Present(param(1, 0), unknown()),
        "aarch64-O2": Present(param(1, 0), signed(1, 9223372036854775807)),
    }),
    ("binary__bin10_returns_and_lifetimes", 43, "snprintf", "bad_snprintf_result_as_offset", {
        "x86_64-O0": Present(param(0), param_value(1)),
        "x86_64-O2": Present(param(0), param_value(1)),
        "aarch64-O0": Present(param(0), param_value(1)),
        "aarch64-O2": Present(param(0), param_value(1)),
    }),
    ("binary__bin10_returns_and_lifetimes", 53, "snprintf", "good_snprintf_result_clamped", {
        "x86_64-O0": Present(param(0), param_value(1)),
        "x86_64-O2": Present(param(0), param_value(1)),
        "aarch64-O0": Present(param(0), param_value(1)),
        "aarch64-O2": Present(param(0), param_value(1)),
    }),
    ("binary__bin10_returns_and_lifetimes", 122, "memcpy", "good_buffer_outside_loop", {
        "x86_64-O0": Present(frame(-280), unsigned(0, 255)),
        "x86_64-O2": Present(frame(-312), unknown()),
        "aarch64-O0": Present(frame(-304), unknown()),
        "aarch64-O2": Present(frame(-336), unknown()),
    }),
    # bin11_descriptors_and_pointers: read's destination is argument 1.
    ("binary__bin11_descriptors_and_pointers", 21, "read", "bad_read_after_close", {
        "x86_64-O0": Present(param(1, 0), param_value(2)),
        "x86_64-O2": Present(param(1, 0), param_value(2)),
        "aarch64-O0": Present(param(1, 0), param_value(2)),
        "aarch64-O2": Present(param(1, 0), param_value(2)),
    }),
    ("binary__bin11_descriptors_and_pointers", 26, "read", "good_read_then_close", {
        "x86_64-O0": Present(param(1, 0), param_value(2)),
        "x86_64-O2": Present(param(1, 0), param_value(2)),
        "aarch64-O0": Present(param(1, 0), param_value(2)),
        "aarch64-O2": Present(param(1, 0), param_value(2)),
    }),
    # bin12_contracts_and_input: an append at strlen(buf).
    ("binary__bin12_contracts_and_input", 125, "snprintf", "good_sprintf_append", {
        "x86_64-O0": Present(param(0), param_value(1)),
        "x86_64-O2": Present(param(0), param_value(1)),
        "aarch64-O0": Present(param(0), param_value(1)),
        "aarch64-O2": Present(param(0), param_value(1)),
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
        "x86_64-O0": Present(heap("malloc"), unknown()),
        "aarch64-O0": Present(heap("malloc"), unknown()),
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
    pointer = observation.arguments.get(position)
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
    cell = state.registers.get(family)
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
        arch = BUILDS[build][2].split("-")[0]
        dest_position = DEST_POSITION.get(sink, 0)
        length_position = LENGTH_POSITION.get(sink, 2)
        assert_dest(observation, dest_position, expectation.dest, result, sink)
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


MODELLED_BUILDS = sorted(build for build in BUILDS if build.split("-")[0] in ("x86_64", "aarch64"))
UNMODELLED_BUILDS = sorted(set(BUILDS) - set(MODELLED_BUILDS))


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


@pytest.mark.parametrize("build", UNMODELLED_BUILDS)
def test_bin07_unmodelled_builds_are_not_assessed(build):
    """The arm32 and i386 builds are reported as not assessed, with the reason.

    The transfer functions for their call conventions are not modelled
    yet, so the engine must decline every bin07 function rather than
    borrow another architecture's model. Their frame layouts are
    asserted in the frame tests instead.
    """
    for function in BIN07_FUNCTIONS:
        result = analysis("binary__bin07_compiler_idioms", build, function)
        assert not result.converged, f"{function} {build}"
        assert result.reason == "unknown architecture", f"{function} {build}: {result.reason}"
        assert not result.observations, f"{function} {build}"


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
