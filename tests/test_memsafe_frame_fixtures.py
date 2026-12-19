"""The recovered frame objects of every labelled buffer, per build.

For each stack or global buffer a label in ``src/binary`` names, the
table below records what the layout recovery gives on the zig x86-64,
AArch64, ARM32 and i386 builds at ``-O0`` and ``-O2``: the object's
offset, its extent with the source that certified it, or the
saved-register distance as the fallback bound. A buffer whose DIE the
optimiser kept without a location, and whose frame holds no object to
attribute, reads ``no-location`` and the test asserts exactly that.
Every value was read off the source line named in the entry and
checked against the build's disassembly: the buffer offsets against
the ``lea``, ``add sp`` or ``mov sp`` that take them, the extents
against the ``sizeof`` the source states, and the saved-register
distances against the pushes the prologue makes. An extent stands
only where the code's accesses split the frame at exactly the local
the debug information places there; a buffer the code also addresses
inside (the terminator store to ``buf[31]``, the word stores of an
inlined copy) keeps its saved-register bound and gets no extent.

The never-smaller test runs the recovery over every function of the
eight builds and of the frame fixtures, and fails if any object the
recovery starts inside a local the debug information places is
bounded short of that local's end.

The cases need the disassembler and carry ``needs_disassembler``.
"""

from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

import lief

from blint.lib.abi import extract_evidence, resolve_convention
from blint.lib.debuginfo.reader import read_debug_info
from blint.lib.memsafe.cfa import read_call_frame_info
from blint.lib.memsafe.engine import format_of
from blint.lib.memsafe.frames import (
    SOURCE_ACCESS_DEBUGINFO,
    SOURCE_SAVED_REGISTER,
    data_object_extent,
    recover_frame_layout,
)
from blint.lib.memsafe.isa.structured import decode_binary_function
from tests.memsafe_frame_truth import DwarfFile, frame_locals, short_bounds

FIXTURE_DIR = "tests/data/memory-safety/bin/zig"

BUILDS = {
    "x86_64-O0": ("linux-x86_64-gnu/plain-O0", "x86_64-linux-gnu", "x86_64"),
    "x86_64-O2": ("linux-x86_64-gnu/plain-O2", "x86_64-linux-gnu", "x86_64"),
    "aarch64-O0": ("linux-aarch64-gnu/plain-O0", "aarch64-linux-gnu", "aarch64"),
    "aarch64-O2": ("linux-aarch64-gnu/plain-O2", "aarch64-linux-gnu", "aarch64"),
    "arm32-O0": ("linux-armhf-gnu/plain-O0", "arm-linux-gnueabihf", "arm32"),
    "arm32-O2": ("linux-armhf-gnu/plain-O2", "arm-linux-gnueabihf", "arm32"),
    "i386-O0": ("linux-i386-gnu/plain-O0", "i386-linux-gnu", "i386"),
    "i386-O2": ("linux-i386-gnu/plain-O2", "i386-linux-gnu", "i386"),
}
FRAME_BUFFERS = [
    ("binary__bin01_libc_call_sizes", "bad_fgets_size_too_big", "line", 32, 102,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-40, 32, 32, "accesses+debuginfo"), "aarch64-O0": (-56, 32, 40, "accesses+debuginfo"), "aarch64-O2": (-48, 32, 32, "accesses+debuginfo"), "arm32-O0": (-44, 32, 36, "accesses+debuginfo"), "arm32-O2": (-40, 32, 32, "accesses+debuginfo"), "i386-O0": (-40, 32, 32, "accesses+debuginfo"), "i386-O2": (-44, 32, 32, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "bad_gets", "line", 80, 160,
     {"x86_64-O0": (-88, 80, 80, "accesses+debuginfo"), "x86_64-O2": (-88, 80, 80, "accesses+debuginfo"), "aarch64-O0": (-96, 80, 80, "accesses+debuginfo"), "aarch64-O2": (-96, 80, 80, "accesses+debuginfo"), "arm32-O0": (-88, 80, 80, "accesses+debuginfo"), "arm32-O2": (-88, 80, 80, "accesses+debuginfo"), "i386-O0": (-88, 80, 80, "accesses+debuginfo"), "i386-O2": (-92, 80, 80, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "bad_memcpy_large_const", "buf", 16, 23,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-40, None, 24, "saved-register"), "aarch64-O0": (-40, 16, 24, "accesses+debuginfo"), "aarch64-O2": (-32, 16, 16, "accesses+debuginfo"), "arm32-O0": (-28, 16, 20, "accesses+debuginfo"), "arm32-O2": (-32, 16, 16, "accesses+debuginfo"), "i386-O0": (-24, 16, 16, "accesses+debuginfo"), "i386-O2": (-28, 16, 16, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "bad_memcpy_small_const", "buf", 16, 30,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-24, 16, 16, "accesses+debuginfo"), "aarch64-O0": (-40, 16, 24, "accesses+debuginfo"), "aarch64-O2": (-32, 16, 16, "accesses+debuginfo"), "arm32-O0": (-28, 16, 20, "accesses+debuginfo"), "arm32-O2": (-24, 16, 16, "accesses+debuginfo"), "i386-O0": (-24, 16, 16, "accesses+debuginfo"), "i386-O2": (-24, None, 16, "saved-register"),}),
    ("binary__bin01_libc_call_sizes", "bad_read_count_too_big", "buf", 64, 86,
     {"x86_64-O0": (-88, None, 80, "saved-register"), "x86_64-O2": (-72, 64, 64, "accesses+debuginfo"), "aarch64-O0": (-84, 64, 68, "accesses+debuginfo"), "aarch64-O2": (-80, 64, 64, "accesses+debuginfo"), "arm32-O0": (-76, 64, 68, "accesses+debuginfo"), "arm32-O2": (-72, 64, 64, "accesses+debuginfo"), "i386-O0": (-72, 64, 64, "accesses+debuginfo"), "i386-O2": (-76, 64, 64, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "bad_scanf_unbounded", "word", 32, 146,
     {"x86_64-O0": (-40, 32, 32, "accesses+debuginfo"), "x86_64-O2": (-40, 32, 32, "accesses+debuginfo"), "aarch64-O0": (-48, 32, 32, "accesses+debuginfo"), "aarch64-O2": (-48, 32, 32, "accesses+debuginfo"), "arm32-O0": (-40, 32, 32, "accesses+debuginfo"), "arm32-O2": (-40, 32, 32, "accesses+debuginfo"), "i386-O0": (-40, 32, 32, "accesses+debuginfo"), "i386-O2": (-44, 32, 32, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "bad_snprintf_size_too_big", "buf", 16, 79,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-40, None, 24, "saved-register"), "aarch64-O0": (-40, 16, 24, "accesses+debuginfo"), "aarch64-O2": (-32, 16, 16, "accesses+debuginfo"), "arm32-O0": (-28, 16, 20, "accesses+debuginfo"), "arm32-O2": (-32, 16, 16, "accesses+debuginfo"), "i386-O0": (-24, 16, 16, "accesses+debuginfo"), "i386-O2": (-28, 16, 16, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "bad_strncat_whole_size", "buf", 32, 132,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-56, None, 40, "saved-register"), "aarch64-O0": (-64, None, 48, "saved-register"), "aarch64-O2": (-48, 32, 32, "accesses+debuginfo"), "arm32-O0": (-44, 32, 36, "accesses+debuginfo"), "arm32-O2": (-40, 32, 32, "accesses+debuginfo"), "i386-O0": (-40, 32, 32, "accesses+debuginfo"), "i386-O2": (-44, None, 32, "saved-register"),}),
    ("binary__bin01_libc_call_sizes", "bad_strncpy_source_length", "buf", 32, 116,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-56, None, 32, "saved-register"), "aarch64-O0": (-56, None, 40, "saved-register"), "aarch64-O2": (-64, None, 32, "saved-register"), "arm32-O0": (-44, None, 36, "saved-register"), "arm32-O2": (-48, None, 32, "saved-register"), "i386-O0": (-40, None, 32, "saved-register"), "i386-O2": (-44, None, 32, "saved-register"),}),
    ("binary__bin01_libc_call_sizes", "good_fgets_sizeof", "line", 32, 109,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-40, 32, 32, "accesses+debuginfo"), "aarch64-O0": (-56, 32, 40, "accesses+debuginfo"), "aarch64-O2": (-48, 32, 32, "accesses+debuginfo"), "arm32-O0": (-44, 32, 36, "accesses+debuginfo"), "arm32-O2": (-40, 32, 32, "accesses+debuginfo"), "i386-O0": (-40, 32, 32, "accesses+debuginfo"), "i386-O2": (-44, 32, 32, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "good_memcpy_exact", "buf", 16, 37,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-24, 16, 16, "accesses+debuginfo"), "aarch64-O0": (-48, None, 32, "saved-register"), "aarch64-O2": "no-location", "arm32-O0": (-28, None, 20, "saved-register"), "arm32-O2": "no-location", "i386-O0": (-24, None, 16, "saved-register"), "i386-O2": "no-location",}),
    ("binary__bin01_libc_call_sizes", "good_read_sizeof", "buf", 64, 94,
     {"x86_64-O0": (-88, None, 80, "saved-register"), "x86_64-O2": (-72, 64, 64, "accesses+debuginfo"), "aarch64-O0": (-84, 64, 68, "accesses+debuginfo"), "aarch64-O2": (-80, 64, 64, "accesses+debuginfo"), "arm32-O0": (-76, 64, 68, "accesses+debuginfo"), "arm32-O2": (-72, 64, 64, "accesses+debuginfo"), "i386-O0": (-72, 64, 64, "accesses+debuginfo"), "i386-O2": (-76, 64, 64, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "good_scanf_width", "word", 32, 153,
     {"x86_64-O0": (-40, 32, 32, "accesses+debuginfo"), "x86_64-O2": (-40, 32, 32, "accesses+debuginfo"), "aarch64-O0": (-48, 32, 32, "accesses+debuginfo"), "aarch64-O2": (-48, 32, 32, "accesses+debuginfo"), "arm32-O0": (-40, 32, 32, "accesses+debuginfo"), "arm32-O2": (-40, 32, 32, "accesses+debuginfo"), "i386-O0": (-40, 32, 32, "accesses+debuginfo"), "i386-O2": (-44, 32, 32, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "good_snprintf_sizeof", "buf", 16, 72,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-40, None, 24, "saved-register"), "aarch64-O0": (-44, 16, 28, "accesses+debuginfo"), "aarch64-O2": (-32, 16, 16, "accesses+debuginfo"), "arm32-O0": (-32, 16, 24, "accesses+debuginfo"), "arm32-O2": (-32, 16, 16, "accesses+debuginfo"), "i386-O0": (-28, 16, 16, "accesses+debuginfo"), "i386-O2": (-28, 16, 16, "accesses+debuginfo"),}),
    ("binary__bin01_libc_call_sizes", "good_strncat_remaining", "buf", 32, 139,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-56, None, 32, "saved-register"), "aarch64-O0": (-64, None, 48, "saved-register"), "aarch64-O2": (-64, 32, 32, "accesses+debuginfo"), "arm32-O0": (-44, 32, 36, "accesses+debuginfo"), "arm32-O2": (-48, 32, 32, "accesses+debuginfo"), "i386-O0": (-44, 32, 32, "accesses+debuginfo"), "i386-O2": (-48, None, 32, "saved-register"),}),
    ("binary__bin01_libc_call_sizes", "good_strncpy_dest_size", "buf", 32, 124,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-56, None, 40, "saved-register"), "aarch64-O0": (-56, None, 40, "saved-register"), "aarch64-O2": (-48, None, 32, "saved-register"), "arm32-O0": (-44, None, 36, "saved-register"), "arm32-O2": (-40, None, 32, "saved-register"), "i386-O0": (-40, None, 32, "saved-register"), "i386-O2": (-44, None, 32, "saved-register"),}),
    ("binary__bin04_heap_state", "bad_free_stack_buffer", "buf", 32, 111,
     {"x86_64-O0": (-40, 32, 32, "accesses+debuginfo"), "x86_64-O2": (-40, 32, 32, "accesses+debuginfo"), "aarch64-O0": (-48, 32, 32, "accesses+debuginfo"), "aarch64-O2": (-48, 32, 32, "accesses+debuginfo"), "arm32-O0": (-40, 32, 32, "accesses+debuginfo"), "arm32-O2": (-40, 32, 32, "accesses+debuginfo"), "i386-O0": (-40, 32, 32, "accesses+debuginfo"), "i386-O2": (-40, 32, 32, "accesses+debuginfo"),}),
    ("binary__bin06_wrappers_alloca", "bad_helper_overflow", "buf", 16, 23,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-40, None, 24, "saved-register"), "aarch64-O0": (-40, 16, 24, "accesses+debuginfo"), "aarch64-O2": (-32, 16, 16, "accesses+debuginfo"), "arm32-O0": (-28, 16, 20, "accesses+debuginfo"), "arm32-O2": (-32, 16, 16, "accesses+debuginfo"), "i386-O0": (-24, 16, 16, "accesses+debuginfo"), "i386-O2": (-28, 16, 16, "accesses+debuginfo"),}),
    ("binary__bin06_wrappers_alloca", "good_helper_fits", "buf", 16, 30,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-40, None, 24, "saved-register"), "aarch64-O0": (-40, 16, 24, "accesses+debuginfo"), "aarch64-O2": (-32, 16, 16, "accesses+debuginfo"), "arm32-O0": (-28, 16, 20, "accesses+debuginfo"), "arm32-O2": (-32, 16, 16, "accesses+debuginfo"), "i386-O0": (-24, 16, 16, "accesses+debuginfo"), "i386-O2": (-28, 16, 16, "accesses+debuginfo"),}),
    ("binary__bin07_compiler_idioms", "good_bounded_loop_copy", "buf", 64, 84,
     {"x86_64-O0": (-88, 64, 80, "accesses+debuginfo"), "x86_64-O2": (-88, None, 72, "saved-register"), "aarch64-O0": (-96, 64, 80, "accesses+debuginfo"), "aarch64-O2": (-96, 64, 64, "accesses+debuginfo"), "arm32-O0": (-80, 64, 72, "accesses+debuginfo"), "arm32-O2": (-80, 64, 64, "accesses+debuginfo"), "i386-O0": (-72, 64, 64, "accesses+debuginfo"), "i386-O2": (-76, 64, 64, "accesses+debuginfo"),}),
    ("binary__bin09_sizes_and_termination", "bad_strncpy_no_terminator", "name", 32, 64,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-56, None, 40, "saved-register"), "aarch64-O0": (-56, 32, 40, "accesses+debuginfo"), "aarch64-O2": (-48, 32, 32, "accesses+debuginfo"), "arm32-O0": (-44, 32, 36, "accesses+debuginfo"), "arm32-O2": (-40, 32, 32, "accesses+debuginfo"), "i386-O0": (-40, 32, 32, "accesses+debuginfo"), "i386-O2": (-44, 32, 32, "accesses+debuginfo"),}),
    ("binary__bin09_sizes_and_termination", "bad_read_no_terminator", "buf", 64, 79,
     {"x86_64-O0": (-88, None, 80, "saved-register"), "x86_64-O2": (-72, 64, 64, "accesses+debuginfo"), "aarch64-O0": (-92, 64, 76, "accesses+debuginfo"), "aarch64-O2": (-80, 64, 64, "accesses+debuginfo"), "arm32-O0": (-80, 64, 72, "accesses+debuginfo"), "arm32-O2": (-72, 64, 64, "accesses+debuginfo"), "i386-O0": (-76, 64, 68, "accesses+debuginfo"), "i386-O2": (-76, 64, 64, "accesses+debuginfo"),}),
    ("binary__bin09_sizes_and_termination", "good_read_terminated", "buf", 64, 88,
     {"x86_64-O0": (-88, None, 80, "saved-register"), "x86_64-O2": (-72, 64, 64, "accesses+debuginfo"), "aarch64-O0": (-92, 64, 76, "accesses+debuginfo"), "aarch64-O2": (-96, 64, 64, "accesses+debuginfo"), "arm32-O0": (-80, 64, 72, "accesses+debuginfo"), "arm32-O2": (-80, 64, 64, "accesses+debuginfo"), "i386-O0": (-76, 64, 68, "accesses+debuginfo"), "i386-O2": (-76, 64, 64, "accesses+debuginfo"),}),
    ("binary__bin09_sizes_and_termination", "good_strncpy_terminated", "name", 32, 71,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-56, None, 40, "saved-register"), "aarch64-O0": (-56, None, 40, "saved-register"), "aarch64-O2": (-48, None, 32, "saved-register"), "arm32-O0": (-44, None, 36, "saved-register"), "arm32-O2": (-40, None, 32, "saved-register"), "i386-O0": (-40, None, 32, "saved-register"), "i386-O2": (-44, None, 32, "saved-register"),}),
    ("binary__bin10_returns_and_lifetimes", "bad_read_result_as_length", "buf", 64, 26,
     {"x86_64-O0": (-88, 64, 80, "accesses+debuginfo"), "x86_64-O2": (-88, 64, 64, "accesses+debuginfo"), "aarch64-O0": (-96, 64, 80, "accesses+debuginfo"), "aarch64-O2": (-96, 64, 64, "accesses+debuginfo"), "arm32-O0": (-80, 64, 72, "accesses+debuginfo"), "arm32-O2": (-80, 64, 64, "accesses+debuginfo"), "i386-O0": (-72, 64, 64, "accesses+debuginfo"), "i386-O2": (-80, 64, 64, "accesses+debuginfo"),}),
    ("binary__bin10_returns_and_lifetimes", "bad_return_stack_buffer", "buf", 32, 61,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-56, None, 40, "saved-register"), "aarch64-O0": (-56, None, 40, "saved-register"), "aarch64-O2": (-48, None, 32, "saved-register"), "arm32-O0": (-44, None, 36, "saved-register"), "arm32-O2": (-48, None, 32, "saved-register"), "i386-O0": (-40, None, 32, "saved-register"), "i386-O2": (-44, None, 32, "saved-register"),}),
    ("binary__bin10_returns_and_lifetimes", "bad_store_stack_address", "name", 32, 71,
     {"x86_64-O0": (-56, None, 48, "saved-register"), "x86_64-O2": (-40, 32, 32, "accesses+debuginfo"), "aarch64-O0": (-56, None, 40, "saved-register"), "aarch64-O2": (-32, None, 32, "saved-register"), "arm32-O0": (-44, None, 36, "saved-register"), "arm32-O2": (-40, None, 32, "saved-register"), "i386-O0": (-40, None, 32, "saved-register"), "i386-O2": (-36, 32, 32, "accesses+debuginfo"),}),
    ("binary__bin10_returns_and_lifetimes", "bad_uninitialised_read", "values", 16, 88,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-24, 16, 16, "accesses+debuginfo"), "aarch64-O0": (-36, None, 20, "saved-register"), "aarch64-O2": (-32, 16, 16, "accesses+debuginfo"), "arm32-O0": (-28, None, 20, "saved-register"), "arm32-O2": (-24, 16, 16, "accesses+debuginfo"), "i386-O0": (-24, None, 16, "saved-register"), "i386-O2": (-24, 16, 16, "accesses+debuginfo"),}),
    ("binary__bin10_returns_and_lifetimes", "good_buffer_outside_loop", "tmp", 256, 117,
     {"x86_64-O0": (-280, 256, 272, "accesses+debuginfo"), "x86_64-O2": (-312, None, 264, "saved-register"), "aarch64-O0": (-304, 256, 272, "accesses+debuginfo"), "aarch64-O2": (-336, 256, 256, "accesses+debuginfo"), "arm32-O0": (-280, 256, 264, "accesses+debuginfo"), "arm32-O2": (-296, None, 264, "saved-register"), "i386-O0": (-264, 256, 256, "accesses+debuginfo"), "i386-O2": (-280, 256, 264, "accesses+debuginfo"),}),
    ("binary__bin10_returns_and_lifetimes", "good_initialised_read", "values", 16, 97,
     {"x86_64-O0": (-40, None, 32, "saved-register"), "x86_64-O2": (-24, 16, 16, "accesses+debuginfo"), "aarch64-O0": (-40, None, 24, "saved-register"), "aarch64-O2": (-32, 16, 16, "accesses+debuginfo"), "arm32-O0": (-28, None, 20, "saved-register"), "arm32-O2": (-24, 16, 16, "accesses+debuginfo"), "i386-O0": (-24, None, 16, "saved-register"), "i386-O2": (-28, None, 20, "saved-register"),}),
    ("binary__bin10_returns_and_lifetimes", "good_read_result_checked", "buf", 64, 33,
     {"x86_64-O0": (-88, 64, 80, "accesses+debuginfo"), "x86_64-O2": (-88, None, 72, "saved-register"), "aarch64-O0": (-96, 64, 80, "accesses+debuginfo"), "aarch64-O2": (-96, 64, 64, "accesses+debuginfo"), "arm32-O0": (-80, 64, 72, "accesses+debuginfo"), "arm32-O2": (-80, 64, 64, "accesses+debuginfo"), "i386-O0": (-72, 64, 64, "accesses+debuginfo"), "i386-O2": (-76, 64, 64, "accesses+debuginfo"),}),
    ("binary__bin12_contracts_and_input", "bad_putenv_stack", "entry", 64, 186,
     {"x86_64-O0": (-88, None, 80, "saved-register"), "x86_64-O2": (-88, None, 72, "saved-register"), "aarch64-O0": (-88, 64, 72, "accesses+debuginfo"), "aarch64-O2": (-80, 64, 64, "accesses+debuginfo"), "arm32-O0": (-76, 64, 68, "accesses+debuginfo"), "arm32-O2": (-80, 64, 64, "accesses+debuginfo"), "i386-O0": (-72, 64, 64, "accesses+debuginfo"), "i386-O2": (-76, 64, 64, "accesses+debuginfo"),}),
]


_LAYOUT_CACHE: dict[tuple[str, str, str], object] = {}
_BINARY_CACHE: dict[tuple[str, str], tuple] = {}


def binaries(fixture, build):
    """One binary with its debug information and its CFI, read once."""
    sub, target, arch = BUILDS[build]
    key = (fixture, sub)
    if key not in _BINARY_CACHE:
        path = f"{FIXTURE_DIR}/{sub}/{fixture}.so"
        parsed = lief.parse(path)
        _BINARY_CACHE[key] = (
            parsed,
            read_debug_info(path, lief_obj=parsed),
            read_call_frame_info(parsed),
            target,
            arch,
        )
    return _BINARY_CACHE[key]


def layout_of(fixture, build, function):
    """One function's recovered layout, run once and remembered."""
    key = (fixture, build, function)
    if key not in _LAYOUT_CACHE:
        parsed, debug_info, cfi, target, arch = binaries(fixture, build)
        symbol = next(s for s in parsed.symbols if s.name == function and s.size > 0)
        convention, _ = resolve_convention(format_of(parsed), target, extract_evidence(parsed))
        _LAYOUT_CACHE[key] = recover_frame_layout(
            parsed,
            decode_binary_function(parsed, address=symbol.value, size=symbol.size, arch_target=target),
            arch=arch,
            convention=convention,
            ranges=[(symbol.value, symbol.value + symbol.size)],
            cfi=cfi,
            debug_info=debug_info,
        )
    return _LAYOUT_CACHE[key]


def test_labelled_frame_buffers():
    for fixture, function, name, size, line, cells in FRAME_BUFFERS:
        for build, cell in cells.items():
            layout = layout_of(fixture, build, function)
            where = f"{fixture} {function} {name} (line {line}) {build}"
            if cell == "no-location":
                # The optimiser kept the DIE but dropped its location,
                # and the frame holds no object to attribute to it.
                resolved = [off for off, extent, n, _l in layout.dwarf_locals if n == name]
                assert not resolved, where
                continue
            assert layout.object_at_offset(cell[0]) is not None, where
            obj = layout.object_at_offset(cell[0])
            assert (obj.start, obj.extent, obj.bound, obj.source) == cell, where
            if obj.extent is not None:
                assert obj.extent == size, where
                assert obj.source == SOURCE_ACCESS_DEBUGINFO, where
            else:
                assert obj.source == SOURCE_SAVED_REGISTER, where
                assert obj.bound is not None and obj.bound >= size, where


# The small single-purpose builds beside the labelled fixtures, each
# with its debug information: an inlined callee's local sharing a slot,
# a body store of a callee-saved register, and the others the frame
# object tests read.
FRAMES_DIR = "tests/data/memory-safety-frames/bin"
FRAMES_ARCHES = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu", "i386": "i386-linux-gnu"}


def _every_binary():
    """Every build of the labelled fixtures and of the frame fixtures."""
    for build in sorted(BUILDS):
        sub, target, arch = BUILDS[build]
        for path in sorted((Path(FIXTURE_DIR) / sub).glob("*.so")):
            yield str(path), target, arch
    for path in sorted(Path(FRAMES_DIR).glob("*/*.so")):
        if path.name.endswith("-stripped.so"):
            continue
        arch = path.parent.name.split("-")[0]
        yield str(path), FRAMES_ARCHES[arch], arch


@pytest.mark.memsafe_corpus
def test_every_object_inside_a_dwarf_local_is_bounded_to_its_end():
    """No bound or extent stops short of a local the debug information places.

    The locals come from the DWARF of each function's subprogram, read
    without the frame module (``tests/memsafe_frame_truth.py``): inlined
    callees' locals through their abstract origins, and every frame slot
    a location list names. For each object the recovery starts inside a
    located local, the bytes it allows from that start must reach the
    local's end. Every recovered extent must also be exactly a located
    local's offset and size wherever the reader places a local over it.
    The check runs over every function of every build.
    """
    problems: list[str] = []
    for path, target, arch in _every_binary():
        parsed = lief.parse(path)
        debug_info = read_debug_info(path, lief_obj=parsed)
        cfi = read_call_frame_info(parsed)
        dwarf_file = DwarfFile(path)
        convention, _ = resolve_convention(format_of(parsed), target, extract_evidence(parsed))
        seen: set[int] = set()
        for symbol in parsed.symbols:
            if symbol.type != lief.ELF.Symbol.TYPE.FUNC or symbol.size <= 0 or not symbol.name:
                continue
            entry = symbol.value & ~1 if arch == "arm32" else symbol.value
            if entry in seen:
                continue
            seen.add(entry)
            instructions = decode_binary_function(parsed, address=symbol.value, size=symbol.size, arch_target=target)
            if not instructions:
                continue
            layout = recover_frame_layout(
                parsed,
                instructions,
                arch=arch,
                convention=convention,
                ranges=[(entry, entry + symbol.size)],
                cfi=cfi,
                debug_info=debug_info,
            )
            located = frame_locals(dwarf_file, entry, arch, cfi, instructions)
            where = f"{path} {symbol.name}"
            problems.extend(f"{where}: {problem}" for problem in short_bounds(layout, located))
            for obj in layout.objects:
                if obj.extent is None:
                    continue
                over = [
                    (offset, size)
                    for offset, size, _name in located
                    if size is not None and offset < obj.start + obj.extent and obj.start < offset + size
                ]
                if over and (obj.start, obj.extent) not in over:
                    problems.append(f"{where}: extent {obj.start}+{obj.extent} against located {over}")
    assert problems == []


def test_global_buffer_is_a_data_object_of_its_symbol_size():
    # bin05_index_bounds.c line 9: `static int32_t table[32];`, 128
    # bytes of bss, which the symbol table sizes and no object ever
    # extends past the section that holds it.
    parsed, _di, _cfi, _target, _arch = binaries("binary__bin05_index_bounds", "x86_64-O0")
    symbol = next(s for s in parsed.symbols if s.name == "table" and s.size > 0)
    extent, source = data_object_extent(parsed, symbol.value)
    assert (extent, source) == (128, "symbol")
