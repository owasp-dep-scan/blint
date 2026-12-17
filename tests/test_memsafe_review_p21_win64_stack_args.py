"""Win64 arguments past the fourth sit in the caller's outgoing area.

``bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll``
carries mingw-w64's inline ``snprintf`` as a local function at
0x180001fe0. It calls ``__stdio_common_vsprintf(options, buffer, count,
format, locale, arglist)`` through the stub at 0x180029070 with the
locale stored at 0x20(%rsp) and the argument list at 0x28(%rsp)
(``llvm-objdump -d``): Win64 puts the fifth and sixth arguments above
the 32-byte home area. With those positions readable, the wrapper's
summary says it writes at most its second argument's bytes to its
first, and ``bad_snprintf_size_too_big`` (``snprintf(buf, 64, "%s",
name)`` into ``char buf[16]``, ``src/binary/bin01_libc_call_sizes.c``
line 80) is reported at its call, 0x180001201. The analysis keeps the
caller, the wrapper, the stdio-options helper the wrapper calls first
(0x180028f10) and the import stub.
"""

from __future__ import annotations

import copy
from functools import cache
from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

DLL = (
    Path(__file__).resolve().parent
    / "data"
    / "memory-safety"
    / "bin"
    / "zig"
    / "windows-x86_64-gnu"
    / "plain-O2"
    / "binary__bin01_libc_call_sizes.dll"
)
KEEP = {0x1800011E0, 0x180001FE0, 0x180028F10, 0x180029070}


@cache
def _report():
    metadata = copy.deepcopy(parse(str(DLL), True))
    kept = {}
    for key, record in metadata.get("disassembled_functions", {}).items():
        address = record.get("address")
        address = int(address, 16) if isinstance(address, str) else int(address or 0)
        if address in KEEP:
            kept[key] = record
    metadata["disassembled_functions"] = kept
    return analyze_binary(str(DLL), metadata, rules="all", min_confidence="low")


def test_snprintf_wrapper_through_stdio_common_vsprintf_is_summarised():
    findings = {(f.rule_id, f.address) for f in _report().findings}
    assert ("BLINT-MS-COPY-002", 0x180001201) in findings


def test_win64_layout_places_the_fifth_and_sixth_arguments_on_the_stack():
    from blint.lib.abi import WIN64
    from blint.lib.memsafe.transfer import TransferContext, argument_layout

    ctx = TransferContext(arch="x86_64", convention=WIN64)
    layout = argument_layout(ctx)
    assert layout[:6] == [
        ("reg", "rcx"),
        ("reg", "rdx"),
        ("reg", "r8"),
        ("reg", "r9"),
        ("stack", 0x20),
        ("stack", 0x28),
    ]
    assert argument_layout(ctx, tail=True)[4:6] == [("stack", 0x28), ("stack", 0x30)]
