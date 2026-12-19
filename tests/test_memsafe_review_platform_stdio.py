"""Windows CRT stdio wrappers read as the library functions they stand for.

``pe-stdio/stdio_wrappers.dll`` is built from ``stdio_wrappers.c`` with
Homebrew clang 23.1.7 and lld-link 23.1.7 against an import library made
from ``ucrt_stdio.def`` (``llvm-lib /def:ucrt_stdio.def /machine:x64``):

    clang --target=x86_64-pc-windows-msvc -O0 -c stdio_wrappers.c
    lld-link /dll /noentry /nodefaultlib stdio_wrappers.obj ucrt_stdio.lib

``ucrt_sprintf`` and ``ucrt_snprintf`` call a ``v`` wrapper that passes its
va_list parameter to ``__stdio_common_vsprintf`` (the UCRT header shape);
``mingw_sprintf`` and ``mingw_snprintf`` call ``__stdio_common_vsprintf``
themselves with a va_list over their own arguments (the mingw-w64 shape).
The addresses are the calls ``llvm-objdump -d`` shows.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

pytestmark = pytest.mark.needs_disassembler

DLL = Path(__file__).resolve().parent / "data" / "memory-safety" / "pe-stdio" / "stdio_wrappers.dll"


def test_both_wrapper_shapes_get_the_sprintf_checks():
    metadata = parse(str(DLL), True)
    report = analyze_binary(str(DLL), metadata, rules="BLINT-MS-COPY-002,BLINT-MS-COPY-005", min_confidence="medium")
    assert sorted((f.rule_id, f.address) for f in report.findings) == [
        # snprintf(buf[16], 64, "%s", in) through each shape.
        ("BLINT-MS-COPY-002", 0x1800012CF),
        ("BLINT-MS-COPY-002", 0x1800012FF),
        # sprintf(buf, "%s%s", buf, suffix): only the alias names the
        # overlap, a callee summary has no format to read.
        ("BLINT-MS-COPY-005", 0x180001234),
        ("BLINT-MS-COPY-005", 0x180001264),
    ]


def test_win64_stack_argument_counts_for_the_format():
    # zig's mingw build of bin01 good_snprintf_sizeof (line 73) passes the
    # fifth argument, id, at [rsp+0x20] (`mov [rsp+0x20], edx` at
    # 0x1800011ae) before calling the local snprintf at 0x1800011c5, so
    # "%s-%d" has both of its arguments.
    binary = (
        Path(__file__).resolve().parent
        / "data/memory-safety/bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll"
    )
    metadata = parse(str(binary), True)
    report = analyze_binary(str(binary), metadata, rules="BLINT-MS-FMT-002", min_confidence="low")
    assert [f.address for f in report.findings] == []
