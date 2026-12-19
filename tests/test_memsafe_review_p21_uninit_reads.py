"""UNINIT-001 through a callee whose read length is not one constant.

In ``bin08_cpp_families`` (zig mingw-w64 x86_64, plain-O2) the libc++
function at 0x18003a600 zeroes 24 bytes at -0x20(%rbp) (``movdqa`` at
0x18003a728 and ``movq $0x0, -0x10(%rbp)`` at 0x18003a72d), formats into
them with a size of 0x18, and copies the returned count out with the
local copy routine at 0x180002e30 (``callq`` at 0x18003a7a8); the
function at 0x18003ab40 does the same with its copy at 0x18003af1b
(``llvm-objdump -d``). The count is not a constant and can be zero, so
no byte past the stored prefix is proven read.

``bin10_returns_and_lifetimes`` keeps its labelled true positive:
``use_buf((const char *)values, sizeof(values))`` with only ``values[0]``
stored on one path (source line 91), a constant 16-byte read.
"""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

ROOT = Path(__file__).resolve().parent / "data" / "memory-safety"
CPP = "zig/windows-x86_64-gnu/plain-O2/binary__bin08_cpp_families.dll"
RETURNS = "zig/linux-x86_64-gnu/plain-O0/binary__bin10_returns_and_lifetimes.so"


@cache
def _uninit(path: Path) -> set[tuple[int, str]]:
    report = analyze_binary(str(path), parse(str(path), True), rules="all", min_confidence="low")
    return {(f.address, f.function.name or "") for f in report.findings if f.rule_id == "BLINT-MS-UNINIT-001"}


@pytest.mark.memsafe_corpus
@pytest.mark.parametrize("tree", ["bin", "stripped"])
def test_unknown_length_copy_from_a_stored_prefix_is_silent(tree):
    found = {address for address, _name in _uninit(ROOT / tree / CPP)}
    assert not found & {0x18003A7A8, 0x18003AF1B}


def test_constant_length_read_of_a_partly_stored_buffer_is_reported():
    names = {name for _address, name in _uninit(ROOT / "bin" / RETURNS)}
    assert "bad_uninitialised_read" in names
