"""Win32, Swift runtime and Objective-C allocator families in the heap rules.

``pe-carriers/win32_families.dll`` is built from ``win32_families.c`` with
Homebrew clang 23.1.7 and lld-link 23.1.7 against import libraries made
from ``win32_families_kernel32.def`` and ``oleaut32.def`` (``llvm-lib
/def:<file> /machine:x64``):

    clang --target=x86_64-pc-windows-msvc -O1 -c win32_families.c
    lld-link /dll /noentry /nodefaultlib win32_families.obj kernel32.lib oleaut32.lib

``objc/runtime_families.dylib`` is built from ``runtime_families.m`` with
Apple clang:

    xcrun clang -fno-objc-arc -fno-objc-convert-messages-to-runtime-calls \\
        -fobjc-msgsend-selector-stubs -O1 -dynamiclib -framework Foundation \\
        -L$SDK/usr/lib/swift -lswiftCore runtime_families.m

The addresses below are the call instructions ``llvm-objdump -d`` shows.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

pytestmark = pytest.mark.needs_disassembler

SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety"
WIN32_DLL = SUBSET / "pe-carriers" / "win32_families.dll"
RUNTIME_DYLIB = SUBSET / "objc" / "runtime_families.dylib"

HEAP_RULES = {f"BLINT-MS-HEAP-00{n}" for n in range(1, 8)} | {"BLINT-MS-NULL-001"}

WIN32_FUNCTIONS = {
    "bad_heap_to_local": (0x180001000, 0x180001030),
    "bad_local_to_heap": (0x180001030, 0x180001070),
    "bad_virtual_to_heap": (0x180001070, 0x1800010B0),
    "bad_sysstring_to_local": (0x1800010B0, 0x1800010E0),
    "bad_local_double": (0x1800010E0, 0x180001120),
    "bad_virtual_release_twice": (0x180001120, 0x180001180),
    "good_local_to_global": (0x180001180, 0x1800011B0),
    "good_local_free_unchecked": (0x1800011B0, 0x1800011E0),
    "good_virtual_decommit_then_release": (0x1800011E0, 0x180001240),
    "good_sysstring": (0x180001240, 0x180001270),
}

WIN32_EXPECTED = {
    ("BLINT-MS-HEAP-005", 0x180001015),  # HeapAlloc block to LocalFree
    ("BLINT-MS-HEAP-005", 0x18000104D),  # LocalAlloc block to HeapFree
    ("BLINT-MS-HEAP-005", 0x180001099),  # VirtualAlloc region to HeapFree
    ("BLINT-MS-HEAP-005", 0x1800010BD),  # SysAllocString BSTR to LocalFree
    ("BLINT-MS-HEAP-002", 0x180001105),  # second LocalFree
    ("BLINT-MS-HEAP-002", 0x180001161),  # second VirtualFree(MEM_RELEASE)
}

RUNTIME_FUNCTIONS = {
    "bad_alloc_then_free": (0x7B8, 0x7E8),
    "bad_dealloc_twice": (0x7E8, 0x82C),
    "good_alloc_dealloc": (0x82C, 0x85C),
    "bad_slow_alloc_then_free": (0x85C, 0x88C),
    "bad_slow_dealloc_twice": (0x88C, 0x8E0),
    "good_slow_alloc_dealloc": (0x8E0, 0x918),
}

RUNTIME_EXPECTED = {
    ("BLINT-MS-HEAP-005", 0x7CC),  # +alloc result to free()
    ("BLINT-MS-HEAP-002", 0x80C),  # second -dealloc
    ("BLINT-MS-HEAP-005", 0x870),  # swift_slowAlloc storage to free()
    ("BLINT-MS-HEAP-002", 0x8C0),  # second swift_slowDealloc
}


def _heap_findings(path: Path) -> set[tuple[str, int]]:
    report = analyze_binary(str(path), parse(str(path), True), rules="all", min_confidence="low")
    return {(f.rule_id, f.address) for f in report.findings if f.rule_id in HEAP_RULES}


def test_win32_cross_family_and_double_releases_are_found():
    assert _heap_findings(WIN32_DLL) == WIN32_EXPECTED


@pytest.mark.parametrize(
    "function",
    [
        "good_local_to_global",
        "good_local_free_unchecked",
        "good_virtual_decommit_then_release",
        "good_sysstring",
    ],
)
def test_win32_same_family_releases_stay_silent(function):
    start, end = WIN32_FUNCTIONS[function]
    assert not [hit for hit in _heap_findings(WIN32_DLL) if start <= hit[1] < end]


def test_objc_and_swift_runtime_families_are_their_own():
    # HEAP-008 (leaks, off by default) is outside this check.
    assert _heap_findings(RUNTIME_DYLIB) == RUNTIME_EXPECTED
    for function in ("good_alloc_dealloc", "good_slow_alloc_dealloc"):
        start, end = RUNTIME_FUNCTIONS[function]
        assert not [hit for hit in RUNTIME_EXPECTED if start <= hit[1] < end]
