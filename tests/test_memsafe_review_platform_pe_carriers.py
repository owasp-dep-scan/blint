"""Windows import calls whose slot travels in a register, and the win32 family.

``heap_carriers.dll`` is built from ``pe-carriers/heap_carriers.c`` with
Homebrew clang 23.1.7 and lld-link 23.1.7 against an import library made
from ``kernel32.def`` (``llvm-lib /def:kernel32.def /machine:x64``):

    clang --target=x86_64-pc-windows-msvc -O1 -c heap_carriers.c
    lld-link /dll /noentry /nodefaultlib heap_carriers.obj kernel32.lib

It imports HeapAlloc, HeapFree and LocalFree from kernel32.dll and links
no C runtime, the shape of an MSVC /MT build or a CRT-free DLL. The
addresses are read from ``llvm-objdump -d``: the HeapFree slot 0x180002108
is loaded once into rbx at 0x18000101b and called through it at
0x18000102a and 0x180001034; bad_heap_double_free_tail copies rbx to rax
at 0x180001084 and jumps through rax at 0x18000108e; good_heap_free and
bad_heap_local_free end in ``jmp [rip+slot]`` at 0x1800010c3 (HeapFree)
and 0x1800010e9 (LocalFree).
"""

from __future__ import annotations

from pathlib import Path

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.call_names import call_name_lookup
from blint.lib.disassembler import import_names_of_calls
from blint.lib.memsafe.apis import ApiSummaryProvider
from blint.lib.memsafe.isa.structured import decode_binary_function
from blint.lib.memsafe.runner import analyze_binary

pytestmark = pytest.mark.needs_disassembler

DLL = (
    Path(__file__).resolve().parent
    / "data"
    / "memory-safety"
    / "pe-carriers"
    / "heap_carriers.dll"
)
ARCH = "x86_64-pc-windows-msvc"

FUNCTIONS = {
    "bad_heap_double_free": (0x180001000, 0x180001048),
    "bad_heap_double_free_tail": (0x180001050, 0x180001091),
    "good_heap_free": (0x1800010A0, 0x1800010CA),
    "bad_heap_local_free": (0x1800010D0, 0x1800010F0),
}

EXPECTED_NAMES = {
    0x180001012: "HeapAlloc",
    0x18000102A: "HeapFree",
    0x180001034: "HeapFree",  # call rbx after the first call returned
    0x180001062: "HeapAlloc",
    0x18000107A: "HeapFree",
    0x18000108E: "HeapFree",  # jmp rax, rax copied from rbx
    0x1800010B0: "HeapAlloc",
    0x1800010C3: "HeapFree",  # jmp [rip+slot]
    0x1800010DC: "HeapAlloc",
    0x1800010E9: "LocalFree",  # jmp [rip+slot]
}


def test_import_names_follow_callee_saved_and_copied_carriers_and_slot_jumps():
    parsed = lief.parse(str(DLL))
    lookup = call_name_lookup(parsed)
    names = {}
    for start, end in FUNCTIONS.values():
        records = decode_binary_function(parsed, address=start, size=end - start, arch_target=ARCH)
        names.update(
            {
                address: found.name
                for address, found in import_names_of_calls(records, lookup).items()
            }
        )
    assert names == EXPECTED_NAMES


def test_win32_entries_apply_to_a_pe_without_a_c_runtime_import():
    provider = ApiSummaryProvider.for_binary(lief.parse(str(DLL)))
    assert "win32" in provider.families
    assert not set(provider.families) & {"msvcrt", "ucrt", "mingw"}


def test_double_free_through_a_callee_saved_carrier_is_found():
    metadata = parse(str(DLL), True)
    report = analyze_binary(str(DLL), metadata, rules="default", min_confidence="medium")
    double_frees = {
        (f.rule_id, f.address) for f in report.findings if f.rule_id == "BLINT-MS-HEAP-002"
    }
    assert ("BLINT-MS-HEAP-002", 0x180001034) in double_frees
    # The second HeapFree of bad_heap_double_free_tail is `jmp rax`, rax a
    # copy of the rbx carrier: a named tail call ends the path there.
    assert ("BLINT-MS-HEAP-002", 0x18000108E) in double_frees
    good_start, good_end = FUNCTIONS["good_heap_free"]
    assert not [f for f in report.findings if good_start <= f.address < good_end], (
        "good_heap_free frees once"
    )
