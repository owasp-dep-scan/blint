"""COPY-001 on the C11 Annex K copies ``memcpy_s`` and ``memmove_s``.

``review-p21/secure_copy.exe`` is ``secure_copy.c`` built for
x86_64-windows-gnu (see the build line in the source); its calls go
through the ucrt import table. Each function copies 32 bytes into a
16-byte stack buffer. C11 K.3.7.1.1 and K.3.7.1.2 say the copy runs only
when count <= destsz, so a destsz of 16 refuses it and nothing is
written, and a destsz of 64 lets the 32-byte copy overrun the buffer.
The call addresses were read from ``llvm-objdump -d`` of the image:
``movl $0x10, %edx`` or ``movl $0x40, %edx`` sets destsz and
``movl $0x20, %r9d`` the count before each ``callq *`` through the IAT.
"""

from __future__ import annotations

import copy
from functools import cache
from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

EXE = Path(__file__).resolve().parent / "data" / "memory-safety" / "review-p21" / "secure_copy.exe"

REFUSED = (0x140001020, 0x1400010B0)  # memcpy_s, memmove_s with destsz 16
OVERRUN = (0x140001070, 0x1400010F0)  # memcpy_s, memmove_s with destsz 64


@cache
def _report():
    metadata = copy.deepcopy(parse(str(EXE), True))
    functions = {}
    for key, record in metadata.get("disassembled_functions", {}).items():
        address = record.get("address")
        address = int(address, 16) if isinstance(address, str) else int(address or 0)
        if 0x140001000 <= address < 0x140001100:
            functions[key] = record
    assert len(functions) >= 4
    metadata["disassembled_functions"] = functions
    return analyze_binary(str(EXE), metadata, rules="all", min_confidence="low")


def test_secure_copy_with_a_lying_destination_size_is_reported():
    found = {f.address for f in _report().findings if f.rule_id == "BLINT-MS-COPY-001"}
    assert set(OVERRUN) <= found


def test_secure_copy_refused_by_its_destination_size_is_silent():
    flagged = {f.address for f in _report().findings if f.rule_id.startswith("BLINT-MS-COPY")}
    assert not (set(REFUSED) & flagged)
