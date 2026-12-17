"""Apple runtime contracts: reference counting is not deallocation.

``mrc_release.dylib`` is compiled from ``objc/mrc_release.m`` with manual
reference counting and selector stubs, so every send is a call to
``objc_msgSend$<selector>``. Both functions take one extra reference with
``-retain``, drop it with ``-release`` and use the object before the last
``-release``: correct code whose first release frees nothing. The Swift
runtime's ``swift_release`` has the same contract, and
``swift_allocObject`` and ``swift_slowAlloc`` crash instead of returning
NULL (``swift_slowAlloc`` in stdlib/public/runtime/Heap.cpp).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe import apis
from blint.lib.memsafe.runner import analyze_binary

pytestmark = pytest.mark.needs_disassembler

MRC = Path(__file__).resolve().parent / "data" / "memory-safety" / "objc" / "mrc_release.dylib"


def test_balanced_retain_release_is_not_a_double_free_or_use_after_free():
    metadata = parse(str(MRC), True)
    report = analyze_binary(str(MRC), metadata, rules="all", min_confidence="low")
    heap = [
        (f.rule_id, f.function.name, hex(f.address))
        for f in report.findings
        if f.rule_id.startswith("BLINT-MS-HEAP-")
    ]
    # Before the release contract was corrected the first -release read as
    # a free: HEAP-001 at 0x798 and 0x7e0 (the load and store of the ivar)
    # and HEAP-002 at 0x7a0 and 0x7e8 (the last -release).
    assert heap == []


@pytest.mark.parametrize("name", ["swift_release", "objc_msgSend$release"])
def test_reference_count_release_frees_nothing(name):
    entry = apis.load().lookup(name, ("darwin",), "")
    assert entry is not None
    assert entry.deallocation is None
    assert tuple(entry.frees) == ()
    assert entry.effect == "conservative"


@pytest.mark.parametrize("name", ["swift_allocObject", "swift_slowAlloc"])
def test_swift_runtime_allocations_never_return_null(name):
    entry = apis.load().lookup(name, ("darwin",), "")
    assert entry is not None
    assert entry.returns.kind == "allocation"
    assert entry.returns.family == "swift"
    assert entry.returns.may_null is False


def test_dealloc_sent_to_nil_is_allowed():
    entry = apis.load().lookup("objc_msgSend$dealloc", ("darwin",), "")
    assert entry is not None and entry.deallocation is not None
    assert entry.deallocation.null_ok is True
