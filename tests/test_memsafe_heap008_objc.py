"""HEAP-008 on Objective-C and Swift runtime release paths.

The fixtures in ``tests/data/memory-safety/objc`` are built with Apple clang
(arm64) from ``leak_release.m`` (manual reference counting) and
``leak_release_arc.m`` (ARC):

    xcrun clang -fno-objc-arc -O1 -fobjc-msgsend-selector-stubs -dynamiclib \\
        -framework Foundation -L/usr/lib/swift -lswiftCore leak_release.m
    xcrun clang -fobjc-arc -O1 -fobjc-msgsend-selector-stubs -dynamiclib \\
        -framework Foundation leak_release_arc.m

An allocation freed on one branch and handed to objc_release, -release,
objc_autorelease, objc_storeStrong or swift_release on the other is passed
on, not leaked. The ``bad_`` functions leave the else branch without
touching the allocation and are the true leaks.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

pytestmark = pytest.mark.needs_disassembler

OBJC = Path(__file__).resolve().parent / "data" / "memory-safety" / "objc"
LEAK = "BLINT-MS-HEAP-008"


def _leak_functions(name: str) -> set[str]:
    path = str(OBJC / name)
    report = analyze_binary(path, parse(path, True), rules="all", min_confidence="low")
    return {f.function.name for f in report.findings if f.rule_id == LEAK}


@pytest.mark.parametrize("level", ["O0", "O1"])
def test_release_paths_are_not_leaks_and_true_leaks_remain(level):
    assert _leak_functions(f"leak_release_{level}.dylib") == {
        "_bad_objc_leak_on_else",
        "_bad_swift_leak_on_else",
    }


@pytest.mark.parametrize("level", ["O0", "O1"])
def test_arc_inserted_releases_are_not_leaks(level):
    assert _leak_functions(f"leak_release_arc_{level}.dylib") == set()


def test_allocation_passed_straight_to_a_release_is_not_discarded():
    # runtime_families.dylib calls the release stub right after the alloc
    # stub, with the result still in x0.
    assert _leak_functions("runtime_families.dylib") == set()
