"""Per-platform rule claims: Android ELF is not Linux ELF.

``android/libcopy_overflow.so`` is built from ``android/copy_overflow.c``
with the NDK r27 clang (``aarch64-linux-android30-clang -O1 -fno-builtin
-shared``): it carries ``.note.android.ident`` and needs bionic's
``libc.so``. ``android/libcopy_overflow_linux.so`` is the same source built
with Homebrew clang 23.1.7 (``--target=aarch64-linux-gnu -fuse-ld=lld -O1
-fno-builtin -nostdlib -shared``) against a stub ``libc.so.6``. Both copy
64 bytes into an 8-byte stack buffer: ``bl memcpy`` at 0x1630 (Android)
and 0x1034c (Linux).

COPY-001, the rule that reports the copy, ships disabled, so the Linux
test asks for it by name. The default-on rules were measured on Linux, Windows and macOS builds
only, so on Android each is recorded as not assessed with the reason
``platform-not-claimed`` instead of applying the Linux measurement.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe import detectors  # noqa: F401  (registers the rules)
from blint.lib.memsafe.model import CoverageRecord
from blint.lib.memsafe.registry import (
    MEASURED_PLATFORMS,
    PLATFORMS,
    platform_of,
    registered_rules,
)
from blint.lib.memsafe.runner import analyze_binary
from blint.lib.sarif import build_sarif

pytestmark = pytest.mark.needs_disassembler

HERE = Path(__file__).resolve().parent / "data" / "memory-safety" / "android"
ANDROID = HERE / "libcopy_overflow.so"
LINUX = HERE / "libcopy_overflow_linux.so"


def test_platform_of_reads_the_android_note_and_the_format():
    assert platform_of("elf", parse(str(ANDROID), False)) == "elf-android"
    assert platform_of("elf", parse(str(LINUX), False)) == "elf-linux"
    assert platform_of("elf", {"interpreter": "/system/bin/linker64"}) == "elf-android"
    assert platform_of("pe", {}) == "pe-windows"
    assert platform_of("macho", {}) == "macho-apple"
    assert platform_of("wasm", {}) is None


def test_default_on_rules_claim_only_measured_platforms():
    assert MEASURED_PLATFORMS == {"elf-linux", "pe-windows", "macho-apple"}
    assert "elf-android" in PLATFORMS
    for rule_id, rule in registered_rules().items():
        if rule.detector is None:
            continue
        if rule.metadata.default_enabled:
            assert rule.platforms == MEASURED_PLATFORMS, rule_id
            assert rule.claims("aarch64", "elf", "elf-linux")
            assert not rule.claims("aarch64", "elf", "elf-android")
        else:
            assert rule.platforms is None, rule_id


def test_linux_build_keeps_its_finding():
    # COPY-001 ships disabled, so the test asks for it by name.
    report = analyze_binary(str(LINUX), parse(str(LINUX), True), rules="BLINT-MS-COPY-001")
    assert ("BLINT-MS-COPY-001", 0x1034C) in {(f.rule_id, f.address) for f in report.findings}
    (coverage,) = report.coverage
    assert not [e for e in coverage.not_assessed if e.scope == "rule"]


def test_android_build_records_default_rules_as_not_assessed():
    report = analyze_binary(str(ANDROID), parse(str(ANDROID), True))
    assert report.findings == ()
    (coverage,) = report.coverage
    assert coverage.functions_analysed == 0
    assert coverage.not_assessed_counts["platform-not-claimed"] == coverage.functions_known > 0
    rule_entries = {e.name: e for e in coverage.not_assessed if e.scope == "rule"}
    default_on = {
        rule_id
        for rule_id, rule in registered_rules().items()
        if rule.detector is not None and rule.metadata.default_enabled
    }
    assert set(rule_entries) == default_on
    entry = rule_entries["BLINT-MS-COPY-002"]
    assert entry.reason.value == "platform-not-claimed"
    assert entry.detail == "no measured precision on elf-android"
    # The record round-trips through its JSON form.
    assert CoverageRecord.from_dict(coverage.to_dict()) == coverage
    sarif = build_sarif([], memory_safety=[report])
    notes = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert any(
        note.get("properties", {}).get("ruleId") == "BLINT-MS-COPY-002"
        and note["properties"]["reason"] == "platform-not-claimed"
        for note in notes
    )
