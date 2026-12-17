"""Platform parity over the tier-1 builds, against the Linux results.

Each platform table scans every tier-1 build it claims, plain and stripped,
at both optimisation levels, with the default rules at medium confidence.
It scans the matching Linux build for each fixture with the same rules and
asserts every labelled case found on Linux is found on the platform when the
label is present in both builds, no finding lands on a negative line or
outside the truth lines, and every difference from the Linux result is one
listed below with its reason. The armv7 and i386 platforms are not claimed
by the default rules and both sides produce no findings. The MSVC platforms
are scanned in the ``plain`` (``/MD``) and ``mt`` (``/MT``) profiles, each
against the Linux build at the same optimisation level.

The Android aarch64 and x86-64 builds are not compared with Linux: no
default-on rule has a measured precision on Android, so each one records
every default rule as not assessed with ``platform-not-claimed`` and
reports no finding.

The tests read the corpus checkout under ``BLINT_MEMSAFE_CORPUS`` and run
only when ``BLINT_MEMSAFE_CORPUS_TESTS=1``.
"""

from __future__ import annotations

import importlib.util
import json
import os
from functools import cache
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.memsafe_corpus,
    pytest.mark.needs_disassembler,
    pytest.mark.skipif(
        os.environ.get("BLINT_MEMSAFE_CORPUS_TESTS") != "1",
        reason="memory-safety corpus tests run only with BLINT_MEMSAFE_CORPUS_TESTS=1",
    ),
]

CORPUS = Path(
    os.environ.get("BLINT_MEMSAFE_CORPUS", str(Path.home() / "sandbox" / "blint-memsafe-corpus"))
)
pytestmark.append(
    pytest.mark.skipif(not CORPUS.is_dir(), reason=f"corpus checkout not found at {CORPUS}")
)

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

PLATFORMS = {
    "apple/macos-arm64": "zig/linux-aarch64-gnu",
    "apple/macos-arm64e": "zig/linux-aarch64-gnu",
    "apple/macos-x86_64": "zig/linux-x86_64-gnu",
    "ndk/android-armv7": "zig/linux-armhf-gnu",
    "zig/windows-x86_64-gnu": "zig/linux-x86_64-gnu",
    "zig/windows-aarch64-gnu": "zig/linux-aarch64-gnu",
    "zig/windows-i386-gnu": "zig/linux-i386-gnu",
    "msvc/windows-x86_64-msvc": "zig/linux-x86_64-gnu",
    "msvc/windows-aarch64-msvc": "zig/linux-aarch64-gnu",
}

UNCLAIMED_PLATFORMS = {"ndk/android-armv7", "zig/windows-i386-gnu"}

OPTS = ("plain-O0", "plain-O2")
MSVC_OPTS = (*OPTS, "mt-O0", "mt-O2")
ANDROID_PLATFORMS = ("ndk/android-aarch64", "ndk/android-x86_64")


def _opts(platform: str) -> tuple[str, ...]:
    return MSVC_OPTS if platform.startswith("msvc/") else OPTS


def _baseline_opt(opt: str) -> str:
    """The Linux build an MSVC profile is compared with: the same level, plain."""
    return "plain-" + opt.split("-", 1)[1]

REASONS = {
    "DIRECT_BINDING": (
        "Mach-O and PE bind the call to the local overflow helper directly, where "
        "ELF interposition keeps the shared-object call to it unresolved"
    ),
    "STATIC_LIBC_WRAPPER": (
        "the mingw toolchain lowered the C library call to a statically linked "
        "local compiler-rt or mingw routine, so no import name reaches the API table"
    ),
    "STATIC_CRT": (
        "the /MT build links the C runtime into the DLL, so memcpy, the string "
        "and stdio functions, malloc, free and operator new are local code with "
        "no import name and no symbol in the DLL"
    ),
    "STATIC_OPERATOR_NEW": (
        "operator new and operator delete are linked as local code over ucrtbase "
        "malloc and free, so the new and malloc allocation families collapse"
    ),
    "INLINED_COPY": (
        "the compiler inlined the constant-size memcpy into vector moves and "
        "emitted no call to summarise"
    ),
    "WRITABLE_FORMAT_LITERAL": (
        "MSVC /Od places the format string literal in writable .data, so the "
        "format is not proven constant at the sprintf call"
    ),
    "LINE_TABLE_SCHEDULING": (
        "MSVC scheduled the labelled store after the next line's load and its "
        "line table attributes the store to that line, so the label has no rows"
    ),
    "LINUX_OPTIMIZED_OUT": (
        "the Linux optimisation level removed the access that the MSVC build kept"
    ),
}

ALLOWED = {
    ('apple/macos-arm64', 'plain-O0'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
    },
    ('apple/macos-arm64', 'plain-O2'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
    },
    ('apple/macos-arm64e', 'plain-O0'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
    },
    ('apple/macos-arm64e', 'plain-O2'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
    },
    ('apple/macos-x86_64', 'plain-O0'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
    },
    ('apple/macos-x86_64', 'plain-O2'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
    },
    ('msvc/windows-aarch64-msvc', 'mt-O0'): {
        'STATIC_CRT': [
            ('missing', 'bin01_libc_call_sizes', 24),
            ('missing', 'bin01_libc_call_sizes', 31),
            ('missing', 'bin01_libc_call_sizes', 80),
            ('missing', 'bin01_libc_call_sizes', 87),
            ('missing', 'bin01_libc_call_sizes', 103),
            ('missing', 'bin04_heap_state', 122),
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
            ('missing', 'bin09_sizes_and_termination', 101),
            ('missing', 'bin09_sizes_and_termination', 119),
            ('missing', 'bin10_returns_and_lifetimes', 28),
            ('missing', 'bin10_returns_and_lifetimes', 43),
            ('missing', 'bin12_contracts_and_input', 27),
            ('missing', 'bin12_contracts_and_input', 41),
            ('missing', 'bin12_contracts_and_input', 117),
            ('missing', 'bin12_contracts_and_input', 167),
        ],
    },
    ('msvc/windows-aarch64-msvc', 'mt-O2'): {
        'STATIC_CRT': [
            ('missing', 'bin01_libc_call_sizes', 80),
            ('missing', 'bin01_libc_call_sizes', 87),
            ('missing', 'bin01_libc_call_sizes', 103),
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
            ('missing', 'bin09_sizes_and_termination', 101),
            ('missing', 'bin09_sizes_and_termination', 119),
            ('missing', 'bin10_returns_and_lifetimes', 28),
            ('missing', 'bin10_returns_and_lifetimes', 43),
            ('missing', 'bin12_contracts_and_input', 27),
            ('missing', 'bin12_contracts_and_input', 41),
            ('missing', 'bin12_contracts_and_input', 117),
        ],
    },
    ('msvc/windows-aarch64-msvc', 'plain-O0'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
        'STATIC_OPERATOR_NEW': [
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
        ],
        'WRITABLE_FORMAT_LITERAL': [
            ('missing', 'bin12_contracts_and_input', 117),
        ],
    },
    ('msvc/windows-aarch64-msvc', 'plain-O2'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
        'LINUX_OPTIMIZED_OUT': [
            ('extra', 'bin04_heap_state', 122),
            ('extra', 'bin12_contracts_and_input', 167),
        ],
        'STATIC_OPERATOR_NEW': [
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
        ],
    },
    ('msvc/windows-x86_64-msvc', 'mt-O0'): {
        'STATIC_CRT': [
            ('missing', 'bin01_libc_call_sizes', 24),
            ('missing', 'bin01_libc_call_sizes', 31),
            ('missing', 'bin01_libc_call_sizes', 80),
            ('missing', 'bin01_libc_call_sizes', 87),
            ('missing', 'bin01_libc_call_sizes', 103),
            ('missing', 'bin04_heap_state', 122),
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
            ('missing', 'bin09_sizes_and_termination', 101),
            ('missing', 'bin09_sizes_and_termination', 119),
            ('missing', 'bin10_returns_and_lifetimes', 28),
            ('missing', 'bin10_returns_and_lifetimes', 43),
            ('missing', 'bin12_contracts_and_input', 27),
            ('missing', 'bin12_contracts_and_input', 41),
            ('missing', 'bin12_contracts_and_input', 117),
            ('missing', 'bin12_contracts_and_input', 167),
        ],
    },
    ('msvc/windows-x86_64-msvc', 'mt-O2'): {
        'STATIC_CRT': [
            ('missing', 'bin01_libc_call_sizes', 24),
            ('missing', 'bin01_libc_call_sizes', 80),
            ('missing', 'bin01_libc_call_sizes', 87),
            ('missing', 'bin01_libc_call_sizes', 103),
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
            ('missing', 'bin09_sizes_and_termination', 101),
            ('missing', 'bin09_sizes_and_termination', 119),
            ('missing', 'bin10_returns_and_lifetimes', 28),
            ('missing', 'bin10_returns_and_lifetimes', 43),
            ('missing', 'bin12_contracts_and_input', 27),
            ('missing', 'bin12_contracts_and_input', 41),
            ('missing', 'bin12_contracts_and_input', 117),
        ],
    },
    ('msvc/windows-x86_64-msvc', 'plain-O0'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
        'STATIC_OPERATOR_NEW': [
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
        ],
        'WRITABLE_FORMAT_LITERAL': [
            ('missing', 'bin12_contracts_and_input', 117),
        ],
    },
    ('msvc/windows-x86_64-msvc', 'plain-O2'): {
        'DIRECT_BINDING': [
            ('extra', 'bin06_wrappers_alloca', 24),
        ],
        'INLINED_COPY': [
            ('missing', 'bin01_libc_call_sizes', 24),
        ],
        'LINUX_OPTIMIZED_OUT': [
            ('extra', 'bin04_heap_state', 122),
        ],
        'STATIC_OPERATOR_NEW': [
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
        ],
    },
    ('zig/windows-aarch64-gnu', 'plain-O0'): {
        'STATIC_LIBC_WRAPPER': [
            ('missing', 'bin01_libc_call_sizes', 24),
            ('missing', 'bin01_libc_call_sizes', 31),
            ('missing', 'bin09_sizes_and_termination', 101),
            ('missing', 'bin09_sizes_and_termination', 119),
            ('missing', 'bin10_returns_and_lifetimes', 28),
        ],
        'STATIC_OPERATOR_NEW': [
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
        ],
    },
    ('zig/windows-aarch64-gnu', 'plain-O2'): {
        'STATIC_LIBC_WRAPPER': [
            ('missing', 'bin09_sizes_and_termination', 101),
            ('missing', 'bin09_sizes_and_termination', 119),
            ('missing', 'bin10_returns_and_lifetimes', 28),
        ],
        'STATIC_OPERATOR_NEW': [
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
        ],
    },
    ('zig/windows-x86_64-gnu', 'plain-O0'): {
        'STATIC_LIBC_WRAPPER': [
            ('missing', 'bin01_libc_call_sizes', 24),
            ('missing', 'bin01_libc_call_sizes', 31),
            ('missing', 'bin09_sizes_and_termination', 101),
            ('missing', 'bin09_sizes_and_termination', 119),
            ('missing', 'bin10_returns_and_lifetimes', 28),
        ],
        'STATIC_OPERATOR_NEW': [
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
        ],
    },
    ('zig/windows-x86_64-gnu', 'plain-O2'): {
        'STATIC_LIBC_WRAPPER': [
            ('missing', 'bin01_libc_call_sizes', 24),
            ('missing', 'bin09_sizes_and_termination', 101),
            ('missing', 'bin09_sizes_and_termination', 119),
            ('missing', 'bin10_returns_and_lifetimes', 28),
        ],
        'STATIC_OPERATOR_NEW': [
            ('missing', 'bin08_cpp_families', 28),
            ('missing', 'bin08_cpp_families', 50),
            ('missing', 'bin08_cpp_families', 58),
        ],
    },
}

UNMATCHED = {
    ('msvc/windows-x86_64-msvc', 'plain-O2'): {
        'LINE_TABLE_SCHEDULING': [
            ('bin12_contracts_and_input', 'BLINT-MS-IDX-003', 168),
        ],
    },
}


def _score_module():
    path = CORPUS / "tools" / "score.py"
    assert path.is_file(), f"corpus scorer missing at {path}"
    spec = importlib.util.spec_from_file_location("blint_corpus_score", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@cache
def _truth(platform: str, opt: str, fixture: str) -> dict:
    path = CORPUS / "manifests" / "truth" / platform / opt / f"{fixture}.json"
    return json.loads(path.read_text())


@cache
def _truth_files(platform: str, opt: str) -> tuple[str, ...]:
    directory = CORPUS / "manifests" / "truth" / platform / opt
    if not directory.is_dir():
        return ()
    return tuple(sorted(path.stem for path in directory.glob("binary__*.json")))


def _present_lines(data: dict) -> set[int]:
    return {
        item["line"]
        for item in data["expected"]
        if item["status"] == "present" and item["line"] is not None
    }


@cache
def _cached_scan(
    platform: str, opt: str, fixture: str, strip_field: str
) -> tuple[frozenset[int], tuple[str, ...], tuple[str, ...]]:
    data = _truth(platform, opt, fixture)
    relative = data[strip_field]
    found, negative_hits, unmatched = _scan(CORPUS / relative, data, _score_module())
    return frozenset(found), tuple(negative_hits), tuple(unmatched)


def _allowed(platform: str, opt: str) -> set[tuple[str, str, int]]:
    entries = ALLOWED.get((platform, opt), {})
    return {
        item
        for reason, items in entries.items()
        for item in items
        if reason in REASONS
    }


def _unmatched_allowed(platform: str, opt: str, fixture: str, item: str) -> bool:
    """Whether an unmatched finding is one the named table explains."""
    for reason, entries in UNMATCHED.get((platform, opt), {}).items():
        if reason not in REASONS:
            continue
        for name, rule, line in entries:
            if name == fixture and item.startswith(f"{rule} at ") and item.endswith(f"on lines [{line}]"):
                return True
    return False


def _scan(binary: Path, data: dict, score) -> tuple[set[int], list[str], list[str]]:
    metadata = parse(str(binary), True)
    report = analyze_binary(str(binary), metadata, rules="default", min_confidence="medium")
    truth = score.Truth(data)
    expected = [
        item
        for item in data["expected"]
        if item["status"] == "present" and item["line"] is not None
    ]
    neg_lines = {
        item["line"]
        for item in data["negatives"]
        if item["status"] == "present" and item["line"] is not None
    }
    findings = []
    for finding in report.findings:
        lines = truth.lines_at(finding.address)
        findings.append(
            {
                "lines": sorted(lines),
                "cwe": f"CWE-{finding.cwe}",
                "used": False,
                "rule": finding.rule_id,
                "address": finding.address,
            }
        )
    found: set[int] = set()
    for item in expected:
        for tolerance in (0, 1):
            matched = False
            for finding in findings:
                if finding["used"] or not score.same_weakness(finding["cwe"], item["cwe"]):
                    continue
                if finding["lines"] and any(
                    abs(line - item["line"]) <= tolerance for line in finding["lines"]
                ):
                    if tolerance and set(finding["lines"]) & neg_lines:
                        continue
                    finding["used"] = True
                    found.add(item["line"])
                    matched = True
                    break
            if matched:
                break
    negative_hits = [
        f"{finding['rule']} at {finding['address']:#x} on lines {finding['lines']}"
        for finding in findings
        if not finding["used"] and set(finding["lines"]) & neg_lines
    ]
    unmatched = [
        f"{finding['rule']} at {finding['address']:#x} on lines {finding['lines']}"
        for finding in findings
        if not finding["used"] and not (set(finding["lines"]) & neg_lines)
    ]
    return found, negative_hits, unmatched


@pytest.mark.parametrize("platform", sorted(PLATFORMS))
def test_platform_results_match_linux_and_name_every_difference(platform: str):
    """Each platform's tier-1 findings equal Linux except its named reasons."""
    baseline = PLATFORMS[platform]
    checked = 0
    for opt in _opts(platform):
        allowed = _allowed(platform, opt)
        base_opt = _baseline_opt(opt)
        for strip_field in ("binary", "stripped"):
            observed: set[tuple[str, str, int]] = set()
            for fixture in _truth_files(platform, opt):
                data = _truth(platform, opt, fixture)
                baseline_data = _truth(baseline, base_opt, fixture)
                short = fixture.removeprefix("binary__")
                shared = _present_lines(data) & _present_lines(baseline_data)
                relative = data[strip_field]
                baseline_relative = baseline_data[strip_field]
                assert (CORPUS / relative).is_file(), relative
                assert (CORPUS / baseline_relative).is_file(), baseline_relative
                linux_found, linux_negative, linux_unmatched = _cached_scan(
                    baseline, base_opt, fixture, strip_field
                )
                assert not linux_negative, (baseline, opt, baseline_relative, linux_negative)
                assert not linux_unmatched, (baseline, opt, baseline_relative, linux_unmatched)
                found, negative_hits, unmatched = _cached_scan(
                    platform, opt, fixture, strip_field
                )
                assert not negative_hits, f"{platform} {opt} {relative}: {negative_hits}"
                unmatched = [
                    item for item in unmatched if not _unmatched_allowed(platform, opt, short, item)
                ]
                assert not unmatched, f"{platform} {opt} {relative}: {unmatched}"
                expected_lines = set(linux_found) & shared
                missing = expected_lines - set(found)
                extra = set(found) - set(linux_found)
                observed |= {("missing", short, line) for line in missing} | {
                    ("extra", short, line) for line in extra
                }
                checked += 1
            assert observed == allowed, (
                f"{platform} {opt} {strip_field}: differences {sorted(observed)} "
                f"do not match the named table {sorted(allowed)}"
            )
    assert checked > 0, f"no tier-1 builds found for {platform}"


@pytest.mark.parametrize("platform", ANDROID_PLATFORMS)
def test_android_builds_are_not_claimed_by_the_default_rules(platform: str):
    """No default rule claims Android, so each is recorded rather than run."""
    from blint.lib.memsafe.registry import select_rules

    default_rules = sorted(
        rule.metadata.rule_id for rule in select_rules("default") if rule.detector is not None
    )
    checked = 0
    for opt in OPTS:
        for fixture in _truth_files(platform, opt):
            data = _truth(platform, opt, fixture)
            for strip_field in ("binary", "stripped"):
                binary = CORPUS / data[strip_field]
                metadata = parse(str(binary), True)
                report = analyze_binary(
                    str(binary), metadata, rules="default", min_confidence="medium"
                )
                assert report.findings == (), (binary, report.findings)
                records = report.coverage[0].not_assessed
                rule_entries = sorted(
                    entry.name
                    for entry in records
                    if entry.scope == "rule" and entry.reason == "platform-not-claimed"
                )
                assert rule_entries == default_rules, binary
                assert all(
                    entry.detail == "no measured precision on elf-android"
                    for entry in records
                    if entry.scope == "rule"
                )
                checked += 1
    assert checked > 0, f"no tier-1 builds found for {platform}"
