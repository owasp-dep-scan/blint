"""Executable sections whose content is close to random."""

import pytest

from blint.lib.checks import check_packed
from blint.lib.entropy import analyze_packing, analyze_section_entropy
from blint.lib.review_runner import ReviewRunner

# A uniform spread over n byte values has an entropy of log2(n) bits per byte.
NEAR_RANDOM = bytes(range(256)) * 16  # 8.0 bits, 4096 bytes
JUST_BELOW = bytes(range(181)) * 32  # 7.4998 bits
JUST_ABOVE = bytes(range(182)) * 32  # 7.5078 bits
ORDINARY = bytes(range(64)) * 128  # 6.0 bits
FINDING = "near_random_executable_section:.text"


def _section(name=".text", data=NEAR_RANDOM, address=0x140001000, executable=True):
    return {
        "name": name,
        "virtual_address": address,
        "virtual_size": len(data),
        "raw_size": len(data),
        "file_offset": 0x400,
        "executable": executable,
        "writable": False,
        "bytes": data,
    }


def _packing(sections, imports=80, precomputed=True):
    entropies = analyze_section_entropy(sections)[1] if precomputed else None
    return analyze_packing(
        sections, sections[0]["virtual_address"], imports, section_entropies=entropies
    )


@pytest.mark.parametrize("imports", [None, 0, 40, 500])
def test_near_random_code_is_high_whatever_the_import_count(imports):
    result = _packing([_section()], imports=imports)

    assert result["packed_likelihood"] == "high"
    assert FINDING in result["findings"]
    assert result["high_entropy_code_ranges"] == [
        {"name": ".text", "start": "0x140001000", "end": "0x140002000"}
    ]


@pytest.mark.parametrize(
    "data,flagged",
    [(JUST_BELOW, False), (JUST_ABOVE, True), (ORDINARY, False)],
    ids=["just-below", "just-above", "ordinary"],
)
def test_entropy_threshold(data, flagged):
    result = _packing([_section(data=data)])

    assert (FINDING in result["findings"]) is flagged
    assert bool(result["high_entropy_code_ranges"]) is flagged
    assert result["packed_likelihood"] == ("high" if flagged else "low")


@pytest.mark.parametrize(
    "section",
    [_section(data=bytes(range(256)) * 15), _section(executable=False)],
    ids=["below-size-floor", "not-executable"],
)
def test_small_or_non_executable_sections_are_ignored(section):
    result = _packing([section])

    assert FINDING not in result["findings"]
    assert result["high_entropy_code_ranges"] == []
    assert result["packed_likelihood"] != "high"


@pytest.mark.parametrize("other_name", [".text", ".TEXT"])
@pytest.mark.parametrize("random_first", [True, False])
def test_sections_sharing_a_name_keep_their_own_entropy(other_name, random_first):
    random_section = _section(name=other_name, address=0x1000)
    code_section = _section(data=ORDINARY, address=0x9000)
    sections = [random_section, code_section]
    if not random_first:
        sections.reverse()

    result = _packing(sections)

    assert result["high_entropy_code_ranges"] == [
        {"name": other_name, "start": "0x1000", "end": "0x2000"}
    ]
    assert result["max_executable_section_entropy"] == 8.0
    assert result["executable_section_entropy"][other_name] == 8.0


def test_ranges_are_sorted_by_start_address():
    sections = [_section(name="b", address=0x20000), _section(name="a", address=0x3000)]

    result = _packing(sections, precomputed=False)

    assert [r["start"] for r in result["high_entropy_code_ranges"]] == ["0x3000", "0x20000"]


def test_functions_inside_a_range_are_not_reviewed():
    runner = ReviewRunner()
    runner.review_functions_list = [
        {"SYSCALL": {"check_type": "function_flag", "check_field": "has_system_call"}}
    ]
    addresses = {
        "before": "0x140000fff",
        "first": "0x140001000",
        "last": "0x140001fff",
        "end": "0x140002000",
    }
    functions = {
        name: {"name": name, "address": address, "has_system_call": True}
        for name, address in addresses.items()
    }
    metadata = {
        "disassembled_functions": functions,
        "entropy": {"packing": _packing([_section()])},
    }

    runner._review_functions(metadata)

    assert [e["function"] for e in runner.results["SYSCALL"]] == ["before", "end"]
    assert list(metadata["disassembled_functions"]) == list(addresses)


def test_check_packed_reports_near_random_code():
    metadata = {"entropy": {"packing": _packing([_section()], imports=80)}}

    result = check_packed("sample.exe", metadata, {})

    assert result == f"packing evidence (high): {FINDING}"
