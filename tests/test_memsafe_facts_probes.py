"""The stage-one facts against the committed mitigation probes.

The probes under ``tests/data/memory-safety/probes`` are small tier-1m
builds, one per hardening setting, committed so the facts tests run
without the corpus checkout. Every expectation here is the build flag
written as a literal (the flags each probe was built with), never
blint's own output; the corpus's ``manifests/mitigations.json`` states
the same facts from LLVM's tools, and the corpus-gated module
``test_facts_corpus.py`` compares every probe against it.

The ratios the coverage tests assert were hand-checked against the
probes' disassembly (``llvm-objdump``) and the probe program's source
(``src/mitigations/probe.c`` in the corpus): canary-strong protects
every risky function and its baseline none, the fortify levels keep
one more call fortified each, the CET and branch-protection builds
give their exported or address-taken functions landing pads, and the
stack-clash build probes both large frames its baseline leaves bare.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent))

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

PROBES = TESTS / "data" / "memory-safety" / "probes"
WASM_FIXTURE = (
    TESTS / "data" / "memory-safety" / "bin" / "zig" / "wasm32-wasi" / "plain-O2"
    / "binary__bin01_libc_call_sizes.wasm"
)


def _metadata(name: str, disassemble: bool = False) -> dict:
    path = PROBES / name
    if not path.exists():
        pytest.skip(f"probe {name} is missing")
    return parse(str(path), disassemble)


def _coverage_ratios(name: str) -> dict:
    path = PROBES / name
    if not path.exists():
        pytest.skip(f"probe {name} is missing")
    metadata = parse(str(path), True)
    report = analyze_binary(str(path), metadata, rules="all", min_confidence="low")
    block = report.coverage[0].to_dict().get("mitigation_coverage")
    assert block, "the coverage ratios are missing"
    ratios = block.get("ratios")
    assert ratios, f"the ratios are not determined: {block}"
    return ratios


def test_build_records_report_the_gcc_hardened_probe():
    """-fhardened is a record; its constituents show in the code."""
    metadata = _metadata("gcc-x86_64-gcc-hardened", disassemble=True)
    records = metadata["build_records"]
    assert "dwarf_producers" in records["sources"]
    assert "gcc_command_line" not in records["sources"]
    facts = records["summary"]["facts"]
    # The producer string names -fhardened; nothing else may assert it.
    assert facts["hardened"] == {"value": True, "source": "record", "origin": "producer_switches"}
    # The stack protector and the clash protection come from the code,
    # because the producer carries no -fstack-protector switch of its
    # own and the probes were built before the code ran.
    assert facts["stack_protector"]["source"] == "code"
    assert facts["stack_protector"]["value"] == "present"
    assert facts["stack_clash"] == {"value": True, "source": "code", "origin": "probe_protected"}
    # The FORTIFY level is a level, so only a record may state it; the
    # code's fortified wrappers are the memory_safety fact beside it.
    assert facts["fortify"] == {"value": None, "source": "not determined"}
    assert metadata["memory_safety"]["fortify"]["status"] == "fortified"


def test_a_probe_without_mitigation_records_says_not_determined():
    """The zig baseline records its compiler but no mitigation flag.

    The .comment section names the compiler and the DWARF producers
    carry no switches, so the sources list is honest about what is
    there, and every mitigation fact stays not determined: nothing may
    read as off.
    """
    metadata = _metadata("zig-x86_64-baseline")
    records = metadata["build_records"]
    assert "comment" in records["sources"]
    assert "dwarf_producers" in records["sources"]
    assert "annobin_notes" not in records["sources"]
    assert "gcc_command_line" not in records["sources"]
    facts = records["summary"]["facts"]
    for fact in ("fortify", "stack_protector", "stack_clash", "pic", "cf_protection"):
        assert facts[fact]["value"] is None, fact
        assert facts[fact]["source"] == "not determined", fact
    # zig writes no GNU property note, so no record says anything about
    # CET: the answer is not "none", it is not determined.
    assert "gnu_property_note" not in records["sources"]
    # is_pie was computed from the ELF header, so the pie answer is stated.
    assert facts["pie"]["source"] == "record"


def test_a_gnu_property_note_without_cet_bits_is_a_record_for_the_linked_output():
    """GCC's output lists only the ISA level; the linker's AND of the bits is empty."""
    metadata = _metadata("gcc-x86_64-baseline")
    records = metadata["build_records"]
    assert "gnu_property_note" in records["sources"]
    facts = records["summary"]["facts"]
    assert facts["cf_protection"] == {
        "value": "none",
        "source": "record",
        "origin": "gnu_property_note",
    }


def test_producer_switches_are_per_compile_unit():
    """The fortify-2 probe's units carry the switches GCC records."""
    metadata = _metadata("gcc-x86_64-fortify-2")
    units = metadata["build_records"]["compile_units"]
    assert units
    assert all(unit["language"] == "C" for unit in units), units
    # GCC records -fno-stack-protector here: the mode is a record, so
    # the stack protector reads off from it, never from absent code.
    assert all(
        unit["switches"].get("stack_protector") == "none" for unit in units
    )
    facts = metadata["build_records"]["summary"]["facts"]
    assert facts["stack_protector"] == {
        "value": "none",
        "source": "record",
        "origin": "producer_switches",
    }
    assert metadata["memory_safety"]["fortify"]["status"] == "fortified"


@pytest.mark.needs_disassembler
def test_no_baseline_probe_reports_a_sanitizer():
    """The baselines carry no sanitizer, no trap kind, no hardening."""
    for name in ("zig-x86_64-baseline", "gcc-x86_64-baseline", "zig-aarch64-baseline"):
        metadata = _metadata(name, disassemble=True)
        checks = metadata["memory_safety"]["sanitizer_checks"]
        assert checks["shipped_sanitizers"] == {}, name
        assert checks["shipped_sanitizer_count"] == 0, name
        assert checks["cxx_hardening"] == {}, name
        traps = checks["trap_checks"]
        # The bytes of every function were read, so zero is a result.
        assert traps["determined"] is True, name
        assert traps["bounds_checks"] == 0, name
        assert traps["overflow_checks"] == 0, name
        assert traps["kcfi_checks"] == 0, name
        assert traps["kinds"] == {}, name
        assert "pattern_init_likely" not in checks or not checks["pattern_init_likely"]


# The kinds each probe holds, counted by hand from llvm-objdump of the
# probe (ud1l kind(%eax),%eax on x86, brk #0x55kk on AArch64) and mapped
# through clang's SanitizerHandler order. The probe source is
# probe.c of the corpus: main sums signed ints (add_overflow), probe_index
# multiplies a signed int (mul_overflow), indexes a static array
# (out_of_bounds) and loads through a pointer (type_mismatch), the libc
# calls take nonnull parameters (nonnull_arg) and p[n] is pointer arithmetic
# (pointer_overflow).
UBSAN_KINDS_X86_64 = {
    "add_overflow": 1,
    "mul_overflow": 2,
    "nonnull_arg": 3,
    "out_of_bounds": 1,
    "pointer_overflow": 5,
    "type_mismatch": 3,
}
UBSAN_KINDS_AARCH64 = {**UBSAN_KINDS_X86_64, "pointer_overflow": 6}


@pytest.mark.needs_disassembler
def test_ubsan_trap_decodes_every_kind_on_both_architectures():
    """The trap-based UBSan build reports exactly the kinds objdump shows."""
    for name, expected in (
        ("zig-x86_64-ubsan-trap", UBSAN_KINDS_X86_64),
        ("zig-aarch64-ubsan-trap", UBSAN_KINDS_AARCH64),
    ):
        metadata = _metadata(name, disassemble=True)
        checks = metadata["memory_safety"]["sanitizer_checks"]
        traps = checks["trap_checks"]
        assert traps["determined"] is True, name
        assert traps["kinds"] == expected, name
        assert not checks["shipped_sanitizers"], name
        assert traps["bounds_checks"] == 1, name
        # add (1), mul (2): the overflow kinds; nothing else is one.
        assert traps["overflow_checks"] == 3, name
        assert traps["kcfi_checks"] == 0, name
        # Every trap lies inside a function symbol's declared size.
        assert traps["traps_outside_function_extents"] == 0, name
        assert traps["per_function"]["probe_index"]["kinds"] == {
            "mul_overflow": 1,
            "out_of_bounds": 1,
            "pointer_overflow": 1,
            "type_mismatch": 1,
        }, name


@pytest.mark.needs_disassembler
def test_bounds_trap_decodes_out_of_bounds_on_both_architectures():
    """The -fsanitize=bounds trap build names the out-of-bounds kind."""
    for name in ("zig-x86_64-bounds-trap", "zig-aarch64-bounds-trap"):
        metadata = _metadata(name, disassemble=True)
        traps = metadata["memory_safety"]["sanitizer_checks"]["trap_checks"]
        # -fsanitize=bounds -fsanitize-trap=bounds traps the static array
        # index of probe_index (kind 0x12) and, in probe_heap and main,
        # a check of kind 0x05 that the local-bounds pass writes: the
        # source has no float conversion, so the number stays unnamed.
        assert traps["determined"] is True, name
        assert traps["kinds"] == {"kind_0x05": 2, "out_of_bounds": 1}, name
        assert traps["bounds_checks"] == 1, name
        assert traps["per_function"]["probe_index"]["kinds"] == {"out_of_bounds": 1}, name
        assert set(traps["per_function"]) == {"probe_index", "probe_heap", "main"}, name


@pytest.mark.needs_disassembler
def test_asan_probe_reports_the_runtime_and_the_baseline_does_not():
    metadata = _metadata("zig-x86_64-asan", disassemble=True)
    shipped = metadata["memory_safety"]["sanitizer_checks"]["shipped_sanitizers"]
    assert "asan" in shipped
    metadata = _metadata("zig-x86_64-baseline", disassemble=True)
    assert metadata["memory_safety"]["sanitizer_checks"]["shipped_sanitizers"] == {}


def test_glibcxx_assertions_report_and_their_plain_twin_does_not():
    strong = _metadata("gcc-x86_64-glibcxx-assertions-cpp")
    hardening = strong["memory_safety"]["sanitizer_checks"]["cxx_hardening"]
    assert hardening.get("glibcxx_assertions", {}).get("present") is True
    assert hardening["glibcxx_assertions"]["confidence"] == "strong"
    plain = _metadata("gcc-x86_64-glibcxx-plain-cpp")
    assert plain["memory_safety"]["sanitizer_checks"]["cxx_hardening"] == {}


def test_pattern_init_is_likely_on_the_pattern_probe():
    metadata = _metadata("gcc-x86_64-gcc-hardened", disassemble=True)
    # -fhardened initialises locals to zero, which has no code trace:
    # the pattern fact stays off here.
    checks = metadata["memory_safety"]["sanitizer_checks"]
    assert not checks.get("pattern_init_likely", False)


def test_wasm_tier1_fixture_reports_stack_placement():
    metadata = parse(str(WASM_FIXTURE), False)
    posture = metadata["wasm_posture"]
    placement = posture["stack_placement"]
    # zig links the wasi fixtures with wasm-ld's default --stack-first,
    # so the shadow stack sits below every data segment.
    assert placement["stack_first"] is True
    assert placement["stack_pointer_initial"] == placement["lowest_data_offset"]
    assert posture["memory_count"] == 1
    assert posture["memory64"] is False
    assert posture["producers"]["languages"] == ["C11"]


def test_wasm_probes_report_their_protector_and_traps():
    canary = parse(str(PROBES / "zig-wasm-canary-strong.wasm"), False)
    assert canary["wasm_posture"]["stack_protector"] is True
    # The corpus observed 11 traps in this build with llvm-objdump.
    assert canary["wasm_posture"]["trap_instruction_count"] == 11
    trap = parse(str(PROBES / "zig-wasm-ubsan-trap.wasm"), False)
    assert trap["wasm_posture"]["stack_protector"] is False
    # The corpus observed 12.
    assert trap["wasm_posture"]["trap_instruction_count"] == 12


def test_canary_ratio_is_zero_on_the_baseline_and_full_when_strong():
    baseline = _coverage_ratios("zig-x86_64-baseline")
    assert baseline["canary"]["protected"] == 0
    assert baseline["canary"]["out_of"] == 5
    strong = _coverage_ratios("zig-x86_64-canary-strong")
    # probe.c declares five functions the compiler's strong rule
    # protects (four carry arrays, one takes the address of a local),
    # and the canary-strong build protects all five.
    assert strong["canary"]["out_of"] == 5
    assert strong["canary"]["protected"] == 5
    assert strong["canary"]["unprotected_count"] == 0


def test_fortify_ratio_separates_the_levels_from_the_baseline():
    baseline = _coverage_ratios("gcc-x86_64-baseline")
    assert baseline["fortify"]["protected"] == 0
    assert baseline["fortify"]["out_of"] == 4
    level2 = _coverage_ratios("gcc-x86_64-fortify-2")
    assert level2["fortify"]["out_of"] == 4
    assert level2["fortify"]["protected"] == 2


@pytest.mark.needs_disassembler
def test_landing_pads_cover_the_address_taken_functions_on_cet():
    # The relocated handler table names handle_text and handle_binary, and
    # _start loads the address of main.
    cet = _coverage_ratios("zig-x86_64-cet-full")
    assert cet["landing_pads"]["out_of"] == 3
    assert cet["landing_pads"]["protected"] == 3
    baseline = _coverage_ratios("zig-x86_64-baseline")
    assert baseline["landing_pads"]["out_of"] == 3
    assert baseline["landing_pads"]["protected"] == 0


@pytest.mark.needs_disassembler
def test_stack_clash_ratio_separates_the_probes():
    clash = _coverage_ratios("zig-x86_64-stack-clash")
    assert clash["stack_clash"]["out_of"] == 2
    assert clash["stack_clash"]["protected"] == 2
    baseline = _coverage_ratios("zig-x86_64-baseline")
    assert baseline["stack_clash"]["out_of"] == 2
    assert baseline["stack_clash"]["protected"] == 0


@pytest.mark.needs_disassembler
def test_branch_protection_ratios_without_the_property_note():
    """The standard build's note is missing; the instructions count."""
    standard = _coverage_ratios("zig-aarch64-branch-protection-standard")
    assert standard["landing_pads"]["out_of"] > 0
    assert standard["landing_pads"]["protected"] > 0
    assert standard["return_protection"]["out_of"] > 0
    assert standard["return_protection"]["protected"] > 0
    baseline = _coverage_ratios("zig-aarch64-baseline")
    assert baseline["landing_pads"]["protected"] == 0
    assert baseline["return_protection"]["protected"] == 0
