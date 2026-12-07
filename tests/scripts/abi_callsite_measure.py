#!/usr/bin/env python3
"""Measure call-site argument recovery against the bin01 fixture's constants.

The fixture ``src/binary/bin01_libc_call_sizes.c`` copies into fixed stack
buffers through libc calls whose size argument is a constant visible in the
source. This script reports, for every tier-1 ``plain-O0`` and ``plain-O2``
build of that fixture (and its stripped twin), whether the size argument
blint recovers at each ``memcpy``, ``snprintf``, ``read`` and ``fgets`` call
matches the constant the source names.

The expected value comes from two places that do not depend on blint:

- the call expression on the fixture's annotated source line, with
  ``sizeof`` resolved against the buffer declaration on the same function
  (every build of the fixture shares one source, so this is exact), and
- where the compiler emitted it, the DWARF call-site parameter
  (``DW_TAG_call_site_parameter`` with ``DW_AT_call_value``) at the call's
  return address, read with ``llvm-dwarfdump --debug-info``. Where it is
  present it is compared per call with the source constant and with the
  value blint recovered, and a call the measurement would count as inlined
  is checked against the DWARF call sites, which name every call the
  compiler kept.

Per build the script counts calls found, sizes recovered, recovered and
equal to the expected value, recovered and different (each one listed with
the call site), and calls not recovered together with the analysis method
blint recorded for the caller (``dataflow``, ``no_abi``, ``no_cfg`` and so
on). Functions per method value are counted over the same build, so the
numbers show where each architecture stops.

``--baseline`` dumps the exported ``call_site_arguments`` block (entries and
coverage counters) for the binaries named on the command line as sorted
JSON; ``--compare`` diffs a re-run against such a file. Entries are compared
exactly, coverage counters only through the counts they carry.

Usage::

    python tests/scripts/abi_callsite_measure.py --corpus CORPUS --output report.json
    python tests/scripts/abi_callsite_measure.py --baseline out.json BIN [BIN ...]
    python tests/scripts/abi_callsite_measure.py --compare out.json BIN [BIN ...]
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import lief

from blint.lib.abi import extract_evidence, resolve_convention
from blint.lib.absint import (
    pure_thunk_map,
    recover_call_site_arguments_with_method,
)
from blint.lib.binary import parse

# llvm-dwarfdump is an analysis tool, never a blint runtime dependency; it is
# looked up on PATH first and falls back to the common Homebrew LLVM prefix.
_DWARFDUMP_FALLBACK = Path("/opt/homebrew/opt/llvm/bin/llvm-dwarfdump")
DWARFDUMP = shutil.which("llvm-dwarfdump") or (
    str(_DWARFDUMP_FALLBACK) if _DWARFDUMP_FALLBACK.exists() else ""
)

FIXTURE_SOURCE = Path("src/binary/bin01_libc_call_sizes.c")

# The callees whose size argument is measured, with the 0-based position of
# that argument in every convention blint models.
MEASURED_CALLEES = {
    "memcpy": 2,
    "snprintf": 1,
    "read": 2,
    "fgets": 1,
}

_CALL_RE = re.compile(
    r"\b(memcpy|snprintf|read|fgets)\s*\(([^;]*)\)\s*;?\s*/\*\s*@(?:expect|nofinding)"
)
_DECL_RE = re.compile(r"\b(?:char|unsigned char)\s+(\w+)\s*\[\s*(\d+)\s*\]")


def _normalise_callee(name: str) -> str:
    """The bare libc name behind a versioned or underscored callee name."""
    bare = str(name or "").split("@")[0].lstrip("_")
    # glibc on ppc64le routes the printf family through IEEE binary128
    # long-double variants (``__snprintfieee128``); the size argument sits
    # where the plain function's does.
    return bare.removesuffix("ieee128")


def _eval_size(expression: str, buffer_sizes: dict[str, int]) -> int | None:
    """Evaluate the size argument text against the function's buffer sizes."""
    text = expression.strip()
    sizes = dict(buffer_sizes)
    match = re.fullmatch(r"sizeof\s*\(\s*(\w+)\s*\)", text)
    if match:
        return sizes.get(match.group(1))
    match = re.fullmatch(r"sizeof\s*\(\s*(\w+)\s*\)\s*-\s*1", text)
    if match and match.group(1) in sizes:
        return sizes[match.group(1)] - 1
    if re.fullmatch(r"\d+", text):
        return int(text)
    return None


def expected_sizes_from_source(source: Path) -> dict[str, dict[str, int]]:
    """Read the fixture source and collect each caller's expected size.

    Returns ``{caller function name: {callee: expected size}}`` keyed by the
    function name blint reports, matched case-insensitively by substring.
    """
    expected: dict[str, dict[str, int]] = {}
    current = ""
    buffers: dict[str, int] = {}
    for line in source.read_text().splitlines():
        if opened := re.match(r"^\w[\w\s\*]*?\b(\w+)\s*\(", line):
            current = opened.group(1)
            buffers = {}
        if declaration := _DECL_RE.search(line):
            buffers[declaration.group(1)] = int(declaration.group(2))
        for match in _CALL_RE.finditer(line):
            callee = match.group(1)
            arguments = [part.strip() for part in match.group(2).split(",")]
            position = MEASURED_CALLEES[callee]
            if position >= len(arguments):
                continue
            value = _eval_size(arguments[position], buffers)
            if value is not None:
                expected.setdefault(current.lower(), {})[callee] = value
    return expected


def _function_name_by_address(func_data: dict) -> str | None:
    """The function's start address as an int, or None."""
    try:
        return int(str(func_data.get("address") or ""), 16)
    except ValueError:
        return None


# DWARF register numbers to the operand model's register families. x86-64
# follows the AMD64 psABI numbering (figure 3.36); every other modelled
# architecture numbers its general-purpose registers in order.
_X86_64_DWARF_REGISTERS = (
    "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)
_DWARF_REG_RE = re.compile(r"DW_OP_reg(\d+)\b")
_DWARF_CONST_RE = re.compile(r"^\(?DW_OP_(?:lit(\d+)|const\d?[us]\s+(-?(?:0x[0-9a-fA-F]+|\d+)))\)?$")


def _dwarf_register_family(number: int, target: str) -> str | None:
    lowered = target.lower()
    if lowered.startswith("x86_64"):
        return _X86_64_DWARF_REGISTERS[number] if number < 16 else None
    if lowered.startswith(("aarch64", "arm64", "riscv")):
        return f"x{number}" if number < 32 else None
    if lowered.startswith(("arm", "thumb", "mips", "ppc", "powerpc")):
        return f"r{number}" if number < 32 else None
    return None


def _dwarf_constant(text: str) -> int | None:
    """The integer a DW_AT_call_value expression names, when it is a literal."""
    match = _DWARF_CONST_RE.match(text.strip())
    if not match:
        return None
    if match.group(1) is not None:
        return int(match.group(1))
    return int(match.group(2), 0)


def _dwarf_path(debug_file: Path) -> Path:
    if debug_file.suffix == ".dylib" and debug_file.with_suffix(".dylib.dSYM").is_dir():
        bundle = debug_file.with_suffix(".dylib.dSYM")
        return bundle / "Contents/Resources/DWARF" / debug_file.name
    return debug_file


def dwarf_call_values(debug_file: Path, target: str, argument_registers) -> tuple[dict, dict]:
    """Read the constant call-site parameters LLVM's dwarfdump reports.

    Returns ``(evidence, values)``: ``values`` maps ``(caller, callee)`` to
    ``{argument position: constant}`` for every ``DW_TAG_call_site_parameter``
    whose location is an integer argument register of the build's
    convention and whose ``DW_AT_call_value`` is a literal. This is the
    compiler's own statement of the value at the call, independent of blint
    and of the source parser.
    """
    evidence = {"available": False, "call_site_parameters": 0, "constant_values": 0}
    values: dict[tuple[str, str], dict[int, int]] = {}
    if not DWARFDUMP:
        evidence["tool"] = "llvm-dwarfdump not found"
        return evidence, values
    dwarf_path = _dwarf_path(debug_file)
    if not dwarf_path.exists():
        evidence["tool"] = "no DWARF found"
        return evidence, values
    try:
        result = subprocess.run(
            [DWARFDUMP, "--debug-info", str(dwarf_path)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        evidence["tool"] = f"dwarfdump failed: {error}"
        return evidence, values
    registers = tuple(argument_registers or ())
    caller = ""
    callee = ""
    tag = ""
    location: int | None = None
    pending_subprogram = False
    for raw in result.stdout.splitlines():
        line = raw.strip()
        if re.match(r"^(?:0x[0-9a-fA-F]+:\s+)?(?:DW_TAG_\w+|NULL)\b", line):
            tag = line.split("DW_TAG_", 1)[1].split()[0] if "DW_TAG_" in line else ""
            pending_subprogram = tag == "subprogram"
            if tag == "call_site":
                callee = ""
            location = None
            continue
        if line.startswith("DW_AT_name") and pending_subprogram:
            caller = line.split('("', 1)[1].rsplit('")', 1)[0] if '("' in line else ""
            pending_subprogram = False
        elif line.startswith("DW_AT_call_origin") and tag == "call_site":
            quoted = re.search(r'"([^"]+)"', line)
            callee = _normalise_callee(quoted.group(1)) if quoted else ""
            if caller and callee:
                values.setdefault((caller.lower(), callee), {})
        elif line.startswith("DW_AT_location") and tag == "call_site_parameter":
            evidence["call_site_parameters"] += 1
            match = _DWARF_REG_RE.search(line)
            family = _dwarf_register_family(int(match.group(1)), target) if match else None
            location = registers.index(family) if family in registers else None
        elif line.startswith("DW_AT_call_value") and tag == "call_site_parameter":
            evidence["constant_values"] += 1
            body = line.split("(", 1)[1].rsplit(")", 1)[0] if "(" in line else ""
            constant = _dwarf_constant(body)
            if location is not None and constant is not None and caller and callee:
                values.setdefault((caller.lower(), callee), {})[location] = constant
    evidence["available"] = evidence["call_site_parameters"] > 0
    evidence["constant_arguments_read"] = sum(len(item) for item in values.values())
    return evidence, values


def measure_binary(
    path: Path, expected: dict[str, dict[str, int]], truth: dict, debug_file: Path | None = None
) -> dict:
    """Measure one build; the shape is the report's per-binary entry.

    ``debug_file`` is the build carrying DWARF (the unstripped binary or its
    dSYM, also for a stripped twin); its call-site parameters are compared
    per call with the source constant and with what blint recovered.
    """
    metadata = parse(str(path), disassemble=True)
    # The convention lookup reads the same ELF evidence the product path
    # threads through blint.lib.binary.
    evidence = extract_evidence(lief.parse(str(path)))
    convention, _ = resolve_convention(
        metadata.get("binary_type", ""), metadata.get("llvm_target_tuple", ""), evidence
    )
    dwarf_evidence, dwarf_values = dwarf_call_values(
        debug_file or path,
        metadata.get("llvm_target_tuple", ""),
        convention.integer_argument_registers if convention else (),
    )
    functions = metadata.get("disassembled_functions") or {}
    # The truth file names each fixture function by address range, which is
    # how nameless (zig PE) and stripped builds stay measurable: the caller
    # is identified by where it starts, never by a name blint derived. A
    # truth low can sit a few bytes past the disassembled start (Apple's
    # line-derived lows land after the prologue's first instruction), so the
    # caller is the function with the greatest start at or below the low.
    truth_entries = [
        (entry["name"], int(entry["low"], 16))
        for entry in truth.get("functions") or []
        if entry.get("low")
    ]
    starts = sorted(
        {
            int(str(func_data.get("address") or "0x0"), 16)
            for func_data in functions.values()
            if isinstance(func_data, dict)
        }
    )

    def caller_for(low: int) -> tuple[str, str] | None:
        for func_key, func_data in functions.items():
            if not isinstance(func_data, dict):
                continue
            start = int(str(func_data.get("address") or "0x0"), 16)
            if low - 64 <= start <= low:
                greater = [other for other in starts if other > start]
                if not greater or greater[0] > low:
                    return func_key, str(func_data.get("name") or "")
        return None

    report: dict = {
        "path": str(path),
        "target": metadata.get("llvm_target_tuple", ""),
        "format": metadata.get("binary_type", ""),
        "functions_total": len(functions),
        "methods": {},
        "calls": [],
        "counts": {
            "calls_found": 0,
            "sizes_recovered": 0,
            "recovered_equal": 0,
            "recovered_different": 0,
            "not_recovered": 0,
            "calls_absent": 0,
            "callee_unresolved": 0,
            "dwarf_constant": 0,
            "dwarf_equal_source": 0,
            "dwarf_different_source": 0,
            "recovered_different_dwarf": 0,
            "absent_but_dwarf_call_site": 0,
        },
        "dwarf_call_site_parameters": dwarf_evidence,
    }

    def note_dwarf(entry: dict, caller_name: str, callee_name: str, position: int) -> None:
        """Attach the compiler's own value for this call and count agreement."""
        site = dwarf_values.get((caller_name.lower(), callee_name))
        if site is None:
            return
        entry["dwarf_call_site"] = True
        if position not in site:
            return
        value = site[position]
        entry["dwarf"] = value
        report["counts"]["dwarf_constant"] += 1
        if value == entry["expected"]:
            report["counts"]["dwarf_equal_source"] += 1
        else:
            report["counts"]["dwarf_different_source"] += 1
        recovered_value = entry.get("recovered")
        if recovered_value is not None and recovered_value != value:
            report["counts"]["recovered_different_dwarf"] += 1
    thunks = pure_thunk_map(functions, metadata.get("llvm_target_tuple", ""))
    methods: Counter = Counter()
    per_function: dict[tuple[str, str], tuple[list[dict], str]] = {}
    for func_key, func_data in functions.items():
        if not isinstance(func_data, dict):
            continue
        records, method = recover_call_site_arguments_with_method(
            func_data,
            metadata.get("llvm_target_tuple", ""),
            metadata.get("binary_type", ""),
            thunks=thunks,
            evidence=evidence,
        )
        methods[method] += 1
        per_function[func_key] = (records, method)
    for truth_name, low in truth_entries:
        caller_sizes = expected.get(truth_name.lower())
        if not caller_sizes:
            continue
        found = caller_for(low)
        if found is None:
            # The build dropped or merged the function entirely.
            for callee, expected_value in sorted(caller_sizes.items()):
                report["counts"]["calls_absent"] += 1
                report["calls"].append(
                    {
                        "caller": truth_name,
                        "callee": callee,
                        "expected": expected_value,
                        "reason": "caller_not_disassembled",
                    }
                )
            continue
        func_key, caller = found
        records, method = per_function[func_key]
        for callee, expected_value in sorted(caller_sizes.items()):
            position = MEASURED_CALLEES[callee]
            matching = [
                record for record in records if _normalise_callee(record.get("callee") or "") == callee
            ]
            report["counts"]["calls_found"] += 1
            if not matching:
                if method != "dataflow":
                    # The caller itself was not analysed (no ABI, no CFG, cap
                    # hit): the call is found but nothing was attempted.
                    report["counts"]["not_recovered"] += 1
                    report["calls"].append(
                        {
                            "caller": truth_name,
                            "callee": callee,
                            "argument_position": position,
                            "expected": expected_value,
                            "method": method,
                            "reason": f"method={method}",
                        }
                    )
                    continue
                unresolved = [record for record in records if not record.get("callee")]
                if unresolved:
                    # The call is there but the disassembler named no callee,
                    # so the size cannot be attributed to it.
                    report["counts"]["callee_unresolved"] += 1
                    report["counts"]["not_recovered"] += 1
                    report["calls"].append(
                        {
                            "caller": truth_name,
                            "callee": None,
                            "argument_position": position,
                            "expected": expected_value,
                            "method": method,
                            "reason": "callee_unresolved",
                        }
                    )
                else:
                    report["counts"]["calls_absent"] += 1
                    absent = {
                        "caller": truth_name,
                        "callee": callee,
                        "expected": expected_value,
                        "reason": "call_absent_inlined_or_optimised",
                    }
                    note_dwarf(absent, truth_name, callee, position)
                    if absent.get("dwarf_call_site"):
                        # The compiler says the call is there: "absent" would
                        # hide a naming or matching gap.
                        report["counts"]["absent_but_dwarf_call_site"] += 1
                    report["calls"].append(absent)
                continue
            for record in matching:
                arguments = record.get("arguments") or []
                recovered = arguments[position] if position < len(arguments) else None
                entry = {
                    "caller": truth_name,
                    "callee": record.get("callee"),
                    "argument_position": position,
                    "line": record.get("line"),
                    "instruction": record.get("instruction"),
                    "recovered": recovered,
                    "expected": expected_value,
                    "method": method,
                }
                note_dwarf(entry, truth_name, callee, position)
                if recovered is None:
                    report["counts"]["not_recovered"] += 1
                else:
                    report["counts"]["sizes_recovered"] += 1
                    if recovered == expected_value:
                        report["counts"]["recovered_equal"] += 1
                    else:
                        report["counts"]["recovered_different"] += 1
                report["calls"].append(entry)
    report["methods"] = dict(sorted(methods.items()))
    return report


def discover_builds(corpus: Path) -> list[tuple[Path, Path, dict]]:
    """The tier-1 plain-O0/plain-O2 gcc/zig/apple builds, with their truth.

    Each entry is ``(binary, debug file for DWARF, truth dict)``; both the
    unstripped build and its stripped twin are returned, sharing one truth
    file, with the stripped twin compared against the unstripped build's
    DWARF (its own bytes carry none).
    """
    builds: list[tuple[Path, Path, dict]] = []
    truth_root = corpus / "manifests/truth"
    for truth_path in sorted(truth_root.glob("*/**/binary__bin01_libc_call_sizes.json")):
        parts = truth_path.relative_to(truth_root).parts
        toolchain = parts[0]
        if toolchain not in ("gcc", "zig", "apple"):
            continue
        if parts[-2] not in ("plain-O0", "plain-O2"):
            continue
        truth = json.loads(truth_path.read_text())
        binary = corpus / truth["binary"]
        stripped = corpus / truth.get("stripped", "")
        debug_file = corpus / truth.get("debug_file", truth["binary"])
        if binary.is_file():
            builds.append((binary, debug_file, truth))
        if stripped.is_file():
            builds.append((stripped, debug_file, {**truth, "stripped_twin": True}))
    return builds


def baseline(paths: list[str], output: Path) -> None:
    """Dump the exported call_site_arguments block for the binaries named."""
    data: dict[str, dict] = {}
    for raw in paths:
        path = Path(raw)
        metadata = parse(str(path), disassemble=True)
        data[str(path)] = {
            "entries": metadata.get("call_site_arguments") or [],
            "coverage": metadata.get("call_site_arguments_coverage") or {},
        }
    output.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(f"wrote baseline for {len(data)} binaries to {output}")


def compare(paths: list[str], baseline_file: Path) -> int:
    """Compare the exported block against a baseline file; exit 1 on diff."""
    before = json.loads(baseline_file.read_text())
    differences = 0
    for raw in paths:
        path = Path(raw)
        if str(path) not in before:
            print(f"{path}: not in baseline")
            differences += 1
            continue
        metadata = parse(str(path), disassemble=True)
        entries = metadata.get("call_site_arguments") or []
        coverage = metadata.get("call_site_arguments_coverage") or {}
        old = before[str(path)]
        if json.dumps(entries, sort_keys=True) != json.dumps(old["entries"], sort_keys=True):
            print(f"{path}: ENTRIES DIFFER")
            differences += 1
        elif coverage != old.get("coverage"):
            print(f"{path}: coverage differs (entries identical)")
    print(f"{len(paths)} binaries compared, {differences} with entry differences")
    return 1 if differences else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, help="the corpus root")
    parser.add_argument("--source", type=Path, help="fixture source (default: <corpus>/src/...)")
    parser.add_argument("--output", type=Path, help="measurement report JSON")
    parser.add_argument("--baseline", type=Path, help="dump a call_site_arguments baseline")
    parser.add_argument("--compare", type=Path, help="compare against a baseline file")
    parser.add_argument("binaries", nargs="*", help="binaries for --baseline/--compare")
    args = parser.parse_args()

    if args.baseline:
        baseline(args.binaries, args.baseline)
        return 0
    if args.compare:
        return compare(args.binaries, args.compare)
    if not args.corpus or not args.output:
        parser.error("--corpus and --output are required for a measurement run")

    source = args.source or (args.corpus / FIXTURE_SOURCE)
    expected = expected_sizes_from_source(source)
    if not expected:
        print(f"no expected sizes parsed from {source}", file=sys.stderr)
        return 2

    report: dict = {"fixture": str(source), "expected": expected, "builds": []}
    totals: Counter = Counter()
    for path, debug_file, truth in discover_builds(args.corpus):
        build = measure_binary(path, expected, truth, debug_file)
        if truth.get("stripped_twin"):
            build["dwarf_call_site_parameters"]["note"] = (
                "stripped twin: DWARF belongs to the unstripped build"
            )
        report["builds"].append(build)
        for key, value in build["counts"].items():
            totals[key] += value
    report["totals"] = dict(sorted(totals.items()))
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    for build in report["builds"]:
        counts = build["counts"]
        label = "/".join(Path(build["path"]).parts[-5:-1])
        expected_source = "source-constant"
        if counts["dwarf_constant"]:
            expected_source += f"+dwarf({counts['dwarf_constant']})"
        print(
            f"{label:52s} target={build['target']:28s} found={counts['calls_found']} "
            f"recovered={counts['sizes_recovered']} equal={counts['recovered_equal']} "
            f"different={counts['recovered_different']} not={counts['not_recovered']} "
            f"absent={counts['calls_absent']} evidence={expected_source}"
            f" dwarf!=source={counts['dwarf_different_source']}"
            f" recovered!=dwarf={counts['recovered_different_dwarf']}"
            f" absent-but-dwarf={counts['absent_but_dwarf_call_site']}"
        )
    print(f"totals: {dict(sorted(totals.items()))}")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
