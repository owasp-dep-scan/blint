#!/usr/bin/env python3
"""The memory-safety corpus gate: findings against a committed baseline.

The gate runs blint's memory-safety pass (the same runner
``--memory-safety`` drives) over one build, over the subset under
``tests/data/memory-safety``, or over a local checkout of the full
corpus, scores the findings with the corpus scorer, and compares
them with the committed baseline
(``tests/data/memory-safety/gate-baseline.json``).

It exits non-zero on any negative-control hit by a default-on rule
(or by any rule when no baseline is given), on a rise in a disabled
rule's negative-control hits over its baseline, on a default-on
rule's precision falling below 90%, on a fall in labels found, on a
rise in findings beyond the labels they found, or on a rise in functions not
assessed, cell by cell. Reviews
(BLINT-MS-API-001 and BLINT-MS-API-002) are counted apart: they are
filtered out before scoring and never enter detector precision.

    memsafe_gate.py                          # the subset, all builds
    memsafe_gate.py --build zig/linux-x86_64-gnu/plain-O2
    memsafe_gate.py path/to/one.so           # one build
    memsafe_gate.py --corpus ~/blint-memsafe-corpus
    memsafe_gate.py --corpus ~/blint-memsafe-corpus/out-coff --baseline none --cells
    memsafe_gate.py --write-baseline         # refresh the baseline file
    memsafe_gate.py --broken-memcpy          # proof: must fail

The corpus's tools/build_coff.py writes unlinked COFF objects and the DLLs
linked from them to out-coff, which is a corpus root of its own. Its objects
are the ``coff`` cells of the report. The committed baseline describes the
subset only and has none of them.

The gate does not run in CI. It runs on a maintainer's machine when
a memory-safety change needs measuring.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
SUBSET = HERE.parent / "data" / "memory-safety"
DEFAULT_BASELINE = SUBSET / "gate-baseline.json"
REVIEW_RULES = frozenset({"BLINT-MS-API-001", "BLINT-MS-API-002"})
PRECISION_FLOOR = 0.90

_SUMMARY_RE = re.compile(
    r"labels matched (\d+) of \d+ \(recall [\d.]+%\); findings (\d+), "
    r"precision ([\d.]+)%; negative-control hits (\d+); labels compiled out \d+; "
    r"findings on unknown binaries (\d+)"
)


def _load_scorer():
    """The corpus scorer module, loaded from this scripts directory."""
    path = HERE / "memsafe_score.py"
    spec = importlib.util.spec_from_file_location("memsafe_score_gate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _broken_memcpy_rule():
    """Register the test-only rule that fires on every memcpy-shaped call."""
    from blint.lib.memsafe.detectors import common
    from blint.lib.memsafe.model import Confidence, RuleMetadata, Severity
    from blint.lib.memsafe.registry import _RULES, register_rule

    if "BLINT-MS-COPY-099" in _RULES:
        return

    def detector(ctx):
        findings = []
        for observation in ctx.analysis.observations:
            entry = common.api_entry(ctx, observation.address)
            name = entry.name if entry is not None else common.bare(observation.call_name)
            if name in common.COPY_FAMILIES or (name or "").startswith("__memcpy"):
                trace = common.make_trace(ctx, observation.address)
                findings.append(
                    common.make_finding(
                        ctx,
                        "BLINT-MS-COPY-099",
                        121,
                        "Test-only rule: fires on every memcpy",
                        Severity.HIGH,
                        Confidence.HIGH,
                        observation.address,
                        trace,
                    )
                )
        return findings

    register_rule(
        RuleMetadata(
            "BLINT-MS-COPY-099",
            (121,),
            "COPY",
            "Test-only rule that fires on every memcpy (gate proof)",
            True,
        ),
        detector,
        needs_engine=True,
    )


def _truth_fields(root: Path, item: dict) -> dict:
    """The format, arch and opt a truth file names for one index entry."""
    data = json.loads((root / item["truth"]).read_text(encoding="utf-8"))
    return {
        "format": str(data.get("format") or ""),
        "arch": str(data.get("arch") or ""),
        "opt": str(data.get("opt") or ""),
    }


def _cells(root: Path, index_path: Path, builds: list[str]) -> dict[str, dict]:
    """Scanned binaries by absolute path, with their baseline cell fields."""
    items = json.loads(index_path.read_text(encoding="utf-8"))
    cells: dict[str, dict] = {}
    for item in items:
        rel = item["binary"]
        if builds and not any(f"/{build}/" in f"/{rel}" for build in builds):
            continue
        fields = _truth_fields(root, item)
        cells[str((root / rel).resolve())] = {**fields, "stripped": False}
        stripped_rel = item.get("stripped")
        if stripped_rel:
            cells[str((root / stripped_rel).resolve())] = {**fields, "stripped": True}
    return cells


def _run_pass(paths: list[str], debug_dirs: list[str] | None):
    """Run the memory-safety pass over ``paths``; findings and coverage per path."""
    from blint.lib.binary import parse
    from blint.lib.memsafe.runner import analyze_binary

    findings: list[dict] = []
    not_assessed: dict[str, int] = {}
    for path in paths:
        metadata = parse(path, True)
        report = analyze_binary(
            path,
            metadata,
            rules="all",
            min_confidence="low",
            debug_dirs=debug_dirs,
        )
        if report is None:
            continue
        for finding in report.findings:
            findings.append(
                {
                    "binary": path,
                    # The truth files of COFF objects number a place by its
                    # section and offset, because an object has no addresses.
                    "address": f"{finding.place.key if finding.place else finding.address:#x}",
                    "function": finding.function.name,
                    "cwe": f"CWE-{finding.cwe}",
                    "rule": finding.rule_id,
                    "confidence": finding.confidence.value,
                }
            )
        for record in report.coverage:
            not_assessed[path] = (
                not_assessed.get(path, 0) + record.functions_known - record.functions_analysed
            )
    return findings, not_assessed


def _score(scorer, findings, scanned, index_path: Path, root: Path, tmp: Path):
    """Score one filtered finding set; returns (summary dict, by-rows)."""
    findings_path = tmp / "findings.json"
    scanned_path = tmp / "scanned.txt"
    findings_path.write_text(json.dumps(findings), encoding="utf-8")
    scanned_path.write_text("\n".join(scanned) + ("\n" if scanned else ""))
    args = scorer.parse_args(
        [
            str(findings_path),
            "--index",
            str(index_path),
            "--root",
            str(root),
            "--scanned",
            str(scanned_path),
            "--by",
            "format",
            "--by",
            "arch",
            "--by",
            "opt",
        ]
    )
    _status, report = scorer.run(args)
    summary = {"labels_found": 0, "findings": 0, "precision": 0.0, "negatives": 0, "unknown": 0}
    rows: dict[tuple[str, str, str], dict] = {}
    match = _SUMMARY_RE.search(report[0]) if report else None
    if match:
        summary = {
            "labels_found": int(match.group(1)),
            "findings": int(match.group(2)),
            "precision": float(match.group(3)) / 100.0,
            "negatives": int(match.group(4)),
            "unknown": int(match.group(5)),
        }
    for line in report[2:]:
        if not line.startswith("  ") or " NEGATIVE " in line or "missed" in line:
            continue
        key = line[2:62].strip()
        numbers = line[62:].split()
        if not key or len(numbers) < 5 or not all(n.lstrip("-").isdigit() for n in numbers[:5]):
            continue
        parts = tuple(part.strip() for part in key.split(" / "))
        if len(parts) != 3:
            continue
        rows[parts] = {
            "labels_found": int(numbers[0]),
            "labels_missed": int(numbers[1]),
            "findings": int(numbers[2]),
            "negative_hits": int(numbers[3]),
        }
    return summary, rows


def gate(paths, index_path: Path, root: Path, cells: dict, baseline: dict | None,
         scorer, tmp: Path, *, strict_baseline: bool) -> tuple[int, list[str], dict]:
    """Run the pass, score per rule, and compare with the baseline."""
    from blint.lib.memsafe.registry import registered_rules

    lines: list[str] = ["memory-safety gate"]
    failures: list[str] = []
    findings, not_assessed = _run_pass(paths, None)
    reviews = [f for f in findings if f["rule"] in REVIEW_RULES]
    detector_findings = [f for f in findings if f["rule"] not in REVIEW_RULES]
    reviewed = Counter()
    for finding in reviews:
        reviewed[finding["binary"]] += 1
    registered = registered_rules()
    # Per (format, arch, opt, stripped): not-assessed and review counts.
    cell_extra: dict[tuple, dict] = defaultdict(lambda: {"not_assessed": 0, "reviews": 0})
    for path in paths:
        cell = cells.get(path)
        if cell is None:
            continue
        key = (cell["format"], cell["arch"], cell["opt"], cell["stripped"])
        cell_extra[key]["not_assessed"] += not_assessed.get(path, 0)
        cell_extra[key]["reviews"] += reviewed.get(path, 0)

    current: dict[tuple, dict] = {}
    all_scanned = [p for p in paths if p in cells]
    stripped_scanned = [p for p in all_scanned if cells[p]["stripped"]]
    plain_scanned = [p for p in all_scanned if not cells[p]["stripped"]]
    for rule_id in sorted(registered):
        rule_findings = [f for f in detector_findings if f["rule"] == rule_id]
        summary, _rows = _score(
            scorer, rule_findings, all_scanned, index_path, root, tmp
        )
        default_on = registered[rule_id].metadata.default_enabled
        # Precision comes from the stripped-split runs: scoring both
        # twins against one truth file would count each label once
        # but its findings twice.
        split_matched = 0
        split_findings = 0
        split_rows: dict[tuple, dict] = {}
        for stripped in (False, True):
            scanned = stripped_scanned if stripped else plain_scanned
            subset = [
                f for f in rule_findings if cells.get(f["binary"], {}).get("stripped") is stripped
            ]
            split_summary, rows = _score(scorer, subset, scanned, index_path, root, tmp)
            split_matched += round(split_summary["precision"] * split_summary["findings"])
            split_findings += split_summary["findings"]
            split_rows[stripped] = rows
        precision = split_matched / split_findings if split_findings else 0.0
        lines.append(
            f"  {rule_id}: labels {summary['labels_found']}, findings {split_findings}, "
            f"precision {precision:.2%}, negative hits {summary['negatives']}"
        )
        # A default-on rule may never touch a negative control. A rule
        # that ships disabled carries its measured hits in the baseline,
        # and the per-cell comparison below fails it when they rise.
        if summary["negatives"] and (default_on or baseline is None):
            failures.append(f"{rule_id}: {summary['negatives']} negative-control hit(s)")
        if default_on and split_findings and precision < PRECISION_FLOOR:
            failures.append(
                f"{rule_id}: default-on precision {precision:.2%} is below "
                f"the {PRECISION_FLOOR:.0%} floor ({split_findings} findings)"
            )
        for stripped in (False, True):
            rows = split_rows[stripped]
            for (fmt, arch_name, opt), row in rows.items():
                key = (rule_id, fmt, arch_name, opt, stripped)
                current[key] = {
                    "rule": rule_id,
                    "format": fmt,
                    "arch": arch_name,
                    "opt": opt,
                    "stripped": stripped,
                    "labels_found": row["labels_found"],
                    "labels_missed": row["labels_missed"],
                    "findings": row["findings"],
                    "negative_hits": row["negative_hits"],
                    "not_assessed": cell_extra[(fmt, arch_name, opt, stripped)]["not_assessed"],
                    "reviews": cell_extra[(fmt, arch_name, opt, stripped)]["reviews"]
                    if rule_id in REVIEW_RULES
                    else 0,
                }
    lines.append(
        f"  reviews counted apart: {len(reviews)} finding(s) of "
        f"{', '.join(sorted(REVIEW_RULES))}"
    )
    if baseline is not None:
        base_entries = {
            (
                e["rule"],
                e["format"],
                e["arch"],
                e["opt"],
                bool(e["stripped"]),
            ): e
            for e in baseline.get("entries", [])
        }
        for key, entry in sorted(current.items()):
            old = base_entries.get(key)
            if old is None:
                if strict_baseline:
                    failures.append(f"{key}: no baseline entry (run with --write-baseline)")
                continue
            if entry["negative_hits"] > old["negative_hits"]:
                failures.append(f"{key}: negative hits rose {old['negative_hits']} -> {entry['negative_hits']}")
            if entry["labels_found"] < old["labels_found"]:
                failures.append(
                    f"{key}: labels found fell {old['labels_found']} -> {entry['labels_found']}"
                )
            unmatched = entry["findings"] - entry["labels_found"]
            old_unmatched = old["findings"] - old["labels_found"]
            if unmatched > old_unmatched:
                failures.append(
                    f"{key}: findings beyond the labels found rose {old_unmatched} -> {unmatched}"
                )
            if entry["labels_missed"] > old["labels_missed"]:
                failures.append(
                    f"{key}: labels missed rose {old['labels_missed']} -> {entry['labels_missed']}"
                )
            if entry["not_assessed"] > old["not_assessed"]:
                failures.append(
                    f"{key}: not assessed rose {old['not_assessed']} -> {entry['not_assessed']}"
                )
    lines.append("baseline entries: " + str(len(current)))
    return (1 if failures else 0), lines + [f"FAIL {failure}" for failure in failures], current


def _baseline_document(entries: list[dict]) -> dict:
    """The committed baseline, with every field documented."""
    return {
        "schema": "blint.memsafe.gate-baseline/1",
        "description": (
            "Per-rule memory-safety gate baseline over the subset under "
            "tests/data/memory-safety. One entry per (rule, format, arch, opt, "
            "stripped). Fields: rule (BLINT-MS id), format (elf/pe/macho/wasm), "
            "arch (x86_64/aarch64/arm/i386/... as the truth files spell it), opt "
            "(O0/O2), stripped (true for the stripped twin builds), labels_found "
            "(expected labels the rule's findings matched), labels_missed "
            "(present labels it did not), findings (findings the rule produced), "
            "negative_hits (findings on @nofinding lines or good_* functions; "
            "must stay 0), not_assessed (functions the pass did not assess in "
            "the cell, shared by every rule of the cell), reviews (API review "
            "findings counted apart from detector precision; 0 for detector "
            "rules). Update only in a change that explains the movement."
        ),
        "precision_floor_default_on": PRECISION_FLOOR,
        "entries": sorted(
            entries,
            key=lambda e: (
                e["rule"],
                e["format"],
                e["arch"],
                e["opt"],
                e["stripped"],
            ),
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", help="binaries to scan (default: the subset)")
    parser.add_argument("--subset", action="store_true", help="the subset under tests/data/memory-safety (default)")
    parser.add_argument("--corpus", type=Path, help="a local full-corpus checkout")
    parser.add_argument("--build", action="append", default=[], help="only this build key (repeatable)")
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE, help="the baseline to compare with; a file that does not exist compares with none")
    parser.add_argument("--cells", action="store_true", help="also print the counts of every rule by format, arch, opt and stripped")
    parser.add_argument("--write-baseline", action="store_true", help="write the baseline from this run")
    parser.add_argument("--broken-memcpy", action="store_true", help="register the test-only memcpy rule and require the gate to fail on it")
    args = parser.parse_args(argv)

    if args.broken_memcpy:
        _broken_memcpy_rule()

    if args.corpus is not None:
        root = args.corpus.resolve()
        index_path = root / "manifests" / "truth-index.json"
        strict = False
    else:
        root = SUBSET
        index_path = root / "truth-index.json"
        strict = not args.paths and not args.build
    if not index_path.exists():
        print(f"gate: no truth index at {index_path}", file=sys.stderr)
        return 2
    cells = _cells(root, index_path, args.build)
    if args.paths:
        paths = [str(Path(p).resolve()) for p in args.paths]
        for path in paths:
            if path not in cells:
                # A single explicit build: score it against the subset
                # index by synthesizing its cell from its truth entry.
                cells[path] = {"format": "", "arch": "", "opt": "", "stripped": "/stripped/" in path}
    else:
        paths = sorted(p for p in cells if Path(p).exists())
    if not paths:
        print("gate: no binaries to scan", file=sys.stderr)
        return 2
    baseline = None
    if args.baseline.exists() and not args.write_baseline:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    scorer = _load_scorer()
    with tempfile.TemporaryDirectory(prefix="memsafe-gate-") as tmp_name:
        status, lines, current = gate(
            paths, index_path, root, cells, baseline, scorer, Path(tmp_name),
            strict_baseline=strict,
        )
    print("\n".join(lines))
    if args.cells:
        print("rule / format / arch / opt / stripped: labels found, missed, findings, negative hits, not assessed")
        for _key, cell in sorted(current.items()):
            if cell["labels_found"] or cell["findings"]:
                name = f"{cell['rule']} / {cell['format']} / {cell['arch']} / {cell['opt']} / {'stripped' if cell['stripped'] else 'plain'}"
                print(
                    f"  {name:60s} {cell['labels_found']:5d} {cell['labels_missed']:5d} "
                    f"{cell['findings']:5d} {cell['negative_hits']:4d} {cell['not_assessed']:5d}"
                )
    if args.write_baseline:
        args.baseline.write_text(
            json.dumps(_baseline_document(list(current.values())), indent=1) + "\n",
            encoding="utf-8",
        )
        print(f"baseline written: {args.baseline} ({len(current)} entries)")
        return 0
    if args.broken_memcpy:
        # The proof holds only when the gate failed on the broken rule.
        failed_on_broken = any("BLINT-MS-COPY-099" in line for line in lines if line.startswith("FAIL"))
        print(f"broken-rule proof: {'gate failed on the negative controls as required' if failed_on_broken else 'GATE DID NOT FAIL ON THE BROKEN RULE'}")
        return 0 if failed_on_broken else 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
