#!/usr/bin/env python3
"""Check the scorer against findings built from the truth files themselves.

Three synthetic runs, over one build (for example zig/linux-x86_64-gnu/plain-O2):

1. a perfect detector, one finding at the first address of every present
   label: recall and precision must be 100% and negative hits 0;
2. the same plus one finding on every present @nofinding line: negative hits
   must equal the number of those lines and the scorer must exit non-zero;
3. function-only findings (no address) named after each label's function:
   recall must be 100%.

For function-level labels (the Juliet tier of the full corpus, "line": null)
the perfect detector puts its finding at the start of the label's own code
(its ranges less any labelled function inlined into it), and the noisy run
puts one finding in every good function that has code of its own, so the
negative-hit count must equal the number of those functions.

The findings name the stripped binaries, so the stripped-to-truth path
mapping is exercised too.

    memsafe_selftest.py                                   # every build in the subset
    memsafe_selftest.py zig/linux-x86_64-gnu/plain-O2
    memsafe_selftest.py --index /path/to/corpus/manifests/truth-index.json zig/linux-x86_64-gnu/plain-O2

The scorer needs only the Python standard library, so this runs wherever
Python does.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

import memsafe_score


def builds_of(items: list[dict]) -> list[str]:
    """The `<toolchain>/<target>/<profile>-<opt>` of every build in an index."""
    found = set()
    for item in items:
        parts = item["binary"].replace("\\", "/").split("/")
        found.add("/".join(parts[-4:-1]))
    return sorted(found)


def synthetic_runs(items: list[dict], root: Path, build: str) -> dict:
    """The findings of the three runs for one build, the stripped binaries they
    name, and the counts the scorer must report."""
    chosen = [i for i in items if f"/{build}/" in i["binary"]]
    perfect: list[dict] = []
    with_neg: list[dict] = []
    by_fn: list[dict] = []
    neg_lines = fn_good_present = fn_good_nested = fn_bad_present = 0
    for item in chosen:
        truth = json.loads((root / item["truth"]).read_text(encoding="utf-8"))
        for e in truth["expected"]:
            if e["status"] != "present":
                continue
            if e["line"] is None:
                fn_bad_present += 1
                own = e.get("own_ranges") or e["ranges"]
                addr = own[0][0]
            else:
                addr = e["addresses"][0]
            perfect.append({"binary": item["stripped"], "address": addr, "cwe": e["cwe"], "rule": "oracle"})
            if e["functions"]:
                by_fn.append({"binary": item["stripped"], "function": e["functions"][0], "cwe": e["cwe"], "rule": "oracle"})
        for n in truth["negatives"]:
            if n["status"] != "present":
                continue
            if n["line"] is None:
                fn_good_present += 1
                if n.get("own_ranges"):
                    neg_lines += 1
                    with_neg.append({"binary": item["stripped"], "address": n["own_ranges"][0][0], "rule": "noisy"})
                else:
                    fn_good_nested += 1
                continue
            # An address the compiler shares with a labelled line cannot be a
            # negative-control hit; pick one that belongs to the good line only.
            own = n.get("own_addresses", [])
            if own:
                neg_lines += 1
                with_neg.append({"binary": item["stripped"], "address": own[0], "rule": "noisy"})
    return {
        "scanned": [i["stripped"] for i in chosen],
        "perfect": perfect,
        "with_negatives": with_neg,
        "function_only": by_fn,
        "negative_lines": neg_lines,
        "function_labels": (fn_bad_present, fn_good_present, fn_good_nested),
        "binaries": len(chosen),
    }


def score(index: Path, root: Path | None, findings: list[dict], scanned: list[str]) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as tmp:
        fpath = Path(tmp) / "f.json"
        spath = Path(tmp) / "scanned.txt"
        fpath.write_text(json.dumps(findings), encoding="utf-8")
        spath.write_text("\n".join(scanned) + "\n", encoding="utf-8")
        argv = [str(fpath), "--index", str(index), "--scanned", str(spath)]
        if root is not None:
            argv += ["--root", str(root)]
        status, report = memsafe_score.run(memsafe_score.parse_args(argv))
        return status, report[0]


def check_build(index: Path, root: Path | None, build: str) -> list[tuple[bool, str]]:
    """The three checks for one build, each as (passed, message)."""
    items = json.loads(index.read_text(encoding="utf-8"))
    base = memsafe_score.find_root(index, items, root)
    runs = synthetic_runs(items, base, build)
    if not runs["binaries"]:
        return [(False, f"no truth files for {build}")]
    results = []
    bad, good, nested = runs["function_labels"]
    if bad or good:
        results.append((True, f"function labels: bad present {bad}, good present {good} ({nested} made only of other labelled functions)"))
    status, line = score(index, root, runs["perfect"], runs["scanned"])
    results.append(
        (
            status == 0 and "recall 100.00%" in line and "precision 100.00%" in line and "negative-control hits 0" in line,
            f"perfect: {line}",
        )
    )
    status, line = score(index, root, runs["perfect"] + runs["with_negatives"], runs["scanned"])
    results.append((status != 0 and f"negative-control hits {runs['negative_lines']}" in line, f"with negatives: {line}"))
    status, line = score(index, root, runs["function_only"], runs["scanned"])
    results.append(("recall 100.00%" in line, f"function-only: {line}"))
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("builds", nargs="*", help="<toolchain>/<target>/<profile>-<opt>; default: every build in the index")
    ap.add_argument("--index", type=Path, default=memsafe_score.DATA / "truth-index.json")
    ap.add_argument("--root", type=Path, help="directory the paths in the index are relative to")
    args = ap.parse_args(argv)
    items = json.loads(args.index.read_text(encoding="utf-8"))
    builds = args.builds or builds_of(items)
    failures = 0
    for build in builds:
        print(build)
        for passed, message in check_build(args.index, args.root, build):
            print("  " + ("ok  " if passed else "FAIL"), message)
            failures += not passed
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
