#!/usr/bin/env python3
"""Score memory-safety findings on the compiled corpus against the truth files.

Findings are read from a JSON list or JSON Lines file. Each finding needs the
binary it is about and at least one location:

    {"binary": "stripped/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
     "address": "0x1a2c",            # optional, the instruction the finding is about
     "function": "bad_strcpy_param", # optional, used when there is no address
     "cwe": "CWE-120",               # optional; when present it must agree with the label
     "rule": "BLINT-MS-COPY-001",
     "confidence": "high"}

`binary` may be the unstripped or the stripped path; both share one truth file,
because stripping does not move code. A path is matched by its trailing
components, so a relative path, an absolute one, one with backslashes and one
with a drive letter all find the same entry. Addresses are the ones DWARF
uses: virtual addresses for ELF, Mach-O and PE, code-section offsets for
WebAssembly.

A finding matches a label when its address maps (through the build's line
table) to the labelled line, within --line-tolerance lines, or, for a finding
with only a function, when it names a function the labelled line compiled
into. A finding whose address maps to a @nofinding line, or a function-only
finding on a function named good_*, is a negative-control hit and fails the
run. Labels whose line the compiler removed ("absent") are left out of recall
and listed.

Function-level labels ("line": null, from the Juliet tier of the full corpus)
name functions instead of a line. A finding matches one when its address lies
in a range of one of the label's functions (out of line or inlined), or when
its `function` names one of them (plain name, linkage name, or the last part
of a qualified C++ name), and its CWE is in the label's family. One finding
inside an inlined bad helper matches the helper and the bad function around
it. A finding that matches no expected label and lies in, or names, a
function of a negative function label is a negative-control hit.

blint's own output can be scored directly: pass the `<name>-memory-safety.json`
documents blint writes, or the directories that hold them, in place of a
findings file. They are converted as memsafe_convert.py converts them, and the
binaries they cover become the scanned set (a binary blint could not assess is
not scored).

By default the index is the subset under tests/data/memory-safety. Pass
--index with the full corpus's manifests/truth-index.json to score that
instead; the paths inside an index are relative to --root, which defaults to
the index's directory, or its parent when the truth files are not found there.

    memsafe_score.py findings.json
    memsafe_score.py reports/ --by target --by opt
    memsafe_score.py findings.json --by target --by cwe --verbose
    memsafe_score.py findings.json --min-recall 0.5 --min-precision 0.9
    memsafe_score.py findings.json --index /path/to/corpus/manifests/truth-index.json --scanned scanned.txt
"""

from __future__ import annotations

import argparse
import bisect
import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data" / "memory-safety"

CWE_FAMILIES = [
    {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-124", "CWE-131", "CWE-193", "CWE-787", "CWE-805", "CWE-806"},
    {"CWE-119", "CWE-125", "CWE-126", "CWE-127", "CWE-129"},
    {"CWE-119", "CWE-121", "CWE-122", "CWE-129", "CWE-787", "CWE-680"},
    {"CWE-190", "CWE-191", "CWE-680", "CWE-131"},
    {"CWE-194", "CWE-195", "CWE-196", "CWE-197", "CWE-681"},
    {"CWE-415", "CWE-416", "CWE-825"},
    {"CWE-590", "CWE-761", "CWE-762", "CWE-763"},
    {"CWE-476", "CWE-690"},
    {"CWE-242", "CWE-676", "CWE-120"},
    {"CWE-457", "CWE-908", "CWE-909"},
    {"CWE-401", "CWE-772"},
    {"CWE-770", "CWE-789"},
]


def same_weakness(found: str | None, expected: str) -> bool:
    if not found:
        return True
    if found == expected:
        return True
    return any(found in fam and expected in fam for fam in CWE_FAMILIES)


def _converter():
    """The blint-document converter that sits beside this script."""
    spec = importlib.util.spec_from_file_location(
        "memsafe_convert", Path(__file__).with_name("memsafe_convert.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_findings(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def load_inputs(paths: list[Path]) -> tuple[list[dict], list[str] | None]:
    """Findings from findings files and blint documents, and the binaries the
    documents say were scanned (``None`` when no document was given, which is
    different from a document set that scanned nothing)."""
    convert = _converter()
    findings: list[dict] = []
    scanned: list[str] | None = None
    documents: list[Path] = []
    for path in paths:
        if path.is_dir():
            documents.append(path)
            continue
        text = path.read_text(encoding="utf-8")
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if convert.is_blint_document(data):
            documents.append(path)
        else:
            findings.extend(load_findings(path))
    if documents:
        more, seen = convert.convert_paths(documents)
        findings.extend(more)
        scanned = seen
    return findings, scanned


def norm_fn(name: str | None) -> str | None:
    if not name:
        return None
    return name[1:] if name.startswith("_") and not name.startswith("_Z") and not name.startswith("__") else name


def fn_names(name: str | None) -> set[str]:
    """The spellings a finding's function name may match: as given, without
    the Mach-O underscore, and the last part of a qualified C++ name."""
    if not name:
        return set()
    out = {name, norm_fn(name) or name}
    if "::" in name:
        out.add(name.rsplit("::", 1)[1].split("(")[0])
    return out


class FunctionLabel:
    def __init__(self, label: dict):
        self.label = label
        self.ranges = [(int(lo, 16), int(hi, 16)) for lo, hi, *_ in label.get("ranges", [])]
        self.names = set(label["functions"]) | set(label.get("linkage_names", []))

    def matches(self, loc: dict) -> bool:
        if loc["addr"] is not None and any(lo <= loc["addr"] < hi for lo, hi in self.ranges):
            return True
        return bool(fn_names(loc["f"].get("function")) & self.names) or (
            loc["addr"] is None and bool(fn_names(loc["fn"]) & self.names)
        )


class Truth:
    def __init__(self, data: dict):
        self.data = data
        self.rows = sorted(((int(a, 16), ln) for a, ln in data["rows"]), key=lambda r: r[0])
        self.row_addrs = [a for a, _ in self.rows]
        self.funcs = [(int(f["low"], 16), int(f["high"], 16), f["name"]) for f in data["functions"]]
        self.inlined = [(int(lo, 16), int(hi, 16), line) for lo, hi, line in data.get("inlined_calls", [])]

    def lines_at(self, addr: int) -> set[int]:
        """Every fixture line an address belongs to: the lines of the rows at
        the start of the range that covers it, and the call line of every
        inlined call whose range contains it. Rows of other files are kept
        with line 0, so an address in a header's inline function maps to no
        fixture line."""
        lines: set[int] = set()
        i = bisect.bisect_right(self.row_addrs, addr) - 1
        if i >= 0:
            start = self.row_addrs[i]
            while i >= 0 and self.row_addrs[i] == start:
                if self.rows[i][1] > 0:
                    lines.add(self.rows[i][1])
                i -= 1
        for lo, hi, line in self.inlined:
            if lo <= addr < hi:
                lines.add(line)
        return lines

    def function_at(self, addr: int) -> str | None:
        best = None
        for lo, hi, name in self.funcs:
            if lo <= addr < hi and (best is None or hi - lo < best[1] - best[0]):
                best = (lo, hi, name)
        return best[2] if best else None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("findings", type=Path, nargs="+", help="findings files, blint memory-safety documents or directories that hold them")
    ap.add_argument("--index", type=Path, default=DATA / "truth-index.json", help="truth index (default: the subset under tests/data/memory-safety)")
    ap.add_argument("--root", type=Path, help="directory the paths in the index are relative to (default: the index's directory or its parent)")
    ap.add_argument("--line-tolerance", type=int, default=1, help="lines a finding may sit from its label once exact matches are taken (default 1)")
    ap.add_argument("--by", action="append", default=[], help="target, toolchain, profile, opt, format, arch, cwe or needs")
    ap.add_argument("--only-scanned", action="store_true", help="score only binaries that have at least one finding or are listed in --scanned")
    ap.add_argument("--scanned", type=Path, help="file listing the binaries the run analysed, one per line")
    ap.add_argument("--min-recall", type=float)
    ap.add_argument("--min-precision", type=float)
    ap.add_argument("--verbose", action="store_true")
    return ap.parse_args(argv)


def normalise(path: str) -> str:
    """A path with forward slashes and no drive letter, so that `out\\stripped\\x`
    and `C:\\work\\out\\stripped\\x` read like `out/stripped/x`."""
    text = path.strip().replace("\\", "/")
    if len(text) >= 2 and text[1] == ":" and text[0].isalpha():
        text = text[2:]
    return text


class Index:
    """Maps a path as a detector reports it to its entry in the truth index."""

    def __init__(self, items: list[dict]):
        self.items = items
        self.by_name: dict[str, list[tuple[str, dict]]] = defaultdict(list)
        for item in items:
            for key in (item["binary"], item["stripped"]):
                self.by_name[key.rsplit("/", 1)[-1]].append((key, item))
        for candidates in self.by_name.values():
            candidates.sort(key=lambda c: -len(c[0]))
        self.cache: dict[str, dict | None] = {}

    def resolve(self, binary: str) -> dict | None:
        if binary in self.cache:
            return self.cache[binary]
        path = normalise(binary)
        found = None
        for key, item in self.by_name.get(path.rsplit("/", 1)[-1], []):
            if path == key or path.endswith("/" + key):
                found = item
                break
        self.cache[binary] = found
        return found


def find_root(index_path: Path, items: list[dict], root: Path | None) -> Path:
    if root is not None:
        return root
    for candidate in (index_path.parent, index_path.parent.parent):
        if items and (candidate / items[0]["truth"]).exists():
            return candidate
    return index_path.parent


def run(args: argparse.Namespace) -> tuple[int, list[str]]:
    """Score a run. Returns the exit status and the report lines, the first of
    which is the one-line summary."""
    items = json.loads(args.index.read_text(encoding="utf-8"))
    root = find_root(args.index, items, args.root)
    index = Index(items)
    resolve = index.resolve

    findings, document_scanned = load_inputs(args.findings)
    per_truth: dict[str, list[dict]] = defaultdict(list)
    unknown = 0
    for f in findings:
        item = resolve(f.get("binary", ""))
        if item is None:
            unknown += 1
            continue
        per_truth[item["truth"]].append(f)

    scanned: set[str] | None = None
    if args.scanned or document_scanned is not None:
        scanned = set()
        listed = args.scanned.read_text(encoding="utf-8").splitlines() if args.scanned else []
        for line in [*listed, *(document_scanned or [])]:
            item = resolve(line) if line.strip() else None
            if item:
                scanned.add(item["truth"])
    elif args.only_scanned:
        scanned = set(per_truth)

    groups: dict[tuple, list[int]] = defaultdict(lambda: [0, 0, 0, 0, 0, 0])  # tp, fn, findings, fp_neg, absent, findings matched
    misses: list[str] = []
    neg_hits: list[str] = []
    seen_truth = set()
    for item in items:
        tpath = item["truth"]
        if tpath in seen_truth:
            continue
        seen_truth.add(tpath)
        if scanned is not None and tpath not in scanned:
            continue
        data = json.loads((root / tpath).read_text(encoding="utf-8"))
        truth = Truth(data)
        located = []
        for f in per_truth.get(tpath, []):
            addr = int(f["address"], 16) if isinstance(f.get("address"), str) else f.get("address")
            lines = truth.lines_at(addr) if addr is not None else set()
            fn = norm_fn(f.get("function")) or (norm_fn(truth.function_at(addr)) if addr is not None else None)
            located.append({"f": f, "lines": lines, "addr": addr, "fn": fn, "used": False})
        neg_lines = {n["line"] for n in data["negatives"] if n["status"] == "present" and n["line"] is not None}

        def key_for(label: dict | None, data: dict = data) -> tuple:
            parts = []
            for dim in args.by:
                if dim in ("cwe", "needs"):
                    if label is None:
                        parts.append("-")
                    elif dim == "cwe":
                        parts.append(label["cwe"])
                    else:
                        parts.append(",".join(label["needs"]) or "-")
                else:
                    parts.append(data[dim])
            return tuple(parts)

        # Exact line matches first, then the tolerance window for labels
        # still unmatched, never using a finding that sits on a @nofinding
        # line, so a noisy finding on a good twin cannot stand in for a miss.
        status: dict[int, bool] = {}
        # Function-level labels: every finding inside (or naming) a labelled
        # function matches it, so nested labels share a finding.
        fn_neg = [FunctionLabel(n) for n in data["negatives"] if n["line"] is None and n["status"] == "present"]
        for idx, exp in enumerate(data["expected"]):
            if exp["line"] is not None or exp["status"] != "present":
                continue
            fl = FunctionLabel(exp)
            for loc in located:
                if same_weakness(loc["f"].get("cwe"), exp["cwe"]) and fl.matches(loc):
                    loc["used"] = True
                    loc.setdefault("label", exp)
                    status[idx] = True
        for tol in sorted({0, args.line_tolerance}):
            for idx, exp in enumerate(data["expected"]):
                if exp["line"] is None or exp["status"] != "present" or status.get(idx):
                    continue
                fns = {norm_fn(x) for x in exp["functions"]}
                for loc in located:
                    if loc["used"] or not same_weakness(loc["f"].get("cwe"), exp["cwe"]):
                        continue
                    if tol and loc["lines"] & neg_lines:
                        continue
                    near = bool(loc["lines"]) and any(abs(ln - exp["line"]) <= tol for ln in loc["lines"])
                    if not near and not (loc["addr"] is None and loc["fn"] in fns):
                        continue
                    loc["used"] = True
                    status[idx] = True
                    break
        for idx, exp in enumerate(data["expected"]):
            k = key_for(exp)
            if exp["status"] != "present":
                groups[k][4] += 1
            elif status.get(idx):
                groups[k][0] += 1
            else:
                groups[k][1] += 1
                where = exp["line"] if exp["line"] is not None else ",".join(exp["functions"]) + "()"
                misses.append(f"{data['binary']}: {data['source']}:{where} {exp['cwe']} {exp['kind']}")
        for loc in located:
            label = loc.get("label") or next((e for e in data["expected"] if e["line"] in loc["lines"]), None)
            k = key_for(label)
            groups[k][2] += 1
            groups[k][5] += int(loc["used"])
            exp_lines = {e["line"] for e in data["expected"] if e["line"] is not None}
            is_neg = (
                (not loc["used"] and bool(loc["lines"] & neg_lines) and not (loc["lines"] & exp_lines))
                or (loc["addr"] is None and not loc["used"] and (loc["fn"] or "").startswith("good"))
                or (not loc["used"] and any(n.matches(loc) for n in fn_neg))
            )
            if is_neg:
                groups[k][3] += 1
                neg_hits.append(
                    f"{data['binary']}: {loc['f'].get('rule')} at {loc['f'].get('address') or loc['fn']} -> "
                    f"{data['source']}:{sorted(loc['lines'])}"
                )

    tp = sum(g[0] for g in groups.values())
    fn = sum(g[1] for g in groups.values())
    nf = sum(g[2] for g in groups.values())
    neg = sum(g[3] for g in groups.values())
    absent = sum(g[4] for g in groups.values())
    # One finding matches one line label, but may match several nested
    # function labels, so precision counts findings that matched something.
    matched_findings = sum(g[5] for g in groups.values())
    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = matched_findings / nf if nf else 0.0
    report = [
        (
            f"labels matched {tp} of {tp + fn} (recall {recall:.2%}); findings {nf}, precision {precision:.2%}; "
            f"negative-control hits {neg}; labels compiled out {absent}; findings on unknown binaries {unknown}"
        )
    ]
    if args.by:
        report.append("  " + " / ".join(args.by) + ": tp fn findings negative-hits absent")
        for k, (a, b, c, d, e, _m) in sorted(groups.items()):
            report.append(f"  {' / '.join(k):60s} {a:5d} {b:5d} {c:6d} {d:4d} {e:4d}")
    if args.verbose:
        report.extend("  missed " + m for m in misses[:200])
    report.extend("  NEGATIVE " + h for h in neg_hits[:200])
    failed = neg > 0
    if args.min_recall is not None and recall < args.min_recall:
        failed = True
    if args.min_precision is not None and precision < args.min_precision:
        failed = True
    return (1 if failed else 0), report


def main(argv: list[str] | None = None) -> int:
    status, report = run(parse_args(argv))
    print("\n".join(report))
    return status


if __name__ == "__main__":
    sys.exit(main())
