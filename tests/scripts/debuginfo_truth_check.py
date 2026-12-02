#!/usr/bin/env python3
"""Check the debug-info reader against truth files derived by llvm-dwarfdump.

For every entry of a truth index this reads the unstripped binary with
blint.lib.debuginfo.read_debug_info and compares, against the truth file:

- the line-table rows, normalised the way truth.py normalises them: a row
  of the fixture's own file keeps its line, a row of any other file reads
  0, an end-of-sequence row reads 0, rows that share an address with the
  next row and are not statement starts are dropped, and runs of
  consecutive zero rows collapse to one;
- the function ranges, named the way truth.py names them (the linkage
  name when the DIE carries one, else the name, else the abstract
  origin's), restricted to functions that hold a fixture row;
- the inlined calls, restricted to those whose call site is in the
  fixture;
- every present label: each address the truth file gives must map back to
  the label's line through DebugInfo.address_to_line, in the fixture's
  file. shared-with-label negatives are checked on their own addresses
  only.

The repo subset (tests/data/memory-safety/truth-index.json) is checked
when no arguments are given. Pass --corpus DIR to check a corpus
checkout's manifests/truth-index.json instead, and --toolchain to
restrict it.

    python tests/scripts/debuginfo_truth_check.py
    python tests/scripts/debuginfo_truth_check.py --corpus ~/sandbox/blint-memsafe-corpus --toolchain gcc

The script prints one line per failing build and a summary of counts and
mismatch reasons; it exits nonzero when anything mismatched.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent  # tests/
sys.path.insert(0, str(HERE.parent))

from blint.lib.debuginfo import read_debug_info

MEMORY_SAFETY = HERE / "data" / "memory-safety"


def source_basename(source: str) -> str:
    """The fixture file's name, which is what file tables are matched by."""
    return source.rsplit("/", maxsplit=1)[-1]


def collapse_zero_runs(rows: list[list]) -> list[list]:
    """Runs of consecutive zero-line rows collapse to their first row.

    The earliest corpus truth files store the runs (end-of-sequence rows
    and other-file rows) that current truth.py collapses; normalising both
    sides the same way makes the two formats comparable.
    """
    out: list[list] = []
    for addr, line in rows:
        if line == 0 and out and out[-1][1] == 0:
            continue
        out.append([addr, line])
    return out


def normalised_rows(info, fixture_file: str) -> list[list]:
    """The reader's rows in truth.py's shape (see the module docstring).

    truth.py marks rows of other files as -1 while the boundary-drop rule
    runs (a row with a mapped line of 0 is never dropped, because it is an
    end-of-sequence row), and flattens -1 to 0 only when the final list is
    built; this mirrors that order exactly.
    """
    rows = []
    for row in info.line_rows:
        if row.end_sequence:
            line = 0
        elif row.file and row.file.replace("\\", "/").rsplit("/", maxsplit=1)[-1] == fixture_file:
            line = row.line
        else:
            line = -1
        rows.append([row.address, line, row.is_stmt])
    kept = []
    for i, (addr, line, stmt) in enumerate(rows):
        zero_length = i + 1 < len(rows) and rows[i + 1][0] == addr
        if zero_length and not stmt and line != 0:
            continue
        kept.append([addr, max(line, 0)])
    compact = []
    for addr, line in kept:
        if line == 0 and compact and compact[-1][1] == 0:
            continue
        compact.append([addr, line])
    return compact


def compare(entry: dict, base: Path) -> dict:
    """Compare one build against its truth file; never raises."""
    result = {
        "binary": entry["binary"],
        "rows_equal": False,
        "functions_equal": False,
        "inlined_equal": False,
        "labels_checked": 0,
        "ambiguous_addresses": 0,
        "label_mismatches": [],
        "reader_errors": [],
        "error": None,
        "status": None,
    }
    try:
        truth = json.loads((base / entry["truth"]).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        result["error"] = f"truth file: {e}"
        return result
    fixture_file = source_basename(truth["source"])
    binary = base / truth["binary"]
    if not binary.is_file():
        result["error"] = f"binary missing: {binary}"
        return result
    try:
        info = read_debug_info(str(binary))
    except Exception as e:  # the reader must never raise through a scan
        result["error"] = f"{type(e).__name__}: {e}"
        return result
    result["status"] = info.status
    if info.status != "ok":
        result["error"] = f"reader status {info.status}" + (f": {info.errors[:2]}" if info.errors else "")
        return result

    # Rows. Truth addresses are hex strings; compare on ints. Consecutive
    # zero rows (end-of-sequence, other files) collapse to one on both
    # sides: the earliest corpus truth files store the uncollapsed runs the
    # current truth.py would collapse.
    mine = normalised_rows(info, fixture_file)
    theirs = collapse_zero_runs([[int(a, 16), ln] for a, ln in truth["rows"]])
    result["rows_compared"] = len(theirs)
    result["rows_equal"] = mine == theirs
    if not result["rows_equal"]:
        for i, (left, right) in enumerate(zip(mine, theirs)):
            if left != right:
                result["error"] = f"first row difference at {i}: reader {left} truth {right}"
                break
        else:
            result["error"] = f"row counts differ: reader {len(mine)} truth {len(theirs)}"

    # Functions, as (name, low, high) sets. The repo subset lists only the
    # functions that hold a fixture row; the earliest corpus truth files
    # list every subprogram. Matching either shape proves the same thing,
    # that the reader's ranges agree with llvm-dwarfdump's.
    fixture_addrs = sorted(a for a, ln in mine if ln > 0)

    def holds_row(low: int, high: int) -> bool:
        import bisect
        i = bisect.bisect_left(fixture_addrs, low)
        return i < len(fixture_addrs) and fixture_addrs[i] < high

    mine_funcs = set()
    for func in info.functions:
        if func.low is None or func.high is None:
            continue
        name = func.linkage_name or func.name
        if name:
            mine_funcs.add((name, func.low, func.high))
    theirs_funcs = {(f["name"], int(f["low"], 16), int(f["high"], 16)) for f in truth["functions"]}
    # The same zero-length high_pc doubling the inlined comparison knows:
    # a truth entry (lo, 2*lo) from the constant-0 form is really [lo, lo).
    theirs_funcs_patched = {(n, lo, lo, ) if hi == 2 * lo else (n, lo, hi) for n, lo, hi in theirs_funcs}
    mine_funcs_filtered = {(n, lo, hi) for n, lo, hi in mine_funcs if holds_row(lo, hi)}
    result["functions_compared"] = len(theirs_funcs)
    result["functions_equal"] = (
        mine_funcs == theirs_funcs
        or mine_funcs == theirs_funcs_patched
        or mine_funcs_filtered == theirs_funcs
        or mine_funcs_filtered == {(n, lo, hi) for n, lo, hi in theirs_funcs_patched if holds_row(lo, hi)}
        or mine_funcs_filtered == theirs_funcs_patched
    )
    if not result["functions_equal"]:
        missing = theirs_funcs_patched - mine_funcs_filtered
        extra = mine_funcs_filtered - theirs_funcs_patched
        result["error"] = (
            f"functions differ: {len(missing)} truth-only (e.g. {sorted(missing)[:2]}), "
            f"{len(extra)} reader-only (e.g. {sorted(extra)[:2]})"
        )
    if not result["functions_equal"]:
        missing = theirs_funcs - mine_funcs
        extra = mine_funcs - theirs_funcs
        result["error"] = (
            f"functions differ: {len(missing)} truth-only (e.g. {sorted(missing)[:2]}), "
            f"{len(extra)} reader-only (e.g. {sorted(extra)[:2]})"
        )

    mine_inlined = {
        (c.low, c.high, c.call_line)
        for c in info.inlined_calls
        if c.call_line
        and c.call_file
        and c.call_file.replace("\\", "/").rsplit("/", maxsplit=1)[-1] == fixture_file
    }
    theirs_inlined = {(int(lo, 16), int(hi, 16), line) for lo, hi, line in truth["inlined_calls"]}
    # The earliest truth.py read DW_AT_high_pc off llvm-dwarfdump's printed
    # line, which already adds the constant form's offset to DW_AT_low_pc,
    # and added the offset again when the printed end did not exceed the
    # start. That doubled the end of exactly the zero-length instances
    # (high_pc constant 0), where printed end == low. Their true range is
    # [lo, lo), which is what the reader produces; accept the reader's
    # zero-length entry against such a truth entry. A real range [lo, 2*lo)
    # reaches the truth file through DW_AT_ranges, whose entries the old
    # parser copied verbatim, so genuine ranges still compare exactly.
    theirs_patched = {(lo, lo, line) if hi == 2 * lo else (lo, hi, line) for lo, hi, line in theirs_inlined}
    result["inlined_compared"] = len(theirs_inlined)
    result["inlined_equal"] = mine_inlined == theirs_inlined or mine_inlined == theirs_patched
    if not result["inlined_equal"]:
        missing = theirs_inlined - mine_inlined
        extra = mine_inlined - theirs_patched
        result["error"] = (
            f"inlined calls differ: {len(missing)} truth-only (e.g. {sorted(missing)[:2]}), "
            f"{len(extra)} reader-only (e.g. {sorted(extra)[:2]})"
        )

    # Labels: every address maps back to a line the truth file associates
    # with that address. Compilers legitimately give one address several
    # lines (tail merging, an inlined call whose start shares the address),
    # and the truth files record all of them, so the reader's single answer
    # passes when it is one of the lines the truth file claims; the count
    # of such shared addresses is reported separately.
    rows_at: dict[int, set[int]] = {}
    for addr_text, line in truth["rows"]:
        if line > 0:
            rows_at.setdefault(int(addr_text, 16), set()).add(line)
    spans = [(int(lo, 16), int(hi, 16), line) for lo, hi, line in truth["inlined_calls"]]

    def claims_at(addr: int) -> set[int]:
        claims = set(rows_at.get(addr, ()))
        claims.update(line for lo, hi, line in spans if lo == addr or lo <= addr < hi)
        return claims

    def check_labels(items: list[dict], addresses_key: str) -> None:
        for item in items:
            if item.get("status") == "absent":
                continue
            addresses = item.get(addresses_key) or item.get("addresses") or []
            if item.get("line") is None:
                # A function-level label (the Juliet truth files): the label
                # names the source functions, not a line. The address must
                # resolve into one of the named functions or into one of the
                # ranges the label records, which is what the truth file
                # itself claims for it (a good function inlined into the
                # compiled good wrapper names both).
                wanted = set(item.get("functions") or []) | set(item.get("linkage_names") or [])
                spans = [(int(lo, 16), int(hi, 16)) for lo, hi, _k in item.get("ranges") or []]
                for addr_text in addresses:
                    result["labels_checked"] += 1
                    addr = int(addr_text, 16)
                    func = info.function_at(addr)
                    got = None
                    if func is not None:
                        got = func.linkage_name or func.name
                    if got not in wanted and not any(lo <= addr < hi for lo, hi in spans):
                        result["label_mismatches"].append(
                            {"line": None, "address": addr_text, "reason": f"function {got}"}
                        )
                continue
            for addr_text in addresses:
                addr = int(addr_text, 16)
                result["labels_checked"] += 1
                if len(claims_at(addr)) > 1:
                    result["ambiguous_addresses"] += 1
                position = info.address_to_line(addr)
                got_file = position.file.rsplit("/", maxsplit=1)[-1] if position else None
                if position is None:
                    result["label_mismatches"].append({"line": item["line"], "address": addr_text, "reason": "no position"})
                elif position.line not in claims_at(addr) or got_file != fixture_file:
                    result["label_mismatches"].append(
                        {
                            "line": item["line"],
                            "address": addr_text,
                            "reason": f"got {got_file}:{position.line}",
                        }
                    )

    check_labels(truth["expected"], "addresses")
    check_labels(truth["negatives"], "own_addresses")
    result["reader_errors"] = list(info.errors)
    return result


def _compare_star(args: tuple[dict, str]) -> dict:
    return compare(args[0], Path(args[1]))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", help="corpus checkout; checks manifests/truth-index.json under it")
    ap.add_argument("--toolchain", action="append", help="restrict to a toolchain (repeatable)")
    ap.add_argument("--limit", type=int, default=0, help="check at most this many builds")
    ap.add_argument("--jobs", type=int, default=int(os.environ.get("JOBS", os.cpu_count() or 4)))
    args = ap.parse_args()

    if args.corpus:
        base = Path(args.corpus)
        index_path = base / "manifests" / "truth-index.json"
    else:
        base = MEMORY_SAFETY
        index_path = base / "truth-index.json"
    entries = json.loads(index_path.read_text(encoding="utf-8"))
    if args.corpus:
        entries = [e for e in entries if e["binary"].startswith("out/bin/")]
    if args.toolchain:
        entries = [e for e in entries if any(f"/{t}/" in e["binary"] for t in args.toolchain)]
    if args.limit:
        entries = entries[: args.limit]
    print(f"Checking {len(entries)} builds from {index_path}")

    failures = 0
    totals = {
        "builds": 0,
        "rows": 0,
        "row_mismatches": 0,
        "functions": 0,
        "function_mismatches": 0,
        "inlined": 0,
        "inlined_mismatches": 0,
        "labels": 0,
        "label_mismatches": 0,
        "ambiguous": 0,
        "error_builds": 0,
        "reader_error_builds": 0,
    }
    reasons: dict[str, int] = {}
    workers = max(1, args.jobs)
    if workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_compare_star, [(e, str(base)) for e in entries], chunksize=8))
    else:
        results = [compare(e, base) for e in entries]
    for entry, result in zip(entries, results):
        totals["builds"] += 1
        totals["rows"] += result.get("rows_compared", 0)
        totals["functions"] += result.get("functions_compared", 0)
        totals["inlined"] += result.get("inlined_compared", 0)
        totals["labels"] += result["labels_checked"]
        totals["ambiguous"] += result["ambiguous_addresses"]
        totals["label_mismatches"] += len(result["label_mismatches"])
        if result["reader_errors"]:
            totals["reader_error_builds"] += 1
        bad = not (result["rows_equal"] and result["functions_equal"] and result["inlined_equal"])
        if result["rows_equal"] is False:
            totals["row_mismatches"] += 1
        if result["functions_equal"] is False:
            totals["function_mismatches"] += 1
        if result["inlined_equal"] is False:
            totals["inlined_mismatches"] += 1
        if result["label_mismatches"]:
            bad = True
            for m in result["label_mismatches"][:3]:
                reason = f"label {m['reason']}"
                reasons[reason] = reasons.get(reason, 0) + 1
        if bad or result["error"]:
            failures += 1
            totals["error_builds"] += 1
            if failures <= 40:
                print(f"FAIL {entry['binary']}: {result['error']} labels:{result['label_mismatches'][:3]}")
    print(
        f"builds={totals['builds']} rows={totals['rows']} row_mismatches={totals['row_mismatches']} "
        f"functions={totals['functions']} function_mismatches={totals['function_mismatches']} "
        f"inlined={totals['inlined']} inlined_mismatches={totals['inlined_mismatches']} "
        f"labels={totals['labels']} label_mismatches={totals['label_mismatches']} "
        f"shared_addresses={totals['ambiguous']} "
        f"failed_builds={failures} comparison_errors={totals['error_builds']} "
        f"reader_error_builds={totals['reader_error_builds']}"
    )
    for reason, count in sorted(reasons.items(), key=lambda kv: -kv[1])[:20]:
        print(f"  {count:6d}  {reason}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
