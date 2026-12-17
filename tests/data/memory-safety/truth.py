#!/usr/bin/env python3
"""Derive ground truth from the fixtures' markers and each build's DWARF.

The fixtures mark the defect line (`@expect cwe=N kind=K ...`) and the line a
correct look-alike must not be reported on (`@nofinding`). For every unstripped
binary under bin/, this script reads the DWARF line table and the subprogram
ranges with llvm-dwarfdump and writes

    truth/<toolchain>/<target>/<profile>-<opt>/<fixture>.json
    truth-index.json

with, for each marker, the machine addresses that carry that source line and
the functions those addresses belong to. A marker whose line has no address
(the optimiser removed or merged the code) is kept with status "absent", so a
scorer leaves it out of recall instead of counting it as missed.

A line's addresses are the addresses of line-table rows for that line in that
file, plus the start of every inlined call whose call site is that line. A row
that shares its address with the next row and is not a statement start is a
boundary marker and is dropped; statement rows that share an address are kept.

When the compiler shares one instruction between a labelled line and a
`@nofinding` line (tail merging, identical code folding), a finding there
cannot be told apart, so that negative has status "shared-with-label" and is
not scored; the addresses that belong to the good line alone are kept in
"own_addresses".

A truth file also carries the rows of the line table that belong to the
fixture and the ranges of the functions that hold such a row, so a scorer maps
any finding address to a source line and a function without LLVM tools. Runs
of rows of other files (a statically linked C++ runtime) collapse to their
first row, which a scorer reads as "no fixture line" just the same.
Addresses are those DWARF uses: virtual addresses for ELF, Mach-O and PE, and
offsets into the code section for WebAssembly. The stripped twin has the same
code at the same addresses, so the same truth file applies to it.

All paths in the files are relative to this directory.

    ./truth.py              # every unstripped build under bin/
    ./truth.py --summary    # print counts only

llvm-dwarfdump is looked up in LLVM_BIN (default /opt/homebrew/opt/llvm/bin),
then PATH.
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from build import HERE, TARGETS, llvm_tool  # pyrefly: ignore[missing-import]

BIN = HERE / "bin"
TRUTH = HERE / "truth"

# The tier-1l language fixtures, whose binaries were copied from the
# corpus's tier-1l builds (tools/build_lang.py built them; cargo and the Go
# toolchain are not part of build.py). Each entry names the source the
# markers are read from and the DWARF path suffix that picks the fixture's
# own line-table rows out: the Go runtime's packages carry main.go files of
# their own, so rows match on the module path the build recorded, not on
# the basename alone.
LANG_FIXTURES = {
    "libffi_fixtures": ("rust/src/ffi_fixtures.rs", None),
    "gofixtures": ("go/main.go", "example.com/gofixtures"),
}

# (binary path, toolchain, target, format, arch, profile, opt) of each
# language build the subset carries.
LANG_BUILDS = (
    ("rust/x86_64-unknown-linux-gnu/debug/libffi_fixtures.so", "rust", "x86_64-unknown-linux-gnu", "elf", "x86_64", "debug", "O0"),
    ("rust/x86_64-unknown-linux-gnu/release/libffi_fixtures.so", "rust", "x86_64-unknown-linux-gnu", "elf", "x86_64", "release", "O3"),
    ("go/linux-amd64/default/gofixtures", "go", "linux-amd64", "elf", "x86_64", "default", "default"),
    ("go/linux-amd64/noopt/gofixtures", "go", "linux-amd64", "elf", "x86_64", "noopt", "N"),
)

EXPECT_RE = re.compile(r"@expect\s+(?P<attrs>[^*/\n]+)")
NOFINDING_RE = re.compile(r"@nofinding(?P<note>[^*/\n]*)")
ROW_RE = re.compile(r"^0x([0-9a-f]+)\s+(\d+)\s+(\d+)\s+(\d+)\s")
FILE_ENTRY_RE = re.compile(r"^file_names\[\s*(\d+)\]:")
DIR_ENTRY_RE = re.compile(r'^\s*include_directories\[\s*(\d+)\s*\]\s*=\s*"(.*)"')
DIR_INDEX_RE = re.compile(r"^\s*dir_index:\s*(\d+)")
NAME_RE = re.compile(r'^\s*name:\s*"(.*)"')
DIE_RE = re.compile(r"^0x[0-9a-f]+:\s+(\s*)(DW_TAG_\w+|NULL)")
ATTR_RE = re.compile(r"^\s+(DW_AT_\w+)\s+\((.*)\)\s*$")
RANGE_RE = re.compile(r"^\s+\[0x([0-9a-f]+), 0x([0-9a-f]+)\)")


def parse_attrs(raw: str) -> tuple[dict[str, str], list[str]]:
    attrs: dict[str, str] = {}
    flags: list[str] = []
    for token in raw.split():
        if "=" in token:
            key, _, value = token.partition("=")
            attrs[key] = value
        else:
            flags.append(token)
    return attrs, flags


def markers(source: Path) -> tuple[list[dict], list[dict]]:
    """The `@expect` and `@nofinding` markers of a fixture, by line."""
    expected: list[dict] = []
    negatives: list[dict] = []
    for lineno, line in enumerate(source.read_text(encoding="utf-8").splitlines(), start=1):
        found = list(EXPECT_RE.finditer(line))
        for match in found:
            attrs, flags = parse_attrs(match.group("attrs"))
            if "cwe" not in attrs or "kind" not in attrs:
                raise SystemExit(f"{source}:{lineno}: @expect needs cwe= and kind=")
            needs = attrs.pop("needs", "")
            expected.append(
                {
                    "line": lineno,
                    "cwe": f"CWE-{attrs.pop('cwe')}",
                    "kind": attrs.pop("kind"),
                    "sink": attrs.pop("sink", None),
                    "needs": [n for n in needs.split(",") if n] + flags,
                    "attrs": attrs,
                    "code": line.strip(),
                }
            )
        if found:
            continue
        neg = NOFINDING_RE.search(line)
        if neg:
            negatives.append({"line": lineno, "note": neg.group("note").strip(), "code": line.strip()})
    return expected, negatives


def debug_file(binary: Path, fmt: str) -> Path:
    if fmt == "macho":
        dsym = binary.with_name(binary.name + ".dSYM") / "Contents" / "Resources" / "DWARF" / binary.name
        if dsym.exists():
            return dsym
    return binary


def line_rows(dbg: Path, source_name: str, source_hint: str | None = None) -> list[tuple[int, int, bool]]:
    """Rows (address, line, is_stmt) of the line table. Rows of other files
    get line -1 and the end_sequence row line 0, so ranges stop there.

    ``source_hint`` narrows the match to files whose directory carries it,
    which tells the fixture's own file from another package's file of the
    same name (the Go runtime has main.go files of its own). The hint is
    matched against the directory the file entry's dir_index names, so a
    matching row keeps the line only when the file entry resolved to the
    fixture's path."""
    out = subprocess.run([llvm_tool("llvm-dwarfdump"), "--debug-line", str(dbg)], capture_output=True, text=True).stdout
    rows: list[tuple[int, int, bool]] = []
    files: dict[int, str] = {}
    dirs: dict[int, str] = {}
    pending: tuple[int, str, int | None] | None = None

    def flush_pending() -> None:
        nonlocal pending
        if pending is None:
            return
        index, name, dir_index = pending
        pending = None
        directory = dirs.get(dir_index if dir_index is not None else -1, "")
        if source_hint is not None:
            files[index] = f"{directory}/{name}" if directory else name
        else:
            files[index] = name

    for raw in out.splitlines():
        if raw.startswith("debug_line["):
            flush_pending()
            files = {}
            dirs = {}
            continue
        dir_entry = DIR_ENTRY_RE.match(raw)
        if dir_entry:
            dirs[int(dir_entry.group(1))] = dir_entry.group(2)
            continue
        m = FILE_ENTRY_RE.match(raw)
        if m:
            flush_pending()
            pending = (int(m.group(1)), "", None)
            continue
        dir_index_match = DIR_INDEX_RE.match(raw)
        if dir_index_match and pending is not None:
            # The dir_index line completes an entry the name line opened.
            index, name, _old = pending
            pending = (index, name, int(dir_index_match.group(1)))
            continue
        n = NAME_RE.match(raw)
        if n and pending is not None:
            index, _empty, dir_index = pending
            pending = (index, os.path.basename(n.group(1)), dir_index)
            continue
        r = ROW_RE.match(raw)
        if r:
            flush_pending()
            addr, line, _col, fidx = int(r.group(1), 16), int(r.group(2)), int(r.group(3)), int(r.group(4))
            stmt = "is_stmt" in raw
            if "end_sequence" in raw:
                rows.append((addr, 0, False))
            else:
                resolved = files.get(fidx, "")
                if resolved == source_name or (
                    source_hint is not None
                    and os.path.basename(resolved) == source_name
                    and source_hint in resolved
                ):
                    rows.append((addr, line, stmt))
                else:
                    rows.append((addr, -1, stmt))
            continue
        flush_pending()
    flush_pending()
    return rows


def _call_file_matches(call_file: str | None, source_name: str, source_hint: str | None) -> bool:
    """Whether an inlined call's DW_AT_call_file names the fixture's source.

    The basename decides for the C fixtures. A hint-scoped fixture (the Go
    fixture, whose basename the runtime's packages share) also asks that
    the recorded path carry the module path the build gave the fixture."""
    if not call_file:
        return False
    if os.path.basename(call_file) != source_name:
        return False
    return source_hint is None or source_hint in call_file


def debug_info(dbg: Path, source_name: str, source_hint: str | None = None) -> tuple[list[dict], dict[int, list[tuple[int, int]]]]:
    """Concrete functions with an address range, from DW_TAG_subprogram DIEs,
    and the address ranges of calls the compiler inlined, keyed by the line
    of the call in the fixture (DW_TAG_inlined_subroutine with DW_AT_call_file
    and DW_AT_call_line). An inlined call has no line-table row of its own
    at the call line, so without this a marker on an inlined call would look
    compiled out. Function names come from DW_AT_linkage_name, DW_AT_name, or
    the abstract origin or specification the DIE points to."""
    out = subprocess.run([llvm_tool("llvm-dwarfdump"), "--debug-info", str(dbg)], capture_output=True, text=True).stdout
    funcs: list[dict] = []
    inlined: dict[int, list[tuple[int, int]]] = defaultdict(list)
    current: dict | None = None
    in_ranges = False

    def flush():
        if current is None:
            return
        ranges = list(current["ranges"])
        if current["low"] is not None and current["high"] is not None:
            ranges.append((current["low"], current["high"]))
        if current["tag"] == "DW_TAG_subprogram" and current["name"]:
            for lo, hi in ranges:
                funcs.append({"name": current["name"], "low": lo, "high": hi})
        elif current["tag"] == "DW_TAG_inlined_subroutine" and current["call_line"] and _call_file_matches(
            current["call_file"], source_name, source_hint
        ):
            for lo, hi in ranges:
                inlined[current["call_line"]].append((lo, hi))

    for raw in out.splitlines():
        die = DIE_RE.match(raw)
        if die:
            flush()
            tag = die.group(2)
            in_ranges = False
            current = (
                {"tag": tag, "low": None, "high": None, "name": None, "ranges": [], "call_line": None, "call_file": None}
                if tag in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine")
                else None
            )
            continue
        if current is None:
            continue
        if in_ranges:
            r = RANGE_RE.match(raw)
            if r:
                current["ranges"].append((int(r.group(1), 16), int(r.group(2), 16)))
                continue
            in_ranges = False
        if re.match(r"^\s+DW_AT_ranges\s+\(", raw):
            in_ranges = True
            r = re.search(r"\[0x([0-9a-f]+), 0x([0-9a-f]+)\)", raw)
            if r:
                current["ranges"].append((int(r.group(1), 16), int(r.group(2), 16)))
            continue
        a = ATTR_RE.match(raw)
        if not a:
            continue
        key, val = a.group(1), a.group(2)
        if key == "DW_AT_low_pc":
            current["low"] = int(val.split()[0], 16)
        elif key == "DW_AT_high_pc":
            num = int(val.split()[0], 16)
            current["high"] = num if current["low"] is None or num > current["low"] else current["low"] + num
        elif key == "DW_AT_linkage_name" or (key == "DW_AT_name" and not current["name"]):
            current["name"] = val.strip('"')
        elif key in ("DW_AT_abstract_origin", "DW_AT_specification") and not current["name"]:
            q = re.search(r'"([^"]+)"', val)
            if q:
                current["name"] = q.group(1)
        elif key == "DW_AT_call_line":
            current["call_line"] = int(val.split()[0], 0)
        elif key == "DW_AT_call_file":
            current["call_file"] = val.strip('"')
    flush()
    funcs.sort(key=lambda f: f["low"])
    return funcs, inlined


def function_at(funcs: list[dict], addr: int) -> str | None:
    best = None
    for f in funcs:
        if f["low"] <= addr < f["high"]:
            if best is None or (f["high"] - f["low"]) < (best["high"] - best["low"]):
                best = f
    return best["name"] if best else None


def source_of(fixture: str) -> Path:
    """The source file a fixture name flattens: binary__bin01_x is src/binary/bin01_x.c."""
    folder, _, stem = fixture.partition("__")
    for suffix in (".c", ".cpp"):
        path = HERE / "src" / folder / (stem + suffix)
        if path.exists():
            return path
    raise SystemExit(f"no source for fixture {fixture}")


def builds() -> list[dict]:
    """Every unstripped binary under bin/, with the target it was built for."""
    by_name = {t["name"]: t for t in TARGETS}
    found = []
    for path in sorted(BIN.glob("*/*/*/*")):
        toolchain, name, build = path.parts[-4], path.parts[-3], path.parts[-2]
        lang = LANG_FIXTURES.get(path.stem)
        if lang is not None:
            profile, _, opt = build.partition("-")
            rel = path.relative_to(HERE).as_posix()
            found.append(
                {
                    "binary": rel,
                    "stripped": "stripped/" + rel[len("bin/"):],
                    "toolchain": toolchain,
                    "target": name,
                    "format": "elf",
                    "arch": "x86_64",
                    "profile": profile,
                    "opt": opt,
                    "source": "src/lang/" + lang[0],
                    "source_hint": lang[1],
                }
            )
            continue
        target = by_name.get(name)
        if target is None or path.suffix != target["ext"]:
            continue
        profile, _, opt = build.partition("-")
        rel = path.relative_to(HERE).as_posix()
        found.append(
            {
                "binary": rel,
                "stripped": "stripped/" + rel[len("bin/"):],
                "toolchain": toolchain,
                "target": name,
                "format": target["format"],
                "arch": target["arch"],
                "profile": profile,
                "opt": opt,
                "source": source_of(path.stem).relative_to(HERE).as_posix(),
            }
        )
    return found


def truth_for(entry: dict) -> dict:
    binary = HERE / entry["binary"]
    source = HERE / entry["source"]
    dbg = debug_file(binary, entry["format"])
    hint = entry.get("source_hint")
    rows = line_rows(dbg, source.name, hint)
    funcs, inlined = debug_info(dbg, source.name, hint)
    # A row covers the instructions from its address up to the next row at a
    # different address. Several rows can share one address: GCC's location
    # views and tail calls put the statements an instruction completes there,
    # and each of them is kept. A row that shares its address with the next
    # row and is not a statement start is a boundary marker, and is dropped.
    by_line: dict[int, list[int]] = defaultdict(list)
    kept: list[tuple[int, int]] = []
    for i, (addr, line, stmt) in enumerate(rows):
        zero_length = i + 1 < len(rows) and rows[i + 1][0] == addr
        if zero_length and not stmt and line != 0:
            continue
        kept.append((addr, line))
        if line > 0:
            by_line[line].append(addr)
    for line, call_ranges in inlined.items():
        by_line[line].extend(lo for lo, _hi in call_ranges)
    expected, negatives = markers(source)

    def locate(item: dict) -> dict:
        addrs = sorted(set(by_line.get(item["line"], [])))
        item = dict(item)
        item["addresses"] = [hex(a) for a in addrs]
        item["functions"] = sorted({f for f in (function_at(funcs, a) for a in addrs) if f})
        item["status"] = "present" if addrs else "absent"
        return item

    fixture_rows = [[hex(a), max(ln, 0)] for a, ln in kept]
    located_expected = [locate(e) for e in expected]
    located_negatives = [locate(n) for n in negatives]
    # An address is ambiguous when the lines it maps to (its rows, and the
    # call lines of inlined calls whose ranges contain it, which is how the
    # scorer reads it) include a labelled line.
    label_lines = {e["line"] for e in located_expected}
    rows_at: dict[int, set[int]] = defaultdict(set)
    for addr, line in kept:
        if line > 0:
            rows_at[addr].add(line)
    spans = [(lo, hi, line) for line, sp in inlined.items() for lo, hi in sp]

    def lines_of(addr: int) -> set[int]:
        found = set(rows_at.get(addr, ()))
        found.update(line for lo, hi, line in spans if lo <= addr < hi)
        return found

    for n in located_negatives:
        if n["status"] != "present":
            continue
        own = [a for a in n["addresses"] if not (lines_of(int(a, 16)) & label_lines)]
        n["own_addresses"] = own
        if not own:
            n["status"] = "shared-with-label"
    # A C++ fixture links its runtime statically, whose line table and
    # functions would make each truth file megabytes. Runs of rows that belong
    # to other files collapse to their first row, and only functions that hold
    # a fixture row are listed.
    compact: list[list] = []
    for row in fixture_rows:
        if row[1] == 0 and compact and compact[-1][1] == 0:
            continue
        compact.append(row)
    fixture_addrs = sorted(a for a, ln in kept if ln > 0)

    def holds_row(f: dict) -> bool:
        i = bisect.bisect_left(fixture_addrs, f["low"])
        return i < len(fixture_addrs) and fixture_addrs[i] < f["high"]

    return {
        "binary": entry["binary"],
        "stripped": entry["stripped"],
        "toolchain": entry["toolchain"],
        "target": entry["target"],
        "format": entry["format"],
        "arch": entry["arch"],
        "profile": entry["profile"],
        "opt": entry["opt"],
        "source": entry["source"],
        "debug_file": dbg.relative_to(HERE).as_posix(),
        "functions": [{"name": f["name"], "low": hex(f["low"]), "high": hex(f["high"])} for f in funcs if holds_row(f)],
        "rows": compact,
        "inlined_calls": sorted([hex(lo), hex(hi), line] for line, sp in inlined.items() for lo, hi in sp),
        "expected": located_expected,
        "negatives": located_negatives,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--summary", action="store_true", help="print counts without writing files")
    args = ap.parse_args()
    built = builds()
    workers = int(os.environ.get("JOBS", os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(truth_for, built))
    index = []
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    for entry, truth in zip(built, results):
        rel = Path(entry["binary"]).relative_to("bin").with_suffix(".json")
        if not args.summary:
            dest = TRUTH / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(truth, separators=(",", ":")) + "\n", encoding="utf-8")
        exp_present = sum(1 for e in truth["expected"] if e["status"] == "present")
        neg_present = sum(1 for n in truth["negatives"] if n["status"] == "present")
        t = totals[f"{entry['toolchain']}/{entry['target']}/{entry['profile']}-{entry['opt']}"]
        t[0] += exp_present
        t[1] += len(truth["expected"])
        t[2] += neg_present
        t[3] += len(truth["negatives"])
        index.append(
            {
                "binary": entry["binary"],
                "stripped": entry["stripped"],
                "truth": "truth/" + rel.as_posix(),
                "expected_present": exp_present,
                "expected_total": len(truth["expected"]),
                "negatives_present": neg_present,
                "negatives_total": len(truth["negatives"]),
            }
        )
    index.sort(key=lambda i: i["binary"])
    if not args.summary:
        (HERE / "truth-index.json").write_text(json.dumps(index, indent=1) + "\n", encoding="utf-8")
    print(f"{len(index)} binaries; expected markers present/total and negatives present/total per build:")
    for key, (ep, et, np_, nt) in sorted(totals.items()):
        print(f"  {key:48s} expected {ep:4d}/{et:<4d} negatives {np_:4d}/{nt}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
