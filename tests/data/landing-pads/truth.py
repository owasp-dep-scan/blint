#!/usr/bin/env python3
"""Write truth/<arch>-<tag>.json from the compilers' own assembly.

The call-site tables are read as directives from <arch>/<tag>.s and their
labels are placed with the symbol table of <arch>/<tag>.labels, which is the
same program with its local labels kept. The calls in each range come from
llvm-objdump. blint is not involved.
"""
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
LLVM = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/opt/homebrew/opt/llvm/bin")
LINE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+|[0-9a-f]{8})\s*\t(\S+)")
CALLS = {"call", "callq", "calll", "bl", "blr"}
TABLE = re.compile(r"\.LLSDAC?\d+$|\.Lexception\d+$")
VALUE = {".byte", ".uleb128", ".sleb128", ".long", ".quad", ".word", ".xword", ".4byte", ".8byte"}


def symbols(path):
    out = subprocess.run([LLVM / "llvm-nm", path], capture_output=True, text=True, check=True).stdout
    return {f[2]: int(f[0], 16) for f in (line.split() for line in out.splitlines()) if len(f) == 3}


def calls(path):
    """(address, end) of every call."""
    out = subprocess.run(
        [LLVM / "llvm-objdump", "-d", path], capture_output=True, text=True, check=True
    ).stdout
    found = []
    for match in filter(None, map(LINE.match, out.splitlines())):
        if match[3] in CALLS:
            size = len(match[2].replace(" ", "")) // 2
            found.append((int(match[1], 16), int(match[1], 16) + size))
    return found


def clean(line, arch):
    mark = "//" if arch == "aarch64" else "#"
    return line.split(mark)[0].strip()


def read(source, arch):
    """The FDEs as (function, start label, table label) and the tables' directives."""
    fdes, items = [], []
    function = last_label = start = None
    in_table = False
    for raw in source.read_text().splitlines():
        line = clean(raw, arch)
        if not line:
            continue
        if line.startswith((".section", ".text")):
            in_table = "gcc_except_table" in line
            last_label = None
        if match := re.match(r"\.type\s+([^,\s]+),\s*[@%]function", line):
            function = match[1]
        if match := re.match(r"^([^\s:]+):$", line):
            last_label = match[1]
            if start == "next":
                start = last_label
                fdes = [(f, last_label if s == "next" else s, t) for f, s, t in fdes]
            if in_table:
                items.append((":", last_label))
            continue
        if line == ".cfi_startproc":
            # The label is in front of the directive, but gcc writes it behind
            # the directive in the cold part of a function.
            start = last_label or "next"
        elif line == ".cfi_endproc":
            start = None
        elif match := re.match(r"\.cfi_lsda\s+[^,]+,\s*(\S+)", line):
            fdes.append((function, start, match[1]))
        elif in_table:
            parts = line.split(None, 1)
            if parts[0] in VALUE:
                items.append((parts[0], parts[1]))
    return fdes, items


def decode(items, table, start, place):
    """The (begin, end, pad, kind) rows of the table at one label."""
    def number(text):
        total = 0
        for sign, term in re.findall(r"([+-]?)\s*([^+\-\s]+)", text):
            value = place[term] if term in place else int(term, 0)
            total += -value if sign == "-" else value
        return total

    position = items.index((":", table))

    def take():
        nonlocal position
        while items[position][0] == ":":
            position += 1
        position += 1
        return items[position - 1][1]

    base = start
    if number(take()) != 0xFF:
        # The field is the distance from itself, so its first term is the target.
        base = place[re.split(r"\s*-\s*(?=\.)", take())[0].strip()]
    if number(take()) != 0xFF:
        take()
    assert number(take()) == 1
    end_label = re.split(r"\s*-\s*(?=\.)", take())[0].strip()
    rows = []
    while items[position] != (":", end_label):
        if items[position][0] == ":":
            if TABLE.match(items[position][1]):
                # clang gives the basic blocks of one function a table each and
                # one action table behind the last of them.
                break
            position += 1
            continue
        rows.append([number(take()) for _ in range(4)])
    # Every action value these programs use fits one byte.
    actions = []
    for kind, text in items[items.index((":", end_label)) :]:
        if kind == ":":
            continue
        if kind not in (".byte", ".sleb128", ".uleb128"):
            break
        value = number(text) & 0x7F
        actions.append(value - 128 if value & 0x40 else value)
    found = []
    for begin, length, pad, action in rows:
        if not pad:
            continue
        filters, at = [], action - 1
        while at >= 0 and len(filters) < 32:
            filters.append(actions[at])
            if not actions[at + 1]:
                break
            at += 1 + actions[at + 1]
        kind = "cleanup"
        if any(f > 0 for f in filters):
            kind = "catch"
        elif any(f < 0 for f in filters):
            kind = "filter"
        found.append((start + begin, start + begin + length, base + pad, kind))
    return found


for source in sorted(HERE.glob("*/*.s")):
    arch, tag = source.parent.name, source.stem
    labels = source.with_suffix(".labels")
    place = symbols(labels)
    listed = calls(labels)
    fdes, items = read(source, arch)
    rows = []
    for function, start, table in fdes:
        for begin, end, pad, kind in decode(items, table, place[start], place):
            rows.append({
                "function": function,
                "begin": hex(begin),
                "end": hex(end),
                "pad": hex(pad),
                "kind": kind,
                "calls": [hex(a) for a, after in listed if begin < after <= end],
            })
    rows.sort(key=lambda row: int(row["begin"], 16))
    target = HERE / "truth" / f"{arch}-{tag}.json"
    target.parent.mkdir(exist_ok=True)
    lines = ",\n".join(f"  {json.dumps(row)}" for row in rows)
    target.write_text(
        f'{{"program": "{arch}/{tag}", "tables": {len(fdes)}, "ranges": [\n{lines}\n]}}\n'
    )
    print(target.name, "tables", len(fdes), "ranges", len(rows), "pads", len({r["pad"] for r in rows}),
          "ranges without a call", sum(not r["calls"] for r in rows))
