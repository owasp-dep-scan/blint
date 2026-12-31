#!/usr/bin/env python3
"""Derive jump-table truth from a compiler's assembly and the linked symbols.

The compiler's output names every table with a local label and lists its
entries as labels, so the table, its length, its entry width and its targets
are read there. The addresses come from the symbol table of the linked file,
which is built to keep the local labels. Nothing here reads blint's output.

Commands: ``label IN OUT``, ``derive NAME ASM ELF JSON``, ``merge DIR JSON``.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

INDIRECT = re.compile(
    r"^\s+(?:(?:notrack\s+)?jmpq?\s+\*|br\s+x\d+|tbb\s|tbh\s"
    r"|ldr(?:ls|\w\w)?\s+pc,\s*\[|(?:bx|mov\s+pc,|add(?:ls)?\s+pc,)\s*(?!\s|lr))"
)
DATA = re.compile(r"^\s+\.(quad|xword|long|word|hword|2byte|short|byte)\s+(.*?)(?:\s*[@#/].*)?$")
WIDTH = {"quad": 8, "xword": 8, "long": 4, "word": 4, "hword": 2, "2byte": 2, "short": 2, "byte": 1}
LABEL = re.compile(r"^([.$\w]+):")
LOCAL = re.compile(r"\.L\w+")


def label(source: str, target: str) -> None:
    out, count = [], 0
    for line in Path(source).read_text().splitlines():
        if INDIRECT.match(line):
            out.append(f".Ltruth_jump_{count}:")
            count += 1
        out.append(line)
    Path(target).write_text("\n".join(out) + "\n")


def tables_of(lines: list[str]) -> dict[str, dict]:
    """Every label followed by data entries that name code labels."""
    tables: dict[str, dict] = {}
    current = None
    for line in lines:
        if match := LABEL.match(line):
            current = match[1]
            continue
        match = DATA.match(line)
        if match is None or current is None:
            if re.match(r"^\s+\.(p2align|align|balign)", line):
                continue
            current = None
            continue
        target = LOCAL.search(match[2])
        if target is None:
            current = None
            continue
        table = tables.setdefault(current, {"width": WIDTH[match[1]], "entries": []})
        table["entries"].append(target[0])
    return tables


def branch_run(lines: list[str], index: int, jump: int) -> dict:
    """ARM ``addls pc, pc, rN, asl #2``: a run of branches takes the place of a table.

    ``pc`` reads as the jump plus 8, so slot 0 is the second instruction
    after the jump. The one between them goes to the default case.
    """
    count = -1
    for line in lines[index + 2 :]:
        if re.match(r"^\s+\.(p2align|align)", line) or (count == 0 and LABEL.match(line)):
            continue
        if not re.match(r"^\s+b\s+\.L", line):
            break
        count += 1
    return {
        "address": hex(jump + 8),
        "entries": count,
        "width": 4,
        "targets": [hex(jump + 8 + 4 * slot) for slot in range(count)],
    }


def derive(name: str, asm: str, elf: str, out: str) -> None:
    lines = Path(asm).read_text().splitlines()
    symbols = {}
    for row in subprocess.run(
        ["llvm-nm", "--no-sort", elf], check=True, capture_output=True, text=True
    ).stdout.splitlines():
        parts = row.split()
        if len(parts) == 3:
            symbols[parts[2]] = int(parts[0], 16)
    tables = tables_of(lines)
    function = None
    functions = {m[1] for line in lines if (m := re.match(r"\s+\.type\s+(\w+),\s*[@%#]function", line))}
    records: list[tuple[str, str, int, int]] = []
    start = 0
    for index, line in enumerate(lines):
        if match := LABEL.match(line):
            if match[1] in functions:
                function, start = match[1], index
            elif match[1].startswith(".Ltruth_jump_"):
                records.append((match[1], function, start, index))
    result = []
    for jump, function, start, index in records:
        used = None
        # The table is the last one the code names up to the jump. An ARM32
        # dispatch names none, and has its table right behind it.
        for line in reversed(lines[start : index + 2]):
            if DATA.match(line):
                continue
            named = [text for text in LOCAL.findall(line) if text in tables]
            if named and not LABEL.match(line):
                used = named[0]
                break
        if used is None or name.startswith("arm32"):
            used = None
            for line in lines[index + 2 : index + 12]:
                if (match := LABEL.match(line)) and match[1] in tables:
                    used = match[1]
                    break
                if not re.match(r"^\s+(b\s|\.)|^\.L|^\s*@", line):
                    break
        record = {"at": hex(symbols[jump]), "function": function, "bounded": function.startswith("sw_")}
        if re.match(r"^\s+addls\s+pc, pc,", lines[index + 1]):
            record |= branch_run(lines, index, symbols[jump])
        elif used is not None:
            table = tables[used]
            record |= {
                "address": hex(symbols[used]),
                "entries": len(table["entries"]),
                "width": table["width"],
                "targets": [hex(symbols[text]) for text in table["entries"]],
            }
            # GCC keeps the compare of a switch whose default is unreachable
            # on 32-bit ARM, and then the code does say how long the table is.
            last = re.compile(rf"^\s+cmp\s.*[#$]{record['entries'] - 1}$")
            record["bounded"] |= any(last.match(line) for line in lines[max(start, index - 12) : index])
        result.append(record)
    Path(out).write_text(json.dumps(result, indent=1) + "\n")


def merge(directory: str, out: str) -> None:
    merged = {path.stem: json.loads(path.read_text()) for path in sorted(Path(directory).glob("*.json"))}
    # One line per jump keeps the file small and its diffs readable.
    names = [
        f"{json.dumps(name)}: [\n" + ",\n".join(json.dumps(jump) for jump in jumps) + "\n]"
        for name, jumps in merged.items()
    ]
    Path(out).write_text("{\n" + ",\n".join(names) + "\n}\n")


if __name__ == "__main__":
    {"label": label, "derive": derive, "merge": merge}[sys.argv[1]](*sys.argv[2:])
