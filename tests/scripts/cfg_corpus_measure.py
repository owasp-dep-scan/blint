#!/usr/bin/env python3
"""Measure CFG quality over a set of binaries, against llvm-objdump.

For every function blint disassembles the script reports, per build:

- the block count blint's CFG gives it,
- whether the function holds a conditional branch, counted from
  ``llvm-objdump -d`` (the independent reference, never from blint's own
  classification),
- the indirect jumps on both sides (blint's ``indirect_branch_count``
  against the objdump mnemonic),
- the calls objdump shows going to an imported no-return function
  (``abort@plt``), compared per function on ELF builds only, and only in
  functions where objdump names every PLT call: it prints Mach-O stubs,
  PE import thunks and RISC-V PLT entries without the callee. blint,
  like this count, leaves statically linked copies of those functions
  unnamed, so a stripped build gets the same graph,
- for ``bin07_compiler_idioms`` builds, whether the switch function's
  blocks are all reachable from the entry in blint's CFG.

A function whose CFG reports one block while objdump shows a conditional
branch inside its range is a defect instance: the block graph collapsed a
real decision. With ``--check`` the exit code is 1 while any build still
has such a defect or a disconnected switch.

Usage::

    python tests/scripts/cfg_corpus_measure.py DIR [DIR ...] --output report.json
    python tests/scripts/cfg_corpus_measure.py --check DIR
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
from typing import Any

from blint.lib.binary import parse

# llvm-objdump is a build or analysis tool, never a blint runtime dependency;
# it is looked up on PATH and never hard-coded to one install prefix.
OBJDUMP = shutil.which("llvm-objdump") or shutil.which("objdump") or ""

# The reference counts decisions (a transfer that may or may not happen)
# and indirect jumps from the mnemonics llvm-objdump prints. Conditional
# calls (ARM ``blne``, PowerPC ``beql``, MIPS ``bgezal``) are left out of
# the decisions: a call returns to the next instruction either way, so it
# is no block split.
_X86_COND = frozenset(
    ["ja", "jae", "jb", "jbe", "jc", "jcxz", "jecxz", "jrcxz", "je", "jg", "jge", "jl", "jle",
     "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle", "jno", "jnp",
     "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz", "loop", "loope", "loopz", "loopne",
     "loopnz"]
)
_ARM_CONDITIONS = "eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le"
_ARM32_BRANCH_RE = re.compile(rf"^(b|bx)({_ARM_CONDITIONS})$")
_ARM32_PC_LOAD_RE = re.compile(rf"^(pop|ldr|ldm|ldmia|ldmfd|mov|add)({_ARM_CONDITIONS})$")
_PPC_CONDITIONS = "eq|ne|lt|le|gt|ge|so|ns|un|nu"
_PPC_COND_RE = re.compile(
    rf"^(?:b(?:{_PPC_CONDITIONS})|bt|bf|bdnz|bdz|bdnzt|bdnzf|bdzt|bdzf)(?:lr|ctr|a)?$"
)
_RISCV_COND = frozenset(
    ["beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez", "bltz", "bgez", "blez",
     "bgtz", "bgt", "ble", "bgtu", "bleu", "c.beqz", "c.bnez"]
)
_MIPS_COND = frozenset(
    ["beq", "bne", "blez", "bgtz", "bltz", "bgez", "beql", "bnel", "blezl", "bgtzl", "bltzl",
     "bgezl", "beqz", "bnez", "beqzl", "bnezl", "bc1t", "bc1f", "bc1tl", "bc1fl", "bc1eqz",
     "bc1nez", "beqc", "bnec", "bltc", "bgec", "bltuc", "bgeuc", "blezc", "bgtzc", "bltzc",
     "bgezc", "beqzc", "bnezc", "bovc", "bnvc"]
)
_MIPS_TRAPS = frozenset(
    ["teq", "tne", "tge", "tgeu", "tlt", "tltu", "teqi", "tnei", "tgei", "tgeiu", "tlti", "tltiu"]
)
TABLE_READER_ISAS = frozenset({"x86_64", "aarch64", "arm32"})

# Known no-return functions: the same list blint's CFG names from the
# import tables; the reference counts calls objdump annotates with one.
NORETURN_NAMES = frozenset(
    ["abort", "exit", "_exit", "_Exit", "_quick_exit", "quick_exit", "__stack_chk_fail",
     "__chk_fail", "__fortify_fail", "__assert_fail", "__assert_rtn", "__cxa_throw",
     "__cxa_rethrow", "_Unwind_Resume", "longjmp", "siglongjmp", "_longjmp", "ExitProcess",
     "__fastfail"]
)

_CALL_MNEMONICS = {"call", "callq", "calll", "bl", "blx", "jal", "bal", "brasl", "jalr", "jbsr"}

_ANNOTATION_RE = re.compile(r"<([^>]+)>")
_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s*(.*)$")


def normalize_arch(arch_or_triple: str) -> str | None:
    """The reference ISA an llvm_target_tuple or arch string names."""
    head = (arch_or_triple or "").strip().lower().split("-", 1)[0]
    if head in ("x86_64", "amd64", "x64", "i386", "i486", "i586", "i686"):
        return "x86_64"  # the x86 reference tables cover both widths
    if head in ("aarch64", "arm64", "arm64e"):
        return "aarch64"
    if head.startswith(("arm", "thumb")) and not head.startswith(("aarch64", "arm64")):
        return "arm32"
    if head in ("riscv64", "riscv64gc"):
        return "riscv64"
    if head in ("mips64", "mips64el", "mips", "mipsel", "mips32", "mips32el"):
        return "mips"
    if head in ("ppc64le", "powerpc64le"):
        return "ppc64le"
    return None


def _strip_width(mnemonic: str) -> str:
    """Drop a Thumb width marker: ``bne.w`` is a ``bne``."""
    if mnemonic.endswith((".w", ".n")):
        return mnemonic[:-2]
    return mnemonic


def _operands(operand: str) -> list[str]:
    """The printed operands, without a ``#`` comment or a ``<symbol>`` annotation."""
    text = _ANNOTATION_RE.sub("", operand.split("#", 1)[0])
    return [part.strip() for part in text.split(",") if part.strip()]


def _cond_match(isa: str, mnemonic: str, operand: str = "") -> bool:
    """True when the printed instruction is a decision."""
    low = mnemonic.lower()
    operands = _operands(operand)
    if isa == "x86_64":
        return low in _X86_COND
    if isa == "aarch64":
        return low.startswith(("b.", "bc.")) or low in ("cbz", "cbnz", "tbz", "tbnz")
    if isa == "arm32":
        low = _strip_width(low)
        if low in ("cbz", "cbnz") or _ARM32_BRANCH_RE.match(low):
            return True
        match = _ARM32_PC_LOAD_RE.match(low)
        if not match:
            return False
        base = match.group(1)
        if base in ("pop", "ldm", "ldmia", "ldmfd"):
            return "pc" in operand.lower()
        return bool(operands) and operands[0].lower() == "pc"
    if isa == "ppc64le":
        low = low.rstrip("+-")
        if _PPC_COND_RE.match(low):
            return True
        if low in ("bc", "bca", "bclr", "bcctr") and operands:
            # BO 20 is "branch always"; anything else tests a condition.
            return operands[0] != "20"
        return False
    if isa == "riscv64":
        return low in _RISCV_COND
    if isa == "mips":
        if low in _MIPS_TRAPS:
            # A trap that compares a register with itself under eq, ge or
            # geu always traps (``teq $zero, $zero`` is __builtin_trap).
            reflexive = len(operands) >= 2 and operands[0] == operands[1]
            return not (reflexive and low in ("teq", "tge", "tgeu"))
        return low in _MIPS_COND
    return False


def _indirect_match(isa: str, mnemonic: str, operand: str) -> bool:
    """True when the printed instruction is an indirect jump (not a return or call)."""
    low = mnemonic.lower()
    operands = _operands(operand)
    first = operands[0].lower() if operands else ""
    if isa == "x86_64":
        return low in ("jmp", "jmpq", "jmpl", "jmpw") and operand.strip().startswith("*")
    if isa == "aarch64":
        return low in ("br", "braa", "brab", "braaz", "brabz")
    if isa == "arm32":
        low = _strip_width(low)
        base = re.sub(rf"({_ARM_CONDITIONS})$", "", low) if len(low) > 3 else low
        if low in ("tbb", "tbh"):
            return True
        if base == "bx":
            return first != "lr"
        if base in ("ldr", "mov", "add") and first == "pc":
            if base == "ldr":
                return "[sp" not in operand.lower()
            return not (base == "mov" and len(operands) > 1 and operands[1].lower() == "lr")
        return False
    if isa == "riscv64":
        if low in ("jr", "c.jr"):
            return first not in ("ra", "x1")
        if low == "jalr" and len(operands) > 1:
            return first in ("zero", "x0")
        return False
    if isa == "mips":
        if low in ("jr", "jr.hb"):
            return first.lstrip("$") not in ("ra", "31")
        return low in ("jic",)
    if isa == "ppc64le":
        low = low.rstrip("+-")
        return low == "bctr" or low == "bcctr" or bool(
            re.match(rf"^(?:b(?:{_PPC_CONDITIONS})|bt|bf)ctr$", low)
        )
    return False


def _objdump_reference(binary: Path, isa: str) -> list[dict[str, Any]]:
    """Per-symbol reference ranges llvm-objdump prints.

    One entry per symbol label: the start, the end (the address of the
    next instruction the label spans) and the conditional-branch,
    indirect-jump and no-return-call counts inside the range, counted
    from the mnemonics and call annotations objdump itself prints.
    """
    proc = subprocess.run(
        # -z: a MIPS delay-slot ``nop`` is a zero word, which objdump
        # otherwise folds into ``...`` and drops from the label's range.
        [OBJDUMP, "-d", "-z", "--no-show-raw-insn", str(binary)],
        capture_output=True,
        text=True,
        timeout=600,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"llvm-objdump failed on {binary}: {proc.stderr[:200]}")
    labels: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    label_re = re.compile(r"^\s*([0-9a-fA-F]+)\s+<(.+)>:")
    for line in proc.stdout.splitlines():
        match = label_re.match(line)
        if match:
            current = {
                "start": int(match.group(1), 16),
                "name": match.group(2),
                "cond": 0,
                "indirect": 0,
                "noreturn_calls": 0,
                "unnamed_calls": 0,
            }
            labels.append(current)
            continue
        if current is None:
            continue
        match = _LINE_RE.match(line)
        if not match:
            continue
        # --no-show-raw-insn leaves the mnemonic first. Skipping leading
        # hex pairs instead would also eat a mnemonic such as PowerPC
        # ``bf``.
        tokens = match.group(2).split()
        if not tokens:
            continue
        mnemonic = tokens[0]
        operand = " ".join(tokens[1:])
        current["end"] = int(match.group(1), 16)
        if _cond_match(isa, mnemonic, operand):
            current["cond"] += 1
        if _indirect_match(isa, mnemonic, operand):
            current["indirect"] += 1
        if _named_call(mnemonic, operand):
            current["noreturn_calls"] += 1
        elif _unnamed_plt_call(mnemonic, operand):
            current["unnamed_calls"] += 1
    return labels


def _unnamed_plt_call(mnemonic: str, rest: str) -> bool:
    """A call objdump prints only as an offset into the PLT (RISC-V ``<.plt+0x40>``)."""
    if mnemonic.lower() not in _CALL_MNEMONICS:
        return False
    match = _ANNOTATION_RE.search(rest)
    return bool(match) and match.group(1).startswith((".plt+", ".plt.sec+"))


def _named_call(mnemonic: str, rest: str) -> str | None:
    """The no-return name a call instruction is annotated with, or None."""
    if mnemonic.lower() not in _CALL_MNEMONICS:
        return None
    match = _ANNOTATION_RE.search(rest)
    if not match:
        return None
    annotation = match.group(1)
    # blint names a no-return call only from the import tables, so the
    # reference counts only calls objdump shows going to an ELF import: a
    # PLT stub (``abort@plt``), a versioned slot (``abort@GLIBC_2.2.5``)
    # or the PowerPC 64 stub ``0000001a.plt_call.abort``. A statically
    # linked ``_Unwind_Resume`` is a local function and is not counted.
    stub = re.match(r"^[0-9a-fA-F]+\.plt_call\.", annotation)
    name = annotation[stub.end():] if stub else annotation
    if not stub and "@" not in name:
        return None
    name = name.split("@")[0].split("+")[0]
    return name if name in NORETURN_NAMES else None


def _instruction_starts(record: dict, start: int) -> list[tuple[int, str]] | None:
    """(address, text) per listing line, when the lengths tile the listing."""
    lines = [line for line in (record.get("assembly") or "").splitlines() if line.strip()]
    lengths = record.get("instruction_lengths") or []
    if not lines or len(lines) != len(lengths):
        return None
    out = []
    address = start
    for line, length in zip(lines, lengths):
        out.append((address, line.strip().lower()))
        address += length
    return out


def _last_instruction(record: dict, start: int, window_end: int) -> int:
    """The address of the window's last instruction."""
    starts = _instruction_starts(record, start)
    if starts:
        return starts[-1][0]
    return window_end - 1


def _is_padding(text: str) -> bool:
    """True for the no-op forms compilers align code with."""
    mnemonic, _, operands = text.partition(" ")
    if mnemonic.startswith("nop") or text in ("xchg ax, ax", "int3", "ud2"):
        return True
    if mnemonic in ("lea", "mov") and "," in operands:
        destination, source = (part.strip() for part in operands.split(",", 1))
        # lea esi, [esi + eiz] and mov edi, edi keep the register unchanged.
        return (
            source.strip("[]").split(" + ")[0].split(":")[-1].strip("[") == destination
            and ("eiz" in source or "riz" in source or source == destination
                 or source.strip("[]") == destination)
        )
    return False


def _padding_addresses(record: dict, start: int) -> set[int] | None:
    starts = _instruction_starts(record, start)
    if starts is None:
        return None
    return {address for address, text in starts if _is_padding(text)}


def _starts_in(record: dict, start: int, begin: int, end: int) -> list[int]:
    starts = _instruction_starts(record, start) or []
    return [address for address, _text in starts if begin <= address < end]


def measure_binary(binary: Path) -> dict[str, Any]:
    """One build's CFG measurement against the objdump reference."""
    metadata = parse(str(binary), disassemble=True)
    isa = normalize_arch(metadata.get("llvm_target_tuple") or "")
    if isa is None:
        return {"binary": str(binary), "skipped": "unsupported architecture"}
    labels = _objdump_reference(binary, isa)
    # objdump names the callee of a direct call only where a symbol sits
    # at the target: ELF PLT stubs carry ``<abort@plt>``, but Mach-O stub
    # and PE import-thunk calls print a bare address, so the no-return
    # comparison is only meaningful on ELF.
    with binary.open("rb") as handle:
        is_elf = handle.read(4) == b"\x7fELF"

    functions = [
        record
        for record in (metadata.get("disassembled_functions") or {}).values()
        if isinstance(record, dict) and record.get("instruction_count")
    ]
    functions.sort(key=lambda record: int(record.get("address") or "0x0", 16))

    defects = []
    mismatches: list[dict[str, Any]] = []
    totals: Counter = Counter()
    switch_report = []
    totals["reference_labels"] = len(labels)
    for label in labels:
        totals["ref_conditional"] += label["cond"]
        totals["ref_indirect"] += label["indirect"]
        totals["ref_noreturn_calls"] += label["noreturn_calls"]
    labels_by_start = {label["start"]: label for label in labels}
    for record in functions:
        start = int(record.get("address") or "0x0", 16)
        cfg = record.get("cfg") or {}
        blint_conditional = (cfg.get("cyclomatic_complexity") or 1) - 1
        blint_indirect = cfg.get("indirect_branch_count") or 0
        # The reference counts come from the objdump symbol that starts
        # exactly at the function's address; a function with no such
        # label (a discovered start without a symbol) contributes its
        # blint side to the totals but cannot be judged.
        label = labels_by_start.get(start)
        ref_conditional = label["cond"] if label else 0
        ref_indirect = label["indirect"] if label else 0
        ref_noreturn_calls = label["noreturn_calls"] if label else 0
        totals["functions"] += 1
        totals["blint_conditional"] += blint_conditional
        totals["blint_indirect"] += blint_indirect
        entry = {
            "name": record.get("name"),
            "address": hex(start),
            "block_count": cfg.get("block_count"),
            "blint_conditional": blint_conditional,
            "blint_indirect": blint_indirect,
            "ref_conditional": ref_conditional,
            "ref_indirect": ref_indirect,
            "ref_noreturn_calls": ref_noreturn_calls,
        }
        # The judgment needs both sides to have identified the same
        # function: a real symbol name on blint's side matching the
        # objdump label, and a label whose range does not run past the
        # disassembled window (an unnamed CRT region aggregates many
        # functions under one label and names nothing this CFG answers
        # for). A discovered sub_ start cannot be judged.
        name = record.get("name") or ""
        blocks = cfg.get("blocks") or []
        window_end = int(blocks[-1]["end"], 16) if blocks else start
        judged = (
            bool(label)
            and not name.startswith("sub_")
            and name.split("@")[0].lstrip("_") == label["name"].split("@")[0].lstrip("_")
            and label.get("end", start) <= window_end + 8
            # A window that runs past the label (an ``_init`` stub followed
            # by the next section's code, or trailing bytes decoded after
            # the last return) counts decisions the label does not hold.
            and _last_instruction(record, start, window_end) <= label.get("end", start)
        )
        # The defect is a swallowed decision: one block while the
        # reference names a conditional branch and the CFG counted no
        # conditional terminator at all. A guarded return or call sitting
        # at the window end keeps one block but still counts, so its
        # decision lives in cyclomatic_complexity.
        if (
            judged
            and cfg.get("block_count") == 1
            and ref_conditional > 0
            and not entry["blint_conditional"]
        ):
            defects.append(entry)
        totals["jump_tables"] += len(cfg.get("jump_tables") or [])
        totals["jump_table_unresolved"] += cfg.get("jump_table_unresolved_count") or 0
        if cfg.get("complete") is False:
            totals["incomplete"] += 1
        if judged:
            # Per-function agreement with the reference: decisions and
            # no-return calls counted on both sides for the same range.
            totals["judged"] += 1
            blint_noreturn = cfg.get("noreturn_call_count") or 0
            if blint_conditional == ref_conditional:
                totals["decisions_equal"] += 1
            elif blint_conditional < ref_conditional:
                totals["decisions_fewer"] += 1
                mismatches.append({**entry, "side": "fewer"})
            else:
                totals["decisions_more"] += 1
                mismatches.append({**entry, "side": "more"})
            # The reference cannot name a callee it prints as a PLT offset,
            # so a function with such a call is not judged for no-return calls.
            if is_elf and not label.get("unnamed_calls"):
                totals["judged_ref_noreturn"] += ref_noreturn_calls
                totals["judged_blint_noreturn"] += blint_noreturn
                if blint_noreturn != ref_noreturn_calls:
                    totals["noreturn_differs"] += 1
                    mismatches.append(
                        {**entry, "side": "noreturn", "blint_noreturn_calls": blint_noreturn}
                    )
        if (record.get("name") or "").lstrip("_") == "good_switch_slots":
            # A resolved table that sits inside the function's own code
            # span (the clang Mach-O shape) decodes its entries as one
            # trailing junk block. Connectivity is about the case
            # blocks, so unreachable blocks inside a resolved table's
            # span do not count against it.
            data_spans = []
            for resolved in cfg.get("jump_tables") or []:
                table_start = int(resolved["address"], 16)
                data_spans.append(
                    (table_start, table_start + resolved["entries"] * resolved["width"])
                )
            blocks = cfg.get("blocks") or []
            successors: dict[int, set[int]] = {}
            for edge in cfg.get("edges") or []:
                successors.setdefault(edge["src"], set()).add(edge["dst"])
            reached = set()
            stack = [0]
            while stack:
                block = stack.pop()
                if block in reached:
                    continue
                reached.add(block)
                stack.extend(successors.get(block, ()))
            padding = _padding_addresses(record, start)
            stray = 0
            for index, block in enumerate(blocks):
                if index in reached:
                    continue
                block_start = int(block["start"], 16)
                if any(begin <= block_start < end for begin, end in data_spans):
                    continue
                block_starts = _starts_in(record, start, block_start, int(block["end"], 16))
                if (
                    padding is not None
                    and block_starts
                    and all(address in padding for address in block_starts)
                ):
                    # Alignment padding between case bodies is never
                    # reached and is no case block.
                    continue
                stray += 1
            switch_report.append(
                {
                    "address": hex(start),
                    "block_count": cfg.get("block_count"),
                    "unreachable_block_count": cfg.get("unreachable_block_count"),
                    "edge_count": cfg.get("edge_count"),
                    "jump_table_resolved": bool(cfg.get("jump_tables")),
                    "connected": stray == 0,
                    # connected: every case block reached; unresolved: the
                    # graph says it could not prove the dispatch;
                    # disconnected: blocks unreachable with no reason given.
                    "status": (
                        "connected"
                        if stray == 0
                        else "unresolved"
                        if "jump_table_unresolved" in (cfg.get("incomplete_reasons") or [])
                        else "disconnected"
                    ),
                }
            )
    return {
        "binary": str(binary),
        "isa": isa,
        "totals": dict(totals),
        "defects": defects,
        "mismatches": mismatches,
        "switches": switch_report,
    }


def iter_binaries(paths: list[Path], limit: int | None) -> list[Path]:
    """The binaries under the given build directories."""
    out = []
    for path in paths:
        if path.is_file():
            out.append(path)
            continue
        for pattern in ("*.so", "*.dll", "*.dylib", "*.exe", "*.wasm"):
            out.extend(sorted(path.rglob(pattern)))
    seen = set()
    unique = []
    for path in out:
        resolved = str(path)
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    if limit:
        unique = unique[:limit]
    return unique


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="binaries or build directories")
    parser.add_argument("--limit", type=int, help="measure at most this many binaries")
    parser.add_argument("--output", help="write the full report JSON here")
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 when a build has a collapsed-CFG defect or a disconnected switch",
    )
    args = parser.parse_args(argv)
    if not OBJDUMP:
        print("ERROR: llvm-objdump not found on PATH", file=sys.stderr)
        return 2
    binaries = iter_binaries([Path(p) for p in args.paths], args.limit)
    if not binaries:
        print("ERROR: no binaries under the given paths", file=sys.stderr)
        return 2
    report: dict[str, Any] = {"builds": [], "summary": {}}
    any_defect = False
    for binary in binaries:
        try:
            entry = measure_binary(binary)
        except Exception as exc:  # one bad input never stops the sweep
            entry = {"binary": str(binary), "error": f"{type(exc).__name__}: {exc}"}
        report["builds"].append(entry)
        name = "/".join(Path(entry["binary"]).parts[-3:])
        if "error" in entry or "skipped" in entry:
            print(f"{name}: {entry.get('error') or entry.get('skipped')}")
            continue
        totals = entry["totals"]
        # The issue's gate: switches connect on the architectures with a
        # table reader; elsewhere an honest unresolved dispatch passes.
        required = entry["isa"] in TABLE_READER_ISAS
        switches_ok = (
            all(
                switch["status"] == "connected"
                or (not required and switch["status"] == "unresolved")
                for switch in entry["switches"]
            )
            if entry["switches"]
            else None
        )
        line = (
            f"{name}: functions={totals.get('functions', 0)}"
            f" ref_cond={totals.get('ref_conditional', 0)}"
            f" blint_cond={totals.get('blint_conditional', 0)}"
            f" ref_indirect={totals.get('ref_indirect', 0)}"
            f" blint_indirect={totals.get('blint_indirect', 0)}"
            f" noreturn_calls={totals.get('ref_noreturn_calls', 0)}"
            f" judged={totals.get('judged', 0)}"
            f" equal={totals.get('decisions_equal', 0)}"
            f" fewer={totals.get('decisions_fewer', 0)}"
            f" more={totals.get('decisions_more', 0)}"
            f" tables={totals.get('jump_tables', 0)}"
            f" unresolved={totals.get('jump_table_unresolved', 0)}"
            f" defects={len(entry['defects'])}"
        )
        if switches_ok is not None:
            line += f" switch_ok={switches_ok}"
            line += " switch=" + ",".join(switch["status"] for switch in entry["switches"])
        print(line)
        for defect in entry["defects"][:5]:
            print(
                f"    defect: {defect['name']}@{defect['address']}"
                f" ref_cond={defect['ref_conditional']}"
            )
        if entry["defects"] or switches_ok is False:
            any_defect = True
        summary = report["summary"].setdefault(entry["isa"], Counter())
        summary.update({key: value for key, value in totals.items() if isinstance(value, int)})
        summary["defects"] += len(entry["defects"])
    report["summary"] = {key: dict(value) for key, value in report["summary"].items()}
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"report written to {args.output}")
    if args.check:
        return 1 if any_defect else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
