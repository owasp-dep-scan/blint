#!/usr/bin/env python3
"""Measure instruction forms and parser/oracle coverage over corpus builds.

Disassembles every function of the selected ``plain-O2`` builds through
blint's nyxstone path (including ARM32 per-function Thumb/ARM mode selection
and ``$d`` data-span skipping), groups instructions by form (mnemonic plus
normalized operand pattern), and optionally evaluates the operand model in
``blint.lib.memsafe.isa`` and compares parsed memory operands and branch
targets against ``llvm-objdump``.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import lief

from blint.lib.disassembler import (
    NYXSTONE_AVAILABLE,
    Nyxstone,
    _arm32_arbiter_pick,
    _arm32_code_spans,
    _arm32_data_pointer_modes,
    _arm32_function_mode,
    _arm32_mapping_symbol_modes,
    _arm32_mode_at,
    _arm32_mode_triples,
    _arm32_section_for_address,
    _default_disassembly_features,
    _disassemble_arm32_span,
    _is_arm32_target,
    _longest_decodable_prefix,
    _merge_features,
    _to_nyxstone_triple,
    _try_disassemble,
)
from blint.lib.funcdisc.complete import executable_ranges

TIER1_PREFIXES = ("binary__", "c__", "cpp__")
NATIVE_EXTS = {".so", ".dylib", ".dll", ".exe", ""}

# Instruction-form normalization helpers (syntax-level, independent of parsers).
_X86_SIZE_KW_RE = re.compile(
    r"\b(?:byte|word|dword|qword|xmmword|ymmword|zmmword|tbyte|fword|oword|ptr)\b",
    re.IGNORECASE,
)
_HEX_OR_DEC_RE = re.compile(r"^[+-]?(?:0x[0-9a-fA-F]+|[0-9a-fA-F]+h|\d+)$")
_X86_SEG_RE = re.compile(r"\b(fs|gs|cs|ds|es|ss)\s*:", re.IGNORECASE)
_SHIFT_OP_RE = re.compile(
    r"^(?:lsl|lsr|asr|ror|rrx|uxtb|uxth|uxtw|uxtx|sxtb|sxth|sxtw|sxtx|msl)\b",
    re.IGNORECASE,
)


def _split_top_level(text: str) -> list[str]:
    """Split operand text on commas outside brackets and braces."""
    parts: list[str] = []
    cur: list[str] = []
    depth_sq = 0
    depth_br = 0
    depth_pa = 0
    for ch in text:
        if ch == "[":
            depth_sq += 1
        elif ch == "]":
            depth_sq = max(0, depth_sq - 1)
        elif ch == "{":
            depth_br += 1
        elif ch == "}":
            depth_br = max(0, depth_br - 1)
        elif ch == "(":
            depth_pa += 1
        elif ch == ")":
            depth_pa = max(0, depth_pa - 1)
        elif ch == "," and depth_sq == 0 and depth_br == 0 and depth_pa == 0:
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _classify_x86_mem(expr: str) -> str:
    seg = ""
    seg_m = _X86_SEG_RE.search(expr)
    if seg_m:
        seg = f"{seg_m.group(1).lower()}:"
    inner_m = re.search(r"\[([^\]]+)\]", expr)
    if not inner_m:
        return "mem"
    inner = inner_m.group(1).strip()
    tokens = re.findall(r"[+-]?[^+-]+", inner.replace(" ", ""))
    has_rip = False
    regs = 0
    has_scale = False
    has_disp = False
    for tok in tokens:
        t = tok.lstrip("+-").lower()
        if not t:
            continue
        if "*" in t:
            has_scale = True
            regs += 1
        elif _HEX_OR_DEC_RE.match(t):
            has_disp = True
        elif t in ("rip", "eip"):
            has_rip = True
        else:
            regs += 1
    if has_rip:
        return f"{seg}mem(rip+disp)" if has_disp else f"{seg}mem(rip)"
    if regs == 0:
        return f"{seg}mem(abs)"
    if regs == 1 and not has_scale:
        return f"{seg}mem(base+disp)" if has_disp else f"{seg}mem(base)"
    if regs == 1 and has_scale:
        return f"{seg}mem(index*scale+disp)" if has_disp else f"{seg}mem(index*scale)"
    if has_scale:
        return (
            f"{seg}mem(base+index*scale+disp)" if has_disp else f"{seg}mem(base+index*scale)"
        )
    return f"{seg}mem(base+index+disp)" if has_disp else f"{seg}mem(base+index)"


def _classify_arm_mem(expr: str, post_index: bool = False) -> str:
    pre_wb = expr.endswith("!")
    inner = expr.rstrip("!").strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1].strip()
    parts = [p.strip() for p in inner.split(",") if p.strip()]
    suffix = "!" if pre_wb else ("+post" if post_index else "")
    if not parts:
        return f"mem{suffix}"
    base = parts[0].lower()
    base_tag = "pc" if base == "pc" else "base"
    if len(parts) == 1:
        return f"mem({base_tag}){suffix}"
    rest = parts[1:]
    if len(rest) == 1:
        if rest[0].startswith("#") or _HEX_OR_DEC_RE.match(rest[0]):
            return f"mem({base_tag}+disp){suffix}"
        return f"mem({base_tag}+index){suffix}"
    return f"mem({base_tag}+index+mod){suffix}"


def _classify_operand(arch_family: str, op: str, mnemonic: str) -> str:
    s = op.strip()
    if not s:
        return ""
    if s.startswith("{") and "}" in s:
        return "reglist"
    if arch_family in ("x86_64", "i386"):
        if "[" in s and "]" in s:
            return _classify_x86_mem(s)
        if _HEX_OR_DEC_RE.match(s):
            return "imm"
        if ":" in s and not s.startswith("["):
            return "seg:off"
        return "reg"
    if arch_family in ("aarch64", "arm32"):
        if s.startswith("["):
            return _classify_arm_mem(s)
        if s.startswith("#") or _HEX_OR_DEC_RE.match(s):
            return "imm"
        if _SHIFT_OP_RE.match(s):
            return "shift"
        if s.startswith("!"):
            return "reg!"
        if s.endswith("!"):
            return "reg!"
        return "reg"
    if arch_family in ("riscv64", "mips", "ppc64le"):
        if "(" in s and s.endswith(")"):
            disp, _rest = s.split("(", 1)
            disp = disp.strip()
            if disp and disp != "0":
                return "mem(base+disp)"
            return "mem(base)"
        if _HEX_OR_DEC_RE.match(s) or (s.startswith("#") and _HEX_OR_DEC_RE.match(s[1:])):
            return "imm"
        return "reg"
    return "op"


def instruction_form(arch_family: str, assembly: str) -> str:
    """Return ``mnemonic <pattern>`` for one disassembled instruction."""
    text = " ".join((assembly or "").strip().split())
    if not text:
        return "<empty>"
    # Handle x86 prefix mnemonics (lock, rep, repne, etc.)
    parts = text.split(None, 1)
    mnem = parts[0].lower()
    ops_text = parts[1] if len(parts) > 1 else ""
    if arch_family in ("x86_64", "i386") and mnem in (
        "lock",
        "rep",
        "repe",
        "repz",
        "repne",
        "repnz",
        "bnd",
        "notrack",
        "data16",
        "cs",
        "ds",
        "es",
        "fs",
        "gs",
        "ss",
    ):
        sub = ops_text.split(None, 1)
        if sub:
            mnem = f"{mnem} {sub[0].lower()}"
            ops_text = sub[1] if len(sub) > 1 else ""
    if not ops_text:
        return mnem
    ops = _split_top_level(ops_text)
    patterns: list[str] = []
    i = 0
    while i < len(ops):
        op = ops[i]
        if (
            arch_family in ("aarch64", "arm32")
            and op.startswith("[")
            and op.endswith("]")
            and i + 1 < len(ops)
            and (
                ops[i + 1].startswith("#")
                or _HEX_OR_DEC_RE.match(ops[i + 1])
                or (
                    arch_family == "arm32"
                    and re.match(r"^[+-]?r\d+$", ops[i + 1].strip().lower())
                )
            )
            and mnem.startswith(("ld", "st", "vld", "vst"))
        ):
            patterns.append(_classify_arm_mem(op, post_index=True))
            i += 2
            continue
        patterns.append(_classify_operand(arch_family, op, mnem))
        i += 1
    return f"{mnem} {', '.join(patterns)}"


def detect_binary_arch(parsed_obj: Any) -> tuple[str, str] | None:
    """Return ``(arch_family, llvm_triple)`` for a LIEF binary, or None."""
    if isinstance(parsed_obj, lief.ELF.Binary):
        hdr = parsed_obj.header
        mach = hdr.machine_type
        is_64 = hdr.identity_class == lief.ELF.Header.CLASS.ELF64
        is_le = hdr.identity_data == lief.ELF.Header.ELF_DATA.LSB
        if mach == lief.ELF.ARCH.X86_64:
            return "x86_64", "x86_64-unknown-linux-gnu"
        if mach == lief.ELF.ARCH.I386:
            return "i386", "i686-unknown-linux-gnu"
        if mach == lief.ELF.ARCH.AARCH64:
            return "aarch64", "aarch64-unknown-linux-gnu"
        if mach == lief.ELF.ARCH.ARM:
            return "arm32", "arm-unknown-linux-gnu"
        if mach == lief.ELF.ARCH.RISCV:
            return ("riscv64", "riscv64-unknown-linux-gnu") if is_64 else None
        if mach in (lief.ELF.ARCH.MIPS, lief.ELF.ARCH.MIPS_RS3_LE):
            if is_64:
                return "mips", (
                    "mips64el-unknown-linux-gnu" if is_le else "mips64-unknown-linux-gnu"
                )
            return "mips", ("mipsel-unknown-linux-gnu" if is_le else "mips-unknown-linux-gnu")
        if mach == lief.ELF.ARCH.PPC64 and is_le:
            return "ppc64le", "ppc64le-unknown-linux-gnu"
        return None
    if isinstance(parsed_obj, lief.MachO.Binary):
        cpu = parsed_obj.header.cpu_type
        if cpu == lief.MachO.Header.CPU_TYPE.X86_64:
            return "x86_64", "x86_64-apple-macosx"
        if cpu == lief.MachO.Header.CPU_TYPE.X86:
            return "i386", "i686-apple-macosx"
        if cpu == lief.MachO.Header.CPU_TYPE.ARM64:
            return "aarch64", "aarch64-apple-macosx"
        return None
    if isinstance(parsed_obj, lief.PE.Binary):
        mach = parsed_obj.header.machine
        if mach == lief.PE.Header.MACHINE_TYPES.AMD64:
            return "x86_64", "x86_64-pc-windows-msvc"
        if mach == lief.PE.Header.MACHINE_TYPES.I386:
            return "i386", "i686-pc-windows-msvc"
        if mach == lief.PE.Header.MACHINE_TYPES.ARM64:
            return "aarch64", "aarch64-pc-windows-msvc"
        return None
    return None


def _open_lief(path: Path) -> Any:
    if lief.is_macho(str(path)):
        fat = lief.MachO.parse(str(path))
        return fat.at(0) if fat and len(fat) > 0 else None
    if lief.is_pe(str(path)):
        return lief.PE.parse(str(path), lief.PE.ParserConfig.all)
    return lief.parse(str(path))


def _collect_functions(parsed_obj: Any, is_arm32: bool) -> list[tuple[str, int, int, int]]:
    """Return sorted deduplicated ``(name, raw_addr, aligned_addr, size)``."""
    imagebase = 0
    if isinstance(parsed_obj, lief.PE.Binary):
        imagebase = int(parsed_obj.optional_header.imagebase)
    exec_ranges = executable_ranges(parsed_obj)

    def _in_exec(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in exec_ranges)

    by_addr: dict[int, tuple[str, int, int]] = {}

    def _add(name: str, raw_addr: int, size: int) -> None:
        if raw_addr <= 0:
            return
        if is_arm32 and re.match(r"^\$[atd](\.\d+)?$", name or ""):
            return
        aligned = raw_addr & ~1 if is_arm32 else raw_addr
        va = aligned + imagebase if isinstance(parsed_obj, lief.PE.Binary) else aligned
        if not _in_exec(va):
            return
        prev = by_addr.get(aligned)
        if prev is None:
            by_addr[aligned] = (name or f"sub_{aligned:x}", raw_addr, max(int(size or 0), 0))
        else:
            old_name, old_raw, old_size = prev
            new_name = (
                name
                if (name and not name.startswith("sub_") and old_name.startswith("sub_"))
                else old_name
            )
            new_raw = raw_addr if (is_arm32 and (raw_addr & 1)) else old_raw
            new_size = max(old_size, int(size or 0))
            by_addr[aligned] = (new_name, new_raw, new_size)

    if isinstance(parsed_obj, lief.ELF.Binary):
        for sym in list(parsed_obj.symtab_symbols) + list(parsed_obj.dynamic_symbols):
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if sym.type == lief.ELF.Symbol.TYPE.FUNC and sym.value:
                    _add(sym.name or "", int(sym.value), int(sym.size or 0))
        for fn in parsed_obj.functions:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if fn.address:
                    _add(fn.name or "", int(fn.address), int(fn.size or 0))
    elif isinstance(parsed_obj, lief.MachO.Binary):
        for fn in parsed_obj.functions:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if fn.address:
                    _add(fn.name or "", int(fn.address), int(fn.size or 0))
    elif isinstance(parsed_obj, lief.PE.Binary):
        for fn in parsed_obj.functions:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if fn.address:
                    # LIEF PE functions are RVAs or VAs depending on version
                    addr = int(fn.address)
                    rva = addr - imagebase if addr >= imagebase else addr
                    _add(fn.name or "", rva, int(fn.size or 0))
        if parsed_obj.has_exports:
            for exp in parsed_obj.get_export().entries:
                with contextlib.suppress(AttributeError, TypeError, ValueError):
                    if exp.address:
                        _add(exp.name or "", int(exp.address), 0)

    addrs = sorted(by_addr)
    result: list[tuple[str, int, int, int]] = []
    for idx, aligned in enumerate(addrs):
        name, raw_addr, size = by_addr[aligned]
        if size <= 0:
            if idx + 1 < len(addrs):
                next_a = addrs[idx + 1]
                # Keep inside the same executable range
                va = aligned + imagebase if isinstance(parsed_obj, lief.PE.Binary) else aligned
                end_va = va + (next_a - aligned)
                for lo, hi in exec_ranges:
                    if lo <= va < hi:
                        end_va = min(end_va, hi)
                        break
                size = max(end_va - va, 0)
            else:
                size = 256
        size = min(size, 65536)
        if size > 0:
            result.append((name, raw_addr, aligned, size))
    return result


class _NyxstonePool:
    """Cache Nyxstone instances by triple."""

    def __init__(self) -> None:
        self._cache: dict[tuple[str, str], Any] = {}

    def get(self, triple: str, cpu: str = "") -> Any:
        nyx_triple = _to_nyxstone_triple(triple)
        key = (nyx_triple, cpu)
        if key not in self._cache:
            feats = _merge_features(_default_disassembly_features(nyx_triple), "")
            if nyx_triple.startswith("ppc64"):
                cpu = cpu or "pwr8"
            self._cache[key] = Nyxstone(target_triple=nyx_triple, cpu=cpu, features=feats)
        return self._cache[key]


def disassemble_binary_functions(
    path: Path, pool: _NyxstonePool
) -> tuple[str, str, list[dict[str, Any]]] | None:
    """Disassemble all functions in ``path`` using blint's nyxstone path.

    Returns ``(arch_family, llvm_triple, functions)`` where each function dict
    has ``name``, ``address``, ``mode`` and ``instructions`` (each a dict with
    ``address``, ``bytes``, ``assembly``, ``mode``).
    """
    parsed_obj = _open_lief(path)
    if parsed_obj is None:
        return None
    detected = detect_binary_arch(parsed_obj)
    if detected is None:
        return None
    arch_family, triple = detected
    is_arm32 = _is_arm32_target(triple)
    imagebase = (
        int(parsed_obj.optional_header.imagebase)
        if isinstance(parsed_obj, lief.PE.Binary)
        else 0
    )
    exec_ranges = executable_ranges(parsed_obj)
    funcs = _collect_functions(parsed_obj, is_arm32)
    if not funcs:
        return arch_family, triple, []

    arm_inst = thumb_inst = main_inst = None
    mapping_modes: dict[int, list[tuple[int, str]]] = {}
    pointer_modes: dict[int, str] = {}
    known_starts = {aligned for _, _, aligned, _ in funcs}

    if is_arm32:
        arm_t, thumb_t = _arm32_mode_triples(_to_nyxstone_triple(triple))
        arm_inst = pool.get(arm_t)
        thumb_inst = pool.get(thumb_t)
        mapping_modes = _arm32_mapping_symbol_modes(parsed_obj)
        pointer_modes = _arm32_data_pointer_modes(parsed_obj, known_starts)
    else:
        main_inst = pool.get(triple)

    out_funcs: list[dict[str, Any]] = []
    for name, raw_addr, aligned, size in funcs:
        va = aligned + imagebase if isinstance(parsed_obj, lief.PE.Binary) else aligned
        try:
            content = parsed_obj.get_content_from_virtual_address(va, size)
            if not content or isinstance(content, lief.lief_errors):
                continue
            byte_list = list(bytes(content))
        except Exception:
            continue
        if not byte_list:
            continue

        decoded_items: list[dict[str, Any]] = []
        used_mode: str | None = None

        if is_arm32:
            shndx = _arm32_section_for_address(parsed_obj, aligned)
            sec_modes = mapping_modes.get(shndx, []) if shndx is not None else []
            has_sym = bool(name and not name.startswith("sub_")) or bool(raw_addr & 1)
            fn_mode, _src = _arm32_function_mode(
                raw_addr, sec_modes, has_symbol=has_sym, pointer_modes=pointer_modes
            )
            if fn_mode == "data":
                continue
            spans = _arm32_code_spans(aligned, len(byte_list), sec_modes)
            for span_start, span_len in spans:
                off = span_start - aligned
                span_bytes = byte_list[off : off + span_len]
                if not span_bytes:
                    continue
                span_mode = _arm32_mode_at(sec_modes, span_start) or fn_mode
                order = (
                    [(arm_inst, "arm"), (thumb_inst, "thumb")]
                    if span_mode == "arm"
                    else [(thumb_inst, "thumb"), (arm_inst, "arm")]
                )
                span_ins = None
                span_used = None
                if span_mode is None:
                    picked = _arm32_arbiter_pick(
                        [
                            (m, _disassemble_arm32_span(inst, span_bytes, span_start))
                            for inst, m in order
                        ],
                        span_start,
                        span_len,
                        exec_ranges,
                        known_starts,
                    )
                    if picked:
                        span_used, span_ins = picked
                else:
                    for inst, m in order:
                        cand = _disassemble_arm32_span(inst, span_bytes, span_start)
                        if cand:
                            span_ins, span_used = cand, m
                            break
                if span_ins:
                    if used_mode is None:
                        used_mode = span_used
                    for ins in span_ins:
                        decoded_items.append(
                            {
                                "address": int(ins.address),
                                "bytes": bytes(ins.bytes),
                                "assembly": ins.assembly,
                                "mode": span_used,
                            }
                        )
        else:
            ins_list = _try_disassemble(main_inst, byte_list, va)
            if not ins_list:
                ins_list = _longest_decodable_prefix(main_inst, byte_list, va)
            for ins in ins_list or ():
                decoded_items.append(
                    {
                        "address": int(ins.address),
                        "bytes": bytes(ins.bytes),
                        "assembly": ins.assembly,
                        "mode": None,
                    }
                )

        if decoded_items:
            out_funcs.append(
                {
                    "name": name,
                    "address": va,
                    "mode": used_mode,
                    "instructions": decoded_items,
                }
            )
    return arch_family, triple, out_funcs


def find_binaries(root: Path, opt: str, tier1_only: bool) -> list[Path]:
    """Find binaries under ``root`` matching ``*/<opt>/*``."""
    found: list[Path] = []
    for opt_dir in sorted(root.rglob(opt)):
        if not opt_dir.is_dir():
            continue
        if "wasm32" in str(opt_dir):
            continue
        for entry in sorted(opt_dir.iterdir()):
            if not entry.is_file():
                continue
            if entry.suffix.lower() not in NATIVE_EXTS:
                continue
            if tier1_only and not entry.name.startswith(TIER1_PREFIXES):
                continue
            found.append(entry)
    return found


def _parse_objdump_output(
    binary: Path, arch_family: str, objdump_bin: str
) -> dict[int, tuple[str, str]]:
    """Map instruction address -> ``(mnemonic, operand_text)`` from llvm-objdump."""
    cmd = [objdump_bin, "-d", "--no-show-raw-insn"]
    if arch_family in ("x86_64", "i386"):
        cmd.append("--x86-asm-syntax=intel")
    cmd.append(str(binary))
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return {}
    mapping: dict[int, tuple[str, str]] = {}
    line_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+(\S+)(?:\s+(.*))?$")
    for line in proc.stdout.splitlines():
        m = line_re.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        mnem = m.group(2).strip().lower()
        rest = (m.group(3) or "").strip()
        if arch_family in ("x86_64", "i386") and mnem in (
            "lock",
            "rep",
            "repe",
            "repz",
            "repne",
            "repnz",
            "bnd",
            "notrack",
            "data16",
        ):
            sub = rest.split(None, 1)
            if sub:
                mnem = f"{mnem} {sub[0].lower()}"
                rest = sub[1] if len(sub) > 1 else ""
        # Strip trailing objdump comments/annotations (`@ ...`, `// ...`, `; ...`;
        # `# ...` only on non-ARM targets since `#` introduces ARM immediates).
        comment_re = r"\s+(?://|;|@)" if arch_family in ("arm32", "aarch64") else r"\s+(?:#|//|;|@)"
        rest = re.split(comment_re, rest, maxsplit=1)[0].strip()
        mapping[addr] = (mnem, rest)
    return mapping


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--root",
        type=Path,
        required=True,
        help="Root directory containing toolchain/target/<opt>/ binaries.",
    )
    ap.add_argument("--opt", default="plain-O2", help="Build config directory name.")
    ap.add_argument(
        "--all-tiers",
        action="store_true",
        help="Include all binaries instead of only tier-1 (binary__/c__/cpp__) files.",
    )
    ap.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Optional cap on binaries per target directory (0 = all).",
    )
    ap.add_argument(
        "--top",
        type=int,
        default=40,
        help="Number of top forms to print per architecture (0 = all).",
    )
    ap.add_argument(
        "--parse",
        action="store_true",
        help="Run blint.lib.memsafe.isa parser and report parsed vs not-parsed forms.",
    )
    ap.add_argument(
        "--oracle",
        action="store_true",
        help="Compare parsed memory operands and branch targets against llvm-objdump.",
    )
    ap.add_argument("--json-out", type=Path, help="Optional JSON report path.")
    args = ap.parse_args()

    if not NYXSTONE_AVAILABLE:
        print("ERROR: nyxstone is not installed in this environment.", file=sys.stderr)
        return 2

    parse_instructions_fn = None
    if args.parse or args.oracle:
        from blint.lib.memsafe.isa import parse_instructions as parse_instructions_fn

    objdump_bin = shutil.which("llvm-objdump") or "/opt/homebrew/opt/llvm/bin/llvm-objdump"
    if args.oracle and not os.path.isfile(objdump_bin):
        print(f"ERROR: llvm-objdump not found at {objdump_bin}", file=sys.stderr)
        return 2

    binaries = find_binaries(args.root, args.opt, tier1_only=not args.all_tiers)
    if args.limit > 0:
        grouped: dict[Path, list[Path]] = defaultdict(list)
        for b in binaries:
            grouped[b.parent].append(b)
        binaries = []
        for parent in sorted(grouped):
            binaries.extend(grouped[parent][: args.limit])

    pool = _NyxstonePool()
    stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "binaries": 0,
            "functions": 0,
            "instructions": 0,
            "forms": Counter(),
            "parsed_instructions": 0,
            "unparsed_instructions": 0,
            "parsed_forms": Counter(),
            "unparsed_forms": Counter(),
            "unparsed_samples": {},
            "oracle_branch_agree": 0,
            "oracle_branch_disagree": Counter(),
            "oracle_mem_agree": 0,
            "oracle_mem_disagree": Counter(),
            "oracle_disagree_samples": {},
        }
    )

    for binary in binaries:
        res = disassemble_binary_functions(binary, pool)
        if res is None:
            continue
        arch_family, triple, funcs = res
        st = stats[arch_family]
        st["binaries"] += 1
        st["functions"] += len(funcs)

        objdump_map: dict[int, tuple[str, str]] = {}
        if args.oracle and funcs:
            objdump_map = _parse_objdump_output(binary, arch_family, objdump_bin)

        for fn in funcs:
            ins_list = fn["instructions"]
            parsed_list = (
                parse_instructions_fn(
                    [
                        (
                            ins["assembly"],
                            ins["address"],
                            len(ins["bytes"]),
                            ins["bytes"],
                            ins["mode"],
                        )
                        for ins in ins_list
                    ],
                    arch=triple,
                    mode=fn["mode"],
                )
                if parse_instructions_fn is not None
                else None
            )
            for idx, ins in enumerate(ins_list):
                st["instructions"] += 1
                form = instruction_form(arch_family, ins["assembly"])
                st["forms"][form] += 1
                if parsed_list is not None:
                    parsed = parsed_list[idx]
                    if parsed.parsed:
                        st["parsed_instructions"] += 1
                        st["parsed_forms"][form] += 1
                        if args.oracle and ins["address"] in objdump_map:
                            _check_oracle(
                                st,
                                arch_family,
                                triple,
                                parsed,
                                objdump_map[ins["address"]],
                                binary.name,
                            )
                    else:
                        st["unparsed_instructions"] += 1
                        st["unparsed_forms"][form] += 1
                        if form not in st["unparsed_samples"]:
                            st["unparsed_samples"][form] = ins["assembly"]

    report: dict[str, Any] = {}
    for arch in sorted(stats):
        st = stats[arch]
        forms_sorted = st["forms"].most_common()
        unparsed_sorted = st["unparsed_forms"].most_common()
        print(
            f"\n=== {arch} === binaries={st['binaries']} functions={st['functions']} "
            f"instructions={st['instructions']} forms={len(forms_sorted)}"
        )
        if args.parse or args.oracle:
            pct = (
                100.0 * st["parsed_instructions"] / st["instructions"]
                if st["instructions"]
                else 0.0
            )
            print(
                f"  parsed={st['parsed_instructions']} ({pct:.2f}%) "
                f"not_parsed={st['unparsed_instructions']} "
                f"parsed_forms={len(st['parsed_forms'])} "
                f"unparsed_forms={len(unparsed_sorted)}"
            )
            if unparsed_sorted:
                print("  not-parsed forms:")
                for fm, cnt in unparsed_sorted[: (args.top or len(unparsed_sorted))]:
                    sample = st["unparsed_samples"].get(fm, "")
                    print(f"    {cnt:6d}  {fm}   e.g. `{sample}`")
        else:
            limit = args.top if args.top > 0 else len(forms_sorted)
            for fm, cnt in forms_sorted[:limit]:
                print(f"  {cnt:6d}  {fm}")
        if args.oracle:
            print(
                f"  oracle branch_agree={st['oracle_branch_agree']} "
                f"branch_disagree={dict(st['oracle_branch_disagree'])}"
            )
            print(
                f"  oracle mem_agree={st['oracle_mem_agree']} "
                f"mem_disagree={dict(st['oracle_mem_disagree'])}"
            )
            for cause, sample in st["oracle_disagree_samples"].items():
                print(f"    disagree[{cause}]: {sample}")
        report[arch] = {
            "binaries": st["binaries"],
            "functions": st["functions"],
            "instructions": st["instructions"],
            "forms_count": len(forms_sorted),
            "top_forms": forms_sorted[: args.top] if args.top > 0 else forms_sorted,
            "parsed_instructions": st["parsed_instructions"],
            "unparsed_instructions": st["unparsed_instructions"],
            "parsed_forms_count": len(st["parsed_forms"]),
            "unparsed_forms_count": len(unparsed_sorted),
            "unparsed_forms": [
                {"form": fm, "count": cnt, "sample": st["unparsed_samples"].get(fm, "")}
                for fm, cnt in unparsed_sorted
            ],
            "oracle_branch_agree": st["oracle_branch_agree"],
            "oracle_branch_disagree": dict(st["oracle_branch_disagree"]),
            "oracle_mem_agree": st["oracle_mem_agree"],
            "oracle_mem_disagree": dict(st["oracle_mem_disagree"]),
        }

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


_OBJDUMP_TARGET_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]+)\s+<[^>]+>")


def _check_oracle(
    st: dict[str, Any],
    arch_family: str,
    triple: str,
    parsed: Any,
    objdump_entry: tuple[str, str],
    binary_name: str,
) -> None:
    """Compare parsed branch target and memory operand against llvm-objdump."""
    od_mnem, od_ops = objdump_entry
    # Branch target comparison
    if parsed.target is not None:
        m = _OBJDUMP_TARGET_RE.search(od_ops)
        if m:
            od_target = int(m.group(1), 16)
            if od_target == parsed.target:
                st["oracle_branch_agree"] += 1
            else:
                cause = "target-mismatch"
                st["oracle_branch_disagree"][cause] += 1
                st["oracle_disagree_samples"].setdefault(
                    f"branch:{cause}",
                    f"{binary_name} {parsed.address:#x}: model={parsed.target:#x} "
                    f"objdump={od_target:#x} nyx=`{parsed.mnemonic} {parsed.operand_text}` "
                    f"od=`{od_mnem} {od_ops}`",
                )
    # Memory operand comparison (explicit memory accesses and lea address_operand)
    mem = None
    if parsed.memory:
        # Prefer an explicit memory operand over implicit stack access
        mem = parsed.memory[0]
    elif parsed.address_operand is not None:
        mem = parsed.address_operand
    if mem is not None:
        # Skip implicit stack accesses (push/pop/call/ret) that objdump doesn't print as [...]/(...)
        has_bracket_or_paren = ("[" in od_ops and "]" in od_ops) or (
            "(" in od_ops and ")" in od_ops
        )
        if not has_bracket_or_paren:
            return
        od_mem = _extract_objdump_mem(triple, od_ops)
        if od_mem is None:
            return
        od_base, od_index, od_scale, od_disp = od_mem
        m_base = mem.base.family if mem.base else None
        m_index = mem.index.family if mem.index else None
        m_scale = mem.scale
        m_disp = mem.displacement
        if (m_base, m_index, m_scale, m_disp) == (od_base, od_index, od_scale, od_disp):
            st["oracle_mem_agree"] += 1
        else:
            cause = "mem-mismatch"
            if m_base == "rip" and od_base == "rip":
                cause = "rip-disp-style"
            elif m_base == od_base and m_index == od_index and m_scale == od_scale:
                cause = "disp-mismatch"
            elif m_base == od_index and m_index == od_base and m_scale == 1 and od_scale == 1:
                cause = "base-index-swap"
            st["oracle_mem_disagree"][cause] += 1
            st["oracle_disagree_samples"].setdefault(
                f"mem:{cause}",
                f"{binary_name} {parsed.address:#x}: "
                f"model=({m_base},{m_index},{m_scale},{m_disp}) "
                f"od=({od_base},{od_index},{od_scale},{od_disp}) "
                f"nyx=`{parsed.mnemonic} {parsed.operand_text}` od=`{od_mnem} {od_ops}`",
            )


def _extract_objdump_mem(
    triple: str, od_ops: str
) -> tuple[str | None, str | None, int, int] | None:
    """Parse llvm-objdump's memory operand into (base_family, index_family, scale, disp)."""
    from blint.lib.memsafe.isa import parse_memory_operand

    # Strip symbol annotations like `<sym+0x10>` inside or after operands
    cleaned = re.sub(r"\s*<[^>]+>", "", od_ops).strip()
    parts = _split_top_level(cleaned)
    for idx, part in enumerate(parts):
        if "[" in part and "]" in part:
            # Preserve ARM/AArch64 post-index forms (`[r6], r4, lsl #3` or `[x0], #8`)
            if (
                part.rstrip().endswith("]")
                and idx + 1 < len(parts)
                and triple.lower().startswith(("arm", "thumb", "aarch64"))
            ):
                if idx + 2 < len(parts):
                    joined3 = f"{part}, {parts[idx + 1]}, {parts[idx + 2]}"
                    res = parse_memory_operand(triple, joined3)
                    if res is not None:
                        return res
                joined = f"{part}, {parts[idx + 1]}"
                res = parse_memory_operand(triple, joined)
                if res is not None:
                    return res
            res = parse_memory_operand(triple, part)
            if res is not None:
                return res
        elif "(" in part and ")" in part:
            res = parse_memory_operand(triple, part)
            if res is not None:
                return res
    return parse_memory_operand(triple, cleaned)


if __name__ == "__main__":
    raise SystemExit(main())
