#!/usr/bin/env python3
"""Measure instruction forms and parser/oracle coverage over corpus builds.

Disassembles every function of the selected ``plain-O2`` builds through
blint's nyxstone path (including ARM32 per-function Thumb/ARM mode selection
and ``$d`` data-span skipping), groups instructions by form (mnemonic plus
normalized operand pattern), and optionally evaluates the operand model in
``blint.lib.memsafe.isa`` and compares it with independent decoders.

``--oracle`` checks every parsed instruction against capstone and pypcode
(see ``isa_oracle.py``). Neither is a blint dependency.

Install them into a throwaway environment that also sees blint's own
packages (nyxstone, lief), never into blint's environment::

    uv venv --python .venv/bin/python /tmp/isa-oracle
    uv pip install --python /tmp/isa-oracle/bin/python capstone==5.0.6 pypcode
    echo "$PWD/.venv/lib/python3.12/site-packages" \\
        > /tmp/isa-oracle/lib/python3.12/site-packages/blint.pth
    PYTHONPATH=. /tmp/isa-oracle/bin/python tests/scripts/measure_isa_forms.py \\
        --root <corpus>/out/bin --parse --oracle
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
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
    mips_cpu_from_elf,
)
from blint.lib.funcdisc.complete import executable_ranges
from blint.lib.memsafe.isa import decode_function_bytes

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
    elif arch_family == "mips":
        default_cpu = "mips64r2" if triple.startswith("mips64") else "mips32r2"
        main_inst = pool.get(triple, mips_cpu_from_elf(parsed_obj) or default_cpu)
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
                                "span": span_start,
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
                        "span": va,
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
        help="Compare the parsed model with capstone and pypcode (see isa_oracle.py).",
    )
    ap.add_argument(
        "--source",
        choices=("text", "structured", "both"),
        default="text",
        help="Which builder decodes the functions: the text parsers, the "
        "structured nyxstone result, or both compared field by field.",
    )
    ap.add_argument("--json-out", type=Path, help="Optional JSON report path.")
    args = ap.parse_args()

    if not NYXSTONE_AVAILABLE:
        print("ERROR: nyxstone is not installed in this environment.", file=sys.stderr)
        return 2

    compare_sources = args.source == "both"
    parse_instructions_fn = None
    if args.parse or args.oracle or compare_sources:
        from blint.lib.memsafe.isa import parse_instructions as parse_instructions_fn

    make_oracle = None
    if args.oracle:
        try:
            from isa_oracle import make_oracle
        except ImportError as exc:
            print(
                f"ERROR: --oracle needs capstone and pypcode ({exc}); run it through "
                "`uv run --with capstone==5.0.6 --with pypcode`.",
                file=sys.stderr,
            )
            return 2
    oracles: dict[tuple[str, str | None], Any] = {}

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
            "oracle_checked": 0,
            "oracle_agree": 0,
            "oracle_disagree": Counter(),
            "oracle_disagree_forms": defaultdict(Counter),
            "oracle_disagree_samples": {},
            "compared_instructions": 0,
            "agreeing_instructions": 0,
            "field_disagreements": Counter(),
            "field_samples": {},
            "parsed_text_only": Counter(),
            "parsed_structured_only": Counter(),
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
            structured_list = None
            if compare_sources:
                spans: list[tuple[Any, str | None, list[dict[str, Any]]]] = []
                for item in ins_list:
                    item_span = item.get("span")
                    if spans and spans[-1][0] == item_span:
                        spans[-1][2].append(item)
                    else:
                        spans.append((item_span, item["mode"], [item]))
                structured_list = []
                for _span, span_mode, span_items in spans:
                    structured_list.extend(
                        decode_function_bytes(
                            [byte for i in span_items for byte in i["bytes"]],
                            address=span_items[0]["address"],
                            arch_target=triple,
                            mode=span_mode,
                            source="structured",
                        )
                    )
            for idx, ins in enumerate(ins_list):
                st["instructions"] += 1
                form = instruction_form(arch_family, ins["assembly"])
                st["forms"][form] += 1
                structured = (
                    structured_list[idx]
                    if compare_sources
                    and structured_list is not None
                    and idx < len(structured_list)
                    and structured_list[idx].address == ins["address"]
                    else None
                )
                if structured is not None:
                    st["compared_instructions"] += 1
                    disagreements = _compare_models(
                        parsed_list[idx] if parsed_list is not None else None,
                        structured,
                    )
                    if disagreements is None:
                        st["agreeing_instructions"] += 1
                    else:
                        for field, detail in disagreements:
                            # A record only one side parses counts under
                            # its own counter, by form, not among the
                            # field disagreements.
                            if field in ("parsed_text_only", "parsed_structured_only"):
                                st[field][form] += 1
                            else:
                                st["field_disagreements"][field] += 1
                            st["field_samples"].setdefault(
                                field,
                                f"{binary.parent.parent.name}/{binary.name} "
                                f"{ins['address']:#x} `{ins['assembly']}`\n"
                                f"    text={detail[0]}\n    structured={detail[1]}",
                            )
                if parsed_list is not None:
                    # With --source both the oracle checks the record the
                    # structured builder filled (the engine's default
                    # input); without it, the text parse.
                    parsed = (
                        structured
                        if structured is not None
                        else parsed_list[idx]
                    )
                    if parsed.parsed:
                        st["parsed_instructions"] += 1
                        st["parsed_forms"][form] += 1
                        if make_oracle is not None:
                            key = (triple, ins["mode"])
                            if key not in oracles:
                                oracles[key] = make_oracle(triple, ins["mode"])
                            if oracles[key] is not None:
                                _record_oracle(
                                    st,
                                    oracles[key].check(parsed, ins["bytes"], ins["address"]),
                                    form,
                                    f"{binary.parent.parent.name}/{binary.name} "
                                    f"{ins['address']:#x} `{ins['assembly']}`",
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
        if args.parse or args.oracle or compare_sources:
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
            if compare_sources:
                compared = st["compared_instructions"]
                agreeing = st["agreeing_instructions"]
                pct = 100.0 * agreeing / compared if compared else 0.0
                print(
                    f"  compared={compared} agree={agreeing} ({pct:.2f}%) "
                    f"text_only_parsed={sum(st['parsed_text_only'].values())} "
                    f"structured_only_parsed={sum(st['parsed_structured_only'].values())}"
                )
                for field, cnt in st["field_disagreements"].most_common(
                    args.top or len(st["field_disagreements"])
                ):
                    print(f"    {cnt:7d}  {field}")
                    sample = st["field_samples"].get(field, "")
                    if sample:
                        print(f"             e.g. {sample}")
        else:
            limit = args.top if args.top > 0 else len(forms_sorted)
            for fm, cnt in forms_sorted[:limit]:
                print(f"  {cnt:6d}  {fm}")
        if args.oracle:
            checked = st["oracle_checked"]
            agree_pct = 100.0 * st["oracle_agree"] / checked if checked else 0.0
            print(
                f"  oracle checked={checked} agree={st['oracle_agree']} ({agree_pct:.2f}%)"
            )
            for cause, cnt in st["oracle_disagree"].most_common():
                top = ", ".join(
                    f"{fm} x{n}"
                    for fm, n in st["oracle_disagree_forms"][cause].most_common(3)
                )
                print(f"    {cnt:7d}  {cause}  [{top}]")
                print(f"             e.g. {st['oracle_disagree_samples'][cause]}")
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
            "oracle_checked": st["oracle_checked"],
            "oracle_agree": st["oracle_agree"],
            "oracle_disagree": dict(st["oracle_disagree"].most_common()),
            "oracle_disagree_forms": {
                cause: forms.most_common(10)
                for cause, forms in st["oracle_disagree_forms"].items()
            },
            "oracle_disagree_samples": st["oracle_disagree_samples"],
        }

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


_REGISTERS_AS_SETS = ("regs_read", "regs_written")


def _compare_models(
    text: Any | None, structured: Any
) -> list[tuple[str, tuple[Any, Any]]] | None:
    """Compare one text-path model record with one structured one.

    Returns a list of ``(field, (text_value, structured_value))`` pairs for
    every field that differs, or None when the two records agree. The
    register lists compare as sets of their recorded parts, and a
    not-parsed pair compares on the parsed flag alone.
    """
    if text is None or not text.parsed or not structured.parsed:
        if bool(text is not None and text.parsed) != bool(structured.parsed):
            side = "parsed_text_only" if (text is not None and text.parsed) else "parsed_structured_only"
            return [(side, (text, structured))]
        return None
    differences: list[tuple[str, tuple[Any, Any]]] = []
    for field in (
        "kind",
        "regs_read",
        "regs_written",
        "memory",
        "immediates",
        "target",
        "pc_relative_target",
        "conditional",
        "address_operand",
        "extras",
    ):
        text_value = getattr(text, field)
        structured_value = getattr(structured, field)
        if field in _REGISTERS_AS_SETS:
            text_value = {(r.name, r.family, r.width, r.implicit, r.high_byte, r.zero_extends) for r in text_value}
            structured_value = {
                (r.name, r.family, r.width, r.implicit, r.high_byte, r.zero_extends)
                for r in structured_value
            }
        elif field == "memory":
            text_value = [_memory_key(mem) for mem in text_value]
            structured_value = [_memory_key(mem) for mem in structured_value]
        if text_value != structured_value:
            differences.append((field, (text_value, structured_value)))
    return differences or None


def _memory_key(mem: Any) -> tuple[Any, ...]:
    return (
        mem.base.name if mem.base else None,
        mem.base.family if mem.base else None,
        mem.index.name if mem.index else None,
        mem.scale,
        mem.displacement,
        mem.width,
        mem.direction.value,
        mem.segment,
        mem.writeback.value,
        mem.writeback_offset,
        mem.pc_relative_address,
        mem.shift_op,
        mem.offset_register.name if mem.offset_register else None,
        mem.offset_subtract,
        mem.count_register.name if mem.count_register else None,
        mem.signed,
        mem.partial_word,
        mem.address_unknown,
        mem.tag_only,
    )


def _record_oracle(st: dict[str, Any], found: list[Any], form: str, where: str) -> None:
    """Count one instruction's oracle result by disagreement category."""
    st["oracle_checked"] += 1
    if not found:
        st["oracle_agree"] += 1
        return
    for item in found:
        st["oracle_disagree"][item.category] += 1
        st["oracle_disagree_forms"][item.category][form] += 1
        st["oracle_disagree_samples"].setdefault(item.category, f"{where} {item.detail}")


if __name__ == "__main__":
    raise SystemExit(main())
