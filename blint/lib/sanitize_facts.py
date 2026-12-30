"""Sanitizers and checks left in shipped code.

A release binary that still carries a sanitizer runtime or its
instrumentation points to a debug build and widens the attack surface.
This module reads the evidence blint already holds and attaches it under
``metadata["memory_safety"]["sanitizer_checks"]``:

- ``shipped_sanitizers``: the runtimes and instrumentation the symbol
  tables name (ASan, HWASan, MSan, TSan, the UBSan runtime, coverage
  instrumentation, libFuzzer). A statically linked runtime defines its
  symbols rather than importing them, so both tables are read.
- ``trap_checks``: the checks whose trap encodes their kind, counted
  from the bytes of the functions (x86 ``ud1 kind(%eax),%eax``, AArch64
  ``brk #0x55kk`` for UBSan and ``-fbounds-safety``, ``brk #0x8xxx`` for
  kCFI), with bounds-check and overflow-check density per function. The
  answer is always a dict with a ``determined`` flag: counts when the
  bytes were read, a ``reason`` and no counts when they could not be.
- ``cxx_hardening``: the C++ standard library hardening evidence
  (``std::__glibcxx_assert_fail`` for ``_GLIBCXX_ASSERTIONS``, libc++
  hardening traps and verbose-abort calls), marked ``likely`` when the
  evidence is a pattern rather than a record.

Every answer a pattern gives is marked ``likely``; a symbol answer is
strong. Nothing here raises a defect finding: these are facts.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

# Symbol markers of the sanitizer runtimes and instrumentation. The key
# is the shipped-sanitizer name; the prefixes match any symbol of the
# runtime (imports on a dynamically linked binary, definitions when the
# runtime is statically linked in, which zig does).
_SANITIZER_SYMBOLS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("asan", ("__asan_init", "__asan_report_", "__asan_stack_malloc", "__asan_version_mismatch")),
    ("hwasan", ("__hwasan_init", "__hwasan_check_", "__hwasan_handle_longjmp")),
    ("msan", ("__msan_init", "__msan_param_tls", "__msan_warning")),
    ("tsan", ("__tsan_init", "__tsan_func_entry", "__tsan_read", "__tsan_write")),
    ("ubsan_runtime", ("__ubsan_handle_",)),
    ("coverage", ("__sanitizer_cov_trace_pc_guard", "__sanitizer_cov_trace_cmp", "__sanitizer_cov_8bit")),
    ("libfuzzer", ("LLVMFuzzerTestOneInput", "LLVMFuzzerRunDriver", "__fuzzer_")),
)

# The names that mark a UBSan check with the full runtime rather than
# the minimal one; the minimal runtime spells its handlers *_minimal.
_UBSAN_FULL_HANDLER = re.compile(r"__ubsan_handle_(?!.*_minimal)")

# The trap encodings of the checks that carry their kind: clang lowers
# llvm.ubsantrap to these forms with the check's SanitizerHandler ordinal
# as the kind. The ordinals are the order of LIST_SANITIZER_CHECKS in
# clang/lib/CodeGen/SanitizerHandler.h, so they depend on the clang
# version that built the binary (a release that adds or reorders a check
# shifts the ones after it); a kind the table does not know is reported as
# ``kind_0xNN`` rather than guessed. Checked against the committed probes
# (llvm-objdump of the -fsanitize=undefined builds, whose source is
# tests/data/memory-safety probe.c): add_overflow in main's signed sums,
# mul_overflow in ``local_table[idx] * 2``, nonnull_arg in the libc calls'
# nonnull parameters, out_of_bounds in the static array index,
# pointer_overflow in ``p[n]``, type_mismatch in the pointer loads.
# Ordinal 5 (float_cast_overflow in the enumeration) is left unnamed: the
# -fsanitize=bounds probes carry it in probe_heap and main, whose source
# has no floating-point conversion, so those traps come from LLVM's
# local-bounds pass and the number alone does not say which check it is.
_UBSAN_KIND_NAMES = {
    0: "add_overflow",
    1: "builtin_unreachable",
    2: "cfi_check_fail",
    3: "divrem_overflow",
    4: "dynamic_type_cache_miss",
    6: "function_type_mismatch",
    7: "implicit_conversion",
    8: "invalid_builtin",
    9: "invalid_objc_cast",
    10: "load_invalid_value",
    11: "missing_return",
    12: "mul_overflow",
    13: "negate_overflow",
    14: "nullability_arg",
    15: "nullability_return",
    16: "nonnull_arg",
    17: "nonnull_return",
    18: "out_of_bounds",
    19: "pointer_overflow",
    20: "shift_out_of_bounds",
    21: "sub_overflow",
    22: "type_mismatch",
    23: "alignment_assumption",
    24: "vla_bound_not_positive",
    25: "bounds_safety",
}
_BOUNDS_KINDS = frozenset({18, 25})
_OVERFLOW_KINDS = frozenset({0, 3, 12, 13, 21})

# x86 ud1 with its kind in the displacement: AT&T prints
# "ud1l kind(%eax),%eax", Intel-style text prints
# "ud1 eax, dword ptr [rax + kind]" (blint's nyxstone path).
_X86_UD1_KIND = re.compile(
    r"\bud1l?\s+(?:0x([0-9a-fA-F]+)\(%[re]ax\)|[er]ax,\s*(?:dword|word|byte) ptr \[[er]?ax\s*\+\s*(?:0x([0-9a-fA-F]+)|(\d+))\])"
)
# AArch64 brk with its kind in the immediate: 0x55kk UBSan and
# -fbounds-safety, 0x8xxx kCFI (the low bits carry the trap's own
# operands).
_AARCH64_BRK_KIND = re.compile(r"\bbrk\s+#(0x[0-9a-fA-F]+|\d+)")

# The C++ standard library hardening names.
_GLIBCXX_ASSERT_FAIL = "std::__glibcxx_assert_fail"
_LIBCPP_VERBOSE_ABORT = "__libcpp_verbose_abort"


def symbol_names_of(metadata: dict) -> set[str]:
    """Every symbol name the parsed metadata holds, imports included."""
    names: set[str] = set()
    for key in ("imports", "symtab_symbols", "dynamic_symbols", "functions"):
        for entry in metadata.get(key) or []:
            name = entry.get("name") if isinstance(entry, dict) else None
            if name:
                names.add(name)
    return names


def shipped_sanitizers(metadata: dict) -> dict[str, list[str]]:
    """The sanitizer runtimes and instrumentation the symbols show.

    Returns ``{name: [matching symbol prefixes, first symbols]}``; an
    empty dict when nothing matches, which is itself the answer: no
    baseline build may carry any of these.
    """
    names = symbol_names_of(metadata)
    found: dict[str, list[str]] = {}
    for sanitizer, markers in _SANITIZER_SYMBOLS:
        hits = []
        for marker in markers:
            matched = sorted(
                name for name in names if name.startswith(marker)
            )
            if matched:
                hits.append(marker if len(matched) > 4 else ", ".join(matched[:4]))
        if hits:
            found[sanitizer] = hits[:3]
    return found


def trap_checks_from_disassembly(metadata: dict, parsed_obj: Any = None) -> dict:
    """The kind-encoded trap checks of one binary, counted from its bytes.

    clang lowers ``llvm.ubsantrap`` to x86 ``ud1 kind(%eax),%eax`` and
    AArch64 ``brk #0x55kk`` (``-fbounds-safety`` shares the 0x55
    prefix with its own kind; ``brk #0x8xxx`` is kCFI). The traps sit
    in trap blocks the compiler appends past the functions' declared
    extents, so the count reads the executable bytes of every function
    and of the gap that follows it, and attributes each trap to a
    function only where the trap lies inside a disassembled function's
    own range.

    The answer always has the same shape: a dict whose ``determined``
    flag says whether the counts can be trusted. ``determined: True``
    carries ``bounds_checks``, ``overflow_checks``, ``kcfi_checks``,
    ``kinds``, ``functions_with_checks``, ``functions_disassembled``,
    ``traps_outside_function_extents`` and ``per_function``; zeros there
    are a result (the bytes were read and hold no such trap).
    ``determined: False`` carries a ``reason`` and no counts, because an
    architecture or format the byte decoder cannot read, or a section it
    cannot place, says nothing about whether the traps are there. Traps
    seen anyway (the printed disassembly of PE and Mach-O images) appear
    only as a ``lower_bound`` beside the reason.

    Traps without a kind (plain ``ud2``, ``brk #0``, zig's ``int3``
    panic paths) are not counted: they have no kind to name.
    """
    if parsed_obj is not None:
        counted = _trap_checks_from_bytes(parsed_obj, metadata)
        if counted is not None:
            return counted
    return _undetermined(
        "the byte decoder reads ELF only; the printed disassembly of other formats"
        " misses traps outside the function extents",
        metadata,
    )


def _undetermined(reason: str, metadata: dict | None = None) -> dict:
    """The not-determined trap answer, with any traps seen as a lower bound."""
    answer: dict[str, Any] = {"determined": False, "reason": reason}
    if metadata is not None:
        seen = _trap_lower_bound_from_text(metadata)
        if seen["kinds"]:
            answer["lower_bound"] = seen
    return answer


def _trap_arch(parsed_obj: Any) -> tuple[str | None, str]:
    """The decoder family of an ELF (x86_64, i386, aarch64) and its machine name."""
    machine = str(parsed_obj.header.machine_type).upper()
    if "AARCH64" in machine or "ARM64" in machine:
        return "aarch64", machine
    if "X86_64" in machine or "AMD64" in machine:
        return "x86_64", machine
    if "I386" in machine:
        return "i386", machine
    return None, machine


_GAP_CAP = 0x10000
_RESYNC_PER_REGION = 256
_RESYNC_TOTAL = 4096
# How many instructions one decoder call returns, and the longest x86 encoding.
_SCAN_CHUNK = 4096
_X86_INSTRUCTION_BYTES = 15


def _symbol_extents(parsed_obj: Any, low: int, high: int) -> list[tuple[int, int, str]]:
    """The sized function symbols whose start lies in ``[low, high)``."""
    import lief

    extents: list[tuple[int, int, str]] = []
    try:
        symbols = list(parsed_obj.symtab_symbols) + list(parsed_obj.dynamic_symbols)
    except Exception:
        return extents
    for symbol in symbols:
        try:
            if symbol.type != lief.ELF.Symbol.TYPE.FUNC or not symbol.size:
                continue
            start = int(symbol.value)
            if low <= start < high:
                extents.append((start, start + int(symbol.size), str(symbol.name)))
        except Exception:
            continue
    return extents


def _disassembled_extents(metadata: dict) -> list[tuple[int, int, str]]:
    """The disassembled functions' extents, sized by their instruction lengths."""
    extents: list[tuple[int, int, str]] = []
    for key, record in (metadata.get("disassembled_functions") or {}).items():
        if not isinstance(record, dict):
            continue
        try:
            start = int(str(record.get("address") or str(key).split("::")[0]), 16)
        except ValueError:
            continue
        size = sum(
            length for length in record.get("instruction_lengths") or [] if isinstance(length, int)
        )
        if size:
            extents.append((start, start + size, str(record.get("name") or key)))
    return extents


def _scan_regions(
    extents: list[tuple[int, int, str]], low: int, high: int
) -> list[tuple[int, int]]:
    """The byte ranges to read: each function and the gap that follows it.

    The gap runs to the next function's start, at most ``_GAP_CAP`` bytes
    past the function's end; the trap blocks the compiler appends sit
    there. Nothing farther from a known function is read.
    """
    ends: dict[int, int] = {}
    for start, end, _name in extents:
        ends[start] = max(ends.get(start, start), end)
    starts = sorted(ends)
    regions: list[tuple[int, int]] = []
    for index, start in enumerate(starts):
        next_start = starts[index + 1] if index + 1 < len(starts) else high
        end = min(next_start, ends[start] + _GAP_CAP, high)
        if end > start:
            regions.append((max(start, low), end))
    return regions


def _data_ranges(parsed_obj: Any) -> list[tuple[int, int]]:
    """The literal-pool ranges AArch64 mapping symbols mark (``$d`` to the next mapping symbol)."""
    marks: list[tuple[int, bool]] = []
    try:
        symbols = list(parsed_obj.symtab_symbols)
    except Exception:
        return []
    for symbol in symbols:
        name = str(symbol.name)
        if name == "$d" or name.startswith("$d."):
            marks.append((int(symbol.value), True))
        elif name in ("$x", "$t") or name.startswith(("$x.", "$t.")):
            marks.append((int(symbol.value), False))
    marks.sort()
    ranges: list[tuple[int, int]] = []
    for index, (address, is_data) in enumerate(marks):
        if not is_data:
            continue
        end = marks[index + 1][0] if index + 1 < len(marks) else address + (1 << 62)
        if end > address:
            ranges.append((address, end))
    return ranges


def _trap_checks_from_bytes(parsed_obj: Any, metadata: dict) -> dict | None:
    """The trap kinds of an ELF, read from the bytes of its functions.

    None for a file that is not an ELF (the caller says not determined).
    The scan covers the functions the symbol table and the disassembly
    name, plus the gap after each (see ``_scan_regions``); it is not a
    sweep of the whole section, so data between functions is never read
    as code.
    """
    import lief

    from blint.lib.build_records import _section_bytes, _section_name

    if not isinstance(parsed_obj, lief.ELF.Binary):
        return None
    arch, machine = _trap_arch(parsed_obj)
    if arch is None:
        return _undetermined(f"the trap decoder does not read {machine}", metadata)
    section = None
    for candidate in parsed_obj.sections:
        if _section_name(candidate) == ".text":
            section = candidate
            break
    if section is None:
        return _undetermined("the image has no .text section", metadata)
    data = _section_bytes(section)
    base = int(section.virtual_address)
    if not data:
        return _undetermined("the .text section could not be read", metadata)
    high = base + len(data)
    sized = _symbol_extents(parsed_obj, base, high)
    discovered = _disassembled_extents(metadata)
    regions = _scan_regions(sized + discovered, base, high)
    if not regions:
        return _undetermined("no function extents to read the traps from", metadata)
    traps: list[tuple[int, int]] = []
    scanned = sum(end - start for start, end in regions)
    if arch == "aarch64":
        _scan_aarch64(data, base, regions, _data_ranges(parsed_obj), traps)
    else:
        problem = _scan_x86(arch, data, base, regions, traps)
        if problem:
            return _undetermined(problem, metadata)
    kind_counts: Counter[int] = Counter(kind for _address, kind in traps)
    return _trap_answer(kind_counts, traps, metadata, scanned, len(data), sized)


def _scan_aarch64(
    data: bytes,
    base: int,
    regions: list[tuple[int, int]],
    data_ranges: list[tuple[int, int]],
    traps: list[tuple[int, int]],
) -> None:
    """Count the brk words of the regions, skipping marked literal pools.

    Every AArch64 instruction is four bytes and the brk encoding is a
    reserved constant word with the immediate in bits 5 to 20, so an
    aligned scan of code is exact. A literal pool can hold any word, so
    the ranges the ``$d`` mapping symbols mark are skipped. Instruction
    words are little-endian in every AArch64 ELF, including the
    big-endian data variant.
    """
    for start, end in regions:
        address = (start + 3) & ~3
        while address + 4 <= end:
            if any(low <= address < high for low, high in data_ranges):
                address += 4
                continue
            word = int.from_bytes(data[address - base : address - base + 4], "little")
            address += 4
            if (word & 0xFFE0001F) != 0xD4200000:
                continue
            immediate = (word >> 5) & 0xFFFF
            if 0x5500 <= immediate <= 0x55FF:
                traps.append((address - 4, immediate & 0xFF))
            elif 0x8000 <= immediate <= 0x8FFF:
                traps.append((address - 4, _KCFI))


# The compiler's x86 ubsantrap: an optional 0x67 address-size prefix, then
# ud1 (0f b9) with ModRM 0x40 (destination eax, memory operand [eax/rax]
# plus a one-byte displacement), the displacement being the kind; kind 0
# is written without a displacement (ModRM 0x00).
_X86_UBSAN_UD1 = re.compile(rb"\x67?\x0f\xb9(?:\x40(.)|\x00())", re.DOTALL)


def _scan_x86(
    arch: str,
    data: bytes,
    base: int,
    regions: list[tuple[int, int]],
    traps: list[tuple[int, int]],
) -> str | None:
    """Decode the regions with nyxstone and collect the ubsantrap ``ud1``s.

    The ``ud1`` encoding is two bytes other instructions can carry
    inside them, so each region is decoded as instructions, at most
    ``_SCAN_CHUNK`` of them at a time to keep few of the decoder's
    objects alive. An undecodable byte (data in a code region) costs a
    re-decode of its piece only; the number of resynchronisations is
    capped, and a decode that exceeds the cap returns the reason it
    cannot be trusted. None means the scan finished.
    """
    from blint.lib.disassembler import (
        NYXSTONE_AVAILABLE,
        Nyxstone,
        _longest_decodable_prefix,
        _try_disassemble,
    )

    if not NYXSTONE_AVAILABLE:
        return "the instruction decoder (nyxstone) is not available"
    triple = "x86_64-linux-gnu" if arch == "x86_64" else "i386-linux-gnu"
    try:
        instance = Nyxstone(target_triple=triple)
    except ValueError:
        return "the instruction decoder (nyxstone) could not be created"
    total_failures = 0
    for start, end in regions:
        position = start
        failures = 0
        while position < end:
            window = min(end, position + _SCAN_CHUNK * _X86_INSTRUCTION_BYTES)
            chunk = list(data[position - base : window - base])
            decoded = _try_disassemble(instance, chunk, position, _SCAN_CHUNK)
            if decoded is None:
                decoded = _longest_decodable_prefix(instance, chunk, position, limit=_SCAN_CHUNK)
            if not decoded:
                position += 1
                failures += 1
                total_failures += 1
                if failures > _RESYNC_PER_REGION or total_failures > _RESYNC_TOTAL:
                    return "too many bytes in the function extents do not decode as instructions"
                continue
            for ins in decoded:
                raw = bytes(ins.bytes)
                match = _X86_UBSAN_UD1.fullmatch(raw)
                if match:
                    traps.append((int(ins.address), match.group(1)[0] if match.group(1) else 0))
            position += sum(len(ins.bytes) for ins in decoded)
    return None


_KCFI = -1


def _kind_name(kind: int) -> str:
    """The spelling of a trap kind: its clang name, ``kcfi``, or ``kind_0xNN``."""
    if kind == _KCFI:
        return "kcfi"
    return _UBSAN_KIND_NAMES.get(kind, f"kind_0x{kind:02x}")


def _trap_answer(
    kind_counts: Counter[int],
    traps: list[tuple[int, int]],
    metadata: dict,
    scanned: int,
    text_bytes: int,
    sized: list[tuple[int, int, str]],
) -> dict:
    """The determined answer from the traps of one scan."""
    bounds = sum(count for kind, count in kind_counts.items() if kind in _BOUNDS_KINDS)
    overflow = sum(count for kind, count in kind_counts.items() if kind in _OVERFLOW_KINDS)
    inside, per_function = _traps_inside_functions(metadata, traps, sized)
    return {
        "determined": True,
        "bounds_checks": bounds,
        "overflow_checks": overflow,
        "kcfi_checks": kind_counts.get(_KCFI, 0),
        "kinds": {_kind_name(kind): count for kind, count in sorted(kind_counts.items())},
        "functions_with_checks": len(per_function),
        "functions_disassembled": len(metadata.get("disassembled_functions") or {}),
        "traps_outside_function_extents": len(traps) - inside,
        "bytes_scanned": scanned,
        "text_bytes": text_bytes,
        "per_function": dict(sorted(per_function.items())[:64]),
    }


def _traps_inside_functions(
    metadata: dict,
    traps: list[tuple[int, int]],
    sized: list[tuple[int, int, str]] | None = None,
) -> tuple[int, dict[str, dict[str, Any]]]:
    """The traps whose address falls inside a function's real extent.

    The extents are the symbol table's sizes and the disassembled
    functions' instruction lengths; a trap goes to the smallest extent
    that holds it.
    """
    ranges = sorted(
        set((sized or []) + _disassembled_extents(metadata)), key=lambda r: (r[1] - r[0], r)
    )
    named: dict[str, dict[str, Any]] = {}
    inside = 0
    for address, kind in traps:
        for low, high, name in ranges:
            if low <= address < high:
                inside += 1
                entry = named.setdefault(
                    name, {"kinds": {}, "bounds": 0, "overflow": 0, "kcfi": 0}
                )
                spelling = _kind_name(kind)
                entry["kinds"][spelling] = entry["kinds"].get(spelling, 0) + 1
                if kind in _BOUNDS_KINDS:
                    entry["bounds"] += 1
                elif kind in _OVERFLOW_KINDS:
                    entry["overflow"] += 1
                elif kind == _KCFI:
                    entry["kcfi"] += 1
                break
    return inside, named


def _trap_lower_bound_from_text(metadata: dict) -> dict:
    """The trap kinds the printed disassembly of the function records shows.

    Only the traps inside the disassembled functions appear, so the
    figures are a lower bound: a compiler that places trap blocks past
    the functions' extents leaves them out.
    """
    kind_counts: Counter[int] = Counter()
    per_function: dict[str, dict[str, Any]] = {}
    for key, record in (metadata.get("disassembled_functions") or {}).items():
        assembly = record.get("assembly") or ""
        for line in assembly.splitlines():
            kind = _text_trap_kind(line)
            if kind is None:
                continue
            kind_counts[kind] += 1
            entry = per_function.setdefault(
                key, {"kinds": {}, "bounds": 0, "overflow": 0, "kcfi": 0}
            )
            spelling = _kind_name(kind)
            entry["kinds"][spelling] = entry["kinds"].get(spelling, 0) + 1
            if kind in _BOUNDS_KINDS:
                entry["bounds"] += 1
            elif kind in _OVERFLOW_KINDS:
                entry["overflow"] += 1
            elif kind == _KCFI:
                entry["kcfi"] += 1
    return {
        "bounds_checks": sum(c for k, c in kind_counts.items() if k in _BOUNDS_KINDS),
        "overflow_checks": sum(c for k, c in kind_counts.items() if k in _OVERFLOW_KINDS),
        "kcfi_checks": kind_counts.get(_KCFI, 0),
        "kinds": {_kind_name(kind): count for kind, count in sorted(kind_counts.items())},
        "per_function": dict(sorted(per_function.items())[:64]),
    }


def _text_trap_kind(line: str) -> int | None:
    """The kind one printed instruction traps with, None when it is no kinded trap."""
    match = _X86_UD1_KIND.search(line)
    if match:
        if match.group(1):
            return int(match.group(1), 16)
        if match.group(2):
            return int(match.group(2), 16)
        return int(match.group(3))
    match = _AARCH64_BRK_KIND.search(line)
    if match:
        text = match.group(1)
        immediate = int(text, 16) if text.startswith("0x") else int(text)
        if 0x5500 <= immediate <= 0x55FF:
            return immediate & 0xFF
        if 0x8000 <= immediate <= 0x8FFF:
            return _KCFI
    return None


def cpp_hardening_facts(metadata: dict) -> dict:
    """The C++ standard library hardening evidence of one binary.

    ``std::__glibcxx_assert_fail`` names ``_GLIBCXX_ASSERTIONS`` (GCC 13+
    exports it from libstdc++). libc++ in a hardening mode traps through
    clang's verbose-trap builtin, whose debug frames name the check, or
    calls ``std::__libcpp_verbose_abort`` in the debug mode; both are
    patterns, so both report ``likely``.
    """
    names = symbol_names_of(metadata)
    facts: dict[str, Any] = {}
    glibcxx = [name for name in names if "_glibcxx_assert_fail" in name]
    if glibcxx:
        facts["glibcxx_assertions"] = {
            "present": True,
            "confidence": "strong",
            "symbols": sorted(glibcxx)[:4],
        }
    libcxx_abort = sorted(name for name in names if _LIBCPP_VERBOSE_ABORT in name)
    trap_msgs = sorted(name for name in names if "__clang_trap_msg" in name)
    if libcxx_abort or trap_msgs:
        evidence = []
        if libcxx_abort:
            evidence.append("verbose_abort_calls")
        if trap_msgs:
            evidence.append("trap_messages")
        facts["libcxx_hardening"] = {
            "present": True,
            "confidence": "likely",
            "evidence": evidence,
            "symbols": (libcxx_abort + trap_msgs)[:4],
        }
    return facts


def pattern_init_facts(metadata: dict) -> bool:
    """Whether the disassembly fills locals with clang's pattern value.

    ``-ftrivial-auto-var-init=pattern`` fills locals with repeated
    0xAA bytes, which the optimiser emits as wide immediate stores. The
    immediate is a by-product of the mode, so the fact it gives is
    ``likely``; zero mode has no code trace at all.
    """
    functions = metadata.get("disassembled_functions") or {}
    pattern_immediates = 0
    for record in functions.values():
        assembly = record.get("assembly") or ""
        if not assembly:
            continue
        pattern_immediates += len(re.findall(r"0x[aA]a+\b", assembly))
    return pattern_immediates >= 4


def attach_sanitize_facts(metadata: dict, parsed_obj: Any = None) -> None:
    """Attach the sanitizer facts under ``metadata["memory_safety"]``.

    The shipped-sanitizer and C++ hardening answers read the symbol
    tables and are always available. The trap counts read the
    executable bytes on an ELF and the printed disassembly elsewhere,
    so without ``--disassemble`` those say ``not determined``.
    """
    memory_safety = metadata.get("memory_safety")
    if not isinstance(memory_safety, dict):
        return
    shipped = shipped_sanitizers(metadata)
    cxx = cpp_hardening_facts(metadata)
    disassembled = bool(metadata.get("disassembled_functions"))
    traps = trap_checks_from_disassembly(metadata, parsed_obj) if disassembled else None
    checks: dict[str, Any] = {
        "shipped_sanitizers": shipped,
        "shipped_sanitizer_count": len(shipped),
        "cxx_hardening": cxx,
    }
    if traps is not None:
        checks["trap_checks"] = traps
        checks["pattern_init_likely"] = pattern_init_facts(metadata)
    else:
        checks["trap_checks"] = {
            "determined": False,
            "reason": "the image was not disassembled (run with --disassemble)",
        }
    memory_safety["sanitizer_checks"] = checks
