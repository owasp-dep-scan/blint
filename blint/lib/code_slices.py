"""Disassembly input splitting: every slice of a universal Mach-O and the
code ranges of an ARM64EC or ARM64X PE.

Both formats carry more than one instruction set in one file, and the
disassembler decodes one instruction set per run: a universal Mach-O is one
lief parsed object per slice, and an ARM64EC image is one parsed object whose
code the CHPE code range map names as AArch64 (its ARM64 and ARM64EC ranges)
or x86-64 (its AMD64 ranges) region by region. The functions here run
:func:`blint.lib.disassembler.disassemble_functions` once per instruction
set and attach the results so every function record states which slice or
code range it came from. An input that cannot be split honestly is recorded
as skipped, never decoded with the wrong architecture.
"""

from __future__ import annotations

import contextlib

import lief

from blint.lib.abi import AbiEvidence, resolve_convention
from blint.lib.absint import analyze_call_site_arguments
from blint.lib.binary_macho import add_mach0_functions
from blint.lib.disassembler import CodeRange, disassemble_functions
from blint.lib.similarity import attach_function_hashes
from blint.logger import LOG

# The instruction set each CHPE range kind decodes as, and the triple that
# names it for the disassembler and the ABI table. ARM64EC code is AArch64
# encoding; its convention (a separate record in the ABI table) follows the
# ARM64EC rules, which is why the kind keeps its own target spelling
# ("arm64ec-...") in the function records even though the decode triple is
# the plain AArch64 one.
_CHPE_KIND_TARGETS = {
    "arm64": ("aarch64-pc-windows-msvc", "aarch64"),
    "arm64ec": ("aarch64-pc-windows-msvc", "arm64ec"),
    "x86_64": ("x86_64-pc-windows-msvc", "x86_64"),
}


def _chpe_code_ranges(metadata: dict) -> list[CodeRange]:
    """The image's code ranges as ``(start_rva, end_rva, kind)`` tuples."""
    block = metadata.get("chpe_code_ranges") or {}
    ranges = []
    for entry in block.get("ranges") or []:
        with contextlib.suppress(ValueError, TypeError):
            ranges.append((int(entry["start"], 16), int(entry["end"], 16), str(entry["type"])))
    ranges.sort()
    return ranges


def _code_range_mismatch(
    record: dict, code_ranges: list, imagebase: int
) -> tuple[str, str] | None:
    """Why a hybrid-image function does not fit its code range, or ``None``.

    ``code_ranges`` is the sorted ``(start, end, kind)`` list of RVAs. The
    function's extent is its start plus the sum of its decoded instruction
    lengths, and every byte of it must lie in the one range that holds its
    start, of the kind the function was decoded as.
    """
    try:
        start = int(str(record.get("address")), 16) - imagebase
        length = sum(int(n) for n in record.get("instruction_lengths") or [])
    except (TypeError, ValueError):
        return ("outside-code-range", "the function address could not be read")
    holder = None
    for range_start, range_end, kind in code_ranges:
        if range_start <= start < range_end:
            holder = (range_end, kind)
            break
    if holder is None:
        return ("outside-code-range", "the function starts outside every CHPE code range")
    range_end, kind = holder
    if kind != record.get("code_range") or start + length > range_end:
        return ("crosses-code-range", "the decoded extent crosses a CHPE code range boundary")
    return None


def _merge_coverage(left: dict, right: dict) -> dict:
    """Merge two coverage dicts from runs over different code range kinds.

    Counters add up, flags are true when either run set them, lists join, and
    ``max_entries`` is the cap each run applied, not a total, so it is kept
    as is. Keys only one side has are kept.
    """
    merged = dict(left)
    for key, value in right.items():
        current = merged.get(key)
        if key not in merged:
            merged[key] = value
        elif key == "max_entries":
            merged[key] = max(current, value)
        elif isinstance(value, bool) or isinstance(current, bool):
            merged[key] = bool(current) or bool(value)
        elif (isinstance(value, int) and isinstance(current, int)) or (
            isinstance(value, list) and isinstance(current, list)
        ):
            merged[key] = current + value
    return merged


def disassemble_hybrid_pe(parsed_obj, metadata: dict) -> bool:
    """Disassemble an ARM64EC or ARM64X PE one code range kind at a time.

    The image's CHPE code range map (read at parse time into
    ``chpe_code_ranges``) names every executable range ARM64, ARM64EC or
    x86-64; each kind is decoded by its own ``disassemble_functions`` run
    with its own triple, and the results merge into
    ``disassembled_functions`` with each record tagged ``code_range`` (the
    range kind) and ``arch_target`` (the triple that decoded it, the
    ARM64EC kinds keeping the ``arm64ec`` spelling that selects its
    convention). Stack-built strings and call-site arguments are recovered
    per kind as well, so a convention never reads another's registers.

    Returns True when the split ran. Returns False and sets
    ``disassembly_skipped`` when the map is missing or unreadable: the COFF
    machine field cannot decide the architecture (an ARM64EC image carries
    AMD64 in it), so without the map no architecture is guessed and the
    caller records the skip instead.

    A function whose decoded extent crosses a range boundary is dropped and
    named in ``disassembly_skipped_functions`` with the reason
    ``crosses-code-range``: a listing that changes instruction set mid-way
    is two functions' bytes, and decoding it with either architecture would
    be a guess.
    """
    chpe = metadata.get("chpe_code_ranges") or {}
    code_ranges = _chpe_code_ranges(metadata)
    if chpe.get("status") != "parsed" or not code_ranges:
        metadata["disassembly_skipped"] = "chpe_code_range_map_unavailable"
        return False
    imagebase = 0
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        imagebase = int(parsed_obj.optional_header.imagebase or 0)
    kinds = []
    for _start, _end, kind in code_ranges:
        if kind not in kinds and kind in _CHPE_KIND_TARGETS:
            kinds.append(kind)
    results: dict = {}
    skipped_functions: list[dict] = []
    for kind in kinds:
        decode_triple, target = _CHPE_KIND_TARGETS[kind]
        run = disassemble_functions(
            parsed_obj,
            metadata,
            arch_target=decode_triple,
            code_ranges=code_ranges,
            range_kind=kind,
        )
        for key, record in run.items():
            record["code_range"] = kind
            record["arch_target"] = f"{target}-pc-windows-msvc"
            results[key] = record
    # The whole decoded extent of every function must sit inside one code
    # range of the kind it was decoded as. A function that starts in a gap no
    # range covers, or runs past the end of its range, is dropped with a
    # reason, never kept under one architecture.
    for key, record in list(results.items()):
        reason = _code_range_mismatch(record, code_ranges, imagebase)
        if reason is None:
            continue
        skipped_functions.append(
            {
                "address": record.get("address"),
                "name": record.get("name"),
                "reason": reason[0],
                "detail": reason[1],
            }
        )
        del results[key]
    metadata["disassembled_functions"] = results
    if skipped_functions:
        metadata["disassembly_skipped_functions"] = skipped_functions
    # Stack-built strings and call-site constant arguments per kind: the
    # recovery is convention-specific, so each kind is analyzed with its own
    # target and the entries merge under the same keys as a single-run block.
    from blint.lib.binary_pe import _pointer_string_resolver

    resolver = _pointer_string_resolver(parsed_obj)
    evidence = AbiEvidence()
    stack_strings: list[dict] = []
    stack_coverage: dict = {}
    callsite_entries: list[dict] = []
    callsite_coverage: dict = {}
    for kind in kinds:
        target = _CHPE_KIND_TARGETS[kind][1]
        triple = f"{target}-pc-windows-msvc"
        subset = {
            key: record for key, record in results.items() if record.get("code_range") == kind
        }
        if not subset:
            continue
        from blint.lib.stack_strings import analyze_stack_strings

        entries, coverage = analyze_stack_strings(subset, triple)
        stack_coverage = _merge_coverage(stack_coverage, coverage)
        seen_values = {str(entry.get("value", "")).lower() for entry in stack_strings}
        for entry in entries:
            lowered = str(entry.get("value", "")).lower()
            if lowered not in seen_values:
                seen_values.add(lowered)
                stack_strings.append(entry)
        new_entries, new_coverage = analyze_call_site_arguments(
            subset,
            triple,
            "PE",
            resolve_string=resolver,
            evidence=evidence,
        )
        callsite_coverage = _merge_coverage(callsite_coverage, new_coverage)
        for entry in new_entries:
            entry["architecture"] = target
            callsite_entries.append(entry)
    if stack_coverage:
        metadata["stack_strings_coverage"] = stack_coverage
    if stack_strings:
        metadata["stack_strings"] = stack_strings
    # Each kind's run applied the cap on its own; the merged list keeps the
    # same cap a single-architecture image gets.
    cap = callsite_coverage.get("max_entries")
    if isinstance(cap, int) and len(callsite_entries) > cap:
        callsite_entries = callsite_entries[:cap]
        callsite_coverage["entries_truncated"] = True
    if callsite_coverage:
        callsite_coverage["entries"] = len(callsite_entries)
        callsite_coverage["strings_resolved"] = sum(
            1 for entry in callsite_entries if entry.get("string")
        )
        metadata["call_site_arguments_coverage"] = callsite_coverage
    if callsite_entries:
        metadata["call_site_arguments"] = callsite_entries
    return True


def _slice_target_triple(metadata: dict, slice_entry: dict) -> str:
    """The LLVM triple one Mach-O slice decodes as.

    The slice's cpu type names the architecture (ARM64 and X86_64 both have
    subtypes — arm64e, x86_64h — that decode under the plain architecture
    with the standard feature set), and the binary's platform names the
    environment, exactly as :func:`construct_llvm_target_tuple` does for the
    primary slice a thin build carries.
    """
    from blint.lib.binary import construct_llvm_target_tuple

    platform = metadata.get("platform", "MACOS")
    return construct_llvm_target_tuple(
        {
            "binary_type": "MachO",
            "cpu_type": slice_entry.get("cpu_type") or "",
            "platform": platform,
        }
    )


def disassemble_universal_slices(exe_file: str, metadata: dict) -> None:
    """Disassemble every non-primary slice of a universal Mach-O.

    The primary slice's results stay on the top-level keys
    (``disassembled_functions`` and the rest) exactly as a thin build's do;
    this fills ``slice_disassembly`` with one entry per other slice, keyed
    by fat index. Each entry carries the slice's own architecture name (the
    cpu type and subtype spelling, ``arm64e`` for instance), its decode
    triple and calling convention, the function lists the analysis needs,
    the disassembled functions (each record tagged with the slice name),
    the call-site arguments recovered with the slice's convention, and the
    per-slice counters. A slice the file's encryption protects or whose
    disassembly produced nothing gets its skip reason in the entry instead
    of a decode, so the coverage record never reads as clean.
    """
    slices = metadata.get("slices") or []
    if not metadata.get("is_universal") or len(slices) <= 1:
        return
    fat = None
    with contextlib.suppress(Exception):
        fat = lief.MachO.parse(exe_file)
    blocks: dict[str, dict] = {}
    if not fat or isinstance(fat, lief.lief_errors):
        LOG.debug(f"Universal slices of {exe_file} could not be re-parsed for disassembly")
        for slice_entry in slices:
            if isinstance(slice_entry, dict) and not slice_entry.get("is_primary"):
                index = int(slice_entry.get("index", 0))
                blocks[str(index)] = {
                    "index": index,
                    "arch": slice_entry.get("arch") or "",
                    "binary_type": "MachO",
                    "disassembly_skipped": "universal_reparse_failed",
                }
        metadata["slice_disassembly"] = blocks
        return
    for slice_entry in slices:
        if not isinstance(slice_entry, dict) or slice_entry.get("is_primary"):
            continue
        index = int(slice_entry.get("index", 0))
        block: dict = {
            "index": index,
            "arch": slice_entry.get("arch") or "",
            "binary_type": "MachO",
        }
        blocks[str(index)] = block
        slice_obj = fat.at(index)
        if not slice_obj or isinstance(slice_obj, lief.lief_errors):
            block["disassembly_skipped"] = "slice_not_parseable"
            continue
        if slice_entry.get("is_encrypted"):
            block["disassembly_skipped"] = "fairplay_encrypted"
            block["is_encrypted"] = True
            with contextlib.suppress(AttributeError, TypeError):
                encryption = slice_obj.encryption_info
                if encryption is not None and not isinstance(encryption, lief.lief_errors):
                    block["encryption_info"] = {
                        "crypt_id": getattr(encryption, "crypt_id", 0),
                        "crypt_offset": getattr(encryption, "crypt_offset", 0),
                        "crypt_size": getattr(encryption, "crypt_size", 0),
                    }
            slice_meta: dict = {
                "binary_type": "MachO",
                "name": exe_file,
                "imagebase": slice_obj.imagebase,
            }
            with contextlib.suppress(Exception):
                add_mach0_functions(slice_meta, slice_obj)
                for list_key in ("functions", "ctor_functions", "unwind_functions"):
                    if slice_meta.get(list_key):
                        block[list_key] = slice_meta[list_key]
            continue
        triple = _slice_target_triple(metadata, slice_entry)
        convention, convention_reason = resolve_convention("MachO", triple)
        block["triple"] = triple
        block["architecture"] = triple.split("-", 1)[0]
        block["convention"] = convention.name if convention else None
        if convention_reason:
            block["convention_reason"] = convention_reason
        slice_meta: dict = {
            "binary_type": "MachO",
            "name": exe_file,
            "imagebase": slice_obj.imagebase,
        }
        try:
            add_mach0_functions(slice_meta, slice_obj)
            # The same function-discovery refinement a thin build's primary
            # slice gets (unwind-table sizes and discoveries), so a slice's
            # function set and windows match what the same code disassembled
            # as a thin file produces.
            from blint.lib.binary import discover_and_merge_functions

            discover_and_merge_functions(slice_meta, slice_obj)
        except Exception as e:  # one slice must not abort the file
            LOG.debug(
                f"Slice {index} function lists failed for {exe_file}: {type(e).__name__}: {e}"
            )
            block["disassembly_skipped"] = "function_discovery_failed"
            continue
        for list_key in ("functions", "ctor_functions", "unwind_functions"):
            if slice_meta.get(list_key):
                block[list_key] = slice_meta[list_key]
        results = disassemble_functions(slice_obj, slice_meta, arch_target=triple)
        for record in results.values():
            # Every record states the slice it came from (the cpu type and
            # subtype name, ``arm64e.x1`` for instance); consumers reading a
            # merged view never have to guess an architecture.
            record["slice"] = block["arch"]
        attach_function_hashes(results)
        block["disassembled_functions"] = results
        if promoted := slice_meta.get("discovered_functions"):
            block["discovered_functions"] = promoted
        if non_code := slice_meta.get("non_code_names"):
            block["non_code_names"] = non_code
        block["functions_disassembled"] = len(results)
        entries, coverage = analyze_call_site_arguments(
            results,
            triple,
            "MachO",
            evidence=AbiEvidence(),
        )
        block["call_site_arguments_coverage"] = coverage
        if entries:
            block["call_site_arguments"] = entries
    metadata["slice_disassembly"] = blocks
