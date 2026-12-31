"""Run the selected memory-safety rules over one parsed binary.

``analyze_binary`` takes the metadata ``blint.lib.binary.parse`` produced
(with disassembly) and returns a ``MemorySafetyReport``: the findings, one
coverage record per binary or slice, and the metadata of the rules that ran.
It reads the metadata and never changes it, so the metadata JSON is the same
with or without ``--memory-safety``.

What it records, in the order it decides:

- a binary whose architecture has no model gets one binary-level entry with
  the reason ``unknown-architecture`` and no analysed functions;
- a binary that was not disassembled gets one binary-level ``not-disassembled``
  entry;
- every other binary is walked function by function in address order. A
  function the budget cannot cover, that has no CFG, that crosses a code
  range boundary of a hybrid image, or that a rule gave up on is listed with
  its reason; the rest are analysed.

A universal Mach-O has one coverage record per slice. The primary slice is
analysed from the top-level metadata; every other slice is analysed from its
own ``slice_disassembly`` block with its own architecture, the slices sharing
the one per-binary budget in fat-index order (primary first). A slice that
was not disassembled still gets a binary-level ``not-disassembled`` entry.

An unlinked COFF object is not assessed unless the rules are selected by name
or with ``all``, and then only for x86-64. Its functions are analysed in the
layout ``blint.lib.memsafe.objects`` rebuilds, and its findings name a section
and an offset, because that layout's addresses are not real.

A hybrid Windows-on-ARM image (ARM64EC, ARM64X) keeps its own architecture
name; its functions decode per code range as one of the modelled instruction
sets, and a function crossing a range boundary is named with the reason
``crosses-code-range``.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from blint.lib import languages
from blint.lib.abi import ABI_NOT_MODELLED
from blint.lib.finding_ids import binary_identity_digest

# Importing the detectors package registers every rule it defines.
from blint.lib.memsafe import detectors as _detectors  # noqa: F401
from blint.lib.memsafe import safe_language
from blint.lib.memsafe.isa.decode import normalize_arch
from blint.lib.memsafe.isa.model import InstructionKind
from blint.lib.memsafe.model import (
    BinaryRef,
    BudgetUse,
    Confidence,
    CoverageRecord,
    Finding,
    FunctionRef,
    MemorySafetyReport,
    NotAssessed,
    NotAssessedReason,
    SliceRef,
    SuppressedFinding,
    is_identity_name,
    sort_findings,
)
from blint.lib.memsafe.objects import OBJECT_ARCHITECTURES, ObjectUnit, load_object
from blint.lib.memsafe.registry import (
    MODELLED_ARCHITECTURES,
    Budget,
    FunctionContext,
    FunctionNotAssessed,
    RegisteredRule,
    platform_not_claimed,
    platform_of,
    rules_for_objects,
    select_rules,
)
from blint.lib.similarity import function_fuzzy_hash
from blint.logger import LOG

_FORMATS = {"ELF": "elf", "PE": "pe", "MACHO": "macho", "WASM": "wasm", "COFF": "coff"}
# Lists in the parsed metadata whose entries are functions with an address.
_FUNCTION_LISTS = (
    "functions",
    "discovered_functions",
    "ctor_functions",
    "dtor_functions",
    "exception_functions",
    "unwind_functions",
)
# 32-bit ARM target names: arm, armv7, thumb, thumbv7, arm32 (not arm64,
# arm64ec or arm64x).
_ARM32_RE = re.compile(r"^(arm32|arm|thumb)(v[0-9][a-z0-9]*)?$")


def architecture_of(metadata: Mapping[str, Any]) -> str:
    """The architecture name the analysis uses for this binary.

    It is the architecture of the LLVM target triple, except that the two
    Windows on ARM hybrid formats keep their own names (their x64 code is not
    AArch64, and their COFF machine field names whichever single
    architecture would mislead) and ``i686`` is spelled ``i386``.
    """
    if metadata.get("is_arm64x"):
        return "arm64x"
    if metadata.get("is_arm64ec"):
        return "arm64ec"
    machine = str(metadata.get("machine_type") or "").upper()
    if machine in ("ARM64EC", "ARM64X"):
        return machine.lower()
    triple = str(metadata.get("llvm_target_tuple") or "")
    arch = triple.split("-", 1)[0].lower() or "unknown"
    if arch == "i686":
        return "i386"
    # The engine models 32-bit ARM and Thumb under one name; the raw
    # triple head (``arm``, ``thumbv7``) would otherwise read as an
    # architecture with no model. MIPS64 reads the same way: the
    # triple head spells the endianness (``mips64el``) where the
    # engine's model is one architecture either way.
    if arch.startswith(("arm", "thumb")) and not arch.startswith(("aarch64", "arm64")):
        return "arm32"
    if arch.startswith("mips64"):
        return "mips64"
    return arch


def binary_format(metadata: Mapping[str, Any]) -> str:
    if metadata.get("exe_type") == "dexbinary":
        return "dex"
    kind = str(metadata.get("binary_type") or "")
    return _FORMATS.get(kind.upper(), kind.lower() or "unknown")


def is_analysable_unit(metadata: Mapping[str, Any]) -> bool:
    """True for a unit the memory-safety pass reports on.

    That is a native or WebAssembly binary, a managed PE and a Dalvik file.
    The last two have no model and are recorded as such. Containers and
    manifests (installers, INF files) are not binaries and get no record.
    """
    return bool(
        str(metadata.get("binary_type") or "").upper() in _FORMATS
        or metadata.get("is_dotnet")
        or metadata.get("exe_type") == "dexbinary"
    )


def binary_refs(file_path: str, metadata: Mapping[str, Any]) -> list[BinaryRef]:
    """One reference per analysable slice: a single one unless the file is a
    universal Mach-O, in which case the primary slice comes first."""
    from blint.lib.utils import display_path

    sha256 = binary_identity_digest(dict(metadata), file_path)
    # An archive member is extracted to a temporary file; the records name
    # it the way the user sees it, as archive(member).
    shown = display_path(file_path)
    fmt = binary_format(metadata)
    slices = metadata.get("slices") or []
    if metadata.get("is_universal") and len(slices) > 1:
        ordered = sorted(
            (s for s in slices if isinstance(s, dict)),
            key=lambda s: (not s.get("is_primary"), s.get("index", 0)),
        )
        return [
            BinaryRef(
                path=shown,
                sha256=sha256,
                format=fmt,
                architecture=_slice_architecture(entry, metadata),
                # The slice keeps its own name (arm64e and arm64e.x1 are two
                # slices of one architecture).
                slice=SliceRef(
                    index=int(entry.get("index", 0)),
                    architecture=str(entry.get("arch") or _slice_architecture(entry, metadata)),
                ),
            )
            for entry in ordered
        ]
    return [
        BinaryRef(
            path=shown,
            sha256=sha256,
            format=fmt,
            architecture=architecture_of(metadata),
            slice=None,
        )
    ]


def _slice_architecture(entry: Mapping[str, Any], metadata: Mapping[str, Any]) -> str:
    """The architecture of one Mach-O slice in the analysis's spelling."""
    if entry.get("is_primary"):
        return architecture_of(metadata)
    cpu = str(entry.get("cpu_type") or "").upper()
    mapped = {
        "X86_64": "x86_64",
        "X86": "i386",
        "ARM64": "aarch64",
        "ARM": "arm32",
        "ARM64_32": "aarch64_ilp32",
        "POWERPC": "ppc",
        "POWERPC64": "ppc64",
    }
    return mapped.get(cpu, str(entry.get("arch") or cpu.lower() or "unknown"))


def _virtual_address(value: Any, metadata: Mapping[str, Any], arch: str) -> int | None:
    """A function-list address as a virtual address, or ``None`` if it has none.

    PE function lists hold relative addresses unless an entry already names a
    virtual one; the ARM32 Thumb bit is not part of the identity.
    """
    if not value:
        return None
    try:
        address = int(str(value), 16)
    except ValueError:
        return None
    if metadata.get("binary_type") == "PE":
        base = int(metadata.get("imagebase") or 0)
        if base and address < base:
            address += base
    return address & ~1 if _ARM32_RE.match(arch) else address


def known_functions(metadata: Mapping[str, Any], arch: str) -> dict[int, str | None]:
    """Functions blint found in the binary, by virtual address, with their names.

    The name is ``None`` when the entry has none or only the address-derived
    ``sub_`` name the disassembler assigns. A listed name the disassembler
    found to be no code, such as an exported variable, is left out.
    """
    found: dict[int, str | None] = {}
    non_code = {
        _virtual_address(entry.get("address"), metadata, arch)
        for entry in metadata.get("non_code_names") or ()
    }
    for key in _FUNCTION_LISTS:
        for entry in metadata.get(key) or ():
            if not isinstance(entry, dict):
                continue
            address = _virtual_address(
                entry.get("address") or entry.get("rva_start"), metadata, arch
            )
            if address is None or address in non_code:
                continue
            name = entry.get("name") or None
            if address not in found or (found[address] is None and name):
                found[address] = name
    return found


def _disassembled(metadata: Mapping[str, Any], arch: str) -> dict[int, Mapping[str, Any]]:
    out: dict[int, Mapping[str, Any]] = {}
    for record in (metadata.get("disassembled_functions") or {}).values():
        if not isinstance(record, dict):
            continue
        address = _virtual_address(record.get("address"), metadata, arch)
        if address is not None:
            out[address] = record
    return out


def _skipped_functions(metadata: Mapping[str, Any]) -> dict[int, tuple[NotAssessedReason, str]]:
    """The functions the disassembler refused to decode, with the reason.

    A hybrid image's split names every function whose decoded extent crosses
    a code range boundary; they stay out of the analysis with that reason
    instead of counting as the generic ``not-disassembled``.
    """
    out: dict[int, tuple[NotAssessedReason, str]] = {}
    for entry in metadata.get("disassembly_skipped_functions") or []:
        if not isinstance(entry, dict):
            continue
        try:
            address = int(str(entry.get("address")), 16)
            reason = NotAssessedReason(str(entry.get("reason")))
        except (TypeError, ValueError):
            continue
        out[address] = (reason, str(entry.get("detail") or ""))
    return out


def _raw_shape(record: Mapping[str, Any]) -> str | None:
    shape = record.get("fuzzy_hash")
    if not shape and record.get("assembly"):
        shape = function_fuzzy_hash(str(record["assembly"]))
    return str(shape) if shape else None


def function_shapes(disassembled: Mapping[int, Mapping[str, Any]]) -> dict[int, str]:
    """The shape identity of every unnamed function, unique within the binary.

    A shape is the digest of a function's mnemonic sequence, and small
    functions (thunks, getters, repeated template code) often share one. When
    several functions without a usable name share a shape, each gets its
    position among them in address order as a suffix (``<digest>#0``,
    ``<digest>#1``...), so two findings in two such functions never share a
    fingerprint. A rebuild that moves the functions but keeps their order
    keeps the suffixes; a lone shape keeps the bare digest. Named functions
    take their identity from the name and take no part in the count.
    """
    by_shape: dict[str, list[int]] = {}
    for address in sorted(disassembled):
        record = disassembled[address]
        if is_identity_name(record.get("name") or None):
            continue
        shape = _raw_shape(record)
        if shape:
            by_shape.setdefault(shape, []).append(address)
    shapes: dict[int, str] = {}
    for shape, addresses in by_shape.items():
        if len(addresses) == 1:
            shapes[addresses[0]] = shape
        else:
            for position, address in enumerate(addresses):
                shapes[address] = f"{shape}#{position}"
    return shapes


def _function_ref(
    address: int, record: Mapping[str, Any], shape: str | None = None
) -> FunctionRef:
    return FunctionRef(
        start=address,
        name=record.get("name") or None,
        shape=shape or _raw_shape(record),
    )


def _name_of(function: FunctionRef | None, record: Mapping[str, Any]) -> str | None:
    """The function's name for a not-assessed entry, even when its record was bad."""
    if function is not None:
        return function.name
    name = record.get("name")
    return name if isinstance(name, str) and name else None


def _has_cfg(record: Mapping[str, Any]) -> bool:
    cfg = record.get("cfg")
    return isinstance(cfg, dict) and bool(cfg.get("blocks") or cfg.get("block_count"))


def _encrypted_text(metadata: Mapping[str, Any]) -> bool:
    """Whether the slice's text is FairPlay-encrypted (cryptid not zero)."""
    if not metadata.get("is_encrypted"):
        return False
    info = metadata.get("encryption_info")
    if isinstance(info, Mapping):
        return bool(info.get("crypt_id", 0))
    return True


def _encrypted_record(
    ref: BinaryRef,
    known: Mapping[int, str | None],
    metadata: Mapping[str, Any],
    budget: Budget,
) -> CoverageRecord:
    """A slice with encrypted text: every function is not assessed.

    The text is not decoded at all. The functions the metadata already
    knows from unencrypted tables (function starts, symbols) are listed
    one by one with the encryption as the reason; a file with no known
    function gets the one binary-level entry.
    """
    info = metadata.get("encryption_info")
    crypt_id = info.get("crypt_id") if isinstance(info, Mapping) else None
    detail = "fairplay_encrypted" if crypt_id is None else f"cryptid={crypt_id}"
    if not known:
        return _binary_level(ref, 0, NotAssessedReason.ENCRYPTED_TEXT, detail, budget)
    entries = tuple(
        NotAssessed(
            scope="function",
            reason=NotAssessedReason.ENCRYPTED_TEXT,
            address=address,
            name=known.get(address),
            detail=detail,
        )
        for address in sorted(known)
    )
    return CoverageRecord(
        binary=ref,
        functions_known=len(entries),
        functions_analysed=0,
        not_assessed=entries,
        budget=BudgetUse(budget.max_function, budget.max_binary, 0),
    )


def _binary_level(
    ref: BinaryRef,
    known: int,
    reason: NotAssessedReason,
    detail: str,
    budget: Budget,
) -> CoverageRecord:
    return CoverageRecord(
        binary=ref,
        functions_known=known,
        functions_analysed=0,
        not_assessed=(NotAssessed(scope="binary", reason=reason, detail=detail),),
        rules_run=(),
        budget=BudgetUse(budget.max_function, budget.max_binary, 0),
    )


def analyze_binary(
    file_path: str,
    metadata: Mapping[str, Any],
    *,
    rules: str | list[str] | None = "default",
    min_confidence: str | Confidence = Confidence.MEDIUM,
    max_function_instructions: int = 0,
    max_binary_instructions: int = 0,
    debug_dirs: list[str] | None = None,
) -> MemorySafetyReport | None:
    """Analyse one parsed binary. Returns ``None`` for a unit that is not a binary.

    ``rules`` is the ``--memory-safety-rules`` value. A limit of 0 turns that
    budget off. Findings below ``min_confidence`` are dropped and counted in
    the report. ``debug_dirs`` names extra directories the engine pass
    searches for debug information beside the binary.
    """
    if not is_analysable_unit(metadata):
        return None
    selected = select_rules(rules)
    threshold = Confidence(min_confidence)
    refs = binary_refs(file_path, metadata)
    budget = Budget(max_function_instructions, max_binary_instructions)
    primary = refs[0]
    findings: list[Finding] = []
    below = 0
    suppressed: list[SuppressedFinding] = []
    records: list[CoverageRecord] = []
    arch = primary.architecture
    known = known_functions(metadata, arch)

    no_model = _no_model_detail(metadata, arch)
    unit: ObjectUnit | None = None
    if primary.format == "coff":
        selected = rules_for_objects(rules)
        unit, reason, detail = _object_unit(file_path, metadata, arch, selected)
        if unit is None:
            # Their function list has offsets instead of addresses, so it is
            # counted directly.
            count = len(metadata.get("functions") or ())
            records.append(_binary_level(primary, count, reason, detail, budget))
        else:
            view = unit.metadata
            record, found, below, function_suppressed = _analyse_functions(
                primary,
                view,
                known_functions(view, arch),
                selected,
                threshold,
                budget,
                file_path,
                debug_dirs,
                unit,
            )
            findings.extend(found)
            suppressed.extend(function_suppressed)
            records.append(record)
    elif no_model:
        records.append(
            _binary_level(
                primary, len(known), NotAssessedReason.UNKNOWN_ARCHITECTURE, no_model, budget
            )
        )
    elif _encrypted_text(metadata):
        records.append(_encrypted_record(primary, known, metadata, budget))
    elif metadata.get("disassembly_skipped"):
        records.append(
            _binary_level(
                primary,
                len(known),
                NotAssessedReason.NOT_DISASSEMBLED,
                str(metadata["disassembly_skipped"]),
                budget,
            )
        )
    elif not metadata.get("disassembled_functions"):
        records.append(
            _binary_level(
                primary,
                len(known),
                NotAssessedReason.NOT_DISASSEMBLED,
                "no function was disassembled",
                budget,
            )
        )
    else:
        record, found, below, function_suppressed = _analyse_functions(
            primary, metadata, known, selected, threshold, budget, file_path, debug_dirs
        )
        findings.extend(found)
        suppressed.extend(function_suppressed)
        records.append(record)
    # The other slices of a universal binary, in fat-index order, sharing
    # the one per-binary budget: when it runs out on an earlier slice, the
    # functions of the later ones are recorded as not assessed with the
    # reason budget-exhausted, never dropped.
    for other in refs[1:]:
        block: Mapping[str, Any] = {}
        if other.slice is not None:
            blocks = metadata.get("slice_disassembly") or {}
            block = blocks.get(str(other.slice.index)) or {}
        if block.get("disassembly_skipped") == "fairplay_encrypted" or _encrypted_text(block):
            records.append(
                _encrypted_record(
                    other,
                    known_functions(block, other.architecture) if block else {},
                    block or {"is_encrypted": True},
                    budget,
                )
            )
            continue
        if block.get("disassembly_skipped"):
            records.append(
                _binary_level(
                    other,
                    len(known_functions(block, other.architecture)),
                    NotAssessedReason.NOT_DISASSEMBLED,
                    str(block["disassembly_skipped"]),
                    budget,
                )
            )
            continue
        if not block.get("disassembled_functions"):
            if block:
                detail = "the slice's disassembly found no functions"
            elif metadata.get("disassembly_skipped"):
                detail = f"the binary was not disassembled: {metadata['disassembly_skipped']}"
            else:
                detail = "the slice has no disassembly block"
            records.append(
                _binary_level(other, 0, NotAssessedReason.NOT_DISASSEMBLED, detail, budget)
            )
            continue
        slice_known = known_functions(block, other.architecture)
        no_model = _no_model_detail(block, other.architecture)
        if no_model:
            records.append(
                _binary_level(
                    other,
                    len(slice_known),
                    NotAssessedReason.UNKNOWN_ARCHITECTURE,
                    no_model,
                    budget,
                )
            )
            continue
        record, found, extra_below, slice_suppressed = _analyse_functions(
            other, block, slice_known, selected, threshold, budget, file_path, debug_dirs
        )
        findings.extend(found)
        below += extra_below
        suppressed.extend(slice_suppressed)
        records.append(record)
    ran = tuple(rule.metadata for rule in selected) if any(r.rules_run for r in records) else ()
    report = MemorySafetyReport(
        findings=tuple(sort_findings(findings)),
        coverage=tuple(records),
        rules=ran,
        min_confidence=threshold,
        findings_below_min_confidence=below,
        suppressed=tuple(suppressed),
    )
    return report if unit is None else unit.place_report(report)


def _object_unit(
    file_path: str, metadata: Mapping[str, Any], arch: str, selected: list[RegisteredRule]
) -> tuple[ObjectUnit | None, NotAssessedReason, str]:
    """A COFF object ready for analysis, or None with the reason why it is not.

    No rule has a measured precision on unlinked objects, so the rules have to
    be selected explicitly (``rules_for_objects``).
    """
    reason = NotAssessedReason.PLATFORM_NOT_CLAIMED
    if not selected:
        return None, reason, "no rule claims relocatable COFF objects"
    if arch not in OBJECT_ARCHITECTURES:
        known = " and ".join(OBJECT_ARCHITECTURES)
        return None, reason, f"only {known} COFF objects can be analysed, not {arch}"
    if not metadata.get("disassembled_functions"):
        detail = str(metadata.get("disassembly_skipped") or "no function was disassembled")
        return None, NotAssessedReason.NOT_DISASSEMBLED, detail
    try:
        return load_object(file_path, metadata), reason, ""
    except (OSError, ValueError) as error:
        detail = f"the object could not be laid out: {type(error).__name__}: {error}"
        return None, NotAssessedReason.ANALYSIS_ERROR, detail


def _no_model_detail(metadata: Mapping[str, Any], arch: str) -> str | None:
    """Why the unit has no instruction model, or ``None`` when it has one."""
    if metadata.get("is_dotnet"):
        return "managed code (.NET IL) has no instruction model"
    if metadata.get("exe_type") == "dexbinary":
        return "Dalvik bytecode has no instruction model"
    if arch in ("arm64ec", "arm64x"):
        # The functions of a hybrid image decode per code range as one of the
        # modelled instruction sets (the record's code_range names it); the
        # image as a whole never analysed under one architecture. An image
        # whose code range map was unreadable was not disassembled at all,
        # and the skip reason carries that instead of this check.
        return None
    if arch in MODELLED_ARCHITECTURES:
        return None
    if arch == "unknown":
        return "the architecture is not recognised"
    return f"no instruction model for {arch}"


def _analyse_functions(
    ref: BinaryRef,
    metadata: Mapping[str, Any],
    known: dict[int, str | None],
    selected: list[RegisteredRule],
    threshold: Confidence,
    budget: Budget,
    file_path: str = "",
    debug_dirs: list[str] | None = None,
    unit: ObjectUnit | None = None,
) -> tuple[CoverageRecord, list[Finding], int, list[SuppressedFinding]]:
    arch = ref.architecture
    # The slices of a universal binary share one budget; each record states
    # what its own slice spent, so the records add up to the binary's total.
    used_before = budget.binary_used
    disassembled = _disassembled(metadata, arch)
    shapes = function_shapes(disassembled)
    skipped = _skipped_functions(metadata)
    not_assessed: list[NotAssessed] = []
    findings: list[Finding] = []
    suppressed: list[SuppressedFinding] = []
    below = 0
    analysed = 0
    all_starts = sorted(set(known) | set(disassembled))
    # The rules that run on this architecture, and whether any of them
    # needs the engine pass. The pass runs once per binary or slice,
    # only when a selected rule needs it, so a run with no engine rule
    # costs nothing new. A hybrid image runs one pass per code-range
    # architecture, over that range's functions only.
    has_detectors = any(rule.detector is not None for rule in selected)
    is_hybrid = arch in ("arm64ec", "arm64x")
    # A rule that claims the format but not the platform the binary
    # targets (a default-on rule on Android, which has no measured
    # precision) is recorded once for the binary as not assessed, so the
    # report never reads its silence as clean.
    platform = platform_of(ref.format, metadata)
    unclaimed_rules: set[str] = set()
    record_arch_of: dict[int, str] = {}
    if is_hybrid:
        for start_key, rec in disassembled.items():
            record_arch_of[start_key] = (
                normalize_arch(str(rec.get("arch_target") or "")) or ""
            )
    engines: dict[str, _EnginePass] = {}
    if has_detectors:
        groups: dict[str, dict[int, Any]] = {}
        group_arch_target: dict[str, str] = {}
        for start_key in all_starts:
            rec = disassembled.get(start_key)
            if rec is None:
                continue
            farch = record_arch_of.get(start_key, arch) if is_hybrid else arch
            if farch not in MODELLED_ARCHITECTURES:
                continue
            if not any(
                rule.needs_engine and rule.claims(farch, ref.format, platform)
                for rule in selected
                if rule.detector is not None
            ):
                continue
            groups.setdefault(farch, {})[start_key] = rec
            group_arch_target.setdefault(farch, str(rec.get("arch_target") or ""))
        for farch, subset in groups.items():
            # The pass is bounded by what the binary's budget has left,
            # so a large binary never pays for more engine work than
            # the limit allows; the steps are charged per function below.
            remaining = (
                max(budget.max_binary - budget.binary_used, 1) if budget.max_binary else 0
            )
            engines[farch] = _run_engine_pass(
                file_path,
                ref,
                metadata,
                subset,
                debug_dirs,
                arch_key=farch,
                arch_target_str=group_arch_target.get(farch) or None,
                max_steps=remaining,
                unit=unit,
            )
    rules_run_ids: set[str] = set()
    for start in all_starts:
        skip = skipped.get(start)
        if skip is not None:
            not_assessed.append(
                NotAssessed(
                    scope="function",
                    reason=skip[0],
                    address=start,
                    name=known.get(start),
                    detail=skip[1] or None,
                )
            )
            continue
        record = disassembled.get(start)
        if record is None:
            not_assessed.append(
                NotAssessed(
                    scope="function",
                    reason=NotAssessedReason.NOT_DISASSEMBLED,
                    address=start,
                    name=known.get(start),
                )
            )
            continue
        function_arch = arch
        if is_hybrid:
            # A hybrid image's function is analysed as the instruction set of
            # its own code range, which the record's triple names.
            record_arch = record_arch_of.get(start, "")
            function_arch = record_arch
            if record_arch not in MODELLED_ARCHITECTURES:
                not_assessed.append(
                    NotAssessed(
                        scope="function",
                        reason=NotAssessedReason.UNKNOWN_ARCHITECTURE,
                        address=start,
                        name=known.get(start),
                        detail=f"no instruction model for {record.get('arch_target') or 'this code range'}",
                    )
                )
                continue
        function: FunctionRef | None = None
        budget.start_function()
        try:
            function = _function_ref(start, record, shapes.get(start))
            # A function without a control-flow graph is not analysed, so it
            # spends nothing from the binary's budget.
            if not _has_cfg(record):
                raise FunctionNotAssessed(NotAssessedReason.NO_CFG, "no control-flow graph")
            applicable = [
                rule
                for rule in selected
                if rule.detector is not None and rule.claims(function_arch, ref.format, platform)
            ]
            unclaimed_rules.update(
                platform_not_claimed(selected, function_arch, ref.format, platform)
            )
            if has_detectors and not applicable:
                if any(
                    rule.detector is not None and rule.claims(function_arch, ref.format)
                    for rule in selected
                ):
                    raise FunctionNotAssessed(
                        NotAssessedReason.PLATFORM_NOT_CLAIMED,
                        f"no selected rule has a measured precision on {platform}",
                    )
                if any(
                    rule.detector is not None and rule.claims(function_arch)
                    for rule in selected
                ):
                    raise FunctionNotAssessed(
                        NotAssessedReason.PLATFORM_NOT_CLAIMED,
                        f"no selected rule claims format {ref.format}",
                    )
                raise FunctionNotAssessed(
                    NotAssessedReason.UNKNOWN_ARCHITECTURE,
                    f"no selected rule claims {function_arch}",
                )
            rules_run_ids.update(rule.metadata.rule_id for rule in applicable)
            engine = engines.get(function_arch)
            needs_engine = any(rule.needs_engine for rule in applicable)
            analysis = None
            if needs_engine:
                if engine is None:
                    raise FunctionNotAssessed(
                        NotAssessedReason.UNKNOWN_ARCHITECTURE,
                        f"the engine pass has no model for {function_arch}",
                    )
                if engine.error is not None:
                    raise FunctionNotAssessed(NotAssessedReason.ANALYSIS_ERROR, engine.error)
                analysis = engine.analyses.get(start)
                if analysis is None and engine.budget_hit:
                    raise FunctionNotAssessed(
                        NotAssessedReason.BUDGET_EXHAUSTED,
                        "the engine pass stopped at the binary's instruction limit",
                    )
                if analysis is None:
                    raise FunctionNotAssessed(
                        NotAssessedReason.NO_CFG,
                        "the engine pass produced no analysis for this function",
                    )
                if not analysis.converged:
                    raise FunctionNotAssessed(
                        _reason_for_engine(analysis),
                        analysis.reason or "the engine did not converge",
                    )
                # The pass's own work is charged here, by the steps its
                # fixed point took over this function.
                budget.charge(max(int(analysis.steps or 0), 1))
            else:
                budget.charge(int(record.get("instruction_count") or 0))
            context = FunctionContext(
                ref,
                function,
                record,
                metadata,
                budget,
                analysis=analysis,
                analyses=engine.analyses if engine is not None else {},
                frame=analysis.frame if analysis is not None else None,
                summaries=engine.summaries if engine is not None else {},
                summary_provider=engine.provider if engine is not None else None,
                import_names=engine.import_names if engine is not None else {},
                bound_calls=engine.bound_calls if engine is not None else {},
                call_names=engine.call_names if engine is not None else {},
                parsed_obj=engine.parsed_obj if engine is not None else None,
                memory=engine.memory if engine is not None else None,
                language=safe_language.gating_language(engine.attribution, start)
                if engine is not None
                else "",
                crossings=engine.crossings if engine is not None else {},
            )
            produced = _run_rules(applicable if has_detectors else selected, context)
            if context.language:
                produced, function_suppressed = safe_language.gate_findings(
                    produced,
                    context.language,
                    analysis,
                    context.crossings,
                    context.call_names,
                    context.import_names,
                )
                suppressed.extend(function_suppressed)
        except FunctionNotAssessed as stop:
            not_assessed.append(
                NotAssessed(
                    scope="function",
                    reason=stop.reason,
                    address=start,
                    name=_name_of(function, record),
                    detail=stop.detail,
                )
            )
            continue
        except Exception as error:
            where = f"{start:#x}" if unit is None else str(unit.place(start))
            LOG.warning(
                f"Memory-safety rules failed on the function at {where} in {ref.path}: "
                f"{type(error).__name__}: {error}"
            )
            not_assessed.append(
                NotAssessed(
                    scope="function",
                    reason=NotAssessedReason.ANALYSIS_ERROR,
                    address=start,
                    name=_name_of(function, record),
                    detail=f"{type(error).__name__}: {error}",
                )
            )
            continue
        analysed += 1
        for finding in produced:
            if finding.confidence.rank >= threshold.rank:
                findings.append(finding)
            else:
                below += 1
    for rule_id in sorted(unclaimed_rules):
        not_assessed.append(
            NotAssessed(
                scope="rule",
                reason=NotAssessedReason.PLATFORM_NOT_CLAIMED,
                name=rule_id,
                detail=f"no measured precision on {platform}",
            )
        )
    mitigation = _mitigation_coverage_of(
        ref, metadata, engines, disassembled, file_path, debug_dirs, unit
    )
    gpu = metadata.get("gpu_code_objects") or {}
    if gpu.get("objects"):
        not_assessed.append(
            NotAssessed(
                scope="binary",
                reason=NotAssessedReason.DEVICE_CODE,
                detail=f"{len(gpu['objects'])} GPU code component(s) identified, "
                "not analysed",
            )
        )
    coverage = CoverageRecord(
        binary=ref,
        functions_known=len(all_starts),
        functions_analysed=analysed,
        not_assessed=tuple(not_assessed),
        rules_run=tuple(
            sorted(rules_run_ids)
            if has_detectors
            else [rule.metadata.rule_id for rule in selected]
        ),
        budget=BudgetUse(budget.max_function, budget.max_binary, budget.binary_used - used_before),
        mitigation_coverage=mitigation,
    )
    return coverage, findings, below, suppressed


def _mitigation_coverage_of(
    ref: BinaryRef,
    metadata: Mapping[str, Any],
    engines: Mapping[str, _EnginePass],
    disassembled: Mapping[int, Mapping[str, Any]],
    file_path: str,
    debug_dirs: list[str] | None,
    unit: ObjectUnit | None = None,
) -> dict[str, Any] | None:
    """The per-binary mitigation coverage ratios, from the engine pass.

    Every ratio needs disassembly and the recovered frames, so the
    coverage exists only where an engine pass produced analyses; a
    binary whose rules never needed the engine, or whose architecture
    has no model, reports the ratio as not determined. The debug
    variables name the frame's arrays for the canary denominator.
    """
    from blint.lib.debuginfo.reader import read_debug_info
    from blint.lib.memsafe.coverage import coverage_for_function, summarize_coverage
    from blint.lib.memsafe.engine import exported_function_addresses

    analyses: dict[int, Any] = {}
    call_names: dict[int, str] = {}
    for engine in engines.values():
        analyses.update(engine.analyses or {})
        call_names.update(engine.call_names or {})
    if not analyses and not disassembled:
        return None
    if not analyses:
        # Disassembly without an engine pass: the ratios stay not
        # determined, because the frames the canary denominator needs
        # come from the engine pass.
        return {
            "ratios": None,
            "not_determined": "no engine pass ran, so no frame was recovered",
            "functions_disassembled": len(disassembled),
        }
    debug_variables: list[Any] = []
    if file_path:
        parsed_obj = next((e.parsed_obj for e in engines.values() if e.parsed_obj), None)
        info = None
        with contextlib.suppress(Exception):
            info = (
                unit.debug_info
                if unit is not None
                else read_debug_info(file_path, lief_obj=parsed_obj, debug_dirs=debug_dirs)
            )
        if info is not None:
            debug_variables = [
                v for v in (getattr(info, "variables", None) or [])
                if getattr(v, "kind", "") == "variable"
            ]
    exported_names: dict[int, str] = {}
    parsed_obj = None
    for engine in engines.values():
        if engine.parsed_obj is not None:
            parsed_obj = engine.parsed_obj
            break
    if parsed_obj is not None:
        import lief

        with contextlib.suppress(Exception):
            exported = exported_function_addresses(parsed_obj)
            name_by_address: dict[int, str] = {}
            if isinstance(parsed_obj, lief.ELF.Binary):
                for symbol in parsed_obj.dynamic_symbols:
                    if symbol.type == lief.ELF.Symbol.TYPE.FUNC and symbol.value and symbol.name:
                        name_by_address[int(symbol.value) & ~1] = symbol.name
            elif isinstance(parsed_obj, lief.MachO.Binary):
                for symbol in parsed_obj.exported_symbols:
                    if symbol.value and symbol.name:
                        name_by_address[int(symbol.value)] = symbol.name
            elif isinstance(parsed_obj, lief.PE.Binary) and parsed_obj.has_exports:
                base = int(parsed_obj.optional_header.imagebase)
                for entry in parsed_obj.get_export().entries:
                    name_by_address[base + int(entry.address)] = entry.name
            for address in exported:
                name = name_by_address.get(address)
                if name:
                    exported_names[int(address)] = name
    facts: list[dict[str, Any]] = []
    arch = ref.architecture
    taken_names: set[str] = set()
    if parsed_obj is not None and isinstance(parsed_obj, lief.ELF.Binary):
        taken_names = _address_taken_functions(parsed_obj, metadata, disassembled)
    guard_check = _guard_checker(analyses, disassembled, parsed_obj, ref.format, call_names)
    probe_helpers = {
        probe.target
        for analysis in analyses.values()
        if analysis.frame is not None
        for probe in analysis.frame.probes.values()
    }
    for start, analysis in sorted(analyses.items()):
        record = disassembled.get(start)
        if record is None or not analysis.converged:
            continue
        fact = coverage_for_function(
            name=str(record.get("name") or f"{start:#x}"),
            record=record,
            analysis=analysis,
            arch=arch,
            format=ref.format,
            debug_variables=debug_variables,
            call_names=call_names,
            start=start,
            guard_checked=lambda analysis=analysis: guard_check(analysis),
        )
        if fact is not None:
            if start in probe_helpers:
                # Unnamed in a linked image, but toolchain code all the same.
                fact["crt_glue"] = True
            facts.append(fact)
    if not facts:
        return {
            "ratios": None,
            "not_determined": "no assessed function had disassembly to read",
            "functions_disassembled": len(disassembled),
        }
    denominator_names = set(exported_names.values()) | taken_names
    block = summarize_coverage(
        facts,
        exported_names=denominator_names,
        address_taken=len(taken_names),
        arch=arch,
        format=ref.format,
        array_facts_recovered=bool(debug_variables),
    )
    block["functions_covered"] = len(facts)
    return block


def _guard_checker(
    analyses: Mapping[int, Any],
    disassembled: Mapping[int, Mapping[str, Any]],
    parsed_obj: Any,
    format: str,
    call_names: Mapping[int, str],
) -> Callable[[Any], bool]:
    """The test for a stack guard check that no symbol names."""
    from blint.lib.memsafe.guards import checks_stack_guard, is_cookie_check

    cookie = 0
    if format == "pe" and parsed_obj is not None:
        with contextlib.suppress(Exception):
            cookie = int(parsed_obj.load_configuration.security_cookie or 0)
    cookie_checks = {
        start
        for start, analysis in analyses.items()
        if cookie and analysis.fixed_point is not None
        if is_cookie_check(analysis.fixed_point.instructions, cookie)
    }

    def never_returns(address: int) -> bool:
        lines = str((disassembled.get(address) or {}).get("assembly") or "").split("\n")
        return any(lines) and not any(_may_return(line) for line in lines)

    guard_addresses = _guard_addresses(parsed_obj, call_names)
    if cookie:
        guard_addresses.add(cookie)

    def checked(analysis: Any) -> bool:
        fixed_point = analysis.fixed_point
        if fixed_point is None:
            return False
        if any(ins.kind is InstructionKind.CALL and ins.target in cookie_checks for ins in fixed_point.instructions):
            return True
        return checks_stack_guard(
            fixed_point.instructions,
            caller_saved=fixed_point.ctx.convention.caller_saved,
            never_returns=never_returns,
            is_guard=guard_addresses.__contains__,
            probe_calls=analysis.frame.probes if analysis.frame is not None else (),
        )

    return checked


def _guard_addresses(parsed_obj: Any, call_names: Mapping[int, str]) -> set[int]:
    """Where a binary's own tables place the stack guard, or a slot holding its address."""
    import lief

    from blint.lib.memsafe.coverage import names_stack_guard

    found = {address for address, name in call_names.items() if names_stack_guard(name)}
    if isinstance(parsed_obj, (lief.ELF.Binary, lief.MachO.Binary)):
        with contextlib.suppress(Exception):
            found.update(int(s.value) for s in parsed_obj.symbols if s.value and names_stack_guard(str(s.name)))
    if isinstance(parsed_obj, lief.ELF.Binary):
        with contextlib.suppress(Exception):
            found.update(
                int(r.address) for r in parsed_obj.relocations if r.has_symbol and names_stack_guard(str(r.symbol.name))
            )
    return found


# The instructions a routine that ends the process does not contain. On
# ARM32 a write of the program counter returns as well.
_RETURNING_MNEMONICS = frozenset({"ret", "retq", "retl", "retf", "retaa", "retab", "jmp", "br", "b"})
_PC_WRITE = re.compile(r"^(?:bxj?(?:[a-z]{2})?\s|(?:pop|ldm)\S*\s.*\bpc\b|\S+\s+pc\s*,)")


def _may_return(line: str) -> bool:
    """Whether one line of disassembly leaves its routine other than by a call."""
    return line.split(" ", 1)[0] in _RETURNING_MNEMONICS or _PC_WRITE.match(line) is not None


def _address_taken_functions(
    parsed_obj: Any,
    metadata: Mapping[str, Any],
    disassembled: Mapping[int, Mapping[str, Any]],
) -> set[str]:
    """The functions whose addresses the binary's data references.

    An absolute relocation whose addend, or whose symbol's value, lands
    inside a known function's range takes that function's address: the
    callback tables, the vtables and the initializer arrays. The
    ranges come from the function list the parse recorded (byte sizes
    included); a function without a size is bounded by the next known
    start. Only ELF relocations are read; a binary whose relocation
    sections are stripped gives an empty set, and the ratio's
    denominator note says so.
    """
    ranges = []
    entries = _function_entries(metadata)
    if entries:
        ordered = sorted(entries)
        for index, (address, function) in enumerate(ordered):
            size = int(function.get("size") or 0)
            if not size:
                size = (
                    (ordered[index + 1][0] - address)
                    if index + 1 < len(ordered)
                    else 0
                )
            if size > 0:
                ranges.append((address, address + size, str(function.get("name") or "")))
    else:
        ordered = sorted(start for start in disassembled if start)
        for index, start in enumerate(ordered):
            size = (ordered[index + 1] - start) if index + 1 < len(ordered) else 0
            if size > 0:
                name = str((disassembled.get(start) or {}).get("name") or "")
                if name:
                    ranges.append((start, start + size, name))
    if not ranges:
        return set()
    taken: set[str] = set()
    with contextlib.suppress(Exception):
        candidates: list[int] = []
        for reloc in parsed_obj.relocations:
            addend = getattr(reloc, "addend", None)
            if isinstance(addend, int) and addend:
                candidates.append(addend)
            symbol = getattr(reloc, "symbol", None)
            value = int(getattr(symbol, "value", 0) or 0)
            if value:
                candidates.append(value)
        for candidate in candidates:
            for low, high, name in ranges:
                if low <= candidate < high and name:
                    taken.add(name)
                    break
    if not taken and not parsed_obj.is_pie:
        # A position-fixed executable bakes the function addresses into
        # its data bytes with no relocation to name them; the data
        # sections are scanned for the 8-byte words the ranges start.
        import struct

        starts = {low: name for low, high, name in ranges}
        with contextlib.suppress(Exception):
            for section in parsed_obj.sections:
                name = str(section.name or "")
                if not name.startswith((".data", ".rodata", ".got")):
                    continue
                data = section.content.tobytes()
                for index in range(0, len(data) - 7, 8):
                    word = struct.unpack_from("<Q", data, index)[0]
                    hit = starts.get(word)
                    if hit:
                        taken.add(hit)
    return taken


def _function_entries(metadata: Mapping[str, Any]) -> list[tuple[int, Mapping[str, Any]]]:
    """(start, record) for every function the parse recorded."""
    entries: list[tuple[int, Mapping[str, Any]]] = []
    for entry in metadata.get("functions") or []:
        address = entry.get("address")
        if not address:
            continue
        with contextlib.suppress(ValueError):
            entries.append((int(str(address), 16), entry))
    return entries


def _run_rules(selected: list[RegisteredRule], context: FunctionContext) -> list[Finding]:
    """Run every selected detector over one function. A detector that gives up
    (``FunctionNotAssessed``) or fails stops the function: its partial results
    are dropped, because a function that was not fully assessed has no result."""
    produced: list[Finding] = []
    for rule in selected:
        if rule.detector is None:
            continue
        for finding in rule.detector(context):
            if finding.rule_id != rule.metadata.rule_id:
                raise ValueError(
                    f"detector for {rule.metadata.rule_id} returned a finding of {finding.rule_id}"
                )
            if finding.cwe not in rule.metadata.cwe:
                raise ValueError(
                    f"{rule.metadata.rule_id} reported CWE-{finding.cwe}, which is not one of "
                    f"its CWEs {list(rule.metadata.cwe)}"
                )
            produced.append(finding)
    return produced


# -- the whole-binary engine pass ----------------------------------------------
#
# The pass runs once per binary or slice, under the summaries the
# bottom-up walk computes over the binary's own call graph. It needs
# the parsed object the metadata was built from, so the runner parses
# the file again through LIEF, but only when a selected rule needs the
# engine: a run with no engine rule never pays for it and keeps its
# old coverage and budget accounting exactly.


@dataclass
class _EnginePass:
    """One slice's engine results, as the detectors read them."""

    analyses: dict[int, Any] = field(default_factory=dict)
    summaries: dict[int, Any] = field(default_factory=dict)
    provider: Any = None
    import_names: dict[int, tuple[str, str]] = field(default_factory=dict)
    bound_calls: dict[int, int] = field(default_factory=dict)
    call_names: dict[int, str] = field(default_factory=dict)
    parsed_obj: Any = None
    memory: Any = None
    error: str | None = None
    budget_hit: bool = False
    # The per-function language attribution and the cross-language call
    # sites the observations show. The safe-language gate reads both; a
    # pass that failed carries neither and the gate never runs.
    attribution: Any = None
    crossings: dict[int, Any] = field(default_factory=dict)


_FALLBACK_TRIPLES = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
    "i386": "i386-unknown-linux-gnu",
    "arm32": "arm-linux-gnueabihf",
}


def _reason_for_engine(analysis: Any) -> NotAssessedReason:
    """The not-assessed reason a non-converged engine analysis carries."""
    reason = str(getattr(analysis, "reason", "") or "")
    if getattr(analysis, "budget_hit", None):
        return NotAssessedReason.BUDGET_EXHAUSTED
    if reason == "unknown architecture":
        return NotAssessedReason.UNKNOWN_ARCHITECTURE
    if reason in ("no instructions", "no blocks") or reason.startswith("truncated decode"):
        # A direct branch into the function's own bytes past the decoded
        # window leaves the control-flow graph incomplete.
        return NotAssessedReason.NO_CFG
    if reason == "decode failure":
        return NotAssessedReason.DECODER_DISAGREEMENT
    if "budget" in reason:
        return NotAssessedReason.BUDGET_EXHAUSTED
    if "unresolved indirect jump" in reason:
        return NotAssessedReason.UNSUPPORTED_INSTRUCTION
    if reason == ABI_NOT_MODELLED:
        return NotAssessedReason.ABI_NOT_MODELLED
    return NotAssessedReason.ANALYSIS_ERROR


def _driver_irp_addresses(
    metadata: Mapping[str, Any], disassembled: Mapping[int, Mapping[str, Any]]
) -> frozenset[int]:
    """The Windows driver dispatch routines whose second parameter is an IRP.

    ``driver_ioctls`` records the functions that install an
    IRP_MJ_DEVICE_CONTROL or IRP_MJ_INTERNAL_DEVICE_CONTROL handler; a
    dispatch routine's signature is (PDEVICE_OBJECT, PIRP), so the
    engine marks the IRP's request fields as input sources for those
    function starts.
    """
    block = metadata.get("driver_ioctls")
    if not isinstance(block, Mapping):
        return frozenset()
    by_name: dict[str, int] = {}
    for address, record in disassembled.items():
        name = str(record.get("name") or "")
        if name:
            by_name.setdefault(name, int(address))
    found: set[int] = set()
    # An ioctls entry names the function that reads the IRP's device-control
    # parameters (the dispatch routine); that is the function whose second
    # parameter is the IRP. The dispatch_handlers list names the installer
    # (DriverEntry) that writes the routine into MajorFunction, whose second
    # parameter is the registry path, not an IRP.
    for entry in block.get("ioctls") or []:
        if not isinstance(entry, Mapping):
            continue
        address = entry.get("address")
        parsed: int | None = None
        if isinstance(address, int):
            parsed = address
        elif isinstance(address, str) and address:
            try:
                parsed = int(address, 16) if address.lower().startswith("0x") else int(address)
            except ValueError:
                parsed = None
        if parsed is None:
            parsed = by_name.get(str(entry.get("function") or ""))
        if parsed is not None:
            found.add(parsed)
    return frozenset(found)


def _language_map_of(attribution: Any) -> dict[int, str]:
    """The per-function language names the convention pass reads, or an
    empty map when the attribution is unavailable."""
    if attribution is None:
        return {}
    return {
        address: record.language
        for address, record in getattr(attribution, "by_address", {}).items()
    }


def _function_display_names(metadata: Mapping[str, Any], local: dict[int, str]) -> dict[int, str]:
    """Function start to display name, from the engine's own list and the
    metadata's function records (the pclntab names of a Go binary survive
    stripping there)."""
    names = dict(local)
    for key in _FUNCTION_LISTS:
        for entry in metadata.get(key) or ():
            if not isinstance(entry, dict):
                continue
            address = _virtual_address(entry.get("address"), metadata, "")
            name = entry.get("name")
            if address is not None and name and address not in names:
                names[address] = str(name)
    return names


def _parsed_object(file_path: str, ref: BinaryRef) -> Any:
    """The LIEF object of one binary or slice, or None when it will not parse."""
    try:
        import lief

        if ref.slice is not None:
            fat = lief.MachO.parse(file_path)
            with contextlib.suppress(Exception):
                return fat.at(ref.slice.index)
            return None
        if lief.is_pe(file_path):
            parsed = lief.PE.parse(file_path, lief.PE.ParserConfig.all)
        else:
            parsed = lief.parse(file_path)
        if parsed is not None and hasattr(parsed, "at"):
            # A universal Mach-O read whole: the slice this record is
            # about is the one at the reference's index (0 here).
            with contextlib.suppress(Exception):
                return parsed.at(0)
        return parsed
    except Exception:
        return None


def _engine_functions(
    metadata: Mapping[str, Any],
    disassembled: Mapping[int, Mapping[str, Any]],
    arch: str,
) -> list[Any]:
    """The functions the pass analyses, with the sizes the metadata knows.

    Sizes come from the metadata's own function lists when they name
    them, then from the disassembled listing's byte lengths, then from
    the distance to the next function.
    """
    from blint.lib.memsafe.summaries import LocalFunction

    sized: dict[int, int] = {}
    for key in _FUNCTION_LISTS:
        for entry in metadata.get(key) or ():
            if not isinstance(entry, dict):
                continue
            address = _virtual_address(
                entry.get("address") or entry.get("rva_start"), metadata, arch
            )
            size = entry.get("size")
            if address is not None and isinstance(size, int) and size > 0:
                sized.setdefault(address, size)
    starts = sorted(disassembled)
    functions: list[Any] = []
    for position, start in enumerate(starts):
        record = disassembled[start]
        size = sized.get(start)
        if not size:
            lengths = record.get("instruction_lengths") or []
            total = sum(int(v) for v in lengths if isinstance(v, int) and v > 0)
            size = total or 0
        if not size and position + 1 < len(starts):
            size = starts[position + 1] - start
        if not size:
            continue
        functions.append(
            LocalFunction(
                start, int(size), str(record.get("name") or ""), size_exact=start in sized
            )
        )
    return functions


def _run_engine_pass(
    file_path: str,
    ref: BinaryRef,
    metadata: Mapping[str, Any],
    disassembled: Mapping[int, Mapping[str, Any]],
    debug_dirs: list[str] | None,
    arch_key: str | None = None,
    arch_target_str: str | None = None,
    max_steps: int = 0,
    unit: ObjectUnit | None = None,
) -> _EnginePass:
    """Run the bottom-up engine pass over one binary or slice.

    ``arch_key`` names the modelled architecture to analyse under
    when the binary is a hybrid image analysed per code range; the
    functions given are then that range's functions only. ``max_steps``
    (0 for none) is the step limit the pass stops at. ``unit`` is the laid-out
    image of a COFF object, which is read in place of the file.
    """
    arch = arch_key or ref.architecture
    if arch in ("arm64ec", "arm64x"):
        return _EnginePass(
            error="the engine pass does not run over a hybrid image as a whole"
        )
    if unit is not None:
        parsed_obj = unit.parsed_obj
    else:
        parsed_obj = _parsed_object(file_path, ref) if file_path else None
    if parsed_obj is None:
        return _EnginePass(error="the binary could not be parsed for the engine pass")
    try:
        from blint.lib.call_names import call_name_lookup
        from blint.lib.debuginfo.reader import read_debug_info
        from blint.lib.disassembler import cfg_memory_view
        from blint.lib.memsafe.cfa import read_call_frame_info
        from blint.lib.memsafe.effects import CallSite
        from blint.lib.memsafe.engine import call_names_for_binary
        from blint.lib.memsafe.summaries import CallTargets
        from blint.lib.memsafe.summaries import analyze_binary as pass_binary

        functions = _engine_functions(metadata, disassembled, arch)
        arch_target = (
            arch_target_str
            or str(metadata.get("llvm_target_tuple") or "")
            or _FALLBACK_TRIPLES.get(arch, "")
        )
        debug_info = _suppress_none(
            lambda: unit.debug_info
            if unit is not None
            else read_debug_info(file_path, lief_obj=parsed_obj, debug_dirs=debug_dirs)
        )
        attribution = _suppress_none(
            lambda: languages.attribute_functions(
                dict(metadata), parsed_obj=parsed_obj, debug_info=debug_info
            )
        )
        cfi = _suppress_none(lambda: read_call_frame_info(parsed_obj))
        binary_names = _suppress_none(
            lambda: call_names_for_binary(dict(metadata), parsed_obj)
        ) or {}
        if str(metadata.get("binary_type") or "").upper() == "PE":
            # The address map keys PE functions by RVA while call
            # targets are virtual addresses; align the keys so the
            # driver can resolve PE call names at all.
            with contextlib.suppress(Exception):
                base = int(parsed_obj.optional_header.imagebase)
                binary_names = {
                    (key + base if key < base else key): value
                    for key, value in binary_names.items()
                }
        if attribution is not None:
            for address, record in getattr(attribution, "by_address", {}).items():
                name = getattr(record, "name", None) or ""
                if name and int(address) not in binary_names:
                    binary_names[int(address)] = name
        memory = cfg_memory_view(parsed_obj) if unit is None else unit.memory
        out = pass_binary(
            parsed_obj,
            arch_target=arch_target,
            functions=functions,
            call_names=binary_names,
            debug_info=debug_info,
            cfi=cfi,
            import_lookup=call_name_lookup(parsed_obj),
            memory=memory,
            max_steps=max_steps,
            # An object has no entry point.
            find_program_entry=unit is None,
            language_map=_language_map_of(attribution),
            go_abi0=getattr(attribution, "go_abi0", None),
            irp_functions=_driver_irp_addresses(metadata, disassembled),
        )
        targets = CallTargets.from_binary(parsed_obj, {fn.address: fn.size for fn in functions})
        provider = _detectors_provider(targets, out, parsed_obj, memory)
        import_names: dict[int, tuple[str, str]] = dict(targets.import_names)
        bound_calls: dict[int, int] = {}
        for analysis in out.analyses.values():
            fx = getattr(analysis, "fixed_point", None)
            if fx is not None:
                ctx = fx.ctx
                for address, name in getattr(ctx, "import_names", {}).items():
                    import_names[int(address)] = (
                        str(name),
                        str(getattr(ctx, "import_libraries", {}).get(address, "")),
                    )
            for observation in getattr(analysis, "observations", []) or []:
                bound = targets.bound_function(
                    CallSite(address=observation.address, target=observation.call_target)
                )
                if bound is not None:
                    bound_calls[observation.address] = bound
                # A tail jump carries no import name of its own: the
                # stub it lands on names the import.
                if observation.address not in import_names and observation.call_target in targets.import_names:
                    import_names[observation.address] = targets.import_names[
                        observation.call_target
                    ]
        # A local stdio wrapper (the inline snprintf, sprintf or sscanf of
        # the MSVC and mingw-w64 headers over the UCRT's
        # __stdio_common_v* entry points) is read as the library
        # function it forwards to, so the rules keyed on that function's
        # contract see its callers the way they see an imported call.
        aliases = _stdio_wrapper_aliases(out.analyses, import_names, bound_calls)
        for address, bound in bound_calls.items():
            alias = aliases.get(bound)
            if alias is not None and address not in import_names:
                import_names[address] = (alias, "")
        function_names = {
            fn.address: fn.name
            for fn in functions
            if fn.name
        }
        display_names = _function_display_names(metadata, function_names)
        if attribution is not None:
            for address, record in getattr(attribution, "by_address", {}).items():
                name = getattr(record, "name", None) or ""
                current = display_names.get(address)
                if name and (not current or current.startswith("sub_")):
                    display_names[address] = name
        crossings = _suppress_none(
            lambda: safe_language.crossings_from_observations(
                dict(out.analyses),
                attribution,
                import_names,
                dict(binary_names),
                display_names,
                linkage_names=languages._import_linkage_names(dict(metadata)),
            )
        ) or {}
        return _EnginePass(
            analyses=dict(out.analyses),
            summaries=dict(out.summaries),
            provider=provider,
            import_names=import_names,
            bound_calls=bound_calls,
            call_names=dict(binary_names),
            parsed_obj=parsed_obj,
            memory=memory,
            budget_hit=bool(out.budget_hit),
            attribution=attribution,
            crossings=crossings,
        )
    except Exception as error:
        return _EnginePass(error=f"the engine pass failed: {type(error).__name__}: {error}")


# The UCRT entry points the inline stdio wrappers forward to, and the
# argument positions of each: options, buffer, count, format, locale,
# va_list.
_STDIO_COMMON = {"__stdio_common_vsprintf": "printf", "__stdio_common_vsscanf": "scanf"}
# (kind, counted, forwards a va_list) -> the library function a wrapper is.
_STDIO_WRAPPER_NAMES = {
    ("printf", False, True): "vsprintf",
    ("printf", True, True): "vsnprintf",
    ("printf", False, False): "sprintf",
    ("printf", True, False): "snprintf",
    ("scanf", False, False): "sscanf",
}


def _call_arguments(analysis: Any, observation: Any, count: int) -> list[tuple[Any, Any]]:
    """The first ``count`` argument readings of one call, stack positions included."""
    from blint.lib.memsafe.transfer import argument_layout, argument_reading

    fx = analysis.fixed_point
    ctx = fx.ctx
    layout = list(argument_layout(ctx))
    registers = len(ctx.convention.integer_argument_registers)
    stack = ctx.convention.stack
    while len(layout) < count and registers and layout and all(slot and slot[0] == "reg" for slot in layout):
        # A 64-bit layout lists the registers only; the positions past
        # them sit in the outgoing stack slots the convention names.
        layout.append(("stack", stack.first_offset + stack.slot_size * (len(layout) - registers)))
    readings = []
    for slot in layout[:count]:
        readings.append(argument_reading(observation.state, ctx, slot) if slot else (None, None))
    while len(readings) < count:
        readings.append((None, None))
    return readings


def _param_of(reading: tuple[Any, Any]) -> int | None:
    """The parameter an argument passes on unchanged, as a pointer or a value."""
    from blint.lib.memsafe.state import RegionKind

    ptr, value = reading
    if ptr is not None:
        if ptr.region.kind is RegionKind.PARAM and ptr.offset.as_constant() == 0:
            return ptr.region.key if isinstance(ptr.region.key, int) else None
        return None
    if value is not None and getattr(value, "param_source", None) is not None and not value.is_constant:
        return value.param_source
    return None


def _is_unbounded_count(reading: tuple[Any, Any]) -> bool:
    """Whether a count argument is (size_t)-1, the "no limit" the wrappers pass."""
    ptr, value = reading
    constant = None
    if value is not None and value.is_constant:
        constant = value.as_constant()
    elif ptr is not None and ptr.offset.as_constant() == 0 and isinstance(ptr.region.key, int):
        constant = ptr.region.key
    return constant is not None and constant in (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF)


def _stdio_wrapper_aliases(
    analyses: Mapping[int, Any],
    import_names: Mapping[int, tuple[str, str]],
    bound_calls: Mapping[int, int],
) -> dict[int, str]:
    """Local functions that only forward to a UCRT stdio entry point, by the name they stand for.

    The innermost wrapper calls ``__stdio_common_vsprintf`` or
    ``__stdio_common_vsscanf`` with its own parameters as the buffer,
    the count (or ``(size_t)-1``), the format and the va_list. A
    wrapper one level up calls that one with its own buffer, count and
    format and a va_list pointing at its own variadic arguments, and a
    wrapper that calls the entry point itself with its own buffer, count,
    format and such a va_list (mingw's ``snprintf`` and ``sscanf``) is
    read the same way. Only those shapes are read; anything else keeps the
    function's own summary.
    """
    from blint.lib.memsafe.state import RegionKind

    # function start -> (kind, counted, (buffer, count, format, va) parameter positions)
    forwarders: dict[int, tuple[str, bool, tuple[int, int | None, int, int]]] = {}
    aliases: dict[int, str] = {}
    for start, analysis in analyses.items():
        if getattr(analysis, "fixed_point", None) is None:
            continue
        for observation in analysis.observations or []:
            name = import_names.get(observation.address, ("", ""))[0]
            kind = _STDIO_COMMON.get(name)
            if kind is None:
                continue
            args = _call_arguments(analysis, observation, 6)
            buffer, fmt, va = _param_of(args[1]), _param_of(args[3]), _param_of(args[5])
            counted = not _is_unbounded_count(args[2])
            count = _param_of(args[2]) if counted else None
            if buffer is None or fmt is None or (counted and count is None):
                continue
            va_ptr = args[5][0]
            if va is None and va_ptr is not None and va_ptr.region.kind is RegionKind.FRAME:
                # One wrapper does both steps: mingw's snprintf and sscanf
                # build the va_list over their own variadic arguments and
                # call the UCRT entry point directly.
                if (buffer, count, fmt) == ((0, 1, 2) if counted else (0, None, 1)):
                    name = _STDIO_WRAPPER_NAMES.get((kind, counted, False))
                    if name is not None:
                        aliases[start] = name
                continue
            if va is None:
                continue
            forwarders[start] = (kind, counted, (buffer, count, fmt, va))
    for start, (kind, counted, (buffer, count, fmt, va)) in forwarders.items():
        expected = (0, 1, 2, 3) if counted else (0, None, 1, 2)
        if (buffer, count, fmt, va) == expected:
            name = _STDIO_WRAPPER_NAMES.get((kind, counted, True))
            if name is not None:
                aliases[start] = name
    for start, analysis in analyses.items():
        if start in forwarders or getattr(analysis, "fixed_point", None) is None:
            continue
        for observation in analysis.observations or []:
            inner = bound_calls.get(observation.address)
            if inner not in forwarders:
                continue
            kind, counted, (buffer, count, fmt, va) = forwarders[inner]
            args = _call_arguments(analysis, observation, max(buffer, count or 0, fmt, va) + 1)
            va_ptr = args[va][0]
            if va_ptr is None or va_ptr.region.kind is not RegionKind.FRAME:
                continue
            outer = (_param_of(args[buffer]), _param_of(args[count]) if counted else None, _param_of(args[fmt]))
            if outer != ((0, 1, 2) if counted else (0, None, 1)):
                continue
            name = _STDIO_WRAPPER_NAMES.get((kind, counted, False))
            if name is not None:
                aliases[start] = name
    return aliases


def _suppress_none(produce: Any) -> Any:
    """The value ``produce`` returns, or None when it raises."""
    try:
        return produce()
    except Exception:
        return None


def _detectors_provider(targets: Any, out: Any, parsed_obj: Any, memory: Any = None) -> Any:
    """The summary provider the detectors ask, built over the pass's summaries."""
    from blint.lib.memsafe.apis import ApiSummaryProvider
    from blint.lib.memsafe.summaries import FunctionSummaryProvider

    return FunctionSummaryProvider(
        targets, dict(out.summaries), ApiSummaryProvider.for_binary(parsed_obj, memory=memory)
    )


def analysis_error_report(
    file_path: str,
    metadata: Mapping[str, Any],
    error: BaseException,
    min_confidence: str | Confidence = Confidence.MEDIUM,
) -> MemorySafetyReport | None:
    """The report for a binary whose analysis raised: no findings, and the
    binary as not assessed with the reason ``analysis-error``.

    Returns ``None`` when not even the binary's identity can be computed (an
    unreadable file with no recorded digest); the caller has logged the error.
    """
    try:
        refs = binary_refs(file_path, metadata)
    except Exception:  # the identity itself is what failed
        return None
    detail = f"{type(error).__name__}: {error}"
    budget = Budget(0, 0)
    records = tuple(
        _binary_level(ref, 0, NotAssessedReason.ANALYSIS_ERROR, detail, budget) for ref in refs
    )
    return MemorySafetyReport(coverage=records, min_confidence=Confidence(min_confidence))
