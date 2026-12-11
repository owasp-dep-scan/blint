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

A hybrid Windows-on-ARM image (ARM64EC, ARM64X) keeps its own architecture
name; its functions decode per code range as one of the modelled instruction
sets, and a function crossing a range boundary is named with the reason
``crosses-code-range``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from blint.lib.finding_ids import binary_identity_digest
from blint.lib.memsafe.isa.decode import normalize_arch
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
    is_identity_name,
    sort_findings,
)
from blint.lib.memsafe.registry import (
    MODELLED_ARCHITECTURES,
    Budget,
    FunctionContext,
    FunctionNotAssessed,
    RegisteredRule,
    select_rules,
)
from blint.lib.similarity import function_fuzzy_hash
from blint.logger import LOG

_FORMATS = {"ELF": "elf", "PE": "pe", "MACHO": "macho", "WASM": "wasm"}
# Lists in the parsed metadata whose entries are functions with an address.
_FUNCTION_LISTS = (
    "functions",
    "discovered_functions",
    "ctor_functions",
    "dtor_functions",
    "exception_functions",
    "unwind_functions",
)
# 32-bit ARM target names: arm, armv7, thumb, thumbv7 (not arm64, arm64ec or arm64x).
_ARM32_RE = re.compile(r"^(arm|thumb)(v[0-9][a-z0-9]*)?$")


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
    return "i386" if arch == "i686" else arch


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
    sha256 = binary_identity_digest(dict(metadata), file_path)
    fmt = binary_format(metadata)
    slices = metadata.get("slices") or []
    if metadata.get("is_universal") and len(slices) > 1:
        ordered = sorted(
            (s for s in slices if isinstance(s, dict)),
            key=lambda s: (not s.get("is_primary"), s.get("index", 0)),
        )
        return [
            BinaryRef(
                path=file_path,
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
            path=file_path,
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
        "ARM": "arm",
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
    ``sub_`` name the disassembler assigns.
    """
    found: dict[int, str | None] = {}
    for key in _FUNCTION_LISTS:
        for entry in metadata.get(key) or ():
            if not isinstance(entry, dict):
                continue
            address = _virtual_address(
                entry.get("address") or entry.get("rva_start"), metadata, arch
            )
            if address is None:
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
) -> MemorySafetyReport | None:
    """Analyse one parsed binary. Returns ``None`` for a unit that is not a binary.

    ``rules`` is the ``--memory-safety-rules`` value. A limit of 0 turns that
    budget off. Findings below ``min_confidence`` are dropped and counted in
    the report.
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
    records: list[CoverageRecord] = []
    arch = primary.architecture
    known = known_functions(metadata, arch)

    no_model = _no_model_detail(metadata, arch)
    if no_model:
        records.append(
            _binary_level(
                primary, len(known), NotAssessedReason.UNKNOWN_ARCHITECTURE, no_model, budget
            )
        )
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
        record, found, below = _analyse_functions(
            primary, metadata, known, selected, threshold, budget
        )
        findings.extend(found)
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
        record, found, extra_below = _analyse_functions(
            other, block, slice_known, selected, threshold, budget
        )
        findings.extend(found)
        below += extra_below
        records.append(record)
    ran = tuple(rule.metadata for rule in selected) if any(r.rules_run for r in records) else ()
    return MemorySafetyReport(
        findings=tuple(sort_findings(findings)),
        coverage=tuple(records),
        rules=ran,
        min_confidence=threshold,
        findings_below_min_confidence=below,
    )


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
) -> tuple[CoverageRecord, list[Finding], int]:
    arch = ref.architecture
    # The slices of a universal binary share one budget; each record states
    # what its own slice spent, so the records add up to the binary's total.
    used_before = budget.binary_used
    disassembled = _disassembled(metadata, arch)
    shapes = function_shapes(disassembled)
    skipped = _skipped_functions(metadata)
    not_assessed: list[NotAssessed] = []
    findings: list[Finding] = []
    below = 0
    analysed = 0
    all_starts = sorted(set(known) | set(disassembled))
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
        if arch in ("arm64ec", "arm64x"):
            # A hybrid image's function is analysed as the instruction set of
            # its own code range, which the record's triple names.
            record_arch = normalize_arch(str(record.get("arch_target") or ""))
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
            budget.charge(int(record.get("instruction_count") or 0))
            context = FunctionContext(ref, function, record, metadata, budget)
            produced = _run_rules(selected, context)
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
            LOG.warning(
                f"Memory-safety rules failed on the function at {start:#x} in {ref.path}: "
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
    coverage = CoverageRecord(
        binary=ref,
        functions_known=len(all_starts),
        functions_analysed=analysed,
        not_assessed=tuple(not_assessed),
        rules_run=tuple(rule.metadata.rule_id for rule in selected),
        budget=BudgetUse(budget.max_function, budget.max_binary, budget.binary_used - used_before),
    )
    return coverage, findings, below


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
