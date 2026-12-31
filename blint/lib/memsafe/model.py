"""Typed records for memory-safety findings and the coverage of an analysis.

Three kinds of record live here, and they are kept apart on purpose:

- a ``Finding`` is a defect the machine code proves. It names the rule, the
  weakness (CWE), the binary, the function and the instruction, and it carries
  a non-empty ``trace`` of the instructions that establish it. A finding with
  no trace is rejected when it is built, so nothing downstream has to ask
  whether one is missing.
- a ``CoverageRecord`` says what the analysis did and did not look at in one
  binary (one slice of a universal Mach-O). Anything that could not be
  analysed is listed with a reason, so "not assessed" never reads like "no
  findings".
- a ``RuleMetadata`` describes a rule: its id, CWEs, family, title, whether it
  is on by default and, when it is not, why.

Addresses are integers in the objects and ``0x`` strings in JSON. The
records are frozen dataclasses with plain JSON types and ``to_dict`` /
``from_dict`` methods; enumerations derive from ``str`` so
``json.dumps(dataclasses.asdict(record))`` works without an encoder.

A finding's two identities are computed, never supplied: ``finding_id`` names
the finding in one build (it hashes the file's digest and the trace
addresses) and ``fingerprint`` names the defect across rebuilds (it hashes the
rule, the identity of each function in the trace and each step's offset in its
function). See ``blint.lib.finding_ids`` for what each one leaves out.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from blint.lib.finding_ids import (
    compute_memsafe_finding_id,
    compute_memsafe_fingerprint,
    memsafe_identity,
)

# Version of the ``<name>-memory-safety.json`` document.
FORMAT_VERSION = "1"

RULE_ID_RE = re.compile(r"^BLINT-MS-([A-Z][A-Z0-9]*)-([0-9]{3})$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Names the disassembler gives a function it found but could not name. Such a
# name encodes the address, so it is not an identity that survives a rebuild.
_SYNTHETIC_NAME_RE = re.compile(r"^sub_[0-9a-f]+$")


class InvalidRecordError(ValueError):
    """A record was built with a value the model does not allow."""


class Confidence(str, Enum):
    """How sure a finding is. ``--min-confidence`` filters on this order."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"low": 0, "medium": 1, "high": 2}[self.value]


class Severity(str, Enum):
    """The severity vocabulary the rules in ``rules.yml`` already use."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TraceRole(str, Enum):
    """What one step of a trace contributes to the finding.

    ``buffer-origin`` is where the object a pointer addresses comes from,
    ``extent`` where its size comes from, ``length`` where the count or size
    in play comes from, ``sink`` the store, copy or call that goes wrong.
    ``alloc``, ``free`` and ``use`` are the heap events, ``check`` a branch
    that tests a value, ``call`` and ``return`` the transitions between
    functions in an interprocedural trace.

    ``source`` (the data a copy reads from), ``index`` (where an index value
    comes from), ``format`` (where a format string comes from) and ``input``
    (a value taken from a known input source such as ``read`` or a parameter
    of an exported function) are needed by the copy, index, format-string and
    integer rules and are not covered by the other roles.
    """

    BUFFER_ORIGIN = "buffer-origin"
    EXTENT = "extent"
    LENGTH = "length"
    SINK = "sink"
    ALLOC = "alloc"
    FREE = "free"
    USE = "use"
    CHECK = "check"
    CALL = "call"
    RETURN = "return"
    SOURCE = "source"
    INDEX = "index"
    FORMAT = "format"
    INPUT = "input"
    # The call that crosses from Rust, Go or Swift into C or C++, with the
    # caller, callee and address the crossing record holds. A trace that
    # reaches the defect from the memory-safe side names this step, so the
    # reader sees where the safe side hands the pointer over.
    CROSSING = "crossing"


class NotAssessedReason(str, Enum):
    """Why something was not analysed.

    ``analysis-error`` is for a rule that failed on a function: the run goes on
    and the function is listed, never silently counted as clean.
    """

    UNKNOWN_ARCHITECTURE = "unknown-architecture"
    NO_CFG = "no-cfg"
    DECODER_DISAGREEMENT = "decoder-disagreement"
    BUDGET_EXHAUSTED = "budget-exhausted"
    UNSUPPORTED_INSTRUCTION = "unsupported-instruction"
    NOT_DISASSEMBLED = "not-disassembled"
    ANALYSIS_ERROR = "analysis-error"
    CROSSES_CODE_RANGE = "crosses-code-range"
    OUTSIDE_CODE_RANGE = "outside-code-range"
    ABI_NOT_MODELLED = "abi-not-modelled"
    ENCRYPTED_TEXT = "encrypted-text"
    PLATFORM_NOT_CLAIMED = "platform-not-claimed"
    # The binary carries GPU device code (a fatbin, an offload bundle, a
    # SPIR-V module or a GPU ELF object). Device code is identified but
    # not analysed; the host code beside it is assessed as usual.
    DEVICE_CODE = "device-code"


def _hex(value: int | None) -> str | None:
    return None if value is None else f"{value:#x}"


def _parse_address(value: Any, what: str) -> int:
    """An address given as an int or as a decimal or ``0x`` string."""
    if isinstance(value, bool):
        raise InvalidRecordError(f"{what} must be an address, not a boolean")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        try:
            number = int(value, 16) if value.lower().startswith("0x") else int(value)
        except ValueError as exc:
            raise InvalidRecordError(f"{what} is not an address: {value!r}") from exc
    else:
        raise InvalidRecordError(f"{what} must be an integer or a hex string, got {value!r}")
    if number < 0:
        raise InvalidRecordError(f"{what} must not be negative: {value!r}")
    return number


def _coerce_enum(enum_type: type[Enum], value: Any, what: str) -> Any:
    if isinstance(value, enum_type):
        return value
    try:
        return enum_type(value)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_type)
        raise InvalidRecordError(f"unknown {what} {value!r}; expected one of: {allowed}") from exc


def _require_text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InvalidRecordError(f"{what} must be a non-empty string")
    return value


def _optional_text(value: Any, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise InvalidRecordError(f"{what} must be a string or null")
    return value


def validate_rule_id(rule_id: Any) -> str:
    """Return ``rule_id`` when it is ``BLINT-MS-<FAMILY>-<NNN>``, else raise."""
    if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id):
        raise InvalidRecordError(
            f"bad memory-safety rule id {rule_id!r}; expected BLINT-MS-<FAMILY>-<NNN>, "
            "for example BLINT-MS-COPY-001"
        )
    return rule_id


def rule_family(rule_id: str) -> str:
    """The family segment of a valid rule id (``COPY`` in ``BLINT-MS-COPY-001``)."""
    match = RULE_ID_RE.match(rule_id)
    if not match:
        raise InvalidRecordError(f"bad memory-safety rule id {rule_id!r}")
    return match.group(1)


def _validate_cwe(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise InvalidRecordError(f"a CWE must be a positive integer, got {value!r}")
    return value


@dataclass(frozen=True)
class SectionPlace:
    """A place in an unlinked object: a section and an offset into it.

    Nothing in an object has an address, so a record about one carries this
    place, and its ``address`` is the one blint's in-memory layout gave the
    instruction. The output shows that address only under the name
    ``synthetic_address``, which is how the ``coff_layout`` block and the
    disassembly records of the metadata refer to the same instruction.
    """

    section: str
    section_index: int
    section_offset: int

    @property
    def key(self) -> int:
        """The place as one number: the section number above 32 bits of offset."""
        return self.section_index << 32 | self.section_offset

    def __str__(self) -> str:
        """The name, the number and the offset, because names repeat."""
        return f"{self.section}[{self.section_index}]+{self.section_offset:#x}"

    def to_dict(self, address: int | None) -> dict[str, Any]:
        return {
            "section": self.section,
            "section_index": self.section_index,
            "section_offset": self.section_offset,
            "synthetic_address": _hex(address),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> SectionPlace | None:
        if not data:
            return None
        return cls(
            section=str(data["section"]),
            section_index=int(data["section_index"]),
            section_offset=int(data["section_offset"]),
        )


def _located(
    key: str, address: int | None, place: SectionPlace | None, place_key: str = "section_location"
) -> dict[str, Any]:
    """The output fields for an address: null beside the place when there is one."""
    if place is None:
        return {key: _hex(address)}
    return {key: None, place_key: place.to_dict(address)}


def _read_address(
    data: Mapping[str, Any], key: str, place_key: str = "section_location"
) -> Any:
    """The address ``_located`` wrote, wherever it put it."""
    place = data.get(place_key)
    return place["synthetic_address"] if place else data.get(key)


@dataclass(frozen=True)
class SliceRef:
    """One architecture slice of a universal Mach-O."""

    index: int
    architecture: str

    def to_dict(self) -> dict[str, Any]:
        return {"index": self.index, "architecture": self.architecture}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SliceRef:
        return cls(index=int(data["index"]), architecture=str(data["architecture"]))


@dataclass(frozen=True)
class BinaryRef:
    """The binary a finding or a coverage record is about.

    ``path`` is the path of the file as blint's runner opened it, which can
    differ from what was typed: the command line resolves its inputs to
    absolute paths. ``slice`` is ``None`` for a single-architecture file.
    """

    path: str
    sha256: str
    format: str
    architecture: str
    slice: SliceRef | None = None

    def __post_init__(self) -> None:
        _require_text(self.path, "binary path")
        if isinstance(self.sha256, str):
            # Digests from other tools are often upper case; one spelling keeps
            # the finding id the same whichever tool computed the digest.
            object.__setattr__(self, "sha256", self.sha256.strip().lower())
        if not isinstance(self.sha256, str) or not _SHA256_RE.match(self.sha256):
            raise InvalidRecordError(
                f"binary sha256 must be 64 lowercase hex digits: {self.sha256!r}"
            )
        _require_text(self.format, "binary format")
        _require_text(self.architecture, "binary architecture")

    @property
    def identity(self) -> str:
        """What a finding id hashes for this binary."""
        return memsafe_identity(self.sha256, self.slice.index if self.slice else None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "format": self.format,
            "architecture": self.architecture,
            "slice": self.slice.to_dict() if self.slice else None,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BinaryRef:
        slice_data = data.get("slice")
        return cls(
            path=data["path"],
            sha256=data["sha256"],
            format=data["format"],
            architecture=data["architecture"],
            slice=SliceRef.from_dict(slice_data) if slice_data else None,
        )


def is_identity_name(name: str | None) -> bool:
    """True for a function name that identifies the function across builds."""
    return bool(name) and not _SYNTHETIC_NAME_RE.match(str(name))


def function_identity(
    start: int, name: str | None, shape: str | None, place: SectionPlace | None = None
) -> str:
    """The identity of a function for fingerprints.

    A name from the symbol table or from debug information is an identity: it
    names the function and says nothing about what the function does. A name
    the disassembler made up from the address (``sub_1a2c``) is not one. With
    no usable name the identity is the function's shape: the digest of its
    mnemonic sequence, which does not change when the function moves but does
    change when its code changes. With neither, the identity is the start
    address, or the place in an unlinked object, which names the function in
    this build only.
    """
    if is_identity_name(name):
        return f"sym:{name}"
    if shape:
        return f"shape:{shape}"
    return f"addr:{start:#x}" if place is None else f"section:{place}"


@dataclass(frozen=True)
class FunctionRef:
    """The function a finding is in: start address, name when known, shape."""

    start: int
    name: str | None = None
    shape: str | None = None
    # Set for a COFF object only, whose addresses are synthetic.
    place: SectionPlace | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "start", _parse_address(self.start, "function start"))
        _optional_text(self.name, "function name")
        _optional_text(self.shape, "function shape")

    @property
    def identity(self) -> str:
        return function_identity(self.start, self.name, self.shape, self.place)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            **_located("start", self.start, self.place),
            "shape": self.shape,
            "identity": self.identity,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FunctionRef:
        return cls(
            start=_read_address(data, "start"),
            name=data.get("name"),
            shape=data.get("shape"),
            place=SectionPlace.from_dict(data.get("section_location")),
        )


@dataclass(frozen=True)
class SourcePosition:
    """A position in source, from debug information when the binary has it."""

    file: str
    line: int
    column: int | None = None

    def __post_init__(self) -> None:
        _require_text(self.file, "source file")
        if isinstance(self.line, bool) or not isinstance(self.line, int) or self.line < 1:
            raise InvalidRecordError(f"source line must be a positive integer: {self.line!r}")
        if self.column is not None and (
            isinstance(self.column, bool) or not isinstance(self.column, int) or self.column < 1
        ):
            raise InvalidRecordError(f"source column must be a positive integer: {self.column!r}")

    def to_dict(self) -> dict[str, Any]:
        return {"file": self.file, "line": self.line, "column": self.column}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SourcePosition:
        return cls(file=data["file"], line=data["line"], column=data.get("column"))


@dataclass(frozen=True)
class TraceStep:
    """One instruction of a trace and what it contributes.

    ``function_name`` and ``function_shape`` are filled for a step in a
    function other than the finding's own; a step in the finding's function
    takes its identity from the finding.
    """

    address: int
    function_start: int
    role: TraceRole
    instruction: str
    function_name: str | None = None
    function_shape: str | None = None
    # The two sides of a crossing step, when the step is a cross-language
    # call: the safe-language caller and the C or C++ callee.
    caller: str | None = None
    callee: str | None = None
    # Set for a COFF object only, whose addresses are synthetic.
    place: SectionPlace | None = None
    function_place: SectionPlace | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "address", _parse_address(self.address, "trace address"))
        object.__setattr__(
            self, "function_start", _parse_address(self.function_start, "trace function start")
        )
        object.__setattr__(self, "role", _coerce_enum(TraceRole, self.role, "trace role"))
        if not isinstance(self.instruction, str):
            raise InvalidRecordError("trace instruction must be a string")
        if self.address < self.function_start:
            raise InvalidRecordError(
                f"trace address {self.address:#x} lies before its function start "
                f"{self.function_start:#x}"
            )
        _optional_text(self.function_name, "trace function name")
        _optional_text(self.function_shape, "trace function shape")
        _optional_text(self.caller, "trace crossing caller")
        _optional_text(self.callee, "trace crossing callee")

    @property
    def offset(self) -> int:
        """Bytes from the start of the step's function."""
        return self.address - self.function_start

    def to_dict(self) -> dict[str, Any]:
        return {
            **_located("address", self.address, self.place),
            **_located(
                "function_start",
                self.function_start,
                self.function_place,
                "function_section_location",
            ),
            "function_name": self.function_name,
            "function_shape": self.function_shape,
            "role": self.role.value,
            "instruction": self.instruction,
            "caller": self.caller,
            "callee": self.callee,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TraceStep:
        return cls(
            address=_read_address(data, "address"),
            function_start=_read_address(data, "function_start", "function_section_location"),
            role=data["role"],
            instruction=data.get("instruction", ""),
            function_name=data.get("function_name"),
            function_shape=data.get("function_shape"),
            caller=data.get("caller"),
            callee=data.get("callee"),
            place=SectionPlace.from_dict(data.get("section_location")),
            function_place=SectionPlace.from_dict(data.get("function_section_location")),
        )


@dataclass(frozen=True)
class Finding:
    """A memory-safety defect the machine code proves.

    ``finding_id`` and ``fingerprint`` are computed from the other fields.
    """

    rule_id: str
    cwe: int
    title: str
    severity: Severity
    confidence: Confidence
    binary: BinaryRef
    function: FunctionRef
    address: int
    trace: tuple[TraceStep, ...]
    source: SourcePosition | None = None
    # Set for a COFF object only, whose addresses are synthetic.
    place: SectionPlace | None = None
    finding_id: str = field(init=False, default="")
    fingerprint: str = field(init=False, default="")

    def __post_init__(self) -> None:
        validate_rule_id(self.rule_id)
        _validate_cwe(self.cwe)
        if not isinstance(self.binary, BinaryRef):
            raise InvalidRecordError("a finding's binary must be a BinaryRef")
        if not isinstance(self.function, FunctionRef):
            raise InvalidRecordError("a finding's function must be a FunctionRef")
        if self.source is not None and not isinstance(self.source, SourcePosition):
            raise InvalidRecordError("a finding's source must be a SourcePosition or None")
        _require_text(self.title, "finding title")
        object.__setattr__(self, "severity", _coerce_enum(Severity, self.severity, "severity"))
        object.__setattr__(
            self, "confidence", _coerce_enum(Confidence, self.confidence, "confidence")
        )
        object.__setattr__(self, "address", _parse_address(self.address, "finding address"))
        trace = tuple(self.trace or ())
        if not trace:
            raise InvalidRecordError(
                f"finding {self.rule_id} at {self.address:#x} has no trace; "
                "a finding without a trace is not reported"
            )
        if not all(isinstance(step, TraceStep) for step in trace):
            raise InvalidRecordError("every trace entry must be a TraceStep")
        object.__setattr__(self, "trace", trace)
        if self.address < self.function.start:
            raise InvalidRecordError(
                f"finding address {self.address:#x} lies before its function start "
                f"{self.function.start:#x}"
            )
        if all(step.address != self.address for step in trace):
            # The instruction a finding names is part of its proof, so it is
            # one of the trace's steps; this also keeps the finding id, which
            # hashes the trace, tied to the address the finding reports.
            raise InvalidRecordError(
                f"finding address {self.address:#x} is not one of its trace's addresses"
            )
        object.__setattr__(
            self,
            "finding_id",
            compute_memsafe_finding_id(
                self.rule_id,
                self.binary.identity,
                # The place in the file, not the layout, identifies an
                # instruction of an unlinked object.
                [(s.place.key if s.place else s.address, s.role.value) for s in trace],
                address=self.place.key if self.place else self.address,
                cwe=self.cwe,
            ),
        )
        object.__setattr__(
            self,
            "fingerprint",
            compute_memsafe_fingerprint(
                self.rule_id,
                self.function.identity,
                [(self.step_function_identity(s), s.offset, s.role.value) for s in trace],
            ),
        )

    def step_function_identity(self, step: TraceStep) -> str:
        """The identity of the function a trace step is in.

        A step in the finding's own function always takes the finding's
        function identity, so the two can never disagree.
        """
        if step.function_start == self.function.start:
            return self.function.identity
        return function_identity(
            step.function_start, step.function_name, step.function_shape, step.function_place
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "cwe": self.cwe,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "finding_id": self.finding_id,
            "fingerprint": self.fingerprint,
            "binary": self.binary.to_dict(),
            "function": self.function.to_dict(),
            **_located("address", self.address, self.place),
            "source": self.source.to_dict() if self.source else None,
            "trace": [step.to_dict() for step in self.trace],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Finding:
        """Rebuild a finding. The stored ids are recomputed, not read."""
        source = data.get("source")
        return cls(
            rule_id=data["rule_id"],
            cwe=data["cwe"],
            title=data["title"],
            severity=data["severity"],
            confidence=data["confidence"],
            binary=BinaryRef.from_dict(data["binary"]),
            function=FunctionRef.from_dict(data["function"]),
            address=_read_address(data, "address"),
            trace=tuple(TraceStep.from_dict(step) for step in data.get("trace") or ()),
            source=SourcePosition.from_dict(source) if source else None,
            place=SectionPlace.from_dict(data.get("section_location")),
        )


@dataclass(frozen=True)
class NotAssessed:
    """Something the analysis did not look at, and why.

    ``scope`` is ``"function"`` for one function (``address`` is its start, or
    ``None`` for one of an unlinked object that got no address),
    ``"binary"`` for a binary or slice that was not analysed as a whole, or
    ``"rule"`` for a selected rule that ran on none of the binary's
    functions (``name`` is its rule id), such as a default-on rule on a
    platform with no measured precision.
    """

    scope: str
    reason: NotAssessedReason
    address: int | None = None
    name: str | None = None
    detail: str | None = None
    # Set for a COFF object only, whose addresses are synthetic.
    place: SectionPlace | None = None

    def __post_init__(self) -> None:
        if self.scope not in ("function", "binary", "rule"):
            raise InvalidRecordError(
                f"not-assessed scope must be function, binary or rule: {self.scope!r}"
            )
        object.__setattr__(
            self, "reason", _coerce_enum(NotAssessedReason, self.reason, "not-assessed reason")
        )
        if self.scope == "function":
            if self.address is None and self.place is None:
                raise InvalidRecordError(
                    "a function that was not assessed needs its start address"
                )
            if self.address is not None:
                object.__setattr__(
                    self, "address", _parse_address(self.address, "function start")
                )
        elif self.address is not None:
            raise InvalidRecordError(f"a {self.scope}-level entry has no address")
        if self.scope == "rule":
            validate_rule_id(self.name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "reason": self.reason.value,
            **_located("address", self.address, self.place),
            "name": self.name,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NotAssessed:
        return cls(
            scope=data["scope"],
            reason=data["reason"],
            address=_read_address(data, "address"),
            name=data.get("name"),
            detail=data.get("detail"),
            place=SectionPlace.from_dict(data.get("section_location")),
        )


@dataclass(frozen=True)
class SuppressedFinding:
    """A finding the safe-language gate held back, with its reason.

    The engine ran and converged, and what it found is recorded here: a
    quiet result must be tellable from a gated one by reading the report,
    not by counting findings alone. ``language`` names the language whose
    gate held the finding back, ``reason`` what the gate read.
    """

    rule_id: str
    cwe: int
    address: int
    function_name: str
    language: str
    reason: str
    # Set for a COFF object only, whose addresses are synthetic.
    place: SectionPlace | None = None

    def __post_init__(self) -> None:
        validate_rule_id(self.rule_id)
        _validate_cwe(self.cwe)
        object.__setattr__(self, "address", _parse_address(self.address, "finding address"))
        _require_text(self.function_name, "suppressed finding function")
        _require_text(self.language, "suppressed finding language")
        _require_text(self.reason, "suppressed finding reason")

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "cwe": self.cwe,
            **_located("address", self.address, self.place),
            "function": self.function_name,
            "language": self.language,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SuppressedFinding:
        return cls(
            rule_id=data["rule_id"],
            cwe=int(data["cwe"]),
            address=_read_address(data, "address"),
            function_name=data["function"],
            language=data["language"],
            reason=data["reason"],
            place=SectionPlace.from_dict(data.get("section_location")),
        )


@dataclass(frozen=True)
class BudgetUse:
    """The limits an analysis ran under and what it spent.

    A limit of 0 means the limit is off. ``binary_instructions_used`` is what
    this record's binary or slice spent; the slices of a universal binary
    share one per-binary limit, so their records add up to the file's total.
    """

    max_function_instructions: int
    max_binary_instructions: int
    binary_instructions_used: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_function_instructions": self.max_function_instructions,
            "max_binary_instructions": self.max_binary_instructions,
            "binary_instructions_used": self.binary_instructions_used,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BudgetUse:
        return cls(
            max_function_instructions=int(data["max_function_instructions"]),
            max_binary_instructions=int(data["max_binary_instructions"]),
            binary_instructions_used=int(data.get("binary_instructions_used", 0)),
        )


@dataclass(frozen=True)
class CoverageRecord:
    """What the analysis covered in one binary (or one slice).

    ``functions_known`` counts the functions blint found in the binary.
    ``functions_analysed`` counts those the rules ran over to the end; with no
    rule enabled that is every function that was disassembled and within
    budget, which is why ``rules_run`` is part of the record. A function that
    was not analysed is in ``not_assessed`` with its start address and a
    reason. When the whole binary could not be analysed (an architecture with
    no model, a file that was not disassembled) one binary-level entry takes
    the place of the per-function entries and ``functions_analysed`` is 0.
    """

    binary: BinaryRef
    functions_known: int
    functions_analysed: int
    not_assessed: tuple[NotAssessed, ...] = ()
    rules_run: tuple[str, ...] = ()
    budget: BudgetUse | None = None
    # The per-binary mitigation coverage ratios the engine pass
    # recovered (canary, FORTIFY, landing pads, return protection, CFG
    # and stack clash), None when no engine pass ran over the binary.
    mitigation_coverage: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "not_assessed", tuple(self.not_assessed))
        object.__setattr__(self, "rules_run", tuple(self.rules_run))
        if not isinstance(self.binary, BinaryRef):
            raise InvalidRecordError("a coverage record's binary must be a BinaryRef")
        for count in (self.functions_known, self.functions_analysed):
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise InvalidRecordError(
                    f"function counts must be whole numbers of 0 or more: {count!r}"
                )
        if not all(isinstance(item, NotAssessed) for item in self.not_assessed):
            raise InvalidRecordError("every not-assessed entry must be a NotAssessed")
        starts = [
            item.address if item.place is None else item.place
            for item in self.not_assessed
            if item.scope == "function"
        ]
        if len(starts) != len(set(starts)):
            raise InvalidRecordError("a function is listed as not assessed more than once")
        function_entries = len(starts)
        # The ``device-code`` entry is a note beside the analysis, not a
        # whole-binary verdict: the host functions were assessed and the
        # device code was identified and left alone. Every other
        # binary-scope entry stands for the whole binary, so the
        # per-reason counts never add a binary to its functions.
        device_notes = sum(
            1
            for item in self.not_assessed
            if item.scope == "binary" and item.reason is NotAssessedReason.DEVICE_CODE
        )
        whole_binary_entries = sum(
            1
            for item in self.not_assessed
            if item.scope == "binary" and item.reason is not NotAssessedReason.DEVICE_CODE
        )
        if whole_binary_entries:
            if whole_binary_entries > 1 or function_entries:
                raise InvalidRecordError(
                    "a binary that was not assessed as a whole has one entry and no "
                    "function entries"
                )
            if self.functions_analysed:
                raise InvalidRecordError(
                    "a binary that was not assessed as a whole has no analysed functions"
                )
        elif self.functions_analysed + function_entries != self.functions_known:
            raise InvalidRecordError(
                f"{self.functions_analysed} analysed and {function_entries} not assessed "
                f"do not add up to {self.functions_known} known functions"
            )
        elif device_notes > 1:
            raise InvalidRecordError("the device-code note appears more than once")

    @property
    def not_assessed_counts(self) -> dict[str, int]:
        """Entries per reason; every reason is present, with 0 when unused.

        A record holds either function entries or the one binary-level entry,
        never both, so the counts are of one kind: functions, or 1 for the
        binary. Rule-level entries are listed in ``not_assessed`` and are
        not counted here, so the counts stay a count of functions.
        """
        counts = {reason.value: 0 for reason in NotAssessedReason}
        for item in self.not_assessed:
            if item.scope != "rule":
                counts[item.reason.value] += 1
        return counts

    @property
    def complete(self) -> bool:
        """True when nothing was left unanalysed in this binary."""
        return not self.not_assessed

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary": self.binary.to_dict(),
            "complete": self.complete,
            "functions_known": self.functions_known,
            "functions_analysed": self.functions_analysed,
            "not_assessed_counts": self.not_assessed_counts,
            "not_assessed": [item.to_dict() for item in self.not_assessed],
            "rules_run": list(self.rules_run),
            "budget": self.budget.to_dict() if self.budget else None,
            "mitigation_coverage": self.mitigation_coverage,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CoverageRecord:
        budget = data.get("budget")
        return cls(
            binary=BinaryRef.from_dict(data["binary"]),
            functions_known=int(data["functions_known"]),
            functions_analysed=int(data["functions_analysed"]),
            not_assessed=tuple(NotAssessed.from_dict(i) for i in data.get("not_assessed") or ()),
            rules_run=tuple(data.get("rules_run") or ()),
            budget=BudgetUse.from_dict(budget) if budget else None,
            mitigation_coverage=data.get("mitigation_coverage"),
        )


@dataclass(frozen=True)
class RuleMetadata:
    """A rule's identity and its default enablement.

    ``cwe`` lists the weaknesses the rule can report, the most specific first;
    a finding names the one that applies. A rule that is not on by default says
    why in ``precision_note``.
    """

    rule_id: str
    cwe: tuple[int, ...]
    family: str
    title: str
    default_enabled: bool
    precision_note: str = ""

    def __post_init__(self) -> None:
        validate_rule_id(self.rule_id)
        cwes = tuple(self.cwe)
        if not cwes:
            raise InvalidRecordError(f"rule {self.rule_id} names no CWE")
        for item in cwes:
            _validate_cwe(item)
        object.__setattr__(self, "cwe", cwes)
        if self.family != rule_family(self.rule_id):
            raise InvalidRecordError(
                f"rule {self.rule_id} is in family {rule_family(self.rule_id)}, not {self.family!r}"
            )
        _require_text(self.title, "rule title")
        if not self.default_enabled and not self.precision_note.strip():
            raise InvalidRecordError(
                f"rule {self.rule_id} is off by default and must say why in its precision note"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "cwe": list(self.cwe),
            "family": self.family,
            "title": self.title,
            "default_enabled": self.default_enabled,
            "precision_note": self.precision_note,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RuleMetadata:
        return cls(
            rule_id=data["id"],
            cwe=tuple(data["cwe"]),
            family=data["family"],
            title=data["title"],
            default_enabled=bool(data["default_enabled"]),
            precision_note=data.get("precision_note", ""),
        )


@dataclass(frozen=True)
class MemorySafetyReport:
    """The memory-safety result for one binary, or for the members of an archive.

    ``rules`` are the rules that ran. ``findings_below_min_confidence`` counts
    findings the rules produced that ``min_confidence`` filtered out, so a
    quiet result can be told from a filtered one.
    """

    findings: tuple[Finding, ...] = ()
    coverage: tuple[CoverageRecord, ...] = ()
    rules: tuple[RuleMetadata, ...] = ()
    min_confidence: Confidence = Confidence.MEDIUM
    findings_below_min_confidence: int = 0
    suppressed: tuple[SuppressedFinding, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "coverage", tuple(self.coverage))
        object.__setattr__(self, "rules", tuple(self.rules))
        object.__setattr__(self, "suppressed", tuple(self.suppressed or ()))
        object.__setattr__(
            self, "min_confidence", _coerce_enum(Confidence, self.min_confidence, "confidence")
        )

    def merged(self, other: MemorySafetyReport) -> MemorySafetyReport:
        """Combine two reports, as for the members of an archive."""
        known = {rule.rule_id for rule in self.rules}
        return MemorySafetyReport(
            findings=(*self.findings, *other.findings),
            coverage=(*self.coverage, *other.coverage),
            rules=(*self.rules, *(r for r in other.rules if r.rule_id not in known)),
            min_confidence=self.min_confidence,
            findings_below_min_confidence=self.findings_below_min_confidence
            + other.findings_below_min_confidence,
            suppressed=(*self.suppressed, *other.suppressed),
        )


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Order findings by binary, address, then rule, which is how they are written."""
    return sorted(
        findings,
        key=lambda f: (
            f.binary.path,
            f.binary.slice.index if f.binary.slice else -1,
            f.address,
            f.rule_id,
            f.finding_id,
        ),
    )
