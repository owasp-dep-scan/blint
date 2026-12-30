"""SARIF 2.1.0 output for blint's checks, reviews and memory-safety findings.

One run per blint scan, with one SARIF ``run`` that holds:

- ``tool.driver`` with the rules that appear in the results: the ``CHECK_*``
  and wasm checks, the capability reviews, and the memory-safety rules that
  ran. A memory-safety rule carries its CWEs as ``relationships`` into the
  ``CWE`` taxonomy, ``defaultConfiguration.enabled`` for its default
  enablement, and its precision note in ``properties``.
- ``artifacts``: every analysed binary, with its sha-256.
- ``results``: a check or review is a result located on its binary; a
  review has kind ``review`` and level ``none``. A memory-safety finding is
  located by an ``address`` object (the instruction, with the function as its
  parent address). When it has a source position, the source line with its
  ``region`` is the primary location and the instruction is the first related
  location, because one physical location names one artifact. Its trace is a
  ``codeFlows`` thread flow in order, and its fingerprint is under
  ``partialFingerprints`` (``blintFingerprint/v1``). A check or review carries
  the rebuild-stable pairing key (``blintPairingKey/v1``) as its fingerprint;
  its ``finding_id`` or ``review_id``, which changes with every rebuild, is a
  property.
- ``run.properties.memorySafetyCoverage``: the coverage record of each binary,
  and in ``invocations[].toolExecutionNotifications`` one notification for
  every binary that was not assessed, so a binary with no findings can be told
  from one blint could not look at. An input that failed or was skipped is a
  notification too, and a failure makes the invocation unsuccessful.

Artifact URIs are built from the path blint was given on any host: forward
and back slashes, drive letters, UNC paths and verbatim (``\\\\?\\``) paths
all become valid URIs. A relative binary path names ``BINROOT``, declared in
``originalUriBaseIds`` as the directory blint ran in; a relative source path
from debug information names ``%SRCROOT%``, which the consumer resolves.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

import orjson

from blint.lib.finding_ids import (
    binary_identity_digest,
    compute_finding_pairing_key,
    evidence_locator,
)
from blint.lib.memsafe.model import (
    BinaryRef,
    CoverageRecord,
    Finding,
    MemorySafetyReport,
    RuleMetadata,
    SectionPlace,
    TraceRole,
)
from blint.lib.memsafe.runner import architecture_of, binary_format
from blint.lib.utils import file_write, get_version
from blint.logger import LOG

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/owasp-dep-scan/blint"
SARIF_FILE_NAME = "blint.sarif"

FINGERPRINT_KEY = "blintFingerprint/v1"
PAIRING_KEY = "blintPairingKey/v1"

# uriBaseId of a relative binary path: the directory blint ran in, which the
# run declares in originalUriBaseIds.
BINARY_ROOT = "BINROOT"
# uriBaseId of a relative source path from debug information: the build
# directory, which blint does not know, so the run leaves it to the consumer
# (code-scanning services read it as the repository root).
SOURCE_ROOT = "%SRCROOT%"

NOT_ASSESSED_ID = "BLINT-NOT-ASSESSED"
PARTIAL_COVERAGE_ID = "BLINT-PARTIAL-COVERAGE"
UNIT_FAILED_ID = "BLINT-UNIT-FAILED"
UNIT_SKIPPED_ID = "BLINT-UNIT-SKIPPED"

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+")
_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "warning": "warning",
    "low": "note",
    "info": "note",
}
# SARIF's well-known threadFlowLocation kinds for the roles that have one.
_ROLE_KINDS = {
    TraceRole.ALLOC: ["acquire", "memory"],
    TraceRole.FREE: ["release", "memory"],
    TraceRole.CALL: ["call"],
    TraceRole.RETURN: ["return"],
    TraceRole.CHECK: ["branch"],
}


def _strip_device_prefix(text: str) -> str:
    """Drop a Windows verbatim or device prefix (``\\\\?\\``, ``\\\\.\\``).

    ``\\\\?\\UNC\\server\\share`` is the UNC path ``\\\\server\\share``.
    """
    for prefix in ("\\\\?\\", "\\\\.\\", "//?/", "//./"):
        if text.startswith(prefix):
            rest = text[len(prefix):]
            if rest[:4].upper() in ("UNC\\", "UNC/"):
                return "\\\\" + rest[4:]
            return rest
    return text


def path_to_uri(path: str) -> str:
    """A URI for a file path, whichever host wrote the path.

    A path with a drive letter, a UNC path or one that uses backslashes is
    read as a Windows path, so the result is the same on every host, and a
    verbatim prefix (``\\\\?\\``) is dropped. Absolute paths become ``file:``
    URIs; relative paths stay relative, with forward slashes. A drive-relative
    path such as ``C:lib.dll`` names a file in the current directory of that
    drive, so it is relative too.
    """
    text = _strip_device_prefix(path.strip())
    drive = _WINDOWS_DRIVE_RE.match(text)
    windows = bool(drive) or text.startswith("\\\\") or ("\\" in text and "/" not in text)
    if windows:
        text = text.replace("\\", "/")
    if windows and text.startswith("//") and not drive:
        host, _, rest = text[2:].partition("/")
        return "file://" + quote(host, safe="") + "/" + _quote_segments(rest)
    if drive:
        letter, rest = text[0], text[2:]
        if not rest.startswith("/"):
            return _quote_segments(rest)
        return f"file:///{letter.upper()}:/{_quote_segments(rest.lstrip('/'))}"
    if text.startswith("/"):
        return "file:///" + _quote_segments(text.lstrip("/"))
    # quote() encodes a colon, so a first segment such as "ab:c" cannot be read
    # as a URI scheme.
    return _quote_segments(text)


def artifact_location(path: str, base_id: str) -> dict[str, Any]:
    """An ``artifactLocation`` for a path: a relative URI names ``base_id`` as
    its ``uriBaseId``, so a consumer knows what it is relative to."""
    uri = path_to_uri(path)
    location: dict[str, Any] = {"uri": uri}
    if not uri.startswith("file:"):
        location["uriBaseId"] = base_id
    return location


def _quote_segments(path: str) -> str:
    return "/".join(quote(part, safe="") for part in path.split("/"))


def sarif_artifact(path: str, metadata: Mapping[str, Any]) -> dict[str, Any]:
    """The artifact record for one analysed unit.

    ``sha256`` is ``None`` when the file cannot be read for its digest.
    """
    try:
        sha256: str | None = binary_identity_digest(dict(metadata), path)
    except OSError:
        sha256 = None
    return {
        "path": path,
        "sha256": sha256,
        "format": binary_format(metadata),
        "architecture": architecture_of(metadata),
    }


def _level(severity: Any) -> str:
    return _LEVELS.get(str(severity or "").lower(), "warning")


def _text(value: Any) -> dict[str, str]:
    return {"text": str(value)}


class _Builder:
    """Collects artifacts, rules, addresses and results of one run."""

    def __init__(self) -> None:
        self.artifacts: list[dict[str, Any]] = []
        self._artifact_index: dict[str, int] = {}
        self.rules: list[dict[str, Any]] = []
        self._rule_index: dict[str, int] = {}
        self.addresses: list[dict[str, Any]] = []
        self._address_index: dict[tuple[int, int, int], int] = {}
        self.cwes: dict[int, None] = {}
        self.results: list[dict[str, Any]] = []
        self._pairing_seen: dict[tuple[str, str], int] = {}

    def artifact(self, path: str, sha256: str | None = None, **properties: Any) -> int:
        index = self._artifact_index.get(path)
        if index is None:
            entry: dict[str, Any] = {
                "location": artifact_location(path, BINARY_ROOT),
                "roles": ["analysisTarget"],
            }
            index = len(self.artifacts)
            entry["location"]["index"] = index
            self.artifacts.append(entry)
            self._artifact_index[path] = index
        entry = self.artifacts[index]
        if sha256 and "hashes" not in entry:
            entry["hashes"] = {"sha-256": sha256}
        props = {k: v for k, v in properties.items() if v is not None}
        if props:
            entry.setdefault("properties", {}).update(props)
        return index

    def artifact_location(self, path: str) -> dict[str, Any]:
        index = self.artifact(path)
        location = {k: v for k, v in self.artifacts[index]["location"].items() if k != "index"}
        return {**location, "index": index}

    @property
    def has_relative_artifacts(self) -> bool:
        return any("uriBaseId" in a["location"] for a in self.artifacts)

    def pairing_key(self, path: str, rule_id: str, locator: str) -> str:
        """A key for one check or review that survives a rebuild of its binary.

        It is ``compute_finding_pairing_key`` over the rule and its evidence,
        without the file digest. A repeat of one key on one binary is told
        apart by its position, as ``attach_pairing_keys`` does.
        """
        key = compute_finding_pairing_key(rule_id, locator)
        seen = self._pairing_seen.get((path, key), 0)
        self._pairing_seen[(path, key)] = seen + 1
        return compute_finding_pairing_key(rule_id, f"{locator}\x00#{seen}") if seen else key

    def rule_index_for(self, rule_id: str, make: Callable[[], dict[str, Any]]) -> int:
        """The index of a rule, adding the descriptor ``make`` returns on first use."""
        index = self._rule_index.get(rule_id)
        return index if index is not None else self.rule(make())

    def rule(self, descriptor: dict[str, Any]) -> int:
        rule_id = descriptor["id"]
        index = self._rule_index.get(rule_id)
        if index is None:
            index = len(self.rules)
            self.rules.append(descriptor)
            self._rule_index[rule_id] = index
        return index

    def parent_address(
        self,
        binary: BinaryRef,
        artifact_index: int,
        start: int,
        name: str | None,
        place: SectionPlace | None = None,
    ) -> int:
        """The index in ``run.addresses`` of the function that starts at ``start``.

        A function of an unlinked object has no address. It is an offset into
        its section, which is an entry of its own.
        """
        key = (artifact_index, binary.slice.index if binary.slice else -1, start)
        index = self._address_index.get(key)
        if index is None:
            entry: dict[str, Any] = {"absoluteAddress": start, "kind": "function"}
            if place is not None:
                entry = {
                    "kind": "function",
                    "fullyQualifiedName": str(place),
                    "offsetFromParent": place.section_offset,
                    "parentIndex": self._section_address(artifact_index, place),
                }
            if name:
                entry["name"] = name
            index = len(self.addresses)
            self.addresses.append(entry)
            self._address_index[key] = index
        return index

    def _section_address(self, artifact_index: int, place: SectionPlace) -> int:
        """The index in ``run.addresses`` of a section of an unlinked object."""
        key = (artifact_index, -1, -place.section_index)
        index = self._address_index.get(key)
        if index is None:
            index = len(self.addresses)
            self.addresses.append(
                {
                    "kind": "section",
                    "name": place.section,
                    "properties": {"sectionIndex": place.section_index},
                }
            )
            self._address_index[key] = index
        return index


def _taxon_id(cwe: int) -> str:
    return str(cwe)


def _memsafe_rule_descriptor(meta: RuleMetadata, builder: _Builder) -> dict[str, Any]:
    for cwe in meta.cwe:
        builder.cwes.setdefault(cwe)
    return {
        "id": meta.rule_id,
        "name": meta.rule_id,
        "shortDescription": _text(meta.title),
        "defaultConfiguration": {"enabled": meta.default_enabled, "level": "warning"},
        "relationships": [
            {
                "target": {
                    "id": _taxon_id(cwe),
                    "toolComponent": {"name": "CWE"},
                },
                "kinds": ["relevant"],
            }
            for cwe in meta.cwe
        ],
        "properties": {
            "family": meta.family,
            "cwe": [f"CWE-{cwe}" for cwe in meta.cwe],
            "defaultEnabled": meta.default_enabled,
            "precisionNote": meta.precision_note,
            "tags": ["security", "memory-safety", *(f"external/cwe/cwe-{c}" for c in meta.cwe)],
        },
    }


def _address(
    address: int,
    function_start: int,
    parent_index: int | None,
    place: SectionPlace | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "absoluteAddress": address,
        "kind": "instruction",
        "offsetFromParent": address - function_start,
    }
    if place is not None:
        del entry["absoluteAddress"]
        entry["fullyQualifiedName"] = str(place)
    if parent_index is not None:
        entry["parentIndex"] = parent_index
    return entry


def _spell(address: int, place: SectionPlace | None) -> str:
    """An address as text, or the section and offset in an unlinked object."""
    return f"{address:#x}" if place is None else str(place)


def _memsafe_result(finding: Finding, rule_index: int, builder: _Builder) -> dict[str, Any]:
    artifact_index = builder.artifact(
        finding.binary.path,
        finding.binary.sha256,
        format=finding.binary.format,
        architecture=finding.binary.architecture,
    )
    binary_location = builder.artifact_location(finding.binary.path)
    parent = builder.parent_address(
        finding.binary,
        artifact_index,
        finding.function.start,
        finding.function.name,
        finding.function.place,
    )
    at = _spell(finding.address, finding.place)
    function_at = _spell(finding.function.start, finding.function.place)
    where = finding.function.name or f"the function at {function_at}"
    logical = [
        {
            "name": finding.function.name or function_at,
            "kind": "function",
        }
    ]
    instruction: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": binary_location,
            "address": _address(finding.address, finding.function.start, parent, finding.place),
        },
        "logicalLocations": logical,
    }
    related: list[dict[str, Any]] = []
    if finding.source:
        # A physicalLocation names one artifact, so the source line and the
        # instruction cannot share one. The source line is the primary
        # location, the one viewers show; the instruction, with its address,
        # is the first related location.
        region: dict[str, Any] = {"startLine": finding.source.line}
        if finding.source.column:
            region["startColumn"] = finding.source.column
        locations = [
            {
                "physicalLocation": {
                    "artifactLocation": artifact_location(finding.source.file, SOURCE_ROOT),
                    "region": region,
                },
                "logicalLocations": logical,
            }
        ]
        related.append(
            {
                "id": 0,
                **instruction,
                "message": _text(f"the instruction at {at}"),
            }
        )
    else:
        locations = [instruction]
    flow_locations = []
    for step in finding.trace:
        step_parent = builder.parent_address(
            finding.binary,
            artifact_index,
            step.function_start,
            step.function_name,
            step.function_place,
        )
        entry: dict[str, Any] = {
            "location": {
                "physicalLocation": {
                    "artifactLocation": binary_location,
                    "address": _address(
                        step.address, step.function_start, step_parent, step.place
                    ),
                },
                "message": _text(
                    f"{step.role.value}: {step.caller} -> {step.callee}: {step.instruction}"
                    if step.caller and step.callee and step.instruction
                    else f"{step.role.value}: {step.instruction}"
                    if step.instruction
                    else step.role.value
                ),
            },
            "importance": "essential",
            "properties": {
                "role": step.role.value,
                "functionStart": _spell(step.function_start, step.function_place),
                "instruction": step.instruction,
                **(
                    {"caller": step.caller, "callee": step.callee}
                    if step.caller or step.callee
                    else {}
                ),
            },
        }
        if step.role in _ROLE_KINDS:
            entry["kinds"] = list(_ROLE_KINDS[step.role])
        flow_locations.append(entry)
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "kind": "fail",
        "level": _level(finding.severity.value),
        "message": _text(f"{finding.title} in {where} at {at}"),
        "locations": locations,
        "codeFlows": [{"threadFlows": [{"locations": flow_locations}]}],
        "partialFingerprints": {FINGERPRINT_KEY: finding.fingerprint},
        "properties": {
            "findingId": finding.finding_id,
            "instructionAddress": at,
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "cwe": f"CWE-{finding.cwe}",
            "functionIdentity": finding.function.identity,
            "architecture": finding.binary.architecture,
            "slice": finding.binary.slice.to_dict() if finding.binary.slice else None,
        },
    }
    if related:
        result["relatedLocations"] = related
    return result


def _check_rule_descriptor(item: Mapping[str, Any], kind: str) -> dict[str, Any]:
    # A result whose kind is not "fail" has the level "none" (SARIF 2.1.0
    # section 3.27.10), so a review's rule defaults to it as well.
    level = "none" if kind == "review" else _level(item.get("severity"))
    descriptor: dict[str, Any] = {
        "id": str(item.get("id")),
        "name": str(item.get("id")),
        "shortDescription": _text(item.get("title") or item.get("id")),
        "defaultConfiguration": {"enabled": True, "level": level},
        "properties": {"kind": kind, "tags": ["security", "blint-" + kind]},
    }
    description = item.get("description") or item.get("summary")
    if description:
        descriptor["fullDescription"] = _text(description)
    return descriptor


def _unit_result(
    item: Mapping[str, Any], kind: str, rule_index: int, builder: _Builder
) -> dict[str, Any]:
    path = str(item.get("filename") or item.get("exe_name") or "")
    rule_id = str(item.get("id"))
    review = kind == "review"
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "kind": "review" if review else "fail",
        "level": "none" if review else _level(item.get("severity")),
        "message": _text(item.get("summary") or item.get("title") or item.get("id")),
    }
    if path:
        result["locations"] = [
            {"physicalLocation": {"artifactLocation": builder.artifact_location(path)}}
        ]
    # The ids hash the binary's bytes and change on every rebuild, so they are
    # properties. The fingerprint a service tracks alerts by is the pairing
    # key: the rule and its evidence. A review's evidence grows with rule and
    # option changes, so a review pairs on its rule alone.
    locator = "review" if review else evidence_locator(dict(item))
    result["partialFingerprints"] = {PAIRING_KEY: builder.pairing_key(path, rule_id, locator)}
    properties: dict[str, Any] = {}
    if item.get("severity"):
        properties["severity"] = item["severity"]
    ident = item.get("review_id" if review else "finding_id")
    if ident:
        properties["reviewId" if review else "findingId"] = str(ident)
    if item.get("evidence"):
        properties["evidence"] = item["evidence"]
    if properties:
        result["properties"] = properties
    return result


def _coverage_notifications(record: CoverageRecord, builder: _Builder) -> list[dict[str, Any]]:
    location = {
        "physicalLocation": {"artifactLocation": builder.artifact_location(record.binary.path)}
    }
    notifications = []
    for entry in record.not_assessed:
        if entry.scope == "rule":
            notifications.append(
                {
                    "descriptor": {"id": NOT_ASSESSED_ID},
                    "level": "note",
                    "message": _text(
                        f"Memory-safety rule {entry.name} did not run on {record.binary.path} "
                        f"({record.binary.architecture}): {entry.reason.value}"
                        + (f", {entry.detail}" if entry.detail else "")
                    ),
                    "locations": [location],
                    "properties": {
                        "reason": entry.reason.value,
                        "ruleId": entry.name,
                        "architecture": record.binary.architecture,
                    },
                }
            )
            continue
        if entry.scope != "binary":
            continue
        slice_text = f" (slice {record.binary.slice.index})" if record.binary.slice else ""
        notifications.append(
            {
                "descriptor": {"id": NOT_ASSESSED_ID},
                "level": "warning",
                "message": _text(
                    f"Memory-safety analysis did not assess {record.binary.path}{slice_text} "
                    f"({record.binary.architecture}): {entry.reason.value}"
                    + (f", {entry.detail}" if entry.detail else "")
                ),
                "locations": [location],
                "properties": {
                    "reason": entry.reason.value,
                    "architecture": record.binary.architecture,
                    "slice": record.binary.slice.to_dict() if record.binary.slice else None,
                },
            }
        )
    function_entries = [e for e in record.not_assessed if e.scope == "function"]
    if function_entries:
        counts = {k: v for k, v in record.not_assessed_counts.items() if v}
        notifications.append(
            {
                "descriptor": {"id": PARTIAL_COVERAGE_ID},
                "level": "note",
                "message": _text(
                    f"{len(function_entries)} of {record.functions_known} functions in "
                    f"{record.binary.path} were not assessed: "
                    + ", ".join(f"{n} {reason}" for reason, n in counts.items())
                ),
                "locations": [location],
                "properties": {"counts": counts},
            }
        )
    return notifications


def _unit_notifications(
    analysis_coverage: Mapping[str, Any] | None, builder: _Builder
) -> tuple[list[dict[str, Any]], bool]:
    """Notifications for units that failed or were skipped, and whether the run
    succeeded. A scan that could not analyse an input must not read as clean."""
    notifications: list[dict[str, Any]] = []
    if not analysis_coverage:
        return notifications, True
    for record, level, descriptor in (
        *((r, "error", UNIT_FAILED_ID) for r in analysis_coverage.get("failures") or ()),
        *((r, "note", UNIT_SKIPPED_ID) for r in analysis_coverage.get("skipped") or ()),
    ):
        path = str(record.get("file_path") or "")
        what = (
            f"{record.get('exception_type')}: {record.get('message')}"
            if descriptor == UNIT_FAILED_ID
            else str(record.get("reason"))
        )
        notification: dict[str, Any] = {
            "descriptor": {"id": descriptor},
            "level": level,
            "message": _text(f"{path} was not analysed ({record.get('unit_role')}): {what}"),
            "properties": {k: v for k, v in record.items() if k != "file_path"},
        }
        if path:
            notification["locations"] = [
                {"physicalLocation": {"artifactLocation": builder.artifact_location(path)}}
            ]
        notifications.append(notification)
    return notifications, not (analysis_coverage.get("failures") or ())


def build_sarif(
    artifacts: Iterable[Mapping[str, Any]],
    findings: Iterable[Mapping[str, Any]] = (),
    reviews: Iterable[Mapping[str, Any]] = (),
    memory_safety: Sequence[MemorySafetyReport] = (),
    analysis_coverage: Mapping[str, Any] | None = None,
    base_dir: str | None = None,
) -> dict[str, Any]:
    """Build the SARIF log for one scan.

    ``artifacts`` are the records from ``sarif_artifact``; ``findings`` and
    ``reviews`` are blint's check and review dicts; ``memory_safety`` holds
    one report per analysed binary; ``analysis_coverage`` is the run-level
    block, whose failed and skipped units become notifications (a failure makes
    the invocation unsuccessful). ``base_dir`` is what relative binary paths
    are relative to, the current directory unless given.
    """
    builder = _Builder()
    for artifact in artifacts:
        builder.artifact(
            str(artifact["path"]),
            artifact.get("sha256"),
            format=artifact.get("format"),
            architecture=artifact.get("architecture"),
        )
    notifications: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    memsafe_rules: dict[str, RuleMetadata] = {}
    for report in memory_safety:
        for meta in report.rules:
            memsafe_rules.setdefault(meta.rule_id, meta)
    for rule_id in sorted(memsafe_rules):
        builder.rule(_memsafe_rule_descriptor(memsafe_rules[rule_id], builder))
    for report in memory_safety:
        for finding in report.findings:
            index = builder.rule_index_for(
                finding.rule_id,
                lambda finding=finding: _memsafe_rule_descriptor_for(finding, builder),
            )
            builder.results.append(_memsafe_result(finding, index, builder))
        for record in report.coverage:
            builder.artifact(
                record.binary.path,
                record.binary.sha256,
                format=record.binary.format,
                architecture=record.binary.architecture,
            )
            coverage.append(record.to_dict())
            notifications.extend(_coverage_notifications(record, builder))
    for item in findings:
        index = builder.rule_index_for(
            str(item.get("id")), lambda item=item: _check_rule_descriptor(item, "check")
        )
        builder.results.append(_unit_result(item, "check", index, builder))
    for item in reviews:
        index = builder.rule_index_for(
            str(item.get("id")), lambda item=item: _check_rule_descriptor(item, "review")
        )
        builder.results.append(_unit_result(item, "review", index, builder))

    unit_notes, succeeded = _unit_notifications(analysis_coverage, builder)
    notifications.extend(unit_notes)
    version = get_version()
    driver: dict[str, Any] = {
        "name": "blint",
        "organization": "OWASP",
        "version": version,
        "informationUri": INFORMATION_URI,
        "rules": builder.rules,
    }
    if _SEMVER_RE.match(version):
        driver["semanticVersion"] = version
    driver["notifications"] = [
        {
            "id": NOT_ASSESSED_ID,
            "name": "NotAssessed",
            "shortDescription": _text("A binary the memory-safety analysis could not assess"),
        },
        {
            "id": PARTIAL_COVERAGE_ID,
            "name": "PartialCoverage",
            "shortDescription": _text("Functions of a binary that were not assessed"),
        },
        {
            "id": UNIT_FAILED_ID,
            "name": "UnitFailed",
            "shortDescription": _text("An input blint tried to analyse and could not"),
        },
        {
            "id": UNIT_SKIPPED_ID,
            "name": "UnitSkipped",
            "shortDescription": _text("An input blint recognised and did not analyse"),
        },
    ]
    run: dict[str, Any] = {
        "tool": {"driver": driver},
        "columnKind": "utf16CodeUnits",
        "artifacts": builder.artifacts,
        "invocations": [
            {"executionSuccessful": succeeded, "toolExecutionNotifications": notifications}
        ],
        "results": builder.results,
    }
    if builder.cwes:
        driver["supportedTaxonomies"] = [{"name": "CWE", "index": 0}]
        run["taxonomies"] = [
            {
                "name": "CWE",
                "organization": "MITRE",
                "shortDescription": _text("Common Weakness Enumeration"),
                "informationUri": "https://cwe.mitre.org/",
                "isComprehensive": False,
                "taxa": [
                    {
                        "id": _taxon_id(cwe),
                        "name": f"CWE-{cwe}",
                        "helpUri": f"https://cwe.mitre.org/data/definitions/{cwe}.html",
                    }
                    for cwe in sorted(builder.cwes)
                ],
            }
        ]
        for rule in builder.rules:
            for relationship in rule.get("relationships", ()):
                relationship["target"]["toolComponent"]["index"] = 0
    if builder.addresses:
        run["addresses"] = builder.addresses
    if builder.has_relative_artifacts:
        root = path_to_uri(os.path.abspath(base_dir or os.getcwd()))
        run["originalUriBaseIds"] = {BINARY_ROOT: {"uri": root.rstrip("/") + "/"}}
    if memory_safety:
        run["properties"] = {
            "memorySafety": {
                "minConfidence": memory_safety[0].min_confidence.value,
                "findingsBelowMinConfidence": sum(
                    r.findings_below_min_confidence for r in memory_safety
                ),
                "rulesRun": sorted(memsafe_rules),
            },
            "memorySafetyCoverage": coverage,
        }
    return {"$schema": SARIF_SCHEMA_URI, "version": SARIF_VERSION, "runs": [run]}


def _memsafe_rule_descriptor_for(finding: Finding, builder: _Builder) -> dict[str, Any]:
    """A minimal descriptor (id, title, CWE) for a finding whose rule is not in
    its report, as for a hand-made finding."""
    builder.cwes.setdefault(finding.cwe)
    return {
        "id": finding.rule_id,
        "name": finding.rule_id,
        "shortDescription": _text(finding.title),
        "relationships": [
            {
                "target": {"id": _taxon_id(finding.cwe), "toolComponent": {"name": "CWE"}},
                "kinds": ["relevant"],
            }
        ],
    }


def write_sarif(
    reports_dir: str,
    artifacts: Iterable[Mapping[str, Any]],
    findings: Iterable[Mapping[str, Any]] = (),
    reviews: Iterable[Mapping[str, Any]] = (),
    memory_safety: Sequence[MemorySafetyReport] = (),
    analysis_coverage: Mapping[str, Any] | None = None,
) -> str:
    """Write ``blint.sarif`` into ``reports_dir`` and return its path."""
    document = build_sarif(artifacts, findings, reviews, memory_safety, analysis_coverage)
    os.makedirs(reports_dir, exist_ok=True)
    out = str(Path(reports_dir) / SARIF_FILE_NAME)
    file_write(
        out,
        orjson.dumps(document, option=orjson.OPT_INDENT_2).decode("utf-8"),
        success_msg="",
        log=LOG,
    )
    return out
