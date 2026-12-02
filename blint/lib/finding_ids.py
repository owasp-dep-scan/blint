"""Stable content-hash IDs for findings.

A finding is identified by three inputs and nothing else:

- ``rule_id`` — the finding's ``id`` field (``CHECK_NX``, ``WASM-STR-007``...).
- ``binary identity`` — the sha256 of the analyzed file's bytes. This is the
  same digest the parser records in ``metadata["hashes"]["sha256"]`` and the
  SBOM uses for component hashes, so the ID's notion of "which binary" is
  blint's existing one, not a new scheme.
- ``evidence locator`` — a canonical serialization of the finding's
  ``evidence`` field when it carries one (the wasm-tools findings do; the
  YAML-driven checks emit at most one finding per rule per binary, so for
  them the binary itself is the locator and the input is empty). A
  memory-safety finding's locator is its CWE, the instruction it reports and
  its trace: the address and role of each step, in order
  (``compute_memsafe_finding_id``). The addresses are
  evidence, not prose, and they are what tells two findings of one rule in
  one binary apart. A universal Mach-O names its slice in the binary
  identity, because two slices can place different code at one address.

Deliberately NOT fed into the hash:

- Rendered prose (``title``, ``description``, ``summary``): fixing a typo in
  a rule's description must not make every finding look new.
- The file path and ``exe_name``: moving or renaming a binary must not
  re-track its findings.
- ``scan_id``, timestamps, the blint version and the analysis options: the
  ID describes the finding, not the run that produced it. A finding that
  only fires under ``--disassemble`` keeps the ID it would have without it.

A memory-safety finding also has a ``fingerprint``, which is deliberately not
a stable ID: it leaves the file bytes and the absolute addresses out and keeps
the rule, the identity of each function the trace passes through and each
step's offset inside its function, so the same defect in a rebuilt binary
keeps it (``compute_memsafe_fingerprint``). A tool that pairs memory-safety
findings across builds (a baseline, a code-scanning service reading SARIF)
should pair on the fingerprint; the ``finding_id`` names one finding in one
build.

Consequence of choosing whole-file bytes as the identity, stated plainly:
any byte change mints new IDs for every finding of that binary, including a
rebuild that changes nothing the finding depends on. The alternative — a
partial-content identity over "the bytes that matter" — cannot be computed
without duplicating the parser's knowledge of where loadable content lives
(the metadata carries no uniform layout list across formats), which is the
drift trap this module exists to avoid. Exact-bytes identity is the honest
primitive; pairing findings across *rebuilt* binaries is similarity
matching, which is the fuzzy-hash layer's domain, not the ID's.
"""

import hashlib
import json
from collections.abc import Iterable
from typing import Any

from blint.logger import LOG

# Bumped only when the ID scheme itself must change semantics; part of the
# hash input so two schemes can never collide.
_ID_SCHEME = "blint-finding-id-v1"

# 128 bits of the digest: collision-safe for any realistic suppression or
# diff corpus while staying a readable field.
_ID_LENGTH = 32


def binary_identity_digest(metadata: dict[str, Any], file_path: str) -> str:
    """Return the sha256 hex digest identifying the analyzed file's bytes.

    Prefers the digest the parser already recorded (so a cached parse and a
    fresh one agree by construction); streams the file only when the parser
    produced no ``hashes`` block (for example dex metadata).
    """
    sha256 = (metadata.get("hashes") or {}).get("sha256")
    if isinstance(sha256, str) and sha256:
        return sha256
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evidence_locator(finding: dict[str, Any]) -> str:
    """Canonical string for the finding's evidence, empty when it has none."""
    evidence = finding.get("evidence")
    if not evidence:
        return ""
    return json.dumps(evidence, sort_keys=True, separators=(",", ":"), default=str)


# Bumped only when the pairing scheme itself must change semantics; part of
# the hash input so a pairing key can never be mistaken for a finding_id even
# by accident.
_PAIRING_SCHEME = "blint-finding-pair-v1"


def compute_finding_pairing_key(rule_id: Any, locator: str) -> str:
    """Compute the key that pairs one finding across two *versions* of a binary.

    This is deliberately NOT ``compute_finding_id``: the stable ID folds in the
    whole-file sha256, so every rebuild mints new IDs by design (see the module
    docstring), while pairing across versions must survive rebuilds. The
    pairing key hashes only ``(rule_id, evidence locator)`` — the same inputs
    the ID uses minus the binary identity — i.e. "the same rule firing on the
    same evidence". Consumers diffing two versions of a binary pair on this
    and must never pair on ``finding_id``.
    """
    payload = "\x00".join((_PAIRING_SCHEME, str(rule_id or ""), locator))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:_ID_LENGTH]


def attach_pairing_keys(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Attach a ``pairing_key`` field to each item, in place, and index it.

    Works for findings and for reviews (both carry ``id`` and optional
    ``evidence``). Repeats of one rule with identical evidence get the same
    occurrence-counter disambiguation ``attach_finding_ids`` uses, so the keys
    within one side stay unique and the Nth repeat pairs with the Nth repeat
    on the other side. Reviews are one entry per rule id, so for them the
    locator is empty and the key reduces to the rule id.

    Returns ``{pairing_key: item}`` for the side — the index a diff pairs
    against.
    """
    index: dict[str, dict[str, Any]] = {}
    occurrences: dict[str, int] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        key = compute_finding_pairing_key(item.get("id"), evidence_locator(item))
        seen_before = occurrences.get(key, 0)
        occurrences[key] = seen_before + 1
        if seen_before:
            key = compute_finding_pairing_key(
                item.get("id"), f"{evidence_locator(item)}\x00#{seen_before}"
            )
        item["pairing_key"] = key
        index[key] = item
    return index


def compute_finding_id(rule_id: Any, identity: str, locator: str) -> str:
    """Compute the stable ID for one finding from its three inputs."""
    payload = "\x00".join((_ID_SCHEME, str(rule_id or ""), identity, locator))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:_ID_LENGTH]


def trace_locator(steps: Iterable[tuple[int, str]]) -> str:
    """Canonical locator for a memory-safety trace: ``address:role`` per step.

    Addresses are rendered as lowercase hex without padding, so the locator
    does not depend on how a caller spelled the number.
    """
    return ";".join(f"{address:#x}:{role}" for address, role in steps)


def memsafe_identity(sha256: str, slice_index: int | None = None) -> str:
    """The binary identity a memory-safety finding hashes.

    The whole-file sha256 for a single-architecture file; for one slice of a
    universal Mach-O the sha256 plus the slice index, since the slices share
    the file's digest and may hold different code at the same address.
    """
    return sha256 if slice_index is None else f"{sha256}#slice{slice_index}"


def compute_memsafe_finding_id(
    rule_id: Any,
    identity: str,
    steps: Iterable[tuple[int, str]],
    *,
    address: int,
    cwe: int,
) -> str:
    """Compute the stable ID of one memory-safety finding.

    The same hash and scheme as every other finding id. The evidence locator
    is the CWE, the address the finding reports and the trace's
    ``(address, role)`` pairs, so two findings of one rule that share a trace
    but report another instruction or another weakness keep apart. The
    ``memsafe:`` marker keeps these ids apart from ids built from an
    ``evidence`` field.
    """
    locator = f"memsafe:cwe={int(cwe)};at={int(address):#x};" + trace_locator(steps)
    return compute_finding_id(rule_id, identity, locator)


# Bumped only when the fingerprint scheme itself must change semantics; part
# of the hash input so a fingerprint can never be mistaken for another id.
_FINGERPRINT_SCHEME = "blint-finding-fingerprint-v1"


def compute_memsafe_fingerprint(
    rule_id: Any, function_identity: str, steps: Iterable[tuple[str, int, str]]
) -> str:
    """Compute the line-free fingerprint of one memory-safety finding.

    ``function_identity`` names the function the finding is in and each step
    is ``(function identity, offset from that function's start, role)``. No
    absolute address, source line, path or file digest is hashed, so a
    rebuild that moves the function keeps the fingerprint as long as the
    function's identity and the trace's offsets stay the same.
    """
    parts = [_FINGERPRINT_SCHEME, str(rule_id or ""), function_identity]
    parts.extend(f"{role}@{identity}+{offset}" for identity, offset, role in steps)
    payload = "\x00".join(parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:_ID_LENGTH]


def attach_finding_ids(
    file_path: str, metadata: dict[str, Any], findings: list[dict[str, Any]]
) -> int:
    """Attach a ``finding_id`` field to each finding, in place.

    IDs are unique within one binary: consumers key suppressions and diffs
    on them, so two findings sharing an ID would silently collapse into
    one. Rule and evidence separate them today, but nothing in the engine
    guarantees no rule will ever emit two findings with the same evidence,
    so a collision is broken here rather than trusted away — the later
    finding's ID takes an occurrence counter, and the collision is logged
    because it usually means the rule should be carrying a locator.

    Returns the number of findings that received an ID. The identity digest
    is computed once per binary, not once per finding.
    """
    if not findings:
        return 0
    identity = binary_identity_digest(metadata, file_path)
    occurrences: dict[str, int] = {}
    for finding in findings:
        rule_id = finding.get("id")
        locator = evidence_locator(finding)
        finding_id = compute_finding_id(rule_id, identity, locator)
        seen_before = occurrences.get(finding_id, 0)
        occurrences[finding_id] = seen_before + 1
        if seen_before:
            LOG.warning(
                f"Finding {rule_id} in {file_path} repeats with identical evidence; "
                "disambiguating its stable id by occurrence."
            )
            finding_id = compute_finding_id(rule_id, identity, f"{locator}\x00#{seen_before}")
        finding["finding_id"] = finding_id
    return len(findings)


def compute_review_id(rule_id: Any, identity: str, occurrence: int = 0) -> str:
    """Compute the stable ID for one review.

    Same scheme and hash as ``compute_finding_id`` with a ``"review"``
    marker, so review ids and finding ids are disjoint namespaces even for a
    rule id that fires as both. A review is one entry per rule per binary,
    so the rule id and the binary identity name it on their own. Its
    ``evidence`` (the matched symbols and functions) is deliberately left
    out: it grows when a rule gains a pattern, when ``--disassemble`` adds
    function evidence, or when ``EVIDENCE_LIMIT`` changes, and none of that
    should make a suppressed or baselined review look new.
    """
    parts = [_ID_SCHEME, "review", str(rule_id or ""), identity]
    if occurrence:
        parts.append(f"#{occurrence}")
    payload = "\x00".join(parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:_ID_LENGTH]


def attach_review_ids(
    file_path: str, metadata: dict[str, Any], reviews: list[dict[str, Any]]
) -> int:
    """Attach a ``review_id`` field to each review, in place.

    The review twin of ``attach_finding_ids``: the same identity digest (the
    binary's sha256), so suppressions and baselines keyed on review ids
    follow the same rules as those keyed on finding ids. A rule id that
    repeats within one binary's reviews is told apart by its position.
    """
    if not reviews:
        return 0
    identity = binary_identity_digest(metadata, file_path)
    occurrences: dict[str, int] = {}
    for review in reviews:
        rule_id = str(review.get("id") or "")
        seen_before = occurrences.get(rule_id, 0)
        occurrences[rule_id] = seen_before + 1
        review["review_id"] = compute_review_id(rule_id, identity, seen_before)
    return len(reviews)
