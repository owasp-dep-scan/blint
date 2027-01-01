"""The crates of a Rust program, without running any tool on it.

``cargo auditable`` embeds the packages Cargo resolved for a build: JSON,
compressed with zlib, in a section named ``.dep-v0`` (a custom section of that
name in WebAssembly). The format is described by the schema in its repository
(``cargo-auditable.schema.json``). The source paths in the program name crates
as well (:mod:`blint.lib.rust_crates`), and this module puts both together.

The list comes from the program, so nothing in it is taken on trust: the size
after decompression and the number of packages are capped, positions are
checked, and the graph may have cycles or any number of root packages. What
cannot be read is named in one debug message and never hides the crates the
source paths name.
"""

# SPDX-FileCopyrightText: AppThreat <cloud@appthreat.com>
# SPDX-License-Identifier: MIT

import re
import zlib
from collections.abc import Iterable
from typing import Any, NamedTuple

import orjson

from blint.lib.rust_crates import (
    CRATE_NAME_AND_VERSION_RE,
    CrateOrigin,
    CratePath,
    find_crate_paths,
    merge_crate_paths,
)
from blint.logger import LOG

AUDIT_SECTION = ".dep-v0"

# The two ways a crate of a Rust program is known: the list cargo auditable
# embeds, and the source paths rustc leaves behind.
RUST_EVIDENCE_AUDITABLE = "cargo-auditable"
RUST_EVIDENCE_SOURCE_PATH = "source-path"

CRATES_IO = "crates.io"

# Upper bound on the decompressed package list of one section. A real list is
# a few hundred KB at most, and the authors of the format suggest 8 MiB, so
# this is generous while a crafted zlib bomb is refused (CWE-409).
MAX_AUDIT_DECOMPRESSED = 32 * 1024 * 1024
# The largest Rust workspaces resolve a few thousand packages.
MAX_AUDIT_PACKAGES = 50_000
# A linker joins the sections of its inputs, so a program can have the list of
# a library behind its own.
MAX_AUDIT_LISTS = 16

# The names the schema gives the sources, next to the ones that are written.
_SOURCE_NAMES = {"CratesIo": CRATES_IO, "Git": "git", "Local": "local", "Registry": "registry"}
_PRINTABLE = re.compile(r"[^\s\x00-\x1f\x7f]{1,128}")


class AuditList(NamedTuple):
    """One embedded list: its packages without the root, and the root."""

    packages: list[dict]
    root: dict | None


def _inflate(data: bytes, cap: int) -> tuple[bytes, bytes]:
    """zlib-inflate the stream ``data`` starts with; also return what follows it.

    Raises ``zlib.error`` for a broken or cut off stream, and for one that
    gives more than ``cap`` bytes.
    """
    decompressor = zlib.decompressobj()
    text = decompressor.decompress(data, cap)
    if decompressor.unconsumed_tail:
        raise zlib.error("decompressed size exceeds cap")
    if not decompressor.eof:
        raise zlib.error("incomplete stream")
    return text, decompressor.unused_data


def _decompress_capped(data: bytes, cap: int) -> bytes:
    """zlib-inflate ``data`` but never produce more than ``cap`` bytes."""
    return _inflate(data, cap)[0]


def read_audit_section(content: bytes) -> tuple[list[AuditList], list[str]]:
    """The package lists in one ``.dep-v0`` section, and what is wrong with it.

    Linkers fill the section up with zeros, and place the lists of several
    inputs one after the other.
    """
    lists: list[AuditList] = []
    problems: list[str] = []
    left = MAX_AUDIT_DECOMPRESSED
    while content:
        if len(lists) == MAX_AUDIT_LISTS or left < 1:
            problems.append("the section holds too many lists")
            break
        try:
            text, rest = _inflate(content, left)
            lists.append(_parse_list(orjson.loads(text), problems))
        except (zlib.error, ValueError) as e:
            problems.append(str(e))
            break
        left -= len(text)
        content = rest.lstrip(b"\0")
    return lists, problems


def _parse_list(document: Any, problems: list[str]) -> AuditList:
    """Check one package list and find out which crates the root crate names.

    The ``format`` field is not looked at. It tells how the list was made,
    and the format is compatible in both directions: a reader treats a number
    it does not know like the one before it. Unknown fields are ignored.
    """
    packages = document.get("packages") if isinstance(document, dict) else None
    if not isinstance(packages, list):
        raise ValueError("the document has no list of packages")
    if len(packages) > MAX_AUDIT_PACKAGES:
        raise ValueError(f"the list has {len(packages)} packages")
    entries = [_parse_package(package) for package in packages]
    if unusable := entries.count(None):
        problems.append(f"{unusable} of {len(entries)} packages have no usable name or version")
    roots = [
        position
        for position, package in enumerate(packages)
        if entries[position] is not None and package.get("root") is True
    ]
    root = roots[0] if len(roots) == 1 else None
    if root is None and packages:
        problems.append(f"the list has {len(roots)} root packages")
    kept = [
        position
        for position, entry in enumerate(entries)
        if entry is not None and position != root
    ]
    new_position = {old: new for new, old in enumerate(kept)}
    edges = {
        position: [
            target
            for target in dict.fromkeys(_positions(packages[position]))
            if target in new_position and target != position
        ]
        for position, entry in enumerate(entries)
        if entry is not None
    }
    behind = _reached_through_others(edges, root)
    crates = []
    for position in kept:
        entry = entries[position]
        if "dependencies" in packages[position]:
            entry["dependencies"] = [new_position[target] for target in edges[position]]
        if position in behind:
            entry["transitive"] = True
        entry["evidence"] = [RUST_EVIDENCE_AUDITABLE]
        crates.append(entry)
    return AuditList(crates, entries[root] if root is not None else None)


def _positions(package: dict) -> list[int]:
    dependencies = package.get("dependencies")
    if not isinstance(dependencies, list):
        return []
    return [target for target in dependencies if type(target) is int and target >= 0]


def _reached_through_others(edges: dict[int, list[int]], root: int | None) -> set[int]:
    """The packages that the root package only has through its dependencies.

    Without a root package there are none. A package that the root does not
    lead to is not among them either, so that it does not get lost.
    """
    if root is None:
        return set()
    direct = set(edges[root])
    seen = set(direct)
    pending = list(direct)
    while pending:
        for target in edges[pending.pop()]:
            if target not in seen:
                seen.add(target)
                pending.append(target)
    return seen - direct


def _parse_package(package: Any) -> dict | None:
    """The known fields of a package, or None without a usable identity."""
    if not isinstance(package, dict):
        return None
    name, version = package.get("name"), package.get("version")
    if not all(isinstance(text, str) and _PRINTABLE.fullmatch(text) for text in (name, version)):
        return None
    source = _source_name(package.get("source"))
    if source == CRATES_IO and not CRATE_NAME_AND_VERSION_RE.fullmatch(f"{name}-{version}"):
        # crates.io has no such crate, and the name would end up in a purl.
        return None
    entry = {"name": name, "version": version, "source": source}
    kind = package.get("kind")
    if isinstance(kind, str) and _PRINTABLE.fullmatch(kind):
        entry["kind"] = kind
    return entry


def _source_name(source: Any) -> str:
    """Where Cargo took a package from: crates.io, registry, git, local or a later name."""
    if isinstance(source, dict):
        source = source.get("Other")
    if not isinstance(source, str) or not _PRINTABLE.fullmatch(source):
        return "unknown"
    return _SOURCE_NAMES.get(source, source)


def _merge_crates(lists: list[list[dict]]) -> list[dict]:
    """One list out of the lists of several slices or linked libraries.

    The same crate is one entry with the dependencies of all. It is a
    build-time crate, a crate of the standard library, or one behind another
    crate only if each list says so.
    """
    if len(lists) == 1:
        return lists[0]
    merged: list[dict] = []
    positions: dict[tuple, int] = {}

    def key(crate: dict) -> tuple:
        return crate["name"], crate["version"], crate.get("source", CRATES_IO)

    for crates in lists:
        for crate in crates:
            known = positions.get(key(crate))
            if known is None:
                positions[key(crate)] = len(merged)
                entry = {k: v for k, v in crate.items() if k != "dependencies"}
                merged.append({**entry, "evidence": list(crate["evidence"])})
                continue
            entry = merged[known]
            for field in ("kind", "transitive", "standard_library"):
                if entry.get(field) != crate.get(field):
                    entry.pop(field, None)
            entry["evidence"] += [e for e in crate["evidence"] if e not in entry["evidence"]]
            entry["evidence"].sort()
            if "source_path" in crate:
                entry.setdefault("source_path", crate["source_path"])
    edges: dict[int, dict[int, None]] = {}
    for crates in lists:
        for crate in crates:
            if "dependencies" in crate:
                targets = edges.setdefault(positions[key(crate)], {})
                targets.update(
                    dict.fromkeys(positions[key(crates[i])] for i in crate["dependencies"])
                )
    for position, targets in edges.items():
        merged[position]["dependencies"] = list(targets)
    return merged


def crates_from_source_paths(contents: Iterable[bytes]) -> list[dict]:
    """The crates that the source paths in the parts of a program name.

    The list is never complete: a crate leaves a path only when code of it that
    can panic is part of the program.
    """
    found: dict[CratePath, None] = {}
    for content in contents:
        found.update(dict.fromkeys(find_crate_paths(content)))
    crates = []
    for crate in merge_crate_paths(found):
        entry: dict[str, Any] = {"name": crate.name, "version": crate.version}
        if crate.crates_io:
            entry["purl"] = f"pkg:cargo/{crate.name}@{crate.version}"
        else:
            entry["source"] = "registry"
        entry["evidence"] = [RUST_EVIDENCE_SOURCE_PATH]
        entry["source_path"] = crate.path
        if crate.origin == CrateOrigin.STANDARD_LIBRARY:
            entry["standard_library"] = True
        crates.append(entry)
    return crates


class RustParts(NamedTuple):
    """What the reader needs of one program or one slice of it."""

    audit_sections: list[bytes]
    contents: Iterable[bytes]


def read_rust_metadata(parts: list[RustParts], name: str = "") -> dict[str, Any]:
    """Collect the crates of a Rust program.

    Returns ``rust_dependencies``, and for a Rust program ``rust_crate_list``
    (``embedded`` when every part with crates has a list of its own, else
    ``partial``) and ``rust_package``, the package the program was built from,
    when the lists agree on one.

    The crates of the embedded list come first. The crates that only the
    source paths name follow: the list leaves out the crates of the standard
    library, and most programs have no list at all.
    """
    problems: list[str] = []
    crate_lists: list[list[dict]] = []
    roots: list[dict | None] = []
    states = set()
    for part in parts:
        audit_lists: list[AuditList] = []
        for section in part.audit_sections:
            found, wrong = read_audit_section(section)
            audit_lists += found
            problems += wrong
        roots += [audit_list.root for audit_list in audit_lists]
        crates = _merge_crates([audit_list.packages for audit_list in audit_lists] or [[]])
        listed: dict[tuple[str, str], list[dict]] = {}
        for crate in crates:
            listed.setdefault((crate["name"], crate["version"]), []).append(crate)
        for found_crate in crates_from_source_paths(part.contents):
            known = listed.get((found_crate["name"], found_crate["version"]))
            if not known:
                crates.append(found_crate)
                continue
            for crate in known:
                crate["evidence"].append(RUST_EVIDENCE_SOURCE_PATH)
                crate["source_path"] = found_crate["source_path"]
        if audit_lists or crates:
            states.add("embedded" if audit_lists else "partial")
        crate_lists.append(crates)
    if problems:
        LOG.debug(
            f"The package list that cargo auditable embedded in {name or 'the program'} "
            f"could not be read in full: {'; '.join(dict.fromkeys(problems))}."
        )
    metadata: dict[str, Any] = {"rust_dependencies": _merge_crates(crate_lists or [[]])}
    if states:
        metadata["rust_crate_list"] = "partial" if "partial" in states else "embedded"
    if roots and roots[0] and all(root == roots[0] for root in roots):
        metadata["rust_package"] = roots[0]
    return metadata
