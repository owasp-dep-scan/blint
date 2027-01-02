"""Crates a Rust program names in the source paths rustc left in it.

A panic location holds the path of the source file as the compiler saw it,
and the sources of a published crate lie in a directory named after the crate
and its version. Only code that is part of the program and can panic leaves
such a path, and ``--remap-path-prefix`` or ``-Zlocation-detail=none`` can
remove it, so the crates found here are never the whole list.
"""

# SPDX-FileCopyrightText: AppThreat <cloud@appthreat.com>
# SPDX-License-Identifier: MIT

import re
from collections.abc import Iterable, Iterator
from enum import Enum
from typing import NamedTuple

# The directory of one crate: the name as crates.io accepts it, a dash, and a
# semantic version. A name has no dot, so the version starts at the first dash
# that three numbers follow. Every repetition has an upper bound, because the
# bytes come from a program nobody vouches for.
_NUMBER = r"(?:0|[1-9][0-9]{0,18})"
_IDENTIFIERS = r"[0-9A-Za-z-]{1,64}(?:\.[0-9A-Za-z-]{1,64}){0,8}"
_CRATE = (
    r"(?P<crate>[A-Za-z_][0-9A-Za-z_-]{0,63}?)"
    rf"-(?P<version>{_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-{_IDENTIFIERS})?(?:\+{_IDENTIFIERS})?)"
)
CRATE_NAME_AND_VERSION_RE = re.compile(_CRATE, re.ASCII)
_CRATE_DIR = _CRATE.encode() + rb"[/\\]"
_DIRECTORY = rb"[^/\\\x00-\x1f]{1,128}[/\\]"
# Other ecosystems keep versioned directories below vendor/ as well, so there
# the path has to lead to a Rust source file.
_TO_RUST_SOURCE = rb"(?=[0-9A-Za-z_./\\+-]{1,200}?\.rs)"

# The crates Cargo downloaded for the program: the layout of Cargo itself
# (registry/src/<index>/), the one of the Rust project's own builds
# (registry/<hash>/), and the one of Debian and Fedora (cargo/registry/ or
# cargo_registry/ with the crates directly below).
CARGO_REGISTRY_RE = re.compile(
    rb"cargo[/\\_]registry[/\\](?:src[/\\](?P<index>"
    + _DIRECTORY
    + rb")|(?P<project_build>[0-9a-f]{16}[/\\])|(?P<other>"
    + _DIRECTORY
    + rb"))?"
    + _CRATE_DIR
)
# The directories Cargo gives the two indexes of crates.io: the sparse one, and
# the git one, which is on GitHub like the indexes of other registries. Its
# hash is the one of every 64-bit build machine.
_CRATES_IO_INDEX_RE = re.compile(
    rb"(?:index\.crates\.io-[0-9a-f]{16}|github\.com-1ecc6299db9ec823)[/\\]"
)
# The name Cargo gives the directory of crates.io, which is still there when
# only the part of the path before it was remapped.
CRATES_IO_INDEX_RE = re.compile(rb"index\.crates\.io-[0-9a-f]{16}[/\\]" + _CRATE_DIR)
# `cargo vendor --versioned-dirs`, and the directories nixpkgs makes.
VENDOR_RE = re.compile(rb"vendor(?:-dir)?[/\\]" + _CRATE_DIR + _TO_RUST_SOURCE)
SOURCE_REGISTRY_RE = re.compile(rb"source-registry-[0-9]{1,4}[/\\]" + _CRATE_DIR + _TO_RUST_SOURCE)
# The crates of the standard library, in the toolchains that name them so.
STANDARD_LIBRARY_RE = re.compile(rb"/rust/deps[/\\]" + _CRATE_DIR)

# The published crates that the standard library uses on one platform or
# another (library/Cargo.lock in rust-lang/rust). Newer toolchains leave them
# in the program with the same path as the crates of the Rust project's own
# tools, so there only the name can tell them.
STANDARD_LIBRARY_CRATES = frozenset(
    {
        "addr2line",
        "adler2",
        "cfg-if",
        "dlmalloc",
        "fortanix-sgx-abi",
        "foldhash",
        "getopts",
        "gimli",
        "hashbrown",
        "hermit-abi",
        "libc",
        "memchr",
        "miniz_oxide",
        "moto-rt",
        "object",
        "r-efi",
        "r-efi-alloc",
        "rustc-demangle",
        "rustc-literal-escaper",
        "unwinding",
        "vex-sdk",
        "wasi",
        "wasip1",
        "wasip2",
        "wasip3",
        "windows-link",
        "windows-sys",
        "windows-targets",
        "wit-bindgen",
    }
)

# Each pattern with the text it starts with. Looking for that text first costs
# next to nothing, and most sections of most programs do not have it.
_PATTERNS = (
    (b"cargo", CARGO_REGISTRY_RE),
    (b"index.crates.io-", CRATES_IO_INDEX_RE),
    (b"vendor", VENDOR_RE),
    (b"source-registry-", SOURCE_REGISTRY_RE),
    (b"/rust/deps", STANDARD_LIBRARY_RE),
)


class CrateOrigin(Enum):
    """What the form of a source path says about the build that used the crate."""

    PROGRAM = "program"
    RUST_PROJECT = "rust-project"
    STANDARD_LIBRARY = "standard-library"


class CratePath(NamedTuple):
    """A crate, the path that names it, and the build the path belongs to.

    ``crates_io`` is false when the path names another registry. That can be a
    mirror of crates.io or a registry with crates of its own, and the path
    does not tell which.
    """

    name: str
    version: str
    path: str
    origin: CrateOrigin
    crates_io: bool


def find_crate_paths(content: bytes) -> Iterator[CratePath]:
    """Yield the crates named by the source paths in ``content``."""
    for start, pattern in _PATTERNS:
        if start not in content:
            continue
        for match in pattern.finditer(content):
            origin = CrateOrigin.PROGRAM
            crates_io = True
            if pattern is STANDARD_LIBRARY_RE:
                origin = CrateOrigin.STANDARD_LIBRARY
            elif pattern is CARGO_REGISTRY_RE:
                if match["project_build"]:
                    origin = CrateOrigin.RUST_PROJECT
                elif registry := match["index"] or match["other"]:
                    crates_io = bool(_CRATES_IO_INDEX_RE.fullmatch(registry))
            yield CratePath(
                match["crate"].decode("ascii"),
                match["version"].decode("ascii"),
                match[0][:-1].decode("utf-8", errors="replace").replace("\\", "/"),
                origin,
                crates_io,
            )


def merge_crate_paths(found: Iterable[CratePath]) -> list[CratePath]:
    """One entry for each crate and version of a program.

    A crate belongs to the standard library only when every path of it says
    so. The paths of the Rust project's own builds say it for the crates the
    standard library uses, unless the program has other crates from such a
    build as well: then it is a tool of the Rust project, like cargo or rustc,
    and nothing tells its own crates from those of the standard library.
    """
    merged: dict[tuple[str, str], CratePath] = {}
    for crate in found:
        known = merged.get((crate.name, crate.version))
        if known is None or (crate.origin == CrateOrigin.PROGRAM, crate.crates_io) > (
            known.origin == CrateOrigin.PROGRAM,
            known.crates_io,
        ):
            merged[(crate.name, crate.version)] = crate
    is_project_tool = any(
        crate.origin == CrateOrigin.RUST_PROJECT and crate.name not in STANDARD_LIBRARY_CRATES
        for crate in merged.values()
    )
    settled = CrateOrigin.PROGRAM if is_project_tool else CrateOrigin.STANDARD_LIBRARY
    return [
        crate._replace(origin=settled) if crate.origin == CrateOrigin.RUST_PROJECT else crate
        for crate in merged.values()
    ]
