#!/usr/bin/env python3
"""Regenerate blint/data/flutter_engines.json from Flutter's published releases.

A Flutter engine binary (``libflutter.so`` and its siblings) carries two
revisions as bare 40-character strings: the engine revision, and the revision
of the Skia sources it was built from. Neither says which Flutter release the
binary belongs to. This script reads three published facts and joins them:

* the release lists Flutter publishes for Linux, macOS and Windows name every
  release and the ``flutter/flutter`` commit it was cut from;
* ``bin/internal/engine.version`` at that commit is the engine revision the
  release downloads;
* ``DEPS`` at the engine revision states ``skia_revision``. The engine lived
  in ``flutter/engine`` before it moved into ``flutter/flutter``, so the file
  is looked up in both repositories.

An engine revision can serve several releases, and all of them are listed. A
release whose commit has no ``engine.version`` is left out, and an engine whose
``DEPS`` states no Skia revision is kept without one. Both are counted.

Files are addressed by commit, so they never change once published, and
``--cache`` keeps them between runs. The release lists do change: their sha256
is written to the output. The output is deterministic for the same release
lists.

Usage, from the repository root:

    .venv/bin/python tests/scripts/generate_flutter_engines.py --cache <dir>

To reproduce a table from saved release lists, name their directory:

    .venv/bin/python tests/scripts/generate_flutter_engines.py --cache <dir> \\
        --release-lists <dir holding releases_linux.json and the other two>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DEFAULT_OUTPUT = Path("blint/data/flutter_engines.json")
RELEASES_URL = "https://storage.googleapis.com/flutter_infra_release/releases/"
RELEASE_LISTS = ("releases_linux.json", "releases_macos.json", "releases_windows.json")
RAW_URL = "https://raw.githubusercontent.com/"
ENGINE_REPOSITORIES = ("flutter/flutter", "flutter/engine")

MAX_REQUESTS = 8
ATTEMPTS = 4
TIMEOUT_SECONDS = 30

COMMIT_RE = re.compile(r"[0-9a-f]{40}")
SKIA_REVISION_RE = re.compile(r"""['"]skia_revision['"]\s*:\s*['"]([0-9a-f]{40})['"]""")


def fetch(url: str) -> bytes | None:
    """The body at ``url``, or None when the server says it does not exist."""
    request = urllib.request.Request(url, headers={"User-Agent": "data-file-generator"})
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            if attempt == ATTEMPTS - 1:
                raise
        except OSError:
            if attempt == ATTEMPTS - 1:
                raise
        time.sleep(2**attempt)
    return None


def fetch_at_commit(repository: str, commit: str, path: str, cache: Path) -> str | None:
    """One file of a repository at a commit, through the cache.

    A missing file is cached as an empty one; no file read here is empty.
    """
    cached = cache / f"{repository.replace('/', '-')}-{commit}-{Path(path).name}"
    if cached.exists():
        return cached.read_text(encoding="utf-8") or None
    body = fetch(f"{RAW_URL}{repository}/{commit}/{path}") or b""
    cached.write_bytes(body)
    return body.decode("utf-8", errors="replace") or None


def engine_revision(commit: str, cache: Path) -> str | None:
    text = fetch_at_commit("flutter/flutter", commit, "bin/internal/engine.version", cache)
    revision = (text or "").strip()
    return revision if COMMIT_RE.fullmatch(revision) else None


def skia_revision(engine: str, cache: Path) -> str | None:
    for repository in ENGINE_REPOSITORIES:
        text = fetch_at_commit(repository, engine, "DEPS", cache)
        if match := SKIA_REVISION_RE.search(text or ""):
            return match.group(1)
    return None


def release_commits(lists: list[bytes]) -> dict[str, set[str]]:
    """``{commit: release names}`` over every published release list."""
    commits: dict[str, set[str]] = {}
    for body in lists:
        for release in json.loads(body)["releases"]:
            commits.setdefault(release["hash"], set()).add(release["version"])
    return commits


def version_key(name: str) -> tuple:
    """Orders release names by their numbers, a pre-release before its release."""
    numbers = tuple(int(part) for part in re.findall(r"\d+", name))
    is_final = not name.endswith(".pre") and "-" not in name
    return numbers[:3], is_final, numbers[3:], name


def join(
    commits: dict[str, set[str]], engines: dict[str, str | None], skia: dict[str, str | None]
) -> dict[str, list]:
    """``{engine: [skia revision or None, release, ...]}``."""
    releases: dict[str, set[str]] = {}
    for commit, names in commits.items():
        if engine := engines.get(commit):
            releases.setdefault(engine, set()).update(names)
    return {
        engine: [skia.get(engine), *sorted(names, key=version_key)]
        for engine, names in releases.items()
    }


def render(table: dict[str, list], sources: list[dict]) -> str:
    """The data file: the sources, then one line per engine in release order."""
    rows = sorted(table.items(), key=lambda item: (version_key(item[1][1]), item[0]))
    lines = ["{", '"format": 1,', '"sources": [']
    lines.append(",\n".join(json.dumps(source, sort_keys=True) for source in sources))
    lines.extend(["],", '"engines": {'])
    lines.append(
        ",\n".join(f"{json.dumps(k)}:{json.dumps(v, separators=(',', ':'))}" for k, v in rows)
    )
    lines.extend(["}", "}"])
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True, help="directory for fetched files")
    parser.add_argument("--release-lists", type=Path, help="directory of saved release lists")
    parser.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    args.cache.mkdir(parents=True, exist_ok=True)
    lists, sources = [], []
    for name in RELEASE_LISTS:
        url = RELEASES_URL + name
        body = (args.release_lists / name).read_bytes() if args.release_lists else fetch(url)
        if not body:
            print(f"{url} is missing", file=sys.stderr)
            sys.exit(1)
        lists.append(body)
        sources.append({"url": url, "sha256": hashlib.sha256(body).hexdigest()})
    commits = release_commits(lists)
    with ThreadPoolExecutor(MAX_REQUESTS) as pool:
        order = sorted(commits)
        engines = dict(
            zip(order, pool.map(lambda c: engine_revision(c, args.cache), order), strict=True)
        )
        distinct = sorted({engine for engine in engines.values() if engine})
        skia = dict(
            zip(distinct, pool.map(lambda e: skia_revision(e, args.cache), distinct), strict=True)
        )
    table = join(commits, engines, skia)
    args.output.write_text(render(table, sources), encoding="utf-8", newline="\n")
    names = {name for row in table.values() for name in row[1:]}
    print(f"wrote {args.output}: {len(names)} releases, {len(table)} engines")
    print(f"  engines shared by several releases: {sum(len(row) > 2 for row in table.values())}")
    print(f"  engines without a Skia revision: {sum(row[0] is None for row in table.values())}")
    missing = sorted(name for c in order if not engines[c] for name in commits[c])
    print(f"  releases without an engine revision: {len(missing)} {' '.join(missing)}")


if __name__ == "__main__":
    main()
