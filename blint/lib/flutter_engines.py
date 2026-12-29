"""Which Flutter releases an engine revision belongs to.

A Flutter engine binary states its own revision and its Skia revision as bare
40-character strings, and no release number. ``blint/data/flutter_engines.json``
maps each engine revision to the Flutter releases that ship it and to the Skia
revision its ``DEPS`` file pins. ``tests/scripts/generate_flutter_engines.py``
derives the file from Flutter's published release lists.

A revision the file does not hold (a release newer than the file, a build from
the main branch, a private engine) has no answer here, and callers must not
derive one from anything else: the Dart version, for one, is shared by several
Flutter releases.

The file is read on first use.
"""

from __future__ import annotations

import importlib.resources
import json
from dataclasses import dataclass
from functools import lru_cache

from blint.logger import LOG

DATA_FILE = "flutter_engines.json"


@dataclass(frozen=True)
class FlutterEngine:
    """One engine revision: its releases in order, and its Skia revision."""

    revision: str
    releases: tuple[str, ...]
    skia_revision: str | None


@lru_cache(maxsize=1)
def _engines() -> dict[str, FlutterEngine]:
    try:
        source = importlib.resources.files("blint.data").joinpath(DATA_FILE)
        rows = json.loads(source.read_text(encoding="utf-8"))["engines"]
        return {
            revision: FlutterEngine(revision, tuple(releases), skia)
            for revision, (skia, *releases) in rows.items()
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        LOG.debug(f"Unable to load {DATA_FILE}: {exc}")
        return {}


@lru_cache(maxsize=1)
def _skia_revisions() -> frozenset[str]:
    return frozenset(
        engine.skia_revision for engine in _engines().values() if engine.skia_revision
    )


def flutter_engine(revision: str) -> FlutterEngine | None:
    """The engine with this revision, or None when no release ships it."""
    return _engines().get(revision)


def is_skia_revision(revision: str) -> bool:
    """Whether any released engine pins its Skia sources to this revision."""
    return revision in _skia_revisions()
