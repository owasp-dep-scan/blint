"""Corpus test: blint's hardening facts against the mitigation probes' facts.

The tier-1m probes (``~/sandbox/blint-memsafe-corpus``, the corpus described
by the memory-safety plans) hold one binary per hardening setting, and
``manifests/mitigations.json`` holds what LLVM's tools observed in each one,
flag by flag. This module runs the same comparison the corpus's
``tools/compare_facts.py`` runs — every fact on every probe must agree —
but reads the observation table directly instead of importing the tool, so
a corpus checkout without blint's history still works.

The comparison reads facts only; PE rows additionally need the call naming,
because the mingw probes carry their stack-protector and fortify wrappers
only in the PDB beside the image. ELF and Mach-O rows never disassemble.

The corpus is a local checkout that never exists on CI, and a full run
analyses 200+ binaries. It is opt-in:

    BLINT_MEMSAFE_CORPUS_TESTS=1 pytest tests/test_facts_corpus.py -m memsafe_corpus --no-cov
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent))

CORPUS = Path(
    os.environ.get("BLINT_MEMSAFE_CORPUS", str(Path.home() / "sandbox" / "blint-memsafe-corpus"))
)
MANIFEST = CORPUS / "manifests" / "mitigations.json"

pytestmark = [
    pytest.mark.memsafe_corpus,
    pytest.mark.skipif(
        os.environ.get("BLINT_MEMSAFE_CORPUS_TESTS") != "1",
        reason="memory-safety corpus tests run only with BLINT_MEMSAFE_CORPUS_TESTS=1",
    ),
    pytest.mark.skipif(not MANIFEST.exists(), reason=f"corpus not present at {CORPUS}"),
]


def _fortify_value(status: str | None) -> bool | None:
    """The boolean a fortify status claims: None when it claims nothing."""
    if status in (None, "not determined"):
        return None
    return status == "fortified"


def _elf_facts(md: dict) -> dict:
    ms = md.get("memory_safety") or {}
    relro = md.get("relro")
    return {
        "canary": md.get("has_canary"),
        "relro": {"no": "none"}.get(relro, relro),
        "pie": md.get("is_pie"),
        "nx": md.get("has_nx"),
        "fortify": _fortify_value((ms.get("fortify") or {}).get("status")),
        "cet_ibt": (ms.get("cet") or {}).get("ibt") if isinstance(ms.get("cet"), dict) else None,
        "cet_shstk": (ms.get("cet") or {}).get("shstk")
        if isinstance(ms.get("cet"), dict)
        else None,
        "sanitizer_imports": sorted(ms.get("sanitizers") or []),
    }


def _pe_facts(md: dict) -> dict:
    return {
        "canary": md.get("has_canary"),
        "aslr": md.get("is_pie"),
        "dep": md.get("has_nx"),
        "fortify": _fortify_value(
            ((md.get("memory_safety") or {}).get("fortify") or {}).get("status")
        ),
    }


def _macho_facts(md: dict) -> dict:
    return {"canary": md.get("has_canary"), "pie": md.get("is_pie")}


FACTS = {"elf": _elf_facts, "pe": _pe_facts, "macho": _macho_facts}


def _rows() -> list[dict]:
    from blint.api import analyze

    rows = []
    for record in json.loads(MANIFEST.read_text())["binaries"]:
        if not record["ok"] or record["format"] not in FACTS:
            continue
        disassemble = record["format"] == "pe"
        metadata = analyze(
            CORPUS / record["binary"], no_reviews=True, disassemble=disassemble
        ).metadata
        mine = FACTS[record["format"]](metadata)
        if record["arch"] not in ("x86_64", "i386"):
            mine.pop("cet_ibt", None)
            mine.pop("cet_shstk", None)
        for name, value in mine.items():
            want = record["observed"].get(name)
            if want is None or (record["format"] != "elf" and name not in record["observed"]):
                continue
            if name == "sanitizer_imports":
                want = sorted(want)
            verdict = "agree" if value == want else ("nothing" if value is None else "disagree")
            rows.append(
                {
                    "binary": record["binary"],
                    "variant": record["variant"],
                    "fact": name,
                    "blint": value,
                    "observed": want,
                    "verdict": verdict,
                }
            )
    return rows


@pytest.mark.needs_disassembler
def test_corpus_facts_agree() -> None:
    """Every fact blint reports on a probe must match what LLVM observed.

    A row that says nothing is allowed only when the fact genuinely cannot
    be told from the binary; the failure message lists every such row with
    its binary, so the reviewer reads them against the report rather than
    discovering them one rerun at a time.
    """
    rows = _rows()
    assert rows, "the corpus manifest produced no rows: is the tier-1m build present?"
    disagreements = [r for r in rows if r["verdict"] == "disagree"]
    assert not disagreements, "\n".join(
        f"{r['fact']}: blint={r['blint']!r} observed={r['observed']!r} {r['binary']}"
        for r in disagreements
    )
    # The rows that still say nothing are the issue's documented remainder:
    # the six static musl builds and the static TSan build, whose wrapper
    # calls no source names without --disassemble, and the NDK builds,
    # whose bionic wrappers fire only for known sizes, so a build without
    # them may still be fortified (musl's fortify-headers check inline the
    # same way). Anything beyond that list fails here so the report cannot
    # silently grow.
    allowed_silent = {
        f"{directory}{variant}"
        for directory, variants in {
            "out/mitigations/zig/linux-x86_64-musl/": (
                "baseline",
                "canary-all",
                "canary-strong",
                "fortify-3",
                "pie-relro-full",
                "relro-partial",
            ),
            "out/mitigations/zig/linux-x86_64-gnu/": ("tsan",),
            "out/mitigations/ndk/android-aarch64/": (
                "baseline",
                "branch-protection-standard",
                "canary-strong",
                "hwasan",
                "memtag-async",
                "memtag-sync",
                "page-size-16k",
                "shadow-call-stack",
            ),
        }.items()
        for variant in variants
    }
    silent = [r for r in rows if r["verdict"] == "nothing"]
    unexpected = [r for r in silent if r["binary"] not in allowed_silent]
    assert not unexpected, "\n".join(
        f"{r['fact']}: blint={r['blint']!r} observed={r['observed']!r} {r['binary']}"
        for r in unexpected
    )
