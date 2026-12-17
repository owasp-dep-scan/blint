"""Tests for the memory-safety fixtures under tests/data/memory-safety and the
scorer in tests/scripts/memsafe_score.py.

They check three things: that the scorer gives the right numbers on findings
built from the truth files themselves, that the fixtures, the truth files and
the binaries still agree with one another, and that a detector's path to a
binary resolves to the same truth file on every platform. None of them needs
zig, Xcode or LLVM; the scripts that rebuild the corpus are imported only for
their tables and helpers.

They are not part of CI. Run them with
`BLINT_MEMSAFE_CORPUS_TESTS=1 pytest -m memsafe_corpus --no-cov`.
"""

import hashlib
import importlib.util
import json
import os
import re
import struct
import sys
import zlib
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
DATA = TESTS / "data" / "memory-safety"
SCRIPTS = TESTS / "scripts"

pytestmark = [
    pytest.mark.memsafe_corpus,
    pytest.mark.skipif(
        os.environ.get("BLINT_MEMSAFE_CORPUS_TESTS") != "1",
        reason="memory-safety corpus tests run only with BLINT_MEMSAFE_CORPUS_TESTS=1",
    ),
]


def _load(name: str, directory: Path, *, keep: bool = True):
    """Import a module that lives outside the package. Its directory is on
    sys.path while it loads, so that scripts can import one another. With
    keep=False the module name is not left in sys.modules, which matters for a
    name as common as `build`."""
    previous = sys.modules.get(name)
    sys.path.insert(0, str(directory))
    try:
        spec = importlib.util.spec_from_file_location(name, directory / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(directory))
        if not keep:
            if previous is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous
    return module


memsafe_score = _load("memsafe_score", SCRIPTS)
memsafe_selftest = _load("memsafe_selftest", SCRIPTS)
_previous_build = sys.modules.get("build")
build = _load("build", DATA)
truth = _load("truth", DATA, keep=False)
if _previous_build is None:
    del sys.modules["build"]
else:
    sys.modules["build"] = _previous_build

INDEX_PATH = DATA / "truth-index.json"
INDEX = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
MANIFEST = json.loads((DATA / "manifest.json").read_text(encoding="utf-8"))
BUILDS = memsafe_selftest.builds_of(INDEX)


def _truth(item: dict) -> dict:
    return json.loads((DATA / item["truth"]).read_text(encoding="utf-8"))


# ---- the scorer's self-test ----


def test_subset_covers_every_format():
    formats = {_truth(item)["format"] for item in INDEX}
    assert formats == {"elf", "pe", "macho", "wasm"}
    arches = {_truth(item)["arch"] for item in INDEX}
    assert {"x86_64", "aarch64", "arm64", "wasm32"} <= arches


@pytest.mark.parametrize("name", BUILDS)
def test_selftest_passes_on_every_build(name):
    if not any(
        _truth(item)["expected"]
        for item in INDEX
        if item["binary"][len("bin/"):].rsplit("/", 1)[0] == name
    ):
        # Negative-only build (the gcc Thumb-2 bin17): no positive label
        # exists for the self-test's perfect and with-negatives runs.
        return
    results = memsafe_selftest.check_build(INDEX_PATH, None, name)
    failed = [message for passed, message in results if not passed]
    assert not failed, failed
    assert len([m for p, m in results if m.startswith(("perfect", "with negatives", "function-only"))]) == 3


@pytest.mark.parametrize("name", BUILDS)
def test_every_build_has_labels_and_negatives_to_score(name):
    """A self-test over a build with nothing present would pass without
    checking anything."""
    runs = memsafe_selftest.synthetic_runs(INDEX, DATA, name)
    assert runs["binaries"] > 0
    has_expected = any(
        _truth(item)["expected"]
        for item in INDEX
        if item["binary"][len("bin/"):].rsplit("/", 1)[0] == name
    )
    if has_expected:
        assert runs["perfect"], f"{name} has no present label"
    else:
        # The gcc Thumb-2 build of bin17 is a negative-only fixture: its
        # truth has @nofinding lines and no @expect line to score.
        assert not runs["perfect"]
    assert runs["negative_lines"] > 0, f"{name} has no present negative control"


def _score(tmp_path: Path, findings: list[dict], *extra: str, scanned: list[str] | None = None) -> tuple[int, list[str]]:
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(findings), encoding="utf-8")
    argv = [str(path), *extra]
    if scanned is not None:
        listing = tmp_path / "scanned.txt"
        listing.write_text("\n".join(scanned) + "\n", encoding="utf-8")
        argv += ["--scanned", str(listing)]
    return memsafe_score.run(memsafe_score.parse_args(argv))


def test_a_finding_on_a_good_line_fails_the_gate(tmp_path):
    runs = memsafe_selftest.synthetic_runs(INDEX, DATA, "zig/linux-x86_64-gnu/plain-O2")
    status, report = _score(tmp_path, runs["perfect"] + runs["with_negatives"][:1], scanned=runs["scanned"])
    assert status == 1
    assert "negative-control hits 1;" in report[0]
    assert any(line.startswith("  NEGATIVE") for line in report)


def test_a_missed_label_lowers_recall_without_failing(tmp_path):
    runs = memsafe_selftest.synthetic_runs(INDEX, DATA, "zig/linux-x86_64-gnu/plain-O2")
    status, report = _score(tmp_path, runs["perfect"][1:], scanned=runs["scanned"])
    assert status == 0
    assert f"labels matched {len(runs['perfect']) - 1} of {len(runs['perfect'])}" in report[0]
    status, _ = _score(tmp_path, runs["perfect"][1:], "--min-recall", "1.0", scanned=runs["scanned"])
    assert status == 1


def test_a_finding_of_another_weakness_does_not_match(tmp_path):
    runs = memsafe_selftest.synthetic_runs(INDEX, DATA, "zig/linux-x86_64-gnu/plain-O2")
    wrong = [dict(f, cwe="CWE-476") for f in runs["perfect"] if f["cwe"] in ("CWE-121", "CWE-122")]
    assert wrong
    _, report = _score(tmp_path, wrong, scanned=runs["scanned"])
    assert "labels matched 0 of" in report[0]


def test_scanned_binaries_decide_what_counts_as_missed(tmp_path):
    runs = memsafe_selftest.synthetic_runs(INDEX, DATA, "zig/linux-x86_64-gnu/plain-O2")
    first = runs["scanned"][0]
    only_first = [f for f in runs["perfect"] if f["binary"] == first]
    _, report = _score(tmp_path, only_first, scanned=[first])
    assert "(recall 100.00%)" in report[0]
    _, report = _score(tmp_path, only_first)
    assert "(recall 100.00%)" not in report[0]


# ---- the fixtures, the truth files and the binaries agree ----


@pytest.mark.parametrize("item", INDEX, ids=[i["binary"] for i in INDEX])
def test_truth_matches_the_fixture_markers(item):
    """A fixture edited without a rebuild moves its markers off the lines the
    truth file recorded."""
    data = _truth(item)
    source = DATA / data["source"]
    assert source.is_file(), f"{data['source']} is missing"
    expected, negatives = truth.markers(source)
    line_labels = [e for e in data["expected"] if e["line"] is not None]
    line_negatives = [n for n in data["negatives"] if n["line"] is not None]
    keys = ("line", "cwe", "kind", "sink", "needs", "attrs", "code")
    assert [{k: e[k] for k in keys} for e in expected] == [{k: e[k] for k in keys} for e in line_labels]
    keys = ("line", "note", "code")
    assert [{k: n[k] for k in keys} for n in negatives] == [{k: n[k] for k in keys} for n in line_negatives]


@pytest.mark.parametrize("item", INDEX, ids=[i["binary"] for i in INDEX])
def test_index_entries_agree_with_their_truth_file(item):
    data = _truth(item)
    assert data["binary"] == item["binary"]
    assert data["stripped"] == item["stripped"]
    assert (DATA / item["binary"]).is_file()
    assert (DATA / item["stripped"]).is_file()
    assert item["expected_total"] == len(data["expected"])
    assert item["expected_present"] == sum(e["status"] == "present" for e in data["expected"])
    assert item["negatives_total"] == len(data["negatives"])
    assert item["negatives_present"] == sum(n["status"] == "present" for n in data["negatives"])


def test_every_committed_build_has_a_truth_file_and_nothing_else_does():
    wanted = set()
    for target in build.TARGETS:
        for opt in build.OPTS:
            for src in build.collect_sources():
                fixture = build.fixture_id(src)
                if build.committed(target["name"], opt, fixture, target["toolchain"]):
                    name = f"{target['toolchain']}/{target['name']}/{build.PROFILE}-{opt}/{fixture}{target['ext']}"
                    wanted.add("bin/" + name)
    # The Rust and Go language builds are copied from the corpus's tier-1l
    # builds (tools/build_lang.py); truth.py records their layouts in
    # LANG_BUILDS.
    for path, _toolchain, _target, _fmt, _arch, _profile, _opt in truth.LANG_BUILDS:
        wanted.add("bin/" + path)
    assert wanted
    assert {item["binary"] for item in INDEX} == wanted
    assert {item["stripped"] for item in INDEX} == {"stripped/" + w[len("bin/"):] for w in wanted}
    assert {item["truth"] for item in INDEX} == {"truth/" + w[len("bin/"):].rsplit(".", 1)[0] + ".json" for w in wanted}


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_manifest_digests_match_the_binaries():
    mismatched = []
    for name, entry in MANIFEST["files"].items():
        path = DATA / name
        if not path.is_file():
            mismatched.append(f"{name}: missing")
        elif path.stat().st_size != entry["size"] or _digest(path) != entry["sha256"]:
            mismatched.append(f"{name}: changed")
    assert not mismatched, mismatched[:10]


def test_manifest_lists_every_binary():
    on_disk = {
        p.relative_to(DATA).as_posix() for top in ("bin", "stripped") for p in (DATA / top).rglob("*") if p.is_file()
    }
    assert on_disk == set(MANIFEST["files"])
    for item in INDEX:
        assert item["binary"] in MANIFEST["files"]
        assert item["stripped"] in MANIFEST["files"]


def test_stripped_elf_builds_carry_no_debug_sections():
    """The truth is read from the unstripped build; its stripped twin must
    not hold the debug information it was read from."""
    for item in INDEX:
        data = _truth(item)
        if data["format"] == "elf":
            blob = (DATA / item["stripped"]).read_bytes()
            # Section names in .shstrtab are NUL-terminated; a Rust panic
            # message can carry the string ".debug_line.dwo" without being
            # a section.
            assert b".debug_line\x00" not in blob, item["stripped"]


HOME_PATH = re.compile(rb"/Users/[^/\x00]+/|/home/[^/\x00]+/|[A-Za-z]:\\Users\\")
SHF_COMPRESSED = 0x800


def _elf_debug_sections(blob: bytes) -> list[bytes]:
    """The contents of an ELF file's .debug_* sections, with zlib-compressed
    ones (SHF_COMPRESSED) decompressed, read with the standard library."""
    is64 = blob[4] == 2
    order = "<" if blob[5] == 1 else ">"
    if is64:
        shoff, = struct.unpack_from(order + "Q", blob, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from(order + "HHH", blob, 0x3A)
        fmt, chdr = order + "IIQQQQIIQQ", 24
    else:
        shoff, = struct.unpack_from(order + "I", blob, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from(order + "HHH", blob, 0x2E)
        fmt, chdr = order + "IIIIIIIIII", 12
    headers = [struct.unpack_from(fmt, blob, shoff + i * shentsize) for i in range(shnum)]
    names_at = headers[shstrndx][4]
    found = []
    for name_off, _type, flags, _addr, offset, size, *_rest in headers:
        name = blob[names_at + name_off : blob.index(b"\0", names_at + name_off)]
        if not name.startswith(b".debug_"):
            continue
        content = blob[offset : offset + size]
        found.append(zlib.decompress(content[chdr:]) if flags & SHF_COMPRESSED else content)
    return found


def test_no_build_records_a_home_directory():
    """Debug information names the directories a build used. Every build
    maps the fixtures to /corpus and runs in fixed directories under /tmp, so
    no file here may name the home directory of the machine that built it."""
    leaks = []
    for name in MANIFEST["files"]:
        blob = (DATA / name).read_bytes()
        parts = [blob]
        if blob[:4] == b"\x7fELF":
            parts += _elf_debug_sections(blob)
        if any(HOME_PATH.search(part) for part in parts):
            leaks.append(name)
    for path in [DATA / "manifest.json", INDEX_PATH, *sorted((DATA / "truth").rglob("*.json"))]:
        if HOME_PATH.search(path.read_bytes()):
            leaks.append(path.relative_to(DATA).as_posix())
    assert not leaks, leaks[:10]


# ---- paths a detector reports ----

SAMPLE = "zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"


@pytest.mark.parametrize(
    "reported",
    [
        "stripped/" + SAMPLE,
        "bin/" + SAMPLE,
        "out/stripped/" + SAMPLE,
        "out\\stripped\\" + SAMPLE.replace("/", "\\"),
        "C:\\work\\blint\\out\\stripped\\" + SAMPLE.replace("/", "\\"),
        "C:stripped\\" + SAMPLE.replace("/", "\\"),
        "D:/work/blint/tests/data/memory-safety/stripped/" + SAMPLE,
        "\\\\build\\share\\stripped\\" + SAMPLE.replace("/", "\\"),
        "/home/runner/work/blint/tests/data/memory-safety/bin/" + SAMPLE,
    ],
)
def test_paths_resolve_to_the_right_truth_file(reported):
    index = memsafe_score.Index(INDEX)
    item = index.resolve(reported)
    assert item is not None, reported
    assert item["truth"] == "truth/" + SAMPLE.rsplit(".", 1)[0] + ".json"


@pytest.mark.parametrize(
    "reported",
    [
        "",
        "stripped/zig/linux-x86_64-gnu/plain-O2/binary__bin99_missing.so",
        "mystripped/" + SAMPLE,
        "stripped/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so.bak",
        "C:\\stripped\\" + SAMPLE.replace("/", "\\").replace("plain-O2", "plain-O3"),
    ],
)
def test_paths_that_name_no_build_resolve_to_nothing(reported):
    assert memsafe_score.Index(INDEX).resolve(reported) is None


def test_windows_style_findings_are_scored_against_the_right_build(tmp_path):
    runs = memsafe_selftest.synthetic_runs(INDEX, DATA, "zig/windows-x86_64-gnu/plain-O2")
    windows = [dict(f, binary="C:\\ci\\out\\" + f["binary"].replace("/", "\\")) for f in runs["perfect"]]
    scanned = ["out\\" + s.replace("/", "\\") for s in runs["scanned"]]
    status, report = _score(tmp_path, windows, scanned=scanned)
    assert status == 0
    assert f"labels matched {len(windows)} of {len(windows)} (recall 100.00%)" in report[0]
    assert "findings on unknown binaries 0" in report[0]
