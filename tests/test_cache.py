"""Parse cache tests.

The cache's contract has four load-bearing parts, and each has a test that
would fail loudly if the part broke:

- **Byte identity**: a warm (cached) run must produce metadata byte-identical
  to a cold run. The comparison helper is imported from ``test_determinism``
  rather than re-implemented, so the cache is held to exactly the standard
  the determinism gate sets — including the cross-path case, which pins the
  replay rewrite: every *exact* occurrence of the stored path (``file_path``,
  ``name``, and the binary's own ``import_dependencies`` entry) becomes the
  current path, and the test fails if any other field still carries path A.
- **Invalidation**: the key is (sha256 bytes, blint version, options digest).
  A changed file byte, a changed version, or a changed output-affecting
  option must each force a miss — a cache that never misses is
  indistinguishable from one that is silently wrong.
- **Failure policy**: exceptions escaping ``parse()`` are never cached, so
  every recorded failure is fresh; deterministically malformed input that
  ``parse()`` survives (a truncated wasm, which yields ``binary_type`` plus
  an ``errors`` list) *is* cached, and replays byte-identically.
- **Resources**: the cache adds a SQLite connection and a
  file hash to every run, on the hit path and the miss path. The failure test
  asserts the live-resource delta across failing parses, not merely that the
  cleanup code looks right.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import orjson
import pytest

import blint.lib.cache as cache_mod
from blint.config import BlintOptions
from blint.lib import runners as runners_mod
from blint.lib.binary import parse
from blint.lib.cache import (
    CacheKeyError,
    ParseCache,
    compute_options_digest,
    serialize_metadata,
)
from blint.lib.runners import AnalysisRunner
from blint.lib.utils import gen_file_list
from tests.test_determinism import (
    _DEMO_C,
    _assert_identical_metadata,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.slow


def _assert_replay_equals_cold(warm: dict, cold: dict) -> None:
    """Hold a cached replay to the determinism standard, in the export domain.

    A cache serves the serialized domain: orjson turns live LIEF enum objects
    (symtab ``category``/``type``/``kind``/``origin``, ELF ``identity_class``)
    into their integer values, so a replayed dict necessarily carries ints
    where a cold parse holds enum objects. Exported bytes are identical
    either way, and no consumer outside ``binary.py`` reads those fields
    after parse (reviews, SBOM and blintdb read symbol *names*; the one
    string-coercion of ``category`` happens inside parse(), before caching).
    The cold side is therefore normalized through the same serializer the
    export and the cache use, and then both legs of the determinism helper
    — insertion-ordered orjson bytes *and* canonical JSON — run strictly.
    """
    cold_export_domain = orjson.loads(serialize_metadata(cold))
    _assert_identical_metadata(warm, cold_export_domain)


@pytest.fixture(scope="module")
def native_binary(tmp_path_factory):
    """A freshly compiled native binary so the disassembly path is exercised."""
    compiler = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        pytest.skip("no host C compiler available for the parse-cache fixtures")
    workdir = tmp_path_factory.mktemp("cache-fixtures")
    source = workdir / "demo.c"
    source.write_text(_DEMO_C, encoding="utf-8")
    # Name the suffix rather than let the toolchain pick it: a Windows
    # compiler appends `.exe` when `-o` has none, and the fixture then
    # returns a path to a file that does not exist.
    binary = workdir / ("demo-bin.exe" if os.name == "nt" else "demo-bin")
    subprocess.run(
        [compiler, "-O1", "-o", str(binary), str(source)],
        check=True,
        capture_output=True,
    )
    return binary


@pytest.fixture()
def cache_options(tmp_path):
    """BlintOptions pointed at an isolated reports dir, cache explicitly on.

    The cache is opt-in, so every cache test must ask for it the way a caller
    does — which also means the rest of the suite exercises the uncached path
    by default.
    """
    return BlintOptions(
        src_dir_image=[],
        reports_dir=str(tmp_path / "reports"),
        no_reviews=True,
        use_cache=True,
    )


def _cached_parse_then_cold_parse(options: BlintOptions, file_path: str):
    """Prime the cache (miss + store), then return a real hit and a cold parse.

    Returns (warm_hit, cold_metadata): ``warm_hit`` comes from a second
    runner consulting the primed cache — the actual replay path consumers
    get; ``cold_metadata`` is a plain parse() call. Comparing them is the
    cache's byte-identity contract.
    """
    options.src_dir_image = [file_path]
    primer = AnalysisRunner()
    primer._setup_parse_cache(options)
    primer._parse_with_cache(file_path, options, "top-level")
    primer.parse_cache.close()

    warm_runner = AnalysisRunner()
    warm_runner._setup_parse_cache(options)
    warm = warm_runner._parse_with_cache(file_path, options, "top-level")
    assert warm_runner.cache_hits == 1, f"expected a cache hit for {file_path}"
    warm_runner.parse_cache.close()

    cold = parse(
        file_path,
        options.disassemble,
        wasm_strings=options.wasm_strings,
        wasm_call_graph=options.wasm_call_graph,
        sdk_path=options.sdk_path,
        debug_info=options.debug_info or options.disassemble,
        debug_dirs=options.debug_dirs,
    )
    return warm, cold


def _runner_run(options: BlintOptions, file_path: str) -> AnalysisRunner:
    """A full AnalysisRunner.start() over one file, using the env cache dir."""
    options.src_dir_image = [file_path]
    runner = AnalysisRunner()
    runner._setup_parse_cache(options)
    runner.start(options, gen_file_list([file_path]))
    return runner


def _open_fd_count() -> int:
    if os.path.exists("/dev/fd"):
        return len(os.listdir("/dev/fd"))
    if os.path.exists("/proc/self/fd"):
        return len(os.listdir("/proc/self/fd"))
    pytest.skip("no /dev/fd or /proc/self/fd on this platform")


# ---------------------------------------------------------------------------
# Options digest derivation
# ---------------------------------------------------------------------------


def test_digest_derived_from_parse_signature(cache_options):
    """Changing an output-affecting option changes the digest; changing an
    option that cannot affect parse() output does not."""
    base = compute_options_digest(cache_options)
    cache_options.disassemble = not cache_options.disassemble
    assert compute_options_digest(cache_options) != base
    cache_options.disassemble = not cache_options.disassemble
    cache_options.wasm_strings = not cache_options.wasm_strings
    assert compute_options_digest(cache_options) != base
    cache_options.wasm_strings = not cache_options.wasm_strings
    # Non-parse options must not cause misses: same digest.
    cache_options.no_reviews = not cache_options.no_reviews
    cache_options.reports_dir = "/somewhere/else"
    cache_options.use_cache = not cache_options.use_cache
    assert compute_options_digest(cache_options) == base


def test_digest_raises_on_unkeyed_parse_parameter(cache_options):
    """A parse() parameter with no BlintOptions counterpart must be loud.

    The digest walks parse()'s signature; a future parameter that is not
    wired into BlintOptions raises instead of silently leaving itself out of
    the key, which would serve stale results for that option.
    """

    def future_parse(exe_file, disassemble=False, wasm_strings=True, new_thing=False):
        return {}

    with pytest.raises(CacheKeyError, match="new_thing"):
        compute_options_digest(cache_options, parse_fn=future_parse)

    # Once the parameter is mirrored on BlintOptions it keys automatically.
    cache_options.new_thing = "set"
    digest_with = compute_options_digest(cache_options, parse_fn=future_parse)
    cache_options.new_thing = "other"
    digest_other = compute_options_digest(cache_options, parse_fn=future_parse)
    assert digest_with != digest_other


def test_digest_covers_wasm_instruction_budget(cache_options):
    """BLINT_MAX_WASM_INSTRUCTIONS reaches parse() (wasm report trimming), so
    it is folded into the digest."""
    base = compute_options_digest(cache_options)
    tuned = compute_options_digest(cache_options, wasm_instruction_budget=123456)
    assert tuned != base


def test_parse_cache_off_unless_opted_in(cache_options):
    """Without --cache there is no cache instance and the coverage block says so."""
    cache_options.use_cache = False
    runner = AnalysisRunner()
    runner._setup_parse_cache(cache_options)
    assert runner.parse_cache is None
    coverage = runner.analysis_coverage()
    assert coverage["cache"] == {
        "enabled": False,
        "hits": 0,
        "misses": 0,
        "stored": 0,
        "caches_failures": False,
        "by_role": {},
    }


# ---------------------------------------------------------------------------
# Byte identity: cold vs warm
# ---------------------------------------------------------------------------


def test_cold_vs_warm_byte_identical_native(native_binary, cache_options):
    """A cached replay is byte-identical to a fresh parse, both as
    insertion-ordered orjson bytes and as canonical JSON."""
    cache_options.disassemble = True
    warm, cold = _cached_parse_then_cold_parse(cache_options, str(native_binary))
    if not warm.get("disassembled_functions"):
        pytest.skip("disassembly unavailable (nyxstone cannot handle this host target)")
    _assert_replay_equals_cold(warm, cold)


def test_cold_vs_warm_byte_identical_wasm(cache_options):
    warm, cold = _cached_parse_then_cold_parse(
        cache_options, str(REPO_ROOT / "tests" / "data" / "complex_flow.wasm")
    )
    _assert_replay_equals_cold(warm, cold)


def test_cold_vs_warm_byte_identical_framework_dependent_dotnet(cache_options, tmp_path):
    """The spool miss path must fold the sibling deps.json back in.

    A cache miss parses a spooled copy in a temp directory, where no
    ``<stem>.deps.json`` exists; without the post-spool attach, the entry
    would be stored under a key that includes the real sibling's digest
    while the payload lacks the sibling's data, and every later hit would
    replay that half (issue #278's manifest, silently missing again).
    """
    src = (
        REPO_ROOT
        / "tests"
        / "data"
        / "pe"
        / "dotnet-fxdep"
        / "bin"
        / "Release"
        / "net10.0"
    )
    dst = tmp_path / "net10.0"
    dst.mkdir()
    for name in ("fxapp.dll", "fxapp.deps.json"):
        shutil.copy2(src / name, dst / name)
    warm, cold = _cached_parse_then_cold_parse(cache_options, str(dst / "fxapp.dll"))
    libraries = (cold.get("dotnet_dependencies") or {}).get("libraries", {})
    assert "Newtonsoft.Json/12.0.3" in libraries
    assert (warm.get("dotnet_dependencies") or {}).get("libraries", {}) == libraries
    assert warm.get("dotnet_dependencies_source") == "sibling_file"
    _assert_replay_equals_cold(warm, cold)


def test_cold_vs_warm_byte_identical_signed_macho(cache_options, tmp_path):
    """A signed Mach-O caches and replays byte-identically.

    The signature detail is exactly the kind of nested dict structure a
    serializer could mangle, so a signed binary is the fixture
    that proves the rule holds for the new block: every value must survive
    the store/replay round trip, not just the top-level scalars.
    """
    from tests.test_binary import _wx_macho_binary
    from tests.test_codesign_macho import (
        _code_directory,
        _der_entitlements,
        _entitlements_blob,
        _superblob,
    )

    cd = _code_directory(
        identifier="com.example.cached",
        team_id="TEAM1234AB",
        flags=0x2 | 0x10000,
    )
    blob = _superblob(
        [
            (0, cd),
            (
                7,
                _entitlements_blob(
                    _der_entitlements({"get-task-allow": True, "com.example.k": "v"}),
                    der=True,
                ),
            ),
        ]
    )
    signed = tmp_path / "signed.macho"
    signed.write_bytes(_wx_macho_binary(0x3, signature_blob=blob))

    cache_options.disassemble = False
    warm, cold = _cached_parse_then_cold_parse(cache_options, str(signed))
    assert warm["code_signature"]["parse_status"] == "parsed"
    _assert_replay_equals_cold(warm, cold)


def _corpus_files():
    corpus = REPO_ROOT / "corpus-build"
    if not corpus.is_dir():
        return []
    return sorted(p.name for p in corpus.iterdir() if p.is_file() and not p.name.startswith("."))


@pytest.mark.parametrize(
    "fixture_name",
    _corpus_files(),
)
def test_cold_vs_warm_byte_identical_corpus(fixture_name, cache_options):
    """Every materialized corpus fixture: warm replay == cold parse.

    Skipped cleanly when corpus-build/ has not been materialized; when it
    has, this is the full-corpus form of the byte-identity gate (not just a
    couple of fixtures).
    """
    fixture = REPO_ROOT / "corpus-build" / fixture_name
    cache_options.disassemble = True
    warm, cold = _cached_parse_then_cold_parse(cache_options, str(fixture))
    _assert_replay_equals_cold(warm, cold)


def test_cold_vs_warm_byte_identical_across_paths(native_binary, cache_options, tmp_path):
    """Content-addressed means the entry is shared across paths.

    Parse and cache at path A, replay at path B: the replay must equal a
    cold parse at path B — pinning that the stored path is rewritten exactly
    where parse() embeds it (file_path, name, the import_dependencies
    self-entry) and nowhere else.
    """
    path_a = tmp_path / "first-location-bin"
    path_b = tmp_path / "second_location" / "renamed-bin"
    shutil.copy(native_binary, path_a)
    path_b.parent.mkdir()
    shutil.copy(native_binary, path_b)
    cache_options.disassemble = True

    primer = AnalysisRunner()
    primer._setup_parse_cache(cache_options)
    primer._parse_with_cache(str(path_a), cache_options, "top-level")
    primer.parse_cache.close()

    replayer = AnalysisRunner()
    replayer._setup_parse_cache(cache_options)
    warm = replayer._parse_with_cache(str(path_b), cache_options, "top-level")
    assert replayer.cache_hits == 1, "same bytes at a new path must be a cache hit"
    replayer.parse_cache.close()

    cold = parse(str(path_b), disassemble=True, debug_info=True)
    _assert_replay_equals_cold(warm, cold)


# ---------------------------------------------------------------------------
# Invalidation
# ---------------------------------------------------------------------------


def test_invalidation_changed_file_bytes(native_binary, cache_options):
    """Modifying the file's bytes at the same path forces a miss."""
    cache_options.disassemble = False
    work = cache_options.reports_dir + "-bin"
    shutil.copy(native_binary, work)
    first = _runner_run(cache_options, work)
    assert first.cache_stored == 1

    with open(work, "r+b") as handle:
        handle.seek(-1, os.SEEK_END)
        tail = handle.read(1)
        handle.seek(-1, os.SEEK_END)
        handle.write(bytes([tail[0] ^ 0xFF]))

    second = _runner_run(cache_options, work)
    assert second.cache_hits == 0, "changed bytes must not be served from cache"
    assert second.cache_misses == 1
    assert second.cache_stored == 1


def test_invalidation_changed_blint_version(native_binary, cache_options, monkeypatch):
    """A different blint version is a different key."""
    cache_options.disassemble = False
    first = _runner_run(cache_options, str(native_binary))
    assert first.cache_stored == 1

    monkeypatch.setattr(cache_mod, "_blint_version", lambda: "99.0.0-test")
    second = _runner_run(cache_options, str(native_binary))
    assert second.cache_hits == 0, "a version change must invalidate entries"
    assert second.cache_misses == 1


def test_invalidation_changed_option(native_binary, cache_options):
    """A changed output-affecting option is a different key, and the replayed
    metadata matches the new options rather than the cached ones."""
    cache_options.disassemble = True
    first = _runner_run(cache_options, str(native_binary))
    assert first.cache_stored == 1

    cache_options.disassemble = False
    second = _runner_run(cache_options, str(native_binary))
    assert second.cache_hits == 0, "changed disassemble option must invalidate"
    metadata = json.loads(
        (Path(cache_options.reports_dir) / f"{Path(native_binary).name}-metadata.json").read_text()
    )
    assert not metadata.get("disassembled_functions")


# ---------------------------------------------------------------------------
# The sdk_path option
# ---------------------------------------------------------------------------


def _second_sdk_tree(base: Path) -> Path:
    """A second, content-different fixture SDK for invalidation tests."""
    from tests.test_tbd_index import _write_sdk

    root = base / "sdk-two"
    root.mkdir()
    _write_sdk(root)
    (root / "usr" / "lib" / "libextra.tbd").write_text(
        "--- !tapi-tbd\n"
        "tbd-version:     4\n"
        "targets:         [ x86_64-macos ]\n"
        "install-name:    '/usr/lib/libextra.dylib'\n"
        "exports:\n"
        "  - targets:         [ x86_64-macos ]\n"
        "    symbols:         [ _extra_export ]\n"
    )
    return root


def test_digest_covers_sdk_path_and_its_contents(tmp_path, cache_options):
    """The sdk_path option enters the key with the option itself; the .tbd
    tree's fingerprint enters with it, so a different SDK at the *same path*
    is still a different key."""
    from tests.test_tbd_index import _write_sdk

    sdk_one = tmp_path / "sdk-one"
    sdk_one.mkdir()
    _write_sdk(sdk_one)
    cache_options.sdk_path = str(sdk_one)
    digest_one = compute_options_digest(cache_options)

    # Same tree copied elsewhere: same fingerprint, but the path value itself
    # differs, so the digest differs too.
    sdk_copy = tmp_path / "sdk-copy"
    shutil.copytree(sdk_one, sdk_copy)
    cache_options.sdk_path = str(sdk_copy)
    assert compute_options_digest(cache_options) != digest_one

    # A changed tree at the original path (extra library) must invalidate.
    cache_options.sdk_path = str(sdk_one)
    digest_same_path = compute_options_digest(cache_options)
    (sdk_one / "usr" / "lib" / "libextra.tbd").write_text(
        "--- !tapi-tbd\n"
        "tbd-version:     4\n"
        "targets:         [ x86_64-macos ]\n"
        "install-name:    '/usr/lib/libextra.dylib'\n"
        "exports:\n"
        "  - targets:         [ x86_64-macos ]\n"
        "    symbols:         [ _extra_export ]\n"
    )
    assert compute_options_digest(cache_options) != digest_same_path

    # And turning the option off is, of course, another key.
    cache_options.sdk_path = None
    assert compute_options_digest(cache_options) != digest_one


@pytest.mark.skipif(
    not (sys.platform == "darwin" and os.path.exists("/usr/bin/git")),
    reason="needs a macOS host with /usr/bin/git for a real import table",
)
def test_cold_vs_warm_byte_identical_with_sdk_path(cache_options, tmp_path):
    """Cold and warm runs with --sdk-path agree byte for byte.

    The sdk_tbd block is the new serialization surface: counts, sorted
    samples, and library names must survive the store/replay round trip
    exactly as serialized, including when nothing was attributed (git's
    imports all carry binds, so the block is pure confirmation counts).
    """
    from tests.test_tbd_index import _write_sdk

    sdk_root = tmp_path / "sdk"
    sdk_root.mkdir()
    _write_sdk(sdk_root)
    cache_options.sdk_path = str(sdk_root)
    warm, cold = _cached_parse_then_cold_parse(cache_options, "/usr/bin/git")
    assert cold.get("binary_type") == "MachO"
    assert cold.get("sdk_tbd"), "expected the fixture parse to record sdk_tbd"
    _assert_replay_equals_cold(warm, cold)


@pytest.mark.skipif(
    not (sys.platform == "darwin" and os.path.exists("/usr/bin/git")),
    reason="needs a macOS host with /usr/bin/git for a real import table",
)
def test_invalidation_changed_sdk_option(cache_options, tmp_path):
    """Pointing --sdk-path at a different tree is a different cache key."""
    from tests.test_tbd_index import _write_sdk

    sdk_one = tmp_path / "sdk-one"
    sdk_one.mkdir()
    _write_sdk(sdk_one)
    cache_options.sdk_path = str(sdk_one)
    first = _runner_run(cache_options, "/usr/bin/git")
    assert first.cache_stored == 1

    sdk_two = _second_sdk_tree(tmp_path)
    cache_options.sdk_path = str(sdk_two)
    second = _runner_run(cache_options, "/usr/bin/git")
    assert second.cache_hits == 0, "a changed SDK tree must invalidate cached metadata"
    assert second.cache_stored == 1


# ---------------------------------------------------------------------------
# Failure policy
# ---------------------------------------------------------------------------


def test_failure_never_cached_and_resources_stable(native_binary, cache_options, monkeypatch):
    """A parse that raises is recorded as a fresh failure every time, nothing
    is stored, and the run leaks no file descriptors.

    The cache adds a SQLite connection and a file hash to the run on both
    the hit and the miss path; this asserts the live-resource delta across
    failing parses instead of trusting the cleanup code by reading it.
    """
    cache_options.disassemble = True
    calls = {"n": 0}

    def exploding_parse(*args, **kwargs):
        calls["n"] += 1
        raise RuntimeError(f"synthetic parse failure #{calls['n']}")

    monkeypatch.setattr(runners_mod, "parse", exploding_parse)

    baseline_fds = _open_fd_count()
    for attempt in (1, 2, 3):
        runner = AnalysisRunner()
        runner._setup_parse_cache(cache_options)
        runner.start(cache_options, [str(native_binary)])
        coverage = runner.analysis_coverage()
        assert coverage["units"]["failed"] == 1
        assert coverage["units"]["succeeded"] == 0
        assert coverage["failures"][0]["message"] == f"synthetic parse failure #{attempt}"
        assert coverage["cache"]["stored"] == 0
        assert coverage["cache"]["caches_failures"] is False
        # The cache connection is closed structurally in start()'s finally.
        assert runner.parse_cache._conn is None
        # Three runs in, the fd count must be back at baseline: no connection
        # or file handle may survive a run.
        assert _open_fd_count() == baseline_fds, f"fd leak on failing run {attempt}"
    assert calls["n"] == 3, "every run must actually parse; failures are not replayed"

    store = ParseCache()
    assert store.stats()["entries"] == 0


def test_deterministic_corrupt_input_is_cached_and_replayed_identically(cache_options):
    """A truncated wasm parses to binary_type + errors deterministically, so
    it is cached — and the replay carries the same errors, byte-identical."""
    data = (REPO_ROOT / "tests" / "data" / "complex_flow.wasm").read_bytes()
    bin_dir = Path(cache_options.reports_dir + "-bin")
    bin_dir.mkdir(parents=True, exist_ok=True)
    corrupt_file = bin_dir / "truncated.wasm"
    corrupt_file.write_bytes(data[: int(len(data) * 0.6)])

    cache_options.disassemble = False
    warm, cold = _cached_parse_then_cold_parse(cache_options, str(corrupt_file))
    assert cold.get("errors"), "fixture must be a deterministic parse failure"
    _assert_replay_equals_cold(warm, cold)


def test_hit_run_coverage_distinguishes_cached_units(cache_options):
    """The run-level coverage must let a consumer tell a cached run from a
    cold one, including which roles were served from cache."""
    wasm = str(REPO_ROOT / "tests" / "data" / "complex_flow.wasm")
    first = _runner_run(cache_options, wasm)
    cold_block = first.analysis_coverage()["cache"]
    assert cold_block["enabled"] is True
    assert cold_block["hits"] == 0 and cold_block["misses"] == 1 and cold_block["stored"] == 1
    assert cold_block["by_role"] == {"top-level": {"hits": 0, "misses": 1, "stored": 1}}

    second = _runner_run(cache_options, wasm)
    warm_block = second.analysis_coverage()["cache"]
    assert warm_block["hits"] == 1 and warm_block["misses"] == 0 and warm_block["stored"] == 0
    assert warm_block["by_role"] == {"top-level": {"hits": 1, "misses": 0, "stored": 0}}


# ---------------------------------------------------------------------------
# Management surface: stats, clear, eviction, symlink refusal
# ---------------------------------------------------------------------------


def test_stats_and_clear(tmp_path):
    cache = ParseCache(cache_dir=str(tmp_path / "c"))
    stats = cache.stats()
    assert stats["exists"] is False and stats["entries"] == 0

    big = {"binary_type": "ELF", "blob": [{"k": i} for i in range(500)]}
    assert cache.put("aa" * 32, "digest", big) is True
    assert cache.get("aa" * 32, "/x", "digest") is not None

    stats = cache.stats()
    assert stats["exists"] is True
    assert stats["entries"] == 1
    assert stats["logical_bytes"] > stats["compressed_bytes"] > 0
    assert stats["db_file_bytes"] == os.path.getsize(cache.db_path)
    assert stats["total_hits"] == 1

    freed = cache.clear()
    assert freed > 0
    assert cache.stats()["exists"] is False
    cache.close()


def _incompressible_blob(seed: int, size: int = 4000) -> list[str]:
    """Random-ish strings so zlib cannot shrink the entry: eviction is sized
    on stored (compressed) bytes, and repetitive blobs would compress to
    almost nothing and make the bound untestable."""
    import hashlib

    blob = []
    counter = seed
    while sum(len(s) for s in blob) < size:
        counter += 1
        blob.append(hashlib.sha256(f"{seed}:{counter}".encode()).hexdigest())
    return blob


def test_lru_eviction_honors_size_bound(tmp_path):
    cache = ParseCache(cache_dir=str(tmp_path / "c"))
    entries = {
        "aa" * 32: _incompressible_blob(1),
        "bb" * 32: _incompressible_blob(2),
    }
    for sha, blob in entries.items():
        assert cache.put(sha, "d", {"binary_type": "ELF", "blob": blob})
    # Touch bb so aa becomes the least-recently-used entry.
    assert cache.get("bb" * 32, "/x", "d") is not None

    two_entries_total = cache.stats()["compressed_bytes"]
    # A bound just below both entries forces an eviction on the next store.
    cache.max_bytes = two_entries_total - 1
    assert cache.put("cc" * 32, "d", {"binary_type": "ELF", "blob": _incompressible_blob(3)})

    survivors = {
        row[0] for row in cache._connection().execute("SELECT file_sha256 FROM ParseCache")
    }
    # The least-recently-used entry (aa, never touched) must be evicted
    # first, and the just-stored entry must survive the pass.
    assert "aa" * 32 not in survivors, "LRU order must decide who is evicted first"
    assert "cc" * 32 in survivors
    cache.close()


def test_symlinked_cache_db_is_refused(tmp_path):
    """A symlinked cache file is never written through."""
    cache_dir = tmp_path / "c"
    cache_dir.mkdir()
    target = tmp_path / "elsewhere.db"
    target.write_bytes(b"")
    link = cache_dir / "parse-cache.db"
    link.symlink_to(target)
    cache = ParseCache(cache_dir=str(cache_dir))
    assert cache.put("aa" * 32, "d", {"binary_type": "ELF"}) is False
    assert cache.get("aa" * 32, "/x", "d") is None
    assert target.stat().st_size == 0
    cache.close()


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


def test_cli_cache_flag_default_off():
    from blint.cli import build_parser

    args = build_parser().parse_args(["--cache", "-i", "/tmp"])
    assert args.use_cache is True
    args = build_parser().parse_args(["-i", "/tmp"])
    assert args.use_cache is False


def test_cli_cache_subcommand_parsing():
    from blint.cli import build_parser

    args = build_parser().parse_args(["cache", "stats", "--json"])
    assert args.subcommand_name == "cache"
    assert args.cache_action == "stats"
    assert args.cache_stats_json is True
    args = build_parser().parse_args(["cache", "clear"])
    assert args.cache_action == "clear"


def test_cli_cache_stats_and_clear_roundtrip(tmp_path, capsys):
    """The `blint cache stats/clear` handlers against a real store.

    ParseCache() inside run_cache_command resolves BLINT_CACHE_DIR, which the
    suite's conftest pins to this test's tmp_path.
    """
    from blint.cli import build_parser, run_cache_command

    seeded = ParseCache()  # same env-resolved location the CLI will use
    seeded.put("aa" * 32, "d", {"binary_type": "ELF", "blob": ["x" * 100]})
    seeded.close()

    parser = build_parser()
    run_cache_command(parser.parse_args(["cache", "stats", "--json"]))
    payload = json.loads(capsys.readouterr().out)
    assert payload["exists"] is True
    assert payload["entries"] == 1

    run_cache_command(parser.parse_args(["cache", "clear"]))
    out = capsys.readouterr().out
    assert "Deleted parse cache" in out

    run_cache_command(parser.parse_args(["cache", "stats", "--json"]))
    payload = json.loads(capsys.readouterr().out)
    assert payload["exists"] is False and payload["entries"] == 0


def test_uncacheable_metadata_is_skipped_not_mangled(tmp_path):
    """A value orjson cannot serialize makes the entry unstoreable.

    The alternative — an orjson ``default`` of ``str`` — would store
    ``"b'\\x00'"`` where the export path writes hex, so a replay would differ
    from a reparse in exactly the way the byte-identity gate is meant to
    catch, but silently and only for a field no fixture happens to have.
    Refusing the store keeps the cache correct-or-absent.
    """
    cache = ParseCache(cache_dir=str(tmp_path / "store"))
    assert cache.put("bb" * 32, "digest", {"binary_type": "ELF", "raw": b"\x00\xff"}) is False
    assert cache.get("bb" * 32, "/some/path", "digest") is None
    cache.close()


def test_findings_and_reviews_match_cold_run(native_binary, tmp_path):
    """A warm run's findings and reviews must equal a cold run's.

    The metadata byte-identity gate compares the exported dict, but checks
    and reviews run on the *returned* object, which on a hit carries plain
    ints where a cold parse holds live LIEF enums. This runs the real
    pipeline with reviews enabled — the path the other cache tests disable —
    so a divergence in that domain cannot hide.
    """

    def run(reports_dir: Path) -> tuple[list, list]:
        options = BlintOptions(
            src_dir_image=[str(native_binary)],
            reports_dir=str(reports_dir),
            use_cache=True,
        )
        runner = AnalysisRunner()
        findings, reviews, _, _ = runner.start(options, [str(native_binary)])
        return findings, reviews, runner.cache_hits

    cold_findings, cold_reviews, cold_hits = run(tmp_path / "cold")
    warm_findings, warm_reviews, warm_hits = run(tmp_path / "warm")
    assert cold_hits == 0 and warm_hits == 1, "second run did not come from the cache"
    assert warm_findings == cold_findings
    assert warm_reviews == cold_reviews


def test_digest_covers_link_closure_env_toggle(cache_options, monkeypatch):
    """The env-var toggle that decides ELF closure resolution is keyed too.

    ``BLINT_RESOLVE_LINK_CLOSURE`` is not a parse() parameter, so the
    signature-derived digest cannot see it; two runs differing only in that
    environment would otherwise share a cache entry while carrying different
    metadata. The digest reads the toggle out of binary.py's module globals
    (where the env var is resolved at import), so patching that global is
    exactly what a fresh process with the env set would produce.
    """
    import blint.lib.binary as binary_mod

    digest_off = compute_options_digest(cache_options)
    monkeypatch.setattr(binary_mod, "RESOLVE_LINK_CLOSURE", True)
    try:
        digest_on = compute_options_digest(cache_options)
        assert digest_on != digest_off, (
            "a changed link-closure environment must change the cache key"
        )
    finally:
        monkeypatch.undo()
    assert compute_options_digest(cache_options) == digest_off


def test_store_survives_opening_before_another_worker_created_the_schema(tmp_path):
    """A worker that read the store before its table existed can still store.

    Under ``--jobs N`` every worker opens its own connection and the store is
    created lazily by whichever worker writes first. Opening with
    ``SQLITE_OPEN_CREATE`` makes the file exist immediately, so a second
    worker's ``get`` — which opens with create=False and caches the
    connection — can land between the file appearing and the ``CREATE TABLE``
    committing. That connection carries no schema, and ``_connection``
    returned it for the later store without honouring ``create=True``, so the
    row was dropped with only a debug log. The ordering here is the race made
    deterministic, not a sleep.
    """
    import apsw

    db_path = tmp_path / "parse-cache.db"
    # The creating worker, paused between opening the file and creating the
    # table — the window it spends applying pragmas.
    creator = apsw.Connection(
        str(db_path), flags=apsw.SQLITE_OPEN_READWRITE | apsw.SQLITE_OPEN_CREATE
    )
    assert db_path.exists() and db_path.stat().st_size == 0

    reader = cache_mod.ParseCache(cache_dir=str(tmp_path))
    assert reader.get("deadbeef", "/x/f", "opt") is None
    assert reader._conn is not None, "the reader must have cached a schema-less connection"

    metadata = {"file_path": "/x/f", "binary_type": "ELF", "name": "f"}
    assert reader.put("deadbeef", "opt", metadata) is True

    cache_mod.ParseCache._create_schema(creator)
    creator.close()
    assert reader.put("cafe", "opt", {**metadata, "file_path": "/x/g", "name": "g"}) is True
    reader.close()

    probe = apsw.Connection(str(db_path))
    stored = next(probe.execute("SELECT COUNT(*) FROM ParseCache"))[0]
    probe.close()
    assert stored == 2


def test_an_entry_of_the_shape_v4_0_shipped_is_not_served(tmp_path, monkeypatch):
    """parse() gained embedded_libraries and identity_strings after v4.0.1.

    A development checkout keeps the installed version it was installed
    with, so only the schema version tells an entry stored without those
    keys from a current one.
    """
    cache = ParseCache(cache_dir=str(tmp_path / "c"))
    monkeypatch.setattr(cache_mod, "CACHE_SCHEMA_VERSION", 10)
    assert cache.put("dd" * 32, "d", {"binary_type": "MachO", "libraries": []})
    monkeypatch.undo()
    assert cache_mod.CACHE_SCHEMA_VERSION > 10
    assert cache.get("dd" * 32, "/x", "d") is None
    cache.close()


def test_debug_info_appearing_beside_a_cached_binary_is_read(tmp_path, cache_options):
    """The compile units are read after the cache: a .dSYM bundle copied in
    after the first run changes the second run's metadata, though the
    binary's bytes, and so its cache entry, are the same."""
    source = Path(__file__).parent / "data/memory-safety/bin/apple/macos-arm64/plain-O0"
    name = "binary__bin01_libc_call_sizes.dylib"
    work = tmp_path / "work"
    work.mkdir()
    shutil.copy2(source / name, work / name)
    options = cache_options
    options.debug_info = True
    options.src_dir_image = [str(work / name)]

    first = AnalysisRunner()
    first._setup_parse_cache(options)
    assert first._parse_with_cache(str(work / name), options, "top-level")["compile_units"] == []
    first.parse_cache.close()

    shutil.copytree(source / f"{name}.dSYM", work / f"{name}.dSYM")
    second = AnalysisRunner()
    second._setup_parse_cache(options)
    units = second._parse_with_cache(str(work / name), options, "top-level")["compile_units"]
    assert second.cache_hits == 1
    second.parse_cache.close()
    assert [u["dwarf_version"] for u in units] == [5]
