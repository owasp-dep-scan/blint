"""Shared test isolation for the whole suite.

The parse cache is enabled by default in default-mode runs; without
this fixture every analysis test would read and write the developer's real
user cache directory and second runs would silently replay cached metadata
instead of exercising the parse path. Each test gets a throwaway cache
directory via BLINT_CACHE_DIR, which ParseCache reads at construction time.
"""

import importlib.util
import os
import tempfile

import pytest

_HAS_DISASSEMBLER = importlib.util.find_spec("nyxstone") is not None


_CORPUS_TESTS = os.environ.get("BLINT_MEMSAFE_CORPUS_TESTS") == "1"


def pytest_collection_modifyitems(config, items):
    """Skip the tests this machine or run is not set up for.

    Tests marked needs_disassembler are skipped where nyxstone is not
    installed: the Windows CI jobs install blint without the extended
    group, so nothing there is disassembled.

    Tests marked memsafe_corpus analyse whole fixture binaries or sweep the
    fixture builds. They run locally with BLINT_MEMSAFE_CORPUS_TESTS=1 and
    never in CI.
    """
    skip_disassembly = pytest.mark.skip(reason="nyxstone is not installed, so nothing is disassembled")
    skip_corpus = pytest.mark.skip(
        reason="memory-safety corpus tests run only with BLINT_MEMSAFE_CORPUS_TESTS=1"
    )
    for item in items:
        if not _HAS_DISASSEMBLER and "needs_disassembler" in item.keywords:
            item.add_marker(skip_disassembly)
        if not _CORPUS_TESTS and "memsafe_corpus" in item.keywords:
            item.add_marker(skip_corpus)


@pytest.fixture(autouse=True)
def _isolated_parse_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("BLINT_CACHE_DIR", str(tmp_path / "parse-cache"))
    yield


@pytest.fixture(autouse=True)
def _no_blintdb_env_leak(monkeypatch):
    """Every test starts and ends without USE_BLINTDB.

    blintdb_setup sets USE_BLINTDB=true after a pull, for the rest of the
    process. Leaked into a later test, a `blint sbom` subprocess that test
    spawns inherits it and pulls the real multi-GB blintdb. Recording the
    variable through monkeypatch restores it after the test whatever the
    test, or the code under test, did to it.
    """
    monkeypatch.setenv("USE_BLINTDB", "")
    monkeypatch.delenv("USE_BLINTDB")
    yield


@pytest.fixture
def private_tempdir(tmp_path_factory, monkeypatch):
    """Give one test a temp directory that nothing else writes to.

    Tests that look for leaked extraction directories compare the temp
    directory before and after a run. In the shared one, another test or
    process extracting an archive at the same time changes the result.
    """
    directory = tmp_path_factory.mktemp("private-temp")
    monkeypatch.setenv("TMPDIR", str(directory))
    monkeypatch.setattr(tempfile, "tempdir", str(directory))
    return directory


@pytest.fixture
def pause_coverage(request):
    """Pause coverage measurement for one test, when coverage is being measured.

    pytest-cov's own `no_cover` fixture raises an AttributeError when the run
    uses --no-cov, because the plugin has no controller to pause.
    """
    plugin = request.config.pluginmanager.get_plugin("_cov")
    controller = getattr(plugin, "cov_controller", None)
    if controller is None:
        yield
        return
    controller.pause()
    try:
        yield
    finally:
        controller.resume()
