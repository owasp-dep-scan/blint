"""The crates of Rust programs: the embedded list, source paths, and evidence."""

import time
import types
import zlib

import orjson
import pytest

import blint.lib.sbom as sbom_module
from blint.config import BlintOptions
from blint.cyclonedx.spec import Scope
from blint.lib.binary_common import parse_rust_buildinfo
from blint.lib.crypto_cbom import link_crypto_crates
from blint.lib.rust_crates import find_crate_paths
from blint.lib.sbom import process_rust_dependencies, trim_components


def _binary(packages):
    payload = zlib.compress(orjson.dumps({"packages": packages}))
    section = types.SimpleNamespace(name=".dep-v0", content=list(payload))
    return types.SimpleNamespace(sections=[section])


def _pkg(name, deps=(), root=False):
    pkg = {"name": name, "version": "1.0.0", "source": "crates.io", "dependencies": list(deps)}
    if root:
        pkg["root"] = True
    return pkg


def _edges(packages):
    deps = parse_rust_buildinfo(_binary(packages))
    dependencies_dict = {}
    process_rust_dependencies(deps, dependencies_dict)
    return {
        k.split("/")[-1].split("@")[0]: {v.split("/")[-1].split("@")[0] for v in vs}
        for k, vs in dependencies_dict.items()
    }


def test_root_in_the_middle_remaps_positions():
    # Sorted by name: a, app (root), b, c. app -> a, b; b -> c; a -> c.
    packages = [
        _pkg("a", [3]),
        _pkg("app", [0, 2], root=True),
        _pkg("b", [3]),
        _pkg("c"),
    ]
    parsed = parse_rust_buildinfo(_binary(packages))
    assert [p["name"] for p in parsed] == ["a", "b", "c"]
    assert parsed[0]["dependencies"] == [2]
    assert parsed[1]["dependencies"] == [2]
    assert _edges(packages) == {"a": {"c"}, "b": {"c"}, "c": set()}


def test_dependency_on_last_entry_does_not_raise():
    packages = [_pkg("a"), _pkg("app", [0, 2], root=True), _pkg("z")]
    packages[0]["dependencies"] = [2]
    assert _edges(packages) == {"a": {"z"}, "z": set()}


def test_root_last_keeps_positions():
    packages = [_pkg("a", [1]), _pkg("b"), _pkg("zapp", [0], root=True)]
    parsed = parse_rust_buildinfo(_binary(packages))
    assert [p["dependencies"] for p in parsed] == [[1], []]
    assert _edges(packages) == {"a": {"b"}, "b": set()}


def test_root_first_and_references_to_root_dropped():
    packages = [_pkg("app", [1], root=True), _pkg("a", [0, 2]), _pkg("b")]
    assert _edges(packages) == {"a": {"b"}, "b": set()}


def test_out_of_range_index_is_skipped():
    deps = [
        {"name": "a", "version": "1.0.0", "source": "crates.io", "dependencies": [1, 7]},
        {"name": "b", "version": "1.0.0", "source": "crates.io"},
    ]
    dependencies_dict = {}
    process_rust_dependencies(deps, dependencies_dict)
    assert dependencies_dict["pkg:cargo/a@1.0.0"] == {"pkg:cargo/b@1.0.0"}


class _Section(types.SimpleNamespace):
    """A section whose content reads like lief's memory view."""

    def __init__(self, name, data):
        super().__init__(name=name, size=len(data), content=memoryview(data))


def _program(strings=b"", packages=None):
    sections = [_Section(".rodata", strings)]
    if packages is not None:
        payload = zlib.compress(orjson.dumps({"packages": packages}))
        sections.append(_Section(".dep-v0", payload))
    return types.SimpleNamespace(sections=sections)


INDEX = b"index.crates.io-1949cf8c6b5b557f"


@pytest.mark.parametrize(
    ("path", "name", "version"),
    [
        # Cargo's own layout, and the hyphens and digits a name can have.
        (
            b"/home/u/.cargo/registry/src/" + INDEX + b"/serde-1.0.228/src/de.rs",
            "serde",
            "1.0.228",
        ),
        (
            b"cargo/registry/src/github.com-1ecc6299db9ec823/md-5-0.10.6/src/lib.rs",
            "md-5",
            "0.10.6",
        ),
        (b"cargo/registry/src/" + INDEX + b"/x-2-3.0.0/src/lib.rs", "x-2", "3.0.0"),
        (b"cargo/registry/src/" + INDEX + b"/b_c-0.1.0-rc.1/src/lib.rs", "b_c", "0.1.0-rc.1"),
        (b"cargo/registry/src/" + INDEX + b"/a-1.0.0-beta-2/src/lib.rs", "a", "1.0.0-beta-2"),
        (
            b"cargo/registry/src/" + INDEX + b"/zstd-sys-2.0.13+zstd.1.5.6/zstd/lib/x.c",
            "zstd-sys",
            "2.0.13+zstd.1.5.6",
        ),
        (
            b"cargo/registry/src/" + INDEX + b"/wasi-0.11.0+wasi-snapshot-preview1/src/a.rs",
            "wasi",
            "0.11.0+wasi-snapshot-preview1",
        ),
        # Windows, also with the separators mixed.
        (
            rb"C:\Users\u\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\rand-0.8.5\src\lib.rs",
            "rand",
            "0.8.5",
        ),
        (rb"/rust/deps\hashbrown-0.15.2\src\raw\mod.rs", "hashbrown", "0.15.2"),
        # The Rust project's builds, Debian and Fedora, vendored sources.
        (
            b"/cargo/registry/25cdd57fae9f0462/serde_json-1.0.157/src/ser.rs",
            "serde_json",
            "1.0.157",
        ),
        (b"/usr/share/cargo/registry/nettle-7.3.0/src/lib.rs", "nettle", "7.3.0"),
        (b"/build/x-1.0/debian/cargo_registry/nettle-7.3.0/src/lib.rs", "nettle", "7.3.0"),
        (b"/rust/deps/gimli-0.32.3/src/read/unit.rs", "gimli", "0.32.3"),
        (b"/src/vendor/libc-0.2.170/src/unix/mod.rs", "libc", "0.2.170"),
        (b"/build/cargo-vendor-dir/libc-0.2.170/src/unix/mod.rs", "libc", "0.2.170"),
        (b"/build/fd-10.2.0-vendor/source-registry-0/libc-0.2.170/src/a.rs", "libc", "0.2.170"),
        # Only the part before the index was remapped.
        (b"/remapped/" + INDEX + b"/regex-1.11.1/src/lib.rs", "regex", "1.11.1"),
    ],
)
def test_source_paths_name_crate_and_version(path, name, version):
    parsed = parse_rust_buildinfo(_program(b"\x00prefix" + path + b"suffix"))
    assert [(dep["name"], dep["version"]) for dep in parsed] == [(name, version)]
    assert parsed[0]["evidence"] == ["source-path"]
    assert parsed[0].get("standard_library", False) == (b"/rust/deps" in path)


@pytest.mark.parametrize(
    "path",
    [
        # A git checkout names a commit, not a version.
        b"/root/.cargo/git/checkouts/itoa-1a2b3c4d5e6f7a8b/0123abc/src/lib.rs",
        # A vendored crate without a version, and vendored code that is no Rust.
        b"/src/vendor/serde/src/de.rs",
        b"/srv/app/vendor/jquery-3.7.1/dist/jquery.js",
        b"/gems/vendor/rack-2.2.3/lib/rack.rb",
        # No semantic version.
        b"cargo/registry/src/" + INDEX + b"/serde-1.0/src/de.rs",
        b"cargo/registry/src/" + INDEX + b"/serde-01.0.0/src/de.rs",
        b"cargo/registry/src/" + INDEX + b"/serde-1.0.0-/src/de.rs",
        b"cargo/registry/src/" + INDEX + b"/serde/src/de.rs",
        b"cargo/registry/cache/" + INDEX + b"/serde-1.0.0.crate",
        # A program's own sources.
        b"/build/app-1.2.3/src/main.rs",
    ],
)
def test_other_paths_name_no_crate(path):
    assert parse_rust_buildinfo(_program(path + b"\x00")) == []


def test_standard_library_crates_of_newer_toolchains():
    """Their path is the one the crates of cargo and rustc have."""
    own = b"cargo/registry/src/" + INDEX + b"/hashbrown-0.15.0/src/a.rs\0"
    project = b"/cargo/registry/25cdd57fae9f0462/"
    library = project + b"gimli-0.34.0/src/a.rs\0" + project + b"hashbrown-0.17.1/src/a.rs\0"
    parsed = parse_rust_buildinfo(_program(own + library))
    assert {(d["name"], d["version"]): d.get("standard_library", False) for d in parsed} == {
        ("hashbrown", "0.15.0"): False,
        ("gimli", "0.34.0"): True,
        ("hashbrown", "0.17.1"): True,
    }
    # The program uses the same version itself.
    same = b"cargo/registry/src/" + INDEX + b"/gimli-0.34.0/src/a.rs\0"
    parsed = parse_rust_buildinfo(_program(library + same))
    assert [d["name"] for d in parsed if not d.get("standard_library")] == ["gimli"]
    # A tool of the Rust project has crates of its own from there.
    parsed = parse_rust_buildinfo(_program(library + project + b"clap-4.5.0/src/a.rs"))
    assert len(parsed) == 3
    assert not any(d.get("standard_library") for d in parsed)


def test_hostile_text_is_read_in_linear_time():
    """Twice the text takes about twice the time, whatever it repeats."""
    pieces = (
        b"cargo/registry/src/" + b"a-" * 64,
        b"cargo/registry/" + b"a" * 127 + b"/",
        b"/vendor/a-1.0.0-" + b"a." * 40 + b"/" + b"a" * 199,
        b"vendor/a-1.0.0/" + b"./" * 100,
        b"/rust/deps/" + b"1-" * 60,
        b"cargo/",
    )
    for piece in pieces:
        text = piece * (1_000_000 // len(piece))
        start = time.process_time()
        assert list(find_crate_paths(text)) == []
        assert time.process_time() - start < 10


def _components(packages=None, strings=b"", exe="/scan/bin/app"):
    deps = parse_rust_buildinfo(_program(strings, packages))
    return process_rust_dependencies(deps, {}, exe)


def _properties(component):
    return {item.name: item.value for item in component.properties or []}


def test_evidence_tells_a_list_from_a_source_path():
    strings = b"cargo/registry/src/" + INDEX + b"/b-1.0.0/src/b.rs\0/rust/deps/c-1.0.0/src/c.rs"
    a, b, c = _components([_pkg("app", [1, 2], root=True), _pkg("a"), _pkg("b")], strings)

    assert a.evidence.identity.confidence == 0.9
    assert [(m.technique.value, m.value) for m in a.evidence.identity.methods] == [
        ("manifest-analysis", ".dep-v0")
    ]
    assert a.evidence.occurrences[0].location == "/scan/bin/app"
    assert a.properties is None

    assert b.evidence.identity.confidence == 0.9
    assert [(m.technique.value, m.confidence) for m in b.evidence.identity.methods] == [
        ("manifest-analysis", 0.9),
        ("binary-analysis", 0.6),
    ]
    assert b.properties is None

    assert c.evidence.identity.confidence == 0.6
    assert [(m.technique.value, m.value) for m in c.evidence.identity.methods] == [
        ("binary-analysis", "/rust/deps/c-1.0.0")
    ]
    assert _properties(c) == {
        "internal:rust_crate_list": "partial",
        "internal:rust_crate_source": "standard-library",
    }


def test_build_crates_are_excluded():
    packages = [_pkg("app", [1, 2], root=True), _pkg("cc"), _pkg("libc")]
    packages[1]["kind"] = "build"
    cc, libc = _components(packages)
    assert cc.scope == Scope.excluded
    assert _properties(cc) == {"internal:rust_dependency_kind": "build"}
    assert libc.scope == Scope.required


def test_malformed_list_entries_are_skipped():
    packages = [
        {"name": "a"},
        {"name": 3, "version": "1.0.0"},
        "b",
        _pkg("c", [4]),
        _pkg("d"),
    ]
    parsed = parse_rust_buildinfo(_program(packages=packages))
    assert [(dep["name"], dep["dependencies"]) for dep in parsed] == [("c", [1]), ("d", [])]


@pytest.mark.parametrize("list_first", [True, False])
def test_crate_found_both_ways_is_one_component(list_first):
    packages = [_pkg("app", [1], root=True), _pkg("serde")]
    packages[1]["kind"] = "build"
    packages[1]["source"] = "git"
    listed = _components(packages, exe="/scan/one")
    strings = b"cargo/registry/src/" + INDEX + b"/serde-1.0.0/src/de.rs"
    named = _components(strings=strings, exe="/scan/two")
    found = [*listed, *named] if list_first else [*named, *listed]

    (crate,) = trim_components(found)
    assert crate.evidence.identity.confidence == 0.9
    assert [m.technique.value for m in crate.evidence.identity.methods] == [
        "manifest-analysis",
        "binary-analysis",
    ]
    assert {o.location for o in crate.evidence.occurrences} == {"/scan/one", "/scan/two"}
    # The second program runs the crate, and the list knows where it is from.
    assert crate.scope == Scope.required
    assert crate.purl == "pkg:cargo/serde@1.0.0?repository=git"
    assert crate.properties is None


def test_symbol_evidence_joins_the_versioned_crate():
    crates = _components([_pkg("app", [1], root=True), _pkg("sha2")])
    block = {"libraries": [{"name": "sha2", "version": None, "purl": "pkg:cargo/sha2"}]}
    linked = link_crypto_crates(block, crates)
    assert linked["component_refs"] == {"sha2": "pkg:cargo/sha2@1.0.0"}
    assert _properties(crates[0]) == {"blint:crypto-library": "sha2"}

    # Two versions, another version, or no such crate: nothing tells which.
    newer = {**_pkg("sha2"), "version": "2.0.0"}
    two = _components([_pkg("app", [1, 2], root=True), _pkg("sha2"), newer])
    assert "component_refs" not in link_crypto_crates(block, two)
    versioned = {
        "libraries": [{"name": "sha2", "version": "9.9.9", "purl": "pkg:cargo/sha2@9.9.9"}]
    }
    assert "component_refs" not in link_crypto_crates(versioned, crates)
    assert "component_refs" not in link_crypto_crates(block, [])


def _scan(monkeypatch, tmp_path, programs, src=None):
    """The BOM of a run over files whose parse result is given."""
    parsed = {}
    for relative, rust_dependencies in programs.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\x7fELF")
        parsed[str(path)] = {"binary_type": "ELF", "rust_dependencies": rust_dependencies}
    monkeypatch.setattr(sbom_module, "parse", lambda exe, **_: dict(parsed[exe]))
    options = BlintOptions(
        src_dir_image=src or list(parsed), quiet_mode=True, sbom_mode=True, sbom_output=None
    )
    bom = sbom_module.generate(options, list(parsed), [])
    return orjson.loads(bom.model_dump_json(exclude_none=True, by_alias=True, warnings=False))


def _edges_of(bom):
    refs = [entry["ref"] for entry in bom["dependencies"]]
    assert len(refs) == len(set(refs))
    return {entry["ref"]: entry["dependsOn"] for entry in bom["dependencies"]}


def _dep(name):
    return {"name": name, "version": "1.0.0", "evidence": ["source-path"], "source_path": name}


def test_first_program_of_a_shared_run_keeps_its_crates(monkeypatch, tmp_path):
    bom = _scan(monkeypatch, tmp_path, {"uv": [_dep("a")], "uvx": [_dep("b")]})
    edges = _edges_of(bom)
    assert edges["pkg:generic/uv"] == ["pkg:cargo/a@1.0.0", "pkg:generic/uvx"]
    assert edges["pkg:generic/uvx"] == ["pkg:cargo/b@1.0.0"]


@pytest.mark.parametrize("as_directory", [True, False])
def test_programs_with_the_same_file_name_stay_apart(monkeypatch, tmp_path, as_directory):
    programs = {
        "bin/tool": [_dep("a")],
        "sbin/tool": [_dep("b"), _dep("c")],
        "bin/one": [_dep("c")],
    }
    src = [str(tmp_path)] if as_directory else None
    bom = _scan(monkeypatch, tmp_path, programs, src)
    edges = _edges_of(bom)
    assert "pkg:cargo/a@1.0.0" in edges["pkg:generic/tool"]
    assert "pkg:cargo/b@1.0.0" not in edges["pkg:generic/tool"]
    assert edges["pkg:generic/tool#sbin/tool"] == ["pkg:cargo/b@1.0.0", "pkg:cargo/c@1.0.0"]

    listed = {entry["bom-ref"]: entry for entry in bom["metadata"]["component"]["components"]}
    assert set(listed) == {"pkg:generic/tool", "pkg:generic/tool#sbin/tool", "pkg:generic/one"}
    assert {entry["purl"] for entry in listed.values()} == {"pkg:generic/tool", "pkg:generic/one"}
    sources = {
        ref: [p["value"] for p in entry["properties"] if p["name"] == "internal:srcFile"]
        for ref, entry in listed.items()
    }
    assert sources == {
        "pkg:generic/tool": ["bin/tool"],
        "pkg:generic/tool#sbin/tool": ["sbin/tool"],
        "pkg:generic/one": [],
    }
    crate = next(entry for entry in bom["components"] if entry["name"] == "c")
    assert [entry["location"] for entry in crate["evidence"]["occurrences"]] == (
        ["sbin/tool", "bin/one"] if as_directory else ["sbin/tool", "one"]
    )
