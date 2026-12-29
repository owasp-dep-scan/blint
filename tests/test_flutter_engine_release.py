"""The Flutter release of an engine binary, and the engine's own components.

The revisions are read from published sources: ``bin/internal/engine.version``
and the ``skia_revision`` entry of ``DEPS`` in flutter/flutter (flutter/engine
for releases before 3.29) at the named tags. ``strings`` on the released
Android arm64 ``libflutter.so`` prints the same pairs for 1.12.13+hotfix.9,
1.22.6, 3.22.3, 3.38.10, 3.41.0, 3.44.9 and 3.50.4.
"""

from __future__ import annotations

import importlib.util
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from blint.config import BlintOptions
from blint.lib import flutter_engines
from blint.lib.framework_ident import identify_frameworks
from blint.lib.sbom import generate

SCRIPT = Path(__file__).resolve().parent / "scripts" / "generate_flutter_engines.py"

ENGINE_3_50_4 = "9cd60c2018612c4602571f959abc20236181c996"
SKIA_3_50_4 = "0e5d8d1be81b22f5529a41cf4810dd89b63527ba"
# 3.41.0 and 3.41.1 have the same engine.version.
ENGINE_3_41_0 = "3452d735bd38224ef2db85ca763d862d6326b17f"
SKIA_3_41_0 = "837be28dd21818d2169e1e6789e89e771a55f01d"
# 3.22.3 is older than the InternalFlutterGpu_* exports.
ENGINE_3_22_3 = "235db911ba279722f5e685f38b0ed30fa7e8570a"
SKIA_3_22_3 = "c0e0b76d6d519c4d4d1be59e4723d415dd01f24e"
UNKNOWN_REVISION = "0123456789abcdef0123456789abcdef01234567"
DART_3_14_4 = '3.14.4 (stable) (Tue Dec 15 00:00:34 2026 -0800) on "android_arm64"'
BORINGSSL_PATH = "../../../flutter/third_party/boringssl/src/crypto/asn1/a_int.cc"

GPU_EXPORT = {"name": "InternalFlutterGpu_Context_InitializeDefault", "is_exported": True}


def _records(*strings: str, gpu: bool = True) -> list[dict]:
    parsed = SimpleNamespace(strings=list(strings), dynamic_entries=[])
    return identify_frameworks(parsed, {"dynamic_symbols": [GPU_EXPORT] if gpu else []})


def _evidence(record: dict) -> dict[str, str]:
    return {item["what"]: item["value"] for item in record["evidence"]}


@pytest.mark.parametrize(
    ("revision", "releases", "skia"),
    [
        (ENGINE_3_50_4, ("3.50.4",), SKIA_3_50_4),
        (ENGINE_3_41_0, ("3.41.0", "3.41.1"), SKIA_3_41_0),
        (ENGINE_3_22_3, ("3.22.3",), SKIA_3_22_3),
        (
            "af51afceb8886cc11e25047523c4e0c7e1f5d408",
            ("v1.12.13+hotfix.9",),
            "a640745ce52ea6ac9c1b958f40c1d28c98ad16fc",
        ),
    ],
)
def test_the_table_states_the_published_facts(revision, releases, skia):
    engine = flutter_engines.flutter_engine(revision)
    assert (engine.releases, engine.skia_revision) == (releases, skia)


def test_one_release_gives_the_version_and_labels_both_revisions():
    [record] = _records(ENGINE_3_50_4, SKIA_3_50_4, DART_3_14_4)
    assert record["version"] == "3.50.4"
    evidence = _evidence(record)
    assert evidence["Flutter engine revision"] == ENGINE_3_50_4
    assert evidence["Flutter release with this engine revision"] == "3.50.4"
    assert evidence["Skia revision"] == SKIA_3_50_4
    assert [(n["framework"], n["version"]) for n in record["nested"]] == [
        ("dart-sdk", "3.14.4"),
        ("skia", SKIA_3_50_4),
    ]


def test_a_shared_engine_lists_its_releases_and_has_no_version():
    [record] = _records(ENGINE_3_41_0, SKIA_3_41_0)
    assert "version" not in record
    evidence = _evidence(record)
    assert evidence["Flutter releases sharing this engine revision"] == "3.41.0, 3.41.1"


def test_two_engine_revisions_give_no_version():
    [record] = _records(ENGINE_3_50_4, ENGINE_3_22_3)
    assert "version" not in record


def test_an_unknown_revision_stays_unlabelled_and_the_dart_version_does_not_help():
    [record] = _records(UNKNOWN_REVISION, DART_3_14_4)
    assert "version" not in record
    assert [n["framework"] for n in record["nested"]] == ["dart-sdk"]
    [unlabelled] = [item for item in record["evidence"] if "40-hex" in item["what"]]
    assert unlabelled["value"] == UNKNOWN_REVISION


def test_a_known_skia_revision_is_labelled_beside_an_unknown_engine():
    [record] = _records(UNKNOWN_REVISION, SKIA_3_50_4)
    assert "version" not in record
    assert [(n["framework"], n["version"]) for n in record["nested"]] == [("skia", SKIA_3_50_4)]
    assert UNKNOWN_REVISION in [item["value"] for item in record["evidence"]]


def test_an_engine_without_gpu_exports_needs_both_of_its_revisions():
    [record] = _records(ENGINE_3_22_3, SKIA_3_22_3, gpu=False)
    assert (record["framework"], record["version"]) == ("flutter-engine", "3.22.3")
    # An app that prints its Flutter version, and a pair from two releases.
    assert _records(ENGINE_3_22_3, gpu=False) == []
    assert _records(ENGINE_3_22_3, SKIA_3_50_4, gpu=False) == []


@pytest.mark.parametrize("content", ["", "[]", "{}", '{"engines": {"a": 1}}', '{"engines": []}'])
def test_an_unreadable_table_answers_nothing(monkeypatch, tmp_path, content):
    (tmp_path / "flutter_engines.json").write_text(content, encoding="utf-8")
    monkeypatch.setattr(flutter_engines.importlib.resources, "files", lambda _package: tmp_path)
    flutter_engines._engines.cache_clear()
    flutter_engines._skia_revisions.cache_clear()
    try:
        assert flutter_engines.flutter_engine(ENGINE_3_50_4) is None
        assert not flutter_engines.is_skia_revision(SKIA_3_50_4)
    finally:
        flutter_engines._engines.cache_clear()
        flutter_engines._skia_revisions.cache_clear()


# --- The generator ----------------------------------------------------------


@pytest.fixture(name="generator")
def _generator():
    spec = importlib.util.spec_from_file_location("generate_flutter_engines", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_generator_joins_releases_on_their_engine(generator):
    lists = [
        json.dumps({"releases": [{"hash": "c2", "version": "3.10.0"}]}).encode(),
        json.dumps(
            {
                "releases": [
                    {"hash": "c1", "version": "3.9.1"},
                    {"hash": "c2", "version": "3.10.0"},
                    {"hash": "c3", "version": "3.10.0-1.2.pre"},
                    {"hash": "c4", "version": "v0.0.1"},
                ]
            }
        ).encode(),
    ]
    commits = generator.release_commits(lists)
    engines = {"c1": "e1", "c2": "e2", "c3": "e2", "c4": None}
    table = generator.join(commits, engines, {"e1": "s1", "e2": None})
    assert table == {"e1": ["s1", "3.9.1"], "e2": [None, "3.10.0-1.2.pre", "3.10.0"]}
    text = generator.render(table, [{"url": "u", "sha256": "d"}])
    assert text == (
        '{\n"format": 1,\n"sources": [\n{"sha256": "d", "url": "u"}\n],\n"engines": {\n'
        '"e1":["s1","3.9.1"],\n"e2":[null,"3.10.0-1.2.pre","3.10.0"]\n}\n}\n'
    )


def test_the_shipped_table_is_what_the_generator_renders(generator):
    path = SCRIPT.parents[2] / generator.DEFAULT_OUTPUT
    text = path.read_text(encoding="utf-8")
    document = json.loads(text)
    assert generator.render(document["engines"], document["sources"]) == text


# --- The SBOM ---------------------------------------------------------------


def _engine_metadata(*revisions: str) -> dict:
    """What parse() returns for an engine, cut to what the SBOM reads."""
    return {
        "binary_type": "ELF",
        "frameworks": _records(*revisions, DART_3_14_4, BORINGSSL_PATH),
        "crypto": {
            "libraries": [
                {
                    "name": "boringssl",
                    "version": None,
                    "purl": "pkg:generic/boringssl",
                    "evidence": [],
                    "fips": None,
                }
            ],
            "algorithms": [
                {
                    "identity": {
                        "algorithm": "AES",
                        "variant": "AES-256-GCM",
                        "oid": "2.16.840.1.101.3.4.1.46",
                    },
                    "libraries": ["boringssl"],
                    "evidence": "symbol",
                    "offset": 64,
                    "section": ".text",
                }
            ],
            "uses": [],
        },
    }


def _sbom(root: Path, **files) -> dict:
    options = BlintOptions(src_dir_image=[str(root)], sbom_output=None, quiet_mode=True)
    sbom = generate(options, files.get("exe_files", []), files.get("android_files", []))
    return json.loads(sbom.model_dump_json(exclude_none=True, by_alias=True))


def _by_ref(components: list[dict]) -> dict[str, dict]:
    return {component["bom-ref"]: component for component in components}


def _check_engine(document: dict, host: str, qualifier: str) -> dict:
    """One BoringSSL in the document, nested, and the start of its links."""
    components = _by_ref(document["components"])
    engine = components[host]
    assert (engine["name"], engine["version"]) == ("flutter_engine", "3.50.4")
    boringssl = f"{host}|pkg:github/google/boringssl{qualifier}"
    children = _by_ref(engine["components"])
    assert list(children) == [
        f"{host}|pkg:github/dart-lang/sdk@3.14.4{qualifier}",
        f"{host}|pkg:github/google/skia@{SKIA_3_50_4}{qualifier}",
        boringssl,
    ]
    assert {"name": "blint:crypto-library", "value": "boringssl"} in children[boringssl][
        "properties"
    ]
    assert "pkg:generic/boringssl" not in json.dumps(document)
    assert {
        "ref": boringssl,
        "provides": ["crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46"],
    } in document["dependencies"]
    return components


def test_a_bare_engine_depends_on_the_framework_and_keeps_its_own_ref(monkeypatch, tmp_path):
    library = tmp_path / "libflutter.so"
    library.write_bytes(b"\x7fELF")
    metadata = _engine_metadata(ENGINE_3_50_4, SKIA_3_50_4)
    monkeypatch.setattr("blint.lib.sbom.parse", lambda *_args, **_kwargs: metadata)
    document = _sbom(tmp_path, exe_files=[str(library)])
    host = "pkg:github/flutter/flutter@3.50.4"
    _check_engine(document, host, "")
    parent = document["metadata"]["component"]
    assert parent["bom-ref"] == "pkg:generic/libflutter.so"
    [links] = [d for d in document["dependencies"] if d["ref"] == parent["bom-ref"]]
    assert links["dependsOn"] == [host]


def test_two_builds_of_one_release_keep_the_children_and_evidence_of_both(monkeypatch, tmp_path):
    names = {"liba.so": (ENGINE_3_41_0, SKIA_3_41_0), "libb.so": (UNKNOWN_REVISION, SKIA_3_50_4)}
    for name in names:
        (tmp_path / name).write_bytes(b"\x7fELF")
    monkeypatch.setattr(
        "blint.lib.sbom.parse",
        lambda path, **_kwargs: _engine_metadata(*names[Path(path).name]),
    )
    document = _sbom(tmp_path, exe_files=[str(tmp_path / name) for name in names])
    engine = _by_ref(document["components"])["pkg:github/flutter/flutter"]
    skia = [child["version"] for child in engine["components"] if child["name"] == "Skia"]
    assert skia == [SKIA_3_41_0, SKIA_3_50_4]
    values = " ".join(item["value"] for item in engine["properties"])
    assert "3.41.0, 3.41.1" in values and UNKNOWN_REVISION in values


def test_the_same_engine_in_an_app_nests_the_same_children(monkeypatch, tmp_path):
    app = tmp_path / "app.apk"
    with zipfile.ZipFile(app, "w") as archive:
        archive.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF")
    metadata = _engine_metadata(ENGINE_3_50_4, SKIA_3_50_4)
    monkeypatch.setattr("blint.lib.android.parse", lambda *_args, **_kwargs: metadata)
    document = _sbom(tmp_path, android_files=[str(app)])
    host = "pkg:github/flutter/flutter@3.50.4?abi=arm64-v8a"
    components = _check_engine(document, host, "?abi=arm64-v8a")
    asset = components["crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46"]
    assert [o["location"] for o in asset["evidence"]["occurrences"]] == [
        "app.apk(lib/arm64-v8a/libflutter.so)"
    ]


def test_a_tls_banner_makes_no_framework_component_outside_an_app(monkeypatch, tmp_path):
    """A program built against OpenSSL quotes the banner of the headers."""
    program = tmp_path / "client"
    program.write_bytes(b"\x7fELF")
    metadata = {"binary_type": "ELF", "frameworks": _records("OpenSSL 3.0.2 15 Mar 2022")}
    assert [r["framework"] for r in metadata["frameworks"]] == ["openssl"]
    monkeypatch.setattr("blint.lib.sbom.parse", lambda *_args, **_kwargs: metadata)
    document = _sbom(tmp_path, exe_files=[str(program)])
    assert document.get("components", []) == []
