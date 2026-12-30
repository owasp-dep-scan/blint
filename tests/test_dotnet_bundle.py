"""The packages inside a .NET single-file program, for ELF, Mach-O and PE."""

import copy
import json
import logging
import struct
import zlib

import pytest

from blint.config import BlintOptions
from blint.lib import pe_dotnet_shape
from blint.lib.binary import parse
from blint.lib.pe_dotnet_shape import BUNDLE_SIGNATURE, read_bundle_manifest
from blint.lib.sbom import generate, merge_dotnet_bundle_components
from tests.native_image_fixtures import (
    DEPS_JSON,
    IMAGE_FORMATS,
    deps_json_bytes,
    dotnet_host,
    dotnet_program,
)

PACKAGES = {
    "pkg:nuget/Serilog@4.2.0",
    "pkg:nuget/Serilog.Sinks.Console@6.0.0",
    "pkg:nuget/Meta@1.2.0",
}
RUNTIME = "pkg:github/dotnet/runtime@10.0.16"
DEPS = ("App.deps.json", 3, deps_json_bytes())
RUNTIME_CONFIG = ("App.runtimeconfig.json", 4, b'{"runtimeOptions": {"a": {"b": {}}}}')
FILES = [("App.dll", 1, b"MZ" + bytes(64)), DEPS, RUNTIME_CONFIG]

every_format = pytest.mark.parametrize("image_format", IMAGE_FORMATS)


def _write(tmp_path, blob, name="program"):
    program = tmp_path / name
    program.write_bytes(blob)
    return program


def _sbom(tmp_path, blob):
    program = _write(tmp_path, blob)
    out = tmp_path / "bom.json"
    options = BlintOptions(sbom_output=str(out), quiet_mode=True, src_dir_image=[str(program)])
    generate(options, [str(program)], [])
    return json.loads(out.read_text())


def _packages(bom):
    return {
        comp["purl"]: comp
        for comp in bom["components"]
        if comp.get("purl", "").startswith(("pkg:nuget/", "pkg:github/dotnet/"))
    }


@pytest.mark.parametrize("major", [2, 6])
@every_format
def test_packages_and_runtime_of_a_single_file_program(tmp_path, image_format, major):
    bom = _sbom(tmp_path, dotnet_program(image_format, FILES, major))
    components = _packages(bom)
    assert set(components) == PACKAGES | {RUNTIME}

    serilog = components["pkg:nuget/Serilog@4.2.0"]
    assert (serilog["name"], serilog["version"]) == ("Serilog", "4.2.0")
    assert serilog["hashes"] == [{"alg": "SHA-512", "content": "0" * 128}]
    assert serilog["scope"] == "required"
    # A package that put no file in the program is not part of it.
    assert components["pkg:nuget/Meta@1.2.0"]["scope"] == "optional"

    runtime = components[RUNTIME]
    assert runtime["cpe"] == "cpe:2.3:a:microsoft:.net:10.0.16:*:*:*:*:*:*:*"
    assert {
        "name": "internal:dotnet_runtime_pack",
        "value": "Microsoft.NETCore.App.Runtime.linux-x64/10.0.16",
    } in runtime["properties"]

    # The project and the project it references are in no part of the graph.
    text = json.dumps(bom)
    assert "MyLib" not in text and "App@1.0.0" not in text
    graph = {d["ref"]: set(d.get("dependsOn", [])) for d in bom["dependencies"]}
    assert graph["pkg:nuget/Serilog.Sinks.Console@6.0.0"] == {"pkg:nuget/Serilog@4.2.0"}
    assert PACKAGES <= graph[bom["metadata"]["component"]["bom-ref"]]


@pytest.mark.parametrize("file_type", [2, 0], ids=["sdk-3", "sdk-5-and-later"])
@every_format
def test_a_net_core_3_bundle_lists_its_deps_json_among_the_files(
    tmp_path, image_format, file_type
):
    # Type 3 is the runtimeconfig.json in this version, not the deps.json.
    files = [
        ("App.dll", 0, b"MZ"),
        (RUNTIME_CONFIG[0], 3 if file_type else 0, RUNTIME_CONFIG[2]),
        ("App.deps.json", file_type, DEPS[2]),
        ("plugins/Other.deps.json", 4 if file_type else 0, b"{}"),
    ]
    bom = _sbom(tmp_path, dotnet_program(image_format, files, major=1))
    assert set(_packages(bom)) == PACKAGES | {RUNTIME}


def test_a_net_core_3_bundle_with_two_manifests_uses_that_of_the_program(tmp_path):
    other = copy.deepcopy(DEPS_JSON)
    other["libraries"] = {"Wrong/1.0.0": {"type": "package"}}
    files = [
        ("Aaa.deps.json", 0, deps_json_bytes(other)),
        ("App.deps.json", 0, DEPS[2]),
    ]
    assert not _packages(_sbom(tmp_path, dotnet_program("elf", files, major=1)))
    files.append((RUNTIME_CONFIG[0], 0, RUNTIME_CONFIG[2]))
    bom = _sbom(tmp_path, dotnet_program("elf", files, major=1))
    assert set(_packages(bom)) == PACKAGES | {RUNTIME}


@every_format
def test_a_compressed_deps_json_is_inflated(tmp_path, image_format):
    packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    stored = packer.compress(DEPS[2]) + packer.flush()
    files = [("App.dll", 1, b"MZ"), (*DEPS, stored)]
    bom = _sbom(tmp_path, dotnet_program(image_format, files))
    assert set(_packages(bom)) == PACKAGES | {RUNTIME}


def test_a_compressed_deps_json_of_another_size_is_refused(tmp_path):
    packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    bomb = packer.compress(b" " * (8 << 20)) + packer.flush()
    program = dotnet_program("elf", [("App.deps.json", 3, b"{}", bomb)])
    assert parse(str(_write(tmp_path, program)))["dotnet_dependencies"] == {}


@every_format
def test_metadata_names_the_source(tmp_path, image_format):
    metadata = parse(str(_write(tmp_path, dotnet_program(image_format, FILES))))
    assert metadata["dotnet_dependencies"] == DEPS_JSON
    assert metadata["dotnet_dependencies_source"] == "single_file_bundle"


@every_format
def test_a_host_without_a_bundle_has_no_packages(tmp_path, image_format):
    metadata = parse(str(_write(tmp_path, dotnet_host(image_format))))
    assert not metadata.get("dotnet_dependencies")
    assert "dotnet_dependencies_source" not in metadata


@every_format
def test_a_signature_in_the_payload_is_not_the_marker(tmp_path, image_format):
    # A bundled Microsoft.NET.HostModel.dll holds the signature too, after
    # bytes that are not a position.
    decoy = struct.pack("<q", 64) + BUNDLE_SIGNATURE
    blob = dotnet_program(image_format, [("HostModel.dll", 1, decoy), *FILES])
    assert set(_packages(_sbom(tmp_path, blob))) == PACKAGES | {RUNTIME}
    # Outside the data section it does not make a file a bundle either.
    host = dotnet_host(image_format, section=".other")
    assert not _packages(_sbom(tmp_path, host + blob[len(host) :]))


def _damaged(image_format):
    host = len(dotnet_host(image_format))
    good = dotnet_program(image_format, FILES)
    size = len(DEPS[2])
    place = {
        "beyond-the-file": (len(good) - 10, size),
        "negative-offset": (-8, size),
        "negative-size": (host, -1),
        "huge-size": (host, 1 << 62),
        "not-json": (host, 60),
    }
    for name, deps_place in place.items():
        yield name, dotnet_program(image_format, FILES, deps_place=deps_place)
    for name, offset in {
        "header-beyond-the-file": len(good) + 1,
        "header-at-the-end": len(good) - 4,
        "header-negative": -1,
        "header-in-zeros": 0x380,
    }.items():
        yield name, dotnet_host(image_format, offset) + good[host:]
    yield "cut-header", good[: len(good) - 180]
    yield "array", dotnet_program(image_format, [("App.deps.json", 3, b"[1]")])
    yield (
        "nested-too-deep",
        dotnet_program(image_format, [("App.deps.json", 3, b"[" * 200_000)]),
    )


@every_format
def test_a_damaged_bundle_costs_only_its_own_components(tmp_path, image_format, caplog):
    for name, blob in _damaged(image_format):
        caplog.clear()
        with caplog.at_level(logging.DEBUG, logger="blint.logger"):
            bom = _sbom(tmp_path, blob)
        assert not _packages(bom), name
        assert bom["metadata"]["component"]["name"] == "program", name


@pytest.mark.parametrize("image_format", ["elf", "macho"])
def test_a_damaged_bundle_is_logged(tmp_path, image_format, monkeypatch):
    messages = []
    monkeypatch.setattr(pe_dotnet_shape.LOG, "debug", messages.append)
    host = len(dotnet_host(image_format))
    parse(str(_write(tmp_path, dotnet_program(image_format, FILES, deps_place=(host, 1 << 62)))))
    parse(str(_write(tmp_path, dotnet_host(image_format, 0x380))))
    assert any("names a deps.json that cannot be read" in m for m in messages)
    assert any("whose header cannot be read" in m for m in messages)


def test_a_deps_json_over_the_size_cap_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(pe_dotnet_shape, "MAX_DEPS_JSON_BYTES", len(DEPS[2]) - 1)
    program = _write(tmp_path, dotnet_program("elf", FILES))
    assert parse(str(program))["dotnet_dependencies"] == {}


def test_overlapping_data_sections_are_searched_once():
    class Section:
        name = ".data"

        def __init__(self, offset, size):
            self.offset, self.size = offset, size

    class Image:
        sections = [Section(300, 1 << 40), Section(100, 50), Section(120, 60), Section(0, 5)]

    assert pe_dotnet_shape._host_data_ranges(Image(), 1000) == [(100, 180), (300, 1000)]


def test_version_1_member_types_have_their_own_names():
    program = dotnet_program("elf", [("a", 2, b"x"), ("b", 3, b"y")], major=1)
    (offset,) = struct.unpack_from("<q", program, program.index(BUNDLE_SIGNATURE) - 8)
    members = read_bundle_manifest(program, offset)["members"]
    assert [m["type"] for m in members] == ["deps_json", "runtime_config_json"]


def _merge(libraries, target=None, known=()):
    deps = {
        "runtimeTarget": {"name": "t"},
        "targets": {"t": target or {}},
        "libraries": libraries,
    }
    return merge_dotnet_bundle_components(list(known), deps, {}, "program")


def test_runtime_packs_follow_the_repositories_they_are_built_from():
    packs = {
        "Microsoft.AspNetCore.App.Runtime.linux-x64/9.0.4": "pkg:github/dotnet/aspnetcore@9.0.4",
        "Microsoft.WindowsDesktop.App.Runtime.win-x64/9.0.4": (
            "pkg:github/dotnet/windowsdesktop@9.0.4"
        ),
        "Microsoft.NETCore.App.Runtime.osx-arm64/11.0.0-rc.1.25451.107": (
            "pkg:github/dotnet/runtime@11.0.0-rc.1.25451.107"
        ),
        "Microsoft.NETCore.App.Runtime.Mono.browser-wasm/3.1.32": (
            "pkg:github/dotnet/runtime@3.1.32"
        ),
        "Microsoft.Windows.SDK.NET.Ref/10.0.19041.34": None,
    }
    components = _merge({f"runtimepack.{pack}": {"type": "runtimepack"} for pack in packs})
    assert [comp.purl for comp in components] == [purl for purl in packs.values() if purl]
    # No CPE for a product or a prerelease the dictionary spells differently.
    assert [comp.cpe for comp in components] == [
        "cpe:2.3:a:microsoft:asp.net_core:9.0.4:*:*:*:*:*:*:*",
        None,
        None,
        None,
    ]


def test_the_runtime_found_by_its_native_code_is_not_repeated():
    pack = {"runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/10.0.16": {"type": "runtimepack"}}
    known = _merge(pack)
    assert [comp.purl for comp in _merge(pack, known=known)] == [RUNTIME]
    # Without a version it is the same runtime, now with one.
    known[0].purl = "pkg:github/dotnet/runtime"
    assert [comp.purl for comp in _merge(pack, known=known)] == [RUNTIME]


def test_untrusted_library_entries_are_checked():
    libraries = {
        "Good/1.0.0": {
            "type": "package",
            "sha512": "sha512-AAAA",
            "hashPath": 5,
            "path": ["x"],
            "serviceable": {},
        },
        "Bad?x=1/1.0.0": {"type": "package"},
        "Bad/1.0.0?x=1": {"type": "package"},
        "Bad/1.0.0/2.0.0": {"type": "package"},
        "Bad": {"type": "package"},
        "Text/1.0.0": "package",
        "Reference/1.0.0": {"type": "reference"},
        "NoType/1.0.0": {},
    }
    target = {"Good/1.0.0": {"runtime": 7, "native": ["x"], "dependencies": [1]}}
    (comp,) = _merge(libraries, target)
    assert comp.purl == "pkg:nuget/Good@1.0.0"
    assert not comp.hashes
    # Nothing else in an odd document raises.
    for deps in ({"libraries": 1}, {"libraries": {}, "runtimeTarget": 3, "targets": [1]}):
        assert merge_dotnet_bundle_components([], deps, {}, "program") == []
    odd_target = {"libraries": libraries, "runtimeTarget": {"name": ["t"]}, "targets": {}}
    assert len(merge_dotnet_bundle_components([], odd_target, {}, "program")) == 1
