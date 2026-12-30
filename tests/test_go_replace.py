"""Go ``replace`` directives: the SBOM names what was compiled in.

The lines are written the way runtime/debug.BuildInfo.String writes them.
"""

import base64
import json

import lief
import pytest

from blint.config import BlintOptions
from blint.lib.binary_common import (
    _parse_go_buildinfo_text,
    _parse_go_modinfo,
    parse_go_buildinfo,
)
from blint.lib.sbom import generate, process_go_dependencies
from tests.native_image_fixtures import IMAGE_FORMATS, go_program

BUILD_MACHINE = "/home/ci-user/secret-checkout/lib"


def _sum(byte: int) -> str:
    return "h1:" + base64.b64encode(bytes([byte]) * 32).decode()


MODINFO = (
    "path\texample.com/app\n"
    "mod\texample.com/app\t(devel)\t\n"
    f"dep\texample.com/plain\tv1.0.0\t{_sum(1)}\n"
    "dep\trsc.io/quote\tv1.5.2\n"
    f"=>\trsc.io/quote\tv1.5.1\t{_sum(2)}\n"
    "dep\texample.com/upstream\tv1.0.0\n"
    f"=>\tgithub.com/Fork/upstream\tv1.0.1\t{_sum(3)}\n"
    "dep\texample.com/upstream/v2\tv2.0.0\n"
    f"=>\tgithub.com/Fork/upstream\tv1.0.1\t{_sum(3)}\n"
    "dep\texample.com/near\tv0.0.0\n"
    "=>\t../near dir\t(devel)\t\n"
    "dep\texample.com/absolute\tv1.2.3\n"
    f"=>\t{BUILD_MACHINE}\t(devel)\t\n"
    f"dep\texample.com/after\tv3.0.0+incompatible\t{_sum(4)}\n"
    "build\t-buildmode=exe\n"
)


def _sbom(tmp_path, blob):
    program = tmp_path / "program"
    program.write_bytes(blob)
    out = tmp_path / "bom.json"
    options = BlintOptions(sbom_output=str(out), quiet_mode=True, src_dir_image=[str(program)])
    generate(options, [str(program)], [])
    return json.loads(out.read_text())


def _go_components(bom):
    return {
        comp["bom-ref"]: comp
        for comp in bom["components"]
        if comp["bom-ref"].startswith(("pkg:golang/", "go-local/"))
    }


def _properties(comp, name):
    return [p["value"] for p in comp.get("properties", []) if p["name"] == name]


@pytest.mark.parametrize("inline", [True, False], ids=["inline", "text-fallback"])
@pytest.mark.parametrize("image_format", IMAGE_FORMATS)
def test_sbom_names_the_replacements(tmp_path, image_format, inline):
    bom = _sbom(tmp_path, go_program(image_format, MODINFO, inline))
    components = _go_components(bom)
    assert set(components) == {
        "pkg:golang/example.com/plain@v1.0.0",
        "pkg:golang/rsc.io/quote@v1.5.1",
        "pkg:golang/github.com/Fork/upstream@v1.0.1",
        "pkg:golang/example.com/after@v3.0.0+incompatible",
        "go-local/example.com/near",
        "go-local/example.com/absolute",
    }

    quote = components["pkg:golang/rsc.io/quote@v1.5.1"]
    assert quote["version"] == "v1.5.1"
    assert quote["hashes"] == [{"alg": "SHA-256", "content": "02" * 32}]
    assert _properties(quote, "internal:go_replaced_module") == ["rsc.io/quote@v1.5.2"]

    fork = components["pkg:golang/github.com/Fork/upstream@v1.0.1"]
    assert fork["purl"] == "pkg:golang/github.com/fork/upstream@v1.0.1"
    assert _properties(fork, "internal:go_replaced_module") == [
        "example.com/upstream@v1.0.0",
        "example.com/upstream/v2@v2.0.0",
    ]
    # A module without a replacement is written as before.
    assert "properties" not in components["pkg:golang/example.com/plain@v1.0.0"]

    root = bom["metadata"]["component"]["bom-ref"]
    depends_on = next(d["dependsOn"] for d in bom["dependencies"] if d["ref"] == root)
    assert set(components) <= set(depends_on)


@pytest.mark.parametrize("inline", [True, False], ids=["inline", "text-fallback"])
@pytest.mark.parametrize("image_format", IMAGE_FORMATS)
def test_a_local_directory_is_not_a_published_module(tmp_path, image_format, inline):
    bom = _sbom(tmp_path, go_program(image_format, MODINFO, inline))
    components = _go_components(bom)
    near = components["go-local/example.com/near"]
    assert near["name"] == "example.com/near"
    assert "purl" not in near and "version" not in near and "hashes" not in near
    assert _properties(near, "internal:go_module_source") == ["local"]
    assert _properties(near, "internal:go_replaced_module") == ["example.com/near@v0.0.0"]
    assert _properties(near, "internal:go_replacement_path") == ["../near dir"]

    absolute = components["go-local/example.com/absolute"]
    assert "purl" not in absolute and "version" not in absolute
    assert _properties(absolute, "internal:go_replacement_path") == []
    assert "secret-checkout" not in json.dumps(bom)


def test_metadata_keeps_the_original_module_and_adds_the_replacement(tmp_path):
    program = tmp_path / "program"
    program.write_bytes(go_program("elf", MODINFO))
    deps, formulation = parse_go_buildinfo(lief.parse(str(program)))
    assert deps["example.com/plain"] == {"version": "v1.0.0", "hash": _sum(1)}
    assert deps["rsc.io/quote"] == {
        "version": "v1.5.2",
        "hash": None,
        "replace": {
            "path": "rsc.io/quote",
            "version": "v1.5.1",
            "hash": _sum(2),
            "local": False,
        },
    }
    assert deps["example.com/absolute"]["replace"] == {
        "path": None,
        "version": None,
        "hash": None,
        "local": True,
    }
    assert "module_replacement" not in formulation


@pytest.mark.parametrize(
    "path",
    ["./x", "../x", ".", "..", "/srv/x", ".\\x", "..\\x", "\\\\host\\x", "C:\\x", "d:/x"],
)
def test_every_directory_spelling_is_local(path):
    # The version is one a directory never has, so the path alone decides.
    deps = {}
    _parse_go_modinfo(f"dep\texample.com/a\tv1.0.0\n=>\t{path}\tv1.0.0\t\n", deps, {})
    replace = deps["example.com/a"]["replace"]
    assert replace["local"] is True
    assert replace["version"] is None
    assert replace["path"] == (path if path.startswith(".") else None)


@pytest.mark.parametrize("version", ["", "(devel)"])
def test_a_replacement_without_a_version_is_local(version):
    deps = {}
    _parse_go_modinfo(f"dep\texample.com/a\tv1.0.0\n=>\tvendored\t{version}\t\n", deps, {})
    assert deps["example.com/a"]["replace"]["local"] is True


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (f"=>\trsc.io/hello\tv1.0.0\t{_sum(1)}", "rsc.io/hello@v1.0.0"),
        ("=>\t./tool\t(devel)\t", "local"),
        (f"=>\t{BUILD_MACHINE}\t(devel)\t", "local"),
    ],
)
def test_replaced_main_module(tmp_path, line, expected):
    modinfo = (
        f"path\texample.com/tool\nmod\texample.com/tool\tv1.0.0\n{line}\n"
        f"dep\texample.com/plain\tv1.0.0\t{_sum(1)}\n"
    )
    bom = _sbom(tmp_path, go_program("elf", modinfo))
    main = bom["metadata"]["component"]
    assert _properties(main, "internal:module") == ["example.com/tool"]
    assert _properties(main, "internal:module_replacement") == [expected]
    # The line belongs to the main module and to no dependency.
    assert set(_go_components(bom)) == {"pkg:golang/example.com/plain@v1.0.0"}
    assert "secret-checkout" not in json.dumps(bom)


def test_a_replacement_applies_only_to_the_line_before_it():
    deps, formulation = {}, {}
    _parse_go_modinfo(
        "=>\texample.com/early\tv1.0.0\t\n"
        "dep\texample.com/a\tv1.0.0\n"
        "=>\texample.com/b\tv1.1.0\t\n"
        "=>\texample.com/c\tv1.2.0\t\n"
        "dep\texample.com/d\tv1.0.0\n"
        "build\t-compiler=gc\n"
        "=>\texample.com/e\tv1.0.0\t\n",
        deps,
        formulation,
    )
    assert deps["example.com/a"]["replace"]["path"] == "example.com/b"
    assert "replace" not in deps["example.com/d"]
    assert formulation == {"compiler": "gc"}


def test_a_module_with_an_unreadable_replacement_is_left_out():
    deps = {}
    _parse_go_modinfo("dep\ta.com/a\tv1.0.0\n=>\t\tv1.1.0\t\ndep\tb.com/b\tv1.0.0\n", deps, {})
    assert list(deps) == ["b.com/b"]


@pytest.mark.parametrize("tail", ["dep a.com/a v1.2", "dep a.com/a v1.2.3 h1:x\n", "=", "=> ./"])
def test_text_cut_inside_a_module_drops_that_module(tail):
    deps = {}
    text = "dep b.com/b v1.0.0 h1:y\n"
    if tail.startswith("="):
        text += "dep a.com/a v1.2.3\n"
    _parse_go_buildinfo_text(text + tail, deps, {})
    assert list(deps) == ["b.com/b"]


def test_a_workspace_module_has_no_published_version():
    (comp,) = process_go_dependencies({"example.com/member": {"version": "(devel)", "hash": None}})
    assert comp.purl is None and comp.version is None
    assert comp.bom_ref.root == "go-local/example.com/member"


def test_the_replacement_and_the_module_itself_are_one_component():
    (comp,) = process_go_dependencies(
        {
            "a.com/a": {
                "version": "v1.0.0",
                "hash": None,
                "replace": {"path": "b.com/b", "version": "v1.0.0", "hash": None, "local": False},
            },
            "b.com/b": {"version": "v1.0.0", "hash": _sum(5)},
        }
    )
    assert comp.purl == "pkg:golang/b.com/b@v1.0.0"
    assert comp.hashes[0].content.root == "05" * 32
    assert [p.value for p in comp.properties] == ["a.com/a@v1.0.0"]


def test_a_malformed_hash_costs_only_the_hash():
    (comp,) = process_go_dependencies({"a.com/a": {"version": "v1.0.0", "hash": "h1:abc"}})
    assert comp.purl == "pkg:golang/a.com/a@v1.0.0"
    assert not comp.hashes
