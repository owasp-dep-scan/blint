"""The list of crates that cargo auditable embeds, in every format it supports."""

import logging
import plistlib
import struct
import types
import zlib

import orjson
import pytest

from blint.config import BlintOptions
from blint.lib.binary import parse
from blint.lib.runners import discover_sbom_inputs
from blint.lib.rust_audit import (
    MAX_AUDIT_LISTS,
    MAX_AUDIT_PACKAGES,
    RustParts,
    read_audit_section,
    read_rust_metadata,
)
from blint.lib.sbom import generate

PACKAGES = [
    {"name": "anyhow", "version": "1.0.98", "source": "crates.io"},
    {
        "name": "app",
        "version": "0.3.0",
        "source": "local",
        "dependencies": [0, 2, 3],
        "root": True,
    },
    {"name": "cc", "version": "1.2.0", "source": "crates.io", "kind": "build"},
    {"name": "helper", "version": "9.9.0", "source": "local", "dependencies": [4]},
    {"name": "libc", "version": "0.2.170", "source": "crates.io"},
]


def _section(packages=None, **fields):
    return zlib.compress(
        orjson.dumps({"packages": PACKAGES if packages is None else packages, **fields})
    )


def _read(*sections, strings=b""):
    return read_rust_metadata([RustParts(list(sections), [strings])], "app")


def _names(metadata):
    return [crate["name"] for crate in metadata["rust_dependencies"]]


# --- Small programs of each format, with the list as their only content. -----


def _elf(payload, bits=64):
    """A program with section headers, little endian."""
    names = b"\0.dep-v0\0.shstrtab\0"
    header = struct.Struct("<16sHHIQQQIHHHHHH" if bits == 64 else "<16sHHIIIIIHHHHHH")
    section = struct.Struct("<IIQQQQIIQQ" if bits == 64 else "<IIIIIIIIII")
    start = header.size
    sections = [
        (0,) * 10,
        (1, 1, 0, 0, start, len(payload), 0, 0, 1, 0),
        (9, 3, 0, 0, start + len(payload), len(names), 0, 0, 1, 0),
    ]
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1, 1]) + bytes(9)
    machine = 62 if bits == 64 else 40
    fields = (ident, 2, machine, 1, 0, 0, start + len(payload) + len(names), 0)
    table = b"".join(section.pack(*entry) for entry in sections)
    return header.pack(*fields, header.size, 0, 0, section.size, 3, 2) + payload + names + table


def _pe(payload):
    """A 64-bit program. The linker fills the section up to the file alignment."""
    size = (len(payload) + 511) // 512 * 512
    dos = b"MZ" + bytes(58) + struct.pack("<I", 64)
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x8664, 1, 0, 0, 0, 240, 0x22)
    optional = struct.pack("<HBBIIIII", 0x20B, 14, 0, 0, size, 0, 0x1000, 0x1000)
    optional += struct.pack("<QIIHHHHHHIIIIHH", 0x140000000, 4096, 512, 6, 0, 0, 0, 6, 0, 0, 8192, 512, 0, 3, 0)  # fmt: skip
    optional += struct.pack("<QQQQII", 1 << 20, 4096, 1 << 20, 4096, 0, 16) + bytes(128)
    section = struct.pack("<8sIIIIIIHHI", b".dep-v0", size, 0x1000, size, 512, 0, 0, 0, 0, 0x40000040)  # fmt: skip
    return (dos + coff + optional + section).ljust(512, b"\0") + payload.ljust(size, b"\0")


def _macho(payload, cpu=0x0100000C):
    offset = 32 + 72 + 80
    section = struct.pack(
        "<16s16sQQ8I", b".dep-v0", b"__DATA", offset, len(payload), offset, *[0] * 7
    )
    size = offset + len(payload)
    segment = struct.pack("<II16sQQQQIIII", 0x19, 152, b"__DATA", 0, size, 0, size, 3, 3, 1, 0)
    header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, 2, 1, 152, 0, 0)
    return header + segment + section + payload


def _universal(*slices):
    head = struct.pack(">II", 0xCAFEBABE, len(slices))
    body = b""
    for number, (cpu, payload) in enumerate(slices):
        data = _macho(payload, cpu).ljust(0x4000, b"\0")
        head += struct.pack(">5I", cpu, 0, 0x4000 * (number + 1), len(data), 14)
        body += data
    return head.ljust(0x4000, b"\0") + body


def _leb(number):
    out = b""
    while number > 127:
        out += bytes([number & 127 | 128])
        number >>= 7
    return out + bytes([number])


def _wasm_section(section_id, body):
    return bytes([section_id]) + _leb(len(body)) + body


def _wasm(payload=None):
    module = b"\0asm\x01\0\0\0" + _wasm_section(0, b"\x04name")
    return module + (_wasm_section(0, b"\x07.dep-v0" + payload) if payload else b"")


def _component(module, depth=1):
    for level in range(depth):
        module = b"\0asm\x0d\0\x01\0" + _wasm_section(4 if level else 1, module)
    return module


X86_64, ARM64 = 0x01000007, 0x0100000C
FORMATS = {
    "elf64": _elf(_section()),
    "elf32": _elf(_section(), bits=32),
    "pe": _pe(_section()),
    "macho": _macho(_section()),
    "universal": _universal((X86_64, _section()), (ARM64, _section())),
    "wasm": _wasm(_section()),
    "wasm-component": _component(_wasm(_section()), depth=2),
}


@pytest.mark.parametrize("kind", FORMATS)
def test_every_format(tmp_path, kind):
    program = tmp_path / "program"
    program.write_bytes(FORMATS[kind])
    metadata = parse(str(program))
    assert metadata["rust_package"] == {"name": "app", "version": "0.3.0", "source": "local"}
    assert metadata["rust_crate_list"] == "embedded"
    assert [
        (crate["name"], crate["source"], crate.get("kind"), crate.get("transitive", False))
        for crate in metadata["rust_dependencies"]
    ] == [
        ("anyhow", "crates.io", None, False),
        ("cc", "crates.io", "build", False),
        ("helper", "local", None, False),
        ("libc", "crates.io", None, True),
    ]
    assert metadata["rust_dependencies"][2]["dependencies"] == [3]
    assert metadata["build_info"]["language"] == "Rust"


def test_slices_with_other_crates(tmp_path):
    """Each slice was built for its own platform."""
    other = [
        {
            "name": "app",
            "version": "0.3.0",
            "source": "local",
            "dependencies": [1, 2],
            "root": True,
        },
        {"name": "libc", "version": "0.2.170", "source": "crates.io", "dependencies": [3]},
        {"name": "cc", "version": "1.2.0", "source": "crates.io"},
        {"name": "libc", "version": "0.2.170", "source": "git"},
    ]
    program = tmp_path / "program"
    program.write_bytes(_universal((X86_64, _section()), (ARM64, _section(other))))
    metadata = parse(str(program))
    crates = metadata["rust_dependencies"]
    assert [(crate["name"], crate["source"]) for crate in crates] == [
        ("anyhow", "crates.io"),
        ("cc", "crates.io"),
        ("helper", "local"),
        ("libc", "crates.io"),
        ("libc", "git"),
    ]
    # One slice runs cc, and one needs libc directly.
    assert "kind" not in crates[1]
    assert "transitive" not in crates[3]
    assert crates[3]["dependencies"] == [4]
    assert metadata["rust_package"]["name"] == "app"

    program.write_bytes(_universal((X86_64, _section()), (ARM64, _section([PACKAGES[1]]))))
    assert parse(str(program))["rust_crate_list"] == "embedded"

    stripped = b"cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hex-0.4.3/src/lib.rs"
    parts = [RustParts([_section()], []), RustParts([], [stripped])]
    metadata = read_rust_metadata(parts)
    assert metadata["rust_crate_list"] == "partial"
    assert _names(metadata)[-1] == "hex"


# --- What a list can hold. ---------------------------------------------------


@pytest.mark.parametrize("fields", [{}, {"format": 2}, {"format": 99, "later": {"a": [1]}}])
def test_formats_and_unknown_fields(fields):
    packages = [{**package, "later": {"a": 1}} for package in PACKAGES]
    assert _names(_read(_section(packages, **fields))) == ["anyhow", "cc", "helper", "libc"]


def test_sources_and_kinds():
    def package(source, kind="runtime"):
        return {"name": "a", "version": "1.0.0", "source": source, "kind": kind}

    sources = ["crates.io", "CratesIo", "Git", {"Other": "elsewhere"}, {"Other": 3}, None, "a b"]
    found, _ = read_audit_section(_section([package(source) for source in sources]))
    assert [crate["source"] for crate in found[0].packages] == [
        "crates.io",
        "crates.io",
        "git",
        "elsewhere",
        "unknown",
        "unknown",
        "unknown",
    ]
    found, _ = read_audit_section(_section([package("git", "later"), package("git", 3)]))
    assert [crate.get("kind") for crate in found[0].packages] == ["later", None]


@pytest.mark.parametrize(
    ("name", "version"),
    [
        ("a b", "1.0.0"),
        ("a?x=y", "1.0.0"),
        ("a", "1"),
        ("a", "1.0.0@2"),
        ("", "1.0.0"),
        (3, "1.0.0"),
    ],
)
def test_no_purl_from_a_name_crates_io_cannot_have(name, version):
    package = {"name": name, "version": version, "source": "crates.io"}
    found, problems = read_audit_section(_section([PACKAGES[1], package]))
    assert found[0].packages == []
    assert problems == ["1 of 2 packages have no usable name or version"]


@pytest.mark.parametrize("roots", [0, 2])
def test_without_a_single_root(roots):
    """`root: false` may be written out, and a list may have no root or several."""
    packages = [
        {"name": n, "version": "1.0.0", "source": "git", "dependencies": [1], "root": i < roots}
        for i, n in enumerate("abc")
    ]
    metadata = _read(_section(packages))
    assert _names(metadata) == ["a", "b", "c"]
    assert "rust_package" not in metadata
    assert not any("transitive" in crate for crate in metadata["rust_dependencies"])


def test_cycles_and_bad_positions():
    packages = [
        {"name": "app", "version": "1.0.0", "dependencies": [1], "root": True},
        {"name": "a", "version": "1.0.0", "dependencies": [2, 1, 0, 2, -1, 77, "x", True, 2.0]},
        {"name": "b", "version": "1.0.0", "dependencies": [1]},
        {"name": "apart", "version": "1.0.0", "dependencies": "none"},
    ]
    a, b, apart = _read(_section(packages))["rust_dependencies"]
    assert (a["dependencies"], b["dependencies"], apart["dependencies"]) == ([1], [0], [])
    assert "transitive" not in a
    assert b["transitive"] is True
    # Nothing leads to it, so it stays with the program.
    assert "transitive" not in apart


def test_program_without_dependencies():
    metadata = _read(_section([PACKAGES[1] | {"dependencies": []}]))
    assert metadata["rust_dependencies"] == []
    assert metadata["rust_crate_list"] == "embedded"
    assert metadata["rust_package"]["version"] == "0.3.0"


@pytest.mark.parametrize(
    "section",
    [
        b"not zlib",
        _section()[:-9],
        zlib.compress(b"{"),
        zlib.compress(b"[]"),
        zlib.compress(b'{"packages": {}}'),
        zlib.compress(b"[" * 100_000),
        zlib.compress(bytes(40 * 1024 * 1024)),
        _section([0] * (MAX_AUDIT_PACKAGES + 1)),
    ],
)
def test_broken_list_keeps_the_crates_of_source_paths(caplog, section):
    path = b"cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hex-0.4.3/src/lib.rs"
    logger = logging.getLogger("blint.logger")
    with caplog.at_level(logging.DEBUG):
        logger.addHandler(caplog.handler)
        level = logger.level
        logger.setLevel(logging.DEBUG)
        try:
            metadata = _read(section, strings=path)
        finally:
            logger.setLevel(level)
            logger.removeHandler(caplog.handler)
    assert _names(metadata) == ["hex"]
    assert metadata["rust_crate_list"] == "partial"
    messages = {r.getMessage() for r in caplog.records if "cargo auditable" in r.getMessage()}
    assert len(messages) == 1


def test_linked_lists_and_padding():
    library = [
        {"name": "lib", "version": "2.0.0", "source": "local", "dependencies": [1], "root": True},
        {"name": "hex", "version": "0.4.3", "source": "crates.io"},
    ]
    metadata = _read(_section() + bytes(7) + _section(library) + bytes(100))
    assert _names(metadata) == ["anyhow", "cc", "helper", "libc", "hex"]
    assert "rust_package" not in metadata
    lists, problems = read_audit_section(_section() * (MAX_AUDIT_LISTS + 1))
    assert len(lists) == MAX_AUDIT_LISTS
    assert problems == ["the section holds too many lists"]


def test_source_paths_of_other_registries():
    def crate(directory):
        strings = b"/h/.cargo/registry/src/" + directory + b"/mylib-2.0.0/src/lib.rs"
        return _read(strings=strings)["rust_dependencies"][0]

    for directory in (b"index.crates.io-6f17d22bba15001f", b"github.com-1ecc6299db9ec823"):
        assert crate(directory)["purl"] == "pkg:cargo/mylib@2.0.0"
    for directory in (b"github.com-0123456789abcdef", b"example.org-0123456789abcdef", b"-c84076"):
        assert crate(directory)["source"] == "registry"
        assert "purl" not in crate(directory)


# --- From the file to the BOM. -----------------------------------------------


def _scan(*paths, **options):
    inputs = discover_sbom_inputs([str(path) for path in paths])
    options = BlintOptions(
        src_dir_image=[str(path) for path in paths],
        quiet_mode=True,
        sbom_mode=True,
        sbom_output=None,
        **options,
    )
    bom = generate(
        options, inputs.exe_files, inputs.android_files, inputs.ios_files, inputs.macos_bundles
    )
    return orjson.loads(bom.model_dump_json(exclude_none=True, by_alias=True))


def _edges(bom):
    return {entry["ref"]: entry.get("dependsOn", []) for entry in bom["dependencies"]}


def _crates(bom):
    return {c["bom-ref"]: c for c in bom["components"] if "cargo" in c["bom-ref"]}


@pytest.mark.parametrize("kind", FORMATS)
def test_sbom_of_every_format(tmp_path, kind):
    program = tmp_path / "tool"
    program.write_bytes(FORMATS[kind])
    bom = _scan(program)

    parent = bom["metadata"]["component"]
    assert (parent["name"], parent["version"]) == ("tool", "0.3.0")
    properties = {item["name"]: item["value"] for item in parent["properties"]}
    assert properties["internal:rust_crate_list"] == "embedded"
    assert properties["internal:rust_package"] == "app@0.3.0"

    crates = _crates(bom)
    assert {ref: crate.get("purl") for ref, crate in crates.items()} == {
        "pkg:cargo/anyhow@1.0.98": "pkg:cargo/anyhow@1.0.98",
        "pkg:cargo/cc@1.2.0": "pkg:cargo/cc@1.2.0",
        "cargo-local/helper@9.9.0": None,
        "pkg:cargo/libc@0.2.170": "pkg:cargo/libc@0.2.170",
    }
    helper = crates["cargo-local/helper@9.9.0"]
    assert (helper["name"], helper["version"], helper["scope"]) == ("helper", "9.9.0", "required")
    assert helper["properties"] == [{"name": "internal:rust_crate_source", "value": "local"}]
    assert helper["evidence"]["identity"]["field"] == "name"
    assert crates["pkg:cargo/cc@1.2.0"]["scope"] == "excluded"

    edges = _edges(bom)
    assert edges[parent["bom-ref"]] == [
        "cargo-local/helper@9.9.0",
        "pkg:cargo/anyhow@1.0.98",
        "pkg:cargo/cc@1.2.0",
    ]
    assert edges["cargo-local/helper@9.9.0"] == ["pkg:cargo/libc@0.2.170"]


@pytest.mark.parametrize("jobs", [1, 2])
def test_wasm_files_without_a_list_stay_out(tmp_path, jobs):
    (tmp_path / "a.wasm").write_bytes(_wasm())
    (tmp_path / "b.wasm").write_bytes(_wasm(_section()))
    (tmp_path / "c.wasm").write_bytes(_component(_wasm()))
    bom = _scan(tmp_path, jobs=jobs)
    assert bom["metadata"]["component"]["name"] == "b.wasm"
    assert len(_crates(bom)) == 4


def test_malformed_wasm(tmp_path):
    """A section that does not end, a size that is too large, and deep nesting."""
    for number, data in enumerate(
        (
            _wasm() + b"\0\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
            _wasm() + b"\0\x7f\x07.dep-v0",
            _wasm() + b"\0\x00",
            _component(_wasm(_section()), depth=40),
        )
    ):
        (tmp_path / f"{number}.wasm").write_bytes(data)
    bom = _scan(tmp_path)
    assert _crates(bom) == {}


def test_same_crate_from_two_sources():
    """A crate from git has the name and version of a published one."""
    packages = [
        {
            "name": "app",
            "version": "1.0.0",
            "source": "local",
            "dependencies": [1, 2],
            "root": True,
        },
        {"name": "itoa", "version": "1.0.14", "source": "git"},
        {"name": "itoa", "version": "1.0.14", "source": "crates.io"},
    ]
    assert [c["source"] for c in _read(_section(packages))["rust_dependencies"]] == [
        "git",
        "crates.io",
    ]


def test_programs_of_an_app_bundle(tmp_path):
    from blint.lib.sbom import process_macos_bundle_file

    contents = tmp_path / "Tool.app" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "MacOS" / "tool").write_bytes(FORMATS["universal"])
    info = {"CFBundleIdentifier": "org.example.tool", "CFBundleExecutable": "tool"}
    info["CFBundleShortVersionString"] = "4.0"
    (contents / "Info.plist").write_bytes(plistlib.dumps(info))
    component = types.SimpleNamespace(components=[])
    sbom = types.SimpleNamespace(metadata=types.SimpleNamespace(component=component))
    edges = {}
    found = process_macos_bundle_file(edges, False, str(tmp_path / "Tool.app"), sbom)
    program = found[0]
    assert str(program.version.root) == "4.0"
    assert edges[program.bom_ref.root] == {
        "cargo-local/helper@9.9.0",
        "pkg:cargo/anyhow@1.0.98",
        "pkg:cargo/cc@1.2.0",
    }
    assert "pkg:cargo/libc@0.2.170" in {c.bom_ref.root for c in found}
