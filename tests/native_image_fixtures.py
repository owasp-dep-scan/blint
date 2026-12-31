"""Small ELF, Mach-O and PE images with one data section, and what a .NET
bundler or the Go linker would put in them.

The images hold just enough structure for lief to parse them. Real programs of
the same shapes were compared with ``go version -m`` and with the published
``deps.json`` when the readers were written; these stand in for them because a
.NET host alone is larger than the whole test tree should grow by.
"""

import json
import struct

from blint.lib.pe_dotnet_shape import BUNDLE_SIGNATURE

IMAGE_FORMATS = ("elf", "macho", "pe")
SECTION_OFFSET = 0x400
_VM_BASE = 0x100000000


def _align(value: int, step: int) -> int:
    return -(-value // step) * step


def build_elf(section: str, data: bytes) -> bytes:
    names = b"\0" + section.encode() + b"\0.shstrtab\0"
    names_offset = SECTION_OFFSET + len(data)
    table_offset = _align(names_offset + len(names), 8)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0, 64, table_offset, 0, 64, 56, 1, 64, 3, 2
    )
    size = SECTION_OFFSET + len(data)
    segment = struct.pack("<IIQQQQQQ", 1, 6, 0, 0x400000, 0x400000, size, size, 0x1000)
    row = struct.Struct("<IIQQQQIIQQ")
    table = bytes(64)
    table += row.pack(1, 1, 3, 0x400000 + SECTION_OFFSET, SECTION_OFFSET, len(data), 0, 0, 1, 0)
    table += row.pack(len(section) + 2, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0)
    image = (header + segment).ljust(SECTION_OFFSET, b"\0") + data + names
    return image.ljust(table_offset, b"\0") + table


def build_macho(section: str, data: bytes) -> bytes:
    size = SECTION_OFFSET + len(data)
    row = struct.pack(
        "<16s16sQQIIIIIIII",
        section.encode(),
        b"__DATA",
        _VM_BASE + SECTION_OFFSET,
        len(data),
        SECTION_OFFSET,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    command = struct.pack(
        "<II16sQQQQiiII", 0x19, 72 + len(row), b"__DATA", _VM_BASE, size, 0, size, 3, 3, 1, 0
    )
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, len(command + row), 0, 0)
    return (header + command + row).ljust(SECTION_OFFSET, b"\0") + data


def build_pe(section: str, data: bytes) -> bytes:
    raw = data.ljust(_align(len(data), 0x200), b"\0")
    virtual = _align(len(raw), 0x1000)
    dos = (b"MZ" + bytes(58) + struct.pack("<I", 64)).ljust(64, b"\0")
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x8664, 1, 0, 0, 0, 240, 0x22)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B,
        14,
        0,
        0,
        len(raw),
        0,
        0,
        0x1000,
        0x140000000,
        0x1000,
        0x200,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        0x1000 + virtual,
        SECTION_OFFSET,
        0,
        3,
        0,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    ) + bytes(128)
    row = struct.pack(
        "<8sIIIIIIHHI",
        section.encode(),
        len(data),
        0x1000,
        len(raw),
        SECTION_OFFSET,
        0,
        0,
        0,
        0,
        0xC0000040,
    )
    return (dos + coff + optional + row).ljust(SECTION_OFFSET, b"\0") + raw


_BUILDERS = {"elf": build_elf, "macho": build_macho, "pe": build_pe}
_DATA_SECTION = {"elf": ".data", "macho": "__data", "pe": ".data"}
_GO_SECTION = {"elf": ".go.buildinfo", "macho": "__go_buildinfo", "pe": ".data"}


def _uvarint(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes(out) + bytes([value])


def go_program(image_format: str, modinfo: str, inline: bool = True) -> bytes:
    """A program with this Go module information.

    ``inline=False`` clears the flag of the layout since Go 1.18, which leaves
    blint only the flattened text of the section.
    """
    start = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
    end = bytes.fromhex("f932433186182072008242104116d8f2")
    framed = start + modinfo.encode() + end
    blob = b"\xff Go buildinf:" + bytes([8, 2 if inline else 0]) + bytes(16)
    blob += _uvarint(8) + b"go1.27.1" + _uvarint(len(framed)) + framed
    if image_format == "pe" and not inline:
        # The fallback reads the first 1/32 of a PE data section.
        blob = blob.ljust(len(blob) * 40, b"\0")
    return _BUILDERS[image_format](_GO_SECTION[image_format], blob)


def dotnet_host(image_format: str, header_offset: int = 0, section: str | None = None) -> bytes:
    """A .NET host whose data section has the bundle marker."""
    marker = bytes(16) + struct.pack("<q", header_offset) + BUNDLE_SIGNATURE + bytes(16)
    return _BUILDERS[image_format](section or _DATA_SECTION[image_format], marker)


def bundle_string(text: str) -> bytes:
    raw = text.encode()
    return _uvarint(len(raw)) + raw


def dotnet_program(
    image_format: str,
    files: list[tuple],
    major: int = 6,
    deps_place: tuple[int, int] | None = None,
) -> bytes:
    """A single-file program with ``files`` appended, as the .NET bundler
    writes them.

    Each file is ``(path, type, content)``, with the stored bytes as a fourth
    item when they are compressed. ``deps_place`` replaces the position and
    size of the deps.json in the header.
    """
    host = dotnet_host(image_format)
    payload = b""
    entries = b""
    deps = (0, 0)
    for path, file_type, content, *stored in files:
        offset = len(host) + len(payload)
        payload += stored[0] if stored else content
        entries += struct.pack("<qq", offset, len(content))
        if major >= 6:
            entries += struct.pack("<q", len(stored[0]) if stored else 0)
        entries += bytes([file_type]) + bundle_string(path)
        if major >= 2 and file_type == 3:
            deps = (offset, len(content))
    header = struct.pack("<IIi", major, 0, len(files)) + bundle_string("BundleId")
    if major >= 2:
        header += struct.pack("<qqqqQ", *(deps_place or deps), 0, 0, 0)
    return dotnet_host(image_format, len(host) + len(payload)) + payload + header + entries


DEPS_JSON = {
    "runtimeTarget": {"name": ".NETCoreApp,Version=v10.0/linux-x64", "signature": ""},
    "targets": {
        ".NETCoreApp,Version=v10.0": {},
        ".NETCoreApp,Version=v10.0/linux-x64": {
            "App/1.0.0": {
                "dependencies": {
                    "Serilog.Sinks.Console": "6.0.0",
                    "MyLib": "2.0.0",
                    "Meta": "1.2.0",
                    "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64": "10.0.16",
                },
                "runtime": {"App.dll": {}},
            },
            "MyLib/2.0.0": {
                "dependencies": {"Serilog": "4.2.0"},
                "runtime": {"MyLib.dll": {}},
            },
            "Serilog/4.2.0": {"runtime": {"lib/net9.0/Serilog.dll": {}}},
            "Serilog.Sinks.Console/6.0.0": {
                "dependencies": {"Serilog": "4.2.0", "MyLib": "2.0.0"},
                "runtime": {"lib/net8.0/Serilog.Sinks.Console.dll": {}},
            },
            "Meta/1.2.0": {"dependencies": {"Serilog": "4.2.0"}, "runtime": {"lib/_._": {}}},
            "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/10.0.16": {
                "runtime": {"System.Private.CoreLib.dll": {}},
                "native": {"libcoreclr.so": {}},
            },
        },
    },
    "libraries": {
        "App/1.0.0": {"type": "project", "serviceable": False, "sha512": ""},
        "MyLib/2.0.0": {"type": "project", "serviceable": False, "sha512": ""},
        "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/10.0.16": {
            "type": "runtimepack",
            "serviceable": False,
            "sha512": "",
        },
        "Serilog/4.2.0": {
            "type": "package",
            "serviceable": True,
            "sha512": "sha512-" + "A" * 86 + "==",
            "path": "serilog/4.2.0",
            "hashPath": "serilog.4.2.0.nupkg.sha512",
        },
        "Serilog.Sinks.Console/6.0.0": {"type": "package", "serviceable": True, "sha512": ""},
        "Meta/1.2.0": {"type": "package", "serviceable": True, "sha512": ""},
    },
}


def deps_json_bytes(document: dict | None = None) -> bytes:
    return json.dumps(DEPS_JSON if document is None else document, indent=2).encode()
