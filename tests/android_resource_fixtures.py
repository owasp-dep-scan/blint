"""Encoders for the compiled Android resources the app security tests use.

They write just enough of the ResourceTypes.h chunk formats to build an apk
in memory: a string pool, binary XML and a resource table.
"""

from __future__ import annotations

import io
import struct
import zipfile
from dataclasses import dataclass

ANDROID_URI = "http://schemas.android.com/apk/res/android"
CONFIG_ID = 0x7F020000


@dataclass(frozen=True)
class Ref:
    """A resource reference attribute value."""

    resource_id: int


def _chunk(kind: int, header: bytes, body: bytes) -> bytes:
    return struct.pack("<HHI", kind, 8 + len(header), 8 + len(header) + len(body)) + header + body


def string_pool(strings: list[str], utf8: bool = False) -> bytes:
    data, offsets = b"", []
    for text in strings:
        offsets.append(len(data))
        if utf8:
            raw = text.encode()
            lengths = b"".join(
                bytes([n]) if n < 0x80 else bytes([0x80 | n >> 8, n & 0xFF])
                for n in (len(text), len(raw))
            )
            data += lengths + raw + b"\0"
        else:
            data += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0\0"
    data += b"\0" * (-len(data) % 4)
    header = struct.pack("<5I", len(strings), 0, 0x100 if utf8 else 0, 28 + 4 * len(strings), 0)
    return _chunk(1, header, struct.pack(f"<{len(offsets)}I", *offsets) + data)


def binary_xml(tree, utf8: bool = False, resource_map: bool = False) -> bytes:
    """Encode ``(tag, attributes, children)``; a string child is text."""
    strings: list[str] = []

    def index(text: str) -> int:
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    def node(kind: int, body: bytes) -> bytes:
        return _chunk(kind, struct.pack("<II", 1, 0xFFFFFFFF), body)

    def value(raw) -> tuple[int, int]:
        if isinstance(raw, Ref):
            return 0x01, raw.resource_id
        if isinstance(raw, bool):
            return 0x12, 0xFFFFFFFF if raw else 0
        if isinstance(raw, int):
            return 0x10, raw
        return 0x03, index(raw)

    def encode(element) -> bytes:
        if isinstance(element, str):
            return node(0x104, struct.pack("<IHBBI", index(element), 8, 0, 0, 0))
        tag, attributes, children = element
        attrs = b""
        for name, raw in attributes.items():
            namespace = 0xFFFFFFFF
            if name.startswith("android:"):
                namespace, name = index(ANDROID_URI), name[8:]
            data_type, data = value(raw)
            raw_index = data if data_type == 3 else 0xFFFFFFFF
            attrs += struct.pack(
                "<IIIHBBI", namespace, index(name), raw_index, 8, 0, data_type, data
            )
        start = struct.pack(
            "<IIHHHHHH", 0xFFFFFFFF, index(tag), 20, 20, len(attributes), 0, 0, 0
        )
        return (
            node(0x102, start + attrs)
            + b"".join(encode(child) for child in children)
            + node(0x103, struct.pack("<II", 0xFFFFFFFF, index(tag)))
        )

    body = encode(tree)
    chunks = string_pool(strings, utf8)
    if resource_map:
        chunks += _chunk(0x180, b"", struct.pack("<I", 0))
    return _chunk(3, b"", chunks + body)


def resource_table(types: list[tuple[int, dict]], entry_style: str = "plain") -> bytes:
    """A table with one package 0x7f.

    ``types`` holds ``(type id, {"sdk": n, "locale": code, "entries": [...]})``;
    an entry is None, a string, a bool or a Ref. ``entry_style`` selects the
    plain, sparse, 16-bit offset or compact encoding.
    """
    strings = [
        entry for _id, config in types for entry in config["entries"] if isinstance(entry, str)
    ]
    chunks = b""
    for type_id, config in types:
        body, positions = b"", []
        for entry in config["entries"]:
            if entry is None:
                positions.append(None)
                continue
            positions.append(len(body))
            if isinstance(entry, Ref):
                data_type, data = 1, entry.resource_id
            elif isinstance(entry, bool):
                data_type, data = 0x12, 0xFFFFFFFF if entry else 0
            else:
                data_type, data = 3, strings.index(entry)
            if entry_style == "compact":
                body += struct.pack("<HHI", 0, 0x0008 | data_type << 8, data)
            else:
                body += struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, data_type, data)
        flags, count = 0, len(positions)
        if entry_style == "sparse":
            present = [(i, p) for i, p in enumerate(positions) if p is not None]
            flags, count = 1, len(present)
            offsets = b"".join(struct.pack("<HH", i, p // 4) for i, p in present)
        elif entry_style == "offset16":
            flags = 2
            offsets = b"".join(
                struct.pack("<H", 0xFFFF if p is None else p // 4) for p in positions
            )
            offsets += b"\0" * (-len(offsets) % 4)
        else:
            offsets = b"".join(
                struct.pack("<I", 0xFFFFFFFF if p is None else p) for p in positions
            )
        res_config = struct.pack("<II2s2sIII", 28, 0, config.get("locale", b"\0\0"), b"\0\0", 0, 0, 0)
        res_config += struct.pack("<HH", config.get("sdk", 0), 0)
        header = struct.pack("<BBHII", type_id, flags, 0, count, 20 + 28 + len(offsets))
        chunks += _chunk(0x0201, header + res_config, offsets + body)
    package = _chunk(0x0200, struct.pack("<I", 0x7F) + b"\0" * 276, chunks)
    return _chunk(2, struct.pack("<I", 1), string_pool(strings, utf8=True) + package)


def manifest_xml(application=None, target=None, minimum=None, package="com.example.app", **root):
    sdk = {}
    if minimum is not None:
        sdk["android:minSdkVersion"] = minimum
    if target is not None:
        sdk["android:targetSdkVersion"] = target
    # The decoder declares the android prefix on the first element that uses it.
    attributes = {"package": package, "android:versionCode": 1, **root}
    children = ([("uses-sdk", sdk, [])] if sdk else []) + [("application", application or {}, [])]
    return binary_xml(("manifest", attributes, children), resource_map=True)


def write_apk(path, manifest: bytes, members: dict[str, bytes] | None = None) -> str:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        for name, data in (members or {}).items():
            zf.writestr(name, data)
    return str(path)


def apk_with_config(path, config, target=34, application=None, config_file="res/a1.xml") -> str:
    """An apk whose manifest references ``config`` (a tree, or raw bytes)."""
    attributes = {"android:networkSecurityConfig": Ref(CONFIG_ID), **(application or {})}
    data = config if isinstance(config, bytes) else binary_xml(config)
    table = resource_table([(2, {"entries": [config_file]}), (3, {"entries": ["res/ca.pem"]})])
    return write_apk(
        path,
        manifest_xml(attributes, target=target, minimum=24),
        {"resources.arsc": table, config_file: data},
    )


def bundle_of(path, apks: dict[str, bytes]) -> str:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in apks.items():
            zf.writestr(name, data)
    path.write_bytes(buffer.getvalue())
    return str(path)
