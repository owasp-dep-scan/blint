"""Tests for the ECMA-335 CLR metadata reader (blint.lib.pe_dotnet, W3.1).

Fixture strategy follows the plan's rules:

- Real assemblies from the pe-corpus tier-2/tier-5 directories carry the
  real-artifact assertions (ground rules 22/29); their expected values were
  produced by a spec-based System.Reflection.Metadata dumper on the Windows
  11 ARM64 VM and pasted in the packet commit. Tests skip when the corpus is
  absent so the suite stays green on machines without it.
- Hostile and variant fixtures are built byte-for-byte inline so every cap
  and every malformed cross-reference has a fixture that *exceeds* the cap,
  not one that approaches it (ground rule 33), and every format variant —
  `#~`/`#-`, wide/narrow heap indexes, netmodule, MethodSpec entry point —
  has a fixture (ground rule 10).
- The one exception is the strong-name variants under
  `tests/data/pe/dotnet-strongname/` (W3.4), seven small SDK-built
  assemblies committed as binaries. A real strong-name signature is an RSA
  signature over the assembly with the signature region excluded, so the
  signed/delay-signed/public-signed shapes cannot be synthesized inline
  without reimplementing the signing itself — and a fixture blint's own
  writer produced would be testing blint against blint. Their provenance
  and the script that rebuilds them is
  `tests/scripts/build_strong_name_variants.ps1`; the header-level variants
  of *those* (unmapped RVA, over-cap size, half-declared directory) are
  still patched in, through `_patched_strong_name_directory`.
"""

import base64
import contextlib
import hashlib
import json
import os
import struct
from pathlib import Path

import pytest

from blint.lib import pe_dotnet
from blint.lib.pe_dotnet import (
    ASSEMBLY,
    ASSEMBLY_REF,
    CUSTOM_ATTRIBUTE,
    IMPL_MAP,
    MAX_LISTED_ASSEMBLY_REFS,
    MAX_LISTED_MODULE_REFS,
    MAX_LISTED_PINVOKE,
    MAX_STRING_READ,
    MEMBER_REF,
    METHOD_DEF,
    METHOD_PTR,
    METHOD_SPEC,
    MODULE,
    MODULE_REF,
    TYPE_DEF,
    TYPE_REF,
    parse_metadata_stream,
    parse_pe_dotnet,
    public_key_token,
)

# --------------------------------------------------------------------------
# Fixture builders
# --------------------------------------------------------------------------
# Rows are lists of column values aligned with pe_dotnet.TABLE_SCHEMAS:
# ints for fixed columns, strings/guids/blobs encoded into the heaps,
# ("tbl", n) as the raw rid, ("cod", name) as (tag_table, rid).

SCHEMAS = pe_dotnet.TABLE_SCHEMAS


def _compress_uint(value: int) -> bytes:
    """Compressed unsigned integer encoding (ECMA-335 II.23.2)."""
    if value < 0x80:
        return bytes([value])
    if value <= 0x3FFF:
        return bytes([0x80 | (value >> 8), value & 0xFF])
    if value <= 0x1FFFFFFF:
        return bytes([
            0xC0 | (value >> 24), (value >> 16) & 0xFF,
            (value >> 8) & 0xFF, value & 0xFF,
        ])
    raise ValueError("value does not fit a compressed uint")


class _Heaps:
    """Collects the heap contents while rows are encoded."""

    def __init__(self):
        self.strings = bytearray(b"\x00")
        # Byte 0 of #Blob is the empty blob; real blobs start at offset 1.
        self.blobs = bytearray(b"\x00")
        self.guids = bytearray()
        self.strings_index: dict[bytes, int] = {}
        self.blob_index: dict[bytes, int] = {}

    def intern_string(self, text: str) -> int:
        raw = text.encode("utf-8")
        if raw not in self.strings_index:
            self.strings_index[raw] = len(self.strings)
            self.strings.extend(raw + b"\x00")
        return self.strings_index[raw]

    def intern_blob(self, payload: bytes) -> int:
        # Blob indexes are byte offsets into the heap; offset 0 is the
        # empty blob, which is what an empty payload means.
        if payload == b"":
            return 0
        if payload not in self.blob_index:
            self.blob_index[payload] = len(self.blobs)
            self.blobs.extend(_compress_uint(len(payload)) + payload)
        return self.blob_index[payload]

    def add_guid(self, raw: bytes) -> int:
        self.guids.extend(raw)
        return len(self.guids) // 16


def _coded_index(name: str, tag_table, rid: int, row_counts) -> int:
    tables, tag_bits = pe_dotnet.CODED_INDEXES[name]
    del row_counts  # width selection happens in the layout pass, not here
    if tag_table is None:
        # The null link (e.g. TypeDef.Extends for Object-only types) is
        # encoded as zero: tag slot 0, rid 0.
        return 0
    tag = tables.index(tag_table)
    return (rid << tag_bits) | tag


def _narrow(index: int) -> int:
    """Index for the builder's narrow first pass, clamped so it can finish.

    Pass one encodes every heap index as two bytes to discover whether any
    of them needs four; an index past 0xFFFF made ``struct.pack`` raise
    before that discovery could be acted on, so the builder could not
    construct a fixture with a heap larger than 64 KB — the wide-index path
    it claims to support. The clamped byte is never read: ``wide_used`` is
    set by the same branch, and pass two re-encodes the whole stream.
    """
    return min(index, 0xFFFF)


def build_metadata_stream(
    tables: dict[int, list[list]],
    *,
    version: str = "v4.0.30319",
    stream_name: str = "#~",
    cli_flags: int = 0x1,
    entry_point_token: int | None = None,
    extra_streams: dict[str, bytes] | None = None,
    include_streams: tuple[str, ...] | None = None,
    stream_count_override: int | None = None,
    version_area_override: int | None = None,
) -> bytes:
    """Build one complete metadata region (root + streams) for tests.

    Index widths follow the same rule the reader assumes, so a fixture only
    exercises the wide path when its row counts or heaps genuinely demand
    it. Hostile overrides (bad signatures, forged stream counts, streams
    outside the region) are applied by the tests after building.
    """
    heaps = _Heaps()
    row_counts = {t: len(rows) for t, rows in tables.items()}
    # Layout: per-table row byte width, tables in ascending id order.
    widths: dict[int, int] = {}
    offsets: dict[int, int] = {}
    row_pos = 0
    for table in sorted(tables):
        columns = SCHEMAS[table]
        row_size = 0
        for column in columns:
            kind = column[0]
            if kind in ("u1", "pad"):
                row_size += 1
            elif kind == "u2":
                row_size += 2
            elif kind == "u4":
                row_size += 4
            elif kind in ("str", "guid", "blob"):
                # Wide when the final heap demands it; decided after
                # encoding, so encode rows first then patch if needed. The
                # common case fits 2 bytes; tests that need the wide path
                # force it via the heaps (a >64KB heap or >0xFFFF rows).
                row_size += 2
            elif kind == "tbl":
                row_size += 2 if row_counts.get(column[1], 0) <= 0xFFFF else 4
            elif kind == "cod":
                tables_, tag_bits = pe_dotnet.CODED_INDEXES[column[1]]
                max_rows = max(
                    (row_counts.get(t, 0) for t in tables_ if t is not None),
                    default=0,
                )
                row_size += 2 if max_rows <= (0xFFFF >> tag_bits) else 4
        widths[table] = row_size
        offsets[table] = row_pos
        row_pos += row_size * row_counts[table]

    # Encode rows.
    encoded: dict[int, bytearray] = {t: bytearray() for t in tables}
    wide_used = {"str": False, "blob": False, "guid": False}
    # Heap indexes resolved during pass one, in encode order, so pass two
    # can re-emit them four bytes wide without interning again — #GUID in
    # particular appends on every add and would grow a second time.
    heap_indexes: dict[int, list[int]] = {t: [] for t in tables}
    for table in sorted(tables):
        columns = SCHEMAS[table]
        for row in tables[table]:
            for column, value in zip(columns, row):
                kind = column[0]
                if kind == "u1":
                    encoded[table].append(value)
                elif kind == "u2":
                    encoded[table] += struct.pack("<H", value)
                elif kind == "u4":
                    encoded[table] += struct.pack("<I", value)
                elif kind == "pad":
                    encoded[table] += b"\x00"
                elif kind == "str":
                    idx = heaps.intern_string(value)
                    if idx > 0xFFFF:
                        wide_used["str"] = True
                    heap_indexes[table].append(idx)
                    encoded[table] += struct.pack("<H", _narrow(idx))
                elif kind == "blob":
                    idx = heaps.intern_blob(value)
                    if idx > 0xFFFF:
                        wide_used["blob"] = True
                    heap_indexes[table].append(idx)
                    encoded[table] += struct.pack("<H", _narrow(idx))
                elif kind == "guid":
                    idx = heaps.add_guid(value)
                    if idx > 0xFFFF:
                        wide_used["guid"] = True
                    heap_indexes[table].append(idx)
                    encoded[table] += struct.pack("<H", _narrow(idx))
                elif kind == "tbl":
                    encoded[table] += struct.pack(
                        "<H" if row_counts.get(column[1], 0) <= 0xFFFF else "<I",
                        value,
                    )
                elif kind == "cod":
                    tag_table, rid = value
                    raw = _coded_index(column[1], tag_table, rid, row_counts)
                    tables_, tag_bits = pe_dotnet.CODED_INDEXES[column[1]]
                    max_rows = max(
                        (row_counts.get(t, 0) for t in tables_ if t is not None),
                        default=0,
                    )
                    wide = max_rows > (0xFFFF >> tag_bits)
                    encoded[table] += struct.pack("<I" if wide else "<H", raw)

    # Wide heaps re-encode: rebuild every index column at 4 bytes when any
    # index overflowed (matching HeapSizes semantics). The simple route:
    # only reached by tests that pass wide_heaps explicitly.
    heapsizes = 0
    if wide_used["str"]:
        heapsizes |= 0x01
    if wide_used["guid"]:
        heapsizes |= 0x02
    if wide_used["blob"]:
        heapsizes |= 0x04
    if heapsizes:
        # Re-encode all rows with 4-byte heap indexes.
        heapsizes_tables = {
            t: [
                [
                    _wide_value(c, v, heaps)
                    for c, v in zip(SCHEMAS[t], row)
                ]
                for row in tables[t]
            ]
            for t in tables
        }
        widths2, offsets2 = {}, {}
        row_pos2 = 0
        for t in sorted(tables):
            row_size = 0
            for column in SCHEMAS[t]:
                kind = column[0]
                if kind in ("u1", "pad"):
                    row_size += 1
                elif kind == "u2":
                    row_size += 2
                elif kind == "u4":
                    row_size += 4
                elif kind == "str":
                    row_size += 4 if heapsizes & 0x01 else 2
                elif kind == "guid":
                    row_size += 4 if heapsizes & 0x02 else 2
                elif kind == "blob":
                    row_size += 4 if heapsizes & 0x04 else 2
                elif kind == "tbl":
                    row_size += 2 if row_counts.get(column[1], 0) <= 0xFFFF else 4
                elif kind == "cod":
                    tables_, tag_bits = pe_dotnet.CODED_INDEXES[column[1]]
                    max_rows = max(
                        (row_counts.get(t, 0) for t in tables_ if t is not None),
                        default=0,
                    )
                    row_size += 2 if max_rows <= (0xFFFF >> tag_bits) else 4
            widths2[t] = row_size
            offsets2[t] = row_pos2
            row_pos2 += row_size * row_counts[t]
        encoded = {t: bytearray() for t in tables}
        pending = {t: iter(heap_indexes[t]) for t in tables}
        for t in sorted(tables):
            for row in heapsizes_tables[t]:
                for column, value in zip(SCHEMAS[t], row):
                    kind = column[0]
                    if kind == "u1":
                        encoded[t].append(value)
                    elif kind == "u2":
                        encoded[t] += struct.pack("<H", value)
                    elif kind == "u4":
                        encoded[t] += struct.pack("<I", value)
                    elif kind == "pad":
                        encoded[t] += b"\x00"
                    elif kind in ("str", "blob", "guid"):
                        # The index pass one resolved, re-emitted at the
                        # width *this* heap's HeapSizes bit declares.
                        # Packing ``value`` here emitted the row's raw
                        # Python object and raised on the first wide
                        # fixture ever built; widening every heap column
                        # whenever any one overflowed then made the rows
                        # wider than the header said they were.
                        bit = {"str": 0x01, "guid": 0x02, "blob": 0x04}[kind]
                        encoded[t] += struct.pack(
                            "<I" if heapsizes & bit else "<H", next(pending[t])
                        )
                    elif kind == "tbl":
                        encoded[t] += struct.pack(
                            "<H" if row_counts.get(column[1], 0) <= 0xFFFF else "<I",
                            value,
                        )
                    elif kind == "cod":
                        tag_table, rid = value
                        raw = _coded_index(column[1], tag_table, rid, row_counts)
                        tables_, tag_bits = pe_dotnet.CODED_INDEXES[column[1]]
                        max_rows = max(
                            (row_counts.get(x, 0) for x in tables_ if x is not None),
                            default=0,
                        )
                        wide = max_rows > (0xFFFF >> tag_bits)
                        encoded[t] += struct.pack("<I" if wide else "<H", raw)
        widths, offsets = widths2, offsets2

    # Assemble the table stream: header (24 bytes) + row counts + rows.
    valid_mask = sum(1 << t for t in tables)
    sorted_mask = 0
    body = bytearray()
    body += struct.pack("<IBBBB", 0, 2, 0, heapsizes, 1)
    body += struct.pack("<QQ", valid_mask, sorted_mask)
    for t in sorted(tables):
        body += struct.pack("<I", row_counts[t])
    for t in sorted(tables):
        body += encoded[t]
    tables_stream = bytes(body)

    # Assemble the metadata root with 4-byte-aligned stream headers.
    stream_defs: list[tuple[str, bytes]] = [(stream_name, tables_stream)]
    if include_streams is None:
        include_streams = ("#Strings", "#US", "#GUID", "#Blob")
    stream_payloads: dict[str, bytes] = {
        "#Strings": bytes(heaps.strings),
        "#US": b"\x00",
        "#GUID": bytes(heaps.guids),
        "#Blob": bytes(heaps.blobs),
    }
    stream_payloads.update(extra_streams or {})
    for name in include_streams:
        if name in stream_payloads:
            stream_defs.append((name, stream_payloads[name]))

    version_area = version.encode() + b"\x00"
    version_area += b"\x00" * (-len(version_area) % 4)
    if version_area_override is not None:
        version_area = b"\x00" * version_area_override
    header_size = 16 + len(version_area) + 4
    # Place stream data after all headers, 4-aligned.
    data_start = header_size + 8 * len(stream_defs) + sum(
        len(n) + 1 + (-(header_size + 8 * len(stream_defs) + sum(
            len(n2) + 1 for n2, _ in stream_defs[:i]
        ) + len(n)) % 4)
        for i, (n, _) in enumerate(stream_defs)
    )
    data_start = (data_start + 3) & ~3
    stream_headers = bytearray()
    running = data_start
    for name, payload in stream_defs:
        offset = running
        stream_headers += struct.pack("<II", offset, len(payload))
        stream_headers += name.encode() + b"\x00"
        pad = -(len(stream_headers)) % 4
        stream_headers += b"\x00" * pad
        running = offset + len(payload)
        running += (-running) % 4
    region = bytearray()
    region += struct.pack("<IHHII", pe_dotnet.METADATA_SIGNATURE, 1, 1, 0,
                          len(version_area))
    region += version_area
    region += struct.pack("<HH", 0, len(stream_defs))
    if stream_count_override is not None:
        region[-2:] = struct.pack("<H", stream_count_override)
    region += stream_headers
    while len(region) < data_start:
        region += b"\x00"
    for name, payload in stream_defs:
        region += payload
        region += b"\x00" * ((-len(payload)) % 4)
    out = RegionBytes(region)
    out.cli_flags = cli_flags
    out.entry_point_token = entry_point_token
    return out


class RegionBytes(bytes):
    """A built region that remembers the CLI-header facts for parse_region."""

    cli_flags: int = 0
    entry_point_token: int | None = None
    strong_name_signature: tuple | None = None


def parse_region(region: bytes, **kwargs) -> dict:
    # CLI-header facts live outside the metadata region; the builder stashes
    # them on the region so unit tests read like the real caller.
    if "cli_flags_value" not in kwargs:
        kwargs["cli_flags_value"] = getattr(region, "cli_flags", 0)
    if "entry_point_token" not in kwargs:
        kwargs["entry_point_token"] = getattr(region, "entry_point_token", None)
    if "strong_name_signature" not in kwargs:
        kwargs["strong_name_signature"] = getattr(
            region, "strong_name_signature", None
        )
    return parse_metadata_stream(region, **kwargs)


def _wide_value(column, value, heaps):
    """Convert an interned index to its wide placeholder during re-encode."""
    # The builder re-encodes from the logical row values; wide encoding
    # resolves through the same heaps, so the value is unchanged here and
    # the width comes from the schema pass.
    return value


def make_assembly(
    *,
    name="TestLib",
    version=(1, 2, 3, 4),
    culture="neutral",
    key_blob=None,
    hash_alg=0x8004,
    cli_flags=0x9,
    refs=None,
    module_refs=None,
    pinvoke=None,
    target_framework=None,
    entry_point_token=None,
    stream_name="#~",
    extra_tables=None,
    ivt=None,
    delay_sign=None,
    strong_name_signature=None,
    **builder_kwargs,
):
    """A complete, well-formed synthetic assembly metadata region.

    ``ivt`` adds InternalsVisibleToAttribute rows (the raw constructor
    strings), ``delay_sign`` an AssemblyDelaySignAttribute row (None: no
    row, the shape every Roslyn build ships), and ``strong_name_signature``
    the CLI header's directory facts the real caller reads from the file.
    """
    key_blob = key_blob if key_blob is not None else bytes(range(8))
    tables: dict[int, list[list]] = {}
    tables[MODULE] = [[0, "TestLib.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    type_ref_rows = []
    if target_framework:
        # TypeRef for System.Runtime.Versioning.TargetFrameworkAttribute,
        # a MemberRef for its ctor, and the CustomAttribute row.
        type_ref_rows.append([
            (pe_dotnet.ASSEMBLY_REF, 1),  # ResolutionScope: AssemblyRef rid 1
            "TargetFrameworkAttribute",
            "System.Runtime.Versioning",
        ])
    ivt_typeref_rids: list[int] = []
    for _spec in ivt or []:
        ivt_typeref_rids.append(len(type_ref_rows) + 1)
        type_ref_rows.append([
            (pe_dotnet.ASSEMBLY_REF, 1),
            "InternalsVisibleToAttribute",
            "System.Runtime.CompilerServices",
        ])
    delay_typeref_rid = None
    if delay_sign is not None:
        delay_typeref_rid = len(type_ref_rows) + 1
        type_ref_rows.append([
            (pe_dotnet.ASSEMBLY_REF, 1),
            "AssemblyDelaySignAttribute",
            "System.Reflection",
        ])
    tables[TYPE_REF] = type_ref_rows or [[(pe_dotnet.ASSEMBLY_REF, 1), "System", "System"]]
    tables[TYPE_DEF] = [[
        0, "Program", "", (None, 0), 1, 1,
    ]]
    tables[METHOD_DEF] = [[0x0, 0, 0, "Main", b"", 1]]
    attr_blob = None
    if target_framework:
        payload = struct.pack("<H", 1) + _compress_uint(len(target_framework)) + target_framework.encode()
        attr_blob = payload
    tables[ASSEMBLY] = [[
        hash_alg, *version, 0, key_blob, name, culture,
    ]]
    tables[ASSEMBLY_REF] = [
        [1, 0, 0, 0, 0, b"\x00" * 8, "System.Runtime", "neutral", b""]
    ]
    if refs is not None:
        tables[ASSEMBLY_REF] = [
            [v[1][0], v[1][1], v[1][2], v[1][3], 0, v[2], v[0], "neutral", b""]
            for v in refs
        ]
    tables[MODULE_REF] = [[n] for n in (module_refs or [])]
    impl_rows = []
    for entry in pinvoke or []:
        module_rid = (module_refs or []).index(entry["module"]) + 1
        impl_rows.append([
            0x0,
            (METHOD_DEF, entry["method_rid"]),
            entry["entry_point"],
            module_rid,
        ])
    tables[IMPL_MAP] = impl_rows
    attribute_rows = []
    if target_framework:
        blob_value = attr_blob
        attribute_rows.append([
            (pe_dotnet.TYPE_DEF, 1),
            (MEMBER_REF, 1),
            blob_value,
        ])
        tables[MEMBER_REF] = [[(TYPE_REF, 1), ".ctor", b""]]
    memberref_rows = []
    if ivt:
        for rid_offset, spec in enumerate(ivt):
            payload = struct.pack("<H", 1) + _compress_uint(len(spec)) + spec.encode()
            # Each IVT ctor sits on its own TypeRef row (one MemberRef per
            # row keeps rids 1:1 with type_ref_rows, matching how the
            # builder numbered ivt_typeref_rids above).
            memberref_rows.append([(TYPE_REF, ivt_typeref_rids[rid_offset]), ".ctor", b""])
            attribute_rows.append([
                (ASSEMBLY, 1),
                (MEMBER_REF, 1 + rid_offset + (1 if target_framework else 0)),
                payload,
            ])
    if delay_sign is not None:
        memberref_rows.append([(TYPE_REF, delay_typeref_rid), ".ctor", b""])
        attribute_rows.append([
            (ASSEMBLY, 1),
            (MEMBER_REF, 1 + len(ivt or []) + (1 if target_framework else 0)),
            b"\x01\x00" + (b"\x01" if delay_sign else b"\x00"),
        ])
    if memberref_rows:
        base = tables.get(MEMBER_REF, [])
        tables[MEMBER_REF] = base + memberref_rows
    if attribute_rows:
        tables[CUSTOM_ATTRIBUTE] = attribute_rows
    else:
        tables[CUSTOM_ATTRIBUTE] = []
    for t, rows in (extra_tables or {}).items():
        tables[t] = rows
    region = build_metadata_stream(
        tables,
        stream_name=stream_name,
        cli_flags=cli_flags,
        **builder_kwargs,
    )
    region.strong_name_signature = strong_name_signature
    return region


def find_stream(region: bytearray, want: str):
    """(header_pos, data_offset, size) for one stream, for in-place patches.

    header_pos is the position of the (offset, size) pair inside the region,
    so tests can patch the fields in place.
    """
    sig = region.find(b"BSJB")
    valen = struct.unpack_from("<I", region, sig + 12)[0]
    pos = sig + 16 + valen + 4
    count = struct.unpack_from("<H", region, pos - 2)[0]
    for _ in range(count):
        header_pos = pos
        offset, size = struct.unpack_from("<II", region, pos)
        pos += 8
        nul = region.index(b"\x00", pos)
        name = bytes(region[pos:nul]).decode("ascii")
        pos = nul + 1
        pos += (-(pos - sig)) % 4
        if name == want:
            return header_pos, offset, size
    raise AssertionError(f"stream {want} not found")


# --------------------------------------------------------------------------
# Unit fixtures: identity, refs, pinvoke, entry point
# --------------------------------------------------------------------------


def test_minimal_assembly_identity():
    region = make_assembly(name="TestLib", version=(1, 2, 3, 4))
    block = parse_region(region)
    assert block["parse_status"] == "parsed"
    assert block["runtime_version"] == "v4.0.30319"
    assert block["cli_flags"] == ["ILONLY", "STRONGNAMESIGNED"]
    assert block["cli_flags_value"] == 0x9
    asm = block["assembly"]
    assert asm["name"] == "TestLib"
    assert asm["version"] == "1.2.3.4"
    assert asm["culture"] == "neutral"
    assert asm["public_key_token"] == bytes(range(8)).hex()
    assert asm["hash_algorithm"] == "SHA1"
    assert asm["hash_algorithm_id"] == 0x8004
    assert asm["mvid"] == "01010101-0101-0101-0101-010101010101"
    assert block["assembly_refs"] == [
        {
            "name": "System.Runtime",
            "version": "1.0.0.0",
            "culture": "neutral",
            "public_key_token": "00" * 8,
        }
    ]
    assert block["counts"]["assembly"] == 1


def test_public_key_token_full_key_math():
    # A full public key blob: the token is the low 8 bytes of SHA-1,
    # reversed — asserted against the direct computation and against a
    # fixed vector so the math cannot drift.
    key = bytes(range(160))
    expected = hashlib.sha1(key).digest()[-8:][::-1].hex()
    assert public_key_token(key) == expected
    assert public_key_token(key) == "473c444ebb4661a5"
    # An 8-byte blob IS the token; shorter/absent blobs are not tokens.
    assert public_key_token(key[:8]) == key[:8].hex()
    assert public_key_token(b"\x01\x02\x03") is None
    assert public_key_token(None) is None
    assert public_key_token(b"") is None


def test_full_key_and_token_blob_agree():
    key = b"\x11" * 64
    token = hashlib.sha1(key).digest()[-8:][::-1]
    region_full = make_assembly(key_blob=key)
    region_token = make_assembly(key_blob=token)
    full = parse_region(region_full)["assembly"]["public_key_token"]
    tok = parse_region(region_token)["assembly"]["public_key_token"]
    assert full == tok == token.hex()


def test_target_framework_attribute():
    region = make_assembly(target_framework=".NETFramework,Version=v4.5")
    block = parse_region(region)
    assert block["target_framework"] == ".NETFramework,Version=v4.5"
    assert block["parse_status"] == "parsed"


def test_netmodule_has_no_assembly_identity():
    # IL_LIBRARY with no Assembly table rows: the identity block stays
    # absent (there is no assembly) while module facts still parse.
    tables = pe_dotnet_test_tables_without_assembly()
    block = parse_region(tables)
    assert "assembly" not in block
    assert block["counts"]["assembly"] == 0
    assert "IL_LIBRARY" in block["cli_flags"]
    assert block["assembly_refs"]


def pe_dotnet_test_tables_without_assembly():
    region_tables: dict[int, list[list]] = {}
    region_tables[MODULE] = [[0, "mod.netmodule", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    region_tables[TYPE_REF] = [[(pe_dotnet.ASSEMBLY_REF, 1), "System", "System"]]
    region_tables[ASSEMBLY_REF] = [[
        1, 0, 0, 0, 0, b"\x00" * 8, "System.Runtime", "neutral", b"",
    ]]
    return build_metadata_stream(region_tables, cli_flags=0x1 | 0x4)


def test_hash_stream_variant():
    # The uncompressed `#-` stream parses identically and is recorded.
    region = make_assembly(stream_name="#-")
    block = parse_region(region)
    assert block["table_stream"] == "#-"
    assert block["assembly"]["name"] == "TestLib"
    assert block["parse_status"] == "parsed"


def test_native_entrypoint_is_not_resolved_as_token():
    region = make_assembly(cli_flags=0x9 | 0x10, entry_point_token=0x000044F0)
    block = parse_region(region, entry_point_token=0x000044F0)
    assert block["entry_point"] == {"token": "0x000044f0", "kind": "native"}


def test_entry_point_methoddef_resolves_type_and_method():
    region = make_assembly(entry_point_token=0x06000001)
    block = parse_region(region, entry_point_token=0x06000001)
    assert block["entry_point"] == {
        "token": "0x06000001",
        "method": "Main",
        "type": "Program",
    }


def test_entry_point_through_methodptr_indirection():
    # Unsorted `#-` images carry MethodPtr tables: a TypeDef's MethodList
    # indexes MethodPtr rows that redirect to the real MethodDef rows. The
    # declaring-type walk must follow the indirection.
    tables: dict[int, list[list]] = {}
    tables[MODULE] = [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    tables[TYPE_DEF] = [[0, "Program", "", (None, 0), 1, 1]]
    tables[METHOD_DEF] = [
        [0, 0, 0, "Other", b"", 1],
        [0, 0, 0, "Main", b"", 1],
    ]
    tables[METHOD_PTR] = [[2]]
    tables[ASSEMBLY_REF] = []
    region = build_metadata_stream(tables, stream_name="#-")
    block = parse_region(region, entry_point_token=0x06000002)
    assert block["entry_point"] == {
        "token": "0x06000002",
        "method": "Main",
        "type": "Program",
    }
    assert block["table_stream"] == "#-"


def test_entry_point_methodspec_resolves_through():
    tables: dict[int, list[list]] = {}
    tables[MODULE] = [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    tables[TYPE_DEF] = [[0, "Program", "", (None, 0), 1, 1]]
    tables[METHOD_DEF] = [[0, 0, 0, "Main", b"", 1]]
    tables[METHOD_SPEC] = [[(METHOD_DEF, 1), b""]]
    tables[ASSEMBLY_REF] = []
    region = build_metadata_stream(tables)
    block = parse_region(region, entry_point_token=0x2B000001)
    assert block["entry_point"] == {
        "token": "0x2b000001",
        "method": "Main",
        "type": "Program",
    }


def test_entry_point_unresolved_names_the_gap():
    # Token points past the MethodDef table: the token (a CLI-header fact)
    # stays, the resolution is named, nothing is invented.
    region = make_assembly(entry_point_token=0x06000FFF)
    block = parse_region(region, entry_point_token=0x06000FFF)
    assert block["entry_point"] == {"token": "0x06000fff"}
    assert "entry_point_unresolved" in block["degradations"]
    assert block["parse_status"] == "partial"


def test_pinvoke_surface():
    region = make_assembly(
        module_refs=["kernel32.dll", "advapi32.dll"],
        pinvoke=[
            {"module": "kernel32.dll", "entry_point": "CreateFileW",
             "method_rid": 1},
            {"module": "advapi32.dll", "entry_point": "RegOpenKeyW",
             "method_rid": 1},
        ],
    )
    block = parse_region(region)
    assert block["module_refs"] == ["kernel32.dll", "advapi32.dll"]
    entries = block["pinvoke"]
    assert {e["module"] for e in entries} == {"kernel32.dll", "advapi32.dll"}
    assert {e["entry_point"] for e in entries} == {
        "CreateFileW", "RegOpenKeyW",
    }
    assert all(e["method"] == "Main" for e in entries)
    assert block["counts"]["implmap"] == 2
    assert block["counts"]["module_ref"] == 2


def test_pinvoke_empty_import_name_skipped():
    # The mixed-mode C++/CLI shape: ImplMap rows whose ImportName is the
    # empty string are not P/Invoke entries (the Windows oracle skips
    # Name.IsNil rows) but they do count in counts.implmap.
    tables: dict[int, list[list]] = {}
    tables[MODULE] = [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    tables[TYPE_DEF] = [[0, "T", "", (None, 0), 1, 1]]
    tables[METHOD_DEF] = [
        [0, 0, 0, "Real", b"", 1],
        [0, 0, 0, "NativeThunk", b"", 1],
    ]
    tables[MODULE_REF] = [[""], ["KERNEL32.dll"]]
    tables[IMPL_MAP] = [
        [0, (METHOD_DEF, 1), "DecodePointer", 2],
        [0x240, (METHOD_DEF, 2), "", 1],
    ]
    tables[ASSEMBLY_REF] = []
    region = build_metadata_stream(tables)
    block = parse_region(region)
    assert block["counts"]["implmap"] == 2
    assert [e["entry_point"] for e in block["pinvoke"]] == ["DecodePointer"]


def test_parse_is_deterministic():
    region = make_assembly(target_framework=".NETCoreApp,Version=v8.0")
    first = parse_region(region)
    second = parse_region(region)
    assert first == second


# --------------------------------------------------------------------------
# Hostile fixtures: every cap is exceeded, not approached (rule 33)
# --------------------------------------------------------------------------


def test_assembly_refs_cap_exceeded():
    refs = [(f"Lib{i}", (1, 0, 0, 0), b"\x00" * 8) for i in range(MAX_LISTED_ASSEMBLY_REFS + 76)]
    region = make_assembly(refs=refs)
    block = parse_region(region)
    assert block["counts"]["assembly_ref"] == len(refs)
    assert len(block["assembly_refs"]) == MAX_LISTED_ASSEMBLY_REFS
    assert "assembly_refs_listed_capped" in block["degradations"]
    assert block["parse_status"] == "partial"


def test_module_refs_cap_exceeded():
    tables: dict[int, list[list]] = {}
    tables[MODULE] = [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    tables[ASSEMBLY_REF] = []
    tables[MODULE_REF] = [[f"native{i}.dll"] for i in range(MAX_LISTED_MODULE_REFS + 44)]
    region = build_metadata_stream(tables)
    block = parse_region(region)
    assert block["counts"]["module_ref"] == MAX_LISTED_MODULE_REFS + 44
    assert len(block["module_refs"]) == MAX_LISTED_MODULE_REFS
    assert "module_refs_listed_capped" in block["degradations"]


def test_pinvoke_cap_exceeded():
    tables: dict[int, list[list]] = {}
    tables[MODULE] = [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    tables[TYPE_DEF] = [[0, "T", "", (None, 0), 1, 1]]
    tables[METHOD_DEF] = [[0, 0, 0, "M", b"", 1]]
    tables[ASSEMBLY_REF] = []
    tables[MODULE_REF] = [["native.dll"]]
    tables[IMPL_MAP] = [
        [0, (METHOD_DEF, 1), f"Proc{i}", 1]
        for i in range(MAX_LISTED_PINVOKE + 88)
    ]
    region = build_metadata_stream(tables)
    block = parse_region(region)
    assert block["counts"]["implmap"] == MAX_LISTED_PINVOKE + 88
    assert len(block["pinvoke"]) == MAX_LISTED_PINVOKE
    assert "pinvoke_listed_capped" in block["degradations"]


def test_long_string_truncated_by_cap():
    # A name longer than MAX_STRING_READ with a proper NUL: the refusal is
    # named as a cap truncation, and the returned value is the truncated
    # prefix — never silence, never the full forged name.
    tables: dict[int, list[list]] = {}
    long_name = "N" * (MAX_STRING_READ * 2)
    tables[MODULE] = [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    tables[ASSEMBLY_REF] = []
    tables[ASSEMBLY] = [[0x8004, 1, 0, 0, 0, 0, b"\x00" * 8, long_name, "neutral"]]
    region = build_metadata_stream(tables)
    block = parse_region(region)
    assert "strings_entry_truncated_by_cap" in block["degradations"]
    assert block["assembly"]["name"] == "N" * MAX_STRING_READ
    assert block["parse_status"] == "partial"


def test_unterminated_string_named():
    # An entry whose bytes run to the heap's end with no NUL at all.
    from blint.lib.pe_dotnet import _Degradations, _HeapReader

    degr = _Degradations()
    heap = bytearray(b"\x00abc")  # entry at index 1 runs off the heap end
    reader = _HeapReader(bytes(heap), 0, len(heap), degr)
    value = reader.string(1)
    assert value == "abc"
    assert "strings_entry_unterminated" in degr.sorted()


def test_forged_row_counts_exceed_stream():
    # 5000 declared AssemblyRef rows in a stream that holds one: the counts
    # for the dropped tables are absent, assembly_refs is absent (not an
    # empty list), and the refusal is named.
    tables: dict[int, list[list]] = {}
    tables[MODULE] = [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    tables[ASSEMBLY_REF] = [[1, 0, 0, 0, 0, b"\x00" * 8, "System.Runtime", "neutral", b""]]
    region = bytearray(build_metadata_stream(tables))
    header_pos, _, _ = find_stream(region, "#~")
    # Locate the row-count array: table-stream header is 24 bytes, starting
    # at the stream's data offset.
    sig = region.find(b"BSJB")
    data_offset = struct.unpack_from("<I", region, header_pos)[0]
    mask = int.from_bytes(region[sig + data_offset + 8:sig + data_offset + 16],
                          "little")
    assert mask & (1 << MODULE) and mask & (1 << ASSEMBLY_REF)
    counts_at = sig + data_offset + 24
    # Row counts are written in ascending table order: MODULE first, then
    # ASSEMBLY_REF.
    region[counts_at + 4:counts_at + 8] = struct.pack("<I", 5000)
    block = parse_region(bytes(region))
    assert "tables_exceed_stream" in block["degradations"]
    assert "table_unreadable:0x23" in block["degradations"]
    assert block["parse_status"] == "partial"
    assert "assembly_refs" not in block
    assert "assembly_ref" not in block.get("counts", {})


def test_stream_outside_region_refused():
    region = bytearray(make_assembly())
    header_pos, _, size = find_stream(region, "#Strings")
    # Point #Strings far outside the metadata region: the stream is refused
    # by name, the heaps it carries are missing, and the refusal does not
    # read as "this assembly has no names".
    struct.pack_into("<I", region, header_pos, 0xFFFFFF)
    block = parse_region(bytes(region))
    assert "stream_out_of_range:#Strings" in block["degradations"]
    assert "strings_heap_missing" in block["degradations"]
    assert block["parse_status"] == "partial"
    assert "assembly_name_unreadable" in block["degradations"]
    assert "name" not in block.get("assembly", {})


def test_bad_signature_malformed():
    region = bytearray(make_assembly())
    region[region.find(b"BSJB")] = 0x00
    block = parse_region(bytes(region))
    assert block["parse_status"] == "malformed"
    assert "metadata_signature_invalid" in block["degradations"]
    assert "assembly" not in block


def test_forged_version_length_malformed():
    region = bytearray(make_assembly())
    sig = region.find(b"BSJB")
    struct.pack_into("<I", region, sig + 12, 0xFFFFFFF0)
    block = parse_region(bytes(region))
    assert block["parse_status"] == "malformed"
    assert "metadata_version_length_invalid" in block["degradations"]


def test_forged_stream_count_capped():
    region = make_assembly(stream_count_override=200)
    block = parse_region(region)
    assert "stream_count_capped" in block["degradations"]
    assert block["parse_status"] == "partial"


def test_string_index_out_of_range_named():
    from blint.lib.pe_dotnet import _Degradations, _HeapReader

    degr = _Degradations()
    reader = _HeapReader(b"\x00ok\x00", 0, 4, degr)
    assert reader.string(0) == ""
    assert reader.string(99) is None
    assert "strings_index_out_of_range" in degr.sorted()


def test_blob_overrun_named():
    from blint.lib.pe_dotnet import _Degradations, _HeapReader

    degr = _Degradations()
    # Blob at index 1: 2-byte compressed length 0xFFFF but only 4 bytes
    # follow — the length exceeds the heap, and the reader says so.
    heap = b"\x00" + bytes([0xBF, 0xFF, 1, 2])
    reader = _HeapReader(heap, 0, len(heap), degr)
    assert reader.blob(1) is None
    assert "blob_length_exceeds_heap" in degr.sorted()
    # A length beyond the 64KB cap with room to spare: named as a cap hit.
    degr2 = _Degradations()
    prefix = _compress_uint(pe_dotnet.MAX_BLOB_READ + 1)
    heap2 = b"\x00" + prefix + b"\x00" * 8
    reader2 = _HeapReader(heap2, 0, len(heap2), degr2)
    assert reader2.blob(1) is None
    assert "blob_length_exceeds_cap" in degr2.sorted()


def test_guid_out_of_range_named():
    from blint.lib.pe_dotnet import _Degradations, _HeapReader

    degr = _Degradations()
    reader = _HeapReader(b"\x01" * 16, 0, 16, degr)
    assert reader.guid(1) == b"\x01" * 16
    assert reader.guid(2) is None
    assert "guid_index_out_of_range" in degr.sorted()


def test_us_heap_reads_structurally():
    from blint.lib.pe_dotnet import _Degradations, _HeapReader

    degr = _Degradations()
    payload = "Hello".encode("utf-16-le") + b"\x01"
    heap = b"\x00" + _compress_uint(len(payload)) + payload
    reader = _HeapReader(heap, 0, len(heap), degr)
    assert reader.us_string_bytes(1) == "Hello".encode("utf-16-le")
    # A length running past the heap is named, not clipped silently.
    heap2 = b"\x00" + _compress_uint(400) + b"\x41"
    reader2 = _HeapReader(heap2, 0, len(heap2), degr)
    assert reader2.us_string_bytes(1) is None
    assert "us_length_exceeds_heap" in degr.sorted()


def test_both_table_streams_degrades_and_prefers_tilde():
    # A region carrying both #~ and #-: the compressed stream wins, the
    # anomaly is named, and the block still parses.
    tables: dict[int, list[list]] = {}
    tables[MODULE] = [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]]
    tables[ASSEMBLY_REF] = []
    base = build_metadata_stream(tables, include_streams=())
    _, _, ts_size = find_stream(bytearray(base), "#~")
    sig = base.find(b"BSJB")
    ts_offset = struct.unpack_from(
        "<I", base, find_stream(bytearray(base), "#~")[0]
    )[0]
    tables_stream = base[sig + ts_offset:sig + ts_offset + ts_size]
    region = build_metadata_stream(
        tables,
        extra_streams={"#-": tables_stream},
        include_streams=("#Strings", "#US", "#GUID", "#Blob", "#-"),
    )
    block = parse_region(region)
    assert "both_table_streams_present" in block["degradations"]
    assert "table_stream" not in block  # #~ won; the marker is for #- only
    assert "assembly_refs" not in block  # zero refs: key absent, not []
    assert block["parse_status"] == "partial"


def test_unknown_table_stops_layout():
    # Valid bit 0x30 (a portable-PDB table) set: the reader refuses to size
    # rows for tables it has no schema for, names the table, and keeps
    # everything before it readable rather than guessing row widths.
    region = bytearray(make_assembly())
    header_pos, data_offset, _ = find_stream(region, "#~")
    del header_pos
    sig = region.find(b"BSJB")
    tables_abs = sig + data_offset
    # Insert a consistent 4-byte row count for the unknown table after the
    # declared tables' counts; every later stream's data moves with it, so
    # their declared offsets shift too.
    mask = int.from_bytes(region[tables_abs + 8:tables_abs + 16], "little")
    declared = sum(1 for i in range(64) if mask & (1 << i))
    counts_end = tables_abs + 24 + 4 * declared
    region[counts_end:counts_end] = struct.pack("<I", 0)
    mask |= 1 << 0x30
    region[tables_abs + 8:tables_abs + 16] = struct.pack("<Q", mask)
    # Shift every stream that starts at or after the insertion point.
    valen = struct.unpack_from("<I", region, sig + 12)[0]
    pos = sig + 16 + valen + 4
    count = struct.unpack_from("<H", region, pos - 2)[0]
    for _ in range(count):
        offset = struct.unpack_from("<I", region, pos)[0]
        if offset >= counts_end - sig:
            struct.pack_into("<I", region, pos, offset + 4)
        pos += 8
        nul = region.index(b"\x00", pos)
        pos = nul + 1
        pos += (-(pos - sig)) % 4
    block = parse_region(bytes(region))
    assert "unknown_table_present:0x30" in block["degradations"]
    assert "tables_partial" in block["degradations"]
    assert block["parse_status"] == "partial"
    # Everything before the unknown table is still real.
    assert block["assembly"]["name"] == "TestLib"


def test_coded_index_slots_match_the_spec():
    """The slot lists, transcribed from ECMA-335 II.24.2.6 independently.

    Every other fixture in this file encodes its rows *through*
    ``pe_dotnet.CODED_INDEXES``, so a wrong slot list is invisible to all of
    them — the fixture and the parser agree with each other and disagree
    with the world. The shipped W3.1 list had MemberRef, TypeRef, TypeSpec,
    ExportedType and six others missing from ``HasCustomAttribute`` and
    MethodSpec standing in for MemberRef in ``MethodDefOrRef``; because the
    widest constituent table sets the column width, that narrowed the
    CustomAttribute row on assemblies whose MemberRef or ExportedType table
    passes 2047 rows and shifted every table laid out after it. Two of 375
    real assemblies measured (netstandard.dll and
    Microsoft.AspNetCore.Identity.dll) reported a fabricated assembly name,
    version and public key token as a result. This test is the one place
    the constant is checked against the document rather than against the
    code that consumes it.
    """
    spec = {
        "TypeDefOrRef": ((0x02, 0x01, 0x1B), 2),
        "HasConstant": ((0x04, 0x08, 0x17), 2),
        "HasCustomAttribute": (
            (
                0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17,
                0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A,
                0x2C, 0x2B,
            ),
            5,
        ),
        "HasFieldMarshal": ((0x04, 0x08), 1),
        "HasDeclSecurity": ((0x02, 0x06, 0x20), 2),
        "MemberRefParent": ((0x02, 0x01, 0x1A, 0x06, 0x1B), 3),
        "HasSemantics": ((0x14, 0x17), 1),
        "MethodDefOrRef": ((0x06, 0x0A), 1),
        "MemberForwarded": ((0x04, 0x06), 1),
        "Implementation": ((0x26, 0x23, 0x27), 2),
        "CustomAttributeType": ((None, None, 0x06, 0x0A, None), 3),
        "ResolutionScope": ((0x00, 0x1A, 0x23, 0x01), 2),
        "TypeOrMethodDef": ((0x02, 0x06), 1),
    }
    assert pe_dotnet.CODED_INDEXES == spec


def test_layout_that_does_not_account_for_the_stream_withholds_rows():
    """A row layout short of the stream yields no values, only a name.

    The writer sizes the table stream to exactly its rows plus an alignment
    tail; measured over 375 real assemblies the leftover is 0, 2 or 4 bytes
    and nothing else. More than that means blint's computed row widths are
    not the writer's, so every row it reads is some other table's bytes.
    Reporting what those bytes decode to is how the coded-index defect
    produced a plausible assembly name and a plausible public key token for
    netstandard.dll — so the derived facts are withheld (ground rule 11)
    while ``counts``, which comes from the header rather than the layout,
    stays.
    """
    region = bytearray(make_assembly())
    header_pos, _offset, size = find_stream(region, "#~")
    struct.pack_into("<I", region, header_pos + 4, size + 64)
    block = parse_region(bytes(region))
    assert "tables_layout_short:64" in block["degradations"]
    assert block["parse_status"] == "partial"
    assert "assembly" not in block
    assert "assembly_refs" not in block
    # The row counts are header data, unaffected by the column widths.
    assert block["counts"]["assembly"] == 1


# --------------------------------------------------------------------------
# Wire-up, SBOM, coverage, tuple (rule 21 recomputes)
# --------------------------------------------------------------------------


def test_sbom_components_from_assembly_refs():
    from blint.lib.sbom import process_dotnet_assembly_refs

    refs = [
        {"name": "System.Runtime", "version": "8.0.0.0",
         "public_key_token": "b03f5f7f11d50a3a", "culture": "neutral"},
        {"name": "System.Runtime", "version": "8.0.0.0",
         "public_key_token": "b03f5f7f11d50a3a", "culture": "neutral"},
        {"name": "Foo.Resources", "version": "1.0.0.0", "culture": "zh-Hans"},
    ]
    comps = process_dotnet_assembly_refs(refs)
    # W3.5: the token is a purl qualifier (03/D), not a property — a token
    # in the purl is matchable by a consumer that has not found the
    # component yet; the unsigned ref carries no qualifier at all rather
    # than an empty one.
    assert [c.purl for c in comps] == [
        "pkg:nuget/System.Runtime@8.0.0.0?token=b03f5f7f11d50a3a",
        "pkg:nuget/Foo.Resources@1.0.0.0",
    ]
    by_purl = {c.purl: c for c in comps}
    props = {p.name: p.value for p in by_purl["pkg:nuget/System.Runtime@8.0.0.0?token=b03f5f7f11d50a3a"].properties}
    assert "internal:public_key_token" not in props
    props2 = {p.name: p.value for p in by_purl["pkg:nuget/Foo.Resources@1.0.0.0"].properties}
    assert props2["internal:culture"] == "zh-Hans"
    # The version slot says which kind of version it holds: an AssemblyRef
    # carries the four-part assembly version, not the NuGet package
    # version, and the two differ for the same library.
    assert props["internal:version_source"] == "assembly_version"


def test_assembly_refs_do_not_duplicate_a_deps_json_package():
    """One package, one component — the overlay's version wins.

    `.deps.json` names the NuGet package version (Newtonsoft.Json 13.0.3)
    and the AssemblyRef names the assembly version (13.0.0.0). Keyed on the
    purl the two are different strings, so both would land in the SBOM and
    the same package would appear twice at two versions, one of which is
    not a NuGet version. No corpus file exercises both paths today — the
    managed tier ships no `.deps.json` overlay — so this is the fixture
    that holds the property.
    """
    from blint.lib.sbom import (
        merge_dotnet_assembly_ref_components,
        process_dotnet_dependencies,
    )

    from_overlay = process_dotnet_dependencies(
        {
            "libraries": {
                "Newtonsoft.Json/13.0.3": {
                    "type": "package",
                    "sha512": "sha512-" + base64.b64encode(b"\x00" * 64).decode(),
                    "path": "n/13.0.3",
                }
            }
        },
        {},
    )
    assert [c.purl for c in from_overlay] == ["pkg:nuget/Newtonsoft.Json@13.0.3"]
    merged = merge_dotnet_assembly_ref_components(
        from_overlay,
        [
            {"name": "Newtonsoft.Json", "version": "13.0.0.0", "culture": "neutral"},
            {"name": "Serilog", "version": "4.0.0.0", "culture": "neutral"},
        ],
    )
    nuget = sorted(
        c.purl for c in merged
        if str(getattr(c, "purl", "")).startswith("pkg:nuget/")
    )
    assert "pkg:nuget/Newtonsoft.Json@13.0.3" in nuget
    assert not any(
        p.startswith("pkg:nuget/Newtonsoft.Json@13.0.0.0") for p in nuget
    )
    # An unsigned ref (no token) keeps its bare purl shape; the dedupe key
    # is still the package name, so the qualifier cannot split one package
    # into two components.
    assert "pkg:nuget/Serilog@4.0.0.0" in nuget


def test_analysis_coverage_carries_dotnet_degradations():
    from blint.lib.binary import _build_analysis_coverage

    base = {"functions": [], "discovered_functions": [], "disassembled_functions": {}}
    cov = _build_analysis_coverage(
        {**base, "dotnet": {"parse_status": "partial"}}, False
    )
    assert "dotnet_metadata_partial" in cov["degradations"]
    cov = _build_analysis_coverage(
        {**base, "dotnet": {"parse_status": "malformed"}}, False
    )
    assert "dotnet_metadata_malformed" in cov["degradations"]
    cov = _build_analysis_coverage(
        {**base, "dotnet": {"parse_status": "parsed"}}, False
    )
    assert "dotnet_metadata_partial" not in cov["degradations"]
    assert "dotnet_metadata_malformed" not in cov["degradations"]


def test_llvm_target_tuple_managed_uses_machine_type():
    # Rule 21 recompute: exe_type no longer decides the architecture.
    from blint.lib.binary import construct_llvm_target_tuple

    assert construct_llvm_target_tuple({
        "is_dotnet": True, "machine_type": "ARM64", "exe_type": "dotnetbinary",
    }) == "aarch64-pc-windows-msvc"
    assert construct_llvm_target_tuple({
        "is_dotnet": True, "machine_type": "I386", "exe_type": "dotnetbinary",
    }) == "i686-pc-windows-msvc"
    assert construct_llvm_target_tuple({
        "is_dotnet": True, "machine_type": "AMD64", "exe_type": "dotnetbinary",
    }) == "x86_64-pc-windows-msvc"


# --------------------------------------------------------------------------
# Real-artifact assertions (ground rules 22/29) — skip when corpus absent
# --------------------------------------------------------------------------


def _corpus_path(relative: str):
    import os

    path = os.path.expanduser(f"~/sandbox/pe-corpus/{relative}")
    if not os.path.exists(path):
        pytest.skip("pe-corpus tier not present")
    return path


def test_real_newtonsoft_net45_identity_and_refs():
    # Ground truth: spec-based System.Reflection.Metadata dumper on the
    # Windows 11 ARM64 VM (pasted in the packet commit). Agreement fields:
    # assembly identity, public key token, AssemblyRef list, counts — and,
    # since W3.2, the resolved TypeRef/MemberRef listings and the #US walk
    # (count and content digest), which the shared oracle emits too.
    path = _corpus_path(
        "tier2-managed/newtonsoft.json-13.0.3/lib/net45/Newtonsoft.Json.dll"
    )
    block = parse_pe_dotnet(_lief_parse(path), path)
    # W3.2 review: the most-downloaded package on NuGet parses clean. At
    # the packet's 2,048-row MemberRef cap this assembly's 2,149 rows were
    # capped and it reported `partial` — and since the capped list is what
    # the capability rules match on, the last hundred rows were also
    # invisible to them. The cap now clears every assembly measured.
    assert block["parse_status"] == "parsed"
    assert "memberrefs_listed_capped" not in block["degradations"]
    assert len(block["memberrefs"]) + block["memberrefs_typespec_parents"] == (
        block["counts"]["memberref"]
    )
    assert block["runtime_version"] == "v4.0.30319"
    assert block["cli_flags"] == ["ILONLY", "STRONGNAMESIGNED"]
    asm = block["assembly"]
    assert asm["name"] == "Newtonsoft.Json"
    assert asm["version"] == "13.0.0.0"
    assert asm["culture"] == "neutral"
    assert asm["public_key_token"] == "30ad4fe6b2a6aeed"
    assert asm["hash_algorithm"] == "SHA1"
    assert asm["mvid"] == "DD21E087-47D9-4BCE-BED8-B56112226337"
    assert block["target_framework"] == ".NETFramework,Version=v4.5"
    refs = {r["name"]: (r["version"], r.get("public_key_token"))
            for r in block["assembly_refs"]}
    assert refs["mscorlib"] == ("4.0.0.0", "b77a5c561934e089")
    assert refs["System.Numerics"] == ("4.0.0.0", "b77a5c561934e089")
    assert refs["System.Xml.Linq"] == ("4.0.0.0", "b77a5c561934e089")
    assert len(block["assembly_refs"]) == 8
    counts = block["counts"]
    assert counts["typedef"] == 500
    assert counts["methoddef"] == 4213
    assert counts["field"] == 2201
    assert counts["typeref"] == 354
    assert counts["memberref"] == 2125
    assert counts["assembly_ref"] == 8
    assert counts["implmap"] == 0
    assert "pinvoke" not in block  # genuine zero, not a cap or failure
    # W3.2 ground truth, oracle-record values (the oracle dumps whole
    # tables; blint lists a capped prefix, so the typeref listing happens
    # to be complete and the memberref listing is the capped window).
    typerefs = block["typerefs"]
    assert len(typerefs) == counts["typeref"]
    assert {"name": "System.Runtime.CompilerServices.ExtensionAttribute",
            "scope": "mscorlib"} in typerefs
    memberrefs = block["memberrefs"]
    # All 2,125 rows are listed now that the cap clears real assemblies;
    # 1,128 of them have TypeSpec (generic instantiation) parents, which
    # blint reads but does not render — 997 named rows. At the packet's
    # 2,048 cap this read 994, and the 77 rows past the cap were invisible
    # to the capability rules as well as to the listing.
    assert len(memberrefs) == 997
    assert {"name": ".ctor",
            "parent": "System.Runtime.CompilerServices.ExtensionAttribute"} \
        in memberrefs
    assert block["memberrefs_typespec_parents"] == 1128
    assert block["user_strings_count"] == 782
    assert block["user_strings_sha256"] == (
        "6684457efd4bf6a7bc841695fe8948007b8c6787"
        "e85779d5514887b9387e7a58"
    )
    us_strings = block["strings"]
    values = {s["value"] for s in us_strings}
    assert "Delimiter must be a single or double quote." in values
    assert "key" not in values  # below the four-character admission floor
    assert all(
        isinstance(s.get("entropy"), (int, float)) and "secret_type" in s
        for s in us_strings
    )


def test_real_serilog_netstandard2():
    path = _corpus_path("tier2-managed/serilog-4.2.0/lib/netstandard2.0/Serilog.dll")
    block = parse_pe_dotnet(_lief_parse(path), path)
    assert block["assembly"]["name"] == "Serilog"
    assert block["assembly"]["public_key_token"] == "24c2f752a8e58a10"
    assert block["target_framework"] == ".NETStandard,Version=v2.0"
    ref_names = {r["name"] for r in block["assembly_refs"]}
    assert "netstandard" in ref_names
    assert "System.Threading.Channels" in ref_names


def test_real_satellite_assembly_culture():
    path = _corpus_path(
        "tier2-managed/system.text.json-9.0.0/analyzers/dotnet/roslyn4.4/cs/de/"
        "System.Text.Json.SourceGeneration.resources.dll"
    )
    block = parse_pe_dotnet(_lief_parse(path), path)
    assert block["assembly"]["culture"] == "de"
    assert block["assembly"]["public_key_token"] == "cc7b13ffcd2ddd51"


def test_real_mixed_mode_native_entrypoint_and_pinvoke():
    # mfcm140.dll: C++/CLI mixed-mode. NATIVE_ENTRYPOINT means the entry
    # token is an RVA, not a metadata token; the P/Invoke surface has the
    # two KERNEL32 entries; the IJW ImplMap rows with empty import names
    # are counted in counts.implmap but are not P/Invoke entries.
    path = _corpus_path("tier5-system/system32/mfcm140.dll")
    block = parse_pe_dotnet(_lief_parse(path), path)
    # Bit order, not alphabetical: the names table is blint-owned (rule 28).
    assert sorted(block["cli_flags"]) == ["NATIVE_ENTRYPOINT", "STRONGNAMESIGNED"]
    assert block["cli_flags_value"] == 0x18
    assert block["entry_point"] == {"token": "0x000044f0", "kind": "native"}
    assert block["counts"]["implmap"] == 49
    entries = {(e["module"], e["entry_point"]) for e in block["pinvoke"]}
    assert entries == {
        ("KERNEL32.dll", "DecodePointer"),
        ("KERNEL32.dll", "EncodePointer"),
    }
    assert block["assembly"]["name"] == "MFCM140"
    assert block["assembly"]["version"] == "14.51.36247.0"


def test_real_native_pe_has_no_dotnet_block():
    path = _corpus_path("tier0-reference/python-amd64/python.exe")
    parsed_obj = _lief_parse(path)
    assert parse_pe_dotnet(parsed_obj, path) is None


def test_real_parse_exetype_and_block_shape():
    import json

    from blint.lib.binary import parse

    path = _corpus_path(
        "tier2-managed/newtonsoft.json-13.0.3/lib/net45/Newtonsoft.Json.dll"
    )
    metadata = parse(path)
    assert metadata["exe_type"] == "dotnetbinary"
    assert metadata["is_dotnet"] is True
    block = metadata["dotnet"]
    # JSON-serializable, no bytes anywhere (rule 20).
    json.dumps(block)
    # W3.2: the #US strings are promoted to the top level with their
    # provenance named, and the byte scan is unioned in behind them.
    assert block["parse_status"] == "parsed"
    assert metadata["strings_source"] == "user_strings_heap+binary_scan"
    assert len(metadata["strings"]) > 100
    assert all("value" in s for s in metadata["strings"])


def test_real_mixed_mode_keeps_the_native_scan_strings():
    """A mixed-mode C++/CLI image keeps both string channels.

    mfcm140u carries a handful of #US literals and megabytes of native
    code whose strings only the byte scan finds. Replacing the scan with
    the heap's ten literals would have silently dropped the native
    evidence, so the promotion unions: heap first, scan behind.
    """
    from blint.lib.binary import parse

    path = _corpus_path("tier5-system/system32/mfcm140u.dll")
    metadata = parse(path)
    assert metadata["dotnet"]["user_strings_count"] == 10
    assert metadata["strings_source"] == "user_strings_heap+binary_scan"
    # The heap's exact literals lead, and the scan's native strings stay:
    # the promoted list opens with the admitted heap values (the promotion
    # pops them off the block, so re-read the block for the comparison).
    heap_values = {
        s["value"] for s in parse_pe_dotnet(_lief_parse(path), path)["strings"]
    }
    values = [s["value"] for s in metadata["strings"]]
    assert len(values) > 50
    assert values[: len(heap_values)] == [
        s["value"] for s in parse_pe_dotnet(_lief_parse(path), path)["strings"]
    ]
    assert set(heap_values) <= set(values)


def test_real_managed_exetype_change_does_not_break_ordinal_width():
    # The ordinal-parse width used to be derived from exe_type; it now
    # comes from the optional-header magic. A 64-bit managed file keeps
    # PE64-width parsing even though its exe_type is dotnetbinary.
    import lief

    path = _corpus_path("tier5-system/system32/mfcm140u.dll")
    parsed_obj = _lief_parse(path)
    assert parsed_obj.optional_header.magic == lief.PE.PE_TYPE.PE32_PLUS
    from blint.lib.binary import parse

    meta = parse(path)
    assert meta["exe_type"] == "dotnetbinary"
    block = meta["dotnet"]
    assert block["parse_status"] == "parsed"
    assert block["assembly"]["name"] == "MFCM140U"
    # The dependency list still resolves on the PE64 width.
    assert meta["imports"]


def test_managed_exe_type_loses_no_rule_without_an_argued_reason():
    """Moving managed PEs to `dotnetbinary` must not drop a check quietly.

    W3.1 changed `exe_type` for every managed binary, so every rule scoped
    to PE32/PE64 and not to dotnetbinary stopped reaching them. Two of
    those were argued in rules.yml and are the point of the change
    (CHECK_CANARY and CHECK_RPATH could only ever return their false
    negative verdict on a pure-IL image). CHECK_PACKED was not argued and
    was not intended: it reads section entropy, packer section signatures
    and the overlay, none of which are native-only, and a packed or
    obfuscator-protected assembly is one of the commonest hostile managed
    shapes. The packet's own before/after showed no firing move, because
    all 62 managed corpus files score packed_likelihood low — a rule
    silently leaving scope does not announce itself by changing a count on
    a benign corpus, which is why this is a scope assertion and not a
    findings assertion.
    """
    from pathlib import Path

    import yaml

    rules = yaml.safe_load(
        (Path(pe_dotnet.__file__).parent.parent / "data" / "rules.yml").read_text()
    )
    rules = rules if isinstance(rules, list) else rules.get("rules", rules)
    native = {
        r["id"] for r in rules
        if {"PE32", "PE64"} & set(r.get("exe_types") or [])
    }
    managed = {
        r["id"] for r in rules if "dotnetbinary" in (r.get("exe_types") or [])
    }
    # Every scope change must be argued beside the scope itself.
    # CHECK_CANARY / CHECK_RPATH: W3.1 - meaningless on pure-IL images,
    # their PE scopes were dropped entirely.
    argued_removals = {"CHECK_CANARY", "CHECK_RPATH"}
    # W5.2: rules whose subject is a native kernel image and which would
    # be dead weight (or a lie) in managed scope. The conditions are
    # defined on section flags and alignment, relocations and the boot
    # loader's subsystem; the driver gate (pe_driver.is_windows_driver)
    # never attaches a driver block to a dotnetbinary, so HVCI
    # compatibility and boot-start-ness are not claims about a managed
    # assembly.
    argued_pe_only_scopes = {
        "CHECK_HVCI_COMPATIBLE",
        "CHECK_BOOT_START_INTEGRITYCHECK",
        # W5.3: the rule reports "this exact image is a kernel driver on
        # the blocklist"; a managed assembly is not a kernel image, and
        # exe_type dotnetbinary is set precisely when a CLI header exists,
        # which no driver in the snapshot has.
        "CHECK_KNOWN_VULNERABLE_DRIVER",
        # The PE hardening rules: their evidence is a native-image source,
        # the EX_DLLCHARACTERISTICS debug entry and the load configuration's
        # GuardFlags. Pure-IL assemblies carry no native code to protect and
        # no load configuration to read, so the only verdict either rule
        # could produce there is the false "not protected" - the same
        # argument rules.yml records for CHECK_CANARY's scope.
        "CHECK_PE_CET_COMPAT",
        "CHECK_PE_EH_CONT",
    }
    assert native - managed == set(argued_pe_only_scopes)
    assert argued_removals & native == set()


def test_unhandled_heapsizes_bit_is_named():
    """A HeapSizes bit blint does not read is named, not assumed away.

    The bits beyond the three index widths mark delta-only and extra-data
    metadata, which move where the rows begin. No assembly measured sets
    one (375 files, all `#~`, HeapSizes 0x00/0x01/0x05), so blint has never
    laid out that shape and says so instead of guessing.
    """
    region = bytearray(make_assembly())
    _header_pos, offset, _size = find_stream(region, "#~")
    sig = region.find(b"BSJB")
    region[sig + offset + 6] |= 0x40
    block = parse_region(bytes(region))
    assert "table_stream_heapsizes_unhandled:0x40" in block["degradations"]
    assert block["parse_status"] == "partial"


def test_real_assemblies_leave_only_an_alignment_tail():
    """Every corpus assembly's rows account for its whole table stream.

    ``MAX_TABLE_STREAM_LEFTOVER`` is only as good as its threshold, and the
    threshold is a measurement: re-run it here against whatever the corpus
    actually holds rather than trusting the number in a packet report. A
    file that trips the guard is either a layout blint computes wrongly or
    a real shape the threshold is too tight for — both are review material,
    and both are invisible to the inline fixtures, which encode their rows
    through the parser's own constants.
    """
    import os

    root = _corpus_path("tier2-managed")
    checked = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in sorted(files):
            if not name.lower().endswith((".dll", ".exe")):
                continue
            path = os.path.join(dirpath, name)
            parsed_obj = _lief_parse(path)
            if parsed_obj is None:
                continue
            block = parse_pe_dotnet(parsed_obj, path)
            if block is None:
                continue
            checked += 1
            short = [
                d for d in block.get("degradations", [])
                if d.startswith("tables_layout_short")
            ]
            assert not short, f"{path}: {short}"
    assert checked > 0


def _lief_parse(path):
    import lief

    return lief.PE.parse(path)


# --------------------------------------------------------------------------
# W3.2: TypeRef/MemberRef resolution and the #US heap
# --------------------------------------------------------------------------

def _us_heap(values: list[str]) -> bytes:
    """A #US heap whose entries are ``values`` in order (II.24.2.4).

    Each entry is a compressed byte count — which includes the trailing
    flag byte — then the UTF-16LE payload, then one flag byte. Heap byte 0
    is the empty string's entry, as every real heap has.
    """
    heap = bytearray(b"\x00")
    for value in values:
        payload = value.encode("utf-16-le")
        heap += _compress_uint(len(payload) + 1) + payload + b"\x00"
    return bytes(heap)


EMPTY_SHA256 = hashlib.sha256().hexdigest()


def test_user_strings_walk_reports_count_digest_and_strings():
    """The #US walk: exact entry count, oracle digest, deduplicated export.

    The count covers every decoded entry (even the ones below the
    four-character admission floor of the ``strings`` export); the digest
    is over the values the oracle hashes, so the two walks compare byte
    for byte; ``strings`` carries each distinct literal once.
    """
    region = make_assembly(
        extra_streams={
            "#US": _us_heap(
                ["Hello World", "password=letmein123", "Hello World", "A"]
            )
        },
    )
    block = parse_region(region)
    assert block["user_strings_count"] == 4
    assert block["user_strings_sha256"] == hashlib.sha256(
        b"Hello World\x00password=letmein123\x00Hello World\x00A\x00"
    ).hexdigest()
    values = [s["value"] for s in block["strings"]]
    assert values == ["Hello World", "password=letmein123"]
    assert block["parse_status"] == "parsed"


def test_user_strings_empty_heap_is_zero_not_absent():
    """An empty #US heap reports a walk of zero entries (ground rule 32).

    A heap blint could not walk leaves these fields absent and names
    ``us_heap_missing``; a heap that walked cleanly and held nothing is a
    different fact and reports a zero count plus the empty-input digest,
    not silence.
    """
    region = make_assembly()
    block = parse_region(region)
    assert block["user_strings_count"] == 0
    assert block["user_strings_sha256"] == EMPTY_SHA256
    assert "strings" not in block
    assert "us_heap_missing" not in block.get("degradations", [])


def test_user_strings_heap_missing_leaves_no_count_behind():
    """No #US stream at all: the fields stay absent and the gap is named.

    Facade assemblies ship without a #US heap legitimately; blint must
    not read that as "zero strings walked" but as "no heap".
    """
    region = make_assembly(include_streams=("#Strings", "#GUID", "#Blob"))
    block = parse_region(region)
    assert "user_strings_count" not in block
    assert "user_strings_sha256" not in block
    assert "strings" not in block
    assert "us_heap_missing" in block["degradations"]


def test_user_strings_truncated_heap_names_the_refusal():
    """An entry whose length runs past the heap ends the walk by name.

    The prefix entries still report their count and digest — the facts
    blint did determine stay facts — and the shortfall is a named
    degradation, never silence (ground rule 14).
    """
    heap = bytearray(_us_heap(["First entry", "Second entry"]))
    # Claim six bytes more than the final entry has.
    heap[-len("Second entry".encode("utf-16-le")) - 2] = 0x7F
    region = make_assembly(extra_streams={"#US": bytes(heap)})
    block = parse_region(region)
    assert "user_strings_heap_truncated" in block["degradations"]
    assert block["parse_status"] == "partial"
    assert block["user_strings_count"] == 1
    assert [s["value"] for s in block["strings"]] == ["First entry"]


def test_user_strings_oversize_entry_is_skipped_and_named():
    """An entry past the per-entry size cap is skipped, not fatal.

    The walk continues with the entries after it — a single oversized
    entry must not cost the rest of the heap — and the skip is named.
    """
    big = "A" * (pe_dotnet.MAX_US_ENTRY_BYTES + 4)
    region = make_assembly(
        extra_streams={"#US": _us_heap([big, "After the whale"])},
    )
    block = parse_region(region)
    assert "user_strings_oversize_entry_skipped" in block["degradations"]
    assert block["user_strings_count"] == 1
    assert [s["value"] for s in block["strings"]] == ["After the whale"]


def test_user_strings_walk_entry_cap_is_exceeded_not_approached():
    """The entry-count cap: the fixture walks one entry past it."""
    total = pe_dotnet.MAX_USER_STRINGS_WALKED + 1
    heap = bytearray(b"\x00")
    heap += (_compress_uint(3) + "A".encode("utf-16-le") + b"\x00") * total
    region = make_assembly(extra_streams={"#US": bytes(heap)})
    block = parse_region(region)
    assert block["user_strings_count"] == pe_dotnet.MAX_USER_STRINGS_WALKED
    assert "user_strings_walk_capped" in block["degradations"]
    assert block["parse_status"] == "partial"


def test_user_strings_walk_bytes_cap_is_exceeded_not_approached():
    """The total-bytes cap: the fixture walks past 64 MiB of decoded text."""
    # BMP CJK characters carry 3 UTF-8 bytes per 2 UTF-16 bytes. Entries
    # sit just under the per-entry cap (so the per-entry skip never fires)
    # and 43 of them decode past the 64 MiB total — a fixture that
    # exceeds the window, not approaches it.
    entry = "\u4e2d" * (pe_dotnet.MAX_US_ENTRY_BYTES // 2)
    heap = bytearray(b"\x00")
    for _ in range(43):
        payload = entry.encode("utf-16-le")
        heap += _compress_uint(len(payload) + 1) + payload + b"\x00"
    data = bytes(heap)
    degr = pe_dotnet._Degradations()
    values_out, count, sha = pe_dotnet._walk_user_strings(
        data, 0, len(data), degr,
    )
    assert "user_strings_total_bytes_capped" in degr.sorted()
    assert "user_strings_oversize_entry_skipped" not in degr.sorted()
    # blint's own budget is not a defect in the file. Reporting the heap as
    # truncated here would accuse a well-formed assembly of being malformed
    # because blint stopped reading it — the two outcomes are different
    # facts and must not share a name (ground rule 14).
    assert "user_strings_heap_truncated" not in degr.sorted()
    per_entry_utf8 = (pe_dotnet.MAX_US_ENTRY_BYTES // 2) * len(
        "\u4e2d".encode("utf-8")
    )
    assert count * per_entry_utf8 > pe_dotnet.MAX_USER_STRINGS_TOTAL_BYTES
    assert sha != EMPTY_SHA256


def test_typerefs_resolve_to_the_provider_they_name():
    """ResolutionScope renders the providing assembly or module.

    An AssemblyRef scope renders as the assembly's bare name, a ModuleRef
    or the Module row as ``module:<name>`` — a type provided by a module
    of this assembly is a different fact from one provided by another
    assembly, and the renderings never collapse. A nested TypeRef follows
    its enclosing row to the scope that names a provider.
    """
    tables = {
        MODULE: [[0, "Inner.Module.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]],
        TYPE_REF: [
            [(ASSEMBLY_REF, 1), "Contract", "Vendor.Sdk"],       # rid 1
            [(MODULE_REF, 1), "NativeTypes", ""],                # rid 2
            [(MODULE, 1), "Local", "Vendor.Internal"],           # rid 3
            [(TYPE_REF, 1), "Nested", "Vendor.Sdk.Contract"],    # rid 4: in rid 1
        ],
        ASSEMBLY_REF: [
            [1, 0, 0, 0, 0, b"\x00" * 8, "Vendor.Sdk", "neutral", b""],
        ],
        MODULE_REF: [["nativehelper.dll"]],
    }
    region = build_metadata_stream(tables)
    block = parse_region(region)
    scopes = {t["name"]: t["scope"] for t in block["typerefs"]}
    assert scopes["Vendor.Sdk.Contract"] == "Vendor.Sdk"
    assert scopes["NativeTypes"] == "module:nativehelper.dll"
    assert scopes["Vendor.Internal.Local"] == "module:Inner.Module.dll"
    # The nested type inherits its enclosing type's scope, not its own name.
    assert scopes["Vendor.Sdk.Contract.Nested"] == "Vendor.Sdk"
    assert block["parse_status"] == "parsed"


def test_typeref_nil_scope_is_omitted_and_named():
    """A nil ResolutionScope omits the row and names the refusal.

    Netmodules legitimately carry scopeless TypeRefs. The row must not
    read as a type provided by the current module — absent, with a named
    degradation, is the honest output (ground rule 14).
    """
    tables = {
        MODULE: [[0, "mod.netmodule", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]],
        TYPE_REF: [
            [(ASSEMBLY_REF, 1), "Scoped", "Vendor"],
            [(None, 0), "Scopeless", ""],
        ],
        ASSEMBLY_REF: [
            [1, 0, 0, 0, 0, b"\x00" * 8, "Vendor.Sdk", "neutral", b""],
        ],
    }
    region = build_metadata_stream(tables)
    block = parse_region(region)
    names = [t["name"] for t in block["typerefs"]]
    assert names == ["Vendor.Scoped"]
    assert "typeref_scope_unresolved" in block["degradations"]
    assert block["parse_status"] == "partial"


def test_typerefs_listing_cap_is_exceeded():
    """The TypeRef listing window: the fixture has one row past the cap."""
    extra_rows = [
        [(ASSEMBLY_REF, 1), f"Type{n}", "Vendor"]
        for n in range(pe_dotnet.MAX_LISTED_TYPEREFS + 1)
    ]
    tables = {
        TYPE_REF: extra_rows,
        ASSEMBLY_REF: [
            [1, 0, 0, 0, 0, b"\x00" * 8, "Vendor.Sdk", "neutral", b""],
        ],
    }
    region = build_metadata_stream(tables)
    block = parse_region(region)
    assert len(block["typerefs"]) == pe_dotnet.MAX_LISTED_TYPEREFS
    assert "typerefs_listed_capped" in block["degradations"]
    # The exact count survives the cap: it is header data.
    assert block["counts"]["typeref"] == pe_dotnet.MAX_LISTED_TYPEREFS + 1


def test_memberrefs_render_every_parent_kind():
    """MemberRefParent renderings: types by name, modules and methods
    prefixed, TypeSpecs counted as a fact rather than rendered."""
    tables = {
        TYPE_REF: [[(ASSEMBLY_REF, 1), "Ref", "Vendor"]],
        TYPE_DEF: [[0, "Owned", "", (None, 0), 1, 1]],
        METHOD_DEF: [[0, 0, 0, "ImplMethod", b"", 1]],
        MEMBER_REF: [
            [(TYPE_DEF, 1), "FromTypeDef", b""],
            [(TYPE_REF, 1), "FromTypeRef", b""],
            [(MODULE_REF, 1), "FromModuleRef", b""],
            [(METHOD_DEF, 1), "FromMethodDef", b""],
            [(0x1B, 1), "FromTypeSpec", b""],
        ],
        MODULE_REF: [["nativehelper.dll"]],
        ASSEMBLY_REF: [
            [1, 0, 0, 0, 0, b"\x00" * 8, "Vendor.Sdk", "neutral", b""],
        ],
    }
    region = build_metadata_stream(tables)
    block = parse_region(region)
    rendered = {(m["parent"], m["name"]) for m in block["memberrefs"]}
    assert ("Owned", "FromTypeDef") in rendered
    assert ("Vendor.Ref", "FromTypeRef") in rendered
    assert ("module:nativehelper.dll", "FromModuleRef") in rendered
    assert ("method:ImplMethod", "FromMethodDef") in rendered
    assert not any(name == "FromTypeSpec" for _, name in rendered)
    assert block["memberrefs_typespec_parents"] == 1
    assert "memberref_parent_unresolved" not in block.get("degradations", [])


def test_memberrefs_listing_cap_is_exceeded():
    """The MemberRef listing window: the fixture has one row past the cap,
    which also forces the wide coded-index width (2,049 rows > 2,047)."""
    rows = [
        [(TYPE_REF, 1), f"Member{n}", b""]
        for n in range(pe_dotnet.MAX_LISTED_MEMBERREFS + 1)
    ]
    tables = {
        MEMBER_REF: rows,
        TYPE_REF: [[(ASSEMBLY_REF, 1), "Ref", "Vendor"]],
        ASSEMBLY_REF: [
            [1, 0, 0, 0, 0, b"\x00" * 8, "Vendor.Sdk", "neutral", b""],
        ],
    }
    region = build_metadata_stream(tables)
    block = parse_region(region)
    assert len(block["memberrefs"]) == pe_dotnet.MAX_LISTED_MEMBERREFS
    assert "memberrefs_listed_capped" in block["degradations"]
    assert block["counts"]["memberref"] == pe_dotnet.MAX_LISTED_MEMBERREFS + 1


def test_memberref_cap_clears_every_assembly_measured():
    """The cap is a detection boundary, so it must clear real assemblies.

    ``review_managed_dotnet`` matches on ``dotnet.memberrefs``, so a row
    past the cap is not merely unlisted — it is a capability blint never
    looks for. At the shipped 2,048 the cap hid
    ``System.Reflection.Assembly::Load`` from the rules in both
    ``System.Private.Xml`` and ``Microsoft.AspNetCore.Mvc.Core``, and left
    ``System.Private.CoreLib`` with an empty rendered surface because its
    first 2,048 rows are all TypeSpec parents. The largest MemberRef table
    measured across 790 assemblies is 8,126 rows; this pins the headroom so
    a future tightening has to argue against the measurement.
    """
    assert pe_dotnet.MAX_LISTED_MEMBERREFS >= 2 * 8126


def test_memberrefs_past_the_old_cap_still_reach_the_review_surface():
    """A watched member at row 2,049 is visible to the capability rules.

    The regression this pins is silent: the listing is capped, the block
    still parses, the degradation is recorded, and the rule simply never
    matches. Nothing in the findings says a capability went unexamined.
    """
    from blint.lib.review_runner import ReviewRunner

    rows = [
        [(TYPE_REF, 1), f"Member{n}", b""] for n in range(2048)
    ]
    rows.append([(TYPE_REF, 2), "Load", b""])
    tables = {
        MEMBER_REF: rows,
        TYPE_REF: [
            [(ASSEMBLY_REF, 1), "Ref", "Vendor"],
            [(ASSEMBLY_REF, 1), "Assembly", "System.Reflection"],
        ],
        ASSEMBLY_REF: [
            [1, 0, 0, 0, 0, b"\x00" * 8, "Vendor.Sdk", "neutral", b""],
        ],
    }
    block = parse_region(build_metadata_stream(tables))
    surface = ReviewRunner._dotnet_import_surface({"dotnet": block})
    assert "System.Reflection.Assembly::Load" in surface


def test_managed_binary_without_these_tables_stays_quiet():
    """Zero TypeRefs and an empty #US heap: no rows is not a refusal.

    System.Private.CoreLib ships zero TypeRefs; facades ship no #US heap.
    Neither may read as a parse refusal, and neither may produce an empty
    list that pretends blint listed something (ground rule 32).
    """
    tables = {
        MODULE: [[0, "core.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]],
        TYPE_DEF: [[0, "Object", "System", (None, 0), 1, 1]],
        METHOD_DEF: [[0, 0, 0, "ToString", b"", 1]],
        ASSEMBLY: [[0x8004, 7, 0, 10, 0, 0, b"", "core", "neutral"]],
    }
    region = build_metadata_stream(tables)
    block = parse_region(region)
    assert "typerefs" not in block
    assert "memberrefs" not in block
    assert block["counts"]["typeref"] == 0
    assert block["user_strings_count"] == 0
    assert block["parse_status"] == "parsed"
    assert block["degradations"] == []


# --------------------------------------------------------------------------
# W3.2: the P/Invoke dependency graph and the managed review surface
# --------------------------------------------------------------------------

def _managed_metadata() -> dict:
    """A minimal managed-binary metadata dict for the graph consumers."""
    return {
        "name": "app.dll",
        "binary_type": "PE",
        "exe_type": "dotnetbinary",
        # A pure-IL image still imports its runtime bootstrap through the
        # import table; mscoree is used, the P/Invoke scopes are not.
        "imports": [{"name": "mscoree.dll::_CorExeMain"}],
        "dynamic_entries": [
            {"name": "mscoree.dll", "tag": "NEEDED"},
            {"name": "kernel32.dll", "tag": "PINVOKE"},
            {"name": "advapi32.dll", "tag": "PINVOKE"},
        ],
        "dotnet": {
            "pinvoke": [
                {"module": "kernel32.dll", "entry_point": "GetProcAddress",
                 "method": "Resolve"},
                {"module": "advapi32.dll", "entry_point": "RegOpenKeyExW",
                 "method": "OpenKey"},
            ],
        },
    }


def test_pinvoke_scopes_are_declarations():
    """A DllImport scope declares its DLL like an import table entry does.

    The scope maps at first call rather than at image load, so it is not a
    loader-level NEEDED entry — but as a declaration of dependency it is
    exactly as explicit, and the hygiene checks must treat it as one.
    """
    from blint.lib.import_attribution import declared_libraries

    declared = declared_libraries(_managed_metadata())
    assert declared == ["mscoree.dll", "kernel32.dll", "advapi32.dll"]


def test_pinvoke_attribution_and_dependency_graph():
    """The managed P/Invoke surface populates the native dependency graph.

    The provider map attributes each entry point to its ModuleRef scope
    (a distinct attribution source), and the dependency graph carries an
    edge with the entry point as its symbol — the inputs
    CHECK_UNDECLARED_DEPENDENCIES reads on a managed binary for the first
    time.
    """
    from blint.lib.binary import analyze_import_deps
    from blint.lib.import_attribution import (
        analyze_link_hygiene,
        build_symbol_provider_map,
    )

    metadata = _managed_metadata()
    providers, sources = build_symbol_provider_map(metadata)
    assert sources == ["import_table", "pinvoke"]
    assert providers["GetProcAddress"] == "kernel32.dll"

    dep_graph = analyze_import_deps(metadata)
    edge_targets = {d["to"] for d in dep_graph["dependencies"]}
    assert {"kernel32.dll", "advapi32.dll"} <= edge_targets

    # Used == declared for a pure-IL assembly: the check computes clean on
    # evidence rather than standing out of scope.
    hygiene = analyze_link_hygiene(metadata, dep_graph)
    assert hygiene["attribution_sources"] == ["import_table", "pinvoke"]
    assert hygiene["undeclared_dependencies"] == []
    assert hygiene["unused_dependencies"] == []


def test_pinvoke_undeclared_dependency_fires():
    """A used native library the managed metadata never declared fires.

    The declaration set drives the verdict: strip the PINVOKE-tagged
    entries and the same P/Invoke surface reads as used-but-undeclared —
    the firing shape the scope extension exists for.
    """
    from blint.lib.binary import analyze_import_deps
    from blint.lib.import_attribution import analyze_link_hygiene

    metadata = _managed_metadata()
    metadata["dynamic_entries"] = [
        e for e in metadata["dynamic_entries"] if e["tag"] != "PINVOKE"
    ]
    dep_graph = analyze_import_deps(metadata)
    hygiene = analyze_link_hygiene(metadata, dep_graph)
    undeclared = [e["name"] for e in hygiene["undeclared_dependencies"]]
    assert sorted(undeclared) == ["advapi32.dll", "kernel32.dll"]


def test_check_undeclared_dependencies_covers_managed_binaries():
    """CHECK_UNDECLARED_DEPENDENCIES evaluates managed images now.

    A pure-IL assembly computes clean (used == declared); the rule was
    previously out of scope for dotnetbinary, which read as clean without
    looking.
    """
    from blint.lib.analysis import run_checks

    metadata = _managed_metadata()
    findings = [
        f for f in run_checks("app.dll", metadata)
        if f["id"] == "CHECK_UNDECLARED_DEPENDENCIES"
    ]
    assert findings == []


def test_real_pinvoke_modules_join_the_dependency_list():
    """Real artifact: ImplMap scopes land in dynamic_entries as PINVOKE."""
    path = _corpus_path("tier5-system/system32/mfcm140u.dll")
    from blint.lib.binary import parse

    metadata = parse(path)
    pinvoke = metadata.get("dotnet", {}).get("pinvoke") or []
    assert pinvoke, "fixture file is expected to carry P/Invoke entries"
    tags = {
        e["name"]: e["tag"] for e in metadata["dynamic_entries"]
    }
    for entry in pinvoke:
        assert tags.get(entry["module"]) in ("PINVOKE", "NEEDED")


def test_managed_rules_load_for_dotnetbinary():
    """The managed capability rules register under dotnetbinary."""
    from blint.config import BlintOptions
    from blint.lib import analysis

    analysis.initialize_rules(BlintOptions())
    rules = analysis.review_imports_dict.get("dotnetbinary") or []
    rule_ids = {
        rid for mapping in rules for rid in mapping
    }
    assert {
        "DOTNET_IN_MEMORY_ASSEMBLY_LOAD",
        "DOTNET_UNMANAGED_MEMORY_ACCESS",
        "DOTNET_RUNTIME_CODEGEN",
        "DOTNET_PROCESS_START",
        "DOTNET_HTTP_DOWNLOAD",
        "DOTNET_WMI_QUERY",
        "DOTNET_CRYPTO_KEY_STORAGE",
        "DOTNET_REGISTRY_ACCESS",
    } <= rule_ids


def test_review_runner_reviews_the_dotnet_surface():
    """The review engine sees a managed assembly's references and literals.

    The candidate values are the resolved typerefs, the rendered
    memberrefs, the P/Invoke entries and the promoted string literals; a
    capability rule matches them the same way import rules match a native
    import table.
    """
    from blint.lib.review_runner import ReviewRunner

    metadata = {
        "exe_type": "dotnetbinary",
        "binary_type": "PE",
        "dotnet": {
            "typerefs": [{"name": "Microsoft.Win32.RegistryKey", "scope": "mscorlib"}],
            "memberrefs": [
                {"name": "Start", "parent": "System.Diagnostics.Process"},
                {"name": "Load", "parent": "System.Reflection.Assembly"},
            ],
            "pinvoke": [
                {"module": "advapi32.dll", "entry_point": "RegOpenKeyExW"}
            ],
        },
        "strings": [{"value": "SELECT * FROM Win32_Process"}],
    }
    reviewer = ReviewRunner()
    results = reviewer.run_review(metadata)
    by_rule = {}
    for rid, evidence in results.items():
        by_rule.setdefault(rid, []).extend(evidence)
    assert any(
        e["function"] == "System.Diagnostics.Process::Start"
        for e in by_rule.get("DOTNET_PROCESS_START", [])
    )
    assert any(
        e["function"] == "System.Reflection.Assembly::Load"
        for e in by_rule.get("DOTNET_IN_MEMORY_ASSEMBLY_LOAD", [])
    )
    assert any(
        e["function"] == "advapi32.dll::RegOpenKeyExW"
        for e in by_rule.get("DOTNET_REGISTRY_ACCESS", [])
    )
    assert any(
        "Win32_Process" in e["function"]
        for e in by_rule.get("DOTNET_WMI_QUERY", [])
    )


def test_native_binaries_do_not_gain_the_dotnet_surface():
    """The managed candidate values appear only for managed metadata."""
    from blint.lib.review_runner import ReviewRunner

    assert ReviewRunner._dotnet_import_surface({"imports": []}) == []
    assert ReviewRunner._dotnet_import_surface({"dotnet": {}}) == []


def test_user_strings_walk_survives_a_nonzero_root_offset():
    """The #US walk honors the documented root_offset contract.

    heap_reader() returns absolute offsets — it has already added
    root_offset — so the walk must not add it a second time. Every real
    caller passes root_offset=0, where the double-add is invisible; this
    fixture parses a region whose root sits at 64 bytes and demands the
    same walk a root-at-zero parse of the same stream produces.
    """
    values = ["Visible literal", "Second literal"]
    prefix = b"\xab" * 64
    region = make_assembly(extra_streams={"#US": _us_heap(values)})
    shifted = prefix + bytes(region)
    from_root = parse_metadata_stream(shifted, root_offset=len(prefix))
    assert from_root["user_strings_count"] == 2
    assert from_root["user_strings_sha256"] == hashlib.sha256(
        b"Visible literal\x00Second literal\x00"
    ).hexdigest()
    assert [s["value"] for s in from_root["strings"]] == values


# --------------------------------------------------------------------------
# W3.4: strong names — presence facts, never one verdict
# --------------------------------------------------------------------------

VARIANTS_DIR = "tests/data/pe/dotnet-strongname"


def _variant(name: str):
    """One of the VM-built variants (built with the .NET SDK on the Windows
    VM, script tests/scripts/build_strong_name_variants.ps1; tokens below
    pinned from [Reflection.AssemblyName]::GetAssemblyName there)."""
    import os

    path = os.path.join(VARIANTS_DIR, name)
    if not os.path.exists(path):
        pytest.skip(f"{name} fixture absent")
    return path


def test_strong_name_facts_on_a_fully_signed_shape():
    region = make_assembly(strong_name_signature=(b"\x11" * 128, 128, None))
    block = parse_region(region)
    sn = block["strong_name"]
    assert sn == {
        "strongnamesigned_flag": True,
        "signature_present": True,
        "signature_size": 128,
        "signature_all_zero": False,
        "declares_public_key": True,
        "public_key_size": 8,
        # The 8-byte blob is the token itself; computed, never copied.
        "public_key_token": bytes(range(8)).hex(),
        "delay_sign": False,
    }
    assert block["parse_status"] == "parsed"
    # The block's token and the identity block's token flow from the same
    # computation over the same blob.
    assert sn["public_key_token"] == block["assembly"]["public_key_token"]


def test_strong_name_delay_signed_shape_is_four_facts_not_one():
    """Flag clear, key declared, signature region present and null.

    The delay-signed shape a real build ships (verified against the VM's
    delaysigned.dll): the CLI header's STRONGNAMESIGNED bit is *clear*, the
    Assembly row still declares the full public key, and the signature
    region is all zero bytes. A block that said ``signed: false`` here, or
    ``signed: true`` over the key alone, would collapse four facts into a
    verdict blint never computed.
    """
    region = make_assembly(
        cli_flags=0x1,  # ILONLY only: STRONGNAMESIGNED clear
        strong_name_signature=(b"\x00" * 128, 128, None),
    )
    sn = parse_region(region)["strong_name"]
    assert sn["strongnamesigned_flag"] is False
    assert sn["declares_public_key"] is True
    assert sn["public_key_token"] == bytes(range(8)).hex()
    assert sn["signature_present"] is True
    assert sn["signature_all_zero"] is True
    # No AssemblyDelaySignAttribute row: Roslyn consumes it (measured - no
    # row is emitted with or without /delaysign, attribute in source or
    # not), so the null signature IS the observable fact and delay_sign
    # reads False beside it. The two never merge into one field.
    assert sn["delay_sign"] is False


def test_strong_name_public_signed_shape_keeps_the_flag_and_null_apart():
    """Flag SET over a null signature - the OSS-public-signed shape.

    Measured on 215 of 1,186 .NET 10 shared-framework assemblies and
    reproduced by the VM's publicsigned.dll: ``/publicsign`` writes the
    STRONGNAMESIGNED flag and leaves the signature region null. The flag
    and the null signature are stated independently because neither implies
    the other - and no combination of them implies the signature verifies.
    """
    region = make_assembly(
        cli_flags=0x9,
        strong_name_signature=(b"\x00" * 128, 128, None),
    )
    sn = parse_region(region)["strong_name"]
    assert sn["strongnamesigned_flag"] is True
    assert sn["signature_all_zero"] is True
    assert sn["declares_public_key"] is True


def test_strong_name_absent_directory_reports_absent_not_false():
    """No signature directory: present false, size zero, all-zero ABSENT.

    The emptiest artifact is the one a signing check most needs to state
    honestly (ground rule 32): ``signature_all_zero`` is withheld rather
    than written false, because an absent region vacuously satisfies "all
    zero" and that reading would turn unsigned into null-signed.
    """
    region = make_assembly()
    sn = parse_region(region)["strong_name"]
    assert sn["signature_present"] is False
    assert sn["signature_size"] == 0
    assert "signature_all_zero" not in sn
    assert parse_region(region)["parse_status"] == "parsed"


def test_strong_name_unreadable_signature_withholds_the_verdict():
    # Unmapped RVA: the gap is named, all_zero stays absent (rule 14).
    region = make_assembly(
        strong_name_signature=(None, 128, "strong_name_signature_unmapped"),
    )
    block = parse_region(region)
    sn = block["strong_name"]
    assert sn["signature_present"] is True
    assert sn["signature_size"] == 128
    assert "signature_all_zero" not in sn
    assert "strong_name_signature_unmapped" in block["degradations"]
    assert block["parse_status"] == "partial"


def test_strong_name_short_read_withholds_the_verdict():
    # Bytes shorter than the declared size: named, not read as zero.
    region = make_assembly(strong_name_signature=(b"\x00" * 64, 128, None))
    block = parse_region(region)
    assert "signature_all_zero" not in block["strong_name"]
    assert "strong_name_signature_short_read" in block["degradations"]


@contextlib.contextmanager
def _patched_strong_name_directory(variant: str, *, rva=None, size=None):
    """A copy of one committed variant with its StrongNameSignature
    directory rewritten, yielded as a path.

    The CLI header is located the way a PE reader locates it and not the
    way blint locates it - through the optional header's directory 14 and
    the section table, with pure ``struct`` - so a fixture built here
    cannot inherit a mapping bug from the code under test. ``rva`` and
    ``size`` are the two halves of the directory (II.25.3.3, offsets 32
    and 36); each is left alone when None.
    """
    import os
    import shutil
    import struct as _struct
    import tempfile

    src = _variant(variant)
    with tempfile.NamedTemporaryFile(suffix=".dll", delete=False) as fh:
        shutil.copyfile(src, fh.name)
        path = fh.name
    with open(path, "r+b") as fh:
        pe = fh.read()
        e_lfanew = _struct.unpack_from("<I", pe, 0x3C)[0]
        opt = e_lfanew + 24
        magic = _struct.unpack_from("<H", pe, opt)[0]
        dd = opt + (112 if magic == 0x20B else 96)
        cli_rva = _struct.unpack_from("<I", pe, dd + 14 * 8)[0]
        num_sections = _struct.unpack_from("<H", pe, e_lfanew + 6)[0]
        dir_count = _struct.unpack_from("<I", pe, opt + (108 if magic == 0x20B else 92))[0]
        sec_table = dd + dir_count * 8
        cli_off = -1
        for i in range(num_sections):
            s = sec_table + i * 40
            va = _struct.unpack_from("<I", pe, s + 12)[0]
            raw_size = _struct.unpack_from("<I", pe, s + 16)[0]
            raw_ptr = _struct.unpack_from("<I", pe, s + 20)[0]
            if raw_size and va <= cli_rva < va + raw_size:
                cli_off = raw_ptr + (cli_rva - va)
                break
        assert cli_off >= 0
        if rva is not None:
            fh.seek(cli_off + 32)
            fh.write(_struct.pack("<I", rva))
        if size is not None:
            fh.seek(cli_off + 36)
            fh.write(_struct.pack("<I", size))
    try:
        yield path
    finally:
        os.unlink(path)


def test_strong_name_read_cap_exceeded_on_a_real_pe():
    """The signature read cap, exceeded by a real file's patched header.

    Ground rule 33: the fixture must exceed the window, so this patches a
    real assembly's CLI header (the committed delaysigned.dll) to declare a
    StrongNameSignature size past MAX_STRONG_NAME_SIGNATURE_READ and runs
    the full file-level path - the cap is refused by name and the
    all-zero verdict is withheld.
    """
    oversize = pe_dotnet.MAX_STRONG_NAME_SIGNATURE_READ + 8192
    with _patched_strong_name_directory("delaysigned.dll", size=oversize) as path:
        block = parse_pe_dotnet(_lief_parse(path), path)
        sn = block["strong_name"]
        assert sn["signature_present"] is True
        assert sn["signature_size"] == oversize
        assert "strong_name_signature_exceeds_cap" in block["degradations"]
        assert "signature_all_zero" not in sn


def test_strong_name_unmapped_rva_on_a_real_pe():
    # The same file-level path with the directory pointed at an RVA no
    # section covers: refused by name, verdict withheld.
    with _patched_strong_name_directory("signed.dll", rva=0x70000000) as path:
        block = parse_pe_dotnet(_lief_parse(path), path)
        assert "strong_name_signature_unmapped" in block["degradations"]
        assert "signature_all_zero" not in block["strong_name"]
        assert block["strong_name"]["signature_present"] is True


def test_strong_name_half_declared_directory_is_named_not_normalised():
    """One half of the directory zero, the other not.

    A size with no RVA names no region, so there is nothing to size and
    nothing to read - but the header still contradicts itself, and that is
    a fact about the file. Reporting ``signature_size: 0`` alone would put
    a number blint never read where the header says something else and
    leave the contradiction invisible, which is the shape ground rule 11
    forbids. The size stays 0 because no region exists; the contradiction
    lives in the named degradation.
    """
    with _patched_strong_name_directory("signed.dll", rva=0) as path:
        block = parse_pe_dotnet(_lief_parse(path), path)
        sn = block["strong_name"]
        assert "strong_name_signature_directory_half_declared" in block["degradations"]
        assert sn["signature_present"] is False
        assert sn["signature_size"] == 0
        assert "signature_all_zero" not in sn
        # The flag is a header bit and survives untouched: the file still
        # claims to be strong-name signed, which is exactly why the
        # contradiction must be visible rather than read as "no signature".
        assert sn["strongnamesigned_flag"] is True

    # The mirror case - an RVA with a zero size - lands the same way.
    with _patched_strong_name_directory("signed.dll", size=0) as path:
        block = parse_pe_dotnet(_lief_parse(path), path)
        assert "strong_name_signature_directory_half_declared" in block["degradations"]
        assert block["strong_name"]["signature_present"] is False


def test_delay_sign_attribute_row_is_read_where_it_lives():
    # An AssemblyDelaySignAttribute row with value true -> delay_sign True;
    # with value false -> False; absent -> False. Measured: the row is not
    # emitted by Roslyn in any configuration, but the MSVC-managed MFC
    # pair in tier 5 carries one over a fully-written signature - which is
    # exactly why this is a separate fact and not a verdict.
    region = make_assembly(delay_sign=True)
    assert parse_region(region)["strong_name"]["delay_sign"] is True
    region = make_assembly(delay_sign=False)
    assert parse_region(region)["strong_name"]["delay_sign"] is False
    region = make_assembly()
    assert parse_region(region)["strong_name"]["delay_sign"] is False


def test_delay_sign_row_and_null_signature_coexist_independently():
    # The MFC pair's shape: the attribute row says delay-sign was *asked
    # for* while the signature region is fully written. Four facts, all
    # stated, none collapsed.
    region = make_assembly(
        delay_sign=True,
        cli_flags=0x9,
        strong_name_signature=(b"\x22" * 128, 128, None),
    )
    sn = parse_region(region)["strong_name"]
    assert sn["delay_sign"] is True
    assert sn["signature_all_zero"] is False
    assert sn["strongnamesigned_flag"] is True


def test_internals_visible_to_decodes_names_and_keys():
    key = bytes(range(160))
    key_hex = key.hex()
    token = hashlib.sha1(key).digest()[-8:][::-1].hex()
    region = make_assembly(ivt=[
        "Friend.Plain",
        f"FRIEND.Keyed, PublicKey={key_hex}",
        f"Friend.Spaced, PublicKey={key_hex[:80]} ",
    ])
    sn = parse_region(region)["strong_name"]
    entries = sn["internals_visible_to"]
    assert sn["internals_visible_to_count"] == 3
    assert entries[0] == {"name": "Friend.Plain"}
    # Case preserved byte-exactly; the token computed from the named key.
    assert entries[1]["name"] == "FRIEND.Keyed"
    assert entries[1]["public_key"] == key_hex
    assert entries[1]["public_key_token"] == token
    # Trailing space inside the component is stripped before hex parse.
    assert entries[2]["public_key_token"] == public_key_token(
        bytes.fromhex(key_hex[:80])
    )
    assert parse_region(region)["parse_status"] == "parsed"


def test_internals_visible_to_invalid_hex_key_is_named():
    region = make_assembly(ivt=["Bad.Key, PublicKey=zznotahexkey"])
    block = parse_region(region)
    entry = block["strong_name"]["internals_visible_to"][0]
    assert entry["name"] == "Bad.Key"
    assert entry["public_key"] == "zznotahexkey"
    assert "public_key_token" not in entry
    assert "internals_visible_to_public_key_invalid" in block["degradations"]


def test_internals_visible_to_nil_string_names_nothing():
    # A nil SerString (length 0) names no assembly: no entry, and no
    # accusation against the file for it.
    region = make_assembly(ivt=[""])
    block = parse_region(region)
    assert "internals_visible_to" not in block["strong_name"]
    assert "internals_visible_to_count" not in block["strong_name"]
    assert "internals_visible_to_value_invalid" not in block["degradations"]


def test_internals_visible_to_cap_is_exceeded_not_approached():
    """The IVT listing window: one row past the cap (ground rule 33).

    The cap is a listing bound only - no rule reads this list (the
    distribution measurement decided against any rule this packet), so a
    row past it is unlisted, not unexamined. The true count survives.
    """
    specs = [f"Friend.{i:04d}" for i in range(pe_dotnet.MAX_LISTED_IVT + 29)]
    region = make_assembly(ivt=specs)
    block = parse_region(region)
    sn = block["strong_name"]
    assert len(sn["internals_visible_to"]) == pe_dotnet.MAX_LISTED_IVT
    assert sn["internals_visible_to_count"] == len(specs)
    assert "internals_visible_to_listed_capped" in block["degradations"]
    assert block["parse_status"] == "partial"
    # The listing keeps row order - the first N friends, not a sample.
    assert sn["internals_visible_to"][0]["name"] == "Friend.0000"


def test_ivt_row_on_a_non_assembly_parent_is_not_a_target():
    """An InternalsVisibleTo row hung on a type grants nothing.

    The runtime honours assembly-scoped attributes and the ground-truth
    oracle walks GetAssemblyDefinition().GetCustomAttributes(); a hostile
    row parented on a TypeDef is listed by neither (ground rule 11: the
    negative fixture for the parent filter).
    """
    tables = {
        MODULE: [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]],
        TYPE_DEF: [[0, "Program", "", (None, 0), 1, 1]],
        METHOD_DEF: [[0, 0, 0, "Main", b"", 1]],
        ASSEMBLY: [[0x8004, 1, 0, 0, 0, 0, bytes(range(8)), "a", "neutral"]],
        ASSEMBLY_REF: [
            [1, 0, 0, 0, 0, b"\x00" * 8, "System.Runtime", "neutral", b""],
        ],
        TYPE_REF: [
            [(ASSEMBLY_REF, 1), "InternalsVisibleToAttribute",
             "System.Runtime.CompilerServices"],
        ],
        MEMBER_REF: [[(TYPE_REF, 1), ".ctor", b""]],
        CUSTOM_ATTRIBUTE: [
            # Parented on the TypeDef, not the Assembly row.
            [(TYPE_DEF, 1), (MEMBER_REF, 1),
             struct.pack("<H", 1) + _compress_uint(9) + b"Intruder"],
        ],
    }
    block = parse_region(build_metadata_stream(tables))
    sn = block["strong_name"]
    assert "internals_visible_to" not in sn
    assert "internals_visible_to_count" not in sn


def test_target_framework_cap_no_longer_stops_the_sweep():
    """W3.4 merged the attribute sweeps; the TF value cap must bound the
    value list, not leave the loop - InternalsVisibleTo rows after the
    cap would never be reached otherwise."""
    tables = {
        MODULE: [[0, "a.dll", b"\x01" * 16, b"\x00" * 16, b"\x00" * 16]],
        TYPE_DEF: [[0, "Program", "", (None, 0), 1, 1]],
        METHOD_DEF: [[0, 0, 0, "Main", b"", 1]],
        ASSEMBLY: [[0x8004, 1, 0, 0, 0, 0, bytes(range(8)), "a", "neutral"]],
        ASSEMBLY_REF: [
            [1, 0, 0, 0, 0, b"\x00" * 8, "System.Runtime", "neutral", b""],
        ],
        TYPE_REF: [
            [(ASSEMBLY_REF, 1), "TargetFrameworkAttribute",
             "System.Runtime.Versioning"],
            [(ASSEMBLY_REF, 1), "InternalsVisibleToAttribute",
             "System.Runtime.CompilerServices"],
        ],
        MEMBER_REF: [
            [(TYPE_REF, 1), ".ctor", b""],
            [(TYPE_REF, 2), ".ctor", b""],
        ],
    }
    tf_blob = struct.pack("<H", 1) + _compress_uint(6) + b".NETX,1"
    ivt_blob = struct.pack("<H", 1) + _compress_uint(10) + b"LateFriend"
    ca_rows = [
        [(ASSEMBLY, 1), (MEMBER_REF, 1), tf_blob]
        for _ in range(pe_dotnet.MAX_TARGET_FRAMEWORK_VALUES + 2)
    ]
    ca_rows.append([(ASSEMBLY, 1), (MEMBER_REF, 2), ivt_blob])
    tables[CUSTOM_ATTRIBUTE] = ca_rows
    block = parse_region(build_metadata_stream(tables))
    sn = block["strong_name"]
    assert "target_framework_values_capped" in block["degradations"]
    assert sn["internals_visible_to_count"] == 1
    assert sn["internals_visible_to"][0]["name"] == "LateFriend"


def test_read_cli_header_decodes_the_strong_name_directory():
    # cb long enough: RVA/size at offset 32 (beside ManagedNativeHeader
    # at 64). cb too short: the fields read zero - an older header that
    # has no such field, not a malformed one.
    window = bytearray(72)
    struct.pack_into("<I", window, 0, 72)
    struct.pack_into("<II", window, 32, 0x1234, 128)
    header = pe_dotnet.read_cli_header(bytes(window))
    assert header["strong_name_rva"] == 0x1234
    assert header["strong_name_size"] == 128
    short = bytearray(24)
    struct.pack_into("<I", short, 0, 24)
    header = pe_dotnet.read_cli_header(bytes(short))
    assert header["strong_name_rva"] == 0
    assert header["strong_name_size"] == 0


# The VM-built variants (real artifacts, committed): every fact below was
# measured on the VM before the parser was written. Tokens pinned from
# [Reflection.AssemblyName]::GetAssemblyName on the Windows 11 ARM64 VM:
# every key-bearing variant reports pkt=f761e003da14acbe; the two
# keyless ones report the empty token.
VARIANT_TOKEN = "f761e003da14acbe"


def test_variant_signed_dll():
    block = parse_pe_dotnet(_lief_parse(_variant("signed.dll")),
                            _variant("signed.dll"))
    sn = block["strong_name"]
    assert block["parse_status"] == "parsed"
    assert sn == {
        "strongnamesigned_flag": True,
        "signature_present": True,
        "signature_size": 128,
        "signature_all_zero": False,
        "declares_public_key": True,
        "public_key_size": 160,
        "public_key_token": VARIANT_TOKEN,
        "delay_sign": False,
    }


def test_variant_delaysigned_dll():
    block = parse_pe_dotnet(_lief_parse(_variant("delaysigned.dll")),
                            _variant("delaysigned.dll"))
    sn = block["strong_name"]
    assert sn["strongnamesigned_flag"] is False
    assert sn["signature_all_zero"] is True
    assert sn["declares_public_key"] is True
    assert sn["public_key_token"] == VARIANT_TOKEN
    assert sn["delay_sign"] is False


def test_variant_publicsigned_dll():
    block = parse_pe_dotnet(_lief_parse(_variant("publicsigned.dll")),
                            _variant("publicsigned.dll"))
    sn = block["strong_name"]
    assert sn["strongnamesigned_flag"] is True
    assert sn["signature_all_zero"] is True


def test_variant_unsigned_dll():
    block = parse_pe_dotnet(_lief_parse(_variant("unsigned.dll")),
                            _variant("unsigned.dll"))
    sn = block["strong_name"]
    assert sn["strongnamesigned_flag"] is False
    assert sn["declares_public_key"] is False
    assert sn["signature_present"] is False
    assert "signature_all_zero" not in sn


def test_variant_ivt_entries():
    block = parse_pe_dotnet(_lief_parse(_variant("ivt-signed.dll")),
                            _variant("ivt-signed.dll"))
    sn = block["strong_name"]
    entries = sn["internals_visible_to"]
    assert sn["internals_visible_to_count"] == 2
    assert [e["name"] for e in entries] == ["FRIEND.Keyed", "Friend.Second"]
    for entry in entries:
        # A keyed friend names the signer's own key here, so the computed
        # token equals the assembly's own token.
        assert entry["public_key_token"] == VARIANT_TOKEN
        assert len(entry["public_key"]) == 320
    # The keyless friend is legal only under an unsigned parent.
    plain = parse_pe_dotnet(_lief_parse(_variant("ivt-plain.dll")),
                            _variant("ivt-plain.dll"))["strong_name"]
    assert plain["declares_public_key"] is False
    assert plain["internals_visible_to"][0] == {"name": "Friend.Plain"}


def test_variant_ivt_delay_combines_the_facts():
    block = parse_pe_dotnet(_lief_parse(_variant("ivt-delay.dll")),
                            _variant("ivt-delay.dll"))
    sn = block["strong_name"]
    assert sn["strongnamesigned_flag"] is False
    assert sn["signature_all_zero"] is True
    assert sn["internals_visible_to_count"] == 2


def test_real_mfcm140_carries_a_delay_sign_row_over_a_full_signature():
    # The only real-world AssemblyDelaySignAttribute rows measured (the
    # MSVC-managed MFC pair, tier 5): delay_sign True with a fully written
    # signature and the flag set - the four-facts separation in the wild.
    path = _corpus_path("tier5-system/system32/mfcm140.dll")
    block = parse_pe_dotnet(_lief_parse(path), path)
    sn = block["strong_name"]
    assert sn["delay_sign"] is True
    assert sn["signature_all_zero"] is False
    assert sn["strongnamesigned_flag"] is True
    assert sn["public_key_token"] == "b03f5f7f11d50a3a"


def test_real_newtonsoft_strong_name_facts():
    path = _corpus_path(
        "tier2-managed/newtonsoft.json-13.0.3/lib/net45/Newtonsoft.Json.dll"
    )
    block = parse_pe_dotnet(_lief_parse(path), path)
    sn = block["strong_name"]
    assert sn["declares_public_key"] is True
    assert sn["public_key_size"] == 160
    assert sn["public_key_token"] == "30ad4fe6b2a6aeed"
    assert sn["signature_present"] is True
    assert sn["signature_all_zero"] is False
    assert sn["delay_sign"] is False
    # Three real targets, pinned from the ground-truth oracle: two under
    # the assembly's own key and one (the legacy Dynamic proxy) under a
    # different key - the computed tokens say which is which.
    targets = {
        e["name"]: e["public_key_token"]
        for e in sn["internals_visible_to"]
    }
    assert sn["internals_visible_to_count"] == 3
    assert targets["Newtonsoft.Json.Schema"] == "30ad4fe6b2a6aeed"
    assert targets["Newtonsoft.Json.Tests"] == "30ad4fe6b2a6aeed"
    assert targets["Newtonsoft.Json.Dynamic"] == "b9a188c8922137c6"


def test_real_managed_block_serializes_with_strong_name():
    import json

    path = _variant("signed.dll")
    block = parse_pe_dotnet(_lief_parse(path), path)
    json.dumps(block)


# --------------------------------------------------------------------------
# Sibling deps.json — framework-dependent .NET builds (issue #278)
# --------------------------------------------------------------------------

FXDEP_DIR = os.path.join("tests", "data", "pe", "dotnet-fxdep", "bin", "Release", "net10.0")


def _fxdep_file(name: str) -> str:
    path = os.path.join(FXDEP_DIR, name)
    if not os.path.exists(path):
        pytest.skip(f"dotnet-fxdep fixture {name} not present")
    return path


def _manifest(tmp_path, stem: str, payload) -> str:
    """Write a deps.json beside a placeholder binary and return its path."""
    binary = tmp_path / stem
    if stem.endswith(".dll"):
        binary.write_bytes(b"MZ" + b"\x00" * 62)
    else:
        binary.write_bytes(b"\x7fELF" + b"\x00" * 60)
    manifest = tmp_path / f"{os.path.splitext(stem)[0]}.deps.json"
    if isinstance(payload, (dict, list)):
        manifest.write_text(json.dumps(payload))
    else:
        manifest.write_text(payload)
    return str(binary)


def test_sibling_deps_json_path_derives_the_exact_stem(tmp_path):
    from blint.lib.binary_common import sibling_deps_json_path

    for stem in ("app.dll", "app.exe", "app", "My.App.dll", "My.App"):
        binary = tmp_path / stem
        binary.write_bytes(b"MZ")
        expected = os.path.join(str(tmp_path), f"{os.path.splitext(stem)[0]}.deps.json")
        assert sibling_deps_json_path(str(binary)) == expected


def test_read_sibling_deps_json_acceptance(tmp_path):
    from blint.lib.binary_common import read_sibling_deps_json

    good = {
        "runtimeTarget": {"name": ".NETCoreApp,Version=v10.0"},
        "libraries": {"Newtonsoft.Json/12.0.3": {"type": "package"}},
    }
    assert read_sibling_deps_json(_manifest(tmp_path, "app.dll", good)) == good
    # The extensionless apphost and the .exe apphost share the same lookup.
    assert read_sibling_deps_json(_manifest(tmp_path, "app", good)) == good
    assert read_sibling_deps_json(_manifest(tmp_path, "app.exe", good)) == good
    # No sibling, malformed JSON, or a JSON document without a non-empty
    # libraries map is not a dependency manifest.
    binary = tmp_path / "lonely.dll"
    binary.write_bytes(b"MZ")
    assert read_sibling_deps_json(str(binary)) == {}
    assert read_sibling_deps_json(_manifest(tmp_path, "broken.dll", "not json")) == {}
    assert read_sibling_deps_json(_manifest(tmp_path, "empty.dll", {"libraries": {}})) == {}
    assert read_sibling_deps_json(_manifest(tmp_path, "array.dll", [1, 2])) == {}


def test_sibling_deps_json_size_cap(tmp_path, monkeypatch):
    from blint.lib.binary_common import read_sibling_deps_json
    from blint.lib.pe_dotnet_shape import MAX_DEPS_JSON_BYTES

    payload = {"libraries": {"A/1.0": {"type": "package"}}}
    binary = _manifest(tmp_path, "app.dll", payload)
    real_getsize = os.path.getsize

    def fake_getsize(path, *args, **kwargs):
        if str(path).endswith(".deps.json"):
            return MAX_DEPS_JSON_BYTES + 1
        return real_getsize(path, *args, **kwargs)

    monkeypatch.setattr(os.path, "getsize", fake_getsize)
    assert read_sibling_deps_json(binary) == {}


def test_parse_reads_the_sibling_for_every_dotnet_shape():
    from blint.lib.binary import parse

    # The managed assembly (PE with CLI metadata), the Windows apphost (PE,
    # dotnet evidence from the apphost shape) and the non-Windows apphost
    # (Mach-O, evidence from the embedded dotnet-runtime host record) all
    # pick up the manifest that sits beside them.
    for name in ("fxapp.dll", "fxapp.exe", "fxapp"):
        metadata = parse(_fxdep_file(name))
        libraries = (metadata.get("dotnet_dependencies") or {}).get("libraries", {})
        assert "Newtonsoft.Json/12.0.3" in libraries
        assert metadata.get("dotnet_dependencies_source") == "sibling_file"


def test_parse_ignores_a_sibling_for_a_non_dotnet_binary(tmp_path):
    from blint.lib.binary import parse

    # A manifest that happens to sit beside an unrelated native binary is a
    # coincidence, not a dependency declaration of that binary.
    payload = {"libraries": {"Newtonsoft.Json/12.0.3": {"type": "package"}}}
    binary = _manifest(tmp_path, "msvc-hello-x64.exe", payload)
    metadata = parse(binary)
    assert not metadata.get("dotnet_dependencies")
    assert "dotnet_dependencies_source" not in metadata


def test_dotnet_assembly_package_names_maps_runtime_paths():
    from blint.lib.sbom import dotnet_assembly_package_names

    deps = {
        "targets": {
            ".NETCoreApp,Version=v10.0": {
                "Swashbuckle.AspNetCore/6.6.2": {
                    "runtime": {
                        "lib/netstandard2.0/Swashbuckle.AspNetCore.Swagger.dll": {},
                    }
                },
                "runtime.win-x64.System.IO.Ports/8.0.0": {
                    "runtime": {"runtimes/win/lib/net8.0/System.IO.Ports.dll": {}},
                },
                "System.IO.Ports/8.0.0": {
                    "runtime": {"lib/net8.0/System.IO.Ports.dll": {}},
                },
            }
        }
    }
    mapping = dotnet_assembly_package_names(deps)
    assert mapping["swashbuckle.aspnetcore.swagger"] == {"Swashbuckle.AspNetCore"}
    # An assembly shipped by both the base package and a RID-specific one
    # maps to both.
    assert mapping["system.io.ports"] == {
        "runtime.win-x64.System.IO.Ports",
        "System.IO.Ports",
    }
    # Tolerant of malformed shapes.
    assert dotnet_assembly_package_names({"targets": {"t": None}}) == {}
    assert dotnet_assembly_package_names(None) == {}


def test_assembly_refs_dropped_when_a_package_provides_the_assembly():
    from blint.lib.sbom import merge_dotnet_assembly_ref_components, process_dotnet_dependencies

    deps = {
        "libraries": {
            "Swashbuckle.AspNetCore/6.6.2": {
                "type": "package",
                "sha512": "sha512-" + base64.b64encode(b"\x00" * 64).decode(),
            }
        },
        "targets": {
            ".NETCoreApp,Version=v10.0": {
                "Swashbuckle.AspNetCore/6.6.2": {
                    "runtime": {
                        "lib/netstandard2.0/Swashbuckle.AspNetCore.Swagger.dll": {
                            "assemblyVersion": "6.6.2.0"
                        }
                    }
                }
            }
        },
    }
    merged = merge_dotnet_assembly_ref_components(
        process_dotnet_dependencies(deps, {}),
        [
            # Assembly name differs from the package id: still the package's
            # own assembly, dropped in favour of the package component.
            {"name": "Swashbuckle.AspNetCore.Swagger", "version": "6.6.2.0"},
            # Nothing in the manifest explains the shared framework's
            # assemblies; the AssemblyRef component keeps its place.
            {"name": "System.Runtime", "version": "10.0.0.0"},
        ],
        deps,
    )
    purls = sorted(str(c.purl) for c in merged)
    assert "pkg:nuget/Swashbuckle.AspNetCore@6.6.2" in purls
    assert not any(p.startswith("pkg:nuget/Swashbuckle.AspNetCore.Swagger@") for p in purls)
    assert "pkg:nuget/System.Runtime@10.0.0.0" in purls


def test_overlay_known_assembly_refs_are_tagged_then_reconciled():
    from blint.lib.sbom import (
        merge_dotnet_assembly_ref_components,
        process_dotnet_dependencies,
        reconcile_shadowed_dotnet_components,
    )

    # A package dll copied beside app.deps.json has no manifest of its own;
    # its AssemblyRefs point at neighbouring packages the directory's
    # manifest already named, which is what the overlay carries. The merge
    # only tags such a ref; the drop waits until the run's full component
    # set is visible.
    overlay = {"pkg:nuget/Microsoft.OpenApi": "pkg:nuget/Microsoft.OpenApi@1.6.14"}
    tagged = merge_dotnet_assembly_ref_components(
        [],
        [{"name": "Microsoft.OpenApi", "version": "1.6.14.0"}],
        None,
        overlay,
    )
    assert [str(c.purl) for c in tagged] == ["pkg:nuget/Microsoft.OpenApi@1.6.14.0"]
    tag_props = [p for p in tagged[0].properties if p.name == "internal:shadowed_by"]
    assert [p.value for p in tag_props] == ["pkg:nuget/Microsoft.OpenApi@1.6.14"]

    # When the package component exists in the same run (the app dll was
    # scanned and its manifest produced it), the tagged ref is dropped and
    # its edges leave the dependency graph.
    package_components = process_dotnet_dependencies(
        {
            "libraries": {
                "Microsoft.OpenApi/1.6.14": {
                    "type": "package",
                    "sha512": "sha512-" + base64.b64encode(b"\x00" * 64).decode(),
                }
            }
        },
        {},
    )
    survivors, removed = reconcile_shadowed_dotnet_components(
        package_components + tagged
    )
    assert [str(c.purl) for c in survivors] == ["pkg:nuget/Microsoft.OpenApi@1.6.14"]
    assert removed == {"pkg:nuget/Microsoft.OpenApi@1.6.14.0"}

    # When nothing in the run carries the package (a single dll scanned
    # inside a directory holding another app's manifest), the ref survives
    # as the dependency's only representation, with the tag stripped.
    survivors, removed = reconcile_shadowed_dotnet_components(list(tagged))
    assert [str(c.purl) for c in survivors] == ["pkg:nuget/Microsoft.OpenApi@1.6.14.0"]
    assert not removed
    assert not any(
        p.name == "internal:shadowed_by" for p in survivors[0].properties
    )

    # Without the overlay the ref was never tagged at all.
    kept = merge_dotnet_assembly_ref_components(
        [], [{"name": "Microsoft.OpenApi", "version": "1.6.14.0"}]
    )
    assert not any(
        p.name == "internal:shadowed_by" for p in kept[0].properties
    )


def test_build_deps_json_index(tmp_path):
    from blint.lib.sbom import build_deps_json_index

    (tmp_path / "app.deps.json").write_text(
        json.dumps({"libraries": {"Newtonsoft.Json/12.0.3": {"type": "package"}}})
    )
    (tmp_path / "broken.deps.json").write_text("{not json")
    index = build_deps_json_index([str(tmp_path / "app.dll")])
    records = index["records"][os.path.dirname(os.path.abspath(str(tmp_path / "app.dll")))]
    assert [(r["package"], r["version"]) for r in records["newtonsoft.json"]] == [
        ("Newtonsoft.Json", "12.0.3")
    ]
    # Manifests in directories with no binaries being scanned are not read.
    assert build_deps_json_index([str(tmp_path / "nowhere" / "app.dll")]) == {}


def test_fxdep_fixture_components_carry_package_versions():
    """The issue #278 reproducer's expectation, on the committed build.

    `dotnet build` of the committed project yields a framework-dependent
    output: `fxapp.dll` references Newtonsoft.Json at assembly version
    12.0.0.0 while the sibling `fxapp.deps.json` states package version
    12.0.3. The SBOM must name the package at 12.0.3 exactly once and must
    not restate it at 12.0.0.0.
    """
    from blint.lib.sbom import (
        _scratch_sbom,
        build_deps_json_index,
        process_exe_file,
    )

    fixture_files = [
        _fxdep_file("fxapp.dll"),
        _fxdep_file("Newtonsoft.Json.dll"),
        _fxdep_file("Serilog.dll"),
    ]
    deps_json_index = build_deps_json_index(fixture_files)
    scratch = _scratch_sbom()
    components = []
    per_file = []
    for dll in fixture_files:
        produced = process_exe_file(
            {}, False, dll, scratch, [], {}, False, False, None, deps_json_index
        )
        per_file.append(produced)
        components += produced
    purls = sorted(str(c.purl) for c in components)
    assert "pkg:nuget/Newtonsoft.Json@12.0.3" in purls
    assert not any(
        p.startswith("pkg:nuget/Newtonsoft.Json@12.0.0.0") for p in purls
    )
    assert "pkg:nuget/Serilog@4.2.0" in purls
    # A package dll's own parent also takes the manifest's package identity.
    parent = per_file[1][0]
    assert str(parent.purl) == "pkg:nuget/Newtonsoft.Json@12.0.3"
    parent_props = {p.name: p.value for p in parent.properties}
    assert parent_props["internal:version_source"] == "package_version"
    # The shared framework's assemblies stay AssemblyRef components with an
    # honest version source.
    runtime = next(c for c in components if str(c.purl).startswith("pkg:nuget/System.Runtime@"))
    runtime_props = {p.name: p.value for p in runtime.properties}
    assert runtime_props["internal:version_source"] == "assembly_version"


def _fxdep_copy(tmp_path, names=("fxapp.dll", "Newtonsoft.Json.dll", "Serilog.dll", "fxapp.deps.json")):
    import shutil

    for name in names:
        shutil.copy(_fxdep_file(name), tmp_path / name)
    return tmp_path


def _run_parent(path, index):
    """(parent component, all components) from process_exe_file for one file.

    A library-typed parent leads the returned components; an
    application-typed one is attached to the scratch BOM's metadata.
    """
    from blint.lib.sbom import _scratch_sbom, process_exe_file

    scratch = _scratch_sbom()
    components = process_exe_file({}, False, path, scratch, [], {}, False, False, None, index)
    attached = scratch.metadata.component.components
    return (attached[0] if attached else components[0]), components


def test_native_apphosts_keep_their_generic_identity(tmp_path):
    """A native apphost shares the application's stem but is not the NuGet
    package the manifest names for the managed assembly."""
    from blint.lib.sbom import build_deps_json_index

    _fxdep_copy(tmp_path, ("fxapp", "fxapp.exe", "fxapp.deps.json"))
    for name in ("fxapp", "fxapp.exe"):
        path = str(tmp_path / name)
        parent, components = _run_parent(path, build_deps_json_index([path]))
        assert str(parent.purl) == "pkg:generic/fxapp"
        purls = {str(c.purl) for c in components}
        # The manifest's packages are still the apphost's dependencies.
        assert "pkg:nuget/Newtonsoft.Json@12.0.3" in purls


def test_managed_files_still_take_the_manifest_identity(tmp_path):
    from blint.lib.sbom import build_deps_json_index

    _fxdep_copy(tmp_path)
    files = [str(tmp_path / n) for n in ("fxapp.dll", "Newtonsoft.Json.dll", "Serilog.dll")]
    index = build_deps_json_index(files)
    seen = {os.path.basename(path): str(_run_parent(path, index)[0].purl) for path in files}
    assert seen == {
        "fxapp.dll": "pkg:nuget/fxapp@1.0.0",
        "Newtonsoft.Json.dll": "pkg:nuget/Newtonsoft.Json@12.0.3",
        "Serilog.dll": "pkg:nuget/Serilog@4.2.0",
    }


def _two_manifest_dir(tmp_path, other_version, other_file_version=None):
    """The fixture directory plus a second manifest, copied from the real
    one with Newtonsoft.Json restated at ``other_version``. The second
    manifest sorts first, as the corpus's failing cases did."""
    _fxdep_copy(tmp_path)
    text = (tmp_path / "fxapp.deps.json").read_text()
    edited = text.replace("Newtonsoft.Json/12.0.3", f"Newtonsoft.Json/{other_version}")
    edited = edited.replace('"Newtonsoft.Json": "12.0.3"', f'"Newtonsoft.Json": "{other_version}"')
    edited = edited.replace("newtonsoft.json/12.0.3", f"newtonsoft.json/{other_version}")
    if other_file_version:
        edited = edited.replace("12.0.3.23909", other_file_version)
    assert edited != text or other_version == "12.0.3"
    (tmp_path / "aaa.deps.json").write_text(edited)
    return tmp_path


def _newtonsoft_parent(tmp_path):
    from blint.lib.sbom import build_deps_json_index

    path = str(tmp_path / "Newtonsoft.Json.dll")
    parent, _ = _run_parent(path, build_deps_json_index([path]))
    props = {p.name: p.value for p in parent.properties}
    return str(parent.purl), props["internal:version_source"]


def test_package_version_follows_the_manifest_that_matches_the_dll(tmp_path):
    # The alphabetically first manifest names 13.0.1 with a file version the
    # dll does not carry; fxapp.deps.json states the dll's own FileVersion.
    _two_manifest_dir(tmp_path, "13.0.1", "13.0.1.25517")
    assert _newtonsoft_parent(tmp_path) == (
        "pkg:nuget/Newtonsoft.Json@12.0.3",
        "package_version",
    )


def test_disagreeing_manifests_that_match_nothing_keep_the_assembly_identity(tmp_path):
    # Neither manifest matches the dll on file version, and their package
    # versions differ: the assembly-version identity stays.
    _two_manifest_dir(tmp_path, "13.0.1", "13.0.1.25517")
    text = (tmp_path / "fxapp.deps.json").read_text().replace("12.0.3.23909", "12.0.3.1")
    (tmp_path / "fxapp.deps.json").write_text(text)
    purl, source = _newtonsoft_parent(tmp_path)
    assert source == "assembly_version"
    assert purl.startswith("pkg:nuget/Newtonsoft.Json@12.0.0.0")


def test_ambiguous_manifests_keep_the_assembly_identity(tmp_path):
    # Both manifests state the dll's file version but different package
    # versions: nothing can settle it.
    _two_manifest_dir(tmp_path, "12.0.4")
    purl, source = _newtonsoft_parent(tmp_path)
    assert source == "assembly_version"
    assert purl.startswith("pkg:nuget/Newtonsoft.Json@12.0.0.0")


def test_agreeing_manifests_still_name_the_package_version(tmp_path):
    _two_manifest_dir(tmp_path, "12.0.3")
    assert _newtonsoft_parent(tmp_path) == (
        "pkg:nuget/Newtonsoft.Json@12.0.3",
        "package_version",
    )


def test_shadowed_assembly_refs_follow_every_candidate_package(tmp_path):
    from blint.lib.sbom import build_deps_json_index, merge_dotnet_assembly_ref_components

    # With two disagreeing manifests beside the dll, an AssemblyRef to
    # Newtonsoft.Json is tagged against both candidate packages, so it is
    # dropped when the dll the scan resolved to either of them is in the run.
    _two_manifest_dir(tmp_path, "13.0.1", "13.0.1.25517")
    path = str(tmp_path / "Serilog.dll")
    index = build_deps_json_index([path])
    merged = merge_dotnet_assembly_ref_components(
        [],
        [{"name": "Newtonsoft.Json", "version": "12.0.0.0"}],
        None,
        {},
        index,
        path,
    )
    tags = sorted(p.value for p in merged[0].properties if p.name == "internal:shadowed_by")
    assert tags == [
        "pkg:nuget/Newtonsoft.Json@12.0.3",
        "pkg:nuget/Newtonsoft.Json@13.0.1",
    ]


def test_malformed_manifest_entries_are_skipped(tmp_path):
    from blint.lib.sbom import (
        build_deps_json_index,
        dotnet_assembly_package_names,
        process_dotnet_dependencies,
    )

    _fxdep_copy(tmp_path, ("fxapp.dll", "Newtonsoft.Json.dll"))
    real = json.loads(Path(_fxdep_file("fxapp.deps.json")).read_text())
    libraries = dict(real["libraries"])
    libraries.update(
        {
            "NoVersion": {},
            "Foo/1.0": {"type": "package"},
            "NotADict/1.0": "text",
            "Odd/": {"type": "package"},
            "Digest/1.0": {"type": "package", "sha512": 7, "path": 3},
        }
    )
    payload = dict(real, libraries=libraries)
    payload["targets"] = {
        ".NETCoreApp,Version=v10.0": dict(
            next(iter(real["targets"].values())),
            **{"Foo/1.0": {"dependencies": ["x"], "runtime": ["y"]}, "Bad": 5},
        ),
        "broken": None,
    }
    (tmp_path / "fxapp.deps.json").write_text(json.dumps(payload))
    path = str(tmp_path / "fxapp.dll")
    _, components = _run_parent(path, build_deps_json_index([path]))
    purls = {str(c.purl) for c in components}
    # Well-formed entries of the same file are kept.
    assert "pkg:nuget/Newtonsoft.Json@12.0.3" in purls
    assert "pkg:nuget/Foo@1.0" in purls
    assert not any("NoVersion" in p or "NotADict" in p or "Odd" in p for p in purls)
    # Odd shapes at the top level do not raise either.
    assert process_dotnet_dependencies({"libraries": [1], "targets": "x"}, {}) == []
    assert process_dotnet_dependencies({"libraries": {}, "targets": {"t": []}}, {}) == []
    assert dotnet_assembly_package_names({"targets": ["x"]}) == {}
    assert dotnet_assembly_package_names("text") == {}


def test_generate_survives_a_malformed_sibling_manifest(tmp_path):
    _fxdep_copy(tmp_path, ("fxapp.dll",))
    (tmp_path / "fxapp.deps.json").write_text('{"libraries":{"Foo":{}, "Bar/1.0":{"type":"package"}}}')
    from blint.config import BlintOptions
    from blint.lib.sbom import generate

    out = str(tmp_path / "bom.json")
    options = BlintOptions(
        sbom_output=out, quiet_mode=True, src_dir_image=[str(tmp_path)]
    )
    generate(options, [str(tmp_path / "fxapp.dll")], [])
    purls = {c["purl"] for c in json.loads(Path(out).read_text()).get("components", [])}
    assert "pkg:nuget/Bar@1.0" in purls


def _generate_purls(tmp_path, files):
    """Every component purl (nested ones included) of a generate() run."""
    from blint.config import BlintOptions
    from blint.lib.sbom import generate

    out = str(tmp_path / "run-bom.json")
    options = BlintOptions(sbom_output=out, quiet_mode=True, src_dir_image=[str(tmp_path)])
    generate(options, files, [])
    bom = json.loads(Path(out).read_text())
    purls = []

    def walk(components):
        for comp in components:
            # A cryptographic-asset component is not a package and carries
            # no purl; the walk collects only the purls that are there.
            if comp.get("purl"):
                purls.append(comp["purl"])
            walk(comp.get("components") or [])

    walk(bom.get("components") or [])
    walk(bom["metadata"].get("component", {}).get("components") or [])
    purls.append(bom["metadata"].get("component", {}).get("purl"))
    return purls


def _build_and_obj_dirs(tmp_path, names=("fxapp.dll", "Newtonsoft.Json.dll", "fxapp.deps.json")):
    """A build directory with its manifest, and a manifest-less ``obj``
    directory holding a byte-identical copy of the application dll."""
    import shutil

    build = tmp_path / "bin"
    obj = tmp_path / "obj"
    build.mkdir()
    obj.mkdir()
    _fxdep_copy(build, names)
    shutil.copy(_fxdep_file("fxapp.dll"), obj / "fxapp.dll")
    return build, obj


def test_manifest_less_copy_follows_the_described_build_output(tmp_path):
    build, obj = _build_and_obj_dirs(tmp_path)
    files = [
        str(build / "fxapp.dll"),
        str(build / "Newtonsoft.Json.dll"),
        str(obj / "fxapp.dll"),
    ]
    purls = _generate_purls(tmp_path, files)
    assert "pkg:nuget/Newtonsoft.Json@12.0.3" in purls
    assert "pkg:nuget/fxapp@1.0.0" in purls
    # The copy neither restates the package at its assembly version nor
    # keeps a second parent under the assembly version.
    assert not any(p.startswith("pkg:nuget/Newtonsoft.Json@12.0.0.0") for p in purls)
    assert not any(p.startswith("pkg:nuget/fxapp@1.0.0.0") for p in purls)


def test_manifest_less_copy_with_different_content_is_not_aliased(tmp_path):
    from blint.lib.sbom import build_deps_json_index

    build, obj = _build_and_obj_dirs(tmp_path)
    # Same name, different bytes: a name alone is not evidence.
    (obj / "fxapp.dll").write_bytes((obj / "fxapp.dll").read_bytes() + b"\x00")
    index = build_deps_json_index([str(build / "fxapp.dll"), str(obj / "fxapp.dll")])
    assert index["aliases"] == {}


def test_assembly_ref_survives_when_no_manifest_entry_has_its_version(tmp_path):
    build, obj = _build_and_obj_dirs(tmp_path, ("fxapp.dll", "fxapp.deps.json"))
    files = [str(build / "fxapp.dll"), str(obj / "fxapp.dll")]
    purls = _generate_purls(tmp_path, files)
    assert not any(p.startswith("pkg:nuget/Newtonsoft.Json@12.0.0.0") for p in purls)

    # The manifest states a different assemblyVersion for Newtonsoft.Json:
    # the copy's reference to 12.0.0.0 matches nothing and stays.
    manifest = build / "fxapp.deps.json"
    text = manifest.read_text()
    assert '"assemblyVersion": "12.0.0.0"' in text
    manifest.write_text(text.replace('"assemblyVersion": "12.0.0.0"', '"assemblyVersion": "99.0.0.0"'))
    purls = _generate_purls(tmp_path, files)
    assert any(p.startswith("pkg:nuget/Newtonsoft.Json@12.0.0.0") for p in purls)
