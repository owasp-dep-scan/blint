# SPDX-License-Identifier: Apache-2.0
"""PDB public symbol reader (S_PUB32), the name source for a PE's own runtime.

A mingw-w64 image links ``__stack_chk_fail`` and the ``__*_chk`` wrappers
statically, so their names exist only in the CodeView PDB the build wrote
beside the executable; the image itself carries no symbol table. The facts
that count calls to such functions need their addresses, and the PDB's
public symbols (the ``S_PUB32`` records of the DBI's symbol-record stream)
are the published source of that mapping.

Only the streams the join needs are read: the MSF directory, the info
stream (whose GUID and age must match the image's CodeView entry), the DBI
stream (which names the symbol-record stream) and the record stream itself.
Everything is length- and bounds-checked: the PDB is a build artifact
outside the image and is not trusted.

The layout follows the Microsoft MSF/DBI structures as LLVM reads them
(``llvm/DebugInfo/PDB/Native``): a block-sized-block container, the DBI
header with ``SymRecordStreamIndex`` at offset 20, and CodeView symbol
records whose 16-bit length counts everything after its own field, which
is how the writers lay the publics records out (llvm-pdbutil prints the
same record sizes this reader walks).
"""

from __future__ import annotations

import contextlib
import mmap
import struct
from pathlib import Path

from blint.lib.pe_debug import pdb_filename
from blint.logger import LOG

# "Microsoft C/C++ MSF 7.00\r\n" + the DOS end marker. Checked as a prefix:
# the last bytes of the 32-byte magic are padding some writers zero out.
MSF_MAGIC_PREFIX = b"Microsoft C/C++ MSF 7.00\r\n"
SUPERBLOCK_OFFSET = 0x20
# Block sizes the format allows (llvm's MSF: 512, 1024, 2048, 4096).
BLOCK_SIZES = (0x200, 0x400, 0x800, 0x1000)
# Directory bookkeeping caps: a hostile PDB must not drive large allocations
# from its own claimed sizes. Real PDBs hold at most a few thousand streams.
MAX_STREAMS = 0x10000
MAX_DIRECTORY_BYTES = 0x1000000
# The largest PDB read at all. The file is mapped, not copied, and only the
# info, DBI and symbol-record streams are ever extracted from it.
MAX_PDB_BYTES = 0x80000000

# CodeView symbol records: S_PUB32 with its (flags u32, offset u32, section
# u16) payload, and the padding filler writers align records with.
S_PUB32 = 0x110E
# The record length counts everything after its own two-byte field, so the
# smallest S_PUB32 body is type + flags + offset + section + a bare name NUL.
S_PUB32_MIN_LEN = 12

# DBI header field offsets (the 64-byte DbiStreamHeader).
DBI_SYMREC_STREAM_OFFSET = 20


def _stream_bytes(data: bytes, block_size: int, blocks: list[int] | None, size: int) -> bytes:
    """Concatenate a stream's blocks, bounded by what the file actually holds."""
    if not blocks or size == 0 or size == 0xFFFFFFFF:
        return b""
    out = bytearray()
    remaining = size
    for block in blocks:
        if remaining <= 0:
            break
        start = block * block_size
        if start < 0 or start + block_size > len(data):
            break
        chunk = data[start : start + block_size]
        out += chunk[:remaining]
        remaining -= len(chunk)
    return bytes(out)


class _MsfDirectory:
    """The stream table of an MSF container; streams are read on demand.

    The superblock names the block size and the directory's size and block
    map; the directory names the stream count, each size and each block
    list. Only the streams a caller asks for are copied out, so a directory
    whose streams all point at the same blocks cannot multiply the file's
    size in memory.
    """

    def __init__(self, data, block_size: int, sizes: tuple, block_lists: list[list[int]]):
        self.data = data
        self.block_size = block_size
        self.sizes = sizes
        self.block_lists = block_lists

    def __len__(self) -> int:
        return len(self.sizes)

    def stream(self, index: int) -> bytes:
        if index < 0 or index >= len(self.sizes):
            return b""
        return _stream_bytes(
            self.data, self.block_size, self.block_lists[index], self.sizes[index]
        )


def _msf_directory(data) -> _MsfDirectory | None:
    """Read the MSF stream table, or None when it does not parse.

    A stream whose claimed size exceeds the file simply reads short: the
    blocks must exist in the file, so a hostile size cannot widen the read.
    """
    if len(data) < SUPERBLOCK_OFFSET + 24 or data[: len(MSF_MAGIC_PREFIX)] != MSF_MAGIC_PREFIX:
        return None
    block_size, _free_block, _num_blocks, dir_size, _unknown, block_map = struct.unpack_from(
        "<IIIIII", data, SUPERBLOCK_OFFSET
    )
    if block_size not in BLOCK_SIZES or dir_size > MAX_DIRECTORY_BYTES or dir_size == 0:
        return None
    dir_blocks_needed = (dir_size + block_size - 1) // block_size
    map_start = block_map * block_size
    if map_start < 0 or map_start + 4 * dir_blocks_needed > len(data):
        return None
    dir_blocks = list(struct.unpack_from(f"<{dir_blocks_needed}I", data, map_start))
    directory = _stream_bytes(data, block_size, dir_blocks, dir_size)
    if len(directory) < 4:
        return None
    (num_streams,) = struct.unpack_from("<I", directory, 0)
    if num_streams > MAX_STREAMS:
        return None
    sizes_at = 4
    if len(directory) < sizes_at + 4 * num_streams:
        return None
    sizes = struct.unpack_from(f"<{num_streams}I", directory, sizes_at)
    blocks_at = sizes_at + 4 * num_streams
    block_lists: list[list[int]] = []
    for size in sizes:
        if size == 0 or size == 0xFFFFFFFF:
            block_lists.append([])
            continue
        count = (size + block_size - 1) // block_size
        if len(directory) < blocks_at + 4 * count:
            return None
        block_lists.append(list(struct.unpack_from(f"<{count}I", directory, blocks_at)))
        blocks_at += 4 * count
    return _MsfDirectory(data, block_size, sizes, block_lists)


def _parse_pub32_records(records: bytes) -> list[tuple[str, int, int]] | None:
    """The (name, section, offset) triples of the record stream, or None.

    Each record opens with a 16-bit length that counts everything after
    its own field, so the record spans ``length + 2`` bytes, name included
    and NUL-terminated, padded to four bytes. Records of other kinds (the
    global data and procedure references a linker may interleave) are
    stepped over. A record whose length does not fit the stream makes the
    whole walk fail: a partial map would read as complete, and an absent
    name would then be taken as an absent call.
    """
    pubs: list[tuple[str, int, int]] = []
    offset = 0
    total = len(records)
    while offset + 4 <= total:
        (record_len,) = struct.unpack_from("<H", records, offset)
        if record_len == 0xF0F0:  # the four-byte record padding filler
            offset += 2
            continue
        record_total = record_len + 2
        if record_len < 2 or offset + record_total > total:
            return None
        (record_type,) = struct.unpack_from("<H", records, offset + 2)
        if record_type == S_PUB32:
            if record_len < S_PUB32_MIN_LEN:
                return None
            _flags, section_offset, section = struct.unpack_from("<IIH", records, offset + 4)
            raw_name = records[offset + S_PUB32_MIN_LEN + 2 : offset + record_total]
            name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if name:
                pubs.append((name, section, section_offset))
        offset += record_total + (-record_total % 4)
    return pubs


def pdb_public_symbols(
    exe_file: str,
    codeview_pdb_path: str | None,
    codeview_guid: str | None,
    codeview_age: int | None,
    imagebase: int,
    section_rvas: dict[int, int],
) -> dict[str, int]:
    """The PDB's public symbols as ``name -> absolute virtual address``.

    The PDB file is the one the CodeView entry names, looked up by file
    name beside the image (the recorded path is the build machine's, so
    only its last segment can resolve). ``imagebase`` and ``section_rvas``
    come from the image itself: a public symbol records its section index
    and offset, and the absolute address is the image base plus the
    section's RVA plus that offset.

    When the image carries a GUID and the PDB one too, they must match,
    and the same for the age: a PDB from another build names addresses
    that would silently corrupt every fact reading them. An unreadable,
    unmatched or symbol-less PDB yields an empty map — callers treat that
    as "no names available", never as evidence of absence.
    """
    if not codeview_pdb_path or not imagebase or not section_rvas:
        return {}
    directory = Path(exe_file).parent
    target = pdb_filename(codeview_pdb_path).lower()
    if not target:
        return {}
    pdb_file = None
    with contextlib.suppress(OSError):
        for candidate in directory.iterdir():
            if candidate.name.lower() == target:
                pdb_file = candidate
                break
    if pdb_file is None:
        return {}
    try:
        # A regular file only: a FIFO would block the read and a device
        # (a link to /dev/zero) would never end.
        if not pdb_file.is_file():
            return {}
        size = pdb_file.stat().st_size
        if size == 0 or size > MAX_PDB_BYTES:
            return {}
        with (
            pdb_file.open("rb") as handle,
            mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data,
        ):
            return _public_symbols_from(
                data, str(pdb_file), codeview_guid, codeview_age, imagebase, section_rvas
            )
    except (OSError, ValueError) as exc:
        LOG.debug(f"Unable to read PDB {pdb_file}: {exc}")
        return {}


def _public_symbols_from(
    data,
    pdb_name: str,
    codeview_guid: str | None,
    codeview_age: int | None,
    imagebase: int,
    section_rvas: dict[int, int],
) -> dict[str, int]:
    """The public symbols of one mapped PDB, joined to the image by GUID and age."""
    msf = _msf_directory(data)
    if msf is None or len(msf) <= 3:
        LOG.debug(f"PDB {pdb_name} does not parse as an MSF container")
        return {}
    info = msf.stream(1)
    # The info stream opens with version and signature words, the age, then
    # the 16-byte GUID; a stream too short to hold them cannot be joined to
    # the image, and an unjoined PDB names nothing.
    if len(info) < 28:
        return {}
    (age,) = struct.unpack_from("<I", info, 8)
    d1, d2, d3 = struct.unpack_from("<IHH", info, 12)
    guid = f"{d1:08X}-{d2:04X}-{d3:04X}-{info[20:22].hex().upper()}-{info[22:28].hex().upper()}"
    if not codeview_guid or codeview_guid.upper() != guid:
        LOG.debug(f"PDB {pdb_name} GUID {guid} does not match the image's {codeview_guid}")
        return {}
    if codeview_age is not None and age != codeview_age:
        LOG.debug(f"PDB {pdb_name} age {age} does not match the image's {codeview_age}")
        return {}
    dbi = msf.stream(3)
    if len(dbi) < DBI_SYMREC_STREAM_OFFSET + 2:
        return {}
    (record_stream_index,) = struct.unpack_from("<H", dbi, DBI_SYMREC_STREAM_OFFSET)
    if record_stream_index >= len(msf):
        return {}
    pubs = _parse_pub32_records(msf.stream(record_stream_index))
    if pubs is None:
        LOG.debug(f"PDB {pdb_name} has a malformed symbol-record stream")
        return {}
    result: dict[str, int] = {}
    for name, section, section_offset in pubs:
        if section <= 0:
            continue
        rva = section_rvas.get(section)
        if rva is None:
            continue
        result.setdefault(name, imagebase + rva + section_offset)
    return result
