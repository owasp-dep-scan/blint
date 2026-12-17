"""Encrypted Mach-O slices: only the encrypted slice is not assessed.

The fixture is the committed arm64 build with its 24-byte LC_UUID command
rewritten as LC_ENCRYPTION_INFO_64 (cmd 0x2C, cryptoff 0x1000, cryptsize
0x4000), the shape an App Store binary carries. A universal file whose
primary slice is encrypted still has a clean second slice, which is
decoded and analysed under its own architecture. A slice whose cryptid is
0 (a decrypted dump keeps the load command) is analysed like any other.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

pytestmark = pytest.mark.needs_disassembler

SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety"
ARM64_DYLIB = SUBSET / "bin/apple/macos-arm64/plain-O2/binary__bin01_libc_call_sizes.dylib"
LC_UUID = 0x1B
LC_ENCRYPTION_INFO_64 = 0x2C
CPU_TYPE_ARM64 = 0x0100000C


def _with_encryption(source: Path, crypt_id: int) -> bytes:
    data = bytearray(source.read_bytes())
    magic, _cpu, _sub, _filetype, ncmds, _size = struct.unpack_from("<IiiIII", data, 0)
    assert magic == 0xFEEDFACF
    offset = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmd == LC_UUID and cmdsize == 24:
            struct.pack_into(
                "<IIIIII", data, offset, LC_ENCRYPTION_INFO_64, 24, 0x1000, 0x4000, crypt_id, 0
            )
            return bytes(data)
        offset += cmdsize
    raise AssertionError("fixture has no LC_UUID load command to patch")


def _universal(first: bytes, second: bytes) -> bytes:
    align = 0x1000
    first_offset = align
    second_offset = (first_offset + len(first) + align - 1) // align * align
    header = struct.pack(">II", 0xCAFEBABE, 2)
    header += struct.pack(">iiIII", CPU_TYPE_ARM64, 0, first_offset, len(first), 12)
    header += struct.pack(">iiIII", CPU_TYPE_ARM64, 0, second_offset, len(second), 12)
    return (
        header
        + b"\0" * (first_offset - len(header))
        + first
        + b"\0" * (second_offset - first_offset - len(first))
        + second
    )


def test_clean_slice_after_an_encrypted_primary_slice_is_analysed(tmp_path):
    clean = ARM64_DYLIB.read_bytes()
    path = tmp_path / "universal-encrypted-primary.dylib"
    path.write_bytes(_universal(_with_encryption(ARM64_DYLIB, 1), clean))
    metadata = parse(str(path), True)
    assert metadata.get("is_universal") is True
    assert metadata.get("is_encrypted") is True
    report = analyze_binary(str(path), metadata)
    first, second = report.coverage
    assert first.binary.slice is not None and first.binary.slice.index == 0
    assert first.functions_analysed == 0
    assert first.not_assessed_counts["encrypted-text"] == first.functions_known > 0
    # The second slice is the unmodified build: every function it knows is
    # analysed, and its findings are the plain build's.
    assert second.binary.slice is not None and second.binary.slice.index == 1
    assert second.not_assessed_counts["not-disassembled"] == 0
    assert second.functions_known == second.functions_analysed > 0
    plain = analyze_binary(str(ARM64_DYLIB), parse(str(ARM64_DYLIB), True))
    assert sorted((f.rule_id, f.address) for f in report.findings) == sorted(
        (f.rule_id, f.address) for f in plain.findings
    )
    assert all(f.binary.slice is not None and f.binary.slice.index == 1 for f in report.findings)


def test_cryptid_zero_slice_is_analysed(tmp_path):
    path = tmp_path / "decrypted.dylib"
    path.write_bytes(_with_encryption(ARM64_DYLIB, 0))
    metadata = parse(str(path), True)
    assert not metadata.get("is_encrypted")
    assert metadata.get("disassembly_skipped") is None
    report = analyze_binary(str(path), metadata)
    (record,) = report.coverage
    assert record.not_assessed_counts["encrypted-text"] == 0
    assert record.functions_analysed == record.functions_known > 0
