# SPDX-License-Identifier: Apache-2.0
"""Hostile inputs for the signature readers, built from the real fixtures.

The APK Signing Block, the v4 idsig, the kernel module trailer, the
PKCS#7/CMS walker and the Mach-O SuperBlob all read lengths, counts and
offsets out of attacker-controlled bytes. Each test takes a committed,
tool-signed fixture and breaks one field: sizes that disagree, lengths
past the end, wrapping lengths, repeated IDs, deep nesting and huge
counts. Nothing may raise, recurse without bound or allocate in
proportion to a size field; a broken structure reads as malformed.
"""

import random
import struct
import zipfile
from pathlib import Path

import pytest

from blint.lib.apk_signature import (
    SCHEME_V2_ID,
    find_signing_block,
    parse_idsig,
    parse_signing_block,
)
from blint.lib.crypto_signatures import macho_hash_types, msix_signature
from blint.lib.kernel_signature import (
    MAX_CERTIFICATES,
    MAX_SIGNER_INFOS,
    MODULE_SIGNATURE_MARKER,
    TRAILER_SIZE,
    parse_kernel_module_signature,
    walk_cms_algorithms,
)

CRYPTO_DATA = Path(__file__).parent / "data" / "crypto"


def _bytes(name: str) -> bytes:
    path = CRYPTO_DATA / name
    if not path.exists():
        pytest.skip(f"fixture {name} is not present")
    return path.read_bytes()


def _der(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    length = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content


def _tlv(data: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER TLV at ``pos``."""
    length = data[pos + 1]
    start = pos + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[start : start + count], "big")
        start += count
    return data[pos], start, start + length


# ---------------------------------------------------------------------------
# APK Signing Block.
# ---------------------------------------------------------------------------
def _apk_block(data: bytes) -> tuple[int, int, int]:
    """(block start, footer start, central directory offset) of an APK."""
    span = find_signing_block(data)
    assert span is not None
    return span[0], span[1], span[1] + 24


def test_apk_size_fields_that_disagree_name_no_block():
    data = bytearray(_bytes("apk-v31-p384-rsa3072.apk"))
    start, footer, _ = _apk_block(bytes(data))
    leading = bytearray(data)
    struct.pack_into("<Q", leading, start, struct.unpack_from("<Q", data, start)[0] + 8)
    assert find_signing_block(bytes(leading)) is None
    trailing = bytearray(data)
    struct.pack_into("<Q", trailing, footer, 0xFFFFFFFFFFFFFFF0)
    assert find_signing_block(bytes(trailing)) is None
    assert parse_signing_block(bytes(trailing))["available"] is False


def test_apk_pair_length_past_the_block_and_wrapping():
    data = _bytes("apk-v31-p384-rsa3072.apk")
    start, _, _ = _apk_block(data)
    for size in (1 << 40, 0xFFFFFFFFFFFFFFFF, 3, 0):
        broken = bytearray(data)
        struct.pack_into("<Q", broken, start + 8, size)
        result = parse_signing_block(bytes(broken))
        assert result["parse_status"] == "malformed"


def test_apk_repeated_scheme_id_counts_once():
    """apksig's findApkSignatureSchemeBlock returns the first pair with
    the ID; a second v2 pair is reported, not read as a second scheme."""
    data = bytearray(_bytes("corpus-rsa-signed.apk"))
    start, footer, cd_offset = _apk_block(bytes(data))
    first_size = struct.unpack_from("<Q", data, start + 8)[0]
    first_pair = bytes(data[start + 8 : start + 16 + first_size])
    assert struct.unpack_from("<I", first_pair, 8)[0] == SCHEME_V2_ID
    block_size = struct.unpack_from("<Q", data, start)[0] + len(first_pair)
    rebuilt = (
        struct.pack("<Q", block_size)
        + bytes(data[start + 8 : footer])
        + first_pair
        + struct.pack("<Q", block_size)
        + b"APK Sig Block 42"
    )
    grown = bytearray(data[:start] + rebuilt + data[cd_offset:])
    eocd = grown.rfind(b"PK\x05\x06")
    struct.pack_into("<I", grown, eocd + 16, cd_offset + len(first_pair))
    result = parse_signing_block(bytes(grown))
    assert [s["scheme"] for s in result["schemes"]] == ["v2", "v3"]
    assert result["duplicate_ids"] == ["0x7109871a"]
    assert result["parse_status"] == "malformed"


def test_apk_signer_sequence_length_overflow_is_malformed():
    """The scheme value is one length-prefixed signer sequence; a prefix
    past the value names no signers instead of reading the raw bytes."""
    data = bytearray(_bytes("corpus-rsa-signed.apk"))
    start, _, _ = _apk_block(bytes(data))
    struct.pack_into("<I", data, start + 20, 0xFFFFFFFF)
    result = parse_signing_block(bytes(data))
    v2 = next(s for s in result["schemes"] if s["scheme"] == "v2")
    assert v2["signers"] == [{"parse_status": "malformed"}]
    assert result["parse_status"] == "malformed"


def test_apk_truncated_certificate_list_is_malformed():
    data = bytearray(_bytes("corpus-rsa-signed.apk"))
    start, _, _ = _apk_block(bytes(data))
    # v2 value: sequence u32, signer u32, signed-data u32, digests u32 and
    # the digests, then the certificates u32 and the first certificate's
    # u32; that one is pushed past the list.
    value = start + 20
    digests_len = struct.unpack_from("<I", data, value + 12)[0]
    certificates = value + 16 + digests_len
    first_certificate = struct.unpack_from("<I", data, certificates + 4)[0]
    struct.pack_into("<I", data, certificates + 4, first_certificate + 1)
    result = parse_signing_block(bytes(data))
    v2 = next(s for s in result["schemes"] if s["scheme"] == "v2")
    assert v2["signers"][0]["parse_status"] == "malformed"
    assert result["parse_status"] == "malformed"


def test_apk_eocd_magic_inside_the_comment_is_skipped():
    """A comment that holds the EOCD magic does not pass for the record:
    only a record whose comment length reaches the end counts."""
    data = _bytes("corpus-ec-signed.apk")
    eocd = data.rfind(b"PK\x05\x06")
    # A whole fake record (comment length 0) followed by four more bytes:
    # its comment length does not reach the end, the real record's does.
    comment = b"PK\x05\x06" + b"\x00" * 12 + struct.pack("<I", 0x40) + b"\x00\x00" + b"tail"
    patched = bytearray(data[:eocd] + data[eocd:] + comment)
    struct.pack_into("<H", patched, eocd + 20, len(comment))
    result = parse_signing_block(bytes(patched))
    assert result["parse_status"] == "parsed"
    assert {s["scheme"] for s in result["schemes"]} == {"v2", "v3"}


def test_apk_every_truncation_and_random_corruption_is_handled():
    data = _bytes("apk-v31-p384-rsa3072.apk")
    for cut in range(0, len(data), 97):
        parse_signing_block(data[:cut])
    rng = random.Random(356)
    start, footer, _ = _apk_block(data)
    for _ in range(400):
        broken = bytearray(data)
        for _ in range(rng.randint(1, 6)):
            position = rng.randrange(start, footer)
            broken[position : position + 4] = rng.choice(
                [
                    b"\xff\xff\xff\xff",
                    b"\x00\x00\x00\x00",
                    b"\x7f\xff\xff\xff",
                    b"\x01\x00\x00\x00",
                ]
            )
        result = parse_signing_block(bytes(broken))
        assert result["parse_status"] in ("parsed", "malformed", "absent")


def test_idsig_lengths_past_the_end_are_malformed():
    data = _bytes("corpus-rsa-signed.apk.idsig")
    for offset in (4, 4 + 4 + 45, len(data) - 4100):
        for value in (0xFFFFFFFF, 0x7FFFFFFF, len(data)):
            broken = bytearray(data)
            struct.pack_into("<I", broken, offset, value)
            assert parse_idsig(bytes(broken))["parse_status"] == "malformed"


# ---------------------------------------------------------------------------
# Kernel module trailer.
# ---------------------------------------------------------------------------
def _trailer_offset(data: bytes) -> int:
    return len(data) - len(MODULE_SIGNATURE_MARKER) - TRAILER_SIZE


def test_kernel_sig_len_larger_than_the_file():
    data = bytearray(_bytes("kernel-module-sha512.ko"))
    for sig_len in (len(data), 0xFFFFFFFF, 0x80000000):
        struct.pack_into(">I", data, _trailer_offset(bytes(data)) + 8, sig_len)
        result = parse_kernel_module_signature(bytes(data))
        assert result["parse_status"] == "malformed"
        assert result["pkcs7"] == b""


def test_kernel_marker_without_trailer_and_missing_marker():
    data = _bytes("kernel-module-sha512.ko")
    assert parse_kernel_module_signature(MODULE_SIGNATURE_MARKER)["parse_status"] == "malformed"
    assert parse_kernel_module_signature(b"\x00" * 5 + MODULE_SIGNATURE_MARKER)[
        "parse_status"
    ] == ("malformed")
    assert parse_kernel_module_signature(data[:-1])["parse_status"] == "no_signature"
    assert parse_kernel_module_signature(data[:1472])["parse_status"] == "no_signature"


def test_kernel_signer_and_key_id_lengths_cannot_overflow():
    data = bytearray(_bytes("kernel-module-sha512.ko"))
    offset = _trailer_offset(bytes(data))
    data[offset + 3] = 0xFF  # signer_len
    data[offset + 4] = 0xFF  # key_id_len
    # sig_len leaves 100 bytes before the signature: the key id and the
    # signer name (255 each) cannot both fit.
    struct.pack_into(">I", data, offset + 8, offset - 100)
    result = parse_kernel_module_signature(bytes(data))
    assert result["parse_status"] == "malformed"


def test_kernel_pkcs7_truncations_never_raise():
    data = _bytes("kernel-module-sha512.ko")
    pkcs7 = data[1472 : _trailer_offset(data)]
    for cut in range(0, len(pkcs7), 7):
        walked = walk_cms_algorithms(pkcs7[:cut])
        assert cut == 0 or walked["parse_error"]


# ---------------------------------------------------------------------------
# PKCS#7 / CMS walker.
# ---------------------------------------------------------------------------
def test_cms_deep_indefinite_nesting_is_capped():
    nested = b"\x00\x00"
    for _ in range(5000):
        nested = b"\x30\x80" + nested + b"\x00\x00"
    walked = walk_cms_algorithms(nested)
    assert walked["parse_error"] and "nesting" in walked["parse_error"]


def test_cms_deep_definite_nesting_inside_a_certificate():
    leaf = b"\x05\x00"
    for _ in range(3000):
        leaf = _der(0x30, leaf)
    with zipfile.ZipFile(_bytes_path("msix-rsa3072.msix")) as archive:
        der = archive.read("AppxSignature.p7x")[4:]
    # Swap the certificate set for one certificate that is 3000 SEQUENCEs
    # deep; the walk reads it as unparseable and keeps the signer.
    _, content, _ = _tlv(der, 0)
    _, explicit, _ = _tlv(der, content + 11)
    _, signed, signed_end = _tlv(der, explicit)
    position = signed
    fields = []
    while position < signed_end:
        tag, start, end = _tlv(der, position)
        fields.append((tag, der[position:end]))
        position = end
    rebuilt = b"".join(_der(0xA0, leaf) if tag == 0xA0 else field for tag, field in fields)
    content_info = _der(
        0x30, _der(0x06, bytes.fromhex("2a864886f70d010702")) + _der(0xA0, _der(0x30, rebuilt))
    )
    walked = walk_cms_algorithms(content_info)
    assert walked["signer_infos"][0]["digest_algorithm"] == "sha256"
    assert len(walked["certificates"]) == 1
    assert walked["certificates"][0]["key"] is None
    assert walked["certificates"][0]["parse_error"]


def test_cms_huge_counts_are_capped():
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("608648016503040201")))
    digests = _der(0x31, algorithm * 50000)
    certificate = _der(0x30, _der(0x30, b""))
    signer = _der(
        0x30,
        _der(0x02, b"\x01")
        + _der(0x80, b"\x01" * 20)
        + algorithm
        + _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")))
        + _der(0x04, b"\x00"),
    )
    signed = (
        _der(0x02, b"\x01")
        + digests
        + _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010701")))
        + _der(0xA0, certificate * 50000)
        + _der(0x31, signer * 50000)
    )
    content_info = _der(
        0x30, _der(0x06, bytes.fromhex("2a864886f70d010702")) + _der(0xA0, _der(0x30, signed))
    )
    walked = walk_cms_algorithms(content_info)
    assert len(walked["digest_algorithms"]) <= 16
    assert len(walked["certificates"]) == MAX_CERTIFICATES
    assert walked["certificates_truncated"] is True
    assert len(walked["signer_infos"]) == MAX_SIGNER_INFOS
    assert walked["signer_infos_truncated"] is True


def test_cms_empty_digest_set_keeps_the_signer_infos():
    """RFC 5652 section 5.1 orders the two SETs; an empty digestAlgorithms
    SET does not turn the signerInfos SET into digest algorithms."""
    sha256 = _der(0x30, _der(0x06, bytes.fromhex("608648016503040201")))
    signer = _der(
        0x30,
        _der(0x02, b"\x03")
        + _der(0x80, b"\x02" * 20)
        + sha256
        + _der(0x30, _der(0x06, bytes.fromhex("2a8648ce3d040302")))
        + _der(0x04, b"\x00"),
    )
    signed = (
        _der(0x02, b"\x03")
        + _der(0x31, b"")
        + _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010701")))
        + _der(0x31, signer)
    )
    content_info = _der(
        0x30, _der(0x06, bytes.fromhex("2a864886f70d010702")) + _der(0xA0, _der(0x30, signed))
    )
    walked = walk_cms_algorithms(content_info)
    assert walked["digest_algorithms"] == []
    assert walked["signer_infos"][0]["signature_algorithm"] == "ecdsa-with-sha256"


def test_cms_unknown_oids_are_present_unknown():
    with zipfile.ZipFile(_bytes_path("msix-rsa3072.msix")) as archive:
        der = bytearray(archive.read("AppxSignature.p7x")[4:])
    sha256 = bytes.fromhex("0609608648016503040201")
    # The signer's digestAlgorithm is the last SHA-256 OID in the blob
    # (digestAlgorithms and the SpcIndirectDataContent digest come
    # first); rewrite its last arc to 99.
    last = der.rfind(sha256)
    der[last + len(sha256) - 1] = 99
    walked = walk_cms_algorithms(bytes(der))
    assert walked["signer_infos"][0]["digest_algorithm"] == "unknown"
    assert walked["signer_infos"][0]["digest_algorithm_oid"] == "2.16.840.1.101.3.4.2.99"


def _bytes_path(name: str) -> Path:
    path = CRYPTO_DATA / name
    if not path.exists():
        pytest.skip(f"fixture {name} is not present")
    return path


def test_msix_truncations_never_raise():
    with zipfile.ZipFile(_bytes_path("msix-rsa3072.msix")) as archive:
        p7x = archive.read("AppxSignature.p7x")
    for cut in range(0, len(p7x), 11):
        result = msix_signature(p7x[:cut])
        assert result["parse_status"] in ("absent", "malformed")


# ---------------------------------------------------------------------------
# Mach-O SuperBlob.
# ---------------------------------------------------------------------------
def _superblob(name: str) -> bytes:
    lief = pytest.importorskip("lief")
    fat = lief.MachO.parse(str(_bytes_path(name)))
    # The slice's content view lives as long as the FatBinary does.
    return bytes(fat.at(0).code_signature.content)


def _rebuild_superblob(entries: list[tuple[int, bytes]]) -> bytes:
    header = 12 + 8 * len(entries)
    index = b""
    blobs = b""
    for slot, blob in entries:
        index += struct.pack(">II", slot, header + len(blobs))
        blobs += blob
    return struct.pack(">III", 0xFADE0CC0, header + len(blobs), len(entries)) + index + blobs


def _superblob_entries(blob: bytes) -> list[tuple[int, bytes]]:
    _, _, count = struct.unpack_from(">III", blob, 0)
    entries = []
    for i in range(count):
        slot, offset = struct.unpack_from(">II", blob, 12 + 8 * i)
        length = struct.unpack_from(">I", blob, offset + 4)[0]
        entries.append((slot, blob[offset : offset + length]))
    return entries


def test_superblob_offsets_past_the_end_and_wrapping_counts():
    blob = _superblob("macho-codesign-sha1-sha256")
    past = bytearray(blob)
    struct.pack_into(">II", past, 12, 0, 0xFFFFFF00)
    assert macho_hash_types(bytes(past))["parse_status"] == "malformed"
    count = bytearray(blob)
    struct.pack_into(">I", count, 8, 0xFFFFFFFF)
    assert macho_hash_types(bytes(count))["parse_status"] == "malformed"
    for cut in range(0, len(blob), 13):
        macho_hash_types(blob[:cut])


def test_superblob_hash_type_out_of_range_is_unknown():
    blob = bytearray(_superblob("macho-codesign-sha1-sha256"))
    for slot, offset in (struct.unpack_from(">II", blob, 12 + 8 * i) for i in range(4)):
        if blob[offset : offset + 4] == bytes.fromhex("fade0c02"):
            blob[offset + 37] = 0xEE  # CodeDirectory.hashType
    result = macho_hash_types(bytes(blob))
    assert [h["hash_type"] for h in result["hash_types"]] == ["unknown(238)", "unknown(238)"]


def test_superblob_self_referencing_signature_slot():
    blob = bytearray(_superblob("macho-codesign-sha1-sha256"))
    # The signature slot (0x10000) points back at the SuperBlob header.
    struct.pack_into(">II", blob, 12 + 8 * 3, 0x10000, 0)
    result = macho_hash_types(bytes(blob))
    assert result["cms"] is None
    assert result["parse_status"] == "parsed"


def test_superblob_corrupt_entitlements_do_not_raise():
    """A corrupt entitlements plist does not make the SuperBlob malformed.

    plistlib raises ExpatError on the XML payload, but the SuperBlob index
    and both CodeDirectories parse, so the reader keeps the blob as parsed
    and records the failure in band in the entitlements slot; the hash
    types survive.
    """
    from blint.lib.codesign_macho import parse_superblob

    entries = _superblob_entries(_superblob("macho-codesign-sha1-sha256"))
    payload = b'<?xml version="1.0"?><plist><dict><key>a</key><true/></dict<</plist>'
    entitlements = struct.pack(">II", 0xFADE7171, 8 + len(payload)) + payload
    blob = _rebuild_superblob(entries[:3] + [(5, entitlements)] + entries[3:])
    result = macho_hash_types(blob)
    assert result["parse_status"] == "parsed"
    assert result["parse_error"] is None
    assert [entry["hash_type"] for entry in result["hash_types"]] == ["sha1", "sha256"]
    detail = parse_superblob(blob)
    assert detail["parse_status"] == "parsed"
    assert detail["entitlements"] == {"decode_error": "xml_ExpatError"}
