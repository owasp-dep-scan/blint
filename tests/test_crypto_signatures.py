# SPDX-License-Identifier: Apache-2.0
"""Tests for the signature-algorithm extractors over blint's existing parses.

The OID, CALG and hash-type maps are tested directly with crafted bytes,
as are the .NET PE walk (a minimal PE32+ image with a CLI header built
byte by byte), the p7x wrap and the Mach-O SuperBlob. The lief-dependent
paths run against the committed signtool-signed fixtures under
tests/data/pe and skip with a reason when a fixture is absent, so the
suite stays runnable on machines without them.
"""

import os
import struct

import pytest

from blint.lib.crypto_signatures import (
    _public_key_blob_facts,
    algorithm_enum_name,
    authenticode_algorithms,
    dotnet_strongname,
    macho_hash_types,
    msix_signature,
)

NOTIMESTAMP = os.path.join("tests", "data", "pe", "sig-notimestamp.exe")
RFC3161 = os.path.join("tests", "data", "pe", "sig-rfc3161.exe")


# ---------------------------------------------------------------------------
# Minimal DER builders (shared shape with test_kernel_signature.py).
# ---------------------------------------------------------------------------
def _der(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    length_bytes = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length_bytes)]) + length_bytes + content


def _oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    combined = 40 * parts[0] + parts[1] if parts[0] < 2 else 80 + parts[1]

    def _base128(value: int) -> bytes:
        body = [value & 0x7F]
        value >>= 7
        while value:
            body.append((value & 0x7F) | 0x80)
            value >>= 7
        return bytes(reversed(body))

    return _base128(combined) + b"".join(_base128(part) for part in parts[2:])


def _algorithm_identifier(oid_dotted: str) -> bytes:
    return _der(0x30, _der(0x06, _oid(oid_dotted)) + _der(0x05, b""))


def _rsa_spki(modulus_bits: int = 2048) -> bytes:
    modulus = (1 << (modulus_bits - 1)) | 0x1
    modulus_bytes = modulus.to_bytes(modulus_bits // 8, "big")
    rsa_key = _der(0x30, _der(0x02, b"\x00" + modulus_bytes) + _der(0x02, b"\x01\x00\x01"))
    return _der(
        0x30,
        _der(0x30, _der(0x06, _oid("1.2.840.113549.1.1.1")) + _der(0x05, b""))
        + _der(0x03, b"\x00" + rsa_key),
    )


def _certificate(spki: bytes, signature_oid: str) -> bytes:
    def _name(cn: str) -> bytes:
        return _der(
            0x30,
            _der(0x31, _der(0x30, _der(0x06, _oid("2.5.4.3")) + _der(0x0C, cn.encode()))),
        )

    tbs = (
        _der(0xA0, _der(0x02, b"\x02"))
        + _der(0x02, b"\x01")
        + _algorithm_identifier(signature_oid)
        + _name("Test Issuer")
        + _der(0x30, _der(0x17, b"250101000000Z") + _der(0x17, b"350101000000Z"))
        + _name("Test Signer")
        + spki
    )
    return _der(
        0x30,
        _der(0x30, tbs)
        + _algorithm_identifier(signature_oid)
        + _der(0x03, b"\x00" + b"\x01" * 64),
    )


def _cms_der(
    digest_oid: str = "2.16.840.1.101.3.4.2.1",
    encryption_oid: str = "1.2.840.113549.1.1.1",
) -> bytes:
    signer_info = _der(
        0x30,
        _der(0x02, b"\x01")
        + _der(0x30, _der(0x06, _oid("2.5.4.3")) + _der(0x02, b"\x01"))
        + _algorithm_identifier(digest_oid)
        + _algorithm_identifier(encryption_oid)
        + _der(0x04, b"\x11" * 128),
    )
    certificates = _der(0xA0, _certificate(_rsa_spki(), "1.2.840.113549.1.1.11"))
    signed_data = (
        _der(0x02, b"\x01")
        + _der(0x31, _algorithm_identifier(digest_oid))
        + _der(0x30, _der(0x06, _oid("1.2.840.113549.1.7.1")) + _der(0xA0, b""))
        + certificates
        + _der(0x31, signer_info)
    )
    return _der(
        0x30,
        _der(0x06, _oid("1.2.840.113549.1.7.2")) + _der(0xA0, _der(0x30, signed_data)),
    )


# ---------------------------------------------------------------------------
# lief ALGORITHMS enum naming.
# ---------------------------------------------------------------------------
def test_algorithm_enum_names():
    assert algorithm_enum_name("ALGORITHMS.SHA_256") == "sha256"
    assert algorithm_enum_name("ALGORITHMS.SHA_256_ECDSA") == "sha256-ecdsa"
    assert algorithm_enum_name("ALGORITHMS.RSA") == "rsa"
    assert algorithm_enum_name(None) == "unknown"
    assert algorithm_enum_name("ALGORITHMS.UNKNOWN") == "unknown"
    assert algorithm_enum_name("ALGORITHMS.SOMETHING_NEW") == "unknown"


# ---------------------------------------------------------------------------
# The .NET strong-name walk.
# ---------------------------------------------------------------------------
def _public_key_blob(bitlen: int = 1024, sig_alg: int = 0x2400) -> bytes:
    key_blob = (
        b"\x06\x02\x00\x00"  # BLOBHEADER: PUBLICKEYBLOB, version 2
        + struct.pack("<I", sig_alg)
        + b"RSA1"
        + struct.pack("<II", bitlen, 65537)
        + bytes(modulus_bits_of(bitlen))
    )
    # SigAlgID, HashAlgID (CALG_SHA = SHA-1), cbKey, then the CAPI blob.
    return struct.pack("<III", sig_alg, 0x8004, len(key_blob)) + key_blob


def modulus_bits_of(bitlen: int) -> bytes:
    return bytes(bitlen // 8)


def test_public_key_blob_facts_rsa():
    blob = _public_key_blob(bitlen=4096)
    facts = _public_key_blob_facts(blob)
    assert facts["signature_algorithm"] == "calg_rsa_sign"
    assert facts["hash_algorithm"] == "calg_sha1"
    assert facts["kind"] == "rsa"
    assert facts["key_size_bits"] == 4096
    assert facts["parse_error"] is None


def test_public_key_blob_facts_unknown_algorithms_record_unknown():
    blob = _public_key_blob(sig_alg=0x1234)
    facts = _public_key_blob_facts(blob)
    assert facts["signature_algorithm"] == "unknown"
    assert facts["signature_algorithm_id"] == "0x1234"
    # The magic is still RSA1, so the key size stays readable.
    assert facts["kind"] == "rsa"


def test_public_key_blob_facts_bounds():
    assert _public_key_blob_facts(b"\x00\x24")["parse_error"] == "blob_too_short"
    blob = _public_key_blob()
    facts = _public_key_blob_facts(blob[:20])
    assert facts["parse_error"] == "key_blob_size_beyond_input"


def test_dotnet_strongname_on_a_minimal_pe32plus():
    """A PE32+ image built byte by byte: one .text section, a CLI header
    with the strong-name flag and a 128-byte signature directory (RSA
    1024). The section maps RVA 0x1400 to file offset 0x800."""
    dos = bytearray(b"MZ" + b"\x00" * 0x3E)  # 0x40 bytes: e_lfanew lives at 0x3C
    struct.pack_into("<I", dos, 0x3C, 0x80)
    image = bytearray(bytes(dos))
    image += b"\x00" * (0x80 - len(image))
    image += b"PE\x00\x00"
    # COFF header: machine, 1 section, no symbols, optional header of
    # 240 bytes (the PE32+ standard fields plus 16 data directories).
    image += struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
    optional_offset = 0x80 + 24
    image += struct.pack("<HBBIIIII", 0x20B, 1, 0, 0, 0, 0, 0, 0)
    image += b"\x00" * (0x70 - (len(image) - optional_offset))
    cli_rva, cli_size = 0x1400, 0x48
    directories = [(0, 0)] * 16
    directories[14] = (cli_rva, cli_size)
    for rva, size in directories:
        image += struct.pack("<II", rva, size)
    # Section header: name, virtual size, virtual address, raw size, raw
    # pointer, relocations, line numbers, counts, characteristics.
    image += b".text\x00\x00\x00" + struct.pack(
        "<IIIIIHHI", 0x2000, 0x1000, 0x2000, 0x400, 0, 0, 0, 0x60000020
    )
    # IMAGE_COR20_HEADER (ECMA-335 partition II section 25.2.3.3).
    cli_header = (
        struct.pack("<I", cli_size)  # cb
        + struct.pack("<HH", 2, 4)  # runtime versions
        + struct.pack("<II", 0, 0)  # metadata RVA/size
        + struct.pack("<I", 0x00000008)  # flags: STRONGNAMESIGNED
        + struct.pack("<I", 0)  # entrypoint token
        + struct.pack("<II", 0, 0)  # resources
        + struct.pack("<II", 0x1800, 128)  # strongname signature RVA/size
        + struct.pack("<II", 0, 0)  # code manager table
        + struct.pack("<II", 0, 0)  # vtable fixups
        + struct.pack("<II", 0, 0)  # managed native header
    )
    cli_data = cli_header + b"\x00" * (cli_size - len(cli_header))
    image += b"\x00" * (0x800 - len(image))  # pad to the section's raw pointer
    image += cli_data

    result = dotnet_strongname(bytes(image))
    assert result["parse_status"] == "parsed"
    assert result["strongname_flag_set"] is True
    assert result["strongname_signature"]["present"] is True
    assert result["strongname_signature"]["size_bytes"] == 128
    # RSA-1024 signs a 128-byte digest: the inference from the size.
    assert result["strongname_signature"]["inferred_key_size_bits"] == 1024
    result = dotnet_strongname(bytes(image), public_key=_public_key_blob(bitlen=1024))
    assert result["public_key"]["key_size_bits"] == 1024
    assert result["public_key"]["signature_algorithm"] == "calg_rsa_sign"


def test_dotnet_strongname_absent_and_malformed():
    assert dotnet_strongname(b"")["parse_status"] == "absent"
    result = dotnet_strongname(b"not a pe")
    assert result["parse_status"] == "malformed"
    assert result["parse_error"] == "not_a_pe_image"
    dos = bytearray(b"MZ" + b"\x00" * 0x3E)  # 0x40 bytes: e_lfanew lives at 0x3C
    struct.pack_into("<I", dos, 0x3C, 0x80)
    # An MZ image without a COM descriptor directory is absent, not broken.
    result = dotnet_strongname(bytes(dos))
    assert result["parse_status"] == "absent"


# ---------------------------------------------------------------------------
# The Mach-O hash types and CMS slot.
# ---------------------------------------------------------------------------
def _code_directory(hash_type: int = 2) -> bytes:
    """A minimal v0x20100 CodeDirectory (cs_blobs.h) with one hash."""
    blob = bytearray(0x2C)
    struct.pack_into(">IIII", blob, 0, 0xFADE0C02, 0x2C, 0x20100, 0)  # magic,length,version,flags
    struct.pack_into(
        ">IIIII", blob, 16, 0x2C, 0, 1, 1, 4096
    )  # hashOff,identOff,nSpecial,nCode,limit
    blob[0x24] = 32  # hashSize
    blob[0x25] = hash_type
    blob[0x26] = 0  # platform
    blob[0x27] = 12  # log2(page size) = 4096
    blob += b"test\x00"
    struct.pack_into(">II", blob, 0, 0xFADE0C02, len(blob))
    return bytes(blob)


def _superblob_with_cms(cms_der: bytes, hash_type: int = 2) -> bytes:
    code_directory = _code_directory(hash_type)
    blobwrapper = struct.pack(">II", 0xFADE0B01, 8 + len(cms_der)) + cms_der
    count = 2
    header_len = 12 + 8 * count
    cd_offset = header_len
    cms_offset = cd_offset + len(code_directory)
    total = cms_offset + len(blobwrapper)
    out = struct.pack(">III", 0xFADE0CC0, total, count)
    out += struct.pack(">II", 0, cd_offset)
    out += struct.pack(">II", 0x10000, cms_offset)
    return out + code_directory + blobwrapper


def test_macho_hash_types_from_blob_bytes():
    blob = _superblob_with_cms(_cms_der(), hash_type=2)
    result = macho_hash_types(blob)
    assert result["parse_status"] == "parsed"
    assert result["hash_types"] == [{"slot_type": "code_directory", "hash_type": "sha256"}]
    assert result["effective_hash_type"] == "sha256"
    # The CMS slot is walked: the signer's digest and signature algorithms.
    assert result["cms"]["content_type"] == "signedData"
    assert result["cms"]["signer_infos"][0]["digest_algorithm"] == "sha256"
    assert result["cms"]["signer_infos"][0]["signature_algorithm"] == "rsaEncryption"
    assert result["cms"]["certificates"][0]["key"]["key_size_bits"] == 2048


def test_macho_adhoc_empty_signature_slot_has_no_cms():
    """An ad-hoc signature carries a BlobWrapper of length 8 with no
    content; what follows the slot in the buffer is padding, never DER."""
    code_directory = _code_directory(hash_type=2)
    empty_wrapper = struct.pack(">II", 0xFADE0B01, 8)
    count = 2
    header_len = 12 + 8 * count
    cd_offset = header_len
    cms_offset = cd_offset + len(code_directory)
    total = cms_offset + len(empty_wrapper) + 16  # trailing zero padding
    out = struct.pack(">III", 0xFADE0CC0, total, count)
    out += struct.pack(">II", 0, cd_offset)
    out += struct.pack(">II", 0x10000, cms_offset)
    blob = out + code_directory + empty_wrapper + b"\x00" * 16
    result = macho_hash_types(blob)
    assert result["parse_status"] == "parsed"
    assert result["effective_hash_type"] == "sha256"
    assert result["cms"] is None


def test_macho_hash_types_prefer_the_strongest_directory():
    blob = _superblob_with_cms(_cms_der(), hash_type=1)
    # Slot 0 keeps SHA-1 for old systems; an alternate carries SHA-256.
    alternate = _code_directory(hash_type=2)
    code_directory = _code_directory(hash_type=1)
    blobwrapper = struct.pack(">II", 0xFADE0B01, 8 + len(_cms_der())) + _cms_der()
    count = 3
    header_len = 12 + 8 * count
    offsets = (
        header_len,
        header_len + len(code_directory),
        header_len + len(code_directory) + len(alternate),
    )
    total = offsets[2] + len(blobwrapper)
    out = struct.pack(">III", 0xFADE0CC0, total, count)
    out += struct.pack(">II", 0, offsets[0])
    out += struct.pack(">II", 0x1000, offsets[1])
    out += struct.pack(">II", 0x10000, offsets[2])
    blob = out + code_directory + alternate + blobwrapper
    result = macho_hash_types(blob)
    assert result["hash_types"][0]["hash_type"] == "sha1"
    assert result["hash_types"][1]["slot_type"] == "alternate_code_directory_0x1000"
    assert result["effective_hash_type"] == "sha256"


def test_macho_hash_types_from_codesign_macho_shapes():
    detail = {
        "code_directories": [
            {"slot_type": "code_directory", "hash_type": "sha384"},
            {"slot_type": "alternate_code_directory_0x1000", "hash_type": "sha1"},
        ]
    }
    result = macho_hash_types(detail)
    assert result["parse_status"] == "parsed"
    assert result["effective_hash_type"] == "sha384"
    result = macho_hash_types({"parse_status": "parsed", "hash_type": "sha1"})
    assert result["hash_types"] == [{"slot_type": "code_directory", "hash_type": "sha1"}]
    assert result["effective_hash_type"] == "sha1"
    result = macho_hash_types({"unrelated": True})
    assert result["parse_status"] == "absent"
    assert result["parse_error"] == "unrecognized_shape"


def test_macho_hash_types_malformed_blob():
    result = macho_hash_types(b"\xfa\xde\x0c\xc0\x00\x00\x00\x10")
    assert result["parse_error"]
    assert result["hash_types"] == []


# ---------------------------------------------------------------------------
# The MSIX p7x wrap.
# ---------------------------------------------------------------------------
def test_msix_signature_parses_the_pkcx_header():
    result = msix_signature(b"PKCX" + _cms_der())
    assert result["parse_status"] == "parsed"
    assert result["content_type"] == "signedData"
    assert result["digest_algorithms"] == ["sha256"]
    assert result["signer_infos"][0]["signature_algorithm"] == "rsaEncryption"
    assert result["certificates"][0]["key"]["key_size_bits"] == 2048


def test_msix_signature_defends_malformed_input():
    assert msix_signature(b"")["parse_status"] == "absent"
    result = msix_signature(b"NOTX" + _cms_der())
    assert result["parse_status"] == "malformed"
    assert result["parse_error"] == "missing_p7x_magic"
    result = msix_signature(b"PKCX")
    assert result["parse_status"] == "malformed"
    assert result["parse_error"] == "empty_content_info"
    result = msix_signature(b"PKCX" + _cms_der()[:-6])
    assert result["parse_status"] == "malformed"
    assert result["parse_error"]


# ---------------------------------------------------------------------------
# lief-dependent paths, skipped when the fixtures are absent.
# ---------------------------------------------------------------------------
@pytest.mark.skipif(not os.path.exists(NOTIMESTAMP), reason="signtool fixture not present")
def test_authenticode_algorithms_from_lief_fixture():
    import lief

    parsed = lief.parse(NOTIMESTAMP)
    result = authenticode_algorithms(parsed)
    assert result["parse_status"] == "parsed"
    signature = result["signatures"][0]
    signer = signature["signers"][0]
    assert signer["digest_algorithm"] == "sha256"
    assert signer["encryption_algorithm"] == "rsa"
    certificate = signature["certificates"][0]
    assert certificate["signature_algorithm"] == "sha256WithRSAEncryption"
    assert certificate["key"]["key_type"] == "rsa"
    assert certificate["key"]["key_size_bits"] == 2048


@pytest.mark.skipif(not os.path.exists(RFC3161), reason="signtool fixture not present")
def test_authenticode_countersignature_recorded():
    import lief

    parsed = lief.parse(RFC3161)
    result = authenticode_algorithms(parsed)
    signature = result["signatures"][0]
    countersignatures = signature["signers"][0]["countersignatures"]
    assert countersignatures, "the RFC 3161 countersignature is missing"
    assert countersignatures[0]["signers"][0]["digest_algorithm"] == "sha256"


@pytest.mark.skipif(not os.path.exists("/usr/bin/codesign"), reason="macOS codesign binary absent")
def test_macho_hash_types_from_lief_binary():
    import lief

    parsed = lief.MachO.parse("/usr/bin/codesign").at(0)
    result = macho_hash_types(parsed)
    assert result["parse_status"] == "parsed"
    assert result["hash_types"]
    assert result["hash_types"][0]["hash_type"] in ("sha1", "sha256", "sha256_truncated", "sha384")
    if result["cms"]:
        assert result["cms"]["content_type"] == "signedData"


@pytest.mark.skipif(not os.path.exists(NOTIMESTAMP), reason="signtool fixture not present")
def test_authenticode_algorithms_absent_for_unsigned():
    import lief

    unsigned = os.path.join("tests", "data", "pe", "msvc-hello-x64.exe")
    if not os.path.exists(unsigned):
        pytest.skip("unsigned fixture not present")
    result = authenticode_algorithms(lief.parse(unsigned))
    assert result["parse_status"] == "absent"
