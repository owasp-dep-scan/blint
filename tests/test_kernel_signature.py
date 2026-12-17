# SPDX-License-Identifier: Apache-2.0
"""Tests for the Linux kernel module signature parser.

The module images are built in-test from crafted bytes: the marker, the
12-byte ``module_signature`` trailer and the PKCS#7 message that the
kernel's own loader reads (kernel/module/signing.c). The DER ContentInfo
fixtures are hand-encoded so the CMS walk is exercised without openssl;
the hostile inputs (truncated trailers, oversized lengths, deep nesting,
broken OIDs) must all record ``parse_status`` or ``parse_error`` and never
raise.
"""

import struct

import pytest

from blint.lib.kernel_signature import (
    MODULE_SIGNATURE_MARKER,
    TRAILER_SIZE,
    Asn1Error,
    der_oid_decode,
    der_read,
    parse_kernel_module_signature,
    parse_module_signature_trailer,
    walk_cms_algorithms,
)

OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_PRIME256V1 = "1.2.840.10045.3.1.7"


# ---------------------------------------------------------------------------
# Minimal DER builders for hand-encoded fixtures.
# ---------------------------------------------------------------------------
def _der(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    length_bytes = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length_bytes)]) + length_bytes + content


def _oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    # The first two arcs combine into one subidentifier (x*40+y, so arc 2
    # values offset by 80); every subidentifier is base-128.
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


def _rsa_spki(modulus_bits: int = 1024) -> bytes:
    modulus = (1 << (modulus_bits - 1)) | 0x1
    modulus_bytes = modulus.to_bytes(modulus_bits // 8, "big")
    rsa_key = _der(0x30, _der(0x02, b"\x00" + modulus_bytes) + _der(0x02, b"\x01\x00\x01"))
    return _der(
        0x30,
        _der(0x30, _der(0x06, _oid(OID_RSA_ENCRYPTION)) + _der(0x05, b""))
        + _der(0x03, b"\x00" + rsa_key),
    )


def _ec_spki() -> bytes:
    return _der(
        0x30,
        _der(0x30, _der(0x06, _oid(OID_EC_PUBLIC_KEY)) + _der(0x06, _oid(OID_PRIME256V1)))
        + _der(0x03, b"\x00" + b"\x04" + b"\x02" * 64),
    )


def _name(cn: str = "Test Signer") -> bytes:
    rdn = _der(
        0x31,
        _der(0x30, _der(0x06, _oid("2.5.4.3")) + _der(0x0C, cn.encode())),
    )
    return _der(0x30, rdn)


def _certificate(spki: bytes, signature_oid: str) -> bytes:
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


def _cms_content_info(
    digest_oid: str = OID_SHA256,
    encryption_oid: str = OID_RSA_ENCRYPTION,
    spki: bytes | None = None,
    certificate_signature_oid: str = OID_SHA256_RSA,
) -> bytes:
    """A minimal but structurally valid SignedData ContentInfo.

    SignedData ::= SEQUENCE { version, digestAlgorithms SET,
    encapContentInfo, certificates [0] OPTIONAL, signerInfos SET } with one
    digest algorithm, one certificate and one SignerInfo (RFC 5652).
    """
    signer_info = _der(
        0x30,
        _der(0x02, b"\x01")
        + _der(0x30, _der(0x06, _oid("2.5.4.3")) + _der(0x02, b"\x01"))
        + _algorithm_identifier(digest_oid)
        + _algorithm_identifier(encryption_oid)
        + _der(0x04, b"\x11" * 128),
    )
    certificates = _der(0xA0, _certificate(spki or _rsa_spki(), certificate_signature_oid))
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


def _trailer(
    algo: int = 0,
    hash_algo: int = 0,
    id_type: int = 2,
    signer_len: int = 0,
    key_id_len: int = 0,
    sig_len: int = 0,
) -> bytes:
    # algo, hash, id_type, signer_len, key_id_len, __pad[3], sig_len (be32).
    return struct.pack(">BBBBB3xI", algo, hash_algo, id_type, signer_len, key_id_len, sig_len)


def _module_image(
    module_data: bytes = b"\x7fELF-fake-module",
    signer: bytes = b"",
    key_id: bytes = b"",
    signature: bytes = b"",
    trailer: bytes | None = None,
    algo: int = 0,
    hash_algo: int = 0,
    id_type: int = 2,
) -> bytes:
    if trailer is None:
        trailer = _trailer(
            algo=algo,
            hash_algo=hash_algo,
            id_type=id_type,
            signer_len=len(signer),
            key_id_len=len(key_id),
            sig_len=len(signature),
        )
    return module_data + signer + key_id + signature + trailer + MODULE_SIGNATURE_MARKER


# ---------------------------------------------------------------------------
# The kernel module trailer and full-image parse.
# ---------------------------------------------------------------------------
def test_valid_signature_with_signer_and_key_id():
    signature = b"\x30\x82" + b"\xab" * 254
    image = _module_image(
        signer=b"Test Signer",
        key_id=bytes.fromhex("deadbeefcafebabe"),
        signature=signature,
        algo=1,
        hash_algo=4,
        id_type=2,
    )
    parsed = parse_kernel_module_signature(image)
    assert parsed["parse_status"] == "parsed"
    assert parsed["algorithm"] == "rsa"
    assert parsed["algorithm_value"] == 1
    assert parsed["hash"] == "sha256"
    assert parsed["hash_value"] == 4
    assert parsed["id_type"] == "pkcs7"
    assert parsed["signer"] == "Test Signer"
    assert parsed["key_id_hex"] == "deadbeefcafebabe"
    assert parsed["signature_byte_range"][1] == parsed["marker_offset"] - TRAILER_SIZE
    assert image[slice(*parsed["signature_byte_range"])] == signature
    assert parsed["pkcs7"] == signature
    assert parsed["module_size"] == len(b"\x7fELF-fake-module")
    assert parsed["loader_compatible"] is False


def test_kernel_compliant_image_records_loader_compatibility():
    cms = _cms_content_info()
    image = _module_image(signature=cms)
    parsed = parse_kernel_module_signature(image)
    assert parsed["parse_status"] == "parsed"
    assert parsed["loader_compatible"] is True
    # include/linux/module_signature.h: a PKCS#7 signature leaves the
    # trailer's algorithm and hash bytes zero; they name nothing.
    assert parsed["algorithm"] is None
    assert parsed["algorithm_value"] == 0
    assert parsed["hash"] is None
    assert parsed["hash_value"] == 0
    assert parsed["id_type"] == "pkcs7"
    # The PKCS#7 message is walked for its algorithms.
    assert parsed["cms"]["content_type"] == "signedData"
    assert parsed["cms"]["digest_algorithms"] == ["sha256"]
    assert parsed["cms"]["signer_infos"][0]["digest_algorithm"] == "sha256"
    assert parsed["cms"]["signer_infos"][0]["signature_algorithm"] == "rsaEncryption"
    assert parsed["cms"]["certificates"][0]["signature_algorithm"] == "sha256WithRSAEncryption"
    assert parsed["cms"]["certificates"][0]["key"]["key_type"] == "rsa"
    assert parsed["cms"]["certificates"][0]["key"]["key_size_bits"] == 1024


def test_absent_marker():
    assert parse_kernel_module_signature(b"a module without a signature")["parse_status"] == (
        "no_signature"
    )
    assert parse_kernel_module_signature(b"")["parse_status"] == "no_signature"
    assert parse_kernel_module_signature(b"~Module signature appended")["parse_status"] == (
        "no_signature"
    )


def test_truncated_trailer_is_malformed():
    # Only two bytes between the module data and the marker: the trailer
    # needs twelve.
    image = b"\x7fELF\x02" + MODULE_SIGNATURE_MARKER
    parsed = parse_kernel_module_signature(image)
    assert parsed["parse_status"] == "malformed"
    assert "truncated_trailer" in parsed["parse_error"]


def test_trailer_helper_reports_bounds():
    parsed = parse_module_signature_trailer(b"\x01\x02\x03", 0)
    assert parsed["parse_error"]
    assert parsed["algorithm"] is None


def test_oversized_signature_length_is_malformed():
    trailer = _trailer(sig_len=0xFFFFFFFF)
    parsed = parse_kernel_module_signature(_module_image(trailer=trailer))
    assert parsed["parse_status"] == "malformed"
    assert "signature_length_beyond_input" in parsed["parse_error"]


def test_oversized_signer_length_is_malformed():
    trailer = _trailer(signer_len=200, key_id_len=200, sig_len=0)
    parsed = parse_kernel_module_signature(_module_image(trailer=trailer))
    assert parsed["parse_status"] == "malformed"


def test_unknown_algorithm_values_record_unknown():
    trailer = _trailer(algo=9, hash_algo=200, id_type=7)
    image = _module_image(trailer=trailer)
    parsed = parse_kernel_module_signature(image)
    assert parsed["parse_status"] == "parsed"
    assert parsed["algorithm"] == "unknown"
    assert parsed["algorithm_value"] == 9
    assert parsed["hash"] == "unknown"
    assert parsed["hash_value"] == 200
    assert parsed["id_type"] == "unknown"
    assert parsed["loader_compatible"] is False


def test_hash_names_follow_the_kernel_enum_order():
    # include/uapi/linux/hash_info.h: sha1 is 2, sha224 is 7, sha256 is 4.
    trailer = _trailer(hash_algo=2)
    parsed = parse_module_signature_trailer(trailer, 0)
    assert parsed["hash"] == "sha1"
    trailer = _trailer(hash_algo=7)
    parsed = parse_module_signature_trailer(trailer, 0)
    assert parsed["hash"] == "sha224"
    trailer = _trailer(hash_algo=17)
    parsed = parse_module_signature_trailer(trailer, 0)
    assert parsed["hash"] == "sm3"


def test_marker_offset_is_the_last_occurrence():
    image = b"junk" + MODULE_SIGNATURE_MARKER + b"pad" + _module_image()
    parsed = parse_kernel_module_signature(image)
    assert parsed["marker_offset"] == len(image) - len(MODULE_SIGNATURE_MARKER)
    assert parsed["parse_status"] == "parsed"


def test_trailer_size_matches_the_kernel_header():
    # struct module_signature: five u8 fields, three pad bytes, one be32.
    assert TRAILER_SIZE == 12 == len(_trailer())


# ---------------------------------------------------------------------------
# The CMS/DER walk.
# ---------------------------------------------------------------------------
def test_cms_walk_ecdsa_signer_and_curve():
    der = _cms_content_info(
        digest_oid=OID_SHA256,
        encryption_oid=OID_ECDSA_SHA256,
        spki=_ec_spki(),
        certificate_signature_oid=OID_ECDSA_SHA256,
    )
    walked = walk_cms_algorithms(der)
    assert walked["parse_error"] is None
    assert walked["content_type"] == "signedData"
    assert walked["digest_algorithms"] == ["sha256"]
    signer = walked["signer_infos"][0]
    assert signer["digest_algorithm"] == "sha256"
    assert signer["signature_algorithm"] == "ecdsa-with-sha256"
    certificate = walked["certificates"][0]
    assert certificate["key"]["key_type"] == "ec"
    assert certificate["key"]["curve"] == "prime256v1"
    assert certificate["key"]["key_size_bits"] == 256


def test_cms_walk_unknown_oids_record_unknown():
    der = _cms_content_info(digest_oid="1.3.999.1", encryption_oid="1.3.999.2")
    walked = walk_cms_algorithms(der)
    assert walked["digest_algorithms"] == ["unknown"]
    signer = walked["signer_infos"][0]
    assert signer["digest_algorithm"] == "unknown"
    assert signer["digest_algorithm_oid"] == "1.3.999.1"
    assert signer["signature_algorithm"] == "unknown"
    assert signer["signature_algorithm_oid"] == "1.3.999.2"


def test_cms_walk_defends_against_truncated_der():
    der = _cms_content_info()
    walked = walk_cms_algorithms(der[:-4])
    assert walked["parse_error"]
    walked = walk_cms_algorithms(b"\x30\x82\xff\xff\x30")
    assert walked["parse_error"]
    assert walk_cms_algorithms(b"")["parse_error"] == "empty_input"
    assert walk_cms_algorithms(b"\x02\x01\x00")["content_type"] is None


def test_cms_walk_deep_nesting_records_error_without_raising():
    # 40 nested SEQUENCEs, twice the walker's depth cap of 32.
    payload = b"\x00"
    for _ in range(40):
        payload = _der(0x30, payload)
    walked = walk_cms_algorithms(payload)
    assert "nesting" in walked["parse_error"] or "asn1" in walked["parse_error"]
    assert walked["content_type"] is None


def test_cms_walk_indefinite_length():
    inner = _der(0x06, _oid("1.2.840.113549.1.7.2"))
    indefinite = b"\x30\x80" + inner + b"\x00\x00"
    walked = walk_cms_algorithms(indefinite)
    assert walked["content_type_oid"] == "1.2.840.113549.1.7.2"
    assert walked["content_type"] == "signedData"


def test_oid_decode_round_trip():
    assert der_oid_decode(_oid(OID_RSA_ENCRYPTION)) == OID_RSA_ENCRYPTION
    assert der_oid_decode(_oid(OID_PRIME256V1)) == OID_PRIME256V1
    assert der_oid_decode(_oid("2.999.123456")) == "2.999.123456"


def test_der_read_never_reads_past_the_buffer():
    with pytest.raises(Asn1Error):
        der_read(b"\x30\x82", 0, 2)
    with pytest.raises(Asn1Error):
        der_read(b"\x30\x05\x01", 0, 3)
    with pytest.raises(Asn1Error):
        der_read(b"\x30\x80\x01\x02", 0, 4)
    with pytest.raises(Asn1Error):
        der_read(b"\x30\x85\xff\xff\xff\xff\x01", 0, 7)


def test_full_signed_module_via_module_data_only():
    # A module whose data ends exactly at the marker: the loader truncates
    # the marker, then the trailer, then sig_len bytes of PKCS#7.
    cms = _cms_content_info()
    image = _module_image(module_data=b"", signature=cms)
    parsed = parse_kernel_module_signature(image)
    assert parsed["parse_status"] == "parsed"
    assert parsed["module_size"] == 0
    assert parsed["pkcs7_size"] == len(cms)
    assert parsed["cms"]["signer_infos"]
