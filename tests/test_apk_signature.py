"""The APK signing block reader against real and crafted packages.

The committed fixtures were produced by Android build-tools 36
(``aapt2``, ``zipalign`` and ``apksigner`` with an RSA-2048 and an
ECDSA P-256 test key), so the reader is checked against what the tools
actually write: v1 entries, a v2 and v3 signing block, and the v4
``.idsig`` beside each package. The crafted blocks are built byte by
byte to the same AOSP conventions (every u32 length counts the payload
alone), exercising a truncated block, lying sizes and a pair that walks
past the end. Every malformed input must record its state, never
raise. The fixtures carry test keys only.
"""

from __future__ import annotations

import struct
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from blint.lib.apk_signature import (
    SCHEME_V2_ID,
    SCHEME_V3_ID,
    find_signing_block,
    parse_idsig,
    parse_signing_block,
    parse_v1_signatures,
)

_BLOCK_MAGIC = b"APK Sig Block 42"
CRYPTO_DATA = Path(__file__).parent / "data" / "crypto"


def _fixture(name: str) -> Path:
    path = CRYPTO_DATA / name
    if not path.exists():
        pytest.skip(f"fixture {name} is not committed")
    return path


def _lp(payload: bytes) -> bytes:
    """One length-prefixed field: the u32 counts the payload alone."""
    return struct.pack("<I", len(payload)) + payload


def _algorithm_entry(algorithm_id: int, value: bytes = b"\x03" * 4) -> bytes:
    """One digest or signature entry: the id and the value inside a frame."""
    return _lp(struct.pack("<I", algorithm_id) + _lp(value))


def _signer_frame(algorithm_id: int, certificates: int = 1, sdk_bounds: bool = False) -> bytes:
    """One signer record: signed data, signatures, public key.

    The signed data carries the digest sequence and the certificate
    sequence; the v3 records carry their SDK bounds between the signed
    data and the signatures. The certificate bodies are dummies (the
    reader counts them, it never reads them).
    """
    digests = _lp(_algorithm_entry(algorithm_id))
    certificate = _lp(b"\x02" * 32)
    certificates_seq = _lp(b"".join(certificate for _ in range(certificates)))
    signed_data = _lp(digests + certificates_seq)
    signatures = _lp(_algorithm_entry(algorithm_id, b"\x05" * 8))
    public_key = _lp(b"\x04" * 8)
    bounds = struct.pack("<II", 24, 0x7FFFFFFF) if sdk_bounds else b""
    return _lp(signed_data + bounds + signatures + public_key)


def _signing_block(pairs: list[tuple[int, bytes]]) -> bytes:
    """The block: size, the pairs, the size again, the magic.

    The u64 before each pair counts the ID and the value together; the
    block size counts everything between the two size fields. The u32
    prefixes inside the signer records count the payload alone.
    """
    payload = b"".join(
        struct.pack("<Q", len(value) + 4) + struct.pack("<I", pair_id) + value
        for pair_id, value in pairs
    )
    size = len(payload) + 24
    return struct.pack("<Q", size) + payload + struct.pack("<Q", size) + _BLOCK_MAGIC


def _zip_with_block(block: bytes | None, entries: list[str] | None = None) -> bytes:
    """A zip whose central directory sits after the signing block."""
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in entries or ["classes.dex", "AndroidManifest.xml"]:
            archive.writestr(name, b"data")
    zip_bytes = bytearray(buffer.getvalue())
    if block is None:
        return bytes(zip_bytes)
    # The block is spliced in front of the central directory, which moves
    # the EOCD too, so the offset field is updated at the moved position.
    eocd_offset = zip_bytes.rfind(b"PK\x05\x06")
    (cd_offset,) = struct.unpack_from("<I", zip_bytes, eocd_offset + 16)
    zip_bytes[cd_offset:cd_offset] = block
    struct.pack_into("<I", zip_bytes, eocd_offset + len(block) + 16, cd_offset + len(block))
    return bytes(zip_bytes)


def test_real_rsa_package_reports_both_schemes() -> None:
    """The apksigner RSA fixture: v2 and v3 with RSA PKCS1 SHA-256."""
    data = _fixture("corpus-rsa-signed.apk").read_bytes()
    result = parse_signing_block(data)
    assert result["available"] is True
    assert result["parse_status"] == "parsed"
    assert isinstance(result["block_offset"], int)
    schemes = {scheme["scheme"]: scheme for scheme in result["schemes"]}
    assert set(schemes) == {"v2", "v3"}
    v2 = schemes["v2"]["signers"][0]
    assert v2["parse_status"] == "parsed"
    assert v2["signature_algorithms"] == [
        {"id": "0x0103", "algorithm": "RSASSA-PKCS1", "digest": "SHA-256"}
    ]
    assert v2["certificate_count"] == 1
    v3 = schemes["v3"]["signers"][0]
    assert v3["parse_status"] == "parsed"
    assert v3["signature_algorithms"][0]["digest"] == "SHA-256"
    # The v3 signer record carries its rotation bounds; the fresh
    # signature spans to the format's maximum.
    assert v3["min_sdk"] == 24
    assert v3["max_sdk"] == 0x7FFFFFFF


def test_real_ec_package_reports_the_curve() -> None:
    """The apksigner EC fixture: ECDSA SHA-256 over P-256.

    ``apksigner verify --print-certs -v`` reports key algorithm EC, key
    size 256; the curve comes from the signer's public key and its
    certificate, never from the algorithm ID.
    """
    data = _fixture("corpus-ec-signed.apk").read_bytes()
    result = parse_signing_block(data)
    assert result["parse_status"] == "parsed"
    for scheme in result["schemes"]:
        signer = scheme["signers"][0]
        assert signer["signature_algorithms"] == [
            {"id": "0x0201", "algorithm": "ECDSA", "digest": "SHA-256"}
        ]
        assert signer["public_key"]["curve"] == "prime256v1"
        assert signer["public_key"]["curve_oid"] == "1.2.840.10045.3.1.7"
        assert signer["public_key"]["key_size_bits"] == 256
        assert signer["certificates"][0]["key"]["curve"] == "prime256v1"
        # openssl x509 -text on apksigner --print-certs-pem: ecdsa-with-SHA384.
        assert signer["certificates"][0]["signature_algorithm"] == "ecdsa-with-sha384"


def test_real_package_through_the_crypto_block() -> None:
    """The whole package reads: v1 entries, v4 sibling, CBOM assets."""
    from blint.lib.binary import parse
    from blint.lib.crypto_cbom import signature_components

    metadata = parse(str(_fixture("corpus-rsa-signed.apk")))
    crypto = metadata.get("crypto") or {}
    apk = (crypto.get("signatures") or {}).get("apk") or {}
    assert apk["signing_block"]["parse_status"] == "parsed"
    assert apk["v1"]["available"] is True
    assert apk["v1"]["signature_files"] == [
        {"entry": "META-INF/TEST.RSA", "algorithm": "RSASSA-PKCS1"}
    ]
    assert apk["v1"]["digest_manifest"] == "META-INF/MANIFEST.MF"
    assert apk["v4"]["parse_status"] == "parsed"
    assert apk["v4"]["version"] == 2
    assert apk["v4"]["hashing_info_size"] > 0
    assert apk["v4"]["signing_info_size"] > 0
    assert apk["v4"]["merkle_tree_size"] > 0
    references = {c.bom_ref.root for c in signature_components(crypto, "corpus-rsa-signed.apk")}
    # apksigner: v2/v3 RSA PKCS#1 SHA-256 (0x0103); openssl x509: serial
    # 0x0fd26b56d2d9b11f, sha384WithRSAEncryption, 2048-bit key.
    assert references == {
        "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048",
        "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11",
        "crypto/algorithm/SHA384-RSA@1.2.840.113549.1.1.12",
        "crypto/certificate/0fd26b56d2d9b11f",
    }

    ec_metadata = parse(str(_fixture("corpus-ec-signed.apk")))
    ec_crypto = ec_metadata.get("crypto") or {}
    ec_refs = {c.bom_ref.root for c in signature_components(ec_crypto, "corpus-ec-signed.apk")}
    # apksigner --print-certs-pem | openssl x509: serial 0x407ef9c9ca323b5f,
    # ecdsa-with-SHA384, NIST P-256; the v2/v3 signer uses ECDSA SHA-256 (0x0201).
    assert ec_refs == {
        "crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256",
        "crypto/algorithm/ECDSA-SHA256@1.2.840.10045.4.3.2",
        "crypto/algorithm/ECDSA-SHA384@1.2.840.10045.4.3.3",
        "crypto/certificate/407ef9c9ca323b5f",
    }


def test_real_idsig_parses_version_first() -> None:
    data = _fixture("corpus-rsa-signed.apk.idsig").read_bytes()
    result = parse_idsig(data)
    assert result["parse_status"] == "parsed"
    assert result["version"] == 2
    assert result["hashing_info_size"] == 45
    assert result["signing_info_size"] == 1387
    # The tree is length-prefixed too: a u32 4096 and one 4096-byte level
    # for the 8587-byte package.
    assert result["merkle_tree_size"] == 4096
    assert result["hash_algorithm"] == "SHA-256"
    assert result["block_size"] == 4096
    assert result["signature_algorithms"] == [
        {"id": "0x0103", "algorithm": "RSASSA-PKCS1", "digest": "SHA-256"}
    ]
    assert result["public_key"]["key_size_bits"] == 2048
    assert result["certificates"][0]["serial_hex"] == "0fd26b56d2d9b11f"


def test_crafted_v2_and_v3_block_parses() -> None:
    # The signers sequence is one length-prefixed list of signer records.
    v2_signers = _lp(_signer_frame(0x0103))
    v3_signers = _lp(_signer_frame(0x0201, sdk_bounds=True))
    block = _signing_block(
        [
            (SCHEME_V2_ID, v2_signers),
            (SCHEME_V3_ID, v3_signers),
            (0x2146442E, b"padding"),  # the padding pair the format defines
        ]
    )
    data = _zip_with_block(block)
    span = find_signing_block(data)
    assert span is not None
    result = parse_signing_block(data)
    assert result["available"] is True
    assert result["parse_status"] == "parsed"
    schemes = {scheme["scheme"]: scheme for scheme in result["schemes"]}
    assert set(schemes) == {"v2", "v3"}
    v2 = schemes["v2"]["signers"][0]
    assert v2["parse_status"] == "parsed"
    assert v2["signature_algorithms"] == [
        {"id": "0x0103", "algorithm": "RSASSA-PKCS1", "digest": "SHA-256"}
    ]
    assert v2["certificate_count"] == 1
    v3 = schemes["v3"]["signers"][0]
    # The ID names ECDSA with SHA-256 and no curve; the dummy key bytes
    # are not a SubjectPublicKeyInfo, so no curve is read either.
    assert v3["signature_algorithms"] == [
        {"id": "0x0201", "algorithm": "ECDSA", "digest": "SHA-256"}
    ]
    assert v3["public_key"]["curve"] is None
    assert v3["public_key"]["parse_error"]


def test_unsigned_zip_reports_absent() -> None:
    result = parse_signing_block(_zip_with_block(None))
    assert result["available"] is False
    assert result["parse_status"] == "absent"
    assert result["schemes"] == []


def test_truncated_block_reports_absent_not_a_crash() -> None:
    signers = _lp(_signer_frame(0x0103))
    block = _signing_block([(SCHEME_V2_ID, signers)])
    # Every truncation of the block keeps the EOCD's offset pointing past
    # the end or at bytes that are not the magic; both name nothing.
    for cut in (8, 16, 24, 48, len(block) - 1):
        broken = block[:cut]
        data = _zip_with_block(broken)
        assert find_signing_block(data) is None
        assert parse_signing_block(data)["available"] is False


def test_lying_sizes_report_malformed() -> None:
    signers = _lp(_signer_frame(0x0103))
    # The leading size no longer matches the footer: the block names
    # nothing rather than reading past it.
    block = bytearray(_signing_block([(SCHEME_V2_ID, signers)]))
    struct.pack_into("<Q", block, 0, len(block) * 4)
    assert find_signing_block(_zip_with_block(bytes(block))) is None
    # A pair whose size runs past the block marks the block malformed.
    block = bytearray(_signing_block([(SCHEME_V2_ID, signers)]))
    struct.pack_into("<Q", block, 8, 1 << 40)
    result = parse_signing_block(_zip_with_block(bytes(block)))
    assert result["parse_status"] == "malformed"
    # A v2 pair with no signer records at all is malformed, not empty.
    block = _signing_block([(SCHEME_V2_ID, b"\x00" * 4)])
    assert parse_signing_block(_zip_with_block(block))["parse_status"] == "malformed"


def test_non_bytes_input_never_raises() -> None:
    # A too-short input of the wrong type names nothing; one long enough
    # to reach the scanner raises the honest TypeError rather than an
    # UnboundLocalError from a half-suppressed finder call.
    assert parse_signing_block("not bytes")["available"] is False  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        parse_signing_block("x" * 100)  # type: ignore[arg-type]


def test_v1_entry_names_and_idsig_shapes() -> None:
    v1 = parse_v1_signatures(
        ["META-INF/MANIFEST.MF", "META-INF/CERT.SF", "META-INF/CERT.RSA", "classes.dex"]
    )
    assert v1["available"] is True
    assert v1["signature_files"] == [{"entry": "META-INF/CERT.RSA", "algorithm": "RSASSA-PKCS1"}]
    assert v1["digest_manifest"] == "META-INF/MANIFEST.MF"
    # A lower-case, backslash-separated archive reads the same way.
    v1_lower = parse_v1_signatures(["meta-inf\\manifest.mf", "meta-inf\\cert.ec"])
    assert v1_lower["available"] is True
    assert v1_lower["signature_files"][0]["algorithm"] == "ECDSA"
    assert v1_lower["digest_manifest"] == "META-INF/MANIFEST.MF"
    assert parse_v1_signatures(["classes.dex"])["available"] is False

    # The version leads with no magic, then the two sized chunks and the
    # length-prefixed tree; every truncation of the real file is malformed.
    idsig = _fixture("corpus-ec-signed.apk.idsig").read_bytes()
    assert parse_idsig(idsig)["parse_status"] == "parsed"
    for cut in (3, 4, 8, 60, 700, len(idsig) - 1):
        assert parse_idsig(idsig[:cut])["parse_status"] == "malformed"
    assert parse_idsig(idsig + b"\0")["parse_status"] == "malformed"
    assert parse_idsig(struct.pack("<I", 3) + idsig[4:])["parse_status"] == "malformed"
    assert parse_idsig(b"")["parse_status"] == "absent"
