# SPDX-License-Identifier: Apache-2.0
"""The binary's own signatures read from files signed by the real tools.

Every fixture here was signed with throwaway keys generated when the
fixture was made (tests/data/crypto/make-signature-fixtures.sh), and every
expected value was read off an independent tool: ``osslsigncode verify``
and ``openssl x509 -text`` for the PE and MSIX signers, ``codesign -dvvv``
for the Mach-O CodeDirectories, ``apksigner verify --print-certs -v`` for
the APK signers, and ``openssl cms -verify`` against the detached module
bytes for the kernel module, whose trailer follows
include/linux/module_signature.h.
"""

import struct
import zipfile
from pathlib import Path

import pytest

from blint.lib.apk_signature import parse_idsig, parse_signing_block
from blint.lib.crypto_signatures import authenticode_algorithms, macho_hash_types, msix_signature
from blint.lib.kernel_signature import MODULE_SIGNATURE_MARKER, parse_kernel_module_signature

CRYPTO_DATA = Path(__file__).parent / "data" / "crypto"


def _fixture(name: str) -> Path:
    path = CRYPTO_DATA / name
    if not path.exists():
        pytest.skip(f"fixture {name} is not present")
    return path


def _lief():
    return pytest.importorskip("lief")


# ---------------------------------------------------------------------------
# PE Authenticode: key size and curve from the certificate's public key.
# ---------------------------------------------------------------------------
def test_pe_rsa3072_signer_key_size_from_the_certificate():
    lief = _lief()
    binary = lief.parse(str(_fixture("pe-authenticode-rsa3072.exe")))
    result = authenticode_algorithms(binary)
    assert result["parse_status"] == "parsed"
    assert [s["role"] for s in result["signatures"]] == ["primary"]
    signature = result["signatures"][0]
    signer = signature["signers"][0]
    assert signer["digest_algorithm"] == "sha256"
    assert signer["digest_algorithm_oid"] == "2.16.840.1.101.3.4.2.1"
    assert signer["encryption_algorithm_oid"] == "1.2.840.113549.1.1.1"
    assert signer["key"]["key_type"] == "rsa"
    assert signer["key"]["key_size_bits"] == 3072
    assert signer["certificate_index"] == 0
    certificate = signature["certificates"][0]
    assert certificate["role"] == "signer"
    assert certificate["signature_algorithm"] == "sha256WithRSAEncryption"
    assert certificate["key"]["key_size_bits"] == 3072


def test_pe_p256_signer_curve_from_the_certificate():
    """``openssl x509 -text``: ASN1 OID prime256v1, NIST CURVE P-256."""
    lief = _lief()
    binary = lief.parse(str(_fixture("pe-authenticode-p256.exe")))
    signature = authenticode_algorithms(binary)["signatures"][0]
    signer = signature["signers"][0]
    assert signer["encryption_algorithm_oid"] == "1.2.840.10045.4.3.2"
    assert signer["key"]["key_type"] == "ec"
    assert signer["key"]["curve"] == "prime256v1"
    assert signer["key"]["curve_oid"] == "1.2.840.10045.3.1.7"
    assert signer["key"]["key_size_bits"] == 256
    certificate = signature["certificates"][0]
    assert certificate["signature_algorithm"] == "ecdsa-with-sha256"
    assert certificate["key"]["curve"] == "prime256v1"


def test_pe_nested_signature_and_chain_are_told_apart():
    """``osslsigncode verify``: signature 0 is SHA-384 by the RSA-3072 key,
    signature 1 (nested) is SHA-512 by a P-384 leaf issued by an RSA-4096
    CA whose own certificate travels in the chain."""
    lief = _lief()
    binary = lief.parse(str(_fixture("pe-authenticode-nested-chain.exe")))
    result = authenticode_algorithms(binary)
    roles = [(s["role"], s["nesting_depth"]) for s in result["signatures"]]
    assert roles == [("primary", 0), ("nested", 1)]
    primary, nested = result["signatures"]
    assert primary["signers"][0]["digest_algorithm"] == "sha384"
    assert primary["signers"][0]["key"]["key_size_bits"] == 3072
    assert primary["signers"][0]["nested_signatures"] == [1]
    nested_signer = nested["signers"][0]
    assert nested_signer["digest_algorithm"] == "sha512"
    assert nested_signer["encryption_algorithm_oid"] == "1.2.840.10045.4.3.4"
    assert nested_signer["key"]["curve"] == "secp384r1"
    assert nested_signer["key"]["key_size_bits"] == 384
    by_role = {c["role"]: c for c in nested["certificates"]}
    assert set(by_role) == {"signer", "chain"}
    # The leaf's own signature was made by the CA: sha512WithRSAEncryption
    # over a P-384 subject key. The CA is self-signed with SHA-256.
    assert by_role["signer"]["signature_algorithm"] == "sha512WithRSAEncryption"
    assert by_role["signer"]["key"]["curve"] == "secp384r1"
    assert by_role["chain"]["signature_algorithm"] == "sha256WithRSAEncryption"
    assert by_role["chain"]["key"]["key_size_bits"] == 4096
    assert nested_signer["certificate_index"] == nested["certificates"].index(by_role["signer"])


def test_pe_countersigner_key_from_its_certificate():
    lief = _lief()
    path = Path(__file__).parent / "data" / "pe" / "sig-rfc3161.exe"
    if not path.exists():
        pytest.skip("sig-rfc3161.exe is not present")
    result = authenticode_algorithms(lief.parse(str(path)))
    counter = result["signatures"][0]["signers"][0]["countersignatures"][0]
    assert counter["kind"] == "rfc3161"
    assert counter["signers"][0]["digest_algorithm"] == "sha256"
    # DigiCert SHA256 RSA4096 Timestamp Responder 2026 1.
    assert counter["signers"][0]["key"]["key_size_bits"] == 4096
    assert [c["role"] for c in counter["certificates"]].count("signer") == 1


# ---------------------------------------------------------------------------
# Mach-O: every CodeDirectory of every slice.
# ---------------------------------------------------------------------------
def test_macho_sha1_and_sha256_code_directories():
    """``codesign -dvvv``: Hash choices=sha1,sha256, CDHash is the SHA-256."""
    lief = _lief()
    fat = lief.MachO.parse(str(_fixture("macho-codesign-sha1-sha256")))
    result = macho_hash_types(fat.at(0))
    assert result["parse_status"] == "parsed"
    assert result["hash_types"] == [
        {"slot_type": "code_directory", "hash_type": "sha1"},
        {"slot_type": "alternate_code_directory_0x1000", "hash_type": "sha256"},
    ]
    assert result["effective_hash_type"] == "sha256"
    assert result["cms"] is None  # ad hoc: the signature slot is empty


def test_fat_macho_slices_read_on_their_own():
    """``lipo -detailed_info``: x86_64 at offset 4096, arm64 at 16384.
    ``codesign -dvvv --arch``: x86_64 Hash choices=sha256, arm64
    Hash choices=sha1,sha256."""
    lief = _lief()
    fat = lief.MachO.parse(str(_fixture("macho-fat-codesign-mixed")))
    result = macho_hash_types(fat)
    assert result["parse_status"] == "parsed"
    assert [(s["cpu_type"], s["fat_offset"]) for s in result["slices"]] == [
        ("X86_64", 4096),
        ("ARM64", 16384),
    ]
    assert [[h["hash_type"] for h in s["hash_types"]] for s in result["slices"]] == [
        ["sha256"],
        ["sha1", "sha256"],
    ]
    assert {(h["slice"], h["hash_type"]) for h in result["hash_types"]} == {
        (0, "sha256"),
        (1, "sha1"),
        (1, "sha256"),
    }
    assert result["effective_hash_type"] == "sha256"


# ---------------------------------------------------------------------------
# Kernel module: SHA-512, signed the way scripts/sign-file signs.
# ---------------------------------------------------------------------------
def test_kernel_module_sha512_signed_like_sign_file():
    data = _fixture("kernel-module-sha512.ko").read_bytes()
    result = parse_kernel_module_signature(data)
    assert result["parse_status"] == "parsed"
    assert result["loader_compatible"] is True
    assert result["id_type"] == "pkcs7"
    # PKCS#7 signatures leave the trailer's algorithm and hash bytes zero.
    assert (result["algorithm"], result["hash"]) == (None, None)
    (sig_len,) = struct.unpack_from(">I", data, len(data) - len(MODULE_SIGNATURE_MARKER) - 4)
    assert sig_len == 631 == result["pkcs7_size"]
    assert result["module_size"] == 1472
    cms = result["cms"]
    assert cms["digest_algorithms"] == ["sha512"]
    signer = cms["signer_infos"][0]
    assert signer["digest_algorithm"] == "sha512"
    assert signer["signature_algorithm"] == "rsaEncryption"
    # sign-file signs with CMS_NOCERTS and the key identifier as the sid,
    # so the module names its key by SKID and carries no certificate to
    # read a key size from.
    assert signer["subject_key_identifier_hex"] == "aa8901837f009e7542936cd220118ffc9daef387"
    assert cms["certificates"] == []
    assert signer["key"] is None


def test_object_carrying_the_marker_string_is_not_signed():
    """kernel/module/signing.o keeps the marker in .rodata; only a marker
    that ends the file is a signature (kernel and kmod both compare at
    ``len - markerlen``)."""
    module = _fixture("kernel-module-sha512.ko").read_bytes()[:1472]
    image = module[:600] + MODULE_SIGNATURE_MARKER + module[600:]
    assert parse_kernel_module_signature(image)["parse_status"] == "no_signature"
    signed = _fixture("kernel-module-sha512.ko").read_bytes()
    assert parse_kernel_module_signature(signed + b"\0" * 4)["parse_status"] == "no_signature"


# ---------------------------------------------------------------------------
# MSIX: a package signed by osslsigncode.
# ---------------------------------------------------------------------------
def test_msix_package_signature_from_the_archive_member():
    """``osslsigncode verify``: the package digests match; ``openssl pkcs7
    -print`` names SPC_INDIRECT_DATA content signed with SHA-256 and RSA."""
    with zipfile.ZipFile(_fixture("msix-rsa3072.msix")) as archive:
        p7x = archive.read("AppxSignature.p7x")
    result = msix_signature(p7x)
    assert result["parse_status"] == "parsed"
    assert result["digest_algorithms"] == ["sha256"]
    signer = result["signer_infos"][0]
    assert signer["digest_algorithm"] == "sha256"
    assert signer["signature_algorithm"] == "rsaEncryption"
    assert signer["key"]["key_size_bits"] == 3072
    assert result["certificates"][0]["role"] == "signer"
    assert result["certificates"][0]["signature_algorithm"] == "sha256WithRSAEncryption"


# ---------------------------------------------------------------------------
# APK: v3.1 rotation, P-384 and RSA-3072, curve from the key.
# ---------------------------------------------------------------------------
def test_apk_v31_rotation_and_p384_curve():
    """``apksigner verify --print-certs -v``: v2, v3 and v3.1 verify; the
    signer for SDK 24-32 is EC 384 bits, the one for 33 and up RSA 3072."""
    result = parse_signing_block(_fixture("apk-v31-p384-rsa3072.apk").read_bytes())
    assert result["parse_status"] == "parsed"
    schemes = {s["scheme"]: s["signers"] for s in result["schemes"]}
    assert set(schemes) == {"v2", "v3", "v3.1"}
    v3 = schemes["v3"][0]
    assert (v3["min_sdk"], v3["max_sdk"]) == (24, 32)
    # 0x0202 is ECDSA with SHA-512; apksig uses it for every EC key over
    # 256 bits, so the curve is P-384 here, read from the key.
    assert v3["signature_algorithms"] == [
        {"id": "0x0202", "algorithm": "ECDSA", "digest": "SHA-512"}
    ]
    assert v3["public_key"]["curve"] == "secp384r1"
    assert v3["public_key"]["key_size_bits"] == 384
    assert v3["certificates"][0]["key"]["curve"] == "secp384r1"
    v31 = schemes["v3.1"][0]
    assert (v31["min_sdk"], v31["max_sdk"]) == (33, 0x7FFFFFFF)
    assert v31["signature_algorithms"] == [
        {"id": "0x0103", "algorithm": "RSASSA-PKCS1", "digest": "SHA-256"}
    ]
    assert v31["public_key"]["key_size_bits"] == 3072
    assert schemes["v2"][0]["public_key"]["curve"] == "secp384r1"


def test_apk_v4_signing_info_names_the_algorithm():
    """apksigner verify --v4-signature-file accepts the idsig; its signing
    info carries ECDSA SHA-256 (0x0201) and the P-256 key."""
    result = parse_idsig(_fixture("corpus-ec-signed.apk.idsig").read_bytes())
    assert result["parse_status"] == "parsed"
    assert result["hash_algorithm"] == "SHA-256"
    assert result["block_size"] == 4096
    assert result["root_hash_size"] == 32
    assert result["merkle_tree_size"] == 4096
    assert result["signature_algorithms"] == [
        {"id": "0x0201", "algorithm": "ECDSA", "digest": "SHA-256"}
    ]
    assert result["public_key"]["curve"] == "prime256v1"
    assert result["certificates"][0]["serial_hex"] == "407ef9c9ca323b5f"
