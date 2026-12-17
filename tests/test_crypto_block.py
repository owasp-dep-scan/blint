"""The crypto block and CBOM assets over committed binaries.

The fixtures are small builds the corpus produces: the stripped OpenSSL
and Mbed TLS libraries, the GF(2^8) matrix build whose sources carry no
cryptography (the hard negative), and the signed fixtures (a PE with an
Authenticode signature, an ad-hoc Mach-O, a kernel module with a
PKCS#7 signature and trailer, and an AppxSignature.p7x). Every test
names the evidence it expects and nothing else.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.crypto_cbom import algorithm_components, signature_components

CRYPTO_DATA = Path(__file__).parent / "data" / "crypto"


def _fixture(name: str) -> Path:
    path = CRYPTO_DATA / name
    if not path.exists():
        pytest.skip(f"fixture {name} is not committed")
    return path


def test_openssl_library_and_algorithms() -> None:
    metadata = parse(str(_fixture("openssl-3.5-stripped.so")))
    crypto = metadata.get("crypto") or {}
    libraries = {record["name"]: record for record in crypto.get("libraries") or []}
    assert libraries["openssl"]["version"] == "3.5.4"
    variants = {
        record["identity"]["variant"] for record in crypto.get("algorithms") or []
    }
    assert "AES-256-GCM" in variants
    assert "SHA-256" in variants
    # The stripped library keeps no Go pclntab and no APK.
    assert "go" not in crypto
    assert "signatures" not in crypto


def test_mbedtls_library_identified() -> None:
    metadata = parse(str(_fixture("mbedtls-stripped.so")))
    crypto = metadata.get("crypto") or {}
    libraries = {record["name"] for record in crypto.get("libraries") or []}
    assert "mbedtls" in libraries
    variants = {
        record["identity"]["variant"] for record in crypto.get("algorithms") or []
    }
    assert "AES" in variants
    # mbedtls_gcm_setkey takes the block cipher as an argument, so the GCM
    # functions record an interface use and name no algorithm.
    assert "AES-GCM" not in variants
    assert any(record["name"].startswith("mbedtls_gcm_") for record in crypto.get("uses") or [])


def test_hard_negative_names_nothing() -> None:
    """The GF(2^8) matrix build: no library, no algorithm, no asset."""
    metadata = parse(str(_fixture("matrix_gf28.a")))
    # A file lief cannot parse (an ar archive) records no crypto block at
    # all; either way no library, algorithm or asset may appear.
    crypto = metadata.get("crypto") or {}
    assert not crypto.get("libraries")
    assert not crypto.get("algorithms")
    assert algorithm_components(metadata, "libmatrix_gf28.a") == []


def test_authenticode_signature_facts() -> None:
    metadata = parse(str(_fixture("pe-authenticode-sha256.exe")))
    crypto = metadata.get("crypto") or {}
    signatures = crypto.get("signatures") or {}
    authenticode = signatures.get("authenticode") or {}
    assert authenticode.get("parse_status") == "parsed"
    signature = authenticode["signatures"][0]
    assert signature["digest_algorithm"] == "sha256"
    assert signature["signers"][0]["digest_algorithm"] == "sha256"
    assert signature["signers"][0]["encryption_algorithm"] == "rsa"
    certificate = signature["certificates"][0]
    assert certificate["signature_algorithm"] == "sha256WithRSAEncryption"
    assert certificate["key"]["key_type"] == "rsa"
    assert certificate["key"]["key_size_bits"] == 2048
    components = signature_components(crypto, "pe.exe")
    references = {c.bom_ref.root for c in components}
    # The signature by its OID alone, the 2048-bit RSA key as its own asset
    # (openssl pkcs7 -print_certs: "Public-Key: (2048 bit)").
    assert "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11" in references
    assert "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048" in references


def test_macho_code_directory_hash_type() -> None:
    metadata = parse(str(_fixture("macho-codesign-adhoc")))
    crypto = metadata.get("crypto") or {}
    macho = (crypto.get("signatures") or {}).get("macho") or {}
    assert macho.get("parse_status") == "parsed"
    hash_types = [
        entry.get("hash_type") for entry in macho.get("hash_types") or []
    ]
    assert "sha256" in hash_types


def test_kernel_module_signature_and_cms() -> None:
    metadata = parse(str(_fixture("kernel-module-rsa2048.ko")))
    crypto = metadata.get("crypto") or {}
    kernel = (crypto.get("signatures") or {}).get("kernel_module") or {}
    assert kernel.get("parse_status") == "parsed"
    assert kernel.get("id_type") == "pkcs7"
    cms = kernel.get("cms") or {}
    assert cms.get("digest_algorithms") == ["sha256"]
    signer = (cms.get("signer_infos") or [{}])[0]
    assert signer.get("signature_algorithm") == "rsaEncryption"


def test_msix_signature_parses() -> None:
    from blint.lib.crypto_algorithms import build_crypto_block

    block = build_crypto_block(None, {"file_path": str(_fixture("AppxSignature.p7x"))})
    msix = (block.get("signatures") or {}).get("msix") or {}
    assert msix.get("parse_status") == "parsed"
    assert msix.get("content_type") == "signedData"


def test_bare_p7x_reads_through_parse_and_a_blob_names_nothing(tmp_path: Path) -> None:
    """A file no format parser takes still reads its appended signature.

    The bare AppxSignature.p7x rides the early-return path of parse(),
    where the crypto block reads the raw bytes; a file that names
    nothing carries no crypto key at all.
    """
    metadata = parse(str(_fixture("AppxSignature.p7x")))
    signatures = (metadata.get("crypto") or {}).get("signatures") or {}
    assert signatures["msix"]["parse_status"] == "parsed"

    blob = tmp_path / "unrecognized.bin"
    blob.write_bytes(b"plain bytes with no signature or structure" * 8)
    assert "crypto" not in parse(str(blob))


def test_pe_dll_names_itself_through_its_export_table() -> None:
    """A released PE library's exports are its symbol table.

    The fixture is a stripped DLL whose only mbedtls surface is the
    export table (three dllexport names, no COFF symbols): the library
    is named through its banner function and the GCM export becomes an
    algorithm observation with a file offset.
    """
    metadata = parse(str(_fixture("mini-mbedtls-exports.dll")))
    assert len(metadata.get("exported_functions") or []) == 3
    crypto = metadata.get("crypto") or {}
    libraries = {record["name"]: record for record in crypto.get("libraries") or []}
    assert libraries["mbedtls"]["version"] is None
    kinds = [(e["kind"], e["strength"]) for e in libraries["mbedtls"]["evidence"]]
    assert ("banner-symbol", "strong") in kinds
    assert not crypto.get("algorithms")
    uses = {record["name"]: record for record in crypto.get("uses") or []}
    gcm = uses["mbedtls_gcm_crypt_and_tag"]
    # The export's RVA 0x1010 sits in .text (RVA 0x1000, raw data at file
    # offset 0x400 per llvm-readobj --sections), so the file offset is 0x410.
    assert gcm["offset"] == 0x410 and gcm["section"] == ".text"
