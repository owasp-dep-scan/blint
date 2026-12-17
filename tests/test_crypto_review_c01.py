"""Crypto library identification and CBOM assets over real binaries.

Every expected value below comes from a tool other than blint: ``nm``,
``go tool nm``, ``llvm-readelf``/``otool`` load commands, ``openssl
pkcs7 -print_certs`` and ``openssl asn1parse`` for the signature
fixtures, the RFC and NIST OID registrations, and cdxgen's
``canonicalAlgorithm`` (lib/inventory/cryptoIdentity.js) for the asset
identities.

The probe binaries in ``tests/data/crypto/inventory`` were built for
these tests:

- ``fat-crypto.dylib``: a two-slice (x86_64, arm64) ``lipo`` of a C file
  defining ``mbedtls_aes_init`` and ``mbedtls_sha256_starts``, built
  with ``clang -O1 -dynamiclib`` and ``strip -x``. The x86_64 slice sits
  at file offset 4096; ``nm -arch x86_64`` puts the two functions at
  0x2e0 and 0x2f0 and the slice's ``__TEXT`` segment maps file offset 0
  to address 0, so the functions start at 4096 + 0x2e0 = 4832 and
  4096 + 0x2f0 = 4848 in the file.
- ``openssl-dynamic-app``: an x86_64 Linux program that prints
  "OpenSSL 3.0.2 15 Mar 2022", imports ``EVP_aes_256_gcm`` and records
  ``NEEDED libcrypto.so.3``. It carries the header's version text but
  not the library.
- ``openssl-mention-only``: prints that banner and a curl-style
  "libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3" line, with no OpenSSL symbol
  and no dependency on libcrypto.
- ``boringssl-compat-banner.so``: defines ``OpenSSL_version`` returning
  "OpenSSL 1.1.1 (compatible; BoringSSL)", ``BORINGSSL_self_test_all``
  and ``EVP_aes_128_gcm``: BoringSSL's own compatibility banner.
- ``go-mlkem-linux-amd64``: go1.27.5, ``CGO_ENABLED=0 -trimpath
  -ldflags='-s -w'`` build of a program calling
  ``crypto/mlkem.GenerateKey768``. ``go tool nm`` on the unstripped twin
  puts that function at 0x490ce0, and ``llvm-readelf -l`` shows the
  first PT_LOAD mapping file offset 0 at 0x400000, so the function
  starts at file offset 0x90ce0 (593120).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from blint.lib.binary import parse
from blint.lib.crypto_cbom import signature_components

_DATA = Path(__file__).parent / "data"
_CRYPTO = _DATA / "crypto"
_INVENTORY = _CRYPTO / "inventory"


def _crypto(path: Path) -> dict:
    return parse(str(path)).get("crypto") or {}


def _libraries(crypto: dict) -> dict[str, dict]:
    return {library["name"]: library for library in crypto.get("libraries") or []}


def _bom_refs(crypto: dict) -> set[str]:
    return {
        ((record.get("identity") or {}).get("cdxgen") or {}).get("bomRef")
        for record in crypto.get("algorithms") or []
    } - {None}


def test_fat_dylib_occurrence_offsets_include_the_slice_offset() -> None:
    """A Mach-O universal file maps addresses through the slice's own offset.

    The function addresses are slice-relative; the file offset adds the
    4096-byte slice start (``lipo -detailed_info``). Before the fix the
    Mach-O underscore hid every symbol, so the file named nothing.
    """
    path = _INVENTORY / "fat-crypto.dylib"
    crypto = _crypto(path)
    records = {record["name"]: record for record in crypto.get("algorithms") or []}
    assert records["mbedtls_aes_init"]["offset"] == 4832
    assert records["mbedtls_sha256_starts"]["offset"] == 4848
    assert records["mbedtls_aes_init"]["section"] == "__text"
    # The bytes at the offset are the x86_64 prologue llvm-objdump prints
    # for mbedtls_aes_init: push %rbp; mov %rsp,%rbp.
    assert path.read_bytes()[4832:4836] == bytes.fromhex("554889e5")
    assert "crypto/algorithm/AES@2.16.840.1.101.3.4.1" in _bom_refs(crypto)
    assert "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1" in _bom_refs(crypto)


def test_go_function_offset_on_a_stripped_elf() -> None:
    """Go function addresses are virtual addresses, mapped through PT_LOAD.

    The removed in-crate pclntab reader dropped the go1.26+ textStart, so
    the address came back as the bare text offset and the file offset was
    left unset. Stripped Go binaries also list the pclntab file table as
    FILE entries, which the symbol rules once read as function names.
    """
    crypto = _crypto(_INVENTORY / "go-mlkem-linux-amd64")
    records = {record["name"]: record for record in crypto.get("algorithms") or []}
    record = records["crypto/mlkem.GenerateKey768"]
    assert record["vaddr"] == 0x490CE0
    assert record["offset"] == 0x90CE0
    assert record["section"] == ".text"
    assert record["identity"]["cdxgen"]["bomRef"] == "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2"
    assert record["identity"]["cdxgen"]["nistQuantumSecurityLevel"] == 3
    assert not [name for name in records if name.endswith((".go", ".s"))]
    go = _libraries(crypto)["go"]
    # ``go version`` prints go1.27.5 for this file.
    assert go["version"] == "1.27.5"
    assert go["fips"]["module"] == "Go Cryptographic Module"
    # cdxgen's Go stdlib bom-ref is not a purl, so none is written.
    assert go.get("purl_is_reference_only") is True


def test_go_binary_without_crypto_packages_names_no_go_library() -> None:
    """A Go binary is not a crypto library user by being written in Go.

    ``strings`` finds no crypto/ or golang.org/x/crypto/ path in this
    go1.27.4 build; its only "crypto" text is the GODEBUG default line.
    """
    path = _DATA / "memory-safety" / "stripped" / "go" / "linux-amd64" / "default" / "gofixtures"
    crypto = _crypto(path)
    assert "go" not in _libraries(crypto)
    assert not crypto.get("algorithms")


def test_openssl_linked_dynamically_gets_no_version_from_its_headers() -> None:
    """A banner compiled from the headers names the build, not the library.

    The program links libcrypto.so.3 and only prints the header's version
    text; the runtime library may be any 3.x, so no version is claimed.
    """
    crypto = _crypto(_INVENTORY / "openssl-dynamic-app")
    openssl = _libraries(crypto)["openssl"]
    assert openssl["version"] is None
    assert "3.0.2" in openssl["note"]
    assert "crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46" in _bom_refs(crypto)


def test_openssl_mention_without_linkage_names_no_library() -> None:
    """A banner string alone is a mention, not an embedded OpenSSL."""
    crypto = _crypto(_INVENTORY / "openssl-mention-only")
    assert not crypto.get("libraries")
    assert not crypto.get("algorithms")


def test_boringssl_compatibility_banner_names_boringssl_only() -> None:
    """BoringSSL's "OpenSSL 1.1.1 (compatible; BoringSSL)" is not OpenSSL 1.1.1."""
    libraries = _libraries(_crypto(_INVENTORY / "boringssl-compat-banner.so"))
    assert set(libraries) == {"boringssl"}


def test_stripped_openssl_identities_follow_cdxgen() -> None:
    """Key-plus-mode variants keep their mode and take cdxgen's OID identity.

    The OIDs are the registered ones: ARIA from RFC 5794 (aria128-gcm
    1.2.410.200046.1.1.34), Camellia from RFC 3657 (camellia128-cbc
    1.2.392.200011.61.1.1.1.2), SM4 from GB/T 33560 (1.2.156.10197.1.104.x),
    AES from the NIST CSOR arc. ``EVP_chacha20`` is the bare stream
    cipher, not the AEAD.
    """
    crypto = _crypto(_CRYPTO / "openssl-3.5-stripped.so")
    refs = _bom_refs(crypto)
    assert "crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46" in refs
    assert "crypto/algorithm/ARIA-128-GCM@1.2.410.200046.1.1.34" in refs
    assert "crypto/algorithm/CAMELLIA-128-CBC@1.2.392.200011.61.1.1.1.2" in refs
    assert "crypto/algorithm/sm4-cbc@1.2.156.10197.1.104.2" in refs
    # A mode variant never collapses into the bare key length.
    assert not any(ref.startswith(("crypto/algorithm/ARIA-128@", "crypto/algorithm/CAMELLIA-128@")) for ref in refs)
    variants = {record["identity"]["variant"] for record in crypto["algorithms"]}
    assert {"ChaCha20", "ChaCha20-Poly1305"} <= variants
    chacha = {r["name"] for r in crypto["algorithms"] if r["identity"]["variant"] == "ChaCha20"}
    assert "EVP_chacha20" in chacha
    assert _libraries(crypto)["openssl"]["version"] == "3.5.4"


def test_stripped_mbedtls_names_no_mode_it_cannot_see() -> None:
    """``mbedtls_gcm_*`` runs over any block cipher: no AES-GCM is claimed.

    ``mbedtls_des3_*`` is triple DES and ``mbedtls_des_*`` single DES
    (mbedtls/des.h); ECDH and ECDSA come from their own modules.
    """
    crypto = _crypto(_CRYPTO / "mbedtls-stripped.so")
    variants = {record["identity"]["variant"] for record in crypto["algorithms"]}
    assert not any(variant.endswith("-GCM") for variant in variants)
    assert {"3DES", "DES", "ECDH", "ECDSA", "AES"} <= variants
    gcm_uses = [use for use in crypto.get("uses") or [] if use["name"].startswith("mbedtls_gcm_")]
    assert gcm_uses


def test_nested_authenticode_chain_assets() -> None:
    """Each record's key stays with that record; signatures carry no key size.

    ``openssl asn1parse`` of the outer PKCS#7 and the nested one under
    1.3.6.1.4.1.311.2.4.1 shows: the outer signer uses sha384 over
    rsaEncryption with an RSA-3072 certificate signed sha256WithRSA; the
    nested signer uses ecdsa-with-SHA512 with a P-384 leaf the RSA-4096 CA
    signed sha512WithRSA, and the self-signed CA uses sha256WithRSA.
    The old code wrote SHA512-RSA with the leaf's 384-bit size.
    """
    crypto = _crypto(_CRYPTO / "pe-authenticode-nested-chain.exe")
    refs = {component.bom_ref.root for component in signature_components(crypto, "chain.exe")}
    algorithms = {ref for ref in refs if ref.startswith("crypto/algorithm/")}
    assert algorithms == {
        "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11",
        "crypto/algorithm/SHA384-RSA@1.2.840.113549.1.1.12",
        "crypto/algorithm/SHA512-RSA@1.2.840.113549.1.1.13",
        "crypto/algorithm/ECDSA-SHA512@1.2.840.10045.4.3.4",
        "crypto/algorithm/RSA-3072@1.2.840.113549.1.1.1-3072",
        "crypto/algorithm/RSA-4096@1.2.840.113549.1.1.1-4096",
        "crypto/algorithm/EC-P384@1.2.840.10045.2.1-P384",
    }
    # Outer certificate serial from openssl pkcs7 -print_certs.
    assert "crypto/certificate/444d190d136282235f349e12703e98669bca9967" in refs
    assert len([ref for ref in refs if ref.startswith("crypto/certificate/")]) == 3


def test_pe_p256_signer_and_key() -> None:
    """openssl: ecdsa-with-SHA256, NIST CURVE: P-256, serial 60:79:c0:...:3f."""
    crypto = _crypto(_CRYPTO / "pe-authenticode-p256.exe")
    refs = {component.bom_ref.root for component in signature_components(crypto, "p256.exe")}
    assert refs == {
        "crypto/algorithm/ECDSA-SHA256@1.2.840.10045.4.3.2",
        "crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256",
        "crypto/certificate/6079c0b96bd70f6da596688b1f1bfb61a3ef023f",
    }


def test_macho_code_directory_hashes_become_assets() -> None:
    """``codesign -d -vvv`` prints "Hash choices=sha1,sha256" for this file."""
    crypto = _crypto(_CRYPTO / "macho-codesign-sha1-sha256")
    refs = {component.bom_ref.root for component in signature_components(crypto, "app")}
    assert refs == {
        "crypto/algorithm/SHA-1@1.3.14.3.2.26",
        "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1",
    }


def test_apk_signer_keys_come_from_the_signer_records() -> None:
    """APK v3.1 signing with an RSA-3072 key and a P-384 key.

    ``apksigner verify -v --print-certs`` prints an RSA 3072-bit signer for
    minSdkVersion 33 (v3.1) and an EC 384-bit signer for 24-32; signature IDs 0x0103 (RSASSA-PKCS1
    SHA-256) and 0x0201/0x0202 (ECDSA SHA-256/SHA-512) from the APK
    signature scheme v2 table.
    """
    crypto = _crypto(_CRYPTO / "apk-v31-p384-rsa3072.apk")
    refs = {component.bom_ref.root for component in signature_components(crypto, "app.apk")}
    assert "crypto/algorithm/RSA-3072@1.2.840.113549.1.1.1-3072" in refs
    assert "crypto/algorithm/EC-P384@1.2.840.10045.2.1-P384" in refs
    assert "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11" in refs
    assert "crypto/algorithm/ECDSA-SHA256@1.2.840.10045.4.3.2" in refs


def test_msix_package_signature_reaches_the_sbom(tmp_path: Path) -> None:
    """An .msix takes the package route; its AppxSignature still becomes assets."""
    from blint.lib.sbom import BlintOptions, generate

    output = tmp_path / "bom.json"
    options = BlintOptions(
        deep_mode=False,
        exports_prefix=[],
        fuzzy=False,
        no_error=True,
        no_reviews=True,
        reports_dir=str(tmp_path),
        sbom_mode=True,
        quiet_mode=True,
        db_mode=False,
        image_url="",
        src_dir_image=[str(tmp_path)],
        sbom_output=str(output),
        src_dir_boms=[],
        use_blintdb=False,
    )
    assert generate(options, [str(_CRYPTO / "msix-rsa3072.msix")], [])
    data = json.loads(output.read_text())
    refs = {component.get("bom-ref") for component in data.get("components", [])}
    assert "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11" in refs
    assert "crypto/algorithm/RSA-3072@1.2.840.113549.1.1.1-3072" in refs
    assert "crypto/certificate/444d190d136282235f349e12703e98669bca9967" in refs
    validator = shutil.which("cdx-validate")
    if validator:
        result = subprocess.run([validator, "-i", str(output)], capture_output=True, text=True, timeout=300)
        first_line = (result.stdout or result.stderr).splitlines()[0]
        assert "schemaValid=true" in first_line, first_line
    else:
        pytest.skip("cdx-validate is not installed; the asset checks above ran")
