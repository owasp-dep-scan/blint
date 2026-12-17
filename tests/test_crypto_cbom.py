"""The cryptographic-asset components of the crypto block.

The synthetic block covers the identity and occurrence rules (registry
naming, security levels, the OID-less modes, the uses that stay out).
The cdx-validate check runs when the tool is on the PATH and is skipped
with the reason when it is not. The hard-negative check runs against a
corpus build when ``CRYPTO_CORPUS_DIR`` names the corpus and the build
is present, and fails if a hint or an unknown byte ever became an asset
there.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from blint.lib import crypto_cbom
from blint.lib.crypto_cbom import (
    _asset_ref,
    algorithm_components,
    crypto_components_for_run,
    is_asset_identity,
    register_crypto_block,
    signature_components,
)


@pytest.fixture(autouse=True)
def _isolated_run_registry():
    """The run-level registry is per-run scratch; tests start empty."""
    crypto_cbom._RUN_CRYPTO.clear()
    yield
    crypto_cbom._RUN_CRYPTO.clear()


METADATA = {
    "crypto": {
        "libraries": [
            {
                "name": "openssl",
                "version": "3.5.4",
                "purl": "pkg:generic/openssl@3.5.4",
                "evidence": [
                    {"kind": "version-string", "strength": "strong", "detail": "OpenSSL 3.5.4"}
                ],
            }
        ],
        "algorithms": [
            {
                "name": "EVP_aes_256_gcm",
                "identity": {
                    "algorithm": "AES",
                    "variant": "AES-256-GCM",
                    "parameter_set": "256",
                    "mode": "GCM",
                    "oid": "2.16.840.1.101.3.4.1.46",
                    "note": None,
                },
                "libraries": ["openssl"],
                "citation": "openssl/evp.h",
                "evidence": "symbol",
                "address": "0x1000",
                "vaddr": 0x1000,
                "offset": 0x400,
                "section": ".text",
            },
            {
                "name": "EVP_aes_128_gcm",
                "identity": {
                    "algorithm": "AES",
                    "variant": "AES-128-GCM",
                    "parameter_set": "128",
                    "mode": "GCM",
                    "oid": "2.16.840.1.101.3.4.1.6",
                    "note": None,
                },
                "libraries": ["openssl"],
                "citation": "openssl/evp.h",
                "evidence": "symbol",
                "address": None,
                "vaddr": None,
                "offset": None,
                "section": None,
            },
            {
                # A mode with no OID: cdxgen makes no component for it, so
                # the observation stays in the metadata block.
                "name": "EVP_aes_256_ctr",
                "identity": {
                    "algorithm": "AES",
                    "variant": "AES-256-CTR",
                    "parameter_set": "256",
                    "mode": "CTR",
                    "oid": None,
                    "note": None,
                },
                "libraries": ["openssl"],
                "citation": "openssl/evp.h",
                "evidence": "symbol",
                "address": None,
                "vaddr": None,
                "offset": None,
                "section": None,
            },
            {
                # The registry has no family: no asset may appear.
                "name": "crypto_hash_sha512",
                "identity": {
                    "algorithm": None,
                    "variant": "SHA-512",
                    "parameter_set": None,
                    "mode": None,
                    "oid": None,
                    "note": "the registry carries no family for SHA-512",
                },
                "libraries": ["libsodium"],
                "citation": "sodium/crypto_hash_sha256.h",
                "evidence": "symbol",
                "address": None,
                "vaddr": None,
                "offset": None,
                "section": None,
            },
        ],
        "uses": [
            {
                "name": "BCryptOpenAlgorithmProvider",
                "use": "other",
                "libraries": ["windows-cng"],
                "citation": "Microsoft CNG algorithm identifiers",
                "evidence": "import",
                "address": None,
            }
        ],
    }
}


def test_asset_refs_follow_cdxgen_and_oid_less_identities_have_none() -> None:
    assert _asset_ref(
        {
            "algorithm": "AES",
            "variant": "AES-256-GCM",
            "parameter_set": "256",
            "oid": "2.16.840.1.101.3.4.1.46",
        }
    ) == "crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46"
    # A post-quantum family encodes the set in the OID: no suffix.
    assert (
        _asset_ref(
            {
                "algorithm": "ML-KEM",
                "variant": "ML-KEM-768",
                "parameter_set": "768",
                "oid": "2.16.840.1.101.3.4.4.2",
            }
        )
        == "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2"
    )
    # cdxgen's canonicalAlgorithm returns nothing without an OID
    # (lib/inventory/cryptoIdentity.js), so AES-CTR, ChaCha20 and single
    # DES are no assets and have no reference.
    for variant, family in (("AES-256-CTR", "AES"), ("ChaCha20", "ChaCha20"), ("DES-CBC", "DES")):
        identity = {"algorithm": family, "variant": variant, "parameter_set": None, "oid": None}
        assert not is_asset_identity(identity)
        with pytest.raises(ValueError):
            _asset_ref(identity)


def test_assets_carry_identity_occurrences_and_levels() -> None:
    components = algorithm_components(METADATA, "libcrypto.so")
    references = {component.bom_ref.root for component in components}
    assert "crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46" in references
    # The OID-less mode, the no-family observation and the uses never
    # become assets.
    assert not any("CTR" in reference for reference in references)
    assert len(components) == 2
    gcm = next(
        c for c in components if c.cryptoProperties.oid == "2.16.840.1.101.3.4.1.46"
    )
    assert gcm.name == "AES-256-GCM"
    properties = gcm.cryptoProperties.algorithmProperties
    assert properties.primitive.value == "block-cipher"
    assert properties.algorithmFamily.value == "AES"
    assert properties.parameterSetIdentifier == "256"
    assert properties.mode.value == "gcm"
    assert properties.nistQuantumSecurityLevel == 5
    assert properties.executionEnvironment.value == "software-plain-ram"
    occurrence = gcm.evidence.occurrences[0]
    assert occurrence.location == "libcrypto.so"
    assert occurrence.offset == 0x400
    assert "evidence=symbol" in occurrence.additionalContext
    assert gcm.evidence.identity[0].methods[0].technique.value == "binary-analysis"
    # The observation without an offset (a string or Go path) records no
    # occurrence rather than a guessed one.
    gcm128 = next(c for c in components if c.name == "AES-128-GCM")
    assert gcm128.evidence.occurrences is None


def test_families_the_registry_lists_route_without_prefixes() -> None:
    """MD5, RSA, RC4, SM3 and their kin name their families outright.

    The registry's own variant tables list them (``RSA`` is a
    RSASSA-PKCS1 variant), so a symbol naming them becomes an asset with
    its OID rather than an observation the registry disclaims.
    """
    metadata = {
        "crypto": {
            "algorithms": [
                {
                    "name": name,
                    "identity": identity,
                    "evidence": "symbol",
                    "offset": 0x10,
                    "section": ".text",
                    "vaddr": 0x10,
                }
                for name, identity in (
                    ("EVP_md5", {"algorithm": "MD5", "variant": "MD5", "parameter_set": None, "mode": None, "oid": "1.2.840.113549.2.5", "note": None}),
                    ("RSA_public_encrypt", {"algorithm": "RSASSA-PKCS1", "variant": "RSA", "parameter_set": None, "mode": None, "oid": "1.2.840.113549.1.1.1", "note": None}),
                    ("EVP_rc4", {"algorithm": "RC4", "variant": "RC4", "parameter_set": None, "mode": None, "oid": "1.2.840.113549.3.4", "note": None}),
                )
            ]
        }
    }
    from blint.lib.crypto_algorithms import identify_algorithms

    observed = identify_algorithms(
        {"symtab_symbols": [{"name": n, "value": "4096"} for n in ("EVP_md5", "RSA_public_encrypt", "EVP_rc4", "EVP_sm3")]}
    )
    by_name = {r["name"]: r["identity"] for r in observed}
    assert {k: v for k, v in by_name["EVP_md5"].items() if k != "cdxgen"} == {"algorithm": "MD5", "variant": "MD5", "parameter_set": None, "mode": None, "oid": "1.2.840.113549.2.5", "note": None}
    assert by_name["RSA_public_encrypt"]["algorithm"] == "RSASSA-PKCS1"
    assert by_name["RSA_public_encrypt"]["oid"] == "1.2.840.113549.1.1.1"
    assert by_name["EVP_rc4"]["oid"] == "1.2.840.113549.3.4"
    assert by_name["EVP_sm3"]["oid"] == "1.2.156.10197.1.401"
    components = algorithm_components(metadata, "libcrypto.so")
    references = {c.bom_ref.root for c in components}
    assert "crypto/algorithm/MD5@1.2.840.113549.2.5" in references
    assert "crypto/algorithm/RSA@1.2.840.113549.1.1.1" in references


def test_string_bucket_dicts_and_rust_groups_fill_parameter_sets() -> None:
    """The native string shape feeds the crate rules; the Rust rules'
    capture groups fill the parameter set the security levels key on."""
    from blint.lib.crypto_algorithms import identify_algorithms

    metadata = {
        "symtab_symbols": [
            {"name": "aws_lc_rs::aead::aes_gcm::init_128_aead", "value": "4096"},
            {"name": "EVP_sha384", "value": "4200"},
        ],
        "strings": [{"value": "/.cargo/registry/src/aes-gcm-0.10.3/src/lib.rs", "entropy": 0.1}],
    }
    records = {r["name"]: r for r in identify_algorithms(metadata)}
    aes = records["aws_lc_rs::aead::aes_gcm::init_128_aead"]["identity"]
    assert aes["variant"] == "AES-128-GCM"
    assert aes["parameter_set"] == "128"
    sha = records["EVP_sha384"]["identity"]
    assert sha["variant"] == "SHA-384"
    assert sha["parameter_set"] == "384"
    crate = next(r for n, r in records.items() if n.startswith("/.cargo"))
    assert crate["identity"]["variant"] == "AES-GCM"
    assert crate["evidence"] == "string"


def test_families_without_an_oid_make_no_asset() -> None:
    """Streebog and FN-DSA have no OID cdxgen resolves: no asset.

    cdxgen's canonicalAlgorithm gives no identity for either (node, cdxgen
    master fffb9ff60: ``canonicalAlgorithm({oid: "1.2.643.7.1.1.2.2"})``
    is undefined, and FN-DSA has no NIST OID yet), and its producers skip
    such detections, so blint makes no component either.
    """
    metadata = {
        "crypto": {
            "algorithms": [
                {
                    "name": "EVP_streebog256",
                    "identity": {
                        "algorithm": "Streebog",
                        "variant": "Streebog-256",
                        "parameter_set": None,
                        "mode": None,
                        "oid": None,
                        "note": None,
                    },
                    "evidence": "symbol",
                    "offset": 0x10,
                    "section": ".text",
                    "vaddr": 0x10,
                },
                {
                    "name": "falcon_sign",
                    "identity": {
                        "algorithm": "FN-DSA",
                        "variant": "FN-DSA-512",
                        "parameter_set": "512",
                        "mode": None,
                        "oid": None,
                        "note": None,
                    },
                    "evidence": "symbol",
                    "offset": 0x20,
                    "section": ".text",
                    "vaddr": 0x20,
                },
            ]
        }
    }
    assert algorithm_components(metadata, "liboqs.so") == []


def test_library_components_and_provides_links() -> None:
    """The run assembly emits the library components and provides links."""
    register_crypto_block("libcrypto.so", METADATA["crypto"])
    components, dependencies = crypto_components_for_run()
    libraries = [c for c in components if c.type.value == "library"]
    assert len(libraries) == 1
    assert libraries[0].name == "openssl"
    assert libraries[0].version.root == "3.5.4"
    assert libraries[0].bom_ref.root == "pkg:generic/openssl@3.5.4"
    provides = dependencies[0]
    assert provides["ref"] == "pkg:generic/openssl@3.5.4"
    assert "crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46" in provides["provides"]
    # The CTR observation carries no OID, so it is no asset and no link.
    assert not any("CTR" in p for p in provides["provides"])


def test_run_assembly_merges_occurrences_across_binaries() -> None:
    """Two binaries naming the same algorithm yield one asset, both files."""
    import copy

    second = copy.deepcopy(METADATA)
    second["crypto"]["algorithms"] = [METADATA["crypto"]["algorithms"][0]]
    second["crypto"]["algorithms"][0]["offset"] = 0x900
    register_crypto_block("libcrypto.so", METADATA["crypto"])
    register_crypto_block("app", second["crypto"])
    components, entries = crypto_components_for_run()
    assets = [c for c in components if c.type.value == "cryptographic-asset"]
    references = {c.bom_ref.root for c in assets}
    assert len([r for r in references if "AES-256-GCM" in r]) == 1
    gcm = next(c for c in assets if "AES-256-GCM" in c.bom_ref.root)
    locations = [o.location for o in gcm.evidence.occurrences]
    assert locations == ["app", "libcrypto.so"]
    assert len(entries) == 1
    assert entries[0]["ref"] == "pkg:generic/openssl@3.5.4"
    assert entries[0]["provides"] == [
        "crypto/algorithm/AES-128-GCM@2.16.840.1.101.3.4.1.6",
        "crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46",
    ]


def _cdx_validate() -> str | None:
    return shutil.which("cdx-validate")


@pytest.mark.skipif(_cdx_validate() is None, reason="cdx-validate is not installed")
def test_sbom_with_crypto_assets_passes_the_schema(tmp_path: Path) -> None:
    from blint.lib.sbom import BlintOptions, generate

    binary = (
        Path(os.environ.get("CRYPTO_CORPUS_DIR", Path.home() / "sandbox" / "blint-crypto-corpus"))
        / "out/bin/gcc/linux-x86_64-gnu/openssl-3.5/plain-O2/libcrypto.so"
    )
    if not binary.exists():
        pytest.skip("the corpus libcrypto build is not present")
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
    assert generate(options, [str(binary)], [])
    data = json.loads(output.read_text())
    assets = [c for c in data.get("components", []) if c.get("type") == "cryptographic-asset"]
    assert assets, "the libcrypto SBOM carries no cryptographic assets"
    result = subprocess.run(
        [_cdx_validate(), "-i", str(output)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    first_line = (result.stdout or result.stderr).splitlines()[0]
    assert "schemaValid=true" in first_line, first_line


@pytest.mark.skipif(_cdx_validate() is None, reason="cdx-validate is not installed")
def test_signed_pe_fixture_assets_pass_the_schema(tmp_path: Path) -> None:
    """The Authenticode fixture's signature assets ride a valid BOM.

    The signer's digest over the key family and the certificate with its
    key size become assets on the binary's component, and the whole SBOM
    passes cdx-validate.
    """
    from blint.lib.sbom import BlintOptions, generate

    binary = Path(__file__).parent / "data" / "crypto" / "pe-authenticode-sha256.exe"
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
    assert generate(options, [str(binary)], [])
    data = json.loads(output.read_text())
    refs = {c.get("bom-ref") for c in data.get("components", [])}
    # cdxgen's identities: the signature algorithm by its OID with no key
    # size, the key as its own asset, and the certificate by its serial
    # (openssl pkcs7 -print_certs prints 5d:99:e6:70:...:03:00).
    assert "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11" in refs
    assert "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048" in refs
    assert "crypto/certificate/5d99e670026752914a5ff7ea73cb144327da0300" in refs
    assert "crypto/algorithm/SHA256-RSA" not in refs
    result = subprocess.run(
        [_cdx_validate(), "-i", str(output)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    first_line = (result.stdout or result.stderr).splitlines()[0]
    assert "schemaValid=true" in first_line, first_line


def test_parallel_run_keeps_the_crypto_assets(tmp_path: Path) -> None:
    """Under ``--jobs N`` the worker's registrations reach the parent.

    The crypto registry is module scratch, so a pool worker's blocks
    would die with its process; they travel in the result envelope and
    the parent re-registers them before the run-level assembly. Skipped
    when the corpus is not present.
    """
    corpus = Path(os.environ.get("CRYPTO_CORPUS_DIR", Path.home() / "sandbox" / "blint-crypto-corpus"))
    binaries = [
        corpus / "out/stripped/gcc/linux-x86_64-gnu/openssl-3.5/plain-O2/libcrypto.so",
        corpus / "out/stripped/gcc/linux-x86_64-gnu/mbedtls/plain-O2/libmbedcrypto.so",
    ]
    if not all(p.exists() for p in binaries):
        pytest.skip("the corpus openssl and mbedtls builds are not present")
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
        jobs=2,
    )
    assert generate(options, [str(p) for p in binaries], [])
    data = json.loads(output.read_text())
    assets = [c for c in data.get("components", []) if c.get("type") == "cryptographic-asset"]
    assert assets, "the parallel run lost every crypto asset"


def test_hard_negative_binary_yields_no_crypto_assets() -> None:
    """The GF(2^8) matrix build carries no cryptography: no asset may appear.

    Runs against the corpus build when CRYPTO_CORPUS_DIR names the corpus
    and the unit exists there; skipped otherwise. Any cryptographic asset
    on this build is a false positive the trap rules forbid.
    """
    corpus = Path(os.environ.get("CRYPTO_CORPUS_DIR", Path.home() / "sandbox" / "blint-crypto-corpus"))
    binary = corpus / "out/bin/gcc/linux-x86_64-gnu/matrix_gf28/plain-O2/libmatrix_gf28.a"
    if not binary.exists():
        pytest.skip("the corpus matrix_gf28 build is not present")
    from blint.lib.binary import parse

    metadata = parse(str(binary))
    components = algorithm_components(metadata, "libmatrix_gf28.a")
    assert components == []


def test_signature_components_carry_the_key_facts() -> None:
    """The signing algorithms and certificates of one binary become assets."""
    crypto_block = {
        "signatures": {
            "authenticode": {
                "parse_status": "parsed",
                "signatures": [
                    {
                        "digest_algorithm": "sha256",
                        "signers": [
                            {"digest_algorithm": "sha256", "encryption_algorithm": "rsa"}
                        ],
                        "certificates": [
                            {
                                "signature_algorithm": "sha256WithRSAEncryption",
                                "signature_algorithm_oid": "1.2.840.113549.1.1.11",
                                "serial_hex": "5d99e670026752914a5ff7ea73cb144327da0300",
                                "key": {"key_type": "rsa", "key_size_bits": 2048, "curve": None},
                            }
                        ],
                    }
                ],
            }
        }
    }
    components = signature_components(crypto_block, "signed.exe")
    references = {c.bom_ref.root: c for c in components}
    # One signature asset per OID, without a key size, and the key as its
    # own asset: cdxgen's naming for sha256WithRSAEncryption and rsaEncryption.
    signature_ref = "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11"
    assert signature_ref in references
    assert "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048" in references
    assert not any(ref.startswith("crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11-") for ref in references)
    certificates = [c for c in components if c.cryptoProperties.assetType.value == "certificate"]
    assert len(certificates) == 1
    certificate_properties = certificates[0].cryptoProperties.certificateProperties
    assert certificate_properties.signatureAlgorithmRef.root == signature_ref
    signer = references[signature_ref]
    assert signer.cryptoProperties.algorithmProperties.primitive.value == "signature"
    # Every asset carries the signature evidence on its own file.
    assert all(
        occurrence.location == "signed.exe"
        for component in components
        for occurrence in component.evidence.occurrences or []
    )
