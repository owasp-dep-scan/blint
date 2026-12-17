"""Second review of the crypto inventory and CBOM: the gaps the first left.

Every expected value comes from a tool other than blint. The fixtures in
``tests/data/crypto/c01b`` are rebuilt by ``make-fixtures.sh`` there:

- ``mbedtls-version-number-<arch>.so``: ``mbedtls_version_get_number``
  returning 0x03060500 (MBEDTLS_VERSION_NUMBER of Mbed TLS 3.6.5,
  include/mbedtls/build_info.h) with no banner string in the file.
  ``llvm-objdump -d`` shows ``movl $0x3060500, %eax; retq`` (x86-64),
  ``mov w0, #0x500; movk w0, #0x306, lsl #16; ret`` (AArch64) and
  ``lgfi %r2, 50726144; br %r14`` (s390x).
- ``liboqs-round3-prehash.so``: the liboqs 0.17.0 entry point names
  ``llvm-nm -D`` prints for the corpus build (Kyber, Falcon, the pure and
  pre-hash SLH-DSA sets, ML-KEM) and ``OQS_version`` returning "0.17.0".
- ``rust-panic-paths``: the panic location paths ``llvm-strings`` prints
  for the corpus ring and aws-lc-rs builds, without terminators between
  them, in a stripped x86-64 ELF. ``grep -boa`` puts the three crypto
  paths at file offsets 349, 485 and 590.
- ``pe-authenticode-brainpoolP256r1.exe`` and
  ``kernel-module-brainpoolP224r1.ko``: signed by brainpool keys made by
  ``openssl req -newkey ec -pkeyopt ec_paramgen_curve:<curve>``.
- ``libossl-mini.so`` (defines ``OpenSSL_version`` returning "OpenSSL 3.5.4
  30 Sep 2025" and ``EVP_aes_128_gcm``) and ``app-imports-sha256.so``
  (imports ``EVP_sha256`` and names no library).
- ``app-imports-xchacha.so``: imports only
  ``crypto_secretstream_xchacha20poly1305_init_push`` and
  ``crypto_aead_xchacha20poly1305_ietf_encrypt`` (``llvm-nm -D`` lists
  both as undefined).
- ``obj-crypto-elf.o``, ``obj-crypto-macho.o``, ``obj-crypto-coff.obj``
  and ``libobj-crypto.a``: relocatable objects defining ``EVP_sha256``
  and ``EVP_aes_256_gcm``, alone and in one archive.
- ``obj-section-name-boringssl.o``: "boringssl" only in a section name.

The cdxgen identities are what ``canonicalAlgorithm`` in cdxgen
lib/inventory/cryptoIdentity.js returns at cdxgen master fffb9ff60
(``node`` with ``{oid, curveOid}``).
"""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

import pytest

from blint.lib import crypto_cbom
from blint.lib.binary import parse
from blint.lib.crypto_cbom import algorithm_components, signature_components

_FIXTURES = Path(__file__).parent / "data" / "crypto" / "c01b"
_CORPUS = Path(os.environ.get("CRYPTO_CORPUS_DIR", Path.home() / "sandbox" / "blint-crypto-corpus"))


@pytest.fixture(autouse=True)
def _isolated_run_registry():
    crypto_cbom._RUN_CRYPTO.clear()
    yield
    crypto_cbom._RUN_CRYPTO.clear()


def _crypto(path: Path) -> dict:
    return parse(str(path)).get("crypto") or {}


@pytest.mark.parametrize("arch", ["x86_64", "aarch64", "s390x"])
def test_mbedtls_version_comes_from_the_version_number_function(arch: str) -> None:
    crypto = _crypto(_FIXTURES / f"mbedtls-version-number-{arch}.so")
    mbedtls = next(library for library in crypto["libraries"] if library["name"] == "mbedtls")
    assert mbedtls["version"] == "3.6.5"
    assert mbedtls["purl"] == "pkg:generic/mbedtls@3.6.5"
    numbers = [item for item in mbedtls["evidence"] if item["kind"] == "version-number"]
    assert numbers == [
        {
            "kind": "version-number",
            "strength": "strong",
            "detail": "'mbedtls_version_get_number' returns 0x03060500 (3.6.5)",
            "source": "code",
        }
    ]


_MBEDTLS_TARGETS = (
    "linux-x86_64-gnu",
    "linux-aarch64-gnu",
    "linux-armv7-gnueabihf",
    "linux-riscv64-gnu",
    "linux-ppc64le-gnu",
    "linux-mips32be-gnueabi",
    "linux-s390x-gnu",
)


@pytest.mark.parametrize("target", _MBEDTLS_TARGETS)
def test_corpus_mbedtls_version_number_on_every_target(target: str) -> None:
    """gcc 14 -O2 builds of Mbed TLS 3.6.5 for the seven corpus targets."""
    directory = _CORPUS / "out" / "stripped" / "gcc" / target / "mbedtls" / "plain-O2"
    binary = directory / "libmbedcrypto.so"
    if not binary.exists():
        pytest.skip("the crypto corpus is not present")
    mbedtls = next(library for library in _crypto(binary)["libraries"] if library["name"] == "mbedtls")
    assert mbedtls["version"] == "3.6.5"
    assert any(
        item["detail"] == "'mbedtls_version_get_number' returns 0x03060500 (3.6.5)"
        for item in mbedtls["evidence"]
    )


def test_liboqs_round3_and_prehash_identities() -> None:
    path = _FIXTURES / "liboqs-round3-prehash.so"
    crypto = _crypto(path)
    identities = {
        record["name"]: (
            record["identity"]["algorithm"],
            record["identity"]["variant"],
            record["identity"]["oid"],
        )
        for record in crypto["algorithms"]
    }
    # Kyber is the round-3 submission, never ML-KEM; Falcon is not FN-DSA.
    assert identities["OQS_KEM_kyber_768_keypair"] == ("Kyber", "Kyber768", None)
    assert identities["OQS_SIG_falcon_512_sign"] == ("Falcon", "Falcon-512", None)
    assert identities["OQS_SIG_falcon_padded_1024_sign"] == ("Falcon", "Falcon-padded-1024", None)
    assert identities["OQS_KEM_ml_kem_768_keypair"] == ("ML-KEM", "ML-KEM-768", "2.16.840.1.101.3.4.4.2")
    # FIPS 205 HashSLH-DSA OIDs (NIST CSOR sigAlgs .35 and .46).
    assert identities["OQS_SIG_slh_dsa_sha2_256_prehash_sha2_128s_sign"] == (
        "SLH-DSA",
        "HashSLH-DSA-SHA2-128s-SHA256",
        "2.16.840.1.101.3.4.3.35",
    )
    assert identities["OQS_SIG_slh_dsa_shake_256_prehash_shake_256f_sign"] == (
        "SLH-DSA",
        "HashSLH-DSA-SHAKE-256f-SHAKE256",
        "2.16.840.1.101.3.4.3.46",
    )
    # A pre-hash pairing FIPS 205 gives no OID keeps both halves, no OID.
    family, variant, oid = identities["OQS_SIG_slh_dsa_sha3_224_prehash_shake_128f_sign"]
    assert (family, oid) == ("SLH-DSA", None)
    assert "sha3_224" in variant and "128f" in variant
    assert not any("ML-KEM" in variant for name, (_, variant, _) in identities.items() if "kyber" in name)

    references = {component.bom_ref.root: component for component in algorithm_components({"crypto": crypto}, str(path))}
    assert sorted(references) == [
        "crypto/algorithm/HashSLH-DSA-SHA2-128s-SHA256@2.16.840.1.101.3.4.3.35",
        "crypto/algorithm/HashSLH-DSA-SHAKE-256f-SHAKE256@2.16.840.1.101.3.4.3.46",
        "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2",
    ]
    prehash = references["crypto/algorithm/HashSLH-DSA-SHA2-128s-SHA256@2.16.840.1.101.3.4.3.35"]
    assert prehash.name == "HashSLH-DSA-SHA2-128s-SHA256"
    properties = prehash.cryptoProperties.algorithmProperties
    assert properties.parameterSetIdentifier == "SHA2-128s"
    assert properties.nistQuantumSecurityLevel == 1
    assert properties.algorithmFamily.value == "SLH-DSA"


def test_stripped_rust_panic_paths_name_algorithms() -> None:
    crypto = _crypto(_FIXTURES / "rust-panic-paths")
    found = {
        (record["identity"]["variant"], record["identity"]["oid"], record["offset"])
        for record in crypto["algorithms"]
    }
    assert found == {
        ("AES-GCM", None, 349),
        ("ECDSA", "1.2.840.10045.2.1", 485),
        ("Ed25519", "1.3.101.112", 590),
    }
    assert {record["evidence"] for record in crypto["algorithms"]} == {"string"}
    # AES-GCM without a key size has no OID: the CBOM keeps it out.
    references = sorted(
        component.bom_ref.root for component in algorithm_components({"crypto": crypto}, "rust-panic-paths")
    )
    assert references == ["crypto/algorithm/EC@1.2.840.10045.2.1", "crypto/algorithm/Ed25519@1.3.101.112"]


@pytest.mark.parametrize(
    ("unit", "expected"),
    [
        ("ring_app", {"AES-GCM", "ECDSA"}),
        ("aesgcm_app", {"AES"}),
        ("awslcrs_app", {"ECDSA", "Ed25519", "RSA"}),
    ],
)
def test_corpus_stripped_linux_rust_builds_name_algorithms(unit: str, expected: set[str]) -> None:
    """The panic paths of the corpus builds, as llvm-strings lists them."""
    binary = _CORPUS / "out" / "stripped" / "host-rust" / "linux-x86_64-gnu" / unit
    if not binary.exists():
        pytest.skip("the crypto corpus is not present")
    variants = {record["identity"]["variant"] for record in _crypto(binary)["algorithms"]}
    assert variants == expected


def _components(path: Path) -> dict[str, object]:
    crypto = _crypto(path)
    return {component.bom_ref.root: component for component in signature_components(crypto, str(path))}


def test_brainpool_p256r1_key_follows_cdxgen() -> None:
    components = _components(_FIXTURES / "pe-authenticode-brainpoolP256r1.exe")
    key = components["crypto/algorithm/EC-brainpoolP256r1@1.2.840.10045.2.1-brainpoolP256r1"]
    assert key.name == "ECDSA-brainpoolP256r1"
    properties = key.cryptoProperties.algorithmProperties
    assert properties.ellipticCurve.value == "brainpool/brainpoolP256r1"
    assert properties.classicalSecurityLevel == 128
    assert properties.nistQuantumSecurityLevel == 0
    assert "crypto/algorithm/EC@1.2.840.10045.2.1" not in components


def test_brainpool_p224r1_key_keeps_the_curve_without_an_enum_value() -> None:
    components = _components(_FIXTURES / "kernel-module-brainpoolP224r1.ko")
    key = components["crypto/algorithm/EC-brainpoolP224r1@1.2.840.10045.2.1-brainpoolP224r1"]
    assert key.name == "ECDSA-brainpoolP224r1"
    properties = key.cryptoProperties.algorithmProperties
    # cdxgen aliases no ellipticCurve value for the 224-bit curve and so
    # states no strength either.
    assert properties.ellipticCurve is None
    assert properties.classicalSecurityLevel is None


def test_brainpool_p224r1_authenticode_certificate_is_kept() -> None:
    # lief's X.509 reader rejects the brainpoolP224r1 key and returns no
    # certificate; the PKCS#7 still holds it. ``openssl pkcs7 -print_certs``
    # on the signature shows serial 49b553db...617d3f and ``openssl x509
    # -text`` shows ASN1 OID brainpoolP224r1 (1.3.36.3.3.2.8.1.1.5, RFC 5639).
    crypto = _crypto(_FIXTURES / "pe-authenticode-brainpoolP224r1.exe")
    signature = crypto["signatures"]["authenticode"]["signatures"][0]
    assert signature["certificates"] == [
        {
            "signature_algorithm": "ecdsa-with-sha256",
            "signature_algorithm_oid": "1.2.840.10045.4.3.2",
            "key": {
                "key_type": "ec",
                "key_size_bits": 224,
                "curve": "brainpoolP224r1",
                "curve_oid": "1.3.36.3.3.2.8.1.1.5",
                "oid": "1.2.840.10045.2.1",
                "source": "der",
            },
            "serial_hex": "49b553dba045336f72327efdf6851d8311617d3f",
            "role": "signer",
            "parse_error": None,
        }
    ]
    assert signature["signers"][0]["certificate_index"] == 0
    components = _components(_FIXTURES / "pe-authenticode-brainpoolP224r1.exe")
    assert "crypto/algorithm/EC-brainpoolP224r1@1.2.840.10045.2.1-brainpoolP224r1" in components
    assert "crypto/certificate/49b553dba045336f72327efdf6851d8311617d3f" in components


def test_certificate_assets_carry_cdxgen_algorithm_properties() -> None:
    components = _components(_FIXTURES / "pe-authenticode-brainpoolP256r1.exe")
    certificates = [c for c in components.values() if c.cryptoProperties.assetType.value == "certificate"]
    assert certificates
    for certificate in certificates:
        properties = certificate.cryptoProperties.algorithmProperties
        assert properties.executionEnvironment.value == "unknown"
        assert properties.implementationPlatform.value == "unknown"


def _generate(tmp_path: Path, inputs: list[Path]) -> dict:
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
    assert generate(options, [str(path) for path in inputs], [])
    return json.loads(output.read_text())


def _provides(bom: dict) -> dict[str, list[str]]:
    return {
        entry["ref"]: sorted(entry["provides"])
        for entry in bom.get("dependencies") or []
        if entry.get("provides")
    }


def test_provides_links_do_not_depend_on_binary_order_or_names(tmp_path: Path) -> None:
    library = _FIXTURES / "libossl-mini.so"
    app = _FIXTURES / "app-imports-sha256.so"
    runs = []
    for index, (first_name, second_name) in enumerate((("a-lib.so", "z-app.so"), ("z-lib.so", "a-app.so"))):
        directory = tmp_path / f"run{index}"
        directory.mkdir()
        copied_library = directory / first_name
        copied_app = directory / second_name
        shutil.copyfile(library, copied_library)
        shutil.copyfile(app, copied_app)
        for order in ((copied_library, copied_app), (copied_app, copied_library)):
            out = directory / ("forward" if order[0] == copied_library else "reverse")
            out.mkdir()
            crypto_cbom._RUN_CRYPTO.clear()
            runs.append(_provides(_generate(out, list(order))))
    assert all(run == runs[0] for run in runs), runs
    # The library provides the AES-128-GCM it defines; the program's
    # SHA-256 is not provided by an OpenSSL the program does not carry.
    assert runs[0] == {
        "pkg:generic/openssl@3.5.4": ["crypto/algorithm/AES-128-GCM@2.16.840.1.101.3.4.1.6"],
    }


def test_oid_less_identities_never_reach_the_sbom(tmp_path: Path) -> None:
    bom = _generate(
        tmp_path,
        [_FIXTURES / "liboqs-round3-prehash.so", _FIXTURES / "rust-panic-paths", _FIXTURES / "libossl-mini.so"],
    )
    algorithms = [
        component
        for component in bom["components"]
        if component.get("type") == "cryptographic-asset"
        and component["cryptoProperties"]["assetType"] == "algorithm"
    ]
    assert algorithms
    assert all(component["cryptoProperties"].get("oid") for component in algorithms)
    names = {component["name"] for component in algorithms}
    assert not names & {"Kyber768", "Falcon-512", "Falcon-padded-1024", "AES-GCM"}
    references = [component["bom-ref"] for component in bom["components"] if component.get("bom-ref")]
    assert len(references) == len(set(references))
    known = set(references)
    for entry in bom.get("dependencies") or []:
        for reference in entry.get("provides") or []:
            assert reference in known


def test_xchacha20_poly1305_is_not_chacha20_poly1305() -> None:
    # XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) derives its key through
    # HChaCha20 from a 192-bit nonce. cdxgen lists it as a variant of the
    # ChaCha20 family in data/cryptography-defs.json and has no OID for it,
    # so it is recorded but makes no asset, while ChaCha20-Poly1305 carries
    # 1.2.840.113549.1.9.16.3.18.
    crypto = _crypto(_FIXTURES / "app-imports-xchacha.so")
    seen = sorted((a["name"], a["identity"]["variant"], a["identity"]["oid"]) for a in crypto["algorithms"])
    assert seen == [
        ("crypto_aead_xchacha20poly1305_ietf_encrypt", "XChaCha20-Poly1305", None),
        ("crypto_secretstream_xchacha20poly1305_init_push", "XChaCha20-Poly1305", None),
    ]
    assert algorithm_components({"crypto": crypto}, "app-imports-xchacha.so") == []


_GO_TLS_VARIANTS = [
    # ``go tool nm`` on the unstripped twin lists functions of crypto/aes,
    # crypto/internal/fips140/aes/gcm, vendor/golang.org/x/crypto/chacha20
    # and chacha20poly1305, crypto/des, crypto/ecdh ((*nistCurve) and
    # (*x25519Curve)), crypto/ecdsa, crypto/ed25519, crypto/md5,
    # crypto/mlkem (768 and 1024), crypto/rc4, crypto/rsa, crypto/sha1,
    # crypto/sha256 and crypto/sha512.
    "AES",
    "AES-GCM",
    "ChaCha20",
    "ChaCha20-Poly1305",
    "DES",
    "ECDH",
    "ECDSA",
    "Ed25519",
    "MD5",
    "ML-KEM-1024",
    "ML-KEM-768",
    "RC4",
    "RSA",
    "SHA-1",
    "SHA-256",
    "SHA-512",
    "X25519",
]


def test_corpus_stripped_go_names_every_crypto_package_once() -> None:
    """go1.27.5 linux/amd64 go-tls of the corpus, stripped by llvm-strip."""
    binary = _CORPUS / "out" / "stripped" / "host-go" / "linux-x86_64-gnu" / "go-tls"
    if not binary.exists():
        pytest.skip("the crypto corpus is not present")
    records = [record for record in _crypto(binary)["algorithms"] if record["evidence"] == "go-path"]
    assert sorted({record["identity"]["variant"] for record in records}) == _GO_TLS_VARIANTS
    packages = []
    for record in records:
        head = re.split(r"[\[(]", record["name"], maxsplit=1)[0]
        packages.append((head[: head.find(".", head.rfind("/") + 1)], record["identity"]["variant"]))
    # One record per package and identity, not one per function.
    assert len(packages) == len(set(packages))


def test_corpus_single_des_keeps_its_family() -> None:
    """Mbed TLS 3.6.5 exports mbedtls_des_crypt_ecb and _cbc (mbedtls/des.h)."""
    binary = _CORPUS / "out" / "stripped" / "gcc" / "linux-x86_64-gnu" / "mbedtls" / "plain-O2" / "libmbedcrypto.so"
    if not binary.exists():
        pytest.skip("the crypto corpus is not present")
    records = [r for r in _crypto(binary)["algorithms"] if r["name"] == "mbedtls_des_crypt_cbc"]
    assert [(r["identity"]["algorithm"], r["identity"]["variant"], r["identity"]["oid"], r["identity"]["note"]) for r in records] == [
        ("DES", "DES", None, None)
    ]


def test_mbedtls_is_named_by_its_needed_entry() -> None:
    # libneeds-mbedcrypto.so is stripped and defines nothing of Mbed TLS;
    # llvm-readelf -d lists NEEDED libmbedcrypto.so.16, the SOVERSION Mbed
    # TLS 3.6 gives mbedcrypto in library/CMakeLists.txt.
    crypto = _crypto(_FIXTURES / "libneeds-mbedcrypto.so")
    mbedtls = next(library for library in crypto["libraries"] if library["name"] == "mbedtls")
    assert mbedtls["version"] is None
    assert {
        "kind": "dependency",
        "strength": "strong",
        "detail": "NEEDED entry 'libmbedcrypto.so.16' names the library",
        "source": "dynamic_entries",
    } in mbedtls["evidence"]


def test_corpus_libavutil_ciphers_and_libavcodec_negative() -> None:
    """FFmpeg 7.1.1 libavutil and libavcodec, gcc 14 -O2, x86-64, stripped.

    ``llvm-nm -D`` lists av_aes_init, av_aes_ctr_init, av_des_init,
    av_rc4_init, av_blowfish_init, av_camellia_init and av_md5_init in
    libavutil. libavcodec (--disable-everything plus four decoders)
    imports only av_crc and av_crc_get_table and carries no cryptography.
    """
    directory = _CORPUS / "out" / "stripped" / "gcc" / "linux-x86_64-gnu" / "ffmpeg" / "plain-O2"
    if not (directory / "libavutil.so").exists():
        pytest.skip("the crypto corpus is not present")
    variants = {record["identity"]["variant"] for record in _crypto(directory / "libavutil.so")["algorithms"]}
    assert variants == {"AES", "AES-CTR", "DES", "RC4", "Blowfish", "Camellia", "MD5"}
    assert _crypto(directory / "libavcodec.so") == {}


# Crate versions from the corpus workspace's Cargo.lock
# (out/host-src/rust-crypto): ring 0.17.14, aes 0.8.4, aws-lc-rs 1.20.0,
# rustls 0.23.49. polyval 0.6.2 is there too, but its symbols carry no
# version and no panic path of it is linked.
_RUST_LIBRARIES = {
    ("linux-x86_64-gnu", "ring_app"): {("ring", "0.17.14")},
    ("linux-x86_64-gnu", "aesgcm_app"): {("aes", "0.8.4")},
    ("linux-x86_64-gnu", "awslcrs_app"): {("aws-lc-rs", "1.20.0"), ("rustls", "0.23.49")},
    ("macos-arm64", "ring_app"): {("ring", "0.17.14")},
    ("macos-arm64", "aesgcm_app"): {("aes", "0.8.4"), ("polyval", None)},
    ("macos-arm64", "awslcrs_app"): {("aws-lc-rs", "1.20.0"), ("rustls", "0.23.49")},
}


@pytest.mark.parametrize("tree", ["stripped", "bin"])
@pytest.mark.parametrize("target,unit", sorted(_RUST_LIBRARIES))
def test_corpus_rust_crates_are_identified_with_versions(tree: str, target: str, unit: str) -> None:
    binary = _CORPUS / "out" / tree / "host-rust" / target / unit
    if not binary.exists():
        pytest.skip("the crypto corpus is not present")
    libraries = _crypto(binary)["libraries"]
    found = {(library["name"], library["version"]) for library in libraries}
    expected = set(_RUST_LIBRARIES[(target, unit)])
    if tree == "bin" and (target, unit) == ("macos-arm64", "awslcrs_app"):
        # The unstripped build keeps ring's ring_core_0_17_14_ symbols:
        # rustls is built with its ring feature beside aws_lc_rs.
        expected.add(("ring", "0.17.14"))
    assert found == expected
    for library in libraries:
        version = library["version"]
        assert library["purl"] == (f"pkg:cargo/{library['name']}@{version}" if version else f"pkg:cargo/{library['name']}")
        assert all(item["strength"] == "strong" for item in library["evidence"])


def test_rust_crates_from_panic_paths_fixture() -> None:
    # grep -boa lists ring-0.17.14/src/aead/aes_gcm.rs at offset 349 and
    # aws-lc-rs-1.20.0/src/ed25519.rs at 590; gimli is not a crypto crate.
    libraries = _crypto(_FIXTURES / "rust-panic-paths")["libraries"]
    assert [(library["name"], library["version"], library["purl"]) for library in libraries] == [
        ("aws-lc-rs", "1.20.0", "pkg:cargo/aws-lc-rs@1.20.0"),
        ("ring", "0.17.14", "pkg:cargo/ring@0.17.14"),
    ]
    ring = libraries[1]
    assert ring["evidence"][0] == {
        "kind": "crate-path",
        "strength": "strong",
        "detail": "panic location path 'ring-0.17.14/src/aead/aes_gcm.rs' at file offset 349 names the crate and its version",
        "source": "strings",
    }


def test_rust_crate_provides_the_assets_its_paths_name() -> None:
    # ring-0.17.14/src/ec/suite_b/ecdsa/signing.rs names ECDSA, the EC asset
    # (id-ecPublicKey 1.2.840.10045.2.1, RFC 5480); aws-lc-rs-1.20.0/src/
    # ed25519.rs names Ed25519 (1.3.101.112, RFC 8410). The AES-GCM path
    # states no key size, so it makes no asset to link.
    path = _FIXTURES / "rust-panic-paths"
    crypto_cbom.register_crypto_block(str(path), _crypto(path))
    _components, provides = crypto_cbom.crypto_components_for_run()
    assert sorted((entry["ref"], entry["provides"]) for entry in provides) == [
        ("pkg:cargo/aws-lc-rs@1.20.0", ["crypto/algorithm/Ed25519@1.3.101.112"]),
        ("pkg:cargo/ring@0.17.14", ["crypto/algorithm/EC@1.2.840.10045.2.1"]),
    ]


# Relocatable objects: the file offset and section of each symbol, from
# llvm-readelf -S / llvm-readobj --sections / llvm-otool -l (section file
# offsets) plus llvm-nm (symbol values). EVP_sha256 has the value 0 in all
# three objects.
_OBJECT_PLACES = {
    "obj-crypto-elf.o": {
        "EVP_sha256": (0x40, ".text.EVP_sha256"),
        "EVP_aes_256_gcm": (0x50, ".text.EVP_aes_256_gcm"),
    },
    "obj-crypto-macho.o": {
        "EVP_sha256": (392, "__text"),
        "EVP_aes_256_gcm": (392 + 0x14, "__text"),
    },
    "obj-crypto-coff.obj": {
        "EVP_sha256": (0x154, ".text"),
        "EVP_aes_256_gcm": (0x160, ".text"),
    },
}


@pytest.mark.parametrize("name", sorted(_OBJECT_PLACES))
def test_relocatable_object_symbols_map_through_their_sections(name: str) -> None:
    crypto = _crypto(_FIXTURES / name)
    places = {
        record["name"]: (record["offset"], record["section"], record["vaddr"])
        for record in crypto["algorithms"]
    }
    assert places == {
        symbol: (offset, section, None) for symbol, (offset, section) in _OBJECT_PLACES[name].items()
    }


def test_static_archive_members_are_read_the_way_the_cli_reads_them(tmp_path: Path) -> None:
    # gen_file_list hands blint each member of a .a through extract_ar;
    # libobj-crypto.a holds the three objects above (llvm-ar t lists them).
    from blint.lib.utils import extract_ar

    members = extract_ar(str(_FIXTURES / "libobj-crypto.a"), str(tmp_path))
    assert sorted(Path(member).name for member in members) == sorted(_OBJECT_PLACES)
    for member in members:
        crypto = _crypto(Path(member))
        places = {record["name"]: (record["offset"], record["section"]) for record in crypto["algorithms"]}
        assert places == _OBJECT_PLACES[Path(member).name]


def test_section_names_of_an_object_name_no_library() -> None:
    # obj-section-name-boringssl.o carries "boringssl" only in the section
    # header name ".rodata.boringssl_self_test_ffdh.str1.1" (llvm-readelf -S)
    # and defines EVP_ffdh_name; AWS-LC's bcm.c.o has the same shape.
    crypto = _crypto(_FIXTURES / "obj-section-name-boringssl.o")
    assert [library["name"] for library in crypto.get("libraries", [])] == []


@pytest.mark.parametrize(
    "target",
    ["linux-x86_64-gnu", "linux-armv7-gnueabihf", "linux-mips32be-gnueabi", "linux-s390x-gnu"],
)
def test_corpus_static_mbedcrypto_version_member(tmp_path: Path, target: str) -> None:
    """Mbed TLS 3.6.5 libmbedcrypto.a, gcc 14 -O2, with its symbols.

    version.c.o defines mbedtls_version_get_number; the version comes from
    its code, read through the member's .text section (the build's
    include/mbedtls/build_info.h sets MBEDTLS_VERSION_NUMBER 0x03060500).
    """
    from blint.lib.utils import extract_ar

    archive = _CORPUS / "out" / "bin" / "gcc" / target / "mbedtls" / "static-O2" / "libmbedcrypto.a"
    if not archive.exists():
        pytest.skip("the crypto corpus is not present")
    members = {Path(member).name: member for member in extract_ar(str(archive), str(tmp_path))}
    crypto = _crypto(Path(members["version.c.o"]))
    assert [(library["name"], library["version"]) for library in crypto["libraries"]] == [("mbedtls", "3.6.5")]
    assert any(item["kind"] == "version-number" for item in crypto["libraries"][0]["evidence"])


def test_corpus_static_openssl_111_version_member(tmp_path: Path) -> None:
    """OpenSSL 1.1.1w libcrypto.a, gcc 14 -O2, x86-64, with its symbols.

    cversion.o defines only OpenSSL_version and OpenSSL_version_num
    (llvm-nm) and holds "OpenSSL 1.1.1w  11 Sep 2023" (strings -a).
    """
    from blint.lib.utils import extract_ar

    archive = _CORPUS / "out" / "bin" / "gcc" / "linux-x86_64-gnu" / "openssl-1.1.1" / "static-O2" / "libcrypto-static.a"
    if not archive.exists():
        pytest.skip("the crypto corpus is not present")
    members = {Path(member).name: member for member in extract_ar(str(archive), str(tmp_path))}
    crypto = _crypto(Path(members["cversion.o"]))
    assert [(library["name"], library["version"]) for library in crypto["libraries"]] == [("openssl", "1.1.1w")]
