"""Tests for the crypto library identification module.

The unit tests run on synthetic metadata dicts so every evidence rule
(strength, naming, version honesty, FIPS markers, determinism) is checked
against inputs small enough to read. The corpus-backed tests load JSON
fixtures under ``tests/data/crypto/inventory/``: each fixture carries a
trimmed slice of a real corpus binary's parsed metadata (strings, symbols,
dynamic entries) together with the identification the module must produce
for it, so the tests need no local corpus build.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blint.lib.crypto_algorithms import build_crypto_block
from blint.lib.crypto_inventory import (
    _library_records,
    identify_libraries,
    library_source_paths,
)

FIXTURES_DIR = Path(__file__).parent / "data" / "crypto" / "inventory"


def _sym(name: str) -> dict:
    """One symbol-table entry as the parser records it."""
    return {"name": name, "is_imported": False, "is_exported": True}


def test_openssl_version_string_with_symbols_is_strong():
    metadata = {
        "strings": [
            {"value": "OpenSSL 3.5.4 30 Sep 2025", "entropy": 0.5, "secret_type": ""},
        ],
        "symtab_symbols": [_sym("EVP_aes_256_gcm"), _sym("OSSL_PROVIDER_load")],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "openssl"
    assert record["version"] == "3.5.4"
    assert record["purl"] == "pkg:generic/openssl@3.5.4"
    assert record["fips"] is None
    kinds = {(item["kind"], item["strength"]) for item in record["evidence"]}
    assert ("version-string", "strong") in kinds
    assert ("symbol-prefix", "weak") in kinds


def test_version_string_without_symbols_is_weak_and_leaves_version_unset():
    # wolfSSL's bare "5.9.4" without the wolfSSL_lib_version symbol is weak;
    # the wc_ prefixes name the library but cannot set the version.
    metadata = {
        "strings": [{"value": "5.9.4", "entropy": 0.4, "secret_type": ""}],
        "dynamic_symbols": [_sym("wc_AesGcmEncrypt")],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "wolfssl"
    assert record["version"] is None
    assert "note" in record
    assert "5.9.4" in record["note"]


def test_bare_version_string_without_any_symbol_reports_nothing():
    metadata = {
        "strings": [{"value": "5.9.4", "entropy": 0.4, "secret_type": ""}],
    }
    assert identify_libraries(metadata) == []


def test_banner_symbol_alone_names_the_library():
    metadata = {
        "strings": [],
        "dynamic_symbols": [_sym("gnutls_check_version"), _sym("gnutls_init")],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "gnutls"
    assert record["version"] is None
    assert "note" not in record
    kinds = {(item["kind"], item["strength"]) for item in record["evidence"]}
    assert ("banner-symbol", "strong") in kinds


def test_wolfssl_banner_string_needs_its_symbol():
    # The bare version string is strong only when the function that returns
    # it is present as a symbol.
    weak = {
        "strings": [{"value": "5.9.4"}],
        "dynamic_symbols": [_sym("wolfSSL_new")],
    }
    results = identify_libraries(weak)
    assert results[0]["version"] is None

    strong = {
        "strings": [{"value": "5.9.4"}],
        "dynamic_symbols": [_sym("wolfSSL_lib_version"), _sym("wolfSSL_new")],
    }
    results = identify_libraries(strong)
    assert results[0]["version"] == "5.9.4"


def test_banner_string_names_its_library_alone():
    metadata = {
        "strings": [{"value": "LibreSSL 3.9.2"}],
        "symtab_symbols": [],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "libressl"
    assert record["version"] == "3.9.2"
    assert record["evidence"][0]["strength"] == "strong"


def test_symbol_prefixes_alone_name_no_library():
    metadata = {
        "strings": [],
        "dynamic_symbols": [_sym("sodium_init"), _sym("crypto_aead_aes256gcm_encrypt")],
    }
    assert identify_libraries(metadata) == []


def test_dependency_soname_names_the_library():
    metadata = {
        "strings": [],
        "dynamic_entries": [
            {"name": "libc.so.6", "tag": "NEEDED", "value": 12},
            {"name": "libcrypto.so.3", "tag": "NEEDED", "value": 48},
        ],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "openssl"
    assert record["version"] is None
    kinds = {(item["kind"], item["strength"]) for item in record["evidence"]}
    assert ("dependency", "strong") in kinds


def test_openssl_fips_provider_marker():
    metadata = {
        "strings": [{"value": "OpenSSL FIPS Provider 3.0.9"}],
        "dynamic_symbols": [_sym("OSSL_PROVIDER_load")],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "openssl"
    assert record["version"] == "3.0.9"
    assert record["fips"]["module"] == "OpenSSL FIPS Provider"
    assert record["fips"]["version"] == "3.0.9"
    assert record["fips"]["evidence"]
    # certificationLevel is a later deliverable and must stay unset.
    assert "certificationLevel" not in record["fips"]


def test_boringssl_fips_markers():
    # A FIPS build keeps the bcm section symbols and the exact self-test
    # symbol that names boringssl; AWS-LC kept only BORINGSSL_self_test
    # from the fork, so the _all variant is what tells them apart.
    metadata = {
        "strings": [{"value": "BoringCrypto"}],
        "dynamic_symbols": [
            _sym("BORINGSSL_bcm_text_start"),
            _sym("BORINGSSL_self_test_all"),
            _sym("EVP_EncryptUpdate"),
        ],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "boringssl"
    assert record["version"] is None
    assert record["fips"]["module"] == "BoringCrypto"
    assert record["fips"]["version"] is None


def test_boringssl_is_not_named_in_an_aws_lc_binary():
    # AWS-LC is a BoringSSL fork that kept BORINGSSL_self_test and carries
    # BoringCrypto strings of its own; neither may name boringssl.
    metadata = {
        "strings": [{"value": "AWS-LC 5.18.0"}, {"value": "BoringCrypto Key"}],
        "dynamic_symbols": [_sym("BORINGSSL_self_test"), _sym("EVP_EncryptUpdate")],
    }
    results = identify_libraries(metadata)
    assert [record["name"] for record in results] == ["aws-lc"]
    assert results[0]["version"] == "5.18.0"
    assert results[0]["fips"] is None


def test_weak_fips_string_does_not_fill_the_module():
    # The FIPS provider banner without any corroborating symbol is weak
    # evidence, and weak evidence alone reports no library at all, so no
    # FIPS module is recorded either.
    metadata = {
        "strings": [{"value": "OpenSSL FIPS Provider 3.0.9"}],
        "symtab_symbols": [],
    }
    assert identify_libraries(metadata) == []


def test_negative_control_names_nothing():
    metadata = {
        "strings": [
            {"value": "deflate 1.4 Copyright (C) 1995-2024 Jean-loup Gailly"},
            {"value": "incorrect header check"},
            {"value": "3.45.1"},
            {"value": "matrix GF(2^8) multiply"},
        ],
        "symtab_symbols": [_sym("inflateInit_"), _sym("sqlite3_open")],
        "dynamic_entries": [{"name": "libc.so.6", "tag": "NEEDED", "value": 12}],
    }
    assert identify_libraries(metadata) == []


def test_empty_metadata_names_nothing():
    assert identify_libraries({}) == []


def test_determinism_same_input_same_output():
    metadata = {
        "strings": [
            {"value": "OpenSSL 3.5.4 30 Sep 2025"},
            {"value": "5.9.4"},
            {"value": "Mbed TLS 3.6.5"},
        ],
        "symtab_symbols": [_sym("EVP_sha256"), _sym("mbedtls_gcm_init"), _sym("wc_AesEncrypt")],
        "dynamic_symbols": [_sym("SSL_new")],
        "dynamic_entries": [{"name": "libcrypto.so.3", "tag": "NEEDED", "value": 1}],
    }
    first = identify_libraries(metadata)
    second = identify_libraries(metadata)
    assert first == second
    # Results are sorted by name and every evidence list is sorted by its
    # (kind, detail) key.
    assert [record["name"] for record in first] == sorted(
        record["name"] for record in first
    )
    for record in first:
        keys = [(item["kind"], item["detail"]) for item in record["evidence"]]
        assert keys == sorted(keys)


def test_go_fips_module_and_toolchain_version():
    metadata = {
        "go_formulation": {"go_version": "go1.24.0"},
        "functions": [
            {"name": "crypto/internal/fips140/aes.(*Block).Encrypt"},
            {"name": "main.main"},
        ],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "go"
    assert record["version"] == "1.24.0"
    assert record["purl"] == "pkg:golang/stdlib@v1.24.0"
    assert record["fips"]["module"] == "Go Cryptographic Module"
    assert record["fips"]["version"] is None


def test_go_without_evidence_is_not_reported():
    metadata = {
        "go_formulation": {},
        "functions": [{"name": "main.main"}],
    }
    assert identify_libraries(metadata) == []


def test_pe_imports_and_dll_dependencies():
    # PE import names read dll::symbol, and the import table names the DLLs
    # the loader must map, including the Windows OpenSSL builds.
    metadata = {
        "strings": [{"value": "OpenSSL 3.0.2 15 Mar 2022"}],
        "imports": [
            {"name": "libcrypto-3-x64.dll::EVP_aes_256_gcm"},
            {"name": "libssl-3-x64.dll::SSL_new"},
            {"name": "kernel32.dll::CreateFileW"},
        ],
        "dynamic_entries": [{"name": "libcrypto-3-x64.dll", "tag": "NEEDED", "value": 9}],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "openssl"
    # The application imports OpenSSL and quotes the OPENSSL_VERSION_TEXT
    # it was compiled against; the DLL it loads may be another release, so
    # the version stays unset and the note says why.
    assert record["version"] is None
    assert "3.0.2" in record["note"]
    kinds = {(item["kind"], item["strength"]) for item in record["evidence"]}
    assert ("dependency", "strong") in kinds
    assert ("symbol-prefix", "weak") in kinds


def _load_fixture(name: str) -> dict:
    path = FIXTURES_DIR / name
    return json.loads(path.read_text(encoding="utf-8"))


def test_every_library_record_compiles_and_names_a_version_source():
    # A broken pattern or a missing purl in libraries.yml would silently
    # drop a library from every identification.
    records = _library_records()
    assert records
    for record in records:
        assert record["name"]
        assert "{version}" in record["purl"]
        has_version_rule = bool(record["version_rules"] or record["banner_rules"])
        is_versionless = record["name"] == "boringssl"
        assert has_version_rule or is_versionless, record["name"]


def test_evidence_vocabulary_is_stable():
    metadata = {
        "strings": [
            {"value": "OpenSSL 3.5.4 30 Sep 2025"},
            {"value": "OpenSSL FIPS Provider 3.0.9"},
        ],
        "symtab_symbols": [_sym("EVP_sha256"), _sym("OSSL_PROVIDER_load")],
        "dynamic_entries": [{"name": "libcrypto.so.3", "tag": "SONAME", "value": 1}],
    }
    results = identify_libraries(metadata)
    assert len(results) == 1
    record = results[0]
    assert record["name"] == "openssl"
    assert record["version"] == "3.5.4"
    assert record["fips"]["module"] == "OpenSSL FIPS Provider"
    kinds = {item["kind"] for item in record["evidence"]}
    strengths = {item["strength"] for item in record["evidence"]}
    sources = {item["source"] for item in record["evidence"]}
    assert kinds <= {"version-string", "banner-symbol", "symbol-prefix", "dependency", "marker"}
    assert strengths <= {"strong", "weak"}
    assert sources <= {"strings", "symbols", "dynamic_entries", "functions", "imports", "go_formulation"}


def test_corpus_fixtures_reproduce_the_identification():
    fixture_paths = sorted(FIXTURES_DIR.glob("*.json"))
    assert fixture_paths, "corpus fixtures are missing"
    for path in fixture_paths:
        fixture = json.loads(path.read_text(encoding="utf-8"))
        results = identify_libraries(fixture["metadata"])
        assert results == fixture["expected"], f"fixture mismatch: {path.name}"


# Three of the paths ``strings`` prints for the stripped Android arm64
# libflutter.so of Flutter 3.50.4, which keeps no BoringSSL symbol.
_BORINGSSL_PATHS = (
    b"../../../flutter/third_party/boringssl/src/crypto/asn1/a_int.cc",
    b"../../../flutter/third_party/boringssl/src/crypto/fipsmodule/rsa/rsa.cc.inc",
    b"../../../flutter/third_party/boringssl/src/ssl/ssl_lib.cc",
)


def _file(tmp_path: Path, content: bytes) -> str:
    path = tmp_path / "library.so"
    path.write_bytes(b"\x7fELF\x00" + content + b"\x00")
    return str(path)


def test_boringssl_source_paths_name_a_stripped_copy(tmp_path):
    path = _file(tmp_path, b"\x00".join(_BORINGSSL_PATHS))
    # Any parsed object will do: the readers that need its sections skip it.
    block = build_crypto_block(object(), {"file_path": path})
    [record] = block["libraries"]
    assert (record["name"], record["version"], record["fips"]) == ("boringssl", None, None)
    assert record["evidence"] == [
        {
            "kind": "source-path",
            "strength": "strong",
            "detail": "3 source file path(s) of the library, such as "
            "'boringssl/src/crypto/asn1/a_int.cc'",
            "source": "strings",
        }
    ]


def test_source_paths_of_other_checkouts_are_read(tmp_path):
    paths = [
        b"C:\\src\\third_party\\boringssl\\src\\ssl\\ssl_lib.cc",
        b"external/boringssl/src/crypto/err/err.c",
        b"third_party/boringssl-with-bazel/src/crypto/bio/bio.cc",
    ]
    found = library_source_paths(_file(tmp_path, b"\x00".join(paths)))
    assert found == {
        "boringssl": [
            "boringssl-with-bazel/src/crypto/bio/bio.cc",
            "boringssl/src/crypto/err/err.c",
            "boringssl\\src\\ssl\\ssl_lib.cc",
        ]
    }


@pytest.mark.parametrize(
    "content",
    [
        # One or two files are a mention.
        b"\x00".join(_BORINGSSL_PATHS[:2]),
        b"\x00".join([_BORINGSSL_PATHS[0]] * 5),
        # A file list, a sentence and links.
        b"\n".join(_BORINGSSL_PATHS),
        b"\x00".join(b"see " + path for path in _BORINGSSL_PATHS),
        b"\x00".join(path + b" failed" for path in _BORINGSSL_PATHS),
        b"\x00".join(
            b"https://example.org/boringssl/src/crypto/" + name
            for name in (b"err.cc", b"mem.cc", b"thread.cc")
        ),
        # Headers, and a program that names the library.
        b"\x00".join(
            b"../../third_party/boringssl/src/include/openssl/" + name
            for name in (b"span.h", b"bytestring.h", b"base.h")
        ),
        b"client/1.0 BoringSSL\x00BoringSSL\x00OpenSSL 1.1.1 (compatible; BoringSSL)",
        b"",
    ],
)
def test_mentions_of_boringssl_do_not_name_it(tmp_path, content):
    assert not build_crypto_block(object(), {"file_path": _file(tmp_path, content)})


def test_source_paths_of_an_unreadable_file_are_empty(tmp_path):
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    assert library_source_paths(str(empty)) == {}
    assert library_source_paths(str(tmp_path / "missing")) == {}
    assert library_source_paths(None) == {}
