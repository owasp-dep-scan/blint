"""Static archives on the way into blint: extraction, cleanup, names, links.

The archives in ``tests/data/crypto/c01b`` are built by ``make-fixtures.sh``
there: ``dup-members.a`` (two members named same.o, "first member\\n" and
"second member, longer\\n"; ``llvm-ar t`` lists same.o twice),
``libobj-crypto.a`` (three objects defining EVP_sha256 and
EVP_aes_256_gcm), and the miniature static Mbed TLS ``libmb-one.a``
(mbver.o, whose mbedtls_version_get_number is ``movl $0x3060500, %eax``
in ``llvm-objdump -d``, and mbaes.o, defining mbedtls_aes_setkey_enc)
with its halves ``libmb-ver.a`` and ``libmb-aes.a``.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from blint.lib import crypto_cbom
from blint.lib.binary import parse
from blint.lib.utils import (
    archive_member_origin,
    cleans_extracted_archives,
    cleanup_extracted_archives,
    display_path,
    extract_ar,
    gen_file_list,
)

_FIXTURES = Path(__file__).parent / "data" / "crypto" / "c01b"
_CORPUS = Path(
    os.environ.get("CRYPTO_CORPUS_DIR", Path.home() / "sandbox" / "blint-crypto-corpus")
)
# id-aes (CSOR 2.16.840.1.101.3.4.1), the bom-ref cdxgen gives bare AES.
_AES = "crypto/algorithm/AES@2.16.840.1.101.3.4.1"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("BLINT_TEMP_DIR", str(tmp_path / "temp"))
    (tmp_path / "temp").mkdir()
    crypto_cbom._RUN_CRYPTO.clear()
    yield
    crypto_cbom._RUN_CRYPTO.clear()
    cleanup_extracted_archives()


def _temp_dirs(tmp_path: Path) -> list[str]:
    return sorted(os.listdir(tmp_path / "temp"))


def test_members_with_one_name_both_survive(tmp_path: Path) -> None:
    members = extract_ar(str(_FIXTURES / "dup-members.a"))
    assert [Path(member).name for member in members] == ["same.o", "same.o"]
    assert len(set(members)) == 2
    assert [Path(member).read_bytes() for member in members] == [
        b"first member\n",
        b"second member, longer\n",
    ]
    archive = os.path.abspath(_FIXTURES / "dup-members.a")
    assert [display_path(member) for member in members] == [
        f"{archive}(same.o)",
        f"{archive}(same.o)#2",
    ]
    assert archive_member_origin(members[1]) == {
        "archive": archive,
        "member": "same.o",
        "count": 2,
    }


def test_a_path_outside_an_extraction_is_shown_as_it_is(tmp_path: Path) -> None:
    plain = str(_FIXTURES / "obj-crypto-elf.o")
    assert display_path(plain) == plain
    assert archive_member_origin(plain) is None


def test_extraction_directories_go_when_the_run_ends(tmp_path: Path) -> None:
    @cleans_extracted_archives
    def run(fail: bool) -> list[str]:
        members = gen_file_list([str(_FIXTURES / "libobj-crypto.a")])
        assert _temp_dirs(tmp_path), "the members exist while the run reads them"
        assert all(Path(member).exists() for member in members if not member.endswith(".a"))
        if fail:
            raise RuntimeError("unit failed")
        return members

    run(False)
    assert _temp_dirs(tmp_path) == []
    with pytest.raises(RuntimeError):
        run(True)
    assert _temp_dirs(tmp_path) == []


def test_a_directory_the_caller_gave_is_left_to_the_caller(tmp_path: Path) -> None:
    target = tmp_path / "mine"
    target.mkdir()
    extract_ar(str(_FIXTURES / "libobj-crypto.a"), str(target))
    cleanup_extracted_archives()
    assert sorted(os.listdir(target)) == [".blint-archive-members.json", "0", "1", "2"]


def _register(paths: list[str]) -> list[dict]:
    for member in paths:
        if member.endswith(".a"):
            continue
        crypto = parse(member).get("crypto")
        if crypto:
            crypto_cbom.register_crypto_block(member, crypto)
    _components, provides = crypto_cbom.crypto_components_for_run()
    return provides


def test_a_library_in_one_member_provides_the_assets_of_the_others() -> None:
    provides = _register(gen_file_list([str(_FIXTURES / "libmb-one.a")]))
    assert provides == [{"ref": "pkg:generic/mbedtls@3.6.5", "provides": [_AES]}]


def test_two_archives_never_share_their_libraries() -> None:
    provides = _register(
        gen_file_list([str(_FIXTURES / "libmb-ver.a"), str(_FIXTURES / "libmb-aes.a")])
    )
    assert provides == []


def test_occurrences_name_the_archive_member() -> None:
    members = gen_file_list([str(_FIXTURES / "libmb-one.a")])
    _register(members)
    components, _provides = crypto_cbom.crypto_components_for_run()
    aes = next(component for component in components if str(component.bom_ref.root) == _AES)
    archive = os.path.abspath(_FIXTURES / "libmb-one.a")
    assert {occurrence.location for occurrence in aes.evidence.occurrences} == {
        f"{archive}(mbaes.o)"
    }


def test_sbom_names_members_and_leaves_no_temp_directory(tmp_path: Path) -> None:
    from blint.api import sbom

    source = tmp_path / "src"
    source.mkdir()
    shutil.copy(_FIXTURES / "libmb-one.a", source / "libmb-one.a")
    result = sbom(str(source))
    text = json.dumps(result.bom)
    assert str(tmp_path / "temp") not in text
    assert "ar-temp-" not in text
    assert '"location": "libmb-one.a(mbaes.o)"' in text
    assert str(source) not in text
    assert {"ref": "pkg:generic/mbedtls@3.6.5", "provides": [_AES]} in result.bom["dependencies"]
    assert _temp_dirs(tmp_path) == []


def test_corpus_static_mbedtls_library_provides_its_members_assets(tmp_path: Path) -> None:
    """Mbed TLS 3.6.5 libmbedcrypto.a, gcc 14 -O2, x86-64, with its symbols.

    version.c.o names the library (mbedtls_version_get_number returns
    0x03060500); aes.c.o defines mbedtls_aes_setkey_enc and the other AES
    entry points (llvm-nm), so the library provides the AES asset.
    """
    archive = (
        _CORPUS
        / "out"
        / "bin"
        / "gcc"
        / "linux-x86_64-gnu"
        / "mbedtls"
        / "static-O2"
        / "libmbedcrypto.a"
    )
    if not archive.exists():
        pytest.skip("the crypto corpus is not present")
    provides = _register(gen_file_list([str(archive)]))
    mbedtls = next(entry for entry in provides if entry["ref"] == "pkg:generic/mbedtls@3.6.5")
    assert _AES in mbedtls["provides"]


def test_an_archive_contributes_only_its_members(tmp_path: Path) -> None:
    from blint.api import analyze_many

    archive = str(_FIXTURES / "libmb-one.a")
    units = gen_file_list([archive])
    assert sorted(Path(unit).name for unit in units) == ["mbaes.o", "mbver.o"]
    batch = analyze_many(archive)
    absolute = os.path.abspath(archive)
    assert sorted(result.metadata["file_path"] for result in batch.results) == [
        f"{absolute}(mbaes.o)",
        f"{absolute}(mbver.o)",
    ]
    assert batch.coverage["units"] == {"attempted": 2, "succeeded": 2, "failed": 0, "skipped": 0}
    assert batch.coverage["failures"] == [] and batch.coverage["skipped"] == []
    assert batch.unmatched == []


def _bad_archives(tmp_path: Path) -> dict[str, str]:
    source = tmp_path / "bad"
    source.mkdir()
    (source / "notar.a").write_bytes(b"plain text, not an archive\n")
    # libmb-one.a without its last 10 bytes: mbaes.o, the last member, is
    # cut short (llvm-ar t still lists it; its header says 960 bytes).
    (source / "cut.a").write_bytes((_FIXTURES / "libmb-one.a").read_bytes()[:-10])
    # The ar signature alone: a well-formed archive with no member.
    (source / "empty.a").write_bytes(b"!<arch>\n")
    return {
        str(source / "notar.a"): "not an ar archive (no !<arch> signature)",
        str(
            source / "cut.a"
        ): "corrupt ar archive after 1 member(s): member mbaes.o is truncated (950 of 960 bytes)",
        str(source / "empty.a"): "ar archive holds no member files",
    }


def test_an_archive_that_does_not_extract_is_reported_once(tmp_path: Path) -> None:
    from blint.api import analyze_many

    expected = _bad_archives(tmp_path)
    batch = analyze_many(sorted(expected))
    # Only cut.a's intact first member, mbver.o, is a unit.
    assert [Path(result.metadata["file_path"]).name for result in batch.results] == [
        "cut.a(mbver.o)"
    ]
    skipped = batch.coverage["skipped"]
    assert {record["file_path"]: record["reason"] for record in skipped} == expected
    assert batch.coverage["units"] == {"attempted": 4, "succeeded": 1, "failed": 0, "skipped": 3}


def test_an_input_of_only_bad_archives_is_still_reported(tmp_path: Path) -> None:
    from blint.api import analyze_many

    expected = _bad_archives(tmp_path)
    expected.pop(next(path for path in expected if path.endswith("cut.a")))
    batch = analyze_many(sorted(expected))
    assert batch.results == []
    assert {
        record["file_path"]: record["reason"] for record in batch.coverage["skipped"]
    } == expected
    assert batch.coverage["units"]["attempted"] == 2


def test_the_cli_runner_reports_a_bad_archive_beside_good_units(tmp_path: Path) -> None:
    from blint.api import analyze_many

    expected = _bad_archives(tmp_path)
    batch = analyze_many([*sorted(expected), str(_FIXTURES / "libmb-one.a")])
    # cut.a still gives its intact member, mbver.o.
    assert len(batch.results) == 3
    assert batch.coverage["units"] == {"attempted": 6, "succeeded": 3, "failed": 0, "skipped": 3}
    assert sorted(record["file_path"] for record in batch.coverage["skipped"]) == sorted(expected)


def test_sbom_of_one_archive_keeps_the_archive_as_parent(tmp_path: Path) -> None:
    from blint.api import sbom

    result = sbom(str(_FIXTURES / "libmb-one.a"))
    parent = result.bom["metadata"]["component"]
    assert parent["name"] == "libmb-one.a"
    assert sorted(component["name"] for component in parent["components"]) == [
        "mbaes.o",
        "mbver.o",
    ]
    assert result.coverage["skipped"]["archives"] == []
