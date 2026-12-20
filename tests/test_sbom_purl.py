"""Tests for purl construction from binary metadata.

Binary metadata is not all strings. LIEF reports an ELF symbol version auxiliary
``hash`` as an int, and PackageURL normalizes versions and qualifier values by
calling ``strip()`` on them, so unconverted values raise AttributeError. The
f-string purl construction these call sites used previously tolerated any type.
"""

import os

from packageurl import PackageURL

import blint.lib.sbom as sbom_module
from blint.lib.sbom import (
    create_library_component,
    default_parent,
    homebrew_install_identity,
    purl_field,
)


def test_purl_field_coerces_numbers_and_drops_empty_values():
    assert purl_field(3735928559) == "3735928559"
    assert purl_field("1.0.0") == "1.0.0"
    assert purl_field("  1.0.0  ") == "1.0.0"
    assert purl_field(None) is None
    assert purl_field("") is None
    assert purl_field("   ") is None
    # Booleans are never meaningful purl values.
    assert purl_field(True) is None


# F2a.4: the ELF symbol-version nodes are no longer emitted as components
# (an interface floor is a requirement on the execution environment, not an
# artifact identity); the raw node names ride the parent component as the
# internal:symbols_version property, so the purl-coercion concerns those
# tests covered apply to create_library_component and stay covered there.


def test_create_library_component_accepts_numeric_versions():
    """Regression: numeric dylib versions crashed purl construction."""
    component = create_library_component(
        {"name": "/usr/lib/libSystem.B.dylib", "version": 1356, "compatibility_version": 1},
        "/bin/ls",
    )
    assert "compatibility_version=1" in component.purl
    assert PackageURL.from_string(component.purl).version == "1356"


def test_create_library_component_tolerates_missing_versions():
    component = create_library_component({"name": "/usr/lib/libutil.dylib"}, "/bin/ls")
    assert component.purl.startswith("pkg:file/libutil.dylib")
    assert PackageURL.from_string(component.purl).version is None


def _properties(component) -> dict:
    return {p.name: p.value for p in component.properties}


def test_homebrew_opt_install_name_names_the_formula_without_a_version():
    """Homebrew node links /opt/homebrew/opt/brotli/lib/libbrotlidec.1.dylib.

    The opt link names the formula but not what is installed, and the
    dylib's current_version is only what the binary was linked against, so
    the version stays out of the purl and rides a property.
    """
    component = create_library_component(
        {
            "name": "/opt/homebrew/opt/brotli/lib/libbrotlidec.1.dylib",
            "version": "1.2.0",
            "compatibility_version": "1.0.0",
        },
        # A copy outside the prefix: this host's opt link says nothing about it.
        "/srv/artifacts/node",
    )
    purl = PackageURL.from_string(component.purl)
    assert (purl.type, purl.name, purl.version) == ("generic", "brotli", None)
    assert purl.qualifiers == {"package_manager": "homebrew"}
    assert purl.subpath == "lib/libbrotlidec.1.dylib"
    assert component.name == "libbrotlidec.1.dylib"
    assert component.version is None
    properties = _properties(component)
    assert properties["internal:homebrew_formula"] == "brotli"
    assert properties["internal:linked_current_version"] == "1.2.0"
    assert properties["internal:compatibility_version"] == "1.0.0"


def test_homebrew_cellar_install_name_carries_the_keg_version():
    component = create_library_component(
        {"name": "/usr/local/Cellar/openssl@3/3.6.3/lib/libssl.3.dylib", "version": "3.0.0"},
        "/usr/local/bin/curl",
    )
    purl = PackageURL.from_string(component.purl)
    assert (purl.name, purl.version, purl.subpath) == ("openssl@3", "3.6.3", "lib/libssl.3.dylib")
    assert component.version.root == "3.6.3"
    assert _properties(component)["internal:linked_current_version"] == "3.0.0"


def test_homebrew_dylibs_of_one_formula_keep_distinct_refs():
    refs = {
        create_library_component({"name": f"/opt/homebrew/opt/brotli/lib/{lib}"}, "/x").bom_ref.root
        for lib in ("libbrotlidec.1.dylib", "libbrotlienc.1.dylib")
    }
    assert len(refs) == 2


def test_homebrew_install_identity_ignores_other_prefixes():
    assert homebrew_install_identity("/usr/lib/libSystem.B.dylib") is None
    assert homebrew_install_identity("/usr/local/lib/libfoo.dylib") is None
    assert homebrew_install_identity("@rpath/libbrotlidec.1.dylib") is None
    assert homebrew_install_identity("/opt/homebrew/opt/brotli") is None
    assert homebrew_install_identity("/opt/homebrew/Cellar/brotli/1.2.0/lib/x.dylib") == (
        "brotli",
        "1.2.0",
        "lib/x.dylib",
    )


def test_default_parent_still_finds_a_build_bom_identity_for_a_dll():
    """W3.5 stopped a `.dll` filename from producing a `pkg:nuget` purl,
    which is right — but the build-BOM overlay was keyed on that same purl.

    `populate_purl_lookup` stores unversioned `pkg:nuget/<name>` keys only,
    so once the computed purl became `pkg:generic/<name>` the lookup could
    never hit for any input, and a `--src-dir-boms` run silently stopped
    upgrading the parent component it used to upgrade. A BOM naming the
    package is evidence, unlike the filename, so the hit is still allowed
    to yield a NuGet purl.
    """
    overlay = {"pkg:nuget/Newtonsoft.Json": "pkg:nuget/Newtonsoft.Json@13.0.3"}
    component = default_parent(["/tmp/Newtonsoft.Json.dll"], overlay)
    assert component.purl == "pkg:nuget/Newtonsoft.Json@13.0.3"
    assert component.version.root == "13.0.3"

    # Without a BOM entry the filename proves nothing, which is the whole
    # point of the W3.5 correction: no `pkg:nuget` from a name alone.
    assert default_parent(["/tmp/python313.dll"]).purl == "pkg:generic/python313"


def test_nupkg_identity_purls_escape_reserved_characters(tmp_path):
    """A nuspec is untrusted XML inside an untrusted archive.

    The id and version go straight into the component purl and bom-ref, so
    they are built through PackageURL rather than an f-string — a space or
    a `?` in either would otherwise emit a purl that does not round-trip.
    """
    import zipfile

    from blint.lib.sbom import _scratch_sbom, process_nupkg_file

    nuspec = (
        b"<?xml version='1.0'?><package><metadata>"
        b"<id>Weird Id?</id><version>1.0 beta</version>"
        b"<dependencies><dependency id='Dep Name' version='[2.0 rc]' /></dependencies>"
        b"</metadata></package>"
    )
    target = tmp_path / "weird.nupkg"
    with zipfile.ZipFile(target, "w") as zf:
        zf.writestr("weird.nuspec", nuspec)

    scratch = _scratch_sbom()
    deps: dict = {}
    components = process_nupkg_file(deps, str(target), scratch)

    parent = scratch.metadata.component.components[0]
    assert parent.purl == "pkg:nuget/Weird%20Id%3F@1.0%20beta"
    assert parent.bom_ref.root == parent.purl
    assert components[0].purl == "pkg:nuget/Dep%20Name@2.0%20rc"
    assert components[0].bom_ref.root == components[0].purl


def test_original_filename_identity_upgrade():
    """W4.5: a PE whose VERSIONINFO states an OriginalFilename names the
    component from the resource, with the on-disk name carried as evidence
    when it differs (ground rule 32: the mismatch is visible)."""

    from blint.lib.sbom import (
        add_signer_evidence,
        upgrade_parent_to_original_filename,
    )

    metadata = {
        "file_path": "/scan/renamed-tool.exe",
        "name": "renamed-tool.exe",
        "version_info": {
            "strings": {
                "000004b0": {
                    "OriginalFilename": "actual-tool.exe",
                    "ProductName": "Actual Tool",
                }
            }
        },
        "code_signature": {
            "parse_status": "parsed",
            "signing_class": "commercial_ov",
            "signatures": [{"signer": {"cn": "Acme Corp"}}],
        },
    }
    parent = default_parent(["/scan/renamed-tool.exe"])
    upgrade_parent_to_original_filename(parent, metadata, None)
    add_signer_evidence(parent, metadata)
    assert parent.name == "actual-tool"
    names = {p.name: p.value for p in parent.properties}
    assert names["internal:filename_original"] == "actual-tool.exe"
    assert names["internal:filename_on_disk"] == "renamed-tool.exe"
    assert names["internal:version_source"] == "version_info"
    assert names["internal:signer_cn"] == "Acme Corp"
    assert names["internal:signing_class"] == "commercial_ov"
    # The purl stays generic: a resource name is not a package id.
    assert parent.purl == "pkg:generic/actual-tool"


def test_original_filename_overlay_reaches_both_names():
    """The W3.5 coupling lesson: the overlay lookup must be re-keyed under
    the resource stem, or renaming the component makes the build-BOM
    overlay unreachable."""

    from blint.lib.sbom import upgrade_parent_to_original_filename

    metadata = {
        "file_path": "/scan/vendor.dll",
        "name": "vendor.dll",
        "version_info": {"strings": {"0": {"OriginalFilename": "real.dll"}}},
    }
    overlay = {
        "pkg:nuget/real": "pkg:nuget/real@2.5.0",
        "pkg:generic/real": "pkg:generic/real@2.5.0",
    }
    parent = default_parent(["/scan/vendor.dll"], overlay)
    upgrade_parent_to_original_filename(parent, metadata, overlay)
    assert parent.purl == "pkg:nuget/real@2.5.0"
    assert parent.name == "real"
    assert parent.version.root == "2.5.0"


def _native_metadata(on_disk: str, original: str) -> dict:
    return {
        "file_path": f"/scan/{on_disk}",
        "name": on_disk,
        "version_info": {"strings": {"0": {"OriginalFilename": original}}},
    }


def _native_parent(on_disk: str, original: str, overlay: dict | None):
    from blint.lib.sbom import upgrade_parent_to_original_filename

    parent = default_parent([f"/scan/{on_disk}"], overlay)
    parent.properties = []
    upgrade_parent_to_original_filename(parent, _native_metadata(on_disk, original), overlay)
    return parent, {p.name: p.value for p in parent.properties}


def test_original_filename_overlay_under_resource_stem_is_package_version():
    overlay = {"pkg:nuget/Foo": "pkg:nuget/Foo@2.3.4"}
    parent, props = _native_parent("vendor.dll", "Foo.dll", overlay)
    assert parent.purl == "pkg:nuget/Foo@2.3.4"
    assert parent.version.root == "2.3.4"
    assert props["internal:version_source"] == "package_version"


def test_original_filename_overlay_taken_under_on_disk_name_is_package_version():
    """default_parent took the overlay purl under the on-disk name, and the
    resource names the same file (no rename), so no second lookup happens."""
    overlay = {"pkg:nuget/Foo": "pkg:nuget/Foo@2.3.4"}
    parent, props = _native_parent("Foo.dll", "Foo.dll", overlay)
    assert parent.purl == "pkg:nuget/Foo@2.3.4"
    assert props["internal:version_source"] == "package_version"


def test_original_filename_rename_keeps_the_on_disk_overlay_identity():
    """Only the on-disk name has an overlay entry. The package identity the
    build BOM gave the file stays, and its version is the package's."""
    overlay = {"pkg:nuget/vendor": "pkg:nuget/vendor@4.1.0"}
    parent, props = _native_parent("vendor.dll", "Foo.dll", overlay)
    assert parent.name == "Foo"
    assert parent.purl == "pkg:nuget/vendor@4.1.0"
    assert parent.version.root == "4.1.0"
    assert props["internal:filename_on_disk"] == "vendor.dll"
    assert props["internal:version_source"] == "package_version"


def test_original_filename_without_overlay_hit_keeps_version_info():
    overlay = {"pkg:nuget/Unrelated": "pkg:nuget/Unrelated@1.0.0"}
    for table in (None, overlay):
        parent, props = _native_parent("vendor.dll", "Foo.dll", table)
        assert parent.purl == "pkg:generic/Foo"
        assert parent.version is None
        assert props["internal:version_source"] == "version_info"
    parent, props = _native_parent("Foo.dll", "Foo.dll", None)
    assert props["internal:version_source"] == "version_info"


def test_version_source_follows_the_overlay_on_every_identity_path():
    """Invariant over the parents the overlay scenarios produce: a version
    that came from the overlay says package_version, and the other sources
    appear only when the version came from them."""
    from blint.lib.sbom import upgrade_parent_to_assembly_identity

    overlay = {
        "pkg:nuget/Foo": "pkg:nuget/Foo@2.3.4",
        "pkg:nuget/Managed": "pkg:nuget/Managed@5.0.1",
    }
    cases = []
    for on_disk, original, table in (
        ("vendor.dll", "Foo.dll", overlay),
        ("Foo.dll", "Foo.dll", overlay),
        ("vendor.dll", "Foo.dll", None),
        ("vendor.dll", "Foo.dll", {}),
        ("Foo.dll", "Foo.dll", None),
    ):
        parent, props = _native_parent(on_disk, original, table)
        cases.append((parent, props, table))
    for name, table in (("Managed", overlay), ("Other", overlay), ("Managed", None)):
        parent = default_parent([f"/scan/{name}.dll"], table)
        parent.properties = []
        upgrade_parent_to_assembly_identity(
            parent, {"name": name, "version": "1.0.0.0"}, table
        )
        cases.append((parent, {p.name: p.value for p in parent.properties}, table))
    for parent, props, table in cases:
        source = props["internal:version_source"]
        overlay_purls = set((table or {}).values())
        if str(parent.purl) in overlay_purls:
            assert source == "package_version", parent.purl
            assert parent.version.root == str(parent.purl).split("@")[-1]
        else:
            assert source in {"version_info", "assembly_version"}, parent.purl
            if source == "version_info":
                assert parent.version is None
            else:
                assert parent.version.root == "1.0.0.0"


def test_original_filename_absent_keeps_filename():
    from blint.lib.sbom import upgrade_parent_to_original_filename

    metadata = {"file_path": "/scan/tool.exe", "name": "tool.exe"}
    parent = default_parent(["/scan/tool.exe"])
    upgrade_parent_to_original_filename(parent, metadata, None)
    assert parent.name == "tool.exe"
    assert not [p for p in (parent.properties or []) if p.name == "internal:filename_original"]


def _fake_homebrew(tmp_path, monkeypatch):
    prefix = tmp_path / "homebrew"
    keg = prefix / "Cellar" / "brotli" / "1.2.0" / "lib"
    keg.mkdir(parents=True)
    (keg / "libbrotlidec.1.2.0.dylib").write_bytes(b"dylib")
    os.symlink("libbrotlidec.1.2.0.dylib", keg / "libbrotlidec.1.dylib")
    (prefix / "opt").mkdir()
    os.symlink(prefix / "Cellar" / "brotli" / "1.2.0", prefix / "opt" / "brotli")
    node = prefix / "Cellar" / "node" / "26.11.1_1" / "bin"
    node.mkdir(parents=True)
    (node / "node").write_bytes(b"node")
    monkeypatch.setattr(sbom_module, "HOMEBREW_PREFIXES", (f"{prefix}/",))
    return prefix


def test_homebrew_opt_link_takes_the_keg_version_for_a_binary_installed_there(
    tmp_path, monkeypatch
):
    """A binary installed under the prefix loads the keg its opt link points to."""
    if os.name == "nt":
        return
    prefix = _fake_homebrew(tmp_path, monkeypatch)
    component = create_library_component(
        {"name": f"{prefix}/opt/brotli/lib/libbrotlidec.1.dylib", "version": "1.2.0"},
        str(prefix / "Cellar" / "node" / "26.11.1_1" / "bin" / "node"),
    )
    purl = PackageURL.from_string(component.purl)
    assert (purl.name, purl.version) == ("brotli", "1.2.0")
    assert component.version.root == "1.2.0"
    assert _properties(component)["internal:homebrew_keg_source"] == "host_opt_link"


def test_homebrew_opt_link_is_not_resolved_for_a_binary_from_elsewhere(
    tmp_path, monkeypatch
):
    if os.name == "nt":
        return
    prefix = _fake_homebrew(tmp_path, monkeypatch)
    component = create_library_component(
        {"name": f"{prefix}/opt/brotli/lib/libbrotlidec.1.dylib", "version": "1.2.0"},
        str(tmp_path / "copied" / "node"),
    )
    assert PackageURL.from_string(component.purl).version is None
    assert "internal:homebrew_keg_source" not in _properties(component)


def test_homebrew_keg_revision_is_kept_out_of_the_purl_version():
    """A keg rebuilt without an upstream change is 1.5.7_1; advisories name 1.5.7.

    The keg version is still recorded, as cdxgen's pkg:brew version and
    osquery's homebrew_packages report it.
    """
    component = create_library_component(
        {"name": "/opt/homebrew/Cellar/zstd/1.5.7_1/lib/libzstd.1.dylib", "version": "1.5.7"},
        "/opt/homebrew/bin/node",
    )
    purl = PackageURL.from_string(component.purl)
    assert (purl.name, purl.version) == ("zstd", "1.5.7")
    assert component.version.root == "1.5.7"
    assert _properties(component)["internal:homebrew_pkg_version"] == "1.5.7_1"
