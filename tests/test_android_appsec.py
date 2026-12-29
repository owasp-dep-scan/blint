"""App-level Android security facts, their rules and the TLS stack summary."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from blint.config import BlintOptions
from blint.lib import checks_android_app
from blint.lib.analysis import run_checks
from blint.lib.android import (
    build_manifest_properties,
    read_app_manifest,
    read_manifest_attributes,
)
from blint.lib.android_appsec import (
    ResourceTable,
    library_tls_stacks,
    parse_binary_xml,
    summarize_tls_stacks,
    tls_stacks_property,
)
from blint.lib.android_native import scan_android_native
from blint.lib.runners import AnalysisRunner
from tests.android_resource_fixtures import (
    CONFIG_ID,
    Ref,
    apk_with_config,
    binary_xml,
    bundle_of,
    manifest_xml,
    resource_table,
    write_apk,
)

ROOT = "network-security-config"
PIN_A = ("pin", {"digest": "SHA-256"}, ["7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y="])
PIN_B = ("pin", {"digest": "SHA-256"}, ["fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE="])


def certificates(*sources, **attributes):
    return ("trust-anchors", {}, [("certificates", {"src": s, **attributes}, []) for s in sources])


def domain(name, subdomains=False):
    return ("domain", {"includeSubdomains": True} if subdomains else {}, [name])


def findings(facts, exe_type="dexbinary"):
    metadata = {"name": "app.apk", "exe_type": exe_type, "android_app_security": facts}
    return {f["id"]: (f["severity"], f["title"]) for f in run_checks("app.apk", metadata)}


def app_security(path):
    return read_app_manifest(path)["appSecurity"]


def manifest_facts(tmp_path, application=None, **sdk):
    return app_security(write_apk(tmp_path / "app.apk", manifest_xml(application, **sdk)))


# --- manifest attributes and platform defaults --------------------------------


@pytest.mark.parametrize(
    ("target", "cleartext", "user_ca"),
    [(23, True, True), (24, True, False), (27, True, False), (28, False, False)],
)
def test_platform_defaults_follow_the_target_sdk(tmp_path, target, cleartext, user_ca):
    facts = manifest_facts(tmp_path, target=target, minimum=21)
    assert facts["debuggable"] == {"value": False, "source": "platform_default"}
    assert facts["network_security_config"] == {"status": "absent"}
    assert facts["cleartext"] == {
        "app_wide": cleartext, "source": "platform_default", "domains": []
    }
    assert facts["user_ca"] == {"app_wide": user_ca, "source": "platform_default", "domains": []}


def test_target_sdk_falls_back_to_min_sdk_then_one(tmp_path):
    assert manifest_facts(tmp_path, minimum=28)["target_sdk"] == 28
    assert manifest_facts(tmp_path)["target_sdk"] == 1


def test_preview_codename_leaves_the_defaults_unknown(tmp_path):
    facts = manifest_facts(tmp_path, target="Baklava", minimum=24)
    assert facts["target_sdk"] is None
    assert facts["cleartext"]["app_wide"] is None
    assert facts["user_ca"]["app_wide"] is None
    assert findings(facts) == {}


def test_declared_attributes_win_over_the_defaults(tmp_path):
    facts = manifest_facts(
        tmp_path, {"android:debuggable": True, "android:usesCleartextTraffic": True}, target=34
    )
    assert facts["debuggable"] == {"value": True, "source": "manifest"}
    assert facts["cleartext"] == {"app_wide": True, "source": "manifest", "domains": []}
    denied = manifest_facts(tmp_path, {"android:usesCleartextTraffic": False}, target=26)
    assert denied["cleartext"] == {"app_wide": False, "source": "manifest", "domains": []}
    assert findings(denied) == {}


def test_cleartext_flag_is_ignored_from_target_38(tmp_path):
    facts = manifest_facts(tmp_path, {"android:usesCleartextTraffic": True}, target=38)
    assert facts["uses_cleartext_traffic"] == {"value": True, "source": "manifest"}
    assert facts["cleartext"]["app_wide"] is False


def test_attribute_that_references_a_bool_resource(tmp_path):
    manifest = manifest_xml({"android:debuggable": Ref(0x7F040001)}, target=34)
    table = resource_table([(4, {"entries": [False, True]})])
    path = write_apk(tmp_path / "ref.apk", manifest, {"resources.arsc": table})
    assert app_security(path)["debuggable"] == {"value": True, "source": "manifest"}
    varying = resource_table(
        [(4, {"entries": [False, True]}), (4, {"sdk": 31, "entries": [False, False]})]
    )
    path = write_apk(tmp_path / "vary.apk", manifest, {"resources.arsc": varying})
    assert app_security(path)["debuggable"] == {
        "value": None, "source": "unreadable", "reason": "ambiguous_value"
    }
    path = write_apk(tmp_path / "missing.apk", manifest)
    assert app_security(path)["debuggable"] == {
        "value": None, "source": "unreadable", "reason": "resource_table:file_missing"
    }


def test_removed_attribute_names_are_not_read_as_absent(tmp_path):
    facts = manifest_facts(tmp_path, {"android:": True}, target=34)
    assert facts["debuggable"]["value"] is None
    assert facts["network_security_config"] == {
        "status": "unreadable", "reason": "unnamed_manifest_attributes"
    }
    assert findings(facts) == {}


# --- the network security configuration ----------------------------------------


def test_nested_domain_configs_inherit(tmp_path):
    config = (ROOT, {}, [
        ("base-config", {"cleartextTrafficPermitted": False}, [certificates("system")]),
        ("domain-config", {"cleartextTrafficPermitted": True}, [
            domain("Example.com", True),
            certificates(Ref(0x7F030000), "user"),
            ("pin-set", {"expiration": "2031-01-01"}, [PIN_A, PIN_B]),
            ("domain-config", {"cleartextTrafficPermitted": False}, [domain("secure.example.com")]),
        ]),
    ])
    facts = app_security(apk_with_config(tmp_path / "app.apk", config))
    parsed = facts["network_security_config"]
    assert parsed["status"] == "read"
    assert parsed["file"] == "res/a1.xml"
    outer, inner = parsed["domain_configs"]
    anchors = [
        {"source": "resource", "override_pins": False, "file": "res/ca.pem"},
        {"source": "user", "override_pins": False},
    ]
    assert outer["domains"] == [{"name": "example.com", "include_subdomains": True}]
    assert outer["trust_anchors"] == anchors
    assert (inner["parent"], inner["cleartext_permitted"]) == (0, False)
    assert (inner["trust_anchors"], inner["trust_anchors_declared"]) == (anchors, False)
    assert inner["pin_set"]["expiration"] == "2031-01-01"
    assert inner["pin_set_declared"] is False
    assert facts["cleartext"] == {
        "app_wide": False, "source": "network_security_config", "domains": ["*.example.com"]
    }
    assert facts["user_ca"] == {
        "app_wide": False,
        "source": "network_security_config",
        "domains": ["*.example.com", "secure.example.com"],
    }


def test_config_overrides_the_manifest_flag(tmp_path):
    """An empty configuration still makes the platform ignore the attribute."""
    path = apk_with_config(
        tmp_path / "app.apk", (ROOT, {}, []), application={"android:usesCleartextTraffic": True}
    )
    facts = app_security(path)
    assert facts["uses_cleartext_traffic"]["value"] is True
    assert facts["cleartext"] == {"app_wide": False, "source": "platform_default", "domains": []}
    assert findings(facts) == {}


def test_debug_overrides_alone_change_nothing_and_override_pins(tmp_path):
    config = (ROOT, {}, [("debug-overrides", {}, [certificates("user")])])
    facts = app_security(apk_with_config(tmp_path / "app.apk", config))
    assert facts["network_security_config"]["debug_overrides"] == {
        "trust_anchors": [{"source": "user", "override_pins": True}]
    }
    assert facts["user_ca"]["app_wide"] is False
    assert findings(facts) == {}


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"", "truncated_xml"),
        (b"<network-security-config/>", "not_binary_xml"),
        (binary_xml((ROOT, {}, []))[:-6], "truncated_xml"),
        (binary_xml(("paths", {}, [])), "unexpected_root_element"),
    ],
)
def test_malformed_config_is_recorded_not_absent(tmp_path, data, reason):
    facts = app_security(apk_with_config(tmp_path / "app.apk", data))
    config = facts["network_security_config"]
    assert (config["status"], config["reason"]) == ("unreadable", reason)
    assert facts["cleartext"] == {"app_wide": None, "source": "unreadable", "domains": []}
    assert facts["user_ca"]["app_wide"] is None
    assert findings(facts) == {}


def test_config_reference_without_an_entry_or_file(tmp_path):
    manifest = manifest_xml({"android:networkSecurityConfig": Ref(CONFIG_ID + 9)}, target=34)
    table = resource_table([(2, {"entries": ["res/gone.xml"]})])
    path = write_apk(tmp_path / "a.apk", manifest, {"resources.arsc": table})
    assert app_security(path)["network_security_config"]["reason"] == "resource_not_found"
    manifest = manifest_xml({"android:networkSecurityConfig": Ref(CONFIG_ID)}, target=34)
    path = write_apk(tmp_path / "b.apk", manifest, {"resources.arsc": table})
    assert app_security(path)["network_security_config"]["reason"] == "file_missing"


def test_oversized_and_deep_configs_are_refused(tmp_path, monkeypatch):
    tree = (ROOT, {}, [])
    for _ in range(70):
        tree = (ROOT, {}, [tree])
    facts = app_security(apk_with_config(tmp_path / "deep.apk", tree))
    assert facts["network_security_config"]["reason"] == "xml_exceeds_limits"
    monkeypatch.setattr("blint.lib.android_appsec.MAX_CONFIG_BYTES", 16)
    facts = app_security(apk_with_config(tmp_path / "big.apk", (ROOT, {}, [])))
    assert facts["network_security_config"]["reason"] == "file_exceeds_size_limit"


def test_corrupted_bytes_never_raise():
    xml = binary_xml((ROOT, {}, [("domain-config", {"x": True}, [domain("a.example")])]))
    table = resource_table([(2, {"entries": ["res/a1.xml"]})])
    for position in range(len(xml)):
        for value in (0x00, 0x7F, 0xFF):
            damaged = xml[:position] + bytes([value]) + xml[position + 1 :]
            try:
                parse_binary_xml(damaged)
            except ValueError:
                pass
    for position in range(len(table)):
        damaged = table[:position] + b"\xff" + table[position + 1 :]
        try:
            ResourceTable(damaged).values(CONFIG_ID)
        except ValueError:
            pass


# --- resources.arsc -------------------------------------------------------------


@pytest.mark.parametrize("style", ["plain", "sparse", "offset16", "compact"])
def test_resource_table_encodings(style):
    table = ResourceTable(resource_table([(2, {"entries": [None, "res/x.xml"]})], style))
    assert table.values(CONFIG_ID + 1) == ["res/x.xml"]
    assert table.values(CONFIG_ID) == []
    assert table.values(0x01020001) == []


def test_resource_table_prefers_what_a_current_device_picks():
    table = ResourceTable(resource_table([
        (2, {"entries": ["res/old.xml"]}),
        (2, {"entries": ["res/fr.xml"], "locale": b"fr", "sdk": 33}),
        (2, {"entries": ["res/v28.xml"], "sdk": 28}),
    ]))
    assert table.values(CONFIG_ID) == ["res/v28.xml", "res/old.xml", "res/fr.xml"]


def test_resource_table_follows_references_and_refuses_loops():
    table = ResourceTable(resource_table([(2, {"entries": [Ref(CONFIG_ID + 1), "res/x.xml"]})]))
    assert table.values(CONFIG_ID) == ["res/x.xml"]
    loop = ResourceTable(resource_table([(2, {"entries": [Ref(CONFIG_ID)]})]))
    with pytest.raises(ValueError, match="resource_reference_loop"):
        loop.values(CONFIG_ID)


def test_resource_table_bounds_references_that_fan_out():
    # Seven resources, each with twelve variants that all refer to the next:
    # no loop and no depth limit is hit, but following every one is 12**6 reads.
    entries = [Ref(CONFIG_ID + step) for step in range(1, 7)] + ["res/x.xml"]
    table = ResourceTable(resource_table([(2, {"entries": entries})] * 12))
    with pytest.raises(ValueError, match="resource_reference_loop"):
        table.values(CONFIG_ID)


def test_binary_xml_decodes_long_utf8_strings():
    text = "\u00e9" * 200
    assert parse_binary_xml(binary_xml(("a", {}, [text]), utf8=True)).text == text


# --- rules ------------------------------------------------------------------------


def test_debuggable_rule(tmp_path):
    facts = manifest_facts(tmp_path, {"android:debuggable": True}, target=34)
    assert findings(facts) == {
        "CHECK_ANDROID_DEBUGGABLE": (
            "high",
            "Android app is debuggable (the manifest sets android:debuggable to true)",
        )
    }
    assert "CHECK_ANDROID_DEBUGGABLE" in findings(facts, "androidapp")


def test_cleartext_rule_grades(tmp_path):
    rule = "CHECK_ANDROID_CLEARTEXT_TRAFFIC"
    by_default = findings(manifest_facts(tmp_path, target=27))[rule]
    assert by_default[0] == "low"
    assert "platform default for targetSdk 27" in by_default[1]
    by_flag = findings(manifest_facts(tmp_path, {"android:usesCleartextTraffic": True}, target=34))
    assert by_flag[rule][0] == "medium"

    def config_finding(config):
        facts = app_security(apk_with_config(tmp_path / "c.apk", (ROOT, {}, [config])))
        return findings(facts).get(rule)

    permitted = {"cleartextTrafficPermitted": True}
    assert config_finding(("base-config", permitted, []))[0] == "medium"
    severity, title = config_finding(
        ("domain-config", permitted, [domain("a.example"), domain("localhost"), domain("127.0.0.1")])
    )
    assert severity == "low"
    assert title.endswith("(permitted only for a.example)")
    assert config_finding(("domain-config", permitted, [domain("localhost")])) is None


def test_user_ca_rule_grades(tmp_path):
    rule = "CHECK_ANDROID_USER_CA_TRUSTED"
    assert findings(manifest_facts(tmp_path, target=23))[rule][0] == "low"
    for config, severity in (
        (("base-config", {}, [certificates("system", "user")]), "medium"),
        (("domain-config", {}, [domain("a.example"), certificates("user")]), "low"),
    ):
        facts = app_security(apk_with_config(tmp_path / "c.apk", (ROOT, {}, [config])))
        assert findings(facts)[rule][0] == severity


def test_pin_set_rule(tmp_path, monkeypatch):
    monkeypatch.setattr(checks_android_app, "_today", lambda: date(2026, 6, 1))
    rule = "CHECK_ANDROID_PIN_SET"

    def pin_finding(attributes, *pins):
        config = (ROOT, {}, [
            ("domain-config", {}, [
                domain("a.example"),
                ("pin-set", attributes, list(pins)),
                ("domain-config", {}, [domain("b.a.example")]),
            ])
        ])
        facts = app_security(apk_with_config(tmp_path / "p.apk", config))
        return findings(facts).get(rule)

    assert pin_finding({}, PIN_A, PIN_B) is None
    assert pin_finding({"expiration": "2026-06-02"}, PIN_A, PIN_B) is None
    assert pin_finding({"expiration": "someday"}, PIN_A, PIN_B) is None
    severity, title = pin_finding({"expiration": "2026-06-01"}, PIN_A, PIN_B)
    assert severity == "low"
    assert title.endswith(
        "(the pin-set for a.example expired on 2026-06-01, so pinning is no longer enforced)"
    )
    # A repeated pin is not a backup.
    assert pin_finding({}, PIN_A, PIN_A)[1].endswith(
        "(the pin-set for a.example has one pin and no backup)"
    )


def test_native_units_and_other_rules_stay_out(tmp_path):
    facts = manifest_facts(tmp_path, {"android:debuggable": True}, target=34)
    member = {"name": "libx.so", "exe_type": "genericbinary", "container": {"min_sdk": 24}}
    assert not [f for f in run_checks("libx.so", member) if "DEBUGGABLE" in f["id"]]
    # Only rules that name dexbinary run on the app unit.
    assert set(findings(facts)) == {"CHECK_ANDROID_DEBUGGABLE"}
    assert findings(None) == {}


# --- bundles, SBOM properties and the default flow --------------------------------


def test_bundle_reads_its_base_apk(tmp_path):
    base = apk_with_config(
        tmp_path / "base.apk", (ROOT, {}, [("base-config", {"cleartextTrafficPermitted": True}, [])])
    )
    split = write_apk(tmp_path / "split.apk", manifest_xml(split="config.fr"))
    with open(base, "rb") as b, open(split, "rb") as s:
        base_bytes, split_bytes = b.read(), s.read()
    bundle = bundle_of(
        tmp_path / "app.xapk", {"com.example.app.apk": base_bytes, "config.fr.apk": split_bytes}
    )
    assert app_security(bundle)["cleartext"]["app_wide"] is True
    only_split = bundle_of(tmp_path / "split.apks", {"config.fr.apk": split_bytes})
    assert app_security(only_split) == {
        "status": "unreadable", "reason": "base_apk_not_found"
    }


def test_unreadable_manifest_is_recorded(tmp_path):
    path = write_apk(tmp_path / "bad.apk", b"not a manifest")
    assert app_security(path) == {"status": "unreadable", "reason": "manifest_unreadable"}
    assert app_security(str(tmp_path / "x.aab"))["reason"] == "protobuf_manifest"


def test_manifest_properties(tmp_path):
    config = (ROOT, {}, [
        ("domain-config", {"cleartextTrafficPermitted": True}, [
            domain("a.example"), domain("b.example", True), ("pin-set", {}, [PIN_A, PIN_B]),
        ]),
    ])
    path = apk_with_config(tmp_path / "app.apk", config)
    properties = {p.name: p.value for p in build_manifest_properties(read_manifest_attributes(path))}
    assert properties["internal:debuggable"] == "false"
    assert properties["internal:networkSecurityConfig"] == "res/a1.xml"
    assert properties["internal:cleartextTrafficPermitted"] == "false"
    assert properties["internal:cleartextTrafficSource"] == "platform_default"
    assert properties["internal:cleartextTrafficDomains"] == "a.example\n*.b.example"
    assert properties["internal:userCaTrusted"] == "false"
    assert properties["internal:certificatePins"] == "a.example,*.b.example|2|"
    assert "internal:userCaDomains" not in properties
    path = apk_with_config(tmp_path / "bad.apk", b"junk")
    properties = {p.name: p.value for p in build_manifest_properties(read_manifest_attributes(path))}
    assert properties["internal:networkSecurityConfig"] == "unreadable:truncated_xml"
    assert properties["internal:cleartextTrafficPermitted"] == "unknown"


def test_default_flow_reports_once_per_app(tmp_path):
    library = (
        Path(__file__).parent / "data" / "android" / "libhello.so"
    ).read_bytes()
    path = write_apk(
        tmp_path / "app.apk",
        manifest_xml({"android:debuggable": True}, target=34, minimum=24),
        {f"lib/{abi}/lib{n}.so": library for abi in ("arm64-v8a",) for n in ("one", "two")},
    )
    reports = tmp_path / "reports"
    reports.mkdir()
    options = BlintOptions(reports_dir=str(reports), no_reviews=True, src_dir_image=[path])
    found, *_rest = AnalysisRunner().start(options, [path])
    assert [f["filename"] for f in found if f["id"] == "CHECK_ANDROID_DEBUGGABLE"] == [path]
    metadata = json.loads((reports / "app.apk-metadata.json").read_text(encoding="utf-8"))
    assert metadata["android_app_security"]["debuggable"]["value"] is True
    assert metadata["android_tls_stacks"] == {
        "libraries_assessed": 2, "distinct": [], "stacks": []
    }


def test_bundle_libraries_get_the_sdk_levels_of_the_base_apk(tmp_path):
    library = (Path(__file__).parent / "data" / "android" / "libhello_textrels.so").read_bytes()
    application = {"android:extractNativeLibs": False}
    base = write_apk(tmp_path / "b.apk", manifest_xml(application, target=34, minimum=24))
    # The library sits in a split whose own manifest has no SDK levels.
    split = write_apk(
        tmp_path / "s.apk",
        manifest_xml(split="config.arm64_v8a"),
        {"lib/arm64-v8a/libhello.so": library},
    )
    path = bundle_of(
        tmp_path / "app.apks",
        {
            "base.apk": Path(base).read_bytes(),
            "split_config.arm64_v8a.apk": Path(split).read_bytes(),
        },
    )
    model = scan_android_native(path)
    assert model["manifest"] == {"min_sdk": 24, "target_sdk": 34}
    assert model["extract_native_libs"] == {"value": False, "source": "manifest"}
    reports = tmp_path / "reports"
    reports.mkdir()
    options = BlintOptions(reports_dir=str(reports), no_reviews=True, src_dir_image=[path])
    found, *_rest = AnalysisRunner().start(options, [path])
    titles = {f["id"]: f["title"] for f in found}
    assert "the loader refuses this app (targets API 34 >= 23)" in titles["CHECK_ANDROID_TEXTREL"]
    # A compressed library cannot be loaded from the split.
    assert "CHECK_ANDROID_EXTRACT_NATIVE_LIBS" in titles


def test_bundle_without_a_base_apk_leaves_the_sdk_levels_unknown(tmp_path):
    split = write_apk(tmp_path / "s.apk", manifest_xml(split="config.fr", target=34, minimum=24))
    path = bundle_of(tmp_path / "app.apks", {"config.fr.apk": Path(split).read_bytes()})
    model = scan_android_native(path)
    assert model["manifest"] == {"min_sdk": None, "target_sdk": None}
    assert model["extract_native_libs"] == {"value": None, "source": "unset"}


# --- native TLS stacks ----------------------------------------------------------------


def test_tls_stacks_from_frameworks_and_crypto():
    flutter = {"frameworks": [{
        "framework": "flutter-engine", "evidence": [],
        "nested": [{"framework": "boringssl", "evidence": [
            {"what": "source path", "where": "strings", "value": "third_party/boringssl/"}]}],
    }]}
    hint = {"frameworks": [{"framework": "boringssl", "hint_only": True, "evidence": []}]}
    crypto = {"crypto": {"libraries": [
        {"name": "openssl", "version": "3.5.4", "evidence": [
            {"kind": "version-string", "strength": "strong", "detail": "OpenSSL 3.5.4"}]},
        {"name": "libsodium", "version": "1.0.20", "evidence": []},
    ]}}
    units = [
        {"library": "libflutter.so", "abi": abi, "stacks": library_tls_stacks(flutter)}
        for abi in ("x86_64", "arm64-v8a")
    ]
    units.append({"library": "libhint.so", "abi": "x86_64", "stacks": library_tls_stacks(hint)})
    units.append({"library": "libdb.so", "abi": "x86_64", "stacks": library_tls_stacks(crypto)})
    units.append({"library": "libplain.so", "abi": "x86_64", "stacks": library_tls_stacks({})})
    summary = summarize_tls_stacks(units)
    assert summary["libraries_assessed"] == 5
    assert summary["distinct"] == ["boringssl", "openssl"]
    assert [(s["stack"], s["library"], s["abis"], s["grade"]) for s in summary["stacks"]] == [
        ("boringssl", "libflutter.so", ["arm64-v8a", "x86_64"], "identified"),
        ("boringssl", "libhint.so", ["x86_64"], "hint"),
        ("openssl", "libdb.so", ["x86_64"], "identified"),
    ]
    assert tls_stacks_property(summary).splitlines()[2] == (
        "openssl|3.5.4|libdb.so|x86_64|identified|version-string: OpenSSL 3.5.4"
    )


def test_a_library_that_only_links_a_stack_does_not_ship_it():
    metadata = {
        "dynamic_entries": [{"tag": "NEEDED", "name": "libssl.so.3"}],
        "crypto": {"libraries": [{"name": "openssl", "version": None, "evidence": [
            {"kind": "dependency", "strength": "strong",
             "detail": "NEEDED entry 'libssl.so.3' names the library"}]}]},
    }
    assert library_tls_stacks(metadata) == []
