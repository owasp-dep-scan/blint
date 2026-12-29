"""Rules over an Android app's manifest and network security configuration.

They read ``android_app_security`` on the app-level unit, so each fires once
per app and never on the native libraries, whose metadata lacks the block. A
fact that could not be read (value ``None``) fires nothing.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from ipaddress import ip_address
from typing import Any

from blint.lib.android_appsec import pin_sets

MAX_NAMES_SHOWN = 5


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _facts(metadata: dict[str, Any]) -> dict[str, Any] | None:
    facts = metadata.get("android_app_security")
    if not isinstance(facts, dict) or facts.get("status") != "read":
        return None
    return facts


def _is_loopback(name: str) -> bool:
    name = name.removeprefix("*.").strip("[]")
    if name in ("localhost", "ip6-localhost"):
        return True
    try:
        return ip_address(name).is_loopback
    except ValueError:
        return False


def _names(domains: list[str]) -> str:
    shown = ", ".join(domains[:MAX_NAMES_SHOWN])
    more = len(domains) - MAX_NAMES_SHOWN
    return f"{shown} and {more} more" if more > 0 else shown


def check_android_debuggable(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """android:debuggable is true: any debugger can attach to the app."""
    facts = _facts(metadata)
    if facts is None or facts["debuggable"]["value"] is not True:
        return True
    return "the manifest sets android:debuggable to true"


def check_android_cleartext_traffic(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str | dict[str, str]:
    """Cleartext traffic permitted app-wide, by default, or for some domains.

    Domains that name the loopback interface are left out: that traffic does
    not leave the device.
    """
    facts = _facts(metadata)
    if facts is None:
        return True
    cleartext = facts["cleartext"]
    if cleartext["app_wide"]:
        if cleartext["source"] == "platform_default":
            return {
                "severity": "low",
                "evidence": "permitted for all destinations only by the platform default for "
                f"targetSdk {facts['target_sdk']}; the default is to deny from targetSdk 28",
            }
        where = (
            "the network security configuration's base-config"
            if cleartext["source"] == "network_security_config"
            else "android:usesCleartextTraffic"
        )
        return f"permitted for all destinations by {where}"
    domains = [name for name in cleartext["domains"] if not _is_loopback(name)]
    if not domains:
        return True
    return {"severity": "low", "evidence": f"permitted only for {_names(domains)}"}


def check_android_user_ca_trusted(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str | dict[str, str]:
    """User-added CAs trusted by the configuration release builds use."""
    facts = _facts(metadata)
    if facts is None:
        return True
    user_ca = facts["user_ca"]
    if user_ca["app_wide"]:
        if user_ca["source"] == "platform_default":
            return {
                "severity": "low",
                "evidence": "trusted for all destinations only by the platform default for "
                f"targetSdk {facts['target_sdk']}; they are not trusted by default from "
                "targetSdk 24",
            }
        return "base-config trusts the user certificate store for all destinations"
    domains = [name for name in user_ca["domains"] if not _is_loopback(name)]
    if not domains:
        return True
    return {
        "severity": "low",
        "evidence": f"the user certificate store is trusted only for {_names(domains)}",
    }


def check_android_pin_set(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """A pin-set that has expired, or that has a single pin and no backup."""
    facts = _facts(metadata)
    if facts is None:
        return True
    problems = []
    for entry in pin_sets(facts):
        reasons = []
        try:
            expires = datetime.strptime(f"{entry['expiration']} +0000", "%Y-%m-%d %z").date()
        except ValueError:
            expires = None
        if expires and expires <= _today():
            reasons.append(f"expired on {expires.isoformat()}, so pinning is no longer enforced")
        if entry["pins"] == 1:
            reasons.append("has one pin and no backup")
        if reasons:
            problems.append(
                f"the pin-set for {_names(entry['domains']) or 'no domain'} {' and '.join(reasons)}"
            )
    if not problems:
        return True
    shown = "; ".join(problems[:MAX_NAMES_SHOWN])
    more = len(problems) - MAX_NAMES_SHOWN
    return f"{shown}; and {more} more" if more > 0 else shown
