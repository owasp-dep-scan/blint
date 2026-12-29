"""App-level security facts of an Android app: debuggable, cleartext traffic,
trust anchors, certificate pinning and the native TLS stacks it ships.

The manifest attributes come from the decoded ``AndroidManifest.xml``. The
network security configuration they reference is a compiled resource: the
manifest holds a resource id, ``resources.arsc`` maps the id to a file, and
the file is binary XML. apkInspector reads neither of the last two (its
binary XML parser needs a resource map chunk, which a configuration without
framework attributes does not carry, and it has no resource table reader),
so this module decodes both. The binary XML decoder builds the element tree
straight from the chunks: no XML text is produced or parsed, so entity
expansion does not exist here.

The defaults are the platform's, as documented at
developer.android.com/privacy-and-security/security-config and
developer.android.com/guide/topics/manifest/application-element:

- cleartext traffic is permitted by default up to targetSdk 27 and denied
  from 28;
- a network security configuration makes API 24 and later ignore
  ``android:usesCleartextTraffic``, and that attribute is documented as
  ignored for apps targeting API 38 and later;
- apps targeting API 23 or lower trust user-added CAs by default;
- values missing from a ``domain-config`` come from its parent
  ``domain-config``, then from ``base-config``, then from the platform.

Everything read here is untrusted. Sizes, counts and depths are bounded, no
function raises to its caller, and a value that could not be read is recorded
as unknown with a reason, never as absent.
"""

from __future__ import annotations

import struct
import zipfile
from typing import Any
from xml.etree import ElementTree

from blint.logger import LOG

# Compiled configurations are a few KiB and the largest resource tables of
# real apps are tens of MiB; larger members are refused by name.
MAX_CONFIG_BYTES = 4 * 1024 * 1024
MAX_RESOURCE_TABLE_BYTES = 256 * 1024 * 1024
MAX_XML_ELEMENTS = 50_000
MAX_XML_DEPTH = 64
MAX_DOMAIN_CONFIGS = 1024
MAX_LIST_ITEMS = 1024
MAX_TEXT_LENGTH = 512
MAX_REFERENCE_DEPTH = 8
# Resources read while one reference is resolved. Every variant of a resource can
# refer to another one, so the depth alone does not bound the work.
MAX_REFERENCE_LOOKUPS = 256
MAX_STACK_EVIDENCE = 8

# Last targetSdk whose default permits cleartext traffic, and the last whose
# default trusts user-added CAs.
CLEARTEXT_DEFAULT_LAST_SDK = 27
USER_CA_DEFAULT_LAST_SDK = 23
# From this targetSdk the documentation says usesCleartextTraffic is ignored.
CLEARTEXT_FLAG_IGNORED_SDK = 38

# Chunk types and Res_value data types (AOSP ResourceTypes.h).
_RES_STRING_POOL = 0x0001
_RES_TABLE = 0x0002
_RES_XML = 0x0003
_RES_XML_START_ELEMENT = 0x0102
_RES_XML_END_ELEMENT = 0x0103
_RES_XML_CDATA = 0x0104
_RES_TABLE_PACKAGE = 0x0200
_RES_TABLE_TYPE = 0x0201
_TYPE_REFERENCE = 0x01
_TYPE_STRING = 0x03
_TYPE_DYNAMIC_REFERENCE = 0x07
_TYPE_BOOLEAN = 0x12
_NO_INDEX = 0xFFFFFFFF


class _DecodeError(ValueError):
    """A resource that cannot be read; the message is the recorded reason."""


def _text(value: str | None) -> str:
    """Printable, bounded form of an untrusted string."""
    cleaned = "".join(ch for ch in (value or "") if ch.isprintable())
    return cleaned.strip()[:MAX_TEXT_LENGTH]


def _chunks(data: bytes, start: int, end: int):
    """Yield (type, header_size, offset, chunk_end) for sibling chunks."""
    while start + 8 <= end:
        kind, header_size, size = struct.unpack_from("<HHI", data, start)
        if header_size < 8 or size < header_size or start + size > end:
            raise _DecodeError("malformed_chunk")
        yield kind, header_size, start, start + size
        start += size


class _StringPool:
    """Random access to one string pool chunk; strings decode on demand."""

    def __init__(self, data: bytes, offset: int, end: int) -> None:
        self.data = data
        self.end = end
        header_size = struct.unpack_from("<H", data, offset + 2)[0]
        self.count, _styles, flags, strings_start = struct.unpack_from("<4I", data, offset + 8)
        self.index = offset + header_size
        self.strings = offset + strings_start
        self.utf8 = bool(flags & 0x100)

    def get(self, position: int) -> str | None:
        if position >= self.count:
            return None
        at = self.strings + struct.unpack_from("<I", self.data, self.index + position * 4)[0]
        if self.utf8:
            _chars, at = self._length8(at)
            size, at = self._length8(at)
            encoding = "utf-8"
        else:
            size = struct.unpack_from("<H", self.data, at)[0]
            at += 2
            if size & 0x8000:
                size = ((size & 0x7FFF) << 16) | struct.unpack_from("<H", self.data, at)[0]
                at += 2
            size *= 2
            encoding = "utf-16-le"
        if at + size > self.end:
            raise _DecodeError("malformed_string_pool")
        return self.data[at : at + size].decode(encoding, errors="replace")

    def _length8(self, at: int) -> tuple[int, int]:
        size = self.data[at]
        if size & 0x80:
            return ((size & 0x7F) << 8) | self.data[at + 1], at + 2
        return size, at + 1


def _typed_value(pool: _StringPool, data_type: int, value: int) -> str:
    """Render a Res_value the way the manifest decoder does."""
    if data_type in (_TYPE_REFERENCE, _TYPE_DYNAMIC_REFERENCE):
        return f"@{value}"
    if data_type == _TYPE_STRING:
        return pool.get(value) or ""
    if data_type == _TYPE_BOOLEAN:
        return "true" if value else "false"
    return str(value)


def parse_binary_xml(data: bytes) -> ElementTree.Element:
    """Decode compiled binary XML into an element tree.

    Raises ValueError with a short reason for input that is not well formed.
    """
    try:
        return _parse_binary_xml(data)
    except (struct.error, IndexError) as e:
        raise _DecodeError("truncated_xml") from e


def _parse_binary_xml(data: bytes) -> ElementTree.Element:
    kind, header_size, size = struct.unpack_from("<HHI", data, 0)
    if kind != _RES_XML or header_size < 8:
        raise _DecodeError("not_binary_xml")
    if size > len(data):
        raise _DecodeError("truncated_xml")
    pool: _StringPool | None = None
    root: ElementTree.Element | None = None
    stack: list[ElementTree.Element] = []
    elements = 0
    for kind, node_header, offset, end in _chunks(data, header_size, size):
        if kind == _RES_STRING_POOL and pool is None:
            pool = _StringPool(data, offset, end)
        if kind not in (_RES_XML_START_ELEMENT, _RES_XML_END_ELEMENT, _RES_XML_CDATA):
            continue
        if pool is None:
            raise _DecodeError("missing_string_pool")
        body = offset + node_header
        if kind == _RES_XML_END_ELEMENT:
            if not stack:
                raise _DecodeError("unbalanced_xml")
            stack.pop()
            continue
        if kind == _RES_XML_CDATA:
            if stack:
                text = pool.get(struct.unpack_from("<I", data, body)[0]) or ""
                stack[-1].text = (stack[-1].text or "") + text
            continue
        elements += 1
        if elements > MAX_XML_ELEMENTS or len(stack) >= MAX_XML_DEPTH:
            raise _DecodeError("xml_exceeds_limits")
        element = _start_element(data, body, end, pool)
        if stack:
            stack[-1].append(element)
        elif root is None:
            root = element
        else:
            raise _DecodeError("unbalanced_xml")
        stack.append(element)
    if root is None or stack:
        raise _DecodeError("unbalanced_xml")
    return root


def _start_element(data: bytes, body: int, end: int, pool: _StringPool) -> ElementTree.Element:
    _ns, name, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, body)
    element = ElementTree.Element(pool.get(name) or "")
    if attr_count and (attr_size < 20 or body + attr_start + attr_size * attr_count > end):
        raise _DecodeError("malformed_attributes")
    for index in range(attr_count):
        at = body + attr_start + index * attr_size
        namespace, attr_name, _raw, _size, _zero, data_type, value = struct.unpack_from(
            "<IIIHBBI", data, at
        )
        key = pool.get(attr_name) or ""
        if namespace != _NO_INDEX:
            key = f"{{{pool.get(namespace) or ''}}}{key}"
        element.set(key, _typed_value(pool, data_type, value))
    return element


class ResourceTable:
    """Looks single resources up in a ``resources.arsc`` table."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.packages: list[tuple[int, int, int]] = []
        self.pool: _StringPool | None = None
        self._lookups = 0
        try:
            kind, header_size, size = struct.unpack_from("<HHI", data, 0)
            if kind != _RES_TABLE or header_size < 8 or size > len(data):
                raise _DecodeError("malformed_resource_table")
            for kind, chunk_header, offset, end in _chunks(data, header_size, size):
                if kind == _RES_STRING_POOL and self.pool is None:
                    self.pool = _StringPool(data, offset, end)
                elif kind == _RES_TABLE_PACKAGE:
                    package_id = struct.unpack_from("<I", data, offset + 8)[0]
                    self.packages.append((package_id, offset + chunk_header, end))
        except (struct.error, IndexError) as e:
            raise _DecodeError("malformed_resource_table") from e
        if self.pool is None:
            raise _DecodeError("malformed_resource_table")

    def values(self, resource_id: int) -> list[str]:
        """Every distinct value of a resource, best match for a device first.

        A value without a language, screen or other device qualifier comes
        before a qualified one, and a higher API level qualifier before a
        lower one, which is the order a current device picks from.
        References to other resources are followed.
        """
        self._lookups = 0
        try:
            return self._resolve(resource_id, 0)
        except (struct.error, IndexError) as e:
            raise _DecodeError("malformed_resource_table") from e

    def _resolve(self, resource_id: int, depth: int) -> list[str]:
        self._lookups += 1
        if depth > MAX_REFERENCE_DEPTH or self._lookups > MAX_REFERENCE_LOOKUPS:
            raise _DecodeError("resource_reference_loop")
        assert self.pool is not None
        found: list[tuple[bool, int, int, int]] = []
        for package_id, start, end in self.packages:
            if package_id == resource_id >> 24:
                for kind, header_size, offset, chunk_end in _chunks(self.data, start, end):
                    if (
                        kind == _RES_TABLE_TYPE
                        and self.data[offset + 8] == (resource_id >> 16) & 0xFF
                    ):
                        entry = self._entry(offset, header_size, chunk_end, resource_id & 0xFFFF)
                        if entry:
                            found.append((*self._config_rank(offset + 20), *entry))
        values: list[str] = []
        for _qualified, _sdk, data_type, value in sorted(found, key=lambda item: item[:2]):
            if data_type in (_TYPE_REFERENCE, _TYPE_DYNAMIC_REFERENCE):
                values += self._resolve(value, depth + 1) if value else []
            else:
                values.append(_typed_value(self.pool, data_type, value))
        return list(dict.fromkeys(values))

    def _config_rank(self, offset: int) -> tuple[bool, int]:
        """(has a qualifier besides the API level, negated API level)."""
        size = struct.unpack_from("<I", self.data, offset)[0]
        config = self.data[offset + 4 : offset + max(4, min(size, 256))]
        # sdkVersion and minorVersion follow the 24-byte fixed prefix.
        sdk = struct.unpack_from("<H", config, 20)[0] if len(config) >= 24 else 0
        return any(config[:20]) or any(config[24:]), -sdk

    def _entry(self, offset: int, header_size: int, end: int, wanted: int) -> tuple[int, int] | None:
        """(data type, data) of one entry of a type chunk, None when unset."""
        data = self.data
        flags = data[offset + 9]
        count, entries_start = struct.unpack_from("<II", data, offset + 12)
        index = offset + header_size
        if flags & 0x01:  # sparse: sorted (index, offset / 4) pairs
            position = None
            for pair in range(min(count, 0x10000)):
                key, value = struct.unpack_from("<HH", data, index + pair * 4)
                if key == wanted:
                    position = value * 4
                    break
        elif wanted >= count:
            return None
        elif flags & 0x02:  # 16-bit offsets
            value = struct.unpack_from("<H", data, index + wanted * 2)[0]
            position = None if value == 0xFFFF else value * 4
        else:
            value = struct.unpack_from("<I", data, index + wanted * 4)[0]
            position = None if value == _NO_INDEX else value
        if position is None:
            return None
        at = offset + entries_start + position
        if at + 8 > end:
            raise _DecodeError("malformed_resource_table")
        entry_size, entry_flags, compact_value = struct.unpack_from("<HHI", data, at)
        if entry_flags & 0x0008:  # compact entry: the type is in the flags
            return entry_flags >> 8, compact_value
        if entry_flags & 0x0001:  # a bag (style, array): no single value
            return None
        if at + entry_size + 8 > end:
            raise _DecodeError("malformed_resource_table")
        _size, _zero, data_type, value = struct.unpack_from("<HBBI", data, at + entry_size)
        return data_type, value


class _AppResources:
    """Lazy, bounded access to an apk's resource table and resource files."""

    def __init__(self, apk_file: str) -> None:
        self.apk_file = apk_file
        self._table: ResourceTable | None = None
        self._table_error = ""

    def read(self, member: str, limit: int) -> bytes:
        try:
            with zipfile.ZipFile(self.apk_file) as zf, zf.open(member) as fh:
                data = fh.read(limit + 1)
        except KeyError as e:
            raise _DecodeError("file_missing") from e
        except Exception as e:  # zipfile and zlib raise several error types
            raise _DecodeError("file_unreadable") from e
        if len(data) > limit:
            raise _DecodeError("file_exceeds_size_limit")
        return data

    def resolve(self, value: str) -> list[str]:
        """The values behind an ``@id`` reference, or the literal itself."""
        if not value.startswith("@"):
            return [value]
        if not value[1:].isdecimal() or len(value) > 11:
            raise _DecodeError("malformed_reference")
        if self._table is None and not self._table_error:
            try:
                self._table = ResourceTable(self.read("resources.arsc", MAX_RESOURCE_TABLE_BYTES))
            except ValueError as e:
                self._table_error = f"resource_table:{e}"
        if self._table is None:
            raise _DecodeError(self._table_error)
        values = self._table.values(int(value[1:]))
        if not values:
            raise _DecodeError("resource_not_found")
        return values


def _boolean(value: str | None) -> bool | None:
    text = (value or "").strip().lower()
    if text in ("true", "false"):
        return text == "true"
    # Any non-zero integer is true to the platform (-1 is the usual one).
    return text != "0" if text.isdigit() else None


def _manifest_flag(
    declared: str | None, default: bool | None, resources: _AppResources, unnamed: bool
) -> dict[str, Any]:
    """A boolean manifest attribute with where its value came from."""
    if declared is None:
        if unnamed:
            return {"value": None, "source": "unreadable", "reason": "unnamed_manifest_attributes"}
        return {"value": default, "source": "platform_default"}
    try:
        values = {_boolean(value) for value in resources.resolve(declared)}
    except ValueError as e:
        return {"value": None, "source": "unreadable", "reason": str(e)}
    if len(values) != 1 or None in values:
        return {"value": None, "source": "unreadable", "reason": "ambiguous_value"}
    return {"value": values.pop(), "source": "manifest"}


def _effective_target_sdk(manifest: dict[str, Any]) -> int | None:
    """The targetSdk the platform applies: target, else min, else 1.

    None when the manifest declares a value that is not a number (a preview
    codename or an unresolved reference).
    """
    for key in ("targetSdkVersion", "minSdkVersion"):
        text = str(manifest.get(key) or "").strip()
        if text:
            return int(text) if text.isdecimal() and len(text) < 10 else None
    return 1


def _trust_anchors(
    node: ElementTree.Element, resources: _AppResources, override_default: bool
) -> list[dict[str, Any]] | None:
    """The certificate sources of a config element, None when it sets none."""
    anchors = node.find("trust-anchors")
    if anchors is None:
        return None
    result = []
    for certificates in anchors.findall("certificates")[:MAX_LIST_ITEMS]:
        source = _text(certificates.get("src"))
        override = _boolean(certificates.get("overridePins"))
        entry: dict[str, Any] = {
            "source": source if source in ("system", "user") else "resource",
            "override_pins": override_default if override is None else override,
        }
        if entry["source"] == "resource":
            try:
                entry["file"] = _text(resources.resolve(source)[0])
            except ValueError as e:
                entry["unresolved"] = f"{source}: {e}"
        result.append(entry)
    return result


def _pin_set(node: ElementTree.Element) -> dict[str, Any] | None:
    element = node.find("pin-set")
    if element is None:
        return None
    return {
        "expiration": _text(element.get("expiration")) or None,
        "pins": [
            {"digest": _text(pin.get("digest")), "value": _text(pin.text)}
            for pin in element.findall("pin")[:MAX_LIST_ITEMS]
        ],
    }


def _domain_configs(
    root: ElementTree.Element, base: dict[str, Any], resources: _AppResources
) -> tuple[list[dict[str, Any]], bool]:
    """Flatten the domain-config tree with inherited values filled in.

    Every value names whether the element declares it or where it was
    inherited from; ``parent`` is the index of the enclosing entry.
    """
    result: list[dict[str, Any]] = []
    truncated = False
    pending = [(node, None) for node in reversed(root.findall("domain-config"))]
    while pending:
        node, parent = pending.pop()
        if len(result) >= MAX_DOMAIN_CONFIGS:
            truncated = True
            break
        inherited = base if parent is None else result[parent]
        entry: dict[str, Any] = {
            "domains": [
                {
                    "name": _text(domain.text).lower(),
                    "include_subdomains": bool(_boolean(domain.get("includeSubdomains"))),
                }
                for domain in node.findall("domain")[:MAX_LIST_ITEMS]
            ],
            "parent": parent,
        }
        truncated = truncated or len(node.findall("domain")) > MAX_LIST_ITEMS
        cleartext = _boolean(node.get("cleartextTrafficPermitted"))
        entry["cleartext_permitted"] = (
            inherited["cleartext_permitted"] if cleartext is None else cleartext
        )
        entry["cleartext_declared"] = cleartext is not None
        anchors = _trust_anchors(node, resources, False)
        entry["trust_anchors"] = inherited["trust_anchors"] if anchors is None else anchors
        entry["trust_anchors_declared"] = anchors is not None
        pins = _pin_set(node)
        entry["pin_set"] = inherited.get("pin_set") if pins is None else pins
        entry["pin_set_declared"] = pins is not None
        result.append(entry)
        index = len(result) - 1
        pending += [(child, index) for child in reversed(node.findall("domain-config"))]
    return result, truncated


def _network_security_config(
    declared: str | None, target_sdk: int | None, resources: _AppResources, unnamed: bool
) -> dict[str, Any]:
    """Locate and read the network security configuration."""
    if declared is None:
        if unnamed:
            return {"status": "unreadable", "reason": "unnamed_manifest_attributes"}
        return {"status": "absent"}
    fact: dict[str, Any] = {"status": "unreadable", "reference": _text(declared)}
    try:
        files = resources.resolve(declared)
        fact["file"] = _text(files[0])
        if len(files) > 1:
            # Variants for other API levels or device configurations.
            fact["other_files"] = [_text(name) for name in files[1:MAX_LIST_ITEMS]]
        root = parse_binary_xml(resources.read(files[0], MAX_CONFIG_BYTES))
        if root.tag != "network-security-config":
            raise _DecodeError("unexpected_root_element")
    except ValueError as e:
        fact["reason"] = str(e)
        return fact
    base_node = root.find("base-config")
    if base_node is None:
        base_node = ElementTree.Element("base-config")
    cleartext = _boolean(base_node.get("cleartextTrafficPermitted"))
    anchors = _trust_anchors(base_node, resources, False)
    base: dict[str, Any] = {
        "cleartext_permitted": (
            _cleartext_default(target_sdk) if cleartext is None else cleartext
        ),
        "cleartext_declared": cleartext is not None,
        "trust_anchors": _default_trust_anchors(target_sdk) if anchors is None else anchors,
        "trust_anchors_declared": anchors is not None,
    }
    fact["status"] = "read"
    fact["base_config"] = base
    fact["domain_configs"], truncated = _domain_configs(root, base, resources)
    if truncated:
        fact["truncated"] = True
    debug = root.find("debug-overrides")
    if debug is not None:
        fact["debug_overrides"] = {"trust_anchors": _trust_anchors(debug, resources, True) or []}
    return fact


def _cleartext_default(target_sdk: int | None) -> bool | None:
    return None if target_sdk is None else target_sdk <= CLEARTEXT_DEFAULT_LAST_SDK


def _default_trust_anchors(target_sdk: int | None) -> list[dict[str, Any]] | None:
    if target_sdk is None:
        return None
    sources = ["system"] + (["user"] if target_sdk <= USER_CA_DEFAULT_LAST_SDK else [])
    return [{"source": source, "override_pins": False} for source in sources]


def _trusts_user(anchors: list[dict[str, Any]] | None) -> bool | None:
    return None if anchors is None else any(a["source"] == "user" for a in anchors)


def _domain_names(configs: list[dict[str, Any]], matches) -> list[str]:
    names = (
        f"*.{domain['name']}" if domain["include_subdomains"] else domain["name"]
        for config in configs
        if matches(config)
        for domain in config["domains"]
        if domain["name"]
    )
    return list(dict.fromkeys(names))


def app_security_facts(apk_file: str, manifest: dict[str, Any]) -> dict[str, Any]:
    """The app-level security facts of an apk with a decoded manifest.

    ``manifest`` carries the raw ``debuggable``, ``usesCleartextTraffic`` and
    ``networkSecurityConfig`` attribute values where the manifest declares
    them. The ``cleartext`` and ``user_ca`` blocks are the answers that hold
    on API 24 and later; ``domains`` lists the domains whose own
    configuration permits what the rest of the app does not.
    """
    try:
        return _app_security_facts(apk_file, manifest)
    except Exception as e:  # untrusted input must never abort the app
        LOG.debug(f"Unable to read the app security facts of {apk_file}: {e}")
        return unreadable_app_security("analysis_error")


def unreadable_app_security(reason: str) -> dict[str, Any]:
    """The record of an app whose manifest could not be read."""
    return {"status": "unreadable", "reason": reason}


def _app_security_facts(apk_file: str, manifest: dict[str, Any]) -> dict[str, Any]:
    resources = _AppResources(apk_file)
    target_sdk = _effective_target_sdk(manifest)
    unnamed = bool(manifest.get("unnamedApplicationAttributes"))
    flag = _manifest_flag(
        manifest.get("usesCleartextTraffic"), _cleartext_default(target_sdk), resources, unnamed
    )
    config = _network_security_config(
        manifest.get("networkSecurityConfig"), target_sdk, resources, unnamed
    )
    cleartext: dict[str, Any]
    user_ca: dict[str, Any]
    if config["status"] == "absent":
        cleartext = {"app_wide": flag["value"], "source": flag["source"], "domains": []}
        if (
            flag["source"] == "manifest"
            and target_sdk is not None
            and target_sdk >= CLEARTEXT_FLAG_IGNORED_SDK
        ):
            cleartext = {"app_wide": False, "source": "platform_default", "domains": []}
        user_ca = {
            "app_wide": _trusts_user(_default_trust_anchors(target_sdk)),
            "source": "platform_default",
            "domains": [],
        }
    elif config["status"] == "read":
        base, domains = config["base_config"], config["domain_configs"]
        cleartext = {
            "app_wide": base["cleartext_permitted"],
            "source": _config_source(base["cleartext_declared"]),
            "domains": []
            if base["cleartext_permitted"]
            else _domain_names(domains, lambda c: c["cleartext_permitted"]),
        }
        trusted = _trusts_user(base["trust_anchors"])
        user_ca = {
            "app_wide": trusted,
            "source": _config_source(base["trust_anchors_declared"]),
            "domains": []
            if trusted
            else _domain_names(domains, lambda c: _trusts_user(c["trust_anchors"])),
        }
    else:
        cleartext = {"app_wide": None, "source": "unreadable", "domains": []}
        user_ca = dict(cleartext, domains=[])
    return {
        "status": "read",
        "target_sdk": target_sdk,
        "debuggable": _manifest_flag(manifest.get("debuggable"), False, resources, unnamed),
        "uses_cleartext_traffic": flag,
        "network_security_config": config,
        "cleartext": cleartext,
        "user_ca": user_ca,
    }


def _config_source(declared: bool) -> str:
    return "network_security_config" if declared else "platform_default"


def pin_sets(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Each declared pin-set once, with the domains of its own element."""
    configs = (facts.get("network_security_config") or {}).get("domain_configs") or []
    return [
        {
            "domains": _domain_names([config], lambda _config: True),
            "expiration": config["pin_set"]["expiration"],
            "pins": len({(p["digest"].upper(), p["value"]) for p in config["pin_set"]["pins"]}),
        }
        for config in configs
        if config["pin_set_declared"]
    ]


def app_security_properties(facts: dict[str, Any] | None) -> dict[str, str]:
    """The facts as SBOM property values, keyed by property name."""
    if not facts:
        return {}
    if facts.get("status") != "read":
        return {"internal:appSecurityFacts": f"unreadable:{facts.get('reason')}"}

    def render(value: bool | None) -> str:
        return "unknown" if value is None else str(value).lower()

    config = facts["network_security_config"]
    location = config["status"]
    if location == "read":
        location = config["file"]
    elif location == "unreadable":
        location = f"unreadable:{config['reason']}"
    cleartext, user_ca = facts["cleartext"], facts["user_ca"]
    return {
        "internal:debuggable": render(facts["debuggable"]["value"]),
        "internal:networkSecurityConfig": location,
        "internal:cleartextTrafficPermitted": render(cleartext["app_wide"]),
        "internal:cleartextTrafficSource": cleartext["source"],
        "internal:cleartextTrafficDomains": "\n".join(cleartext["domains"]),
        "internal:userCaTrusted": render(user_ca["app_wide"]),
        "internal:userCaSource": user_ca["source"],
        "internal:userCaDomains": "\n".join(user_ca["domains"]),
        "internal:certificatePins": "\n".join(
            f"{','.join(entry['domains'])}|{entry['pins']}|{entry['expiration'] or ''}"
            for entry in pin_sets(facts)
        ),
    }


# --- Native TLS stacks --------------------------------------------------------

# Identifications that name an implementation of the TLS protocol. Crypto
# libraries without one (libsodium, libgcrypt, nettle, ring) are left out, and
# so is Go, whose record says a crypto package is present but not crypto/tls.
TLS_STACKS = frozenset(
    {
        "aws-lc",
        "boringssl",
        "botan",
        "gnutls",
        "libressl",
        "mbedtls",
        "nss",
        "openssl",
        "rustls",
        "wolfssl",
    }
)


def _framework_records(records: Any):
    """Framework records and everything nested in them."""
    pending = list(records or [])
    while pending:
        record = pending.pop(0)
        if isinstance(record, dict):
            yield record
            pending += record.get("nested") or []


def _only_linked(record: dict[str, Any], metadata: dict[str, Any]) -> bool:
    """Whether a crypto library record describes a library loaded at run time.

    Its evidence then quotes one of the file's DT_NEEDED names. The shipped
    library behind that name is identified from its own bytes.
    """
    needed = [
        f"'{entry.get('name')}'"
        for entry in metadata.get("dynamic_entries") or []
        if isinstance(entry, dict) and entry.get("tag") == "NEEDED" and entry.get("name")
    ]
    return any(
        item.get("kind") == "dependency"
        and any(name in str(item.get("detail") or "") for name in needed)
        for item in record.get("evidence") or []
    )


def library_tls_stacks(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """The TLS stacks one native library carries, from its parsed metadata.

    Reads ``frameworks`` (nested and hint-only records included) and
    ``crypto``; either may be missing.
    """
    found: dict[str, dict[str, Any]] = {}

    def add(name: str, version: Any, identified: bool, evidence: list[dict[str, str]]) -> None:
        entry = found.setdefault(
            name, {"stack": name, "versions": [], "grade": "hint", "evidence": []}
        )
        if version and str(version) not in entry["versions"]:
            entry["versions"].append(str(version))
        if identified:
            entry["grade"] = "identified"
        entry["evidence"] += [item for item in evidence if item not in entry["evidence"]]

    for record in _framework_records(metadata.get("frameworks")):
        name = str(record.get("framework") or "").lower()
        if name in TLS_STACKS:
            add(
                name,
                record.get("version"),
                not record.get("hint_only"),
                [
                    {
                        "from": "frameworks",
                        "what": _text(str(item.get("what") or "")),
                        "value": _text(str(item.get("value") or "")),
                    }
                    for item in record.get("evidence") or []
                ],
            )
    crypto = metadata.get("crypto")
    crypto = crypto if isinstance(crypto, dict) else {}
    for record in crypto.get("libraries") or []:
        name = str(record.get("name") or "").lower()
        if name not in TLS_STACKS or _only_linked(record, metadata):
            continue
        items = record.get("evidence") or []
        add(
            name,
            record.get("version"),
            any(item.get("strength") == "strong" for item in items),
            [
                {
                    "from": "crypto",
                    "what": _text(str(item.get("kind") or "")),
                    "value": _text(str(item.get("detail") or "")),
                }
                for item in items
            ],
        )
    return [found[name] for name in sorted(found)]


def summarize_tls_stacks(units: list[dict[str, Any]]) -> dict[str, Any]:
    """Join per-library stacks into one app-level fact.

    ``units`` holds ``{"library", "abi", "stacks"}`` for every library that
    was analyzed. The same stack in the same library is one entry whatever
    the number of ABIs that ship it.
    """
    entries: dict[tuple[str, str], dict[str, Any]] = {}
    for unit in units:
        for stack in unit["stacks"]:
            entry = entries.setdefault(
                (stack["stack"], unit["library"]),
                {
                    "stack": stack["stack"],
                    "library": unit["library"],
                    "abis": [],
                    "versions": [],
                    "grade": "hint",
                    "evidence": [],
                },
            )
            entry["abis"] = sorted({*entry["abis"], *([unit["abi"]] if unit["abi"] else [])})
            entry["versions"] = sorted({*entry["versions"], *stack["versions"]})
            if stack["grade"] == "identified":
                entry["grade"] = "identified"
            for item in stack["evidence"]:
                if len(entry["evidence"]) < MAX_STACK_EVIDENCE and item not in entry["evidence"]:
                    entry["evidence"].append(item)
    return {
        "libraries_assessed": len({(unit["library"], unit["abi"]) for unit in units}),
        "distinct": sorted({stack for stack, _library in entries}),
        "stacks": [entries[key] for key in sorted(entries)],
    }


def tls_stacks_property(summary: dict[str, Any]) -> str:
    """One ``stack|versions|library|abis|grade|evidence`` line per entry."""

    def field(value: str) -> str:
        return value.replace("|", " ")

    return "\n".join(
        "|".join(
            [
                entry["stack"],
                field(",".join(entry["versions"])),
                field(entry["library"]),
                ",".join(entry["abis"]),
                entry["grade"],
                field("; ".join(f"{e['what']}: {e['value']}" for e in entry["evidence"])),
            ]
        )
        for entry in summary["stacks"]
    )
