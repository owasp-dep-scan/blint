"""macOS bundle (``.app`` / ``.framework`` / ``.dSYM`` / plugin kinds) handling.

A macOS bundle is a directory, not an archive: the main Mach-O lives under
``Contents/MacOS`` (named by ``CFBundleExecutable``), embedded frameworks
under ``Contents/Frameworks``, app extensions under ``Contents/PlugIns`` and
XPC services under ``Contents/XPCServices``. ``.framework`` bundles carry the
executable at their root (or under ``Versions/``), and a ``.dSYM`` wraps the
DWARF slice(s) under ``Contents/Resources/DWARF``. The plugin bundle kinds
(``.driver``, ``.plugin``, ``.component``, ``.qlgenerator``, ``.mdimporter``,
``.systemextension``, ``.dext``) use the app layout unchanged, and a bundle
of one of those kinds additionally gets a ``host_plugin`` block on each of
its binary entries (:mod:`blint.lib.macos_host_plugins`) naming the host
process it loads into and its ``Info.plist`` capability declarations. This
module enumerates the Mach-O binaries to analyse and exposes the bundle
context so each binary's report can be enriched.

The plist reading, privacy-manifest aggregation and report enrichment are
shared with the ``.ipa`` path in :mod:`blint.lib.ios` — two bundle walkers
reading the same vocabulary would drift.
"""

import os
import plistlib

from blint.lib.exclude import compile_excludes
from blint.lib.ios import bundle_info_from_plist, read_privacy_manifest
from blint.lib.macos_host_plugins import classify_host_plugin
from blint.lib.provisioning import (
    decode_provisioning_profile,
    load_embedded_profile,
    summarize_for_metadata,
)
from blint.lib.utils import is_exe
from blint.logger import LOG

# Bundle directory suffixes, matched case-insensitively (macOS volumes are
# commonly case-insensitive, so ``Foo.app`` and ``Foo.APP`` are the same shape).
# The plugin kinds (M1.1, plan 07) all use the same ``Contents/Info.plist`` +
# ``Contents/MacOS`` layout the app kinds do, measured on this system across
# .driver, .qlgenerator, .mdimporter, .component and .systemextension bundles.
MACOS_BUNDLE_SUFFIXES: tuple[str, ...] = (
    ".app",
    ".framework",
    ".dsym",
    ".xpc",
    ".appex",
    ".driver",
    ".plugin",
    ".component",
    ".qlgenerator",
    ".mdimporter",
    ".systemextension",
    ".dext",
    ".bundle",
)

_KIND_BY_SUFFIX = {
    ".app": "app",
    ".appex": "appex",
    ".xpc": "xpc",
    ".framework": "framework",
    ".dsym": "dsym",
    ".driver": "driver",
    ".plugin": "plugin",
    ".component": "component",
    ".qlgenerator": "qlgenerator",
    ".mdimporter": "mdimporter",
    ".systemextension": "systemextension",
    ".dext": "dext",
    # Generic loadable bundle: recognized so an embedded UI/support bundle
    # (CoreAudio.component ships CoreAudioAUUI.bundle, measured) is not
    # lost relative to the plain directory scan that preceded bundle
    # recognition. It names no host - the suffix determines none - so it
    # gets no host_plugin block.
    ".bundle": "bundle",
}

# Per-bundle-kind locations of Info.plist, tried in order. The root-level
# entries accept the iOS layout (no Contents/), which extracted .ipa payloads
# and some cross-platform tools produce, so one walker reads both. The plugin
# kinds keep the strict Contents-only layout they are measured to ship.
_INFO_PLIST_LOCATIONS: dict[str, tuple[str, ...]] = {
    "app": ("Contents/Info.plist", "Info.plist"),
    "appex": ("Contents/Info.plist", "Info.plist"),
    "xpc": ("Contents/Info.plist", "Info.plist"),
    "framework": (
        "Resources/Info.plist",
        "Versions/A/Resources/Info.plist",
        "Versions/Current/Resources/Info.plist",
        "Info.plist",
    ),
    "dsym": ("Contents/Info.plist",),
    "driver": ("Contents/Info.plist",),
    "plugin": ("Contents/Info.plist",),
    "component": ("Contents/Info.plist",),
    "qlgenerator": ("Contents/Info.plist",),
    "mdimporter": ("Contents/Info.plist",),
    "systemextension": ("Contents/Info.plist",),
    "dext": ("Contents/Info.plist",),
    "bundle": ("Contents/Info.plist",),
}

# Directories that may hold embedded components, per kind. Missing directories
# are skipped, so the union of both layouts is listed rather than probed.
# ``Versions/Current/...`` and ``Versions/A/...`` resolve to the same files on
# every modern framework; ``_add_binary`` deduplicates by real path, so the
# aliasing costs one stat per entry, not a duplicate binary.
# The plugin kinds keep the same embedded-component directories the app kinds
# have, because a vendor plugin that ships a framework or an AU UI bundle must
# not lose it relative to the plain directory scan that preceded bundle
# recognition (measured: CoreAudio.component ships Contents/PlugIns/
# CoreAudioAUUI.bundle).
_EMBEDDED_DIRS: dict[str, tuple[str, ...]] = {
    "app": (
        "Contents/Frameworks",
        "Contents/Helpers",
        "Contents/PlugIns",
        "Contents/XPCServices",
        "Contents/Library",
        "Frameworks",
        "PlugIns",
        "XPCServices",
    ),
    "appex": ("Contents/Frameworks", "Frameworks"),
    "xpc": ("Contents/Frameworks", "Frameworks"),
    "framework": ("Frameworks", "Versions/A/Frameworks", "Versions/Current/Frameworks"),
    "dsym": (),
    # The plugin and generic kinds walk the same modern embedded-component
    # set an app does: a plugin that ships an XPC service (iChat.qlgenerator
    # ships one, measured), a helper under Contents/Library or an embedded
    # framework must not lose it relative to the plain directory scan that
    # preceded bundle recognition.
    "driver": ("Contents/Frameworks", "Contents/PlugIns", "Contents/XPCServices", "Contents/Library"),
    "plugin": ("Contents/Frameworks", "Contents/PlugIns", "Contents/XPCServices", "Contents/Library"),
    "component": ("Contents/Frameworks", "Contents/PlugIns", "Contents/XPCServices", "Contents/Library"),
    "qlgenerator": ("Contents/Frameworks", "Contents/PlugIns", "Contents/XPCServices", "Contents/Library"),
    "mdimporter": ("Contents/Frameworks", "Contents/PlugIns", "Contents/XPCServices", "Contents/Library"),
    "systemextension": ("Contents/Frameworks", "Contents/PlugIns", "Contents/XPCServices", "Contents/Library"),
    "dext": ("Contents/Frameworks", "Contents/PlugIns", "Contents/XPCServices", "Contents/Library"),
    "bundle": ("Contents/Frameworks", "Contents/PlugIns", "Contents/XPCServices", "Contents/Library"),
}

# The role an embedded bundle's executable plays, by the bundle's kind. The
# role names what the component is for; ``main`` is reserved for the
# top-level bundle's own executable. The plugin kinds share the ``plugin``
# role: their specific identity is the ``host_plugin`` block, not the role
# counter.
_SUB_BUNDLE_ROLES = {
    "framework": "framework",
    "app": "plugin",
    "appex": "plugin",
    "xpc": "xpc",
    "driver": "plugin",
    "plugin": "plugin",
    "component": "plugin",
    "qlgenerator": "plugin",
    "mdimporter": "plugin",
    "systemextension": "plugin",
    "dext": "plugin",
    "bundle": "plugin",
}

# Directories inside a bundle's code tree that hold no executables by
# Apple's conventions and are pruned from the tool sweep.
_NON_CODE_DIRS = frozenset({"Resources", "Headers", "Modules", "_CodeSignature", "Documentation"})

# Bounds the walk so pointing blint at /Applications or an .xcarchive cannot
# turn one bundle into an unbounded scan. When the cap trips, the result says
# so (``binary_walk_truncated``) instead of silently omitting the rest.
_MAX_BINARIES = 2000

# Bounds the nested-bundle recursion. A bundle can embed bundles (an app's
# PlugIns hold .appex, a framework holds frameworks), but a symlink cycle such
# as ``A.framework/Frameworks/B.framework -> ..`` would otherwise make the
# walk recurse forever, or branch 2^depth until the OS path-length limit — a
# denial of service from one crafted bundle. Every embedded bundle is entered
# at most once (deduped by real path) and never past this depth.
_MAX_BUNDLE_DEPTH = 32


# Mach-O magic numbers (32/64-bit, both endiannesses) and fat-binary magic.
# ``is_exe`` only checks that a file has binary content — .nib archives pass
# it — so the helper sweep qualifies candidates by file header.
_MACHO_MAGICS = (
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
)


def _is_macho_file(path: str) -> bool:
    try:
        with open(path, "rb") as fp:
            head = fp.read(4)
    except OSError:
        return False
    return head in _MACHO_MAGICS


def is_macos_bundle(path) -> bool:
    """Return True when the path is a macOS bundle directory."""
    return (
        isinstance(path, str)
        and os.path.isdir(path)
        and os.path.basename(path.rstrip(os.sep)).lower().endswith(MACOS_BUNDLE_SUFFIXES)
    )


def bundle_kind(path: str) -> str:
    """Classify a bundle directory: app, appex, xpc, framework or dsym."""
    name = os.path.basename(path.rstrip(os.sep)).lower()
    for suffix, kind in _KIND_BY_SUFFIX.items():
        if name.endswith(suffix):
            return kind
    return "app"


def collect_macos_bundle_detailed(bundle_dir: str) -> tuple[dict | None, str | None]:
    """Collect the Mach-O binaries of a macOS bundle directory.

    Returns ``(collection, None)`` where ``collection`` carries
    ``bundle_info``, ``binaries`` (each with ``path``/``role``/``bundle_path``
    and, when known, the member's own bundle identity), ``kind`` and the
    ``bundle_dir``; or ``(None, reason)`` with a short machine-readable skip
    reason (``not_a_bundle``, ``no_binaries``). There is no extraction, so
    unlike the ``.ipa`` collector the caller cleans nothing up.

    Nested bundles are walked recursively — an embedded framework's
    frameworks, and a PlugIns app extension's XPC services, all belong to the
    scan. Every member entry is relative to the top-level bundle so reports
    and SBOM components identify binaries by their place in the bundle.
    """
    if not is_macos_bundle(bundle_dir):
        return None, "not_a_bundle"
    kind = bundle_kind(bundle_dir)
    binaries: list[dict] = []
    bundle_info = _bundle_info(bundle_dir, kind)
    _walk_bundle(bundle_dir, kind, bundle_info, binaries, root=True)
    # Members of the top-level bundle (its own executable, a dSYM's DWARF
    # binaries) inherit the bundle identity; embedded sub-bundles have already
    # stamped their own, which setdefault leaves alone.
    for entry in binaries:
        for key in ("bundle_identifier", "bundle_version", "bundle_name"):
            if bundle_info.get(key):
                entry.setdefault(key, bundle_info[key])
    if len(binaries) >= _MAX_BINARIES:
        bundle_info["binary_walk_truncated"] = True
        LOG.warning(
            f"Bundle walk hit the {_MAX_BINARIES}-binary cap in {bundle_dir}; "
            "remaining embedded binaries were not collected"
        )
    if not binaries:
        LOG.warning(f"No Mach-O binaries found in macOS bundle {bundle_dir}; skipping")
        return None, "no_binaries"
    # The resolved path is walk bookkeeping, not part of the collection.
    for entry in binaries:
        entry.pop("real_path", None)
    return {
        "bundle_dir": bundle_dir,
        "kind": kind,
        "bundle_info": bundle_info,
        "binaries": binaries,
    }, None


def collect_macos_bundle(bundle_dir: str) -> dict | None:
    """Like :func:`collect_macos_bundle_detailed`, but only the collection."""
    return collect_macos_bundle_detailed(bundle_dir)[0]


def _bundle_info(bundle_dir: str, kind: str) -> dict:
    """Read the bundle's Info.plist from whichever layout it uses.

    Plugin-kind bundles additionally carry ``host_plugin`` — the block from
    :func:`blint.lib.macos_host_plugins.classify_host_plugin` — describing
    the host process the bundle loads into, its activation path and its
    capability declarations. It rides on the info dict (excluded from the
    per-binary bundle context, which duplicates identity only) and is
    stamped onto the bundle's binary entries by the walk.
    """
    info: dict = {"bundle_dir": os.path.basename(bundle_dir.rstrip(os.sep))}
    plist: object = None
    plist_status = "info_plist_absent"
    for relative in _INFO_PLIST_LOCATIONS.get(kind, ()):
        plist_path = os.path.join(bundle_dir, *relative.split("/"))
        if not os.path.isfile(plist_path):
            continue
        try:
            with open(plist_path, "rb") as fp:
                plist = plistlib.load(fp)
        except (OSError, ValueError, plistlib.InvalidFileException) as e:
            LOG.debug(f"Could not read Info.plist at {plist_path}: {e}")
            plist = None
            plist_status = "info_plist_unreadable"
            break
        plist_status = "read" if isinstance(plist, dict) else "info_plist_not_a_dict"
        if isinstance(plist, dict):
            info.update(bundle_info_from_plist(plist))
        break
    if host_plugin := classify_host_plugin(bundle_dir, kind, plist, plist_status):
        info["host_plugin"] = host_plugin
    # Frameworks, XPC services and dSYMs often ship no CFBundleIdentifier;
    # the bundle name is the identity both Apple tooling and users know them
    # by, and the SBOM needs one either way.
    if kind == "dsym":
        info.setdefault(
            "bundle_name", os.path.basename(bundle_dir.rstrip(os.sep)).removesuffix(".dSYM")
        )
    else:
        info.setdefault("bundle_name", os.path.basename(bundle_dir.rstrip(os.sep)))
    if manifest := read_privacy_manifest(bundle_dir, _EMBEDDED_DIRS.get(kind, ())):
        info["privacy_manifest"] = manifest
    # macOS distribution builds carry Contents/embedded.provisionprofile;
    # the iOS spelling (embedded.mobileprovision at the bundle root) is
    # accepted too so one reader serves both bundle shapes.
    if embedded := load_embedded_profile(bundle_dir):
        source_name, raw = embedded
        profile = decode_provisioning_profile(raw)
        profile["source"] = source_name
        info["provisioning_profile"] = summarize_for_metadata(profile)
    return info


def _add_binary(binaries: list[dict], path: str, role: str, bundle_dir: str) -> bool:
    """Append one binary unless the walk is capped or it was already collected.

    Deduplication is by real path: a framework's ``Versions/Current`` symlink
    chain and its ``Versions/A`` real directory reach the same Mach-O through
    two names, and both would otherwise be analysed (and reported) twice. The
    resolved path is kept on the entry rather than recomputed per candidate,
    which at the walk cap is the difference between one realpath per binary
    and one per pair.
    """
    if len(binaries) >= _MAX_BINARIES:
        return False
    if not (os.path.isfile(path) and is_exe(path)):
        return False
    real = os.path.realpath(path)
    # Containment: the resolved binary must live inside the bundle. The
    # executable name comes from an attacker-controlled Info.plist
    # (CFBundleExecutable), so "../../../../etc/passwd" or an absolute path
    # would otherwise make blint parse, hash and report a host file outside
    # the scanned bundle (CWE-22); a symlink inside the bundle pointing out is
    # caught the same way, since the check is on the real path.
    bundle_root = os.path.realpath(bundle_dir)
    if real != bundle_root and not real.startswith(bundle_root + os.sep):
        return False
    if any(existing["real_path"] == real for existing in binaries):
        return False
    binaries.append(
        {
            "path": path,
            "real_path": real,
            "role": role,
            "bundle_path": os.path.relpath(path, bundle_dir).replace(os.sep, "/"),
        }
    )
    return True


def _walk_bundle(
    bundle_dir: str,
    kind: str,
    bundle_info: dict,
    binaries: list[dict],
    root: bool = False,
    *,
    visited: set[str] | None = None,
    depth: int = 0,
) -> None:
    """Append the binaries of one bundle (and its embedded bundles).

    The top-level bundle's executable gets the ``main`` role; embedded
    components are named by what they are (framework, plugin, xpc, dylib,
    helper, debug). Loose Mach-O files that are neither a recognised bundle
    nor a ``.dylib`` (a helper tool, say) are not collected — adding them
    would turn every stray file in ``PlugIns`` into a unit.

    Every member of a plugin-kind bundle carries that bundle's
    ``host_plugin`` block: the members load into the named host alongside
    the executable. An embedded plugin bundle stamps its own block on its
    members first, and ``setdefault`` here keeps it — an app containing a
    DriverKit extension reports the extension's host, not the app's
    (absent) one.
    """
    # One shared realpath set for the whole recursive walk: a bundle entered
    # once is never re-entered, which breaks symlink cycles (see
    # _MAX_BUNDLE_DEPTH). Seeded with this bundle so a sub-bundle symlinking
    # back to the root is caught.
    if visited is None:
        visited = {os.path.realpath(bundle_dir)}
    start = len(binaries)
    if kind == "dsym":
        dwarf_dir = os.path.join(bundle_dir, "Contents", "Resources", "DWARF")
        if os.path.isdir(dwarf_dir):
            for entry in sorted(os.listdir(dwarf_dir)):
                _add_binary(binaries, os.path.join(dwarf_dir, entry), "debug", bundle_dir)
        return

    executable_name = bundle_info.get("executable") or os.path.basename(bundle_dir.rstrip(os.sep))
    if kind == "framework":
        stem = executable_name.removesuffix(".framework")
        candidates = (
            # The root-level spelling is the user-visible one on a real
            # framework (a symlink into Versions); ``Versions/A`` before
            # ``Versions/Current`` so an aliased spelling wins over an alias
            # of an alias.
            os.path.join(bundle_dir, stem),
            os.path.join(bundle_dir, "Versions", "A", stem),
            os.path.join(bundle_dir, "Versions", "Current", stem),
        )
        for candidate in candidates:
            role = "main" if root else _SUB_BUNDLE_ROLES.get(kind, "plugin")
            if _add_binary(binaries, candidate, role, bundle_dir):
                break
    else:
        macos_dir = os.path.join(bundle_dir, "Contents", "MacOS")
        candidates = [
            os.path.join(bundle_dir, "Contents", "MacOS", executable_name),
            # iOS-style layout: the executable sits at the bundle root.
            os.path.join(bundle_dir, executable_name),
        ]
        if os.path.isdir(macos_dir) and not any(os.path.isfile(c) for c in candidates):
            # No CFBundleExecutable match: try every Mach-O in MacOS/,
            # deterministically by name.
            candidates += [
                os.path.join(macos_dir, entry) for entry in sorted(os.listdir(macos_dir))
            ]
        for candidate in candidates:
            role = "main" if root else _SUB_BUNDLE_ROLES.get(kind, "plugin")
            if _add_binary(binaries, candidate, role, bundle_dir):
                break

    for relative in _EMBEDDED_DIRS.get(kind, ()):
        embedded_dir = os.path.join(bundle_dir, *relative.split("/"))
        if not os.path.isdir(embedded_dir):
            continue
        holds_helpers = relative.split("/")[-1] in ("Library", "Helpers")
        # Recursive: components nest (Contents/Library/LoginItems/*.app,
        # Contents/Library/LaunchServices/<helper>, PlugIns/<vendor>/*.appex).
        for walk_root, walk_dirs, walk_files in os.walk(embedded_dir):
            walk_dirs[:] = sorted(walk_dirs)
            for d in list(walk_dirs):
                full = os.path.join(walk_root, d)
                if is_macos_bundle(full):
                    walk_dirs.remove(d)
                    _walk_embedded_bundle(full, binaries, bundle_dir, visited=visited, depth=depth)
            for entry in sorted(walk_files):
                full = os.path.join(walk_root, entry)
                if entry.endswith(".dylib") and os.path.isfile(full):
                    _add_binary(binaries, full, "dylib", bundle_dir)
                elif (
                    os.path.isfile(full)
                    and holds_helpers
                    # Privileged helpers and login items live under
                    # Contents/Library (SMJobBless, SMAppService): the loose
                    # executables there run with elevated or persistent
                    # rights, which makes them audit surface.
                    # Contents/Helpers is Apple's place for the command-line
                    # tools an app launches. The Mach-O magic check matters
                    # here: Library also holds binary resource files (.nib
                    # archives) that pass the weak executable sniff.
                    and is_exe(full)
                    and _is_macho_file(full)
                ):
                    _add_binary(binaries, full, "helper", bundle_dir)

    if kind == "app":
        _add_unpacked_asar_binaries(bundle_dir, binaries)

    # Auxiliary executables shipped beside the main binary (a privileged
    # helper is not one of these; those live under Contents/Library above) —
    # OrbStack, for instance, keeps pstramp, sparkle-cli and an xbin/
    # directory of CLI tools in Contents/MacOS, and Sparkle ships its
    # Autoupdate binary inside the framework's Versions directory. They are
    # real Mach-O files that a plain directory scan would have analysed, so
    # a bundle scan must not lose them; anything already collected (the
    # main executable, sub-bundle members) is skipped by real-path dedup.
    # Walked after the sub-bundles so a nested bundle's executable keeps
    # its bundle role and identity rather than being claimed as a tool.
    _sweep_tool_binaries(bundle_dir, kind, binaries, bundle_dir, visited=visited, depth=depth)
    if host_plugin := bundle_info.get("host_plugin"):
        for entry in binaries[start:]:
            entry.setdefault("host_plugin", host_plugin)


def _add_unpacked_asar_binaries(bundle_dir: str, binaries: list[dict]) -> None:
    """Collect the native code an Electron app keeps beside its archive.

    dyld cannot load a library from inside an ``.asar``, so Electron ships
    the native addons and helper tools of ``Contents/Resources/<name>.asar``
    in ``<name>.asar.unpacked``. It is the one part of a resource tree that
    holds code by design. Only files with a Mach-O header are taken; the
    directory also carries scripts, WebAssembly and data.
    """
    resources = os.path.join(bundle_dir, "Contents", "Resources")
    if not os.path.isdir(resources):
        return
    for name in sorted(os.listdir(resources)):
        unpacked = os.path.join(resources, name)
        if not name.lower().endswith(".asar.unpacked") or not os.path.isdir(unpacked):
            continue
        for root, dirs, files in os.walk(unpacked):
            dirs.sort()
            for entry in sorted(files):
                full = os.path.join(root, entry)
                if os.path.isfile(full) and _is_macho_file(full):
                    role = "addon" if entry.lower().endswith(".node") else "helper"
                    _add_binary(binaries, full, role, bundle_dir)


def _sweep_tool_binaries(
    start_dir: str,
    kind: str,
    binaries: list[dict],
    top_dir: str,
    *,
    visited: set[str] | None = None,
    depth: int = 0,
) -> None:
    """Collect remaining Mach-O executables under a bundle's code directories.

    Recursive for ``Contents/MacOS`` (tools live in subdirectories there) and
    for a framework's ``Versions``; the top-level directory itself is scanned
    one level deep only — ``Resources`` and friends are deliberately out of
    scope, since a bundle's resource tree is not code and walking it would
    pull VM images and asset blobs into every scan.
    """
    sweep_roots = []
    if kind == "framework":
        versions_dir = os.path.join(start_dir, "Versions")
        if os.path.isdir(versions_dir):
            sweep_roots.append((versions_dir, True))
    else:
        sweep_roots.append((os.path.join(start_dir, "Contents", "MacOS"), True))
        # iOS-style layout keeps the code at the bundle root.
        sweep_roots.append((start_dir, False))
    for sweep_root, recurse in sweep_roots:
        if not os.path.isdir(sweep_root):
            continue

        def _walk(walk_root: str, recursive: bool) -> None:
            for root, dirs, files in os.walk(walk_root):
                # Deterministic traversal. A nested bundle is walked as a
                # bundle (roles, identity) rather than swept as loose tools,
                # so it is removed from the descent here.
                dirs[:] = sorted(dirs)
                for d in list(dirs):
                    full = os.path.join(root, d)
                    if is_macos_bundle(full):
                        dirs.remove(d)
                        _walk_embedded_bundle(full, binaries, top_dir, visited=visited, depth=depth)
                    elif d in _NON_CODE_DIRS:
                        # A framework's Versions tree carries its resource
                        # bundle, headers and module maps beside its code;
                        # .nib/.strings archive files are binary content and
                        # would pass the executable sniff, so they are pruned
                        # by name rather than collected as tools. App bundles
                        # do hide in Resources (Sparkle ships Autoupdate.app
                        # there), so bundles inside are still walked.
                        _walk_bundles_under(
                            os.path.join(root, d), binaries, top_dir, visited=visited, depth=depth
                        )
                        dirs.remove(d)
                for entry in sorted(files):
                    _add_binary(binaries, os.path.join(root, entry), "tool", top_dir)
                if not recursive:
                    break

        _walk(sweep_root, recurse)


def _walk_bundles_under(
    directory: str,
    binaries: list[dict],
    top_dir: str,
    *,
    visited: set[str] | None = None,
    depth: int = 0,
) -> None:
    """Walk any bundle directories directly or nested under ``directory``."""
    if not os.path.isdir(directory):
        return
    for root, dirs, _files in os.walk(directory):
        dirs[:] = sorted(dirs)
        for d in list(dirs):
            full = os.path.join(root, d)
            if is_macos_bundle(full):
                dirs.remove(d)
                _walk_embedded_bundle(full, binaries, top_dir, visited=visited, depth=depth)


def _walk_embedded_bundle(
    bundle_dir: str,
    binaries: list[dict],
    top_dir: str,
    *,
    visited: set[str] | None = None,
    depth: int = 0,
) -> None:
    """Walk one embedded bundle, attributing its binaries to the top bundle.

    Entered at most once per real path and never past ``_MAX_BUNDLE_DEPTH``, so
    a symlink cycle among embedded bundles cannot loop or explode the walk.
    """
    if visited is None:
        visited = set()
    real = os.path.realpath(bundle_dir)
    if real in visited or depth >= _MAX_BUNDLE_DEPTH:
        return
    visited.add(real)
    kind = bundle_kind(bundle_dir)
    embedded_info = _bundle_info(bundle_dir, kind)
    before = len(binaries)
    _walk_bundle(
        bundle_dir, kind, embedded_info, binaries, root=False, visited=visited, depth=depth + 1
    )
    # Entries produced by this sub-bundle carry its identity (real product
    # name and version, not the host app's) and a bundle_path relative to the
    # top-level bundle.
    for entry in binaries[before:]:
        for key in ("bundle_identifier", "bundle_version", "bundle_name"):
            if embedded_info.get(key):
                entry.setdefault(key, embedded_info[key])
        entry["bundle_path"] = os.path.relpath(entry["path"], top_dir).replace(os.sep, "/")


def find_macos_bundles(src: str, exclude=None) -> list[str]:
    """Discover top-level macOS bundle directories under ``src``.

    A bundle found inside another bundle is not reported — the walker above
    descends into embedded bundles itself, so reporting both would analyse
    every member twice. ``src`` itself may be a bundle.
    """
    if is_macos_bundle(src):
        return [os.path.abspath(src)]
    bundles: list[str] = []
    matcher = compile_excludes(exclude)
    for root, dirs, _files in os.walk(src):
        kept = []
        for d in sorted(dirs):
            full = os.path.join(root, d)
            if matcher.is_excluded(full, src):
                continue
            if full.lower().endswith(MACOS_BUNDLE_SUFFIXES):
                bundles.append(os.path.abspath(full))
            else:
                kept.append(d)
        # Do not descend into bundles; anything inside belongs to the bundle.
        dirs[:] = kept
    return bundles


def path_inside_any_bundle(file_path: str, bundle_dirs: list[str]) -> bool:
    """True when ``file_path`` lives inside one of the discovered bundles.

    Used to keep loose executables that directory discovery finds inside a
    bundle from also being analysed as top-level units beside the bundle
    unit that already covers them. Both sides are normalized to ``/``
    separators so the check holds when a real Windows walk produced ``\\``
    paths (or a report consumer compares against POSIX-spelled bundle paths).
    """
    normalized = file_path.replace("\\", "/")
    for bundle_dir in bundle_dirs:
        prefix = bundle_dir.replace("\\", "/").rstrip("/") + "/"
        if normalized.startswith(prefix):
            return True
    return False
