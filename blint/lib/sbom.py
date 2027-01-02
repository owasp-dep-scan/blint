import base64
import binascii
import hashlib
import os
import re
import shutil
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Literal, TextIO, cast
from urllib.parse import unquote

import orjson
from custom_json_diff.lib.utils import file_read, file_write
from packageurl import PackageURL
from rich.markup import escape as _rich_escape
from rich.progress import Progress

from blint.config import SYMBOL_DELIMITER, BlintOptions
from blint.cyclonedx.spec import (
    BomFormat,
    Component,
    ComponentEvidence,
    ComponentIdentityEvidence,
    CycloneDX,
    FieldModel,
    Hash,
    HashAlg,
    Lifecycles,
    Metadata,
    Method,
    Occurrence,
    Phase,
    Property,
    RefType,
    Scope,
    Technique,
    Tools,
    Type,
    Version,
)
from blint.db import (
    blintdb_fuzzy_layer_state,
    build_callgraph_canon_names,
    build_function_hash_index,
    build_symbol_source_map,
    detect_binaries_utilized,
    normalize_binary_name,
)
from blint.lib.android import (
    IDENTIFICATION_EVIDENCE,
    build_app_dex_callgraph,
    collect_app_metadata,
    framework_component,
)
from blint.lib.android_blintdb import screen_standalone_matches
from blint.lib.android_services import detect_services
from blint.lib.banners import detect_vendored_banners
from blint.lib.binary import is_wasm_file, parse
from blint.lib.binary_common import DEPS_SOURCE_BUNDLE, GO_DEVEL_VERSION
from blint.lib.binary_wasm import has_rust_crate_list, wasm_rust_metadata
from blint.lib.cab import is_cab_file, parse_cab
from blint.lib.clickonce import parse_clickonce
from blint.lib.embedded_ident import (
    BROTLI_FIX_STATE_RANK,
    DOTNET_RUNTIME_CPE,
    DOTNET_RUNTIME_PURL,
)
from blint.lib.exclude import relative_posix
from blint.lib.ios import collect_ios_app
from blint.lib.macos_bundle import collect_macos_bundle
from blint.lib.msi import parse_msi
from blint.lib.msix import MSIX_EXTENSIONS, collect_msix_detailed
from blint.lib.nuget_package import read_nupkg_nuspec
from blint.lib.office import (
    analyze_office_file,
    office_exe_type,
)
from blint.lib.parallel import (
    PoolStartupError,
    WorkerSpec,
    payload_as_state,
    run_pool,
    take_worker_logs,
)
from blint.lib.rust_audit import (
    AUDIT_SECTION,
    CRATES_IO,
    RUST_EVIDENCE_AUDITABLE,
    RUST_EVIDENCE_SOURCE_PATH,
)
from blint.lib.utils import (
    calculate_hashes,
    camel_to_snake,
    create_component_evidence,
    display_path,
    find_bom_files,
    get_version,
)
from blint.logger import LOG


def _overlay_purl_for(
    symbols_purl_map: dict | None, name: str, generic_purl: str
) -> str | None:
    """The build-BOM overlay purl for a file name, or None when it has no entry.

    The overlay holds unversioned ``pkg:nuget/<name>`` keys, so the lookup is
    tried under the generic purl and under the NuGet key.
    """
    if not symbols_purl_map:
        return None
    for key in (generic_purl, f"pkg:nuget/{name}"):
        if overlay := symbols_purl_map.get(key):
            return overlay
    return None


def default_parent(src_dirs: list[str], symbols_purl_map: dict | None = None) -> Component:
    """
    Creates a default parent Component object for the given source directories.

    Args:
        src_dirs (list[str]): A list of source directories.
        symbols_purl_map (dict): containing symbol name as the key and purl as the value

    Returns:
        Component: A Component object representing the default parent.
    """
    if not src_dirs:
        raise ValueError("No source directories provided")
    name = os.path.basename(src_dirs[0]) or os.path.dirname(src_dirs[0])
    version = None
    # Extract the name from the .rlib files
    if name.endswith(".rlib"):
        name = name.split("-")[0].removeprefix("lib")
    # W3.5: a `.dll` filename is not evidence of a NuGet package (ground
    # rule 11) — over corpus tiers 0/1/5, 217 of 219 `pkg:nuget` parents
    # produced here sat on native DLLs with no CLI header (`pkg:nuget/
    # python313`, `pkg:nuget/libcrypto-3`). The purl type here is now
    # always generic; a `pkg:nuget` purl comes only from evidence — the
    # CLI-header assembly identity for a managed file
    # (upgrade_parent_to_assembly_identity) or the `.nuspec` for a `.nupkg`
    # input (process_nupkg_file). The `.dll` basename still marks the
    # artifact kind, so the component type keeps following it.
    if name.endswith(".dll"):
        name = name.removesuffix(".dll")
        pkg_type = Type.library
    else:
        pkg_type = Type.application
    purl = PackageURL(type="generic", name=name).to_string()
    # A build BOM (`--src-dir-boms`) states real package identities, and
    # `populate_purl_lookup` keys them by unversioned `pkg:nuget/<name>`
    # only. Looking that map up under the generic purl computed above can
    # never hit, so the lookup is tried under both: the generic purl this
    # function produces, and the NuGet key the map actually holds. A hit
    # is evidence — a BOM naming the package — not a filename guess, which
    # is why it may still yield a `pkg:nuget` purl here.
    if overlay := _overlay_purl_for(symbols_purl_map, name, purl):
        purl = overlay
        pkg_type = Type.library
        if "@" in purl:
            version = purl.split("@")[-1]
    component = Component(type=pkg_type, name=name, version=version, purl=purl)
    component.bom_ref = RefType(purl)
    return component


def _is_file_record(symbol: dict) -> bool:
    """True for a symbol-table entry that names a file rather than a symbol."""
    return bool(symbol.get("debug_map_path")) or str(symbol.get("type", "")).upper() == "FILE"


class ScanPaths:
    """Names the scanned files by their paths below the scan root.

    A file given directly is named by its file name. When several files given
    directly have the same name, each is named by its path below the directory
    they have in common.
    """

    def __init__(self, roots: list[str]) -> None:
        bases: dict[str, None] = {}
        files: dict[str, set[str]] = {}
        for root in roots:
            absolute = os.path.abspath(root)
            if os.path.isfile(absolute):
                bases[os.path.dirname(absolute)] = None
                files.setdefault(os.path.basename(absolute), set()).add(absolute)
            else:
                bases[absolute] = None
        self._bases = list(bases)
        self._files: dict[str, str] = {}
        for paths in files.values():
            if len(paths) < 2:
                continue
            try:
                common = os.path.commonpath(paths)
            except ValueError:
                # Different drives: the paths have no directory in common.
                continue
            for path in paths:
                self._files[path] = relative_posix(path, common) or path

    def relative(self, path: str) -> str | None:
        """The forward-slash path below a scan root, or None outside of them."""
        absolute = os.path.abspath(path)
        if known := self._files.get(absolute):
            return known
        for base in self._bases:
            if relative := relative_posix(absolute, base):
                return relative
        return None


def relativize_scan_paths(components: list[Component], roots: list[str]) -> None:
    """Rewrite the scanned files' absolute paths as paths below the scan root.

    ``internal:srcFile`` properties, identity-evidence method values and
    occurrence locations name the file blint read. They become forward-slash paths relative to the scan
    root that holds the file, so a BOM does not carry the layout of the
    machine that built it. :class:`ScanPaths` describes the names of files
    given directly. A path outside every root (an extracted temporary copy,
    say) is left as it is.
    """
    scan_paths = ScanPaths(roots)

    def rel(value: str) -> str:
        if not isinstance(value, str) or not os.path.isabs(value):
            return value
        return scan_paths.relative(value) or value

    def visit(component: Component) -> None:
        for prop in component.properties or []:
            if prop.name == "internal:srcFile":
                prop.value = rel(prop.value)
        identities = component.evidence.identity if component.evidence else None
        if identities and not isinstance(identities, list):
            identities = [identities]
        for identity in identities or []:
            for method in identity.methods or []:
                if method.value:
                    method.value = rel(method.value)
        for occurrence in (component.evidence.occurrences if component.evidence else None) or []:
            if occurrence.location:
                occurrence.location = rel(occurrence.location)
        for child in component.components or []:
            visit(child)

    for component in components:
        visit(component)


def default_metadata(src_dirs: list[str]) -> Metadata:
    """
    Creates default metadata for SBOM generation.

    Args:
        src_dirs (list): A list of source directories.

    Returns:
        Metadata: A Metadata object for SBOM generation.
    """
    metadata = Metadata()
    metadata.timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # type: ignore[assignment]
    metadata.component = default_parent(src_dirs)
    metadata.tools = Tools(
        components=[
            Component(
                type=Type.application,
                author="OWASP Foundation",
                publisher="OWASP Foundation",
                group="owasp-dep-scan",
                name="blint",
                version=get_version(),
                purl=f"pkg:pypi/blint@{get_version()}",
            )
        ]
    )
    metadata.lifecycles = [Lifecycles(phase=Phase.post_build)]
    return metadata


def generate(
    blint_options: BlintOptions,
    exe_files: list[str],
    android_files: list[str],
    ios_files: list[str] | None = None,
    macos_bundles: list[str] | None = None,
) -> CycloneDX | Literal[False]:
    """
    Generates an SBOM for the given source directories.

    Args:
        blint_options (BlintOptions): A BlintOptions object containing the SBOM generation options.
        exe_files (list): Native binaries to analyse.
        android_files (list): Android app archives to analyse.
        ios_files (list): iOS/macOS app archives (``.ipa``) to analyse.
        macos_bundles (list): macOS bundle directories (``.app``/``.framework``/``.dSYM``).
    Returns:
        CycloneDX: Generated CycloneDX SBOM
    """
    ios_files = ios_files or []
    macos_bundles = macos_bundles or []
    # The run-level crypto registry is per-run scratch: a second generate()
    # in one process must not carry the first run's assets.
    from blint.lib import crypto_cbom

    crypto_cbom.clear_run_registry()
    if not android_files and not exe_files and not ios_files and not macos_bundles:
        return False
    symbols_purl_map: dict = {}
    if blint_options.src_dir_boms:
        symbols_purl_map = populate_purl_lookup(blint_options.src_dir_boms)
    # Package assemblies copied beside an app's `.deps.json` (a
    # framework-dependent build output) get their package identity from that
    # manifest. The index is kept apart from the source-BOM overlay: it only
    # ever names managed assemblies, never a native file that shares a stem
    # with the application, and a source BOM keeps precedence over it.
    deps_json_index = build_deps_json_index(exe_files)
    components = []
    dependencies = []
    dependencies_dict: dict[str, set] = {}
    # W6.1: the emitted document declares the requested spec version. blint
    # populates no CycloneDX 1.7-only field (see the W6.1 notes in
    # docs/METADATA.md), so a document declared 1.6 is exactly the 1.6 shape
    # and validates against the official 1.6 schema; 1.7 is the default.
    spec_version = getattr(blint_options, "sbom_spec_version", "1.7") or "1.7"
    sbom = CycloneDX(
        bomFormat=BomFormat.CycloneDX,
        specVersion=spec_version,
        version=1,
        serialNumber=f"urn:uuid:{uuid.uuid4()}",
    )
    sbom.metadata = default_metadata(blint_options.src_dir_image)
    programs = ProgramMerger(
        sbom, dependencies_dict, ScanPaths(list(blint_options.src_dir_image or []))
    )
    jobs = max(1, int(getattr(blint_options, "jobs", 1) or 1))
    with Progress(
        transient=True,
        redirect_stderr=True,
        redirect_stdout=True,
        refresh_per_second=1,
        disable=blint_options.quiet_mode,
    ) as progress:
        skipped_wasm = 0
        ran_parallel = False
        if exe_files and jobs > 1 and len(exe_files) > 1:
            try:
                skipped_wasm = _generate_exes_parallel(
                    blint_options,
                    exe_files,
                    sbom,
                    components,
                    programs,
                    symbols_purl_map,
                    progress,
                    deps_json_index,
                )
                ran_parallel = True
            except PoolStartupError as exc:
                # Parallelism must never be the reason an SBOM fails; the
                # merge happens only after the pool succeeds, so nothing has
                # been accumulated and the sequential loop below processes
                # every file.
                LOG.error(
                    f"Parallel SBOM generation unavailable ({exc}); falling back to sequential"
                )
        if not ran_parallel:
            task = progress.add_task(
                f"[green] Parsing {len(exe_files)} binaries",
                total=len(exe_files),
                start=True,
            )
            for exe in exe_files:
                if is_wasm_file(exe):
                    if is_skipped_wasm_file(exe, blint_options.wasm_sbom):
                        skipped_wasm += 1
                        continue
                    scratch = _scratch_sbom()
                    deps_updates: dict[str, set] = {}
                    components += process_wasm_file(
                        deps_updates, exe, scratch, blint_options.wasm_sbom
                    )
                    programs.add(exe, _drain_parent_components(scratch), deps_updates)
                    continue
                if exe.lower().endswith(".nupkg"):
                    # W3.5: a .nupkg is a package archive, not a binary —
                    # its identity comes from the .nuspec member, never
                    # from being parsed as a PE.
                    progress.update(
                        task,
                        description=f"Processing [bold]{_rich_escape(os.path.basename(exe))}[/bold]",
                        advance=1,
                    )
                    components += process_nupkg_file(dependencies_dict, exe, sbom)
                    continue
                if office_exe_type(exe):
                    progress.update(
                        task,
                        description=f"Processing [bold]{_rich_escape(os.path.basename(exe))}[/bold]",
                        advance=1,
                    )
                    refusals: list[str] = []
                    degradations: list[str] = []
                    office_block = analyze_office_file(exe, refusals, degradations)
                    parent = default_parent([exe])
                    parent.properties = [
                        Property(name="internal:srcFile", value=exe),
                        Property(name="internal:containerKind", value=office_exe_type(exe)),
                    ]
                    if office_block is None:
                        parent.properties.append(
                            Property(name="internal:office_refusal", value="office_parse_failed")
                        )
                    else:
                        if office_block.get("external_relationship_count"):
                            parent.properties.append(
                                Property(
                                    name="internal:officeExternalRelationships",
                                    value=str(office_block["external_relationship_count"]),
                                )
                            )
                        if office_block.get("vba_project_present"):
                            parent.properties.append(
                                Property(name="internal:officeVbaProject", value="present")
                            )
                        if (office_block.get("vba") or {}).get("vba_stomping_evidence"):
                            parent.properties.append(
                                Property(name="internal:officeVbaStompingEvidence", value="true")
                            )
                        if office_block.get("refusals"):
                            parent.properties.append(
                                Property(
                                    name="internal:office_refusals",
                                    value=", ".join(sorted(set(office_block["refusals"]))),
                                )
                            )
                    if not sbom.metadata.component.components:
                        sbom.metadata.component.components = []
                    _add_to_parent_component(sbom.metadata.component.components, parent)
                    continue
                if exe.lower().endswith(".application"):
                    progress.update(
                        task,
                        description=f"Processing [bold]{_rich_escape(os.path.basename(exe))}[/bold]",
                        advance=1,
                    )
                    components += process_clickonce_file(dependencies_dict, exe, sbom)
                    continue
                if exe.lower().endswith((".msi", ".msp")):
                    progress.update(
                        task,
                        description=f"Processing [bold]{_rich_escape(os.path.basename(exe))}[/bold]",
                        advance=1,
                    )
                    components += process_msi_file(dependencies_dict, exe, sbom)
                    continue
                if is_cab_file(exe):
                    progress.update(
                        task,
                        description=f"Processing [bold]{_rich_escape(os.path.basename(exe))}[/bold]",
                        advance=1,
                    )
                    components += process_cab_file(dependencies_dict, exe, sbom)
                    continue
                if exe.lower().endswith(MSIX_EXTENSIONS):
                    # W4.1: an MSIX/Appx package or bundle is a container —
                    # identity from its AppxManifest, members from the
                    # archive, never parsed as a bare PE.
                    progress.update(
                        task,
                        description=f"Processing [bold]{_rich_escape(os.path.basename(exe))}[/bold]",
                        advance=1,
                    )
                    components += process_msix_file(dependencies_dict, exe, sbom)
                    continue
                progress.update(
                    task,
                    description=f"Processing [bold]{_rich_escape(os.path.basename(exe))}[/bold]",
                    advance=1,
                )
                scratch = _scratch_sbom()
                deps_updates = {}
                components += process_exe_file(
                    deps_updates,
                    blint_options.deep_mode,
                    exe,
                    scratch,
                    blint_options.exports_prefix,
                    symbols_purl_map,
                    blint_options.use_blintdb,
                    blint_options.disassemble,
                    blint_options.sdk_path,
                    deps_json_index,
                )
                programs.add(exe, _drain_parent_components(scratch), deps_updates)
        if skipped_wasm:
            LOG.info(
                f"Skipped {skipped_wasm} wasm file(s) during SBOM generation; "
                "use --wasm-sbom to include Component Model interface dependencies"
            )
        if android_files:
            task = progress.add_task(
                f"[green] Parsing {len(android_files)} android apps",
                total=len(android_files),
                start=True,
            )
        for f in android_files:
            progress.update(task, description=f"Processing [bold]{_rich_escape(str(f))}[/bold]", advance=1)
            components += process_android_file(
                dependencies_dict,
                blint_options.deep_mode,
                f,
                sbom,
                use_blintdb=blint_options.use_blintdb,
            )
            # The package's crypto block: its signature schemes ride the
            # app component as per-binary assets, and the block registers
            # for the run-level assembly (an APK is a zip, so the
            # inventory reads the container alone).
            try:
                from blint.lib.crypto_algorithms import build_crypto_block
                from blint.lib.crypto_cbom import (
                    register_crypto_block,
                    signature_components,
                )

                apk_crypto = build_crypto_block(None, {"file_path": f})
                if apk_crypto:
                    register_crypto_block(f, apk_crypto)
                    components += signature_components(apk_crypto, f)
            except Exception as e:
                LOG.exception(f"Caught {type(e)}: {e} while building the crypto block for {f}.")
            if blint_options.disassemble:
                write_dex_callgraph(f, cast(str, blint_options.sbom_output))
        if ios_files:
            task = progress.add_task(
                f"[green] Parsing {len(ios_files)} iOS apps",
                total=len(ios_files),
                start=True,
            )
        for f in ios_files:
            progress.update(task, description=f"Processing [bold]{_rich_escape(str(f))}[/bold]", advance=1)
            components += process_ios_file(dependencies_dict, blint_options.deep_mode, f, sbom)
            if blint_options.disassemble:
                write_ios_callgraphs(f, cast(str, blint_options.sbom_output))
        if macos_bundles:
            task = progress.add_task(
                f"[green] Parsing {len(macos_bundles)} macOS bundles",
                total=len(macos_bundles),
                start=True,
            )
        for f in macos_bundles:
            progress.update(task, description=f"Processing [bold]{_rich_escape(str(f))}[/bold]", advance=1)
            components += process_macos_bundle_file(
                dependencies_dict, blint_options.deep_mode, f, sbom
            )
    if dependencies_dict:
        # sorted(), not list(): set iteration order depends on PYTHONHASHSEED,
        # so list(v) made the SBOM unreproducible across runs and machines —
        # and it was the one thing --jobs N had to reproduce bit-for-bit. A
        # dependency list has no meaningful order of its own, so sorting both
        # fixes that and makes the parallel merge order-independent.
        dependencies += [{"ref": k, "dependsOn": sorted(v)} for k, v in dependencies_dict.items()]
    # The cryptography assets: one algorithm component per identity with
    # the occurrences of every binary that named it, one library component
    # per identified crypto library, and the provides links between them.
    # Only evidence that names the algorithm becomes an asset.
    from blint.lib.crypto_cbom import crypto_components_for_run

    crypto_asset_components, crypto_provides = crypto_components_for_run()
    components += crypto_asset_components
    dependencies += crypto_provides
    relativize_scan_paths(
        [*components, sbom.metadata.component], list(blint_options.src_dir_image or [])
    )
    # Create the BOM file `blint_options.sbom_output` as well as return the generated BOM object
    return create_sbom(
        components,
        dependencies,
        blint_options.sbom_output,
        sbom,
        blint_options.deep_mode,
        symbols_purl_map,
    )


def _add_dependency_entry(dependencies: list[dict], ref: str, depends_on: list[str]) -> None:
    """Add the edges of ``ref``, to its entry if there is one.

    The BOM's root is named after the first input, so in a run over several
    files it has the bom-ref of the first program and shares its entry. Readers
    take one entry for each ref, and a second one would hide the first.
    """
    for entry in dependencies:
        if entry.get("ref") == ref and "dependsOn" in entry:
            merged = {*entry["dependsOn"], *depends_on} - {ref}
            entry["dependsOn"] = sorted(merged)
            return
    dependencies.append({"ref": ref, "dependsOn": depends_on})


def create_sbom(
    components: list[Component],
    dependencies: list[dict],
    output_file: str | TextIO | None,
    sbom: CycloneDX,
    deep_mode: bool,
    symbols_purl_map: dict,
) -> CycloneDX:
    """
    Creates a Software Bill-of-Materials (SBOM) with the provided components,
    dependencies, output file, and SBOM object.

    Args:
        components (list): A list of Component objects.
        dependencies (list): A list of dependencies.
        output_file (str): The path to the output BOM file.
        sbom (CycloneDX): The SBOM object representing the SBOM.
        deep_mode (bool): Flag indicating whether to perform deep analysis.
        symbols_purl_map (dict): containing symbol name as the key and purl as the value

    Returns:
        CycloneDX: CycloneDX object with trimmed components and dependencies
    """

    # Populate the components
    sbom.components = trim_components(components)
    # Deferred overlay drop: now that every component is known, an
    # AssemblyRef tagged as shadowed is removed only when the package
    # component it restates actually exists in this run; otherwise it
    # survives as the dependency's only representation.
    sbom.components, shadowed_refs = reconcile_shadowed_dotnet_components(sbom.components)
    if shadowed_refs:
        dependencies = [d for d in dependencies if d.get("ref") not in shadowed_refs]
        for d in dependencies:
            if isinstance(d.get("dependsOn"), list):
                d["dependsOn"] = [r for r in d["dependsOn"] if r not in shadowed_refs]
    # If we have only one parent component then promote it to metadata.component
    if sbom.metadata.component.components:
        if len(sbom.metadata.component.components) == 1:
            sbom.metadata.component = sbom.metadata.component.components[0]
        else:
            # sorted(), same reason as the dependencies_dict serialization
            # above: the component list arrives in directory-scan order, which
            # is not stable across platforms (Windows scandir order differs
            # from POSIX), and a dependsOn list has no meaningful order.
            root_depends_on = sorted(
                ac.bom_ref.model_dump(mode="python") for ac in sbom.metadata.component.components
            )
            _add_dependency_entry(
                dependencies,
                sbom.metadata.component.bom_ref.model_dump(mode="python"),
                root_depends_on,
            )
    # Populate the dependencies
    sbom.dependencies = dependencies
    LOG.debug(
        f"SBOM includes {len(sbom.components)} components and {len(sbom.dependencies)} dependencies"
    )
    if output_file is None:
        # The API's no-file mode: the document is returned, never written.
        pass
    elif output_file is sys.stdout:
        print(
            sbom.model_dump_json(
                indent=2,
                exclude_none=True,
                exclude_defaults=True,
                warnings=False,
                by_alias=True,
            )
        )
    else:
        output_file_str = cast(str, output_file)
        output_dir = os.path.dirname(output_file_str)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)

        file_write(
            output_file_str,
            sbom.model_dump_json(
                indent=None if deep_mode else 2,
                exclude_none=True,
                exclude_defaults=True,
                warnings=False,
                by_alias=True,
            ),
            log=LOG,
        )
        # file_write logs OSError at debug level and returns, so without this
        # check an unwritable destination looks like a successful run.
        if not os.path.isfile(output_file_str):
            LOG.error("Unable to write the SBOM to %s", output_file_str)
    return sbom


def purl_field(value: Any) -> str | None:
    """Coerce a purl version or qualifier value to a non-empty string.

    PackageURL normalizes versions and qualifier values by calling ``strip()`` on
    them, so a non-string raises AttributeError. Binary metadata routinely holds
    numbers here: LIEF reports an ELF symbol version auxiliary ``hash`` as an int.
    Returns None for values that should be omitted from the purl entirely.
    """
    if value is None or isinstance(value, bool):
        return None
    if not isinstance(value, str):
        value = str(value)
    value = value.strip()
    return value or None


def _generic_package_identity(purl: str | None) -> tuple[str, str] | None:
    """Identity of a pkg:generic purl as (name, version), or None.

    A homebrew formula name may carry its own versioned suffix (openssl@3);
    the suffix is part of the formula's identity, not a different project,
    so it is normalized away before comparing against a banner's plain
    library name. Anything that is not a generic purl with both a name and
    a version has no identity here and never merges.
    """
    if not purl or not purl.startswith("pkg:generic/"):
        return None
    try:
        parsed = PackageURL.from_string(purl)
    except ValueError:
        return None
    name = re.sub(r"@\d+$", "", parsed.name)
    return (name, parsed.version or "")


def _find_component_by_package_identity(
    components: list[Component], purl: str
) -> Component | None:
    """The component naming the same generic package+version as ``purl``.

    Used by the banner layer to corroborate instead of duplicating: the
    blintdb match for the same library carries qualifiers in its purl, so
    purl-string equality cannot see the overlap (F2a.2).
    """
    identity = _generic_package_identity(purl)
    if identity is None:
        return next((comp for comp in components if comp.purl == purl), None)
    for comp in components:
        if _generic_package_identity(getattr(comp, "purl", None)) == identity:
            return comp
    return None


def _purl_group_key(purl: str) -> tuple[str, str, str, str] | None:
    """Identity of a matched purl with the version dropped.

    Two blintdb rows for the same project at different versions (a Homebrew
    machine holding two kegs of openssl@3) group under one key, so their
    versions can be decided by artifact evidence rather than by score
    (F2a.3). Qualifiers stay in the key: the same name under a different
    tap or source hash is a different project row, not a version conflict.
    """
    try:
        parsed = PackageURL.from_string(purl)
    except ValueError:
        return None
    qualifiers = "&".join(f"{k}={v}" for k, v in sorted((parsed.qualifiers or {}).items()))
    return (parsed.type, parsed.namespace or "", parsed.name, qualifiers)


def _artifact_version_evidence(
    exe: str, metadata: dict, project_name: str, banner_result: dict | None = None
) -> dict[str, list[str]]:
    """Version-bearing evidence read from the artifact itself.

    Sources, as named evidence: the artifact path (a Cellar/vcpkg install
    path names the version it came from), the artifact's own ELF SONAME,
    and version banners naming the project under decision. The versions of
    *linked* dylibs are deliberately not evidence: they describe the
    artifact's dependencies, not the artifact, so a dependency whose
    version happens to equal a candidate would decide the wrong project.
    Evidence that matches no candidate contributes nothing — callers only
    let *matching* evidence separate candidates.
    """
    evidence: dict[str, list[str]] = {}
    if path_versions := sorted(set(re.findall(r"\d+\.\d+(?:\.\d+)+", str(exe)))):
        evidence["path"] = path_versions
    soname_versions = sorted(
        {
            version
            for entry in metadata.get("dynamic_entries") or []
            if isinstance(entry, dict) and entry.get("tag") == "SONAME"
            for version in re.findall(r"\d+\.\d+(?:\.\d+)+", str(entry.get("name") or ""))
        }
    )
    if soname_versions:
        evidence["soname"] = soname_versions
    if banner_result is None:
        banner_result = detect_vendored_banners(metadata)
    banner_versions = sorted(
        {
            identity[1]
            for banner in banner_result["banners"] + banner_result.get("mentions", [])
            if (identity := _generic_package_identity(banner.get("purl")))
            and identity[0] == project_name
            and identity[1]
        }
    )
    if banner_versions:
        evidence["banner"] = banner_versions
    return evidence


# Homebrew's revision suffix: a keg rebuilt without an upstream change is
# 1.3.1_1. The upstream version is what advisories and other evidence name.
HOMEBREW_REVISION_RE = re.compile(r"^(?P<version>.+)_(?P<revision>\d+)$")


def split_homebrew_revision(version: str | None) -> tuple[str | None, str | None]:
    """``(upstream version, revision)`` of a Homebrew keg version."""
    if version and (match := HOMEBREW_REVISION_RE.match(version)):
        return match.group("version"), match.group("revision")
    return version, None


def _comparable_version(version: str | None) -> str | None:
    """A version with any Homebrew revision dropped, for comparing evidence."""
    return split_homebrew_revision(version)[0]


def homebrew_upstream_purl(purl: str) -> tuple[str, str | None]:
    """A Homebrew blintdb purl with its keg revision moved out of the version.

    blint-db names a Homebrew row after the keg directory (zlib@1.3.1_1), but
    advisories and the artifact's own evidence name the upstream release.
    Returns the purl with the upstream version and the keg version it came
    from (cdxgen's pkg:brew version and osquery's homebrew_packages report
    the same keg version), or the purl unchanged and None. String surgery,
    as in ``_unversioned_purl``, so the rest of the purl stays as stored.
    """
    try:
        parsed = PackageURL.from_string(purl)
    except ValueError:
        return purl, None
    if (parsed.qualifiers or {}).get("package_manager") != "homebrew":
        return purl, None
    upstream, revision = split_homebrew_revision(parsed.version)
    if not revision:
        return purl, None
    base, sep, qualifiers = purl.partition("?")
    name_part, at, stored = base.rpartition("@")
    if not at or unquote(stored) != parsed.version:
        return purl, None
    return f"{name_part}@{upstream}{sep}{qualifiers}", parsed.version


def _unversioned_purl(purl: str) -> str | None:
    """The same purl with its version dropped, for an unresolved conflict.

    String surgery rather than a PackageURL round-trip: rebuilding a purl
    re-encodes names the database stored verbatim (a Homebrew formula name
    like openssl@3 becomes openssl%403), which would change the component
    identity the producer stated.
    """
    base, sep, qualifiers = purl.partition("?")
    if "@" not in base.rsplit("/", 1)[-1]:
        return None
    unversioned_base = base.rsplit("@", 1)[0]
    return unversioned_base + (sep + qualifiers if sep else "")


def _resolve_version_conflicts(
    detected: set[str], evidence_by_purl: dict, exe: str, metadata: dict
) -> tuple[set[str], dict[str, dict[str, str]]]:
    """Decide between several versions of one matched project (F2a.3).

    Version-bearing evidence from the artifact outranks match score: when
    exactly one candidate version appears in the artifact's own path,
    SONAME or a version banner naming the project, that version wins and the others are
    dropped. When the evidence cannot separate the candidates, neither
    version is emitted — the group collapses to one unversioned component
    carrying a blintdb_version_ambiguity property naming the candidates
    and the evidence consulted. Picking by score alone is what made a
    stale keg of openssl@3 outrank the installed one.

    Returns (detected set after resolution, property additions per purl).
    """
    notes: dict[str, dict[str, str]] = {}
    groups: dict[tuple, list[str]] = {}
    # One banner scan serves every group: it reads only the artifact.
    banner_result: dict | None = None
    for purl in detected:
        key = _purl_group_key(purl)
        if key is not None:
            groups.setdefault(key, []).append(purl)
    resolved = set(detected)
    for key, purls in groups.items():
        if len(purls) < 2:
            continue
        project_name = re.sub(r"@\d+$", "", key[2])
        if banner_result is None:
            banner_result = detect_vendored_banners(metadata)
        artifact_evidence = _artifact_version_evidence(
            exe, metadata, project_name, banner_result
        )
        evidence_values = {
            _comparable_version(v) for versions in artifact_evidence.values() for v in versions
        }
        versions = {}
        for purl in purls:
            try:
                versions[purl] = PackageURL.from_string(purl).version or ""
            except ValueError:
                versions[purl] = ""
        matching = {
            purl
            for purl, version in versions.items()
            if _comparable_version(version) in evidence_values
        }
        detail = {
            "candidates": ", ".join(
                f"{versions[purl]} (score {evidence_by_purl.get(purl, {}).get('score')})"
                for purl in sorted(purls)
            ),
            "evidence": "; ".join(f"{k}={','.join(v)}" for k, v in artifact_evidence.items())
            or "none",
        }
        if len(matching) == 1:
            kept = next(iter(matching))
            dropped = sorted(set(purls) - matching)
            resolved -= set(dropped)
            notes[kept] = {
                "blintdb_version_evidence": (
                    f"{detail['evidence']} separated {versions[kept]} from "
                    f"{', '.join(versions[p] for p in dropped)}"
                )
            }
            continue
        # Zero or several candidates match the artifact's evidence: emit
        # neither version. The unversioned component inherits the strongest
        # candidate's evidence block and records the ambiguity by name.
        strongest = max(
            purls, key=lambda p: evidence_by_purl.get(p, {}).get("score") or 0
        )
        ambiguous_purl = _unversioned_purl(strongest)
        if not ambiguous_purl:
            continue
        # An unversioned row of the same project may already be among the
        # candidates; it absorbs the versioned ones rather than letting
        # them all through.
        resolved -= set(purls)
        resolved.add(ambiguous_purl)
        if strongest in evidence_by_purl:
            evidence_by_purl.setdefault(ambiguous_purl, evidence_by_purl[strongest])
        notes[ambiguous_purl] = {
            "blintdb_version_ambiguity": (
                f"{detail['candidates']}; artifact evidence consulted: {detail['evidence']}"
            )
        }
    return resolved, notes


# blintdb project names an embedded identification corroborates, by the
# record's library: a database match on the same code gains the record's
# properties (the brotli fix state) instead of standing beside a duplicate.
EMBEDDED_BLINTDB_PROJECTS = {
    "brotli": {"brotli", "google-brotli"},
}


def _versioned_purl(purl: str | None, version: str | None) -> str | None:
    """``purl`` with ``version`` set, keeping its qualifiers in place."""
    if not purl or not version:
        return purl
    base, sep, rest = purl.partition("?")
    return f"{base}@{version}{sep}{rest}"


def _blintdb_component_for(components: list[Component], library: str | None) -> Component | None:
    """The blintdb-matched component naming the embedded record's library."""
    names = EMBEDDED_BLINTDB_PROJECTS.get(library or "")
    if not names:
        return None
    for comp in components:
        if not any(p.name == "internal:blintdb_attribution" for p in comp.properties or []):
            continue
        try:
            parsed = PackageURL.from_string(comp.purl or "")
        except ValueError:
            continue
        if re.sub(r"@\d+$", "", parsed.name) in names:
            return comp
    return None


def _is_own_library(install_name: str, project_binary_names) -> bool:
    """Whether a dylib's install name is one of the project's own libraries.

    The project's libraries are the binary names its blintdb rows hold, read
    the way blintdb matches names (``libbrotlidec.1.dylib`` is ``brotlidec``).
    """
    own = normalize_binary_name(install_name)
    return bool(own) and own in {
        normalize_binary_name(name) for name in project_binary_names or []
    }


def _exact_version_evidence(
    exe: str,
    metadata: dict,
    project_name: str,
    project_binary_names=None,
    banner_result: dict | None = None,
) -> dict[str, list[str]]:
    """Versions the artifact itself states for ``project_name``.

    Narrower than ``_artifact_version_evidence``: only sources that name the
    artifact's own version, so a disagreement with a database row is a real
    contradiction rather than a stray number in a directory name. The
    sources are a version banner naming the project, a Homebrew Cellar path
    naming the project's keg, and the dylib's own LC_ID_DYLIB
    current_version, which counts only when the dylib is one of the
    project's own libraries (``project_binary_names``): a dylib that embeds
    zlib says nothing about zlib's version.
    """
    evidence: dict[str, list[str]] = {}
    own_versions = sorted(
        {
            str(entry["version"])
            for entry in metadata.get("libraries") or []
            if isinstance(entry, dict)
            and entry.get("command") == "ID_DYLIB"
            and entry.get("version")
            and entry.get("version") != "0.0.0"
            and _is_own_library(str(entry.get("name") or ""), project_binary_names)
        }
    )
    if own_versions:
        evidence["dylib_current_version"] = own_versions
    if banner_result is None:
        banner_result = detect_vendored_banners(metadata)
    banner_versions = sorted(
        {
            identity[1]
            for banner in banner_result["banners"]
            if (identity := _generic_package_identity(banner.get("purl")))
            and identity[0] == project_name
            and identity[1]
        }
    )
    if banner_versions:
        evidence["banner"] = banner_versions
    if (homebrew := homebrew_install_identity(str(exe))) and homebrew[1]:
        formula, keg_version, _ = homebrew
        if re.sub(r"@\d+$", "", formula) == project_name:
            evidence["homebrew_keg"] = [keg_version]
    return evidence


# Evidence of the artifact's own version that can contradict a database row.
# A dylib's current_version only confirms one: even for the project's own
# library it is often an ABI number (libyaml-0.2.dylib is 3.9.0, pcre2 17.1.0,
# libssl.3.dylib 3.0.0) rather than the release.
ARTIFACT_IDENTITY_EVIDENCE = ("homebrew_keg",)


def _check_versions_against_artifact(
    detected: set[str],
    evidence_by_purl: dict,
    exe: str,
    metadata: dict,
    decided: set[str] | None = None,
) -> tuple[set[str], dict[str, dict[str, str]]]:
    """Keep a database version only where the artifact does not contradict it.

    A blintdb row's version is the version of the build that went into the
    database, not a fact about this artifact: a database holding only
    brotli 1.1.0 names every brotli it matches 1.1.0. Where the artifact is
    installed in the project's own Homebrew keg and no evidence equals the
    row's version, the component loses the version and records both, so
    the artifact's own evidence is never overridden. A banner, or the
    current_version of the project's own dylib, confirms a row
    (``artifact_evidence``) but never drops one.
    Every versioned blintdb component records its basis:
    ``artifact_evidence`` when the artifact agrees, ``database_row`` when
    only the row says so. ``decided`` names the purls the version-conflict
    pass already chose by artifact evidence; they are not checked again.
    """
    notes: dict[str, dict[str, str]] = {}
    resolved = set(detected)
    banner_result = detect_vendored_banners(metadata)
    for purl in sorted(detected):
        try:
            parsed = PackageURL.from_string(purl)
        except ValueError:
            continue
        if not parsed.version:
            continue
        if decided and purl in decided:
            notes[purl] = {"blintdb_version_basis": "artifact_evidence"}
            continue
        project_name = re.sub(r"@\d+$", "", parsed.name)
        evidence = _exact_version_evidence(
            exe,
            metadata,
            project_name,
            (evidence_by_purl.get(purl) or {}).get("matched_binary_names"),
            banner_result,
        )
        # A Homebrew revision (1.3.1_1) names the same upstream release.
        values = {_comparable_version(v) for versions in evidence.values() for v in versions}
        # A banner of another version can be a second copy of the library in
        # the same binary, and a dylib's current_version can be an ABI
        # number, so both confirm a row but never contradict one; the keg
        # the artifact is installed in can.
        identity_values = {
            v
            for key in ARTIFACT_IDENTITY_EVIDENCE
            for v in evidence.get(key, [])
        }
        stated = "; ".join(f"{k}={','.join(v)}" for k, v in evidence.items())
        if _comparable_version(parsed.version) in values:
            notes[purl] = {"blintdb_version_basis": "artifact_evidence"}
        elif not identity_values:
            notes[purl] = {"blintdb_version_basis": "database_row"}
        elif unversioned := _unversioned_purl(purl):
            resolved.discard(purl)
            resolved.add(unversioned)
            if purl in evidence_by_purl:
                evidence_by_purl.setdefault(unversioned, evidence_by_purl[purl])
            notes[unversioned] = {
                "blintdb_version_contradiction": (
                    f"database row {parsed.version}; artifact evidence {stated}"
                )
            }
    return resolved, notes


def format_abi_requirements(abi_analysis: dict) -> str:
    """Format the ABI floor each version provider imposes as one property line.

    Each entry reads ``PROVIDER>=min_version (N symbols)`` and, when the
    analysis recorded them, the imports that set the floor - so a reader can
    verify a surprising requirement instead of taking it on trust. These are
    requirements on the execution environment (interface versions), which is
    why they are a property on the binary's component and not components:
    see the F2a.4 note in process_exe_file.
    """
    parts = []
    for requirement in abi_analysis.get("requirements") or []:
        provider = requirement.get("provider") or ""
        if not provider:
            continue
        version = requirement.get("min_version") or "unversioned"
        entry = f"{provider}>={version} ({requirement.get('symbol_count', 0)} symbols)"
        if determining := requirement.get("determining_symbols"):
            entry += f" [set by {', '.join(determining[:4])}]"
        parts.append(entry)
    return "; ".join(parts)


def components_from_recovered_dependencies(recovered: list[dict]) -> list[Component]:
    """Create components for libraries the binary loads at runtime.

    These never appear in the dynamic dependency table, so without them a plugin
    host or a driver loader produces an SBOM that omits precisely the components
    that determine what it can do. They are marked optional because the binary
    runs without them, in a reduced form.

    Args:
        recovered (list[dict]): The ``recovered_dependencies`` metadata block.

    Returns:
        list[Component]: list of components
    """
    confidence_scores = {"high": 0.6, "medium": 0.4, "low": 0.2}
    lib_components: list[Component] = []
    for entry in recovered or []:
        name = entry.get("name") or ""
        if not name:
            continue
        # Strip the extension and version suffix so the component name matches
        # what a package ecosystem calls the library.
        base = name.split(".so")[0].removesuffix(".dylib").removesuffix(".dll")
        # W3.5: no `pkg:nuget` from a `.dll` filename here — this layer
        # knows a library name a binary loads at runtime, and a name is not
        # evidence of a package (ground rule 11). Only ELF producers feed
        # this list, so the branch was unreachable in practice; it is gone
        # on principle, with a negative fixture holding the property.
        purl = PackageURL(type="generic", name=base).to_string()
        comp = Component(
            type=Type.library,
            name=base,
            purl=purl,
            scope=Scope.optional,
            evidence=create_component_evidence(
                name, confidence_scores.get(entry.get("confidence"), 0.2)
            ),
            properties=[
                Property(name="internal:soname", value=name),
                Property(name="internal:load_kind", value="runtime"),
                Property(
                    name="internal:evidence",
                    value="; ".join(entry.get("evidence") or []),
                ),
            ],
        )
        comp.bom_ref = RefType(purl)
        lib_components.append(comp)
    return lib_components


# File-level states a merged component keeps at their weakest. Files without a
# place below a scan root, such as archive members, are one component for each
# file name; a patched copy must not hide an unpatched one.
WEAKEST_STATE_PROPERTIES = {
    "internal:brotli_block_switch_fix": BROTLI_FIX_STATE_RANK,
}


def merge_duplicate_file_state(existing: Component, duplicate: Component) -> None:
    """Fold a duplicate's file-level states into the component kept for both."""
    for name, rank in WEAKEST_STATE_PROPERTIES.items():
        new_value = next((p.value for p in duplicate.properties or [] if p.name == name), None)
        if new_value not in rank:
            continue
        current = next((p for p in existing.properties or [] if p.name == name), None)
        if current is None:
            existing.properties = (existing.properties or []) + [
                Property(name=name, value=new_value)
            ]
        elif current.value not in rank or rank[new_value] < rank[current.value]:
            current.value = new_value
    # Two files can carry one framework release: the children and the
    # identification evidence of either file belong to the component.
    known_refs = {child.bom_ref.root for child in existing.components or [] if child.bom_ref}
    if new_children := [
        child
        for child in duplicate.components or []
        if child.bom_ref and child.bom_ref.root not in known_refs
    ]:
        existing.components = (existing.components or []) + new_children
    known_evidence = {
        p.value for p in existing.properties or [] if p.name == IDENTIFICATION_EVIDENCE
    }
    if new_evidence := [
        p
        for p in duplicate.properties or []
        if p.name == IDENTIFICATION_EVIDENCE and p.value not in known_evidence
    ]:
        existing.properties = (existing.properties or []) + new_evidence


def _add_to_parent_component(
    metadata_components: list[Component], parent_component: Component
) -> None:
    for mc in metadata_components:
        if mc.bom_ref.model_dump(mode="python") == parent_component.bom_ref.model_dump(
            mode="python"
        ):
            merge_duplicate_file_state(mc, parent_component)
            return
    metadata_components.append(parent_component)


def _scratch_sbom() -> CycloneDX:
    """A throwaway CycloneDX scaffold for one unit of SBOM work.

    ``process_exe_file`` and ``process_wasm_file`` record the binary's parent
    component by appending to ``sbom.metadata.component.components``; pool
    workers hand each unit a private scaffold so the parent-side append (and
    its dedupe against the accumulated list) happens exactly once, at the
    unit's merge position, in submission order.
    """
    # Never serialized: components are drained into the parent document.
    # Declared 1.7 to match the default emit path.
    scratch = CycloneDX(
        bomFormat=BomFormat.CycloneDX,
        specVersion="1.7",
        version=1,
        serialNumber=f"urn:uuid:{uuid.uuid4()}",
    )
    scratch.metadata = Metadata()
    scratch.metadata.component = Component(type=Type.application, name="blint-scratch")
    return scratch


def _drain_parent_components(scratch: CycloneDX) -> list[Component]:
    """Return (and clear) the parent components a unit appended to its scratch."""
    components_list = scratch.metadata.component.components if scratch.metadata else None
    if not components_list:
        return []
    scratch.metadata.component.components = []
    return list(components_list)


def _drain_worker_crypto() -> dict[str, dict]:
    """The crypto blocks this worker registered, taken out for the envelope.

    A module-global registry dies with the pool worker, so the blocks
    travel in the result and the parent re-registers them.
    """
    from blint.lib.crypto_cbom import drain_registered_blocks

    return drain_registered_blocks()


def analyze_unit_sbom(file_path: str, state: dict[str, Any]) -> dict[str, Any]:
    """Process one file for the SBOM inside a pool worker.

    Parallel twin of the sequential ``generate()`` loop body: wasm inputs
    keep their skip/``--wasm-sbom`` handling, native inputs run the full
    ``process_exe_file``. The unit's components, its parent components,
    its dependency-graph updates and the crypto blocks it registered
    travel back as one envelope; the parent merges them at the unit's
    submission index, which keeps the component list, the metadata
    parent dedupe and the dependency dict insertion order identical to
    the sequential run. Exceptions are deliberately not caught here
    (``record_errors=False``): the sequential SBOM loop aborts the run on
    a bad binary, and so does the parent when it replays the exception
    at this unit's merge position.
    """
    if is_wasm_file(file_path):
        if is_skipped_wasm_file(file_path, state["wasm_sbom"]):
            return {
                "wasm": True,
                "skipped": True,
                "components": [],
                "parent_components": [],
                "deps_updates": {},
                "crypto_blocks": {},
                "logs": take_worker_logs(),
            }
        scratch = _scratch_sbom()
        deps_updates: dict[str, set] = {}
        components = process_wasm_file(deps_updates, file_path, scratch, state["wasm_sbom"])
        return {
            "wasm": True,
            "skipped": False,
            "components": components,
            "parent_components": _drain_parent_components(scratch),
            "deps_updates": {ref: sorted(refs) for ref, refs in deps_updates.items()},
            "crypto_blocks": _drain_worker_crypto(),
            "logs": take_worker_logs(),
        }
    scratch = _scratch_sbom()
    deps_updates: dict[str, set] = {}
    if file_path.lower().endswith(".nupkg"):
        # W3.5: same routing as the sequential loop — a .nupkg's identity
        # comes from its .nuspec member, not from PE parsing.
        components = process_nupkg_file(deps_updates, file_path, scratch)
        return {
            "wasm": False,
            "skipped": False,
            "components": components,
            "parent_components": _drain_parent_components(scratch),
            "deps_updates": {ref: sorted(refs) for ref, refs in deps_updates.items()},
            "crypto_blocks": _drain_worker_crypto(),
            "logs": take_worker_logs(),
        }
    components = process_exe_file(
        deps_updates,
        state["deep_mode"],
        file_path,
        scratch,
        state["exports_prefix"],
        state["symbols_purl_map"],
        state["use_blintdb"],
        state["disassemble"],
        state.get("sdk_path"),
        state.get("deps_json_index"),
    )
    return {
        "wasm": False,
        "skipped": False,
        "components": components,
        "parent_components": _drain_parent_components(scratch),
        "deps_updates": {ref: sorted(refs) for ref, refs in deps_updates.items()},
        "crypto_blocks": _drain_worker_crypto(),
        "logs": take_worker_logs(),
    }


def _merge_dependency_updates(
    dependencies_dict: dict[str, set], updates: dict[str, set] | dict[str, list]
) -> None:
    """Fold one unit's dependency-graph updates into the run's dict.

    Order is irrelevant here: ``generate()`` sorts every ``dependsOn`` list
    on the way out, so the merged sets need only hold the same members the
    sequential run would have accumulated.
    """
    for ref, deps in updates.items():
        dependencies_dict.setdefault(ref, set()).update(deps)


class ProgramMerger:
    """Adds the programs of a run to its BOM, one file after the other.

    Programs are named by their file name, so ``bin/tool`` and ``sbin/tool``
    would be one component with the dependencies of both. The first keeps the
    plain bom-ref. Each further one gets its path below the scan root as a
    fragment (``pkg:generic/tool#sbin/tool``), and ``internal:srcFile`` tells
    the path of all of them. The purl is the same for all.

    Only generic identities are kept apart. Files that share a package
    identity are copies of one artifact and stay one component. So do files
    from outside the scan roots, such as archive members, whose temporary
    paths mean nothing to a reader.
    """

    def __init__(
        self, sbom: CycloneDX, dependencies_dict: dict[str, set], scan_paths: ScanPaths
    ) -> None:
        self._parent = sbom.metadata.component
        self._dependencies = dependencies_dict
        self._scan_paths = scan_paths
        self._owners: dict[str, tuple[str, Component]] = {}

    def add(
        self, exe: str, programs: list[Component], updates: dict[str, set] | dict[str, list]
    ) -> None:
        """Add the program components and the dependency updates of one file."""
        if self._parent.components is None:
            self._parent.components = []
        updates = dict(updates)
        for program in programs:
            ref = program.bom_ref.root
            own_ref = self._own_ref(ref, exe, program)
            if own_ref != ref:
                program.bom_ref = RefType(own_ref)
                updates[own_ref] = updates.pop(ref, set())
            _add_to_parent_component(self._parent.components, program)
        _merge_dependency_updates(self._dependencies, updates)

    def _own_ref(self, ref: str, exe: str, program: Component) -> str:
        first_exe, first = self._owners.setdefault(ref, (exe, program))
        relative = self._scan_paths.relative(exe)
        if first_exe == exe or not ref.startswith("pkg:generic/") or not relative:
            return ref
        for file, component in ((first_exe, first), (exe, program)):
            present = {item.name for item in component.properties or []}
            if "internal:srcFile" not in present:
                component.properties = (component.properties or []) + [
                    Property(name="internal:srcFile", value=file)
                ]
        own_ref = f"{ref}#{relative}"
        number = 2
        while self._owners.setdefault(own_ref, (exe, program))[0] != exe:
            # Two scan roots that hold the same relative path.
            own_ref = f"{ref}#{relative}~{number}"
            number += 1
        return own_ref


def _generate_exes_parallel(
    blint_options: BlintOptions,
    exe_files: list[str],
    sbom: CycloneDX,
    components: list[Component],
    programs: "ProgramMerger",
    symbols_purl_map: dict,
    progress: Progress,
    deps_json_index: dict | None = None,
) -> int:
    """Run the per-binary SBOM work in a process pool; returns the count of
    wasm files skipped for lack of ``--wasm-sbom``.

    Results merge in submission order. A worker that dies hard while a
    binary was assigned to it raises here rather than dropping the binary
    silently: an SBOM missing a component is a wrong answer, and the
    sequential path would have died on the same binary too.
    """
    from blint.lib import crypto_cbom
    jobs = max(1, int(getattr(blint_options, "jobs", 1) or 1))
    spec = WorkerSpec(
        analyze=analyze_unit_sbom,
        setup=payload_as_state,
        payload={
            "deep_mode": blint_options.deep_mode,
            "exports_prefix": blint_options.exports_prefix,
            "symbols_purl_map": symbols_purl_map,
            "deps_json_index": deps_json_index or {},
            "use_blintdb": blint_options.use_blintdb,
            "disassemble": blint_options.disassemble,
            "wasm_sbom": blint_options.wasm_sbom,
            "sdk_path": blint_options.sdk_path,
        },
        unit_role="sbom",
        record_errors=False,
    )
    units = [(idx, f) for idx, f in enumerate(exe_files)]
    task = progress.add_task(
        f"[green] Parsing {len(exe_files)} binaries ({jobs} workers)",
        total=len(exe_files),
        start=True,
    )
    envelopes, hard_failures = run_pool(
        units,
        min(jobs, len(units)),
        spec,
        on_done=lambda _idx: progress.advance(task),
    )
    # process_exe_file initializes this list lazily on first append; the
    # merge does the same so parent components land identically.
    if not sbom.metadata.component.components:
        sbom.metadata.component.components = []
    skipped_wasm = 0
    for idx in range(len(exe_files)):
        if idx in hard_failures:
            raise RuntimeError(
                f"worker died while processing {exe_files[idx]}: {hard_failures[idx]}"
            )
        envelope = envelopes[idx]
        for level, message in envelope.get("logs") or []:
            LOG.log(level, message)
        if "exception" in envelope:
            # analyze_unit_sbom runs without its own per-unit isolation on
            # purpose: the sequential loop aborts the run on a bad binary,
            # and replaying the exception at this unit's merge position
            # reproduces exactly that.
            raise envelope["exception"]
        if envelope["wasm"]:
            if envelope["skipped"]:
                skipped_wasm += 1
            else:
                components += envelope["components"]
                programs.add(
                    exe_files[idx], envelope["parent_components"], envelope["deps_updates"]
                )
        else:
            components += envelope["components"]
            programs.add(exe_files[idx], envelope["parent_components"], envelope["deps_updates"])
            # The worker's crypto registrations die with its process, so
            # they travel in the envelope and land in the parent's
            # registry, where the run-level assembly reads them.
            if envelope.get("crypto_blocks"):
                crypto_cbom.register_crypto_blocks(envelope["crypto_blocks"])
            # No advance here: on_done already advanced the bar once per unit
            # as its result arrived. Advancing again would double-count.
            progress.update(
                task,
                description=f"Processed [bold]{_rich_escape(os.path.basename(exe_files[idx]))}[/bold]",
            )
    return skipped_wasm


def process_exe_file(
    dependencies_dict: dict[str, set],
    deep_mode: bool,
    exe: str,
    sbom: CycloneDX,
    export_prefixes: list[str] | None = None,
    symbols_purl_map: dict | None = None,
    use_blintdb: bool = False,
    disassemble: bool = False,
    sdk_path: str | None = None,
    deps_json_index: dict | None = None,
) -> list[Component]:
    """
    Processes an executable file, extracts metadata, and generates a Software Bill-of-Materials.

    Args:
        dependencies_dict (dict[str, set]): A dictionary of dependencies.
        deep_mode: A flag indicating whether to include deep analysis of the executable.
        exe: The path to the executable file.
        sbom: The CycloneDX SBOM object.
        export_prefixes (list): Prefixes to determine exported symbols.
        symbols_purl_map (dict): containing symbol name as the key and purl as the value
        use_blintdb (bool): should blintdb be used to improve component identification
        disassemble (bool): whether to disassemble native binaries.
        sdk_path (str): optional Apple SDK root whose .tbd stubs attribute and
            confirm Mach-O imports (the --sdk-path option).
        deps_json_index (dict): package identities named by the ``.deps.json``
            files beside the scanned binaries (``build_deps_json_index``).

    Returns:
        list[Component]: The updated list of components.

    """
    if is_wasm_file(exe):
        return []
    from blint.lib.crypto_cbom import (
        link_crypto_crates,
        link_crypto_libraries,
        register_crypto_block,
        signature_components,
    )

    export_prefixes = export_prefixes or []
    metadata: dict[str, Any] = parse(exe, disassemble=disassemble, sdk_path=sdk_path)
    parent_component: Component = default_parent([exe], symbols_purl_map)
    parent_component.properties = []
    # W3.5: a managed file's identity comes from its CLI header, not its
    # filename — the same evidence rule that removed the `.dll`-to-nuget
    # heuristic from default_parent. Files with a CLI header but no stated
    # assembly identity (apphosts, single-file bundles, unreadable streams)
    # keep the generic parent: the purl states only what blint can back.
    dotnet_metadata = metadata.get("dotnet") or {}
    if (assembly := dotnet_metadata.get("assembly") or {}).get("name"):
        upgrade_parent_to_assembly_identity(
            parent_component,
            assembly,
            symbols_purl_map,
            deps_json_index,
            exe,
            metadata_file_version(metadata),
        )
    else:
        upgrade_parent_to_original_filename(parent_component, metadata, symbols_purl_map)
    add_signer_evidence(parent_component, metadata)
    if assemblyref_state := dotnet_assemblyref_state(dotnet_metadata):
        parent_component.properties.append(
            Property(name="internal:dotnet_assemblyref_state", value=assemblyref_state)
        )
    lib_components: list[Component] = []
    for prop in (
        "binary_type",
        "magic",
        "class",
        "platform",
        "minos",
        "interpreter",
        "dylinker",
        "machine_type",
        "sdk",
        "uuid",
        "cpu_type",
        "flags",
        "relro",
        "is_pie",
        "is_reproducible_build",
        "has_nx",
        "static",
        "characteristics",
        "dll_characteristics",
        "subsystem",
        "is_gui",
        "is_driver",
        "is_dotnet",
        "major_linker_version",
        "minor_linker_version",
        "major_operating_system_version",
        "minor_operating_system_version",
    ):
        if metadata.get(prop):
            value = str(metadata.get(prop))
            if isinstance(metadata.get(prop), bool):
                value = value.lower()
            if value:
                parent_component.properties.append(Property(name=f"internal:{prop}", value=value))
    # A driver's control codes and the device object they are reached through are
    # the part of its attack surface a consumer of the SBOM most needs, and they
    # are lost entirely if only the `is_driver` flag is carried across.
    if driver_ioctls := metadata.get("driver_ioctls"):
        if codes := [entry["code"] for entry in driver_ioctls.get("ioctls", [])]:
            parent_component.properties.append(
                Property(name="internal:driver_ioctl_codes", value=", ".join(codes))
            )
    for key, values in (metadata.get("driver_interface") or {}).items():
        parent_component.properties.append(
            Property(name=f"internal:{key}", value=", ".join(values))
        )
    if metadata.get("notes"):
        for note in metadata.get("notes"):
            if note.get("version"):
                parent_component.properties.append(
                    Property(name=f"internal:{note.get('type')}", value=note.get("version"))
                )
    # For PE, resources could have a dict called version_metadata with interesting properties
    if metadata.get("resources"):
        version_metadata = metadata.get("resources").get("version_metadata")
        if version_metadata and isinstance(version_metadata, dict):
            for vk, vv in version_metadata.items():
                parent_component.properties.append(
                    Property(name=f"internal:{camel_to_snake(vk)}", value=vv)
                )
    if deep_mode:
        symbols_version: list[dict] = metadata.get("symbols_version", [])
        abi_analysis: dict = metadata.get("abi_analysis") or {}
        # F2a.4: the ABI floor each version provider imposes (GLIBC_2.38,
        # GLIBCXX_3.4.32, ...) is a requirement the binary places on its
        # execution environment, not a software artifact the binary is
        # composed of, so it is recorded as properties on the binary's own
        # component and never emitted as a component. A components[] entry
        # asserts an artifact identity (name@version) that vulnerability
        # matching consumes; the version in an ABI floor is an *interface*
        # version - the installed libc answering GLIBC_2.38 imports is the
        # distro's 2.41, not "libc 2.38" - so a pkg:generic/gnu/libc@2.38
        # component claims an identity no artifact has and mis-matches
        # advisories in both directions. The requirement itself is real and
        # stays, as internal:abi_* properties plus the raw interface list in
        # internal:symbols_version.
        lib_components += components_from_recovered_dependencies(
            metadata.get("recovered_dependencies")
        )
        for prop_name, prop_value in (
            ("abi_libc", abi_analysis.get("libc")),
            ("abi_min_glibc_version", abi_analysis.get("min_glibc_version")),
            (
                "abi_portability_notes",
                " ".join(abi_analysis.get("portability_notes") or []),
            ),
            ("abi_requirements", format_abi_requirements(abi_analysis)),
        ):
            if prop_value:
                parent_component.properties.append(
                    Property(name=f"internal:{prop_name}", value=str(prop_value))
                )
        if symbols_version:
            parent_component.properties.append(
                Property(
                    name="internal:symbols_version",
                    value=", ".join([f["name"] for f in symbols_version]),
                )
            )
        if link_hygiene := metadata.get("link_hygiene"):
            # A declared dependency nothing imports from still lands in every
            # downstream inventory and vulnerability match, so the SBOM is the
            # right place to say which ones they are.
            if unused := link_hygiene.get("unused_dependencies"):
                parent_component.properties.append(
                    Property(
                        name="internal:unused_dependencies",
                        value=", ".join(entry["name"] for entry in unused),
                    )
                )
            if undeclared := link_hygiene.get("undeclared_dependencies"):
                parent_component.properties.append(
                    Property(
                        name="internal:undeclared_dependencies",
                        value=", ".join(entry["name"] for entry in undeclared),
                    )
                )
        if link_closure := metadata.get("link_closure"):
            # A closure that does not resolve is a deployment fact the SBOM
            # consumer cannot recover from the component list alone.
            if missing := link_closure.get("missing"):
                parent_component.properties.append(
                    Property(
                        name="internal:missing_dependencies",
                        value=", ".join(entry["name"] for entry in missing),
                    )
                )
            if link_closure.get("unresolved_symbol_count"):
                parent_component.properties.append(
                    Property(
                        name="internal:unresolved_symbol_count",
                        value=str(link_closure["unresolved_symbol_count"]),
                    )
                )

        internal_functions = sorted(
            {
                f["name"]
                for f in metadata.get("functions", [])
                if not any(f["name"].startswith(p) for p in export_prefixes)
            }
        )
        if internal_functions:
            parent_component.properties.append(
                Property(
                    name="internal:functions",
                    value=SYMBOL_DELIMITER.join(internal_functions),
                )
            )
        export_functions = sorted(
            {
                f["name"]
                for f in metadata.get("functions", [])
                if any(f["name"].startswith(p) for p in export_prefixes)
            }
        )
        if export_functions:
            parent_component.properties.append(
                Property(
                    name="internal:export_functions",
                    value=SYMBOL_DELIMITER.join(export_functions),
                )
            )
        # File records of the debug map (ELF STT_FILE, Mach-O N_SO/N_OSO)
        # name source and object files on the build machine; they are not
        # symbols and stay out of the BOM.
        symtab_entries = [
            f for f in metadata.get("symtab_symbols", []) if f and not _is_file_record(f)
        ]
        symtab_symbols = sorted(
            {
                f["name"]
                for f in symtab_entries
                if not any(f["name"].startswith(p) for p in export_prefixes)
            }
        )
        if symtab_symbols:
            parent_component.properties.append(
                Property(
                    name="internal:symtab_symbols",
                    value=SYMBOL_DELIMITER.join(symtab_symbols),
                )
            )
        exported_symtab_symbols = sorted(
            {
                f["name"]
                for f in symtab_entries
                if any(f["name"].startswith(p) for p in export_prefixes)
            }
        )
        if exported_symtab_symbols:
            parent_component.properties.append(
                Property(
                    name="internal:exported_symtab_symbols",
                    value=SYMBOL_DELIMITER.join(exported_symtab_symbols),
                )
            )
        all_imports = sorted(
            {
                f["name"]
                for f in metadata.get("imports", [])
                if f and not any(f["name"].startswith(p) for p in export_prefixes)
            }
        )
        if all_imports:
            parent_component.properties.append(
                Property(
                    name="internal:imports",
                    value=SYMBOL_DELIMITER.join(all_imports),
                )
            )
        all_exports = sorted(
            {
                f["name"]
                for f in metadata.get("imports", [])
                if any(f["name"].startswith(p) for p in export_prefixes)
            }
        )
        if all_imports:
            parent_component.properties.append(
                Property(
                    name="internal:exports",
                    value=SYMBOL_DELIMITER.join(all_exports),
                )
            )
        dynamic_symbols = sorted(
            {
                f["name"]
                for f in metadata.get("dynamic_symbols", [])
                if f and not any(f["name"].startswith(p) for p in export_prefixes)
            }
        )
        if dynamic_symbols:
            parent_component.properties.append(
                Property(
                    name="internal:dynamic_symbols",
                    value=SYMBOL_DELIMITER.join(dynamic_symbols),
                )
            )

        exported_dynamic_symbols = sorted(
            {
                f["name"]
                for f in metadata.get("dynamic_symbols", [])
                if f and any(f["name"].startswith(p) for p in export_prefixes)
            }
        )
        if exported_dynamic_symbols:
            parent_component.properties.append(
                Property(
                    name="internal:exported_dynamic_symbols",
                    value=SYMBOL_DELIMITER.join(exported_dynamic_symbols),
                )
            )

    if use_blintdb:
        LOG.debug("Utilizing blintdb v4 for SBOM component matching")
        symbol_source_map = build_symbol_source_map(metadata)
        function_hash_index = build_function_hash_index(metadata)
        callgraph_canon_names = build_callgraph_canon_names(metadata)
        binaries_detected, binary_evidence = detect_binaries_utilized(
            symbol_source_map=symbol_source_map,
            function_hash_index=function_hash_index,
            callgraph_canon_names=callgraph_canon_names,
            binary_metadata=metadata,
        )
        # A BoringSSL record contradicts an openssl match on the same bytes,
        # and the TLS provider shape refuses one without OpenSSL 3's names.
        binaries_detected, superseded, refused_soname = screen_standalone_matches(
            metadata, binaries_detected, binary_evidence
        )
        if superseded:
            parent_component.properties.append(
                Property(
                    name="internal:blintdb_superseded_by_framework",
                    value="; ".join(superseded),
                )
            )
        if refused_soname:
            parent_component.properties.append(
                Property(name="internal:blintdb_refused_provider_shape", value=refused_soname)
            )
        if binaries_detected:
            LOG.debug(f"Found {len(binaries_detected)} possible component matches for {exe}.")
            # F2a.3: when the database holds several versions of the same
            # project (two kegs of a formula), artifact evidence decides
            # between them or the conflict collapses to one unversioned
            # component with an ambiguity property — score never picks a
            # version the artifact did not come from.
            binaries_detected, version_notes = _resolve_version_conflicts(
                binaries_detected, binary_evidence, exe, metadata
            )
            # A database row never overrides the version the artifact
            # states for itself; see _check_versions_against_artifact.
            binaries_detected, basis_notes = _check_versions_against_artifact(
                binaries_detected,
                binary_evidence,
                exe,
                metadata,
                decided={
                    purl
                    for purl, note in version_notes.items()
                    if "blintdb_version_evidence" in note
                },
            )
            for purl, note in basis_notes.items():
                version_notes.setdefault(purl, {}).update(note)
        else:
            version_notes = {}
            LOG.debug(f"Unable to identify a blintdb match for {exe}.")
        for binary_purl in sorted(binaries_detected):
            evidence = binary_evidence.get(binary_purl, {})
            evidence_metadata = {
                "blintdb_project_name": evidence.get("project_name"),
                "blintdb_score": evidence.get("score"),
                "blintdb_matched_binary_count": evidence.get("matched_binary_count"),
                "blintdb_matched_binary_name_count": evidence.get("matched_binary_name_count"),
                "blintdb_matched_binary_names": evidence.get("matched_binary_names", []),
                "blintdb_binary_name_match": evidence.get("binary_name_match"),
                "blintdb_matched_symbol_count": evidence.get("matched_symbol_count"),
                "blintdb_matched_symbol_sources": evidence.get("matched_symbol_sources", []),
                "blintdb_matched_symbols": evidence.get("matched_symbols", []),
                "blintdb_matched_instruction_hash_count": evidence.get(
                    "matched_instruction_hash_count"
                ),
                "blintdb_matched_instruction_hashes": evidence.get(
                    "matched_instruction_hashes", []
                ),
                "blintdb_matched_assembly_hash_count": evidence.get("matched_assembly_hash_count"),
                "blintdb_matched_assembly_hashes": evidence.get("matched_assembly_hashes", []),
                # The similarity-hash evidence keys follow the same contract as
                # the exact-hash keys above: always present on a matched
                # component, zero when the layer did not contribute.
                # blintdb_fuzzy_layer names why — a v2 database, unpopulated
                # columns, or a run without disassembly must read as its own
                # state instead of a bare zero.
                "blintdb_matched_fuzzy_hash_count": evidence.get("matched_fuzzy_hash_count"),
                "blintdb_matched_fuzzy_hashes": evidence.get("matched_fuzzy_hashes", []),
                "blintdb_matched_cfg_hash_count": evidence.get("matched_cfg_hash_count"),
                "blintdb_matched_cfg_hashes": evidence.get("matched_cfg_hashes", []),
                "blintdb_matched_import_hash_count": evidence.get("matched_import_hash_count"),
                "blintdb_matched_import_hashes": evidence.get("matched_import_hashes", []),
                "blintdb_fuzzy_layer": blintdb_fuzzy_layer_state(metadata=metadata),
                "blintdb_matched_callgraph_count": evidence.get("matched_callgraph_count"),
                "blintdb_matched_callgraph_functions": evidence.get(
                    "matched_callgraph_functions", []
                ),
                # blintdb_attribution names the evidence layer that earned this
                # component its place: whole_binary (symbols/hashes matched at
                # binary granularity), member (static-archive member evidence
                # from the member layer), or whole_binary+member (both layers
                # independently agree). A reader can therefore tell a member-
                # level attribution from a whole-binary one without consulting
                # the per-layer states.
                "blintdb_attribution": evidence.get("blintdb_attribution", "whole_binary"),
                # Member-layer keys exist only when the archive-member layer
                # fired for this component; a component attributed purely from
                # whole-binary evidence carries none of them.
                "blintdb_member_layer": evidence.get("blintdb_member_layer"),
                "blintdb_matched_member_count": evidence.get("blintdb_matched_member_count"),
                "blintdb_member_names": [
                    member["member_name"] for member in evidence.get("blintdb_members", [])
                ],
                "blintdb_member_details": [
                    f"{member['member_name']} coverage={member['member_coverage']}"
                    f" fuzzy={member['matched_fuzzy_hash_count']}"
                    f" exact={member['matched_exact_hash_count']}"
                    f" contiguity={member['contiguity_ratio']}"
                    f" qualification={member['qualification']}"
                    for member in evidence.get("blintdb_members", [])
                ],
                # F2a.3 resolution notes: which artifact evidence separated
                # a version conflict, or the recorded ambiguity when none did.
                **(version_notes.get(binary_purl) or {}),
            }
            component_purl, keg_version = homebrew_upstream_purl(binary_purl)
            if keg_version:
                evidence_metadata["homebrew_pkg_version"] = keg_version
            comp = create_dynamic_component(
                {"purl": component_purl, "tag": "NEEDED"},
                exe,
                {
                    key: value
                    for key, value in evidence_metadata.items()
                    if value not in (None, [], "")
                },
            )
            lib_components.append(comp)

    # Vendored-source banners: version strings a vendored copy leaves in
    # the binary. An evidence layer independent of blintdb — a banner claims
    # library and version directly — so it runs regardless of --use-blintdb.
    # A banner hit on a library blintdb already attributed corroborates that
    # component instead of emitting a duplicate. The comparison is by
    # package identity (type + name + version), not by purl string: a
    # blintdb match carries qualifiers the banner purl never has
    # (?source_hash=..., ?package_manager=homebrew&tap=...), and a homebrew
    # formula name may carry its own versioned suffix (openssl@3) — an exact
    # string compare leaves a second, unqualified component beside the
    # match (F2a.2: zlib/libpng/openssl@3 each broke the small-corpus
    # validator that way).
    banner_result = detect_vendored_banners(metadata)
    for banner in banner_result["banners"]:
        banner_evidence = {
            "vendored_banner_layer": banner_result["state"],
            "vendored_attribution": "vendored_banner",
            "vendored_banner": banner["banner"],
            # How the string claim was corroborated: symbols from the
            # library's own API defined in this artifact (0 is the stripped
            # case, where the banner itself is the only witness left).
            "vendored_banner_api_symbols": str(banner.get("api_symbol_count", 0)),
        }
        existing = _find_component_by_package_identity(lib_components, banner["purl"])
        if existing is not None:
            for key, value in banner_evidence.items():
                existing.properties.append(Property(name=f"internal:{key}", value=value))
            if banner.get("cpe") and not existing.cpe:
                existing.cpe = banner["cpe"]
        else:
            # Name and version come from the purl, the same way every other
            # dynamic component derives them.
            banner_component = create_dynamic_component(
                {"purl": banner["purl"], "tag": "NEEDED"},
                exe,
                banner_evidence,
            )
            if banner.get("cpe"):
                banner_component.cpe = banner["cpe"]
            lib_components.append(banner_component)
    # Embedded code that leaves no version banner (blint.lib.embedded_ident):
    # the brotli decoder with its CVE-2026-111497 fix state, and the .NET
    # runtime pack. What a record says about this file's copy (the fix state,
    # the stamped file version, the evidence) rides the file's own component.
    # The library component the file depends on is shared by every file that
    # embeds the same library and carries nothing of any one copy, so a
    # directory scan keeps a patched copy apart from an unpatched one.
    for embedded in metadata.get("embedded_libraries") or []:
        embedded_purl = _versioned_purl(embedded.get("purl"), embedded.get("version"))
        if not embedded_purl:
            continue
        library = embedded.get("library") or ""
        file_properties = {
            # Evidence values are comma lists themselves, so entries are
            # joined with "; " rather than the default ", ".
            "embedded_evidence": f"{library}: "
            + "; ".join(
                f"{item.get('what')}: {item.get('value')}"
                for item in embedded.get("evidence") or []
            ),
            **(embedded.get("properties") or {}),
        }
        for key, value in file_properties.items():
            parent_component.properties.append(Property(name=f"internal:{key}", value=str(value)))
        if any(comp.purl == embedded_purl for comp in lib_components) or _blintdb_component_for(
            lib_components, library
        ):
            # A banner or blintdb match already names the library this file
            # depends on.
            continue
        embedded_component = create_dynamic_component(
            {"purl": embedded_purl, "tag": "NEEDED"},
            exe,
            {"vendored_attribution": "embedded_identification"},
        )
        embedded_component.bom_ref = RefType(unquote(embedded_purl))
        if embedded.get("cpe"):
            embedded_component.cpe = embedded["cpe"]
        lib_components.append(embedded_component)
    # The framework or runtime an ELF file is (blint.lib.framework_ident): the
    # component an Android app's copy of the same library gets, with the same
    # nested children. An app's library is known only through its app, so
    # there it takes the file's place; here the file is what was scanned, so
    # the file keeps its component and depends on the framework.
    crypto_block = metadata.get("crypto")
    for record in metadata.get("frameworks") or []:
        if (framework := framework_component(record, exe)) is None:
            continue
        if crypto_block:
            crypto_block = link_crypto_libraries(crypto_block, framework)
        lib_components.append(framework)
    # Banner-shaped strings the artifact's symbols do not corroborate are
    # mentions, not dependencies (F2b.2: assetutil's stale "deflate 1.2.5"
    # while linking libz.1.dylib at 1.2.12). Recorded on the parent so the
    # gap is visible without asserting a component the code cannot back.
    if banner_mentions := banner_result.get("mentions"):
        parent_component.properties.append(
            Property(
                name="internal:vendored_banner_mentions",
                value="; ".join(
                    f"{mention['purl']} ("
                    + (
                        mention.get("reason")
                        or f"string only; no {mention['library']} API symbols defined in "
                        "this artifact"
                    )
                    + ")"
                    for mention in banner_mentions
                ),
            )
        )

    # A dylib's own LC_ID_DYLIB install name and version describe this
    # artifact, not something it links, so they ride the parent component.
    for entry in metadata.get("libraries") or []:
        if isinstance(entry, dict) and entry.get("command") == "ID_DYLIB":
            for key, value in (
                ("dylib_install_name", entry.get("name")),
                ("dylib_current_version", entry.get("version")),
            ):
                if value:
                    parent_component.properties.append(
                        Property(name=f"internal:{key}", value=str(value))
                    )
    if not sbom.metadata.component.components:
        sbom.metadata.component.components = []
    # Automatically promote application dependencies to the parent. Filter out any components with empty properties, as these are unparseable blobs.
    if parent_component.type == Type.application and len(parent_component.properties):
        _add_to_parent_component(sbom.metadata.component.components, parent_component)
    # Library dependencies such as .dll could be moved to lib_components
    elif parent_component.type == Type.library:
        lib_components.append(parent_component)
    if metadata.get("libraries"):
        for entry in metadata.get("libraries"):
            if entry.get("command") == "ID_DYLIB":
                # The artifact itself, recorded on the parent above.
                continue
            comp = create_library_component(entry, exe)
            lib_components.append(comp)
    if metadata.get("dynamic_entries"):
        for entry in metadata["dynamic_entries"]:
            comp = create_dynamic_component(entry, exe)
            lib_components.append(comp)
    # Convert libraries and targets from dotnet binaries
    if metadata.get("dotnet_dependencies_source") == DEPS_SOURCE_BUNDLE:
        lib_components = merge_dotnet_bundle_components(
            lib_components, metadata["dotnet_dependencies"], dependencies_dict, exe
        )
    elif metadata.get("dotnet_dependencies"):
        pe_components = process_dotnet_dependencies(
            metadata.get("dotnet_dependencies"), dependencies_dict
        )
        lib_components += pe_components
    # W3.1: managed assemblies declare their dependencies in the CLI
    # metadata AssemblyRef table; each becomes a pkg:nuget component. The
    # block is absent for native files and for assemblies whose metadata
    # could not be read — never an empty list that reads as "no deps".
    if metadata.get("dotnet", {}).get("assembly_refs"):
        lib_components = merge_dotnet_assembly_ref_components(
            lib_components,
            metadata["dotnet"]["assembly_refs"],
            metadata.get("dotnet_dependencies"),
            symbols_purl_map,
            deps_json_index,
            exe,
        )
    # Convert go dependencies
    if metadata.get("go_dependencies"):
        go_components = process_go_dependencies(metadata.get("go_dependencies") or {})
        lib_components += go_components
    # Convert go formulation section
    for k, v in metadata.get("go_formulation", {}).items():
        parent_component.properties.append(
            Property(
                name=f"internal:{camel_to_snake(k)}",
                value=str(v).strip(),
            )
        )
    # Convert rust dependencies
    rust_components, indirect_crates = add_rust_crates(
        metadata, parent_component, dependencies_dict, exe
    )
    lib_components += rust_components
    if crypto_block and rust_components:
        crypto_block = link_crypto_crates(crypto_block, rust_components)
    # Convert the SBOM a GraalVM native image embeds behind its sbom symbol
    if metadata.get("graalvm_sbom"):
        graalvm_components = process_graalvm_sbom_dependencies(
            metadata.get("graalvm_sbom"), dependencies_dict, exe
        )
        lib_components += graalvm_components
    # The crypto metadata block joins the run-level cryptography assembly:
    # generate() builds the algorithm assets, library components and the
    # provides links once every binary has registered, so an algorithm
    # seen in several binaries is one asset with every occurrence. The
    # signature assets are per-binary (each file carries its own), so
    # they join this binary's components and ride the parent link.
    if crypto_block:
        register_crypto_block(exe, crypto_block)
        lib_components += signature_components(crypto_block, exe)
    if lib_components:
        track_dependency(
            dependencies_dict,
            parent_component,
            [comp for comp in lib_components if id(comp) not in indirect_crates],
        )
    return lib_components


# WIT package identifier embedded in Component Model import names, e.g.
# "wasi:cli/run@0.2.0". Names outside this grammar carry no package identity
# and are skipped rather than guessed.
WASM_INTERFACE_RE = re.compile(
    r"^(?P<namespace>[a-z0-9][a-z0-9_-]*):(?P<package>[a-z0-9][a-z0-9_-]*)"
    r"/(?P<interface>[a-z0-9][a-z0-9_-]*)(@(?P<version>.+))?$"
)


def group_wasm_interface_imports(
    imports: list[dict],
) -> dict[tuple[str, str, str | None], set[str]]:
    """
    Groups Component Model import names into their WIT packages.

    Args:
        imports (list[dict]): Component import entries, each with a ``name``.

    Returns:
        dict[tuple[str, str, str | None], set[str]]: A mapping of
        ``(namespace, package, version)`` to the full import names from that
        package. Imports without a parsable package identifier are dropped.
    """
    grouped: dict[tuple[str, str, str | None], set[str]] = {}
    for entry in imports:
        match = WASM_INTERFACE_RE.match(str(entry.get("name", "")))
        if not match:
            continue
        key = (match.group("namespace"), match.group("package"), match.group("version"))
        grouped.setdefault(key, set()).add(match.group(0))
    return grouped


def is_skipped_wasm_file(exe: str, wasm_sbom: bool) -> bool:
    """Whether SBOM generation leaves a WebAssembly file out.

    The interfaces of a component are listed on request only. The crates of a
    file that holds the list of cargo auditable are always listed, like the
    ones of any other program.
    """
    return not wasm_sbom and not has_rust_crate_list(exe)


def process_wasm_file(
    dependencies_dict: dict[str, set],
    exe: str,
    sbom: CycloneDX,
    wit_interfaces: bool = True,
) -> list[Component]:
    """
    Processes a WebAssembly binary for SBOM generation.

    Two kinds of evidence name what such a file is made of. The list of cargo
    auditable names the crates of a Rust program, in a core module as well as
    in a Component Model binary. Component Model binaries also carry exact
    dependency evidence in their imported WIT interface packages (e.g.
    ``wasi:cli`` at ``0.2.0``), which are emitted as required library
    components when the ``--wasm-sbom`` opt-in is enabled. Exported interfaces
    are capabilities the binary provides, not dependencies, so they stay a
    parent property. A core module without a crate list is skipped: its
    imports are low-information symbols with no version evidence.

    Args:
        dependencies_dict (dict[str, set]): A dictionary of dependencies.
        exe: The path to the WebAssembly binary.
        sbom: The CycloneDX SBOM object.
        wit_interfaces: Read the imported interfaces as well, which needs a full
            analysis of the file.

    Returns:
        list[Component]: The created library components.
    """
    # Interface extraction only needs the component block and build info;
    # strings and the call graph would be dead weight for large components.
    metadata: dict[str, Any] = (
        parse(exe, wasm_strings=False, wasm_call_graph=False)
        if wit_interfaces
        else {"binary_type": "WASM", **wasm_rust_metadata(exe)}
    )
    has_crate_list = any(
        RUST_EVIDENCE_AUDITABLE in _rust_evidence_of(dep)
        for dep in metadata.get("rust_dependencies") or []
    ) or bool(metadata.get("rust_package"))
    if not metadata.get("is_component") and not has_crate_list:
        return []
    component_info = (metadata.get("wasm_report") or {}).get("component") or {}
    parent_component: Component = default_parent([exe])
    parent_component.properties = []
    build_info = metadata.get("build_info") or {}
    for prop_name, prop_value in (
        ("binary_type", metadata.get("binary_type")),
        ("is_component", metadata.get("is_component")),
        ("runtime", build_info.get("runtime")),
        ("wasi_variants", build_info.get("wasi_variants")),
        ("component_version", build_info.get("component_version")),
        ("layer_version", build_info.get("layer_version")),
    ):
        if prop_value:
            if isinstance(prop_value, (list, tuple, set)):
                value = ", ".join(str(item) for item in prop_value)
            elif isinstance(prop_value, bool):
                value = str(prop_value).lower()
            else:
                value = str(prop_value)
            if value:
                parent_component.properties.append(
                    Property(name=f"internal:{prop_name}", value=value)
                )
    # The same WIT grammar decides what counts as an interface on both sides;
    # an unversioned export is as real as an unversioned import.
    exported_interfaces = sorted(
        name
        for entry in component_info.get("exports") or []
        if WASM_INTERFACE_RE.match(name := str(entry.get("name", "")))
    )
    if exported_interfaces:
        parent_component.properties.append(
            Property(
                name="internal:exported_interfaces",
                value=", ".join(exported_interfaces),
            )
        )
    lib_components: list[Component] = []
    grouped = group_wasm_interface_imports(component_info.get("imports") or [])
    for (namespace, package, version), interfaces in sorted(
        grouped.items(), key=lambda item: (item[0][:2], item[0][2] or "")
    ):
        purl = PackageURL(
            type="generic",
            namespace=namespace,
            name=package,
            version=purl_field(version),
            qualifiers={"type": "wasm"},
        ).to_string()
        comp = Component(
            type=Type.library,
            group=namespace,
            name=package,
            version=version,
            purl=purl,
            scope=Scope.required,
            evidence=create_component_evidence(exe, 0.7),
            properties=[
                Property(name="internal:srcFile", value=exe),
                # The WIT id, kept verbatim so a reader can grep the component
                # back to the import names in the binary.
                Property(name="internal:wit_package", value=f"{namespace}:{package}"),
                Property(name="internal:interfaces", value=", ".join(sorted(interfaces))),
            ],
        )
        comp.bom_ref = RefType(purl)
        lib_components.append(comp)
    indirect_crates: set[int] = set()
    if has_crate_list:
        rust_components, indirect_crates = add_rust_crates(
            metadata, parent_component, dependencies_dict, exe
        )
        lib_components += rust_components
    if parent_component.type == Type.application and len(parent_component.properties):
        if not sbom.metadata.component.components:
            sbom.metadata.component.components = []
        _add_to_parent_component(sbom.metadata.component.components, parent_component)
    if lib_components:
        track_dependency(
            dependencies_dict,
            parent_component,
            [comp for comp in lib_components if id(comp) not in indirect_crates],
        )
    return lib_components


# Homebrew's install prefixes on macOS (Apple silicon, then Intel).
HOMEBREW_PREFIXES = ("/opt/homebrew/", "/usr/local/")


def homebrew_install_identity(install_name: str) -> tuple[str, str | None, str] | None:
    """The Homebrew formula an install name points into.

    ``<prefix>/opt/<formula>/<path>`` is the formula's stable opt link: it
    names the formula but not the installed version, which changes on
    upgrade without the linking binary changing. ``<prefix>/Cellar/
    <formula>/<version>/<path>`` names the keg version too. Returns
    ``(formula, keg version or None, path inside the keg)``, or None for any
    other install name.
    """
    if not install_name:
        return None
    prefix = next((p for p in HOMEBREW_PREFIXES if install_name.startswith(p)), None)
    if prefix is None:
        return None
    parts = install_name[len(prefix):].split("/")
    if len(parts) >= 3 and parts[0] == "opt" and parts[1]:
        return parts[1], None, "/".join(parts[2:])
    if len(parts) >= 4 and parts[0] == "Cellar" and parts[1] and parts[2]:
        return parts[1], parts[2], "/".join(parts[3:])
    return None


def resolve_homebrew_opt_link(install_name: str, exe: str) -> str | None:
    """The keg version an opt-link install name resolves to on this host.

    An opt link names no version, and resolving it on the scanning machine
    describes that machine, not necessarily the binary's. When the binary
    being scanned is itself installed under the same Homebrew prefix, though,
    this host is where it runs, and the link's target is the keg it loads.

    Returns the keg version, or None when that cannot be shown.
    """
    prefix = next((p for p in HOMEBREW_PREFIXES if install_name.startswith(p)), None)
    if prefix is None or not exe:
        return None
    try:
        if not os.path.realpath(exe).startswith(os.path.realpath(prefix) + os.sep):
            return None
        target = os.path.realpath(install_name)
    except (OSError, ValueError):
        return None
    real_prefix = os.path.realpath(prefix) + os.sep
    if not target.startswith(real_prefix):
        return None
    identity = homebrew_install_identity(prefix + target[len(real_prefix):].replace(os.sep, "/"))
    return identity[1] if identity else None


def create_library_component(entry: dict, exe: str) -> Component:
    """
    Processes a library entry and creates a component object.

    A dylib under a Homebrew prefix is named after its formula
    (``pkg:generic/<formula>?package_manager=homebrew#<path>``), the same
    identity blintdb's Homebrew rows use, so it can be matched against the
    installed formula. A Cellar install name carries the keg version, and so
    does an opt link when the scanned binary is itself installed under that
    Homebrew prefix (see resolve_homebrew_opt_link); the dylib's own
    ``current_version`` is the version the binary was linked against, not
    what is installed, so it stays a property.

    Args:
        entry: The entry containing the library information.
        exe: The executable associated with the library.

    Returns:
        Component: The created component object.
    """
    name = os.path.basename(entry["name"])
    version = purl_field(entry.get("version"))
    compatibility_version = purl_field(entry.get("compatibility_version"))
    properties = [
        Property(name="internal:srcFile", value=exe),
        Property(name="internal:libPath", value=entry["name"]),
    ]
    if homebrew := homebrew_install_identity(entry["name"]):
        formula, keg_version, keg_path = homebrew
        properties.append(Property(name="internal:homebrew_formula", value=formula))
        if version:
            properties.append(Property(name="internal:linked_current_version", value=version))
        if compatibility_version:
            properties.append(
                Property(name="internal:compatibility_version", value=compatibility_version)
            )
        if keg_version is None and (
            resolved := resolve_homebrew_opt_link(entry["name"], exe)
        ):
            keg_version = resolved
            properties.append(
                Property(name="internal:homebrew_keg_source", value="host_opt_link")
            )
        # The keg version carries Homebrew's revision (1.5.7_1); the purl
        # names the upstream release and the keg version rides a property.
        upstream, _ = split_homebrew_revision(keg_version)
        if keg_version:
            properties.append(Property(name="internal:homebrew_pkg_version", value=keg_version))
        version = purl_field(upstream)
        purl = PackageURL(
            type="generic",
            name=formula,
            version=version,
            qualifiers={"package_manager": "homebrew"},
            subpath=keg_path or None,
        ).to_string()
    else:
        qualifiers = {}
        if compatibility_version:
            qualifiers["compatibility_version"] = compatibility_version
        purl = PackageURL(
            type="file", name=name, version=version, qualifiers=qualifiers
        ).to_string()
    comp = Component(
        type=Type.library,
        name=name,
        version=version,
        purl=purl,
        evidence=create_component_evidence(exe, 0.8),
        properties=properties,
    )
    if entry.get("tag") == "NEEDED":
        comp.scope = Scope.required
    comp.bom_ref = RefType(purl)
    return comp


def create_dynamic_component(
    entry: dict, exe: str, evidence_metadata: dict | None = None
) -> Component:
    """
    Creates a dynamic component object based on the entry information.

    Args:
        entry: The entry containing the component information.
        exe: The executable associated with the component.
        evidence_metadata: Extra metadata for evidence purposes.

    Returns:
        Component: The created dynamic component object.
    """
    group = None
    version = None
    raw_name = entry.get("name")
    name = raw_name.removeprefix("$ORIGIN/") if raw_name else None
    purl = entry.get("purl")
    if not purl and name:
        purl = PackageURL(type="file", name=name).to_string()
    if not name and purl:
        try:
            purl_obj = PackageURL.from_string(purl)
            name = purl_obj.name
            group = purl_obj.namespace
            version = purl_obj.version
        except Exception:
            pass
    properties = [
        Property(name="internal:srcFile", value=exe),
    ]
    comp = Component(
        type=Type.library,
        group=group,
        name=name,
        version=version,
        purl=purl,
        evidence=create_component_evidence(exe, 0.5, evidence_metadata),
    )
    if evidence_metadata:
        for k, v in evidence_metadata.items():
            if isinstance(v, (list, tuple, set)):
                value = ", ".join(str(item) for item in v)
            else:
                value = str(v)
            properties.append(
                Property(
                    name=f"internal:{k}",
                    value=value,
                )
            )
    comp.properties = properties
    if entry.get("tag") == "NEEDED":
        comp.scope = Scope.required
    if purl:
        comp.bom_ref = RefType(purl)
    return comp


def process_android_file(
    dependencies_dict: dict[str, set],
    deep_mode: bool,
    f: str,
    sbom: CycloneDX,
    use_blintdb: bool = False,
) -> list[Component]:
    """
    Process an Android file and update the dependencies and components.

    Args:
        dependencies_dict (dict[str, set]): Existing dependencies dictionary.
        deep_mode (bool): Flag indicating whether to process in deep mode.
        f (str): File to be processed.
        sbom (obj): Software Bill-of-Materials object to be updated.
        use_blintdb (bool): Match native libraries against the local blintdb.

    Returns:
        list: Updated components list after processing.
    """
    parent_component, app_components = collect_app_metadata(f, deep_mode, use_blintdb=use_blintdb)
    if parent_component:
        if not sbom.metadata.component.components:
            sbom.metadata.component.components = []
        _add_to_parent_component(sbom.metadata.component.components, parent_component)
    if app_components:
        track_dependency(dependencies_dict, parent_component, app_components)
        # Promote any known service / tracker SDKs bundled in the app into the
        # CycloneDX services list.
        services = detect_services(app_components)
        if services:
            existing = {s.bom_ref.root for s in (sbom.services or []) if s.bom_ref}
            sbom.services = (sbom.services or []) + [
                s for s in services if not s.bom_ref or s.bom_ref.root not in existing
            ]
    return app_components


def _ios_purl(
    bundle_identifier: str, version: str, qualifiers: dict | None = None, purl_type: str = "ios"
) -> str:
    """Build a ``pkg:ios``/``pkg:macos`` PackageURL string for an app bundle component."""
    return PackageURL(
        type=purl_type,
        name=bundle_identifier,
        version=version or None,
        qualifiers=qualifiers or {},
    ).to_string()


def ios_parent_component(
    bundle_info: dict, app_file: str, purl_type: str = "ios"
) -> Component | None:
    """Build the parent application component for an iOS/macOS app bundle.

    The component is identified by the bundle's ``CFBundleIdentifier`` and
    version, mirroring how the android path derives the parent from the
    manifest package name.
    """
    identifier = bundle_info.get("bundle_identifier")
    name = identifier or bundle_info.get("bundle_name") or os.path.basename(app_file)
    version = str(bundle_info.get("bundle_version") or "")
    if not name:
        return None
    purl = _ios_purl(name, version, None, purl_type)
    component = Component(type=Type.application, name=name, version=version, purl=purl)
    component.bom_ref = RefType(purl)
    manifest = bundle_info.get("privacy_manifest") or {}
    scalar_props = {
        "internal:bundleName": bundle_info.get("bundle_name"),
        "internal:bundleDisplayName": bundle_info.get("bundle_display_name"),
        "internal:bundleBuild": bundle_info.get("bundle_build"),
        "internal:minimumOSVersion": bundle_info.get("minimum_os_version"),
        "internal:platformName": bundle_info.get("platform_name"),
        "internal:platformVersion": bundle_info.get("platform_version"),
        "internal:applicationCategory": bundle_info.get("application_category"),
        # Privacy posture surfaced for at-a-glance triage.
        "internal:privacyManifestPresent": "true" if manifest.get("present") else "false",
        "internal:privacyTracking": "true" if manifest.get("tracking") else None,
    }
    list_props = {
        "internal:privacyUsageDescriptions": bundle_info.get("privacy_usage_descriptions"),
        "internal:appQuerySchemes": bundle_info.get("query_schemes"),
        "internal:bonjourServices": bundle_info.get("bonjour_services"),
        "internal:privacyTrackingDomains": manifest.get("tracking_domains"),
        "internal:privacyCollectedDataTypes": manifest.get("collected_data_types"),
        "internal:privacyAccessedAPICategories": manifest.get("accessed_api_categories"),
    }
    component.properties = [
        Property(name=key, value=str(value)) for key, value in scalar_props.items() if value
    ]
    component.properties += [
        Property(name=key, value=", ".join(values)) for key, values in list_props.items() if values
    ]
    return component


def ios_binary_component(entry: dict, bundle_info: dict, purl_type: str = "ios") -> Component:
    """Build a component for a single Mach-O binary inside an app bundle.

    The main executable is reported as an application sub-component while
    embedded frameworks, dylibs and app-extension binaries are reported as
    libraries. Embedded frameworks and extensions are identified by their own
    ``Info.plist`` (real product identifier and version) when available, falling
    back to the host app's identity; components are keyed by their
    bundle-relative path so they remain unique within the bundle.
    """
    bundle_path = entry.get("bundle_path") or os.path.basename(entry["path"])
    role = entry.get("role", "framework")
    name = os.path.basename(bundle_path)
    # purls are canonical and must not embed Windows separators; the bundle path
    # is logically POSIX-style regardless of the extraction host.
    purl_path = bundle_path.replace("\\", "/")
    # Prefer the binary's own bundle identity (set for frameworks / appex);
    # fall back to the host application's identity and version.
    identifier = entry.get("bundle_identifier") or bundle_info.get("bundle_identifier") or name
    version = str(entry.get("bundle_version") or bundle_info.get("bundle_version") or "")
    comp_type = Type.application if role == "main" else Type.library
    purl = _ios_purl(identifier, version, {"path": purl_path}, purl_type)
    properties = [
        Property(name="internal:srcFile", value=bundle_path),
        Property(name="internal:role", value=role),
    ]
    if entry.get("bundle_identifier"):
        properties.append(Property(name="internal:bundleIdentifier", value=identifier))
    component = Component(
        type=comp_type,
        name=name,
        version=version,
        purl=purl,
        scope=Scope.required,
        evidence=create_component_evidence(bundle_path, 0.8),
        properties=properties,
    )
    component.bom_ref = RefType(purl)
    hashes = calculate_hashes(entry["path"])
    if hashes.get("sha256"):
        component.hashes = [Hash(alg=HashAlg.SHA_256, content=hashes["sha256"])]
    return component


# Install-path prefixes of dylibs provided by the iOS/macOS platform (the OS or
# the toolchain). These are not third-party supply-chain dependencies.
_APPLE_PLATFORM_DYLIB_PREFIXES = (
    "/System/",
    "/usr/lib/",
    "/Library/Apple/",
)


def is_apple_platform_library(install_name: str) -> bool:
    """Return True for a dylib install name provided by the Apple platform.

    Apps link many Apple frameworks (Foundation, UIKit, libSystem, ...) by
    absolute install path. These ship with the OS rather than being bundled in
    the ``.ipa``, so they are platform-provided rather than supply-chain
    dependencies and are tagged accordingly in the SBOM.
    """
    if not install_name:
        return False
    return install_name.startswith(_APPLE_PLATFORM_DYLIB_PREFIXES)


def ios_binary_libraries(bin_path: str) -> list[Component]:
    """Build linked-dylib components for one Mach-O, tagging their provenance.

    Each ``LC_LOAD_DYLIB`` becomes a library component. Apple platform
    frameworks are tagged ``internal:provenance=apple-platform`` and scoped
    ``excluded`` so SBOM consumers can filter the OS-provided noise from the
    bundled (``@rpath`` / ``@executable_path``) third-party dependencies, which
    are tagged ``internal:provenance=bundled``.
    """
    lib_components: list[Component] = []
    metadata = parse(bin_path)
    for lib_entry in metadata.get("libraries", []) or []:
        comp = create_library_component(lib_entry, bin_path)
        install_name = lib_entry.get("name", "")
        if is_apple_platform_library(install_name):
            comp.scope = Scope.excluded
            provenance = "apple-platform"
        else:
            provenance = "bundled"
        if comp.properties is None:
            comp.properties = []
        comp.properties.append(Property(name="internal:provenance", value=provenance))
        lib_components.append(comp)
    return lib_components


def _register_package_crypto(path: str) -> list[Component]:
    """Register a signed package's crypto block and return its signature assets.

    A package that is a zip (MSIX, Appx) carries its signature as a member
    the format readers open from the raw file, so the block is built
    without a parsed binary. A reader failure leaves the package's
    signature out rather than failing the package.
    """
    try:
        from blint.lib.crypto_algorithms import build_crypto_block
        from blint.lib.crypto_cbom import register_crypto_block, signature_components

        block = build_crypto_block(None, {"file_path": path})
        if block:
            register_crypto_block(path, block)
            return signature_components(block, path)
    except Exception as e:
        LOG.exception(f"Caught {type(e)}: {e} while building the crypto block for {path}.")
    return []


def _bundle_binary_contents(
    component: Component, path: str, dependencies_dict: dict[str, set]
) -> list[Component]:
    """The signature assets and the Rust crates of one Mach-O of an app.

    The app loops (iOS archives and macOS bundles) read embedded Mach-Os
    the loose-file path never sees, so each binary's crypto block joins the
    run-level assembly here, and its own signatures and crates ride its
    component. A reader failure leaves the binary out rather than failing the
    app.
    """
    contents: list[Component] = []
    try:
        from blint.lib.crypto_cbom import (
            link_crypto_crates,
            register_crypto_block,
            signature_components,
        )

        metadata = parse(path)
        contents, indirect_crates = add_rust_crates(
            metadata, component, dependencies_dict, os.path.basename(path)
        )
        if direct := [crate for crate in contents if id(crate) not in indirect_crates]:
            track_dependency(dependencies_dict, component, direct)
        if block := metadata.get("crypto"):
            if contents:
                block = link_crypto_crates(block, contents)
            register_crypto_block(path, block)
            contents += signature_components(block, path)
    except Exception as e:
        LOG.exception(f"Caught {type(e)}: {e} while reading the contents of {path}.")
    return contents


def process_ios_file(
    dependencies_dict: dict[str, set],
    deep_mode: bool,
    f: str,
    sbom: CycloneDX,
) -> list[Component]:
    """Process an iOS/macOS app (``.ipa``) and update the SBOM.

    The archive is unpacked and each embedded Mach-O binary (the main
    executable, frameworks, dylibs and app extensions) becomes a component
    depending on the app-bundle parent, mirroring the android app path.

    Args:
        dependencies_dict (dict[str, set]): Existing dependencies dictionary.
        deep_mode (bool): Flag indicating whether to include per-binary library
            components extracted from the Mach-O load commands.
        f (str): The ``.ipa`` file to process.
        sbom (CycloneDX): Software Bill-of-Materials object to be updated.

    Returns:
        list: The components discovered in the app.
    """
    app = collect_ios_app(f)
    if app is None:
        return []
    components: list[Component] = []
    try:
        parent_component = ios_parent_component(app["bundle_info"], f)
        if parent_component:
            if not sbom.metadata.component.components:
                sbom.metadata.component.components = []
            _add_to_parent_component(sbom.metadata.component.components, parent_component)
        binary_components: list[Component] = []
        for entry in app["binaries"]:
            comp = ios_binary_component(entry, app["bundle_info"])
            binary_components.append(comp)
            components.append(comp)
            components += _bundle_binary_contents(comp, entry["path"], dependencies_dict)
            if deep_mode:
                lib_components = ios_binary_libraries(entry["path"])
                components += lib_components
                if lib_components:
                    track_dependency(dependencies_dict, comp, lib_components)
        if parent_component and binary_components:
            track_dependency(dependencies_dict, parent_component, binary_components)
    finally:
        shutil.rmtree(app["temp_dir"], ignore_errors=True)
    return components


def process_macos_bundle_file(
    dependencies_dict: dict[str, set],
    deep_mode: bool,
    f: str,
    sbom: CycloneDX,
) -> list[Component]:
    """Process a macOS bundle directory (``.app``/``.framework``/``.dSYM``) and
    update the SBOM.

    Mirrors :func:`process_ios_file` with two differences: the bundle is a
    directory (nothing to unpack, nothing to clean up) and components are
    identified with ``pkg:macos`` purls. The bundle becomes the parent
    application component and each contained Mach-O a sub-component keyed by
    its bundle-relative path.

    Args:
        dependencies_dict (dict[str, set]): Existing dependencies dictionary.
        deep_mode (bool): Flag indicating whether to include per-binary library
            components extracted from the Mach-O load commands.
        f (str): The bundle directory to process.
        sbom (CycloneDX): Software Bill-of-Materials object to be updated.

    Returns:
        list: The components discovered in the bundle.
    """
    bundle = collect_macos_bundle(f)
    if bundle is None:
        return []
    components: list[Component] = []
    bundle_info = dict(bundle["bundle_info"])
    parent_component = ios_parent_component(bundle_info, f, purl_type="macos")
    if parent_component:
        if not sbom.metadata.component.components:
            sbom.metadata.component.components = []
        _add_to_parent_component(sbom.metadata.component.components, parent_component)
    binary_components: list[Component] = []
    for entry in bundle["binaries"]:
        comp = ios_binary_component(entry, bundle_info, purl_type="macos")
        binary_components.append(comp)
        components.append(comp)
        components += _bundle_binary_contents(comp, entry["path"], dependencies_dict)
        if deep_mode:
            lib_components = ios_binary_libraries(entry["path"])
            components += lib_components
            if lib_components:
                track_dependency(dependencies_dict, comp, lib_components)
    if parent_component and binary_components:
        track_dependency(dependencies_dict, parent_component, binary_components)
    return components


def write_dex_callgraph(app_file: str, sbom_output: str) -> None:
    """
    Write a Dalvik callgraph sidecar next to the BOM.

    Emitted when disassembly is requested (``--disassembly``), matching how
    native binary callgraphs are produced. The callgraph is written as
    ``<bom-stem>-<app>.dex-callgraph.json`` in the same JSON shape as blint's
    native binary callgraph, so it can be loaded by the callgraph tooling and
    exported to DOT / GraphML.
    """
    if not sbom_output:
        return
    try:
        callgraph = build_app_dex_callgraph(app_file)
    except Exception as e:  # callgraph emission must never fail SBOM generation
        LOG.debug(f"Unable to build the dex callgraph for {app_file}: {e}")
        return
    if not callgraph.get("nodes"):
        return
    stem = os.path.splitext(sbom_output)[0]
    app_name = os.path.basename(app_file)
    out_file = f"{stem}-{app_name}.dex-callgraph.json"
    try:
        file_write(out_file, orjson.dumps(callgraph).decode(), log=LOG)
        LOG.info(
            f"Wrote dex callgraph ({len(callgraph['nodes'])} nodes, "
            f"{len(callgraph['edges'])} edges) to {out_file}"
        )
    except OSError as e:
        LOG.debug(f"Unable to write the dex callgraph to {out_file}: {e}")


def _callgraph_sidecar_slug(bundle_path: str) -> str:
    """Turn a bundle-relative path into a filesystem-safe sidecar name segment.

    Both POSIX (``/``) and Windows (``\\``) separators are flattened regardless
    of the host OS so the emitted file name is deterministic everywhere.
    """
    slug = bundle_path.replace("\\", "_").replace("/", "_").replace(" ", "_")
    return slug or "binary"


def write_ios_callgraphs(app_file: str, sbom_output: str) -> None:
    """
    Write native Mach-O callgraph sidecars for an iOS/macOS app next to the BOM.

    Emitted when disassembly is requested (``--disassemble``), mirroring the
    Dalvik sidecar produced for android apps. One file is written per embedded
    Mach-O that yields a callgraph, named
    ``<bom-stem>-<app>-<bundle-path>.callgraph.json`` in the same JSON shape as
    blint's native binary callgraph, so it can be loaded by the callgraph
    tooling and exported to DOT / GraphML / GEXF. FairPlay-encrypted binaries
    (whose ``__TEXT`` cannot be disassembled) are skipped.
    """
    if not sbom_output:
        return
    app = collect_ios_app(app_file)
    if app is None:
        return
    stem = os.path.splitext(sbom_output)[0]
    app_name = os.path.basename(app_file)
    try:
        for entry in app["binaries"]:
            bin_path = entry["path"]
            bundle_path = entry.get("bundle_path") or os.path.basename(bin_path)
            try:
                metadata = parse(bin_path, disassemble=True)
            except Exception as e:  # callgraph emission must never fail SBOM generation
                LOG.debug(f"Unable to disassemble {bundle_path} in {app_file}: {e}")
                continue
            callgraph = metadata.get("callgraph")
            if not isinstance(callgraph, dict) or not callgraph.get("nodes"):
                continue
            out_file = f"{stem}-{app_name}-{_callgraph_sidecar_slug(bundle_path)}.callgraph.json"
            try:
                file_write(out_file, orjson.dumps(callgraph).decode(), log=LOG)
                LOG.info(
                    f"Wrote callgraph for {bundle_path} ({len(callgraph['nodes'])} nodes, "
                    f"{len(callgraph['edges'])} edges) to {out_file}"
                )
            except OSError as e:
                LOG.debug(f"Unable to write the callgraph to {out_file}: {e}")
    finally:
        shutil.rmtree(app["temp_dir"], ignore_errors=True)


def dotnet_assembly_package_names(dotnet_deps: dict | None) -> dict[str, set[str]]:
    """Map assembly simple names to the package ids that ship them.

    Built from the ``targets`` of a deps.json: every package entry's
    ``runtime`` map keys are the assembly files it deploys
    (``lib/netstandard2.0/Newtonsoft.Json.dll``), so the file stem names the
    assembly the package provides. This is the exact assembly-to-package map
    for AssemblyRefs whose simple name differs from the package id (the
    ``Swashbuckle.AspNetCore`` package ships the
    ``Swashbuckle.AspNetCore.SwaggerGen`` assembly): the resolver deploys the
    package, the assembly name is only its internal file naming. An assembly
    shipped by several packages (RID-specific ``runtime.*`` variants beside
    the base one) maps to all of them.
    """
    mapping: dict[str, set[str]] = {}
    targets = dotnet_deps.get("targets") if isinstance(dotnet_deps, dict) else None
    if not isinstance(targets, dict):
        return mapping
    for target in targets.values():
        if not isinstance(target, dict):
            continue
        for package_key, package_entry in target.items():
            if not isinstance(package_entry, dict):
                continue
            package_name = str(package_key).split("/", 1)[0]
            runtime_entries = package_entry.get("runtime")
            if not isinstance(runtime_entries, dict):
                continue
            for runtime_path in runtime_entries:
                assembly = os.path.basename(str(runtime_path))
                if assembly.lower().endswith(".dll"):
                    assembly = assembly[: -len(".dll")]
                if assembly:
                    mapping.setdefault(assembly.lower(), set()).add(package_name)
    return mapping


def merge_dotnet_assembly_ref_components(
    lib_components: list[Component],
    assembly_refs: list[dict],
    dotnet_deps: dict | None = None,
    symbols_purl_map: dict | None = None,
    deps_json_index: dict | None = None,
    file_path: str | None = None,
) -> list[Component]:
    """Add AssemblyRef components, one per package name (W3.1 review).

    Deduplicated by package *name*, not by purl. The two managed paths
    carry different kinds of version: a `.deps.json` overlay names the
    NuGet package version (13.0.3) while an AssemblyRef names the
    four-part assembly version (13.0.0.0), and they routinely differ for
    the same library. Keying on the purl would let both through and put
    one package in the SBOM twice at two versions, only one of which is a
    NuGet version. Where the overlay spoke, it wins.

    The same rule drops an AssemblyRef whose assembly is *provided by* a
    package in the deps.json even when the names differ: the package
    component already carries that dependency with its NuGet version, and a
    second component under the assembly name would restate it at a version
    that is not a NuGet version at all. The purl overlay covers the
    assemblies with no local manifest of their own, the package dlls a
    build copies beside ``app.deps.json`` that reference each other by
    assembly version. For those, this merge only tags the component
    (``internal:shadowed_by``): at merge time it cannot be known whether
    the run will ever emit the package the overlay names (a single-dll
    scan inside a directory holding another app's manifest would otherwise
    lose the dependency outright), so the actual drop is deferred to
    ``reconcile_shadowed_dotnet_components`` where the whole component set
    is visible. AssemblyRefs no manifest explains (the shared framework's
    System.Runtime and friends, which a framework-dependent build resolves
    from the installed runtime, not from any package) keep their
    assembly-version components.
    """
    existing_names = {
        str(getattr(comp, "purl", "") or "").split("@")[0]
        for comp in lib_components
    }
    provided_assemblies = dotnet_assembly_package_names(dotnet_deps)
    for comp in process_dotnet_assembly_refs(assembly_refs):
        name = comp.purl.split("@")[0]
        if name in existing_names:
            continue
        if provided_assemblies.get(name.split("/", 1)[-1].lower()):
            continue
        shadows: list[str] = []
        if overlay_purl := (symbols_purl_map or {}).get(name):
            shadows.append(overlay_purl)
        if deps_json_index and file_path:
            shadows += deps_json_package_purls(
                deps_json_index, file_path, name.split("/", 1)[-1], comp.purl.split("@")[-1].split("?")[0]
            )
        for shadow in dict.fromkeys(shadows):
            comp.properties.append(Property(name="internal:shadowed_by", value=shadow))
        existing_names.add(name)
        lib_components.append(comp)
    return lib_components


def process_dotnet_assembly_refs(assembly_refs: list[dict]) -> list[Component]:
    """Managed assemblies' AssemblyRef rows as pkg:nuget components (W3.1).

    The version is the four-part assembly version the metadata carries (the
    NuGet package version may differ; the assembly version is what the
    loading runtime binds against). The public key token rides as a purl
    ``token`` qualifier (W3.5, section 03/D) — the identity qualifier every
    NuGet consumer knows — and no longer as a property: a token in the
    purl is matchable, the same token in a property is only visible to a
    consumer that already found the component.

    Because the two versions differ — measured over the tier-2 corpus and
    a 21-package VM oracle, zero of 50 package identities are string-equal
    and 31 differ semantically (Newtonsoft.Json 13.0.3 ships assembly
    version 13.0.0.0) — every component says which one it carries in
    ``internal:version_source``. A consumer matching these purls against
    NuGet advisories would otherwise silently miss, and a version slot that
    does not say what kind of version it holds is a claim blint cannot back
    (ground rule 11).
    """
    components = []
    seen: set[str] = set()
    for ref in assembly_refs:
        name = ref.get("name")
        version = ref.get("version")
        if not name or not version:
            continue
        token = ref.get("public_key_token")
        purl = PackageURL(
            type="nuget",
            name=name,
            version=version,
            qualifiers={"token": token} if token else None,
        ).to_string()
        if purl in seen:
            continue
        seen.add(purl)
        properties = [Property(name="internal:version_source", value="assembly_version")]
        if ref.get("culture") and ref.get("culture") != "neutral":
            properties.append(Property(name="internal:culture", value=ref["culture"]))
        comp = Component(
            type=Type.library,
            name=name,
            version=version,
            purl=purl,
            scope=Scope.required,
            properties=properties,
        )
        comp.bom_ref = RefType(purl)
        components.append(comp)
    return components


def upgrade_parent_to_original_filename(
    parent: Component,
    metadata: dict[str, Any],
    symbols_purl_map: dict | None = None,
) -> Component:
    """Restate a native file's parent identity from its VERSIONINFO resource.

    Section 03/D: renaming a file is free, the `OriginalFilename` resource is
    not — so the component is named by the resource while the on-disk name
    rides as evidence (`internal:filename_on_disk`, `internal:filename_
    original`), making a mismatch visible instead of silently normalizing
    it. The build-BOM overlay (`--src-dir-boms`) is consulted under BOTH
    names — the W3.5 lesson: the lookup key and the computed purl are
    coupled, and renaming the component without re-keying the lookup made
    the overlay unreachable for every input last time. Nothing here invents
    a `pkg:nuget` purl from a name: the overlay hit may yield one because a
    BOM naming the package is evidence.
    """
    version_info = metadata.get("version_info") or {}
    tables = version_info.get("strings") or {}
    original_filename = None
    for table in tables.values():
        candidate = (table or {}).get("OriginalFilename")
        if candidate:
            original_filename = str(candidate)
            break
    if not original_filename:
        return parent
    on_disk = os.path.basename(metadata.get("file_path") or metadata.get("name") or "")
    stem = original_filename
    for suffix in (".exe", ".dll", ".sys"):
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    stem = stem.strip() or original_filename
    properties = [
        Property(name="internal:filename_original", value=original_filename),
    ]
    # default_parent may already have taken the overlay purl under the
    # on-disk name; the same lookup says so, whatever the purl's type.
    on_disk_overlay = _overlay_purl_for(
        symbols_purl_map, parent.name, PackageURL(type="generic", name=parent.name).to_string()
    )
    overlay_hit = bool(on_disk_overlay) and on_disk_overlay == str(parent.purl or "")
    renamed = bool(on_disk and on_disk.lower() != original_filename.lower())
    if renamed:
        properties.append(Property(name="internal:filename_on_disk", value=on_disk))
        # Re-key the overlay lookup under the resource name; the on-disk
        # name was already tried inside default_parent. The NuGet key is
        # tried first: a package identity is the stronger evidence.
        if symbols_purl_map:
            for key in (f"pkg:nuget/{stem}", f"pkg:generic/{stem}"):
                overlay = symbols_purl_map.get(key)
                if overlay:
                    parent.purl = overlay
                    parent.bom_ref = RefType(overlay)
                    parent.name = stem
                    overlay_hit = True
                    version = None
                    if "@" in overlay:
                        version = overlay.split("@")[-1].split("?")[0]
                    parent.version = Version(version) if version else None
                    break
        if not overlay_hit:
            # Renamed without an overlay identity: rebuild the generic purl
            # from the resource stem so name and purl agree.
            parent.purl = PackageURL(type="generic", name=stem).to_string()
            parent.bom_ref = RefType(parent.purl)
    parent.name = stem
    # The version is the package's when the overlay supplied the purl and
    # the resource's otherwise.
    properties.append(
        Property(
            name="internal:version_source",
            value="package_version" if overlay_hit else "version_info",
        )
    )
    parent.properties = (parent.properties or []) + properties
    return parent


def add_signer_evidence(parent: Component, metadata: dict[str, Any]) -> None:
    """Authenticode signer CN and signing class as component evidence.

    The Windows answer to "who actually shipped this": the signer the
    signature chain names (when the structured block parsed) and the W2.4
    signing class, carried as properties. Absent block, absent class —
    the undetermined states — stay absent, never rendered as "unsigned".
    """
    block = metadata.get("code_signature")
    if not isinstance(block, dict) or block.get("parse_status") != "parsed":
        return
    signer_cn = None
    for signature in block.get("signatures") or []:
        signer = signature.get("signer") or {}
        if signer.get("cn"):
            signer_cn = signer["cn"]
            break
    if signer_cn:
        parent.properties.append(Property(name="internal:signer_cn", value=signer_cn))
    signing_class = block.get("signing_class")
    if signing_class:
        parent.properties.append(Property(name="internal:signing_class", value=signing_class))


def upgrade_parent_to_assembly_identity(
    parent: Component,
    assembly: dict,
    symbols_purl_map: dict | None = None,
    deps_json_index: dict | None = None,
    file_path: str | None = None,
    file_version: str | None = None,
) -> Component:
    """Restate a managed file's parent component from its CLI-header identity.

    Section 03/D: a managed assembly's component identity is
    ``pkg:nuget/<assembly name>@<assembly version>`` with the public key
    token as a ``token`` qualifier. The version slot holds the four-part
    assembly version and says so (``internal:version_source``); the NuGet
    package version is not synthesised from it — measured over tier-2 and
    the VM oracle set, the two agree as strings on zero of 50 identities,
    so a synthesised purl is a match a consumer silently misses.

    When a build BOM (``--src-dir-boms``) already knows this package's
    real package version, its purl wins and the version source becomes the
    build BOM. Failing that, a ``.deps.json`` beside the file supplies the
    package version, but only when its runtime entry for this file agrees
    with the file's own FileVersion or assembly version
    (``resolve_deps_json_identity``); manifests that disagree and cannot be
    told apart leave the assembly-version identity in place.
    """
    name = assembly.get("name")
    if not name:
        return parent
    version = assembly.get("version")
    token = assembly.get("public_key_token")
    purl = PackageURL(
        type="nuget",
        name=name,
        version=version,
        qualifiers={"token": token} if token else None,
    ).to_string()
    version_source = "assembly_version"
    overlay = symbols_purl_map.get(f"pkg:nuget/{name}") if symbols_purl_map else None
    if overlay:
        purl = overlay
        version = None
        if "@" in overlay:
            version = overlay.split("@")[-1].split("?")[0]
        version_source = "package_version"
    elif deps_json_index and file_path:
        resolved = resolve_deps_json_identity(
            deps_json_index, file_path, version, file_version
        )
        if resolved:
            purl = resolved[0]
            version = resolved[1]
            version_source = "package_version"
    parent.name = name
    # The model coerces str -> Version only through the constructor, so a
    # bare assignment here would leave a str in a field the serializer
    # expects to be a model.
    parent.version = Version(version) if version else None
    parent.type = Type.library
    parent.purl = purl
    parent.bom_ref = RefType(purl)
    parent.properties.append(
        Property(name="internal:version_source", value=version_source)
    )
    return parent


def dotnet_assemblyref_state(dotnet_metadata: dict) -> str | None:
    """How complete the AssemblyRef evidence is, for the BOM's rule-32 duty.

    A managed component whose AssemblyRef table blint could not read must
    not read as "has no dependencies". States: ``read`` (every row listed —
    including a genuine zero, the netmodule shape), ``capped`` (listing
    truncated at MAX_LISTED_ASSEMBLY_REFS), or the dotnet block's own
    ``parse_status`` (``partial``/``malformed``/``no_cli_metadata``) when
    the stream stopped before the table. None for a file with no dotnet
    block at all — nothing to state.
    """
    if not dotnet_metadata:
        return None
    parse_status = dotnet_metadata.get("parse_status")
    if parse_status in ("partial", "malformed", "no_cli_metadata"):
        return str(parse_status)
    if "assembly_refs_listed_capped" in (dotnet_metadata.get("degradations") or []):
        return "capped"
    return "read"


def process_nupkg_file(
    dependencies_dict: dict[str, set],
    f: str,
    sbom: CycloneDX,
) -> list[Component]:
    """Process a ``.nupkg`` archive input: identity from its ``.nuspec``.

    The nuspec is the one place the real package id and package version are
    stated — assembly metadata cannot give them (the assembly name inside a
    package may differ from the package id, and the assembly version is not
    the package version). The version slot therefore holds a genuine
    package version with ``internal:version_source=package_version``.

    Dependency entries carry nuspec version ranges; only an exact pin
    ``[1.2.3]`` becomes a purl version — a floor or interval stays the
    ``internal:version_range`` property, because a range is a version
    blint does not have (ground rule 11).

    A refused or nuspec-less archive still emits its component, generic,
    with the refusals named as a property (rule 30/32): a `.nupkg` in the
    scan that produced no package identity must not vanish silently.
    """
    nuspec = read_nupkg_nuspec(f)
    refusals = nuspec.get("refusals") or []
    package_id = nuspec.get("package_id")
    package_version = nuspec.get("package_version")
    if package_id and package_version:
        # Built through PackageURL, not an f-string: these two come from
        # untrusted XML inside an untrusted archive, and a character that
        # needs escaping (a space, a `?`, a `#`) would otherwise produce a
        # purl and a bom-ref that do not round-trip. The AssemblyRef path
        # is built the same way, from the same reasoning.
        purl = PackageURL(
            type="nuget", name=package_id, version=package_version
        ).to_string()
        parent = Component(
            type=Type.library,
            name=package_id,
            version=package_version,
            purl=purl,
            scope=Scope.required,
            evidence=create_component_evidence(f, 1.0),
            properties=[
                Property(name="internal:version_source", value="package_version"),
                Property(name="internal:srcFile", value=f),
            ],
        )
        parent.bom_ref = RefType(purl)
    else:
        parent = default_parent([f])
        parent.properties = [Property(name="internal:srcFile", value=f)]
    if refusals:
        parent.properties.append(
            Property(name="internal:nupkg_refusals", value=", ".join(sorted(set(refusals))))
        )
    if not sbom.metadata.component.components:
        sbom.metadata.component.components = []
    _add_to_parent_component(sbom.metadata.component.components, parent)
    lib_components: list[Component] = []
    for dep in nuspec.get("dependencies") or []:
        dep_id = dep.get("id")
        if not dep_id:
            continue
        exact = dep.get("exact_version")
        dep_purl = PackageURL(
            type="nuget", name=dep_id, version=exact or None
        ).to_string()
        if any(str(c.purl) == dep_purl for c in lib_components):
            continue
        properties = [Property(name="internal:version_range", value=dep.get("version_range") or "")]
        if exact:
            properties.append(
                Property(name="internal:version_source", value="package_version")
            )
        comp = Component(
            type=Type.library,
            name=dep_id,
            version=exact,
            purl=dep_purl,
            scope=Scope.required,
            evidence=create_component_evidence(f, 0.8),
            properties=properties,
        )
        comp.bom_ref = RefType(dep_purl)
        lib_components.append(comp)
    if lib_components:
        track_dependency(dependencies_dict, parent, lib_components)
    return lib_components


def process_msix_file(
    dependencies_dict: dict[str, set],
    f: str,
    sbom: CycloneDX,
) -> list[Component]:
    """Process an MSIX/Appx package or bundle: identity from its manifest.

    The container becomes the parent component (identity from
    ``AppxManifest.xml`` / ``AppxBundleManifest.xml`` — never the filename)
    and every member binary becomes a child component keyed by its place in
    the package. Member binaries are identified by their package context and
    content hash without a full parse, mirroring the ``.ipa`` SBOM path; the
    parsed-member identity upgrade is the identity packet's (W4.5) business.

    Container refusals reach the BOM, not only the metadata sidecar the CLI
    does not ship (rule 32, per the W3.5 ``internal:dotnet_assemblyref_state``
    precedent): a refused package or a bundle whose manifest was unreadable
    states it beside the component.
    """
    collection, reason = collect_msix_detailed(f)
    if not sbom.metadata.component.components:
        sbom.metadata.component.components = []
    if collection is None:
        parent = default_parent([f])
        parent.properties = [
            Property(name="internal:srcFile", value=f),
            Property(
                name="internal:container_refusal", value=reason or "collect_failed"
            ),
        ]
        _add_to_parent_component(sbom.metadata.component.components, parent)
        return []
    try:
        # Both the package and the bundle manifest store their Identity
        # under the facts dict's "identity" key — one shape for both.
        identity = (collection.get("identity") or {}).get("identity") or {}
        name = identity.get("name") or os.path.basename(f)
        version = str(identity.get("version") or "")
        purl = PackageURL(type="appx", name=name, version=version or None).to_string()
        parent = Component(
            type=Type.application,
            name=name,
            version=version,
            purl=purl,
            evidence=create_component_evidence(f, 1.0),
        )
        parent.bom_ref = RefType(purl)
        parent.properties = [
            Property(name="internal:srcFile", value=f),
            Property(name="internal:containerKind", value=collection.get("kind") or ""),
            Property(name="internal:version_source", value="package_identity"),
        ]
        if identity.get("publisher"):
            parent.properties.append(
                Property(name="internal:appxPublisher", value=identity["publisher"])
            )
        refusals = collection.get("refusals") or []
        if refusals:
            parent.properties.append(
                Property(name="internal:container_refusals", value=", ".join(sorted(set(refusals))))
            )
        _add_to_parent_component(sbom.metadata.component.components, parent)
        member_components: list[Component] = []
        for entry in collection.get("binaries") or []:
            container_path = entry.get("container_path") or os.path.basename(entry["path"])
            member_name = os.path.basename(container_path)
            purl_path = container_path.replace("\\", "/")
            comp_purl = PackageURL(
                type="file", name=member_name, qualifiers={"path": purl_path}
            ).to_string()
            comp = Component(
                type=Type.library,
                name=member_name,
                purl=comp_purl,
                scope=Scope.required,
                evidence=create_component_evidence(f, 0.8),
                properties=[
                    Property(name="internal:srcFile", value=f),
                    Property(name="internal:containerPath", value=purl_path),
                ],
            )
            comp.bom_ref = RefType(comp_purl)
            hashes = calculate_hashes(entry["path"])
            if hashes.get("sha256"):
                comp.hashes = [Hash(alg=HashAlg.SHA_256, content=hashes["sha256"])]
            member_components.append(comp)
        if member_components:
            track_dependency(dependencies_dict, parent, member_components)
        # The package signature (AppxSignature.p7x) is read from the
        # container itself, the same route an APK takes: its assets ride
        # the package and the block joins the run-level assembly.
        member_components += _register_package_crypto(f)
        return member_components
    finally:
        if collection and collection.get("temp_dir"):
            shutil.rmtree(collection["temp_dir"], ignore_errors=True)


def process_clickonce_file(
    dependencies_dict: dict[str, set],
    f: str,
    sbom: CycloneDX,
) -> list[Component]:
    """Process one ClickOnce deployment manifest: identity from XML.

    The deployment identity (name, version, public key token) is the
    component; the update URL and requested trust ride as properties.
    Refusals reach the BOM beside the component (rule 32).
    """
    block = parse_clickonce(f)
    if block is None:
        parent = default_parent([f])
        parent.properties = [
            Property(name="internal:srcFile", value=f),
            Property(name="internal:container_refusal", value="manifest_unparseable"),
        ]
        if not sbom.metadata.component.components:
            sbom.metadata.component.components = []
        _add_to_parent_component(sbom.metadata.component.components, parent)
        return []
    identity = block.get("identity") or {}
    name = identity.get("name") or os.path.basename(f)
    version = str(identity.get("version") or "")
    token = identity.get("publicKeyToken")
    purl = PackageURL(
        type="generic", name=name, version=version or None,
        qualifiers={"public_key_token": token} if token else None,
    ).to_string()
    parent = Component(
        type=Type.application,
        name=name,
        version=version,
        purl=purl,
        evidence=create_component_evidence(f, 1.0),
    )
    parent.bom_ref = RefType(purl)
    parent.properties = [
        Property(name="internal:srcFile", value=f),
        Property(name="internal:containerKind", value=f"clickonce-{block.get('kind')}"),
        Property(name="internal:version_source", value="deployment_identity"),
    ]
    if block.get("update_url"):
        parent.properties.append(
            Property(name="internal:clickonceUpdateUrl", value=block["update_url"])
        )
    if block.get("publisher"):
        parent.properties.append(
            Property(name="internal:clickoncePublisher", value=block["publisher"])
        )
    if block.get("signature_present"):
        parent.properties.append(
            Property(name="internal:clickonceSigned", value="true")
        )
    if block.get("refusals"):
        parent.properties.append(
            Property(name="internal:clickonce_refusals", value=", ".join(sorted(set(block["refusals"]))))
        )
    if not sbom.metadata.component.components:
        sbom.metadata.component.components = []
    _add_to_parent_component(sbom.metadata.component.components, parent)
    return []


def process_msi_file(
    dependencies_dict: dict[str, set],
    f: str,
    sbom: CycloneDX,
) -> list[Component]:
    """Process one ``.msi`` database: identity from its Property table.

    The parent component carries the product identity and codes; refusals
    and degradations reach the BOM as properties (rule 32). Embedded
    cabinets and Binary-table streams are named as properties without being
    emitted as components — the File table, not the CAB listing, is the
    package's own statement of what it ships.
    """
    refusals: list[str] = []
    degradations: list[str] = []
    msi_block = parse_msi(f, refusals, degradations)
    identity = msi_block.get("identity") or {}
    name = identity.get("product_name") or os.path.basename(f)
    version = str(identity.get("product_version") or "")
    purl = PackageURL(type="generic", name=name, version=version or None).to_string()
    parent = Component(
        type=Type.application,
        name=name,
        version=version,
        purl=purl,
        evidence=create_component_evidence(f, 1.0),
    )
    parent.bom_ref = RefType(purl)
    parent.properties = [
        Property(name="internal:srcFile", value=f),
        Property(name="internal:containerKind", value="msi"),
    ]
    scalar_props = {
        "internal:msiProductCode": identity.get("product_code"),
        "internal:msiUpgradeCode": identity.get("upgrade_code"),
        "internal:msiPackageCode": identity.get("package_code"),
        "internal:msiManufacturer": identity.get("manufacturer"),
        "internal:fileCount": msi_block.get("file_count"),
        "internal:componentCount": msi_block.get("component_count"),
        "internal:customActionCount": msi_block.get("custom_action_count"),
    }
    for key, value in scalar_props.items():
        if value:
            parent.properties.append(Property(name=key, value=str(value)))
    if msi_block.get("digital_signature_present"):
        parent.properties.append(
            Property(name="internal:msiDigitalSignature", value="present")
        )
    if refusals:
        parent.properties.append(
            Property(name="internal:msi_refusals", value=", ".join(sorted(set(refusals))))
        )
    if degradations:
        parent.properties.append(
            Property(name="internal:msi_degradations", value=", ".join(sorted(set(degradations))))
        )
    if not sbom.metadata.component.components:
        sbom.metadata.component.components = []
    _add_to_parent_component(sbom.metadata.component.components, parent)
    return []


def process_cab_file(
    dependencies_dict: dict[str, set],
    f: str,
    sbom: CycloneDX,
) -> list[Component]:
    """Process one standalone cabinet: the member listing becomes components.

    Members are listed, not extracted, here: the component carries the
    member path and size. Refusals (unsupported folder compression, unsafe
    paths) reach the BOM beside the parent (rule 32).
    """
    cab_block = parse_cab(f)
    purl = PackageURL(type="generic", name=os.path.basename(f)).to_string()
    parent = Component(
        type=Type.library,
        name=os.path.basename(f),
        purl=purl,
        evidence=create_component_evidence(f, 1.0),
    )
    parent.bom_ref = RefType(purl)
    parent.properties = [
        Property(name="internal:srcFile", value=f),
        Property(name="internal:containerKind", value="cab"),
        Property(name="internal:memberCount", value=str(cab_block.get("member_count") or 0)),
    ]
    refusals = cab_block.get("refusals") or []
    if refusals:
        parent.properties.append(
            Property(name="internal:cab_refusals", value=", ".join(sorted(set(refusals))))
        )
    member_components: list[Component] = []
    for member in (cab_block.get("members") or [])[:1024]:
        member_purl = PackageURL(
            type="file", name=os.path.basename(member["name"]), qualifiers={"path": member["name"]}
        ).to_string()
        comp = Component(
            type=Type.library,
            name=member["name"],
            purl=member_purl,
            evidence=create_component_evidence(f, 0.6),
            properties=[
                Property(name="internal:srcFile", value=f),
                Property(name="internal:cabMember", value="true"),
            ],
        )
        comp.bom_ref = RefType(member_purl)
        member_components.append(comp)
    if not sbom.metadata.component.components:
        sbom.metadata.component.components = []
    _add_to_parent_component(sbom.metadata.component.components, parent)
    if member_components:
        track_dependency(dependencies_dict, parent, member_components)
    return member_components


def _decoded_digest(value: object, prefix: str, length: int) -> str | None:
    """The hex form of a prefixed base64 digest, or None when it is not one.

    A digest of the wrong length is not a hash of its algorithm, and the
    CycloneDX model refuses it, which would cost the program its whole SBOM.
    """
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value.removeprefix(prefix), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw.hex() if len(raw) == length else None


def process_dotnet_dependencies(
    dotnet_deps: dict[str, dict], dependencies_dict: dict[str, set]
) -> list[Component]:
    """
    Process the dotnet dependencies metadata extracted for binary overlays

    Args:
        dotnet_deps (dict[str, dict]): PE dependencies metadata
        dependencies_dict (dict[str, set]): Existing dependencies dictionary

    Returns:
        list: New component list
    """
    components = []
    libraries = dotnet_deps.get("libraries") if isinstance(dotnet_deps, dict) else None
    if not isinstance(libraries, dict):
        libraries = {}
    # k: 'Microsoft.CodeAnalysis.Analyzers/3.3.4'
    # v: {'type': 'package', 'serviceable': True,
    #      'sha512': 'sha512-AxkxcPR+rheX0SmvpLVIGLhOUXAKG5vuc+aqo5r68g==',
    #      'path': 'microsoft.codeanalysis.analyzers/3.3.4',
    #      'hashPath': 'microsoft.codeanalysis.analyzers.3.3.4.nupkg.sha512'
    #    }
    for k, v in libraries.items():
        key = split_package_key(k)
        if not key or not isinstance(v, dict):
            LOG.debug(f"Skipping malformed deps.json library entry {k!r}")
            continue
        name, version = key
        purl = f"pkg:nuget/{name}@{version}"
        path = v.get("path")
        hash_path = v.get("hashPath")
        comp = Component(
            type=Type.application if v.get("type") == "project" else Type.library,
            name=name,
            version=version,
            purl=purl,
            scope=Scope.required,
            evidence=create_component_evidence(path, 1.0) if path and isinstance(path, str) else {},
            properties=[
                # W3.5: the deps.json overlay is the one producer that
                # states actual NuGet package versions; the property keeps
                # it distinguishable from the assembly versions the
                # AssemblyRef path carries in the same slot.
                Property(name="internal:version_source", value="package_version"),
                Property(name="internal:serviceable", value=str(v.get("serviceable")).lower()),
                Property(
                    name="internal:hash_path",
                    value=hash_path if isinstance(hash_path, str) else None,
                ),
            ],
        )
        if digest := _decoded_digest(v.get("sha512"), "sha512-", 64):
            comp.hashes = [Hash(alg=HashAlg.SHA_512, content=digest)]
        comp.bom_ref = RefType(purl)
        components.append(comp)
    targets = dotnet_deps.get("targets") if isinstance(dotnet_deps, dict) else None
    if not isinstance(targets, dict):
        targets = {}
    for tv in targets.values():
        if not isinstance(tv, dict):
            continue
        for k, v in tv.items():
            key = split_package_key(k)
            if not key or not isinstance(v, dict):
                LOG.debug(f"Skipping malformed deps.json target entry {k!r}")
                continue
            purl = f"pkg:nuget/{key[0]}@{key[1]}"
            depends_on = []
            dependencies = v.get("dependencies")
            if isinstance(dependencies, dict):
                for adep_name, adep_version in dependencies.items():
                    if isinstance(adep_name, str) and isinstance(adep_version, str):
                        depends_on.append(f"pkg:nuget/{adep_name}@{adep_version}")
            if not dependencies_dict.get(purl):
                dependencies_dict[purl] = set()
            dependencies_dict[purl].update(depends_on)
    return components


# The .NET runtime packs a self-contained program names in its deps.json as
# ``runtimepack.<framework>.Runtime.<rid>/<version>``, with the identity of the
# repository they are built from. That is how blint names a .NET runtime it
# recognises by its native code (blint.lib.embedded_ident), so one runtime is one
# component whichever evidence found it. The Windows Desktop runtime has no
# product of its own in the CPE dictionary.
DOTNET_RUNTIME_PACKS = {
    "Microsoft.NETCore.App": (DOTNET_RUNTIME_PURL, DOTNET_RUNTIME_CPE),
    "Microsoft.AspNetCore.App": (
        "pkg:github/dotnet/aspnetcore",
        "cpe:2.3:a:microsoft:asp.net_core:{version}:*:*:*:*:*:*:*",
    ),
    "Microsoft.WindowsDesktop.App": ("pkg:github/dotnet/windowsdesktop", None),
}
DOTNET_RUNTIME_PACK_RE = re.compile(
    r"runtimepack\.(?P<framework>[A-Za-z.]+)\.Runtime\.(?P<rid>[A-Za-z0-9.-]+)"
)
# The characters of a NuGet package id and the shape of a normalized version. The
# deps.json of a scanned program is untrusted, and anything else in a purl would
# name another package.
NUGET_ID_RE = re.compile(r"[A-Za-z0-9_]+(?:[.-][A-Za-z0-9_]+)*")
NUGET_VERSION_RE = re.compile(r"\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.-]+)?")


def _bundle_library_keys(libraries: dict, library_type: str) -> dict[str, tuple[str, str]]:
    """The ``name/version`` keys of one library type with their two parts."""
    keys = {}
    for key, library in libraries.items():
        if not isinstance(library, dict) or library.get("type") != library_type:
            continue
        name, _, version = key.partition("/")
        if NUGET_ID_RE.fullmatch(name) and NUGET_VERSION_RE.fullmatch(version):
            keys[key] = (name, version)
        else:
            LOG.debug(f"Skipping malformed deps.json library entry {key!r}")
    return keys


def merge_dotnet_bundle_components(
    lib_components: list[Component],
    deps: dict[str, Any],
    dependencies_dict: dict[str, set],
    exe: str,
) -> list[Component]:
    """Add what the deps.json inside a .NET single-file program names.

    Packages become ``pkg:nuget`` components and runtime packs become the
    runtime they carry. The program and the projects it references are left
    out: they have a name and a version of their own but were never published,
    and a purl made of the two could name an unrelated package.

    The SDK also lists packages that put no file in the program, because the
    package only refers to others or because the runtime has a newer copy of
    the same assemblies. They were resolved but are not in the program, which
    is what the ``optional`` scope says.
    """
    libraries = deps.get("libraries")
    libraries = libraries if isinstance(libraries, dict) else {}
    packages = _bundle_library_keys(libraries, "package")
    runtime_target = deps.get("runtimeTarget")
    target_name = runtime_target.get("name") if isinstance(runtime_target, dict) else None
    targets = deps.get("targets")
    if isinstance(targets, dict) and isinstance(target_name, str):
        target = targets.get(target_name)
    else:
        target = None
    target = target if isinstance(target, dict) else {}
    package_target = {}
    without_files = set()
    for key, (name, version) in packages.items():
        entry = target.get(key)
        if not isinstance(entry, dict):
            continue
        if not _publishes_files(entry):
            without_files.add(f"pkg:nuget/{name}@{version}")
        needs = entry.get("dependencies")
        package_target[key] = {
            "dependencies": {
                needed: needed_version
                for needed, needed_version in (needs if isinstance(needs, dict) else {}).items()
                if f"{needed}/{needed_version}" in packages
            }
        }
    components = process_dotnet_dependencies(
        {
            "libraries": {key: libraries[key] for key in packages},
            "targets": {"runtime": package_target},
        },
        dependencies_dict,
    )
    for comp in components:
        if comp.purl in without_files:
            comp.scope = Scope.optional
    merged = lib_components + components
    for name, version in _bundle_library_keys(libraries, "runtimepack").values():
        match = DOTNET_RUNTIME_PACK_RE.fullmatch(name)
        identity = DOTNET_RUNTIME_PACKS.get(match.group("framework")) if match else None
        if identity is None:
            LOG.debug(f"Skipping the unknown runtime pack {name!r}")
            continue
        merged = _merge_runtime_pack(
            merged, identity, name.removeprefix("runtimepack."), version, exe
        )
    return merged


def _publishes_files(target_entry: dict) -> bool:
    """Whether a package's entry in the runtime target puts files in the program.

    ``_._`` is how NuGet marks a folder that is empty on purpose.
    """
    listings = (
        target_entry.get(kind) for kind in ("runtime", "native", "resources", "runtimeTargets")
    )
    return any(
        os.path.basename(path) != "_._"
        for listing in listings
        if isinstance(listing, dict)
        for path in listing
    )


def _merge_runtime_pack(
    lib_components: list[Component],
    identity: tuple[str, str | None],
    pack: str,
    version: str,
    exe: str,
) -> list[Component]:
    """Add the runtime one pack carries, or tag the component that names it."""
    base_purl, cpe = identity
    purl = f"{base_purl}@{version}"
    pack_property = Property(name="internal:dotnet_runtime_pack", value=f"{pack}/{version}")
    for comp in lib_components:
        if comp.purl == purl:
            comp.properties = (comp.properties or []) + [pack_property]
            return lib_components
    comp = create_dynamic_component({"purl": purl, "tag": "NEEDED"}, exe)
    comp.properties = (comp.properties or []) + [pack_property]
    # The CPE of a prerelease keeps the tag in another field, and .NET Core 3
    # was another product.
    if cpe and re.fullmatch(r"(?:[5-9]|\d{2,})\.\d+\.\d+", version):
        comp.cpe = cpe.format(version=version)
    # The same runtime, recognised by its native code but without a version.
    return [known for known in lib_components if known.purl != base_purl] + [comp]


def process_go_dependencies(go_deps: dict[str, dict]) -> list[Component]:
    """
    Process the go dependencies metadata extracted for binary overlays

    A ``replace`` entry names what was compiled in, so the component is the
    replacement and the module it stands for is kept in the
    ``internal:go_replaced_module`` property. Several modules can have the same
    replacement, which is one component. A module compiled from a directory gets
    a component without a version and without a purl, because no published
    version, and so no advisory, describes its code.

    Args:
        go_deps (dict[str, str]): dependencies metadata

    Returns:
        list: New component list
    """
    components: dict[str, Component] = {}
    for name, entry in go_deps.items():
        properties = []
        module = {"path": name, **entry}
        replacement = entry.get("replace") or {}
        if replacement:
            replaced = f"{name}@{entry['version']}" if entry.get("version") else name
            properties.append(Property(name="internal:go_replaced_module", value=replaced))
            if not replacement.get("local"):
                module = replacement
        # A module of a go.work workspace has the version ``(devel)`` and no
        # replacement line. It comes from a directory just the same.
        if replacement.get("local") or module.get("version") in (None, "", GO_DEVEL_VERSION):
            comp = _local_go_component(name, replacement.get("path"))
        else:
            comp = _published_go_component(module)
        known = components.setdefault(comp.bom_ref.root, comp)
        known.hashes = known.hashes or comp.hashes
        if properties:
            known.properties = (known.properties or []) + properties
    return list(components.values())


def _local_go_component(name: str, directory: str | None) -> Component:
    """A Go module that was compiled from a directory of the build machine."""
    comp = Component(
        type=Type.library,
        name=name,
        scope=Scope.required,
        properties=[Property(name="internal:go_module_source", value="local")],
    )
    if directory:
        comp.properties.append(Property(name="internal:go_replacement_path", value=directory))
    comp.bom_ref = RefType(f"go-local/{name}")
    return comp


def _published_go_component(module: dict) -> Component:
    """A Go module at a published version, with the module's own h1 hash."""
    name, version = module["path"], module["version"]
    # We need to construct a purl by pretending the module name is the name with no namespace
    # This would make this compatible with cdxgen and depscan
    # See https://github.com/CycloneDX/cdxgen/issues/897 and #83
    # purl specification uses namespace hack for go to make this identifier use slash
    comp = Component(
        type=Type.library,
        name=name,
        version=version,
        purl=f"pkg:golang/{name.lower()}@{version}",
        scope=Scope.required,
        evidence=create_component_evidence(name, 1.0),
    )
    if digest := _decoded_digest(module.get("hash"), "h1:", 32):
        comp.hashes = [Hash(alg=HashAlg.SHA_256, content=digest)]
    comp.bom_ref = RefType(f"pkg:golang/{name}@{version}")
    return comp


# How sure the identity of a crate is. cargo auditable writes what Cargo
# resolved for the build, so name and version are as good as stated by the
# build itself. The number is below the 1.0 of Go's build information, because
# the linker may have left a listed crate out. A source path is a string in the
# program that names the crate by a convention; 0.6 is the number blint gives
# the best of its other inferred names (``components_from_recovered_dependencies``).
RUST_CONFIDENCE = {RUST_EVIDENCE_AUDITABLE: 0.9, RUST_EVIDENCE_SOURCE_PATH: 0.6}
RUST_CRATE_LIST = "internal:rust_crate_list"
RUST_CRATE_SOURCE = "internal:rust_crate_source"
RUST_DEPENDENCY_KIND = "internal:rust_dependency_kind"
RUST_PACKAGE = "internal:rust_package"


def _rust_evidence_of(dependency: dict) -> list[str]:
    """How a crate is known. An entry that does not say comes from a list."""
    return dependency.get("evidence") or [RUST_EVIDENCE_AUDITABLE]


def _rust_source_of(dependency: dict) -> str:
    """Where Cargo took a crate from. An entry that does not say is from crates.io."""
    return dependency.get("source") or CRATES_IO


def _rust_crate_ref(dependency: dict) -> str:
    """The bom-ref of a crate.

    A crate that is not from crates.io has no purl, and its name and version
    can be those of an unrelated crate there. It gets a ref of its own, in the
    way of the ``go-local/`` modules.
    """
    identity = f"{dependency['name']}@{dependency['version']}"
    source = _rust_source_of(dependency)
    if source == CRATES_IO:
        return f"pkg:cargo/{identity}"
    return f"cargo-{re.sub(r'[^0-9A-Za-z._-]', '-', source)}/{identity}"


def add_rust_crates(
    metadata: dict[str, Any],
    parent: Component,
    dependencies_dict: dict[str, set],
    exe: str,
) -> tuple[list[Component], set[int]]:
    """The crate components of a program; what the embedded list says of it goes to ``parent``.

    Returns the components and the ``id`` of each one that the program has
    only through another crate, so that the caller links it there alone.
    """
    rust_deps = metadata.get("rust_dependencies") or []
    components = process_rust_dependencies(rust_deps, dependencies_dict, exe)
    if crate_list := metadata.get("rust_crate_list") or (rust_deps and "partial"):
        parent.properties.append(Property(name=RUST_CRATE_LIST, value=crate_list))
    if package := metadata.get("rust_package"):
        # One package can build several programs, so the program keeps the name
        # of its file. It gets no purl of the package either: Cargo builds even
        # a published program from a directory, and the list calls it local.
        identity = f"{package['name']}@{package['version']}"
        parent.properties.append(Property(name=RUST_PACKAGE, value=identity))
        if not parent.version:
            parent.version = Version(package["version"])
    indirect = {
        id(component)
        for component, dependency in zip(components, rust_deps, strict=True)
        if dependency.get("transitive")
    }
    return components, indirect


def _rust_component_evidence(
    dependency: dict, exe: str | None, has_purl: bool
) -> ComponentEvidence:
    """The identity methods of a crate and the program it was found in."""
    methods = []
    context = []
    for kind in _rust_evidence_of(dependency):
        if kind == RUST_EVIDENCE_AUDITABLE:
            technique, value = Technique.manifest_analysis, AUDIT_SECTION
        else:
            technique, value = Technique.binary_analysis, dependency.get("source_path")
        methods.append(Method(technique=technique, value=value, confidence=RUST_CONFIDENCE[kind]))
        context.append(kind)
    return ComponentEvidence(
        identity=ComponentIdentityEvidence(
            field=FieldModel.purl if has_purl else FieldModel.name,
            confidence=max(method.confidence for method in methods),
            methods=methods,
        ),
        occurrences=[
            Occurrence(
                location=display_path(exe), additionalContext=f"evidence={','.join(context)}"
            )
        ]
        if exe
        else None,
    )


def process_rust_dependencies(
    rust_deps: list, dependencies_dict: dict[str, set], exe: str | None = None
) -> list[Component]:
    """
    Process the rust dependencies metadata extracted for binary overlays

    A crate that only ran while the program was built has the scope
    ``excluded``. Crates known only from source paths are marked as part of a
    partial list. Only crates of crates.io have a purl: for any other one, and
    for the crates of the standard library, a property names the source.

    Args:
        rust_deps (list): dependencies metadata
        dependencies_dict (dict[str, set]): receives the edges between crates
        exe (str): path of the program, for the occurrences

    Returns:
        list: New component list
    """
    components = []
    refs = [_rust_crate_ref(dep) for dep in rust_deps]
    for dependency, ref in zip(rust_deps, refs, strict=True):
        kind = dependency.get("kind") or "runtime"
        source = _rust_source_of(dependency)
        properties = []
        if RUST_EVIDENCE_AUDITABLE not in _rust_evidence_of(dependency):
            properties.append(Property(name=RUST_CRATE_LIST, value="partial"))
        if dependency.get("standard_library"):
            properties.append(Property(name=RUST_CRATE_SOURCE, value="standard-library"))
        elif source != CRATES_IO:
            properties.append(Property(name=RUST_CRATE_SOURCE, value=source))
        if kind != "runtime":
            properties.append(Property(name=RUST_DEPENDENCY_KIND, value=kind))
        comp = Component(
            type=Type.library,
            name=dependency["name"],
            version=dependency["version"],
            purl=ref if source == CRATES_IO else None,
            # A kind that is not known says nothing against the crate being in
            # the program, so only build-time crates are left out of it.
            scope=Scope.excluded if kind == "build" else Scope.required,
            evidence=_rust_component_evidence(dependency, exe, source == CRATES_IO),
            properties=properties or None,
        )
        comp.bom_ref = RefType(ref)
        components.append(comp)
        # Recover the dependency tree
        edges = dependencies_dict.setdefault(ref, set())
        for position in dependency.get("dependencies") or []:
            if position < len(refs) and refs[position] != ref:
                edges.add(refs[position])
    return components


def _merge_duplicate_crate(existing: Component, duplicate: Component) -> None:
    """Fold a crate found in another program into the component kept for both.

    Every way the crate was found is kept, with the highest confidence. What
    was said of one program only (a build-time crate, a crate of the standard
    library, a partial list) stays when it holds for both.
    """
    known, new = existing.evidence.identity, duplicate.evidence.identity
    techniques = {method.technique for method in known.methods}
    known.methods += [method for method in new.methods if method.technique not in techniques]
    known.methods.sort(key=lambda method: -method.confidence)
    known.confidence = max(known.confidence, new.confidence)
    occurrences = existing.evidence.occurrences or []
    locations = {occurrence.location for occurrence in occurrences}
    occurrences += [
        occurrence
        for occurrence in duplicate.evidence.occurrences or []
        if occurrence.location not in locations
    ]
    existing.evidence.occurrences = occurrences or None
    if duplicate.scope == Scope.required:
        existing.scope = Scope.required
    of_duplicate = {(item.name, item.value) for item in duplicate.properties or []}
    own = {RUST_CRATE_LIST, RUST_CRATE_SOURCE, RUST_DEPENDENCY_KIND}
    kept = [
        item
        for item in existing.properties or []
        if item.name not in own or (item.name, item.value) in of_duplicate
    ]
    names = {item.name for item in kept}
    kept += [
        item
        for item in duplicate.properties or []
        if item.name not in own and item.name not in names
    ]
    existing.properties = kept or None


def _embedded_licenses(entry: dict) -> list[dict]:
    """The license choices of an embedded CycloneDX component, as plain dicts."""
    licenses = []
    for choice in entry.get("licenses") or []:
        if not isinstance(choice, dict):
            continue
        if expression := choice.get("expression"):
            licenses.append({"expression": str(expression)})
            continue
        license_entry = choice.get("license") or {}
        if license_id := license_entry.get("id"):
            licenses.append({"license": {"id": str(license_id)}})
        elif license_name := license_entry.get("name"):
            licenses.append({"license": {"name": str(license_name)}})
    return licenses


def _embedded_hashes(entry: dict) -> list[Hash]:
    """The hashes of an embedded CycloneDX component blint's model accepts."""
    hashes = []
    for entry_hash in entry.get("hashes") or []:
        if not isinstance(entry_hash, dict):
            continue
        alg = entry_hash.get("alg")
        try:
            hashes.append(Hash(alg=HashAlg(alg), content=entry_hash.get("content")))
        except (KeyError, TypeError, ValueError) as e:
            LOG.debug(f"Skipping unusable hash {alg} for {entry.get('name')}: {e}")
    return hashes


def _flatten_embedded_components(entries: list) -> list[dict]:
    """Every component of an embedded document, nested ones included.

    A shaded jar lists the libraries it bundles as nested components; they are
    in the image as much as their parent, so they are returned alongside it.
    """
    flat = []
    pending = list(entries or [])
    while pending:
        entry = pending.pop(0)
        if not isinstance(entry, dict):
            continue
        flat.append(entry)
        pending.extend(entry.get("components") or [])
    return flat


def process_graalvm_sbom_dependencies(
    document: dict, dependencies_dict: dict[str, set], exe: str
) -> list[Component]:
    """
    Process the CycloneDX document a GraalVM native image embeds behind its
    ``sbom`` symbol, the way ``process_rust_dependencies`` handles
    cargo-auditable data.

    Each embedded component, nested ones included, keeps its group, version,
    purl, scope, hashes and licenses, and records that it came from the
    binary's embedded SBOM (``internal:embedded_sbom``). Components without a
    purl are skipped, since nothing can match them. Quarkus marks the
    build-time libraries that never reach the image with the ``excluded``
    scope, and that scope is kept so consumers can tell them apart.

    The embedded ``dependencies`` graph is carried over after translating each
    embedded bom-ref to the purl blint uses as the bom-ref. Edges to or from a
    component that was skipped, or to the document's own root component, are
    dropped, so no edge points at a component missing from the output. The
    document's ``metadata`` is never copied: the SBOM's parent component
    describes the binary blint parsed.

    Args:
        document (dict): The parsed CycloneDX document.
        dependencies_dict (dict[str, set]): The dictionary to store the dependencies.
        exe (str): Path of the scanned binary.

    Returns:
        list: New component list.
    """
    exe_name = os.path.basename(exe)
    components = []
    ref_to_purl: dict[str, str] = {}
    seen_purls: set[str] = set()
    for entry in _flatten_embedded_components(document.get("components")):
        name = entry.get("name")
        purl = entry.get("purl")
        if not name or not purl or not isinstance(purl, str):
            continue
        ref_to_purl[str(entry.get("bom-ref") or purl)] = purl
        ref_to_purl[purl] = purl
        if purl in seen_purls:
            continue
        seen_purls.add(purl)
        try:
            comp_type = Type(entry.get("type") or Type.library.value)
        except ValueError:
            comp_type = Type.library
        try:
            scope = Scope(entry.get("scope") or Scope.required.value)
        except ValueError:
            scope = Scope.required
        comp = Component(
            type=comp_type,
            group=entry.get("group") or None,
            name=name,
            version=entry.get("version") or None,
            purl=purl,
            hashes=_embedded_hashes(entry) or None,
            licenses=_embedded_licenses(entry) or None,
            scope=scope,
            properties=[Property(name="internal:embedded_sbom", value=exe_name)],
            evidence=create_component_evidence(f"{exe_name}!embedded-sbom", 0.8),
        )
        comp.bom_ref = RefType(purl)
        components.append(comp)
        dependencies_dict.setdefault(purl, set())
    for entry in document.get("dependencies") or []:
        if not isinstance(entry, dict):
            continue
        ref = ref_to_purl.get(str(entry.get("ref")))
        if not ref:
            continue
        for aref in entry.get("dependsOn") or []:
            target = ref_to_purl.get(str(aref))
            if target and target != ref:
                dependencies_dict[ref].add(target)
    return components


def track_dependency(
    dependencies_dict: dict[str, set],
    parent_component: Component | None,
    app_components: list[Component],
) -> None:
    """
    Track dependencies between components and update the dependencies dict.

    Args:
        dependencies_dict (dict[str, set]): The dictionary to store the dependencies.
        parent_component (Component): The parent component.
        app_components (list): The list of application components.

    Returns:
        None
    """
    if parent_component:
        if not dependencies_dict.get(parent_component.bom_ref.model_dump(mode="python")):
            dependencies_dict[parent_component.bom_ref.model_dump(mode="python")] = set()
        for acomp in app_components:
            if not dependencies_dict.get(acomp.bom_ref.model_dump(mode="python")):
                dependencies_dict[acomp.bom_ref.model_dump(mode="python")] = set()
            # Prevent self loops
            if parent_component.bom_ref.model_dump(mode="python") != acomp.bom_ref.model_dump(
                mode="python"
            ):
                dependencies_dict[parent_component.bom_ref.model_dump(mode="python")].add(
                    acomp.bom_ref.model_dump(mode="python")
                )
    else:
        for acomp in app_components:
            if not dependencies_dict.get(acomp.bom_ref.model_dump(mode="python")):
                dependencies_dict[acomp.bom_ref.model_dump(mode="python")] = set()


def reconcile_shadowed_dotnet_components(
    components: list[Component],
) -> tuple[list[Component], set[str]]:
    """Drop AssemblyRef components whose package this run named at its NuGet
    version, now that the whole component set is visible.

    ``merge_dotnet_assembly_ref_components`` tags such components with
    ``internal:shadowed_by`` instead of dropping them, because the purl
    overlay may know a package name from a manifest or a source BOM while no
    scanned file ever emits that package's component (a single dll scanned
    inside a directory that holds another application's manifest). Here,
    with every component in hand, a tagged component is dropped only when
    the shadowing component actually exists, and the tag is stripped from
    survivors either way. Returns the surviving components and the bom refs
    removed, for the caller to prune from the dependency graph.
    """
    def _ref(comp: Component) -> str:
        try:
            return comp.bom_ref.model_dump(mode="python")
        except AttributeError:
            return str(getattr(comp, "purl", "") or "")

    refs_in_run = {_ref(comp) for comp in components}
    survivors: list[Component] = []
    removed: set[str] = set()
    for comp in components:
        shadows = [
            prop.value
            for prop in getattr(comp, "properties", None) or []
            if prop.name == "internal:shadowed_by"
        ]
        if shadows:
            comp.properties = [
                prop for prop in comp.properties if prop.name != "internal:shadowed_by"
            ]
        if any(shadow and shadow != _ref(comp) and shadow in refs_in_run for shadow in shadows):
            removed.add(_ref(comp))
            continue
        survivors.append(comp)
    return survivors, removed


def trim_components(components: list[Component]) -> list[Component]:
    """
    Trims duplicate components from the input list and returns the result.

    Args:
        components (list): A list of components to be trimmed.

    Returns:
        list: A list of unique components after trimming duplicates.
    """
    added_dict: dict[str, Component] = {}
    for comp in components:
        ref = comp.bom_ref.model_dump(mode="python")
        if existing := added_dict.get(ref):
            merge_duplicate_file_state(existing, comp)
            if ref.startswith(("pkg:cargo/", "cargo-")) and existing.scope and comp.scope:
                _merge_duplicate_crate(existing, comp)
        else:
            added_dict[ref] = comp
    return [added_dict[k] for k in sorted(added_dict.keys())]


def split_package_key(key: object) -> tuple[str, str] | None:
    """``Name/1.2.3`` (a deps.json library or target key) as (name, version).

    None for anything that is not a non-empty ``name/version`` string.
    """
    if not isinstance(key, str):
        return None
    name, _, rest = key.partition("/")
    version = rest.split("/", 1)[0]
    if not name or not version:
        return None
    return name, version


def _version_tuple(value: object) -> tuple | None:
    """A dotted version padded to four numeric parts, or None when it is not
    one, so ``13.0`` and ``13.0.0.0`` compare equal."""
    if not isinstance(value, str):
        return None
    match = re.match(r"\s*(\d+(?:\.\d+){0,3})", value)
    if not match:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def metadata_file_version(metadata: dict[str, Any]) -> str | None:
    """The PE VERSIONINFO FileVersion of a parsed binary, if it has one."""
    resources = metadata.get("resources")
    version_metadata = resources.get("version_metadata") if isinstance(resources, dict) else None
    if isinstance(version_metadata, dict) and version_metadata.get("FileVersion"):
        return str(version_metadata["FileVersion"])
    version_info = metadata.get("version_info")
    if not isinstance(version_info, dict):
        return None
    for table in (version_info.get("strings") or {}).values():
        if isinstance(table, dict) and table.get("FileVersion"):
            return str(table["FileVersion"])
    fixed = version_info.get("fixed")
    if isinstance(fixed, dict) and fixed.get("file_version"):
        return str(fixed["file_version"])
    return None


def build_deps_json_index(exe_files: list[str]) -> dict[str, dict[str, list[dict]]]:
    """Index the packages named by the ``.deps.json`` files beside the scanned
    binaries: ``{directory: {assembly stem (lowercase): [record, ...]}}``.

    A build output directory carries one manifest per application
    (``app.deps.json``), and the package assemblies the build copied beside
    it (``Newtonsoft.Json.dll``) have no manifest of their own: parsed on
    their own, their identity falls back to the assembly version, which
    restates the very package the manifest names at a version that is not a
    NuGet version. Each record carries the package name and version, the
    manifest it came from, and the ``assemblyVersion``/``fileVersion`` the
    manifest states for the assembly, so a file can be matched against the
    manifest that actually describes it (``resolve_deps_json_identity``).

    Only the directories that hold binaries being scanned are read, only
    files ending ``.deps.json`` within them, and a record is only ever
    offered to files in the same directory. Malformed manifests and entries
    are skipped.
    """
    from blint.lib.pe_dotnet_shape import MAX_DEPS_JSON_BYTES

    index: dict[str, dict[str, list[dict]]] = {}
    directories = sorted({os.path.dirname(os.path.abspath(exe)) for exe in exe_files})
    for parent in directories:
        try:
            names = sorted(os.listdir(parent))
        except OSError:
            continue
        by_stem: dict[str, list[dict]] = {}
        for name in names:
            if not name.lower().endswith(".deps.json"):
                continue
            path = os.path.join(parent, name)
            try:
                if os.path.getsize(path) > MAX_DEPS_JSON_BYTES:
                    continue
                with open(path, "rb") as handle:
                    decoded = orjson.loads(handle.read())
            except (OSError, orjson.JSONDecodeError):
                continue
            libraries = decoded.get("libraries") if isinstance(decoded, dict) else None
            if not isinstance(libraries, dict):
                continue
            manifest_stem = name[: -len(".deps.json")].lower()
            runtime_files: dict[str, dict[str, dict]] = {}
            targets = decoded.get("targets")
            for target in targets.values() if isinstance(targets, dict) else []:
                if not isinstance(target, dict):
                    continue
                for package_key, package_entry in target.items():
                    runtime = package_entry.get("runtime") if isinstance(package_entry, dict) else None
                    if not isinstance(runtime, dict):
                        continue
                    files = runtime_files.setdefault(str(package_key), {})
                    for runtime_path, stated in runtime.items():
                        stated = stated if isinstance(stated, dict) else {}
                        files.setdefault(
                            os.path.basename(str(runtime_path)).lower(),
                            {
                                "av": stated.get("assemblyVersion"),
                                "fv": stated.get("fileVersion"),
                            },
                        )
            for package_key, library in libraries.items():
                key = split_package_key(package_key)
                if not key or not isinstance(library, dict):
                    LOG.debug(f"Skipping malformed deps.json library entry {package_key!r} in {path}")
                    continue
                files = runtime_files.get(package_key) or {}
                # A package with no runtime assemblies is still findable by
                # its own name.
                stems = {
                    base.removesuffix(".dll"): stated for base, stated in files.items()
                } or {key[0].lower(): {}}
                for stem, stated in stems.items():
                    record = {
                        "package": key[0],
                        "version": key[1],
                        "type": library.get("type"),
                        "manifest": manifest_stem,
                        "av": stated.get("av") if isinstance(stated.get("av"), str) else None,
                        "fv": stated.get("fv") if isinstance(stated.get("fv"), str) else None,
                    }
                    bucket = by_stem.setdefault(stem, [])
                    if record not in bucket:
                        bucket.append(record)
        if by_stem:
            index[parent] = by_stem
    if not index:
        return {}
    return {"records": index, "aliases": _deps_json_aliases(index, exe_files)}


def _sha256_of(path: str) -> str | None:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def _deps_json_aliases(
    records_by_dir: dict[str, dict[str, list[dict]]], exe_files: list[str]
) -> dict[str, str]:
    """Map a manifest-less file to a byte-identical scanned file that has
    manifest records in its own directory.

    ``dotnet build`` leaves the same assembly in ``obj/`` (no manifest) and
    in ``bin/`` (with one). Identical content is evidence that the copy is
    the described assembly; a shared name alone is not, so only files with
    the same name and the same SHA-256 are paired.
    """
    described: dict[str, list[str]] = {}
    undescribed: dict[str, list[str]] = {}
    for exe in exe_files:
        path = os.path.abspath(exe)
        base = os.path.basename(path).lower()
        stem = os.path.splitext(base)[0]
        by_stem = records_by_dir.get(os.path.dirname(path)) or {}
        (described if stem in by_stem else undescribed).setdefault(base, []).append(path)
    aliases: dict[str, str] = {}
    for base, copies in undescribed.items():
        sources = described.get(base)
        if not sources:
            continue
        source_hashes: dict[str, str] = {}
        for source in sorted(sources):
            if digest := _sha256_of(source):
                source_hashes.setdefault(digest, source)
        for copy in copies:
            if (digest := _sha256_of(copy)) and digest in source_hashes:
                aliases[copy] = source_hashes[digest]
    return aliases


def _deps_json_records(index: dict, file_path: str, assembly_stem: str | None = None) -> list[dict]:
    """Manifest records for a file: those beside it, or beside the
    byte-identical file it is an alias of."""
    path = os.path.abspath(file_path)
    if assembly_stem is None:
        path = (index.get("aliases") or {}).get(path, path)
    directory = os.path.dirname(path)
    stem = (assembly_stem or os.path.splitext(os.path.basename(path))[0]).lower()
    return ((index.get("records") or {}).get(directory) or {}).get(stem) or []


def deps_json_package_purls(
    index: dict, file_path: str, assembly_name: str, assembly_version: str | None = None
) -> list[str]:
    """Every package purl that may restate the AssemblyRef
    ``assembly_name`` at ``assembly_version``.

    Manifests beside ``file_path`` count for any version. Manifests anywhere
    else in the run count only when their runtime entry has the same
    assembly name and the same assemblyVersion, since a build's other
    outputs (``obj/``, a sibling project) describe the packages the
    reference resolves to.
    """
    purls = [
        f"pkg:nuget/{rec['package']}@{rec['version']}"
        for rec in _deps_json_records(index, file_path, assembly_name)
    ]
    wanted = _version_tuple(assembly_version)
    if wanted is not None:
        stem = assembly_name.lower()
        for by_stem in (index.get("records") or {}).values():
            for rec in by_stem.get(stem) or []:
                if _version_tuple(rec.get("av")) == wanted:
                    purls.append(f"pkg:nuget/{rec['package']}@{rec['version']}")
    return list(dict.fromkeys(purls))


def resolve_deps_json_identity(
    index: dict,
    file_path: str,
    assembly_version: str | None,
    file_version: str | None,
) -> tuple[str, str] | None:
    """The package purl and version a managed file takes from the manifests
    beside it, or None when they do not settle it.

    Several manifests can share a directory (the output of a test project
    and the projects it references), and they disagree about a package's
    version. A record whose stated ``fileVersion`` or ``assemblyVersion``
    differs from the file's own is ruled out. One whose ``fileVersion``
    equals the file's FileVersion is a match, and so is one whose
    ``assemblyVersion`` matches or an application's own manifest naming the
    file; an assembly-version match counts only when the remaining records
    agree on one package version, because every patch release of a package
    usually shares an assembly version. With no evidence on either side the
    records must agree outright.
    """
    records = _deps_json_records(index, file_path)
    file_stem = os.path.splitext(os.path.basename(file_path))[0].lower()
    file_tuple = _version_tuple(file_version)
    assembly_tuple = _version_tuple(assembly_version)
    usable: list[tuple[dict, str]] = []
    for rec in records:
        fv_tuple = _version_tuple(rec.get("fv"))
        av_tuple = _version_tuple(rec.get("av"))
        fv_cmp = None if file_tuple is None or fv_tuple is None else file_tuple == fv_tuple
        av_cmp = None if assembly_tuple is None or av_tuple is None else assembly_tuple == av_tuple
        if fv_cmp is False or av_cmp is False:
            continue
        if fv_cmp:
            kind = "file"
        elif av_cmp or (rec.get("type") == "project" and rec.get("manifest") == file_stem):
            kind = "assembly"
        else:
            kind = "unknown"
        usable.append((rec, kind))
    chosen = {(rec["package"], rec["version"]) for rec, kind in usable if kind == "file"}
    if not chosen:
        remaining = {(rec["package"], rec["version"]) for rec, _ in usable}
        positive = any(kind == "assembly" for _, kind in usable)
        everything = {(rec["package"], rec["version"]) for rec in records}
        if len(remaining) == 1 and (positive or len(everything) == 1):
            chosen = remaining
    if len(chosen) != 1:
        return None
    package, version = next(iter(chosen))
    return f"pkg:nuget/{package}@{version}", version


def populate_purl_lookup(src_dir_boms: list[str]) -> dict[str, str]:
    """
    Create a purl lookup cache by parsing the various BOMs in the given source directory.

    Args:
        src_dir_boms (list): Directory containing pre-build and build sboms.

    Returns:
        dict: containing symbol name as the key and purl as the value
    """
    symbols_purl_map: dict[str, str] = {}
    for adir in src_dir_boms:
        if files := find_bom_files(adir):
            for f in files:
                fdata = file_read(f)
                try:
                    bom_obj = orjson.loads(fdata)
                    # Ignore non-compatible bom files
                    if (
                        not bom_obj
                        or not bom_obj.get("metadata", {}).get("lifecycles")
                        or not bom_obj.get("components")
                    ):
                        continue
                    for comp in bom_obj["components"]:
                        # For nuget, store the unversioned purl as a lookup key
                        if (
                            comp
                            and comp.get("purl")
                            and comp["purl"].startswith("pkg:nuget")
                            and "@" in comp["purl"]
                        ):
                            symbols_purl_map[comp["purl"].split("@")[0]] = comp["purl"]
                except orjson.JSONDecodeError:
                    LOG.debug(f"Unable to parse {f}")
    return symbols_purl_map
