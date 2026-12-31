# AGENTS.md

This guide helps AI coding agents work effectively in the `blint` repository.

## Mission

`OWASP blint` is a binary linter, disassembler, and SBOM generator for ELF, PE, Mach-O, COFF object, WASM, and Android artifacts.

Primary workflows:

1. Security posture checks (PIE, NX, RELRO, canary, signing, PE hardening features).
2. Capability reviews from symbols/imports/functions using YAML rules.
3. Optional function disassembly (`--disassemble`) with nyxstone for advanced behavior detection.
4. CycloneDX SBOM generation (`blint sbom`) for binaries and Android apps.

## Repository map

- `blint/cli.py`: CLI parser, subcommands, and app entrypoint.
- `blint/config.py`: defaults, env vars, rule constants, disassembly indicator lists.
- `blint/lib/runners.py`: default analysis flow and SBOM flow orchestration.
- `blint/lib/analysis.py`: rule loading, checks execution, review engine, report writing.
- `blint/lib/review_runner.py`: `ReviewRunner` coordination for imports/symbols/entries/functions.
- `blint/lib/review_utils.py`: generic pattern-review matching and rule-option coercion.
- `blint/lib/function_reviews.py`: `FUNCTION_REVIEWS` heuristics and metric evaluation.
- `blint/lib/binary.py`: the `parse` entry point, callgraph assembly, and security properties. Every previously importable name is still re-exported from here, so existing imports keep working, but the definitions now live in the siblings below.
- `blint/lib/binary_common.py`: helpers shared by every format reader (Go/Rust buildinfo, entropy, symbol demangling).
- `blint/lib/binary_elf.py`, `binary_pe.py`, `binary_macho.py`, `binary_wasm.py`: per-format metadata extraction.
- `blint/lib/binary_coff.py`: COFF object files (`.obj`, `.o`, `.lib` members) and Beacon Object File recognition. Symbol values are section offsets and are never exported as `address`.
- `blint/lib/coff_image.py`: lays a COFF object out as an in-memory PE for `--disassemble`: synthetic addresses, relocations, import slots. Every address it produces exists in that layout only.
- `blint/lib/coff_places.py`: turns those addresses into sections and offsets in the metadata, the review evidence and the callgraph exports. A new evidence field that holds an address has to be listed there.
- `blint/lib/memsafe/address_taken.py`: finds the ELF functions whose address is taken, for the landing-pad ratio of `coverage.py`, from relocations, data words and instructions. Its fixtures are in `tests/data/elf-address-taken`.
- `blint/lib/memsafe/objects.py`: gives the memory-safety engine that layout of an x86-64 or ARM64 object, and names sections and offsets instead of addresses in the report. `objects_arm64.py` beside it handles addresses that two ARM64 instructions build.
- `blint/lib/landing_pads.py`: C++ exception tables (`.gcc_except_table`) of ELF files and the landing-pad fields they add to a function's graph.
- `blint/lib/disassembler.py`: nyxstone-backed function disassembly and metrics.
- `blint/lib/sbom.py`: CycloneDX object construction and dependency modeling.
- `blint/lib/android.py`: APK/AAB metadata extraction and component mapping.
- `blint/lib/android_appsec.py`: app-level Android security facts (debuggable, cleartext traffic, network security configuration, native TLS stacks) and the `resources.arsc` and binary XML decoders behind them; `blint/lib/checks_android_app.py` holds the rules that read them.
- `blint/lib/inf.py`: Windows driver package INF reader (hardware IDs, services, co-installers, AddSoftware, autoload registrations, copy destinations) and the `driver_package` context for binaries an INF names.
- `blint/lib/memsafe/`: memory-safety finding model (`model.py`), rule registry and modelled architectures (`registry.py`), the per-binary runner that builds the coverage record (`runner.py`) and the `<name>-memory-safety.json` writer (`output.py`). `docs/MEMORY_SAFETY.md` describes the output.
- `blint/lib/sarif.py`: SARIF 2.1.0 writer for checks, reviews and memory-safety findings (`--sarif`).
- `blint/lib/privilege_reviews.py`: SYSTEM-foothold reviews (session-hopping payload DLLs, services acting on user-writable config, device-identity spoofing).
- `blint/db.py`: blintdb v2 SQLite-assisted component identification from symbols, binary-name hints, and disassembly hashes.
- `blint/data/rules.yml`: built-in hardening/security checks.
- `blint/data/annotations/*.yml`: built-in capability and behavior reviews.
- `docs/METADATA.md`, `docs/DISASSEMBLE.md`, `docs/RULES.md`: deep reference docs.
- `tests/`: unit tests and fixture metadata.

## Operational flow (default mode)

1. CLI builds `BlintOptions` (`blint/cli.py`).
2. `run_default_mode` gathers candidate binaries (`gen_file_list`).
3. Each binary is parsed (`blint/lib/binary.py::parse`).
4. Raw metadata is exported as `*-metadata.json`.
5. Security checks run from `rules.yml` (`run_checks`).
6. Capability reviews run from annotation rules (`blint/lib/review_runner.py::ReviewRunner`).
7. Optional fuzzable targets are generated (`run_prefuzz`).
8. Findings/reviews/fuzzables are exported as JSON plus HTML console output.

## Operational flow (SBOM mode)

1. `run_sbom_mode` discovers binary + Android inputs.
2. `generate` builds CycloneDX 1.6 model.
3. `process_exe_file` parses binaries and maps dependencies/components.
4. Optional `--use-blintdb` enriches component identification.
5. `--use-blintdb --deep` automatically enables disassembly and uses function-hash lookup before symbol fallback.
6. Wasm inputs are skipped unless `--wasm-sbom` is set, which emits components from the Component Model binary's imported WIT interface packages (exact evidence only; exports stay a parent property).
7. Output is written to the configured file (or stdout).

## Agent coding guidelines for this repo

- Preserve existing CLI compatibility and JSON schema shape.
- Prefer additive metadata fields over breaking renames/removals.
- Keep cross-format behavior consistent (ELF/PE/Mach-O/WASM field normalization).
- Rule engine behavior must remain deterministic and case-insensitive where expected.
- Keep heavy operations behind explicit flags (`--disassemble`, `--deep`, `--use-blintdb`).
- Avoid weakening error handling around malformed binaries.
- Always check for Windows path separators/characters (`\` vs `/`, drive letters, basename handling) when writing or updating filesystem logic, fixtures, and especially unit tests; avoid POSIX-only raw-string assertions when the behavior is path-based.
- blint reads nyxstone's disassembly text, and register usage and call-target heuristics in `blint/lib/disassembler.py` stay text-based. The `appthreat-nyxstone` package also returns a structured result (`Nyxstone.disassemble_to_structured`: operands, registers read and written, memory accesses), which blint does not use yet. The package installs the module name `nyxstone`, so it replaces upstream's `nyxstone` and the two cannot be installed together. Its LLVM is statically linked: nothing needs LLVM installed to disassemble.
- For blintdb-backed SBOM matching, prefer exact project evidence over permissive fuzzy expansion. False positives in SBOM output are harder to review than missed low-confidence hints.
- Keep `blint/lib/indicators.py` high-signal and avoid turning it into a generic phrase dump. Prefer compact technical tokens over broad prose/CVE strings, and prefer high-quality disassembly-based detection or `FUNCTION_REVIEWS` heuristics when those can express the behavior reliably.

## Common task playbooks

### Add a new security/capability rule

1. Add or edit YAML in `blint/data/rules.yml` or `blint/data/annotations/*.yml`.
2. Ensure `id` is unique and includes required fields.
3. If using `FUNCTION_REVIEWS`, confirm `check_type` and fields align with
   `blint/lib/function_reviews.py` evaluation logic.
4. Add/adjust tests in `tests/test_analysis.py` with fixture metadata.

### Add metadata extraction for a format

1. Extend the reader for that format: `blint/lib/binary_elf.py`, `binary_pe.py`, `binary_macho.py` or `binary_wasm.py`, putting anything shared by two or more of them in `binary_common.py`.
2. Keep cleanup compatibility (`cleanup_dict_lief_errors`).
3. Update `docs/METADATA.md` for any new top-level or nested keys.
4. Add focused tests and fixtures under `tests/data/`.

### Extend SBOM mapping

1. Implement or refine component conversion in `blint/lib/sbom.py`.
2. Keep `bom_ref` stable and dependency refs consistent.
3. Preserve deep-mode behavior and avoid huge default output growth.
4. If the change touches `blint/db.py`, `blint/lib/sbom.py`, or blintdb evidence fields, validate both symbol-only and deep disassembly-assisted matching.

### WASM: wasm-tools upgrades

`blint/lib/binary_wasm.py::parse_wasm_metadata` (re-exported from `blint/lib/binary.py`) normalizes the `wasm_tools` library's report into blint metadata. When bumping the `wasm-tools` floor in `pyproject.toml` (and `poetry.lock`):

1. Diff the library's release notes/changelog between the old and new pinned versions to find new `analysis` keys (capabilities, detections, findings) and new `types[]`/`sections[]`/`strings[]` fields.
2. Map new attributes additively into `parse_wasm_metadata`; never rename or drop existing keys. Prefer small summary fields (e.g. `wasm_isa_capabilities`, `wasm_types_summary`, `wasm_debug_info_present`) over re-exporting the full raw structure; the full payload always stays available in the companion `*-wasm-report.json`.
3. When summarizing counts by a category the library may extend later (e.g. type `kind`), don't hardcode the known kinds only; merge in any additional kind so per-key counts always sum to the reported `total`.
4. Add fixtures under `tests/data/*.wasm` exercising the new decode paths (small hand-built modules are fine; see `tests/test_binary.py::_debug_wasm_module` for a minimal DWARF-bearing module built inline without a binary blob) and cover them in `tests/test_binary.py`.
5. Update `docs/METADATA.md`'s WASM attribute table and the "wasm-tools X.Y attributes" prose section.
6. Run the full test suite.
7. Bump blint's own version (see below); this is a feature addition, not a patch.

### Extend blintdb-backed matching

1. Treat `blint-db/` as the reference implementation for schema and corpus generation, but keep `blint` free of a runtime dependency on that package.
2. Prefer project-level lookups over per-binary fan-out when matching SBOM components.
3. Use `binary_type`, `llvm_target_tuple`, and binary-name hints to suppress false positives before lowering thresholds.
4. Ignore tiny low-information function hashes unless there is a strong reason to keep them.
5. When changing query shape, also consider indexes in `blint-db/blint_db/handlers/sqlite_handler.py`.

### Add a memory-safety rule

The rules live in `blint/lib/memsafe/detectors/`, one registration per rule in that package's `__init__.py`; nothing else lists them.

1. Write the detector as a function from `FunctionContext` to findings. It reads engine observations, API summaries and frame objects; it never decides from an analysed function's name, and it raises `FunctionNotAssessed` rather than guessing. Every finding carries a trace whose steps name the buffer origin, the extent, the length and the sink; a finding without a trace is rejected.
2. Write the negative control before the detector: a look-alike fixture in `tests/data/memory-safety` the rule must stay silent on, and the labelled fixture it must fire on. Expected values come from the disassembly, the source or the build flags, written as literals.
3. Ship the rule disabled (`default_enabled=False`) with a `precision_note` saying what is missing. Enable it only when the corpus gate (`tests/scripts/memsafe_gate.py`) shows at least 90% precision on every architecture, format, optimisation level and strip state the rule claims, with no negative-control hit, and a hand-read sample of its findings on the precision arms is at least 90% correct. The gate baseline moves with the change that explains it.
4. Claim only measured targets: `architectures`, `formats` and `platforms` in the registration list what the gate and the arms review passed; an unclaimed target is recorded as not assessed for that rule, never silently clean. A default-on rule claims only the measured platforms.
5. If the rule reads a library behaviour that is not in `blint/data/memsafe/apis.yml`, add the entry with its evidence, and keep `tests/test_memsafe_api_summaries.py` green.

### Claim a platform for memory-safety

`MEASURED_PLATFORMS` in `blint/lib/memsafe/registry.py` names the platforms a default-on rule may claim. A platform joins that set only when the corpus tiers build for it and a precision arm exists for it: add the arm to the corpus with its provenance and digests, run the default rules over it, read the findings by hand against the disassembly (and the source where the arm has debug information), and record the sample and its verdicts. `elf-android` is the open case: the engine and the platform detection exist and the arms now carry Android libraries, but no hand-read sample has been recorded, so the default-on rules do not claim it and an Android binary records them as not assessed with `platform-not-claimed`.

### Add an architecture to the engine

`MODELLED_ARCHITECTURES` in `blint/lib/memsafe/registry.py` gates every rule. A new architecture joins when:

1. the ISA tables and transfer functions cover it (`blint/lib/memsafe/isa/`, with the soundness tests `tests/test_memsafe_arch*_soundness.py` built from nyxstone-assembled literals), and the ABI convention resolves (`blint/lib/abi.py`, checked by `tests/test_abi_table.py`);
2. the per-architecture observation dumps of the existing architectures are unchanged (the engine must not move for the others);
3. the corpus sweep over that architecture's builds shows no negative-control hit, and a rule joins its claim only when the gate passes there at 90%, stripped and unstripped, at both optimisation levels.

An architecture without a model is recorded per function as `unknown-architecture`; no architecture ever borrows another's model.

### Add a memory-safety fixture

The subset under `tests/data/memory-safety` mirrors the local corpus checkout (`~/sandbox/blint-memsafe-corpus` by default, overridable with `BLINT_MEMSAFE_CORPUS`; its README describes the builds and the truth files).

1. Add the source under the corpus `src/` tree with its `@expect` / `@nofinding` labels, rebuild with the corpus's `tools/build.py`, and derive truth with `tools/truth.py`; `tools/selftest.py <build>` must pass before anything else moves.
2. Copy the binaries, the stripped twins and their truth files into `tests/data/memory-safety/` (`bin/`, `stripped/`, `truth/`), keeping the names the build script generates, and register them in `truth-index.json` and `manifest.json`.
3. New fixture types belong in `.gitattributes`; files `.gitignore` covers are added with `git add -f`. Keep the subset inside the size budget its README states; leave combinations out rather than grow it.
4. Heavy tests that analyse whole real binaries carry `@pytest.mark.memsafe_corpus` (they run only with `BLINT_MEMSAFE_CORPUS_TESTS=1`, never in CI) and, when they disassemble, `@pytest.mark.needs_disassembler`. A test that merely reads committed fixture metadata stays unmarked.

### Update the memory-safety gate baseline

`tests/scripts/memsafe_gate.py` compares a run with `tests/data/memory-safety/gate-baseline.json`, one entry per (rule, format, architecture, optimisation level, strip state). Rewrite the baseline only in the change that explains it, with `--write-baseline`, once, at the end of the work: a default-on rule fails the gate on any negative-control hit, disabling a rule moves its cells, and the pull request must state the before and after numbers and every baseline change. The gate does not run in CI.

## Local validation commands

```bash
poetry install
poetry run pytest -q
poetry run blint --help
poetry run blint sbom --help
```

For blintdb-backed SBOM changes, also run a small real corpus validation against the linked `blint-db` workspace:

```bash
cd /path/to/blint
python tests/scripts/validate_blintdb_small_corpus.py --ecosystems meson
python tests/scripts/validate_blintdb_small_corpus.py --ecosystems vcpkg
python tests/scripts/validate_blintdb_small_corpus.py --ecosystems homebrew
```

The manifest for that workflow lives in `tests/data/blintdb-small-corpus.json` and currently covers 5 selectors each for Meson, vcpkg, and Homebrew.

The generated `summary.json` keeps per-ecosystem provenance in `ecosystems.<name>.provenance`, mirroring the linked `blint-db` run metadata. When build diagnostics matter, inspect `projects.build_failures`, which is exposed there as a flattened list of per-project failure records with keys such as `selector`, `project_name`, `ecosystem`, `build_system`, `status`, `stage`, and `message`, plus optional fields like `returncode` and `exception_type`.

### Quick disassembly runs

For fast iterative experiments (especially callgraph tuning), prefer quiet non-review runs:

```bash
poetry run blint -q --no-banner --no-reviews -i /path/to/binary -o /path/to/reports --disassemble
```

## Bumping blint's version

**Do not bump the version as part of an ordinary change.** The version is bumped
deliberately, once, when a release is cut, not once per feature, packet or
pull request. A branch that bumps it conflicts with every other branch in
flight, and a version that moves on every merge stops meaning anything to the
people reading it. If you think a change warrants a release, say so in the PR
and leave the version alone.

When a release _is_ being cut, the version string is duplicated across several
files with no single source of truth, so update all of them together, in the same
commit:

- `pyproject.toml` (`version = "..."`)
- `Info.plist` (`CFBundleVersion`)
- `file_version_info.txt` (`filevers`, `prodvers`, `FileVersion`, `ProductVersion`; note the four-part `x,y,z,0` tuple form alongside the dotted `x.y.z.0` strings)
- `Dockerfile` (`org.opencontainers.image.version`, which uses a trailing `.x` wildcard, e.g. `"3.4.x"`, not the exact patch version)

Use `grep -rn "<old-version>"` across the repo (excluding `.git`, `.venv`, `node_modules`) before committing to make sure nothing was missed.

## Environment variables used often

- `BLINTDB_HOME`, `BLINTDB_IMAGE_URL`, `BLINTDB_REFRESH`, `USE_BLINTDB`
- `EVIDENCE_LIMIT`, `SYMBOLS_LOOKUP_BATCH_LEN`, `MIN_MATCH_SCORE`
- `BLINT_MAX_HEX_BYTES`
- `BLINT_MAX_WASM_INSTRUCTIONS` (total instruction-stream budget per wasm report, divided max-min fair across functions; 0 disables)
- `BLINT_CACHE_DIR` (parse-cache store location; defaults to the user cache directory)
- `BLINT_CACHE_MAX_BYTES` (parse-cache size bound; default 1 GiB, 0 disables eviction)
- `SCAN_DEBUG_MODE`, `SCAN_ID`
- `BLINT_DB_MESON_STRIP` when producing local Meson corpora in the linked `blint-db` repo

## Crediting contributors

People outside the project report bugs, track down root causes, write reproducers and post sample code. When a change uses that work, credit them in the commit message. A thank-you in an issue comment reaches neither the git history nor the release notes.

- `Reported-by: Name <email>` names the person who filed the bug report the change fixes.
- `Helped-by: Name <email>` names anyone whose idea, sample code, reproducer, fixtures, investigation or earlier pull request the change uses.

Follow each one with `Link:` and the URL of that issue, comment or pull request:

```
Reported-by: Jane Doe <12345678+janedoe@users.noreply.github.com>
Link: https://github.com/OWNER/REPO/issues/123
Helped-by: John Roe <87654321+johnroe@users.noreply.github.com>
Link: https://github.com/OWNER/REPO/issues/123#issuecomment-456
```

- Take the name from the person's GitHub profile. Use their noreply address, `<id>+<login>@users.noreply.github.com` (`gh api users/<login> --jq .id` prints the id), unless they asked for a different address.
- Put the trailers in every commit that uses the work, and repeat them under `## Credits` in the pull request description. A merge commit keeps only the pull request title, so the description alone does not reach the history.
- Do not use these trailers for bots, AI tools or yourself.

## Known sharp edges

- `config.py` is large and central; avoid broad edits unless necessary.
- Parsing code tolerates many malformed edge cases; keep exception handling intact.
- Disassembly depends on optional nyxstone install and LLVM target correctness.
- CI mode can fail builds on critical findings (`run_default_mode` + `CI` env).
- SBOM matching quality is sensitive to symbol noise. File names, tiny wrapper functions, and imported system symbols can skew scores if query filters are too loose.
