# tests/scripts — harness inventory

Two kinds of script live here, and they rot differently when nothing
invokes them (no CI workflow runs any of these directly; only
`validate_blintdb_small_corpus.py` is reached from the pytest suite).

**Gates** decide whether blint is correct: they exit non-zero on a
verdict. **Measurement tools** produce numbers for a human to read;
nobody should be expected to "pass" them, and nothing should gate on
their output.

## Gates

| Script | Verdict it produces |
| ------ | ------------------- |
| `verify_pointer_precision.py` | PASS/FAIL on pointer-materialisation precision vs llvm-objdump and the image bytes; exits 2 on an unusable input. Full arm64 run decodes ~2.4M instructions (~2.5 min). |
| `callgraph_kpi_baseline.py` | KPI regression gate vs `tests/data/callgraph-kpi/*-baseline.json` (+ label accuracy); exits 2 on an unusable input; refuses to write all-zero baseline entries. |
| `validate_funcdisc.py` | Runs the corpus assertions from `tests/corpus/manifest.json`; non-zero exit on any failure. |
| `determinism_jobs.py` | Byte-identity of CLI output across `--jobs 1/2/4/8` and two `PYTHONHASHSEED`s. |
| `ab_blintdb_v2_identity.py` | A/B byte-identity gate for the blintdb v2 path. |
| `memsafe_score.py` | Scores memory-safety findings (a findings file or blint's own memory-safety documents) against the truth files of `tests/data/memory-safety` (or the full corpus with `--index`); exits non-zero on any negative-control hit and on `--min-recall` or `--min-precision`. |
| `memsafe_convert.py` | Converts blint's `<name>-memory-safety.json` documents to the scorer's finding format and a scanned list; `memsafe_score.py` also reads the documents (or the directories that hold them) directly. |
| `memsafe_selftest.py` | Checks the scorer against findings built from the truth files themselves (perfect detector, one finding per good line, function-only findings). |
| `callgraph_match_kpi.py` | Stripped-recovery matching experiment using the binary itself as ground truth. |
| `validate_blintdb_small_corpus.py` | blintdb component-identification validation over the small corpus manifest (also imported by `tests/test_blintdb_small_corpus_script.py`). |

## Measurement and fixture tools

| Script | What it measures or builds |
| ------ | -------------------------- |
| `bench.py` | Per-phase parse/analysis timings. |
| `jobs_bench.py` | Wall-clock / peak-RSS curves for `--jobs N`. |
| `benchmark_register_parsing.py` | Microbenchmark for disassembler register parsing. |
| `measure_pointer_materialisation.py` | Pointer-materialisation counts on real binaries. |
| `measure_static_linkage.py` | Member-level static-linkage attribution rates. |
| `measure_banner_precision.py` | Vendored-banner detection precision. |
| `measure_fuzzy_collisions.py` | Similarity-hash cross-project collision rates. |
| `measure_isa_forms.py` | Instruction forms per architecture over the memory-safety corpus, how many the operand model in `blint/lib/memsafe/isa` parses, and with `--oracle` every disagreement with capstone and pypcode, grouped by cause. |
| `isa_oracle.py` | The capstone and pypcode comparison used by `measure_isa_forms.py --oracle`. Neither package is a blint dependency; the script docstring shows how to run it from a throwaway environment. |
| `build_corpus.py` | Materializes `tests/corpus/` fixtures from local toolchains. |
| `build_static_linkage_corpus.py` | Builds the static-linkage measurement corpus. |
| `build_fp_corpus.py` | Builds the tier-0 benign ELF/Mach-O false-positive corpus (`~/sandbox/fp-corpus`) with a PE-corpus-shaped `MANIFEST.json`. |
| `fp_gate.py` | Findings per rule/severity/file and the median per file, split by format and architecture, over any MANIFEST.json corpus (ELF/Mach-O and the PE lane's corpus). Measurement tool: always exits 0. |
| `fp_classify.py` | F0.2 classification: derives a true/false/unverifiable verdict per finding from external tools (otool/codesign/dyld_info/nm on the host, readelf via a Debian container) and records the reason and tool for each. |

## Running the gates

The KPI gate's decision paths run in CI via `tests/test_verification_gates.py`.
The disassembly-backed runs need llvm-objdump (`BLINT_LLVM_OBJDUMP` overrides
the path) and LLVM 18 for nyxstone (`NYXSTONE_LLVM_PREFIX=/opt/homebrew/opt/llvm@18`):

```bash
# precision gate — Mach-O x86_64 (fast, ~40s), the /bin/ls arm of the suite:
poetry run python tests/scripts/verify_pointer_precision.py /bin/ls --arch x86

# precision gate — arm64 Rust fixture (full sweep, ~2.5 min):
poetry run python tests/scripts/verify_pointer_precision.py \
  /path/to/wasm-tools-1.247.0-aarch64-macos/wasm-tools --arch arm64

# precision gate — PE (cross-validated on macOS/Linux hosts too):
poetry run python tests/scripts/verify_pointer_precision.py \
  /path/to/wasm-tools-1.247.0-x86_64-windows/wasm-tools.exe

# callgraph KPI + label accuracy (~2.5 min):
poetry run python tests/scripts/callgraph_kpi_baseline.py \
  --binary /path/to/wasm-tools-1.247.0-aarch64-macos/wasm-tools \
  --baseline tests/data/callgraph-kpi/wasm-tools-1.247.0-baseline.json \
  --labels tests/data/callgraph-kpi/wasm-tools-1.247.0-labels.json
```

Deliberately-wrong invocations must exit 2 naming the real problem —
point the precision gate at `--arch arm64` on `/bin/ls` (blint analyses
the x86_64 slice) or the KPI gate at a directory to see it.

## Scoring memory-safety findings

`memsafe_score.py` and `memsafe_selftest.py` need only the Python standard
library, so they run on every CI platform. The fixtures, the build script and
the truth files are in `tests/data/memory-safety` (its `README.md` says what
they hold and how to rebuild them).

A findings file is a JSON list or JSON Lines (one finding per line), naming the binary (the unstripped or the stripped path) and an address
or a function:

```json
{"binary": "stripped/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
 "address": "0x1a2c", "cwe": "CWE-121", "rule": "BLINT-MS-COPY-001", "confidence": "high"}
```

```bash
# The subset in the repository.
python tests/scripts/memsafe_score.py findings.json --scanned scanned.txt --by target --by opt
python tests/scripts/memsafe_score.py findings.json --by cwe --by needs --verbose
python tests/scripts/memsafe_score.py findings.json --min-recall 0.5 --min-precision 0.9

# A checkout of the full corpus, which is kept outside the repository.
python tests/scripts/memsafe_score.py findings.json --index CORPUS/manifests/truth-index.json

python tests/scripts/memsafe_selftest.py                                   # every build in the subset
python tests/scripts/memsafe_selftest.py zig/linux-x86_64-gnu/plain-O2     # one build
```

A path is matched by its trailing components, so `out\stripped\zig\...` and
`C:\work\out\stripped\zig\...` find the same entry as
`stripped/zig/...`. A finding matches a label when its address maps through
the build's line table to the labelled line (exact matches are taken first,
then a window of `--line-tolerance` lines, default 1, which never uses a
finding on a `@nofinding` line) and its CWE, if given, is in the label's
family. Function-level labels, which the full corpus's Juliet tier uses,
match on the address range or the name of a function. `--scanned` names the
binaries a run analysed, so the ones it skipped do not count as misses.
`--by` slices by `target`, `toolchain`, `profile`, `opt`, `format`, `arch`,
`cwe` or `needs`. A finding on a `@nofinding` line is a negative-control hit
and fails the run.

`tests/test_memsafe_corpus.py` runs the self-test over every build in the
subset and checks the files against each other. CI does not run it:
`BLINT_MEMSAFE_CORPUS_TESTS=1 pytest -m memsafe_corpus --no-cov`.
