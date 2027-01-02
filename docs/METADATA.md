# Understanding blint's Binary Metadata

## Introduction

blint is a binary analysis tool that examines executable files to extract a wide range of metadata. This document serves as a technical guide for security analysts and reverse engineers who want to understand the JSON output produced by blint.

The primary goal of blint's metadata generation is to act as a "Rosetta Stone" for binary formats. It parses different and often complex structures from ELF, PE, and Mach-O files and presents them in a single, standardized JSON format. This allows for consistent analysis, scripting, and threat hunting across different operating systems and architectures.

This guide details the attributes found in the metadata, their purpose, and the methods blint uses to obtain them, including notable strengths and limitations.

## Memory-safety findings are not in the metadata

`blint --memory-safety` writes its findings and its coverage record to
`<name>-memory-safety.json`, and nothing from them is added to the metadata
JSON. The metadata of a run with `--memory-safety` is the same as with
`--disassemble` alone; see [Memory-safety findings, coverage and
SARIF](./MEMORY_SAFETY.md).

## CycloneDX SBOM output (W6.1)

`blint sbom` emits a CycloneDX document generated from the official **1.7** schema ([specification](https://cyclonedx.org/specification/overview/)) (`blint/cyclonedx/spec.py`, regenerated with datamodel-codegen: the exact command and version are recorded in that file's header). `specVersion` is `1.7` by default and `1.6` remains selectable with `--sbom-spec-version 1.6` for consumers that have not caught up: **blint populates no CycloneDX 1.7-only field**, so a document declared 1.6 is exactly the 1.6 shape; the two emissions differ only in `specVersion` (and the per-run `serialNumber`/`timestamp`), and both validate against their respective official schemas. Emitted documents were validated against the official `bom-1.7.schema.json` and `bom-1.6.schema.json` (jsonschema) and ingested by Dependency-Track 4.14.4 (both declarations parsed, identical component counts); cdxgen 12.8.4 emits 1.7 itself and its output validates against the same schema files.

The 1.7-only fields are deliberately **not populated yet**: a considered "not yet" per field:

- `citations` (root): bibliographic attribution for the BOM itself; static binary analysis produces no citation data.
- `component.isExternal`: whether a component is not built from the project's own source. blint cannot determine build provenance from binaries; every component would carry the same value, and a constant field is noise a reader cannot act on.
- `component.versionRange`: blint identifies exact versions (with `internal:version_source` naming which kind) or nothing; a range would be fabricated.
- `metadata.distributionConstraints` / `tlpClassification`: marking and export-control constraints require a policy input blint does not have; hardcoding a default would state a classification blint did not determine. Both wait for an explicit CLI input.

## Core Concepts and Top-Level Attributes

At the highest level, the JSON output contains attributes that identify the binary and provide universally applicable information.

| Attribute             | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Use Case                                                                                                                           |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `file_path`           | The absolute path to the analyzed binary file on the filesystem.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Basic file identification and tracking.                                                                                            |
| `binary_type`         | The format of the binary, such as `ELF`, `PE`, `MachO`, or `WASM`. This is the primary key for interpreting format-specific sections.                                                                                                                                                                                                                                                                                                                                                                                                                                         | Directing further analysis; knowing which format-specific tools to use next.                                                       |
| `elf_type`            | ELF only: the ELF header type as a plain name (`EXEC`, `DYN`, `REL`). A `REL` object has no load address and a `DYN` image without an `interpreter` is a shared library, so file-class questions (PIE, NX applicability) read this first.                                                                                                                                                                                                                                                                                                                                     | Deciding whether a hardening property applies to the file class at all (F1a).                                                      |
| `macho_filetype`      | Mach-O only: the Mach-O filetype as a plain name (`EXECUTE`, `DYLIB`, `BUNDLE`, ...). PIE is a property of main executables; a dylib is position-independent by construction.                                                                                                                                                                                                                                                                                                                                                                                                 | Deciding whether a hardening property applies to the file class at all (F1a).                                                      |
| `hashes`              | A collection of cryptographic hashes for the file, including MD5, SHA1, SHA256, and SHA512.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | File identification, malware signature matching, and searching in threat intelligence platforms like VirusTotal.                   |
| `llvm_target_tuple`   | A string constructed to represent the binary's target environment in a format recognized by LLVM. The format is `arch-vendor-os-environment`. For example: `x86_64-pc-win32-msvc` or `mipsel-unknown-linux-muslsf`. This is crucial for accurate disassembly.                                                                                                                                                                                                                                                                                                                 | Configuring disassemblers and decompilers; understanding the intended operating system and ABI.                                    |
| `compile_units`       | Optional: with `--debug-info` (or `--disassemble`), one record per DWARF compilation unit: `name`, `comp_dir`, `producer`, `language` (a `DW_LANG_*` name), `language_code` (the raw value) and `dwarf_version`. An empty list means the binary carries no debug information. See the [debug information guide](./DEBUG_INFO.md). | Knowing which compiler and language built each part of a binary; the facts and language-breakdown stages read it. |
| `callgraph`           | Optional compact function-call graph derived from `disassembled_functions` when `--disassemble` is enabled, or converted from the `wasm_tools` call graph for WASM inputs. Includes `nodes`, internal `edges` (with call counts), and unresolved/ambiguous external targets.                                                                                                                                                                                                                                                                                                  | Control-flow triage, function reachability analysis, and quick hotspot detection without parsing full assembly text.               |
| `strings`             | A list of strings extracted from the binary that exhibit high entropy or match patterns for secrets (API keys, private keys, etc.). Non-secret strings are filtered out to reduce noise. Base64-encoded strings are automatically decoded. On a managed (W3.2) assembly the list is the `#US` heap's actual string literals (the compiler's own store, not a byte scan) led by the heap values with the byte scan unioned in behind them (`strings_source: user_strings_heap` / `user_strings_heap+binary_scan` names the provenance; absent means the byte scan, as before). | Triage for hardcoded credentials, sensitive URLs, or cryptographic material. A primary step in vulnerability and malware analysis. |
| `informative_strings` | Optional list of selected non-secret strings that match stable operational or exploit-triage indicators (for example network stack hooks, raw socket constants, DNS redirection hints, or Windows local-elevation technique markers). Each item includes `value` and `category`.                                                                                                                                                                                                                                                                                              | Capability clustering for behaviors that may be visible in constants or embedded paths rather than symbol tables alone.            |

### Serialization Notes

- Some parser fields can include raw bytes that are not valid UTF-8.
- blint serializes undecodable bytes as hex strings for compatibility with JSON reports.
- To avoid oversized report fields, hex output is capped by `BLINT_MAX_HEX_BYTES` (default: `4096`).
- If capped, the value is emitted as `<hex>...<truncated:N_bytes>` where `N` is the original byte length.
- Set `BLINT_MAX_HEX_BYTES=0` to disable truncation.

---

## The cryptography block

`metadata["crypto"]` records the cryptography the binary carries: the
crypto libraries it was built against with their versions and FIPS
modules, the algorithms its symbol, import, package-path and string
names state, the cryptography interfaces it uses without naming what
runs, and the signatures the file itself carries (Authenticode,
Mach-O code directories, APK signing schemes, MSIX, kernel module
signatures and the .NET strong name). Every record carries the
evidence it was read from, and nothing the evidence did not show is
filled in. The full field reference, the data files behind it and the
`blint sbom` cryptographic-asset emission are described in
[CRYPTO.md](./CRYPTO.md).

---

## Format-Specific Attributes

blint provides detailed information specific to each binary format, normalized where possible.

### For ELF Binaries

ELF (Executable and Linkable Format) files are the standard for Linux, BSD, and many embedded systems.

- **Header Information (`header`):** Contains fundamental properties of the ELF file.
  - `class`: `ELF32` or `ELF64`, indicating a 32-bit or 64-bit binary.
  - `endianness`: `LSB` (Little-Endian) or `MSB` (Big-Endian). Crucial for MIPS and ARM analysis.
  - `identity_os_abi`: The target OS Application Binary Interface (e.g., `LINUX`, `FREEBSD`).
  - `machine_type`: The target CPU architecture (e.g., `AARCH64`, `MIPS`, `X86_64`).

- **Dynamic Entries (`dynamic_entries`):** Lists entries from the `.dynamic` section, which are essential for the dynamic linker.
  - `NEEDED`: Specifies a required shared library (e.g., `libc.so.6`). This is the basis for dependency analysis.
  - `SONAME`: The "shared object name" this binary provides if it's a library.
  - `RPATH`/`RUNPATH`: Library search paths hardcoded into the binary. A common focus for security review, as they can be used for library hijacking.

- **Notes (`notes`):** Contains metadata from `.note` sections.
  - `GNU_BUILD_ID`: A unique hash identifying the specific build, useful for matching the binary with its corresponding debug symbols.
  - `ANDROID_IDENT`: If present, provides Android-specific information like `sdk_version` and `ndk_version`.
  - **`dlopen_dependencies`**: Metadata extracted from the [FDO ELF Note](https://uapi-group.org/specifications/specs/elf_dlopen_metadata/) designed to declare dependencies loaded dynamically at runtime via `dlopen()`.
    - **Context**: Standard binary analysis usually only detects libraries linked at build time (found in `NEEDED` entries). However, many modern applications load plugins, codecs, or optional modules programmatically during execution.
    - **Content**: This attribute parses the embedded JSON note to list these "hidden" dependencies, including the library name (`soname`), its necessity (`required`, `recommended`, or `suggested`), and the specific application feature it enables.
    - **Use Case**: Critical for discovering the full dependency tree of modular applications (like media players or system daemons) that would otherwise appear to have very few dependencies during static analysis.

- **Android bionic facts (`android`, optional):** One nested block, emitted only for ELF files that target Android (`.note.android.ident` present); every key inside is additive and mirrors what `llvm-readelf -a --notes` reports for the same file (the `tests/scripts/android/elf_facts_probe.py` oracle compares them on every fixture). Arm64-only facts are emitted only for AArch64 binaries; absent means "not applicable", never "not checked".
  - `android_ident`: `{min_api, ndk_version, ndk_build_number}` from the Android ident note; `min_api` is an int (the minimum API level the build targets).
  - `packed_relocations`: list of packed-relocation tables, each `{kind, size_bytes}` with `entry_count` added for RELR (whose entry size the file declares). `kind` is `aps2` (`DT_ANDROID_REL[A]`, bionic reads from API 23), `relr` (standard `DT_RELR`, API 30+), or `android_relr` (Android's obsolete pre-API-30 RELR spelling). Presence is recorded even when the table itself cannot be decoded.
  - `memtag` (arm64): `{level, heap, stack}` decoded from `.note.android.memtag`; `level` is `none`/`async`/`sync`, and the booleans say which memory the loader must prepare for MTE.
  - `aarch64_features` (arm64): named AArch64 GNU-property bits found in `.note.gnu.property` (`BTI`, `PAC`, `GCS`); absent when the file carries no such property.
  - `text_relocations`: true when `DT_TEXTREL` is present or `DF_TEXTREL` is set; text segments need write access during relocation.
  - `soname`: the `DT_SONAME` string, or null when the file has none (the loader derives the name from the path in that case).
  - `needed_absolute`: true when any `DT_NEEDED` entry contains a `/` (a path was recorded instead of a SONAME).
  - `tls_segment` (optional): `{align, vaddr}` of the `PT_TLS` segment when one exists.
  - `page_alignment`: `{min_load_align, mod_16384_incongruent}`; the minimum `PT_LOAD` `p_align` and the list of LOAD segments whose `p_offset` and `p_vaddr` are not congruent modulo 16384 (the two facts the 16 KB page-size verdict is built from). Emitted for every Android ELF; the app-level verdict below is 64-bit-only.
  - `relro_end_alignment` (optional): `{end_vaddr, end_mod_16384, load_end_vaddr, fills_load}` of the `PT_GNU_RELRO` segment, read straight from the program headers (`p_vaddr + p_memsz`); `load_end_vaddr` and `fills_load` come from the containing LOAD segment and are absent when no LOAD contains the RELRO start. Emitted for every Android ELF that has a RELRO segment (a library without one is not assessed); `CHECK_ANDROID_RELRO_16K` fires when the end is not 16 KB aligned and the segment does not fill its LOAD, the shape the [16 KB page-size guidance](https://developer.android.com/guide/practices/page-sizes) calls non-compliant.

- **App 16 KB page-size verdict (`android_native.page_size_16k`, apk-so-member apps):** the per-ABI aggregation of the library facts above plus each stored zip location's `offset % 16384` (01/B). 32-bit ABIs are exempt and never flagged (rule 35); assets never feed the verdict.
  - `compatible`: true/false over the 64-bit ABIs present; null when no 64-bit ABI ships (nothing was judged).
  - `compatible_abis` / `incompatible_abis` / `exempt_abis`: every ABI is named; never first-or-best (rule 36).
  - `summary`: one string, e.g. "16 KB page-size compatible on 2 of 3 64-bit ABIs".
  - `per_abi.<abi>.libraries.<name>`: `{elf_16k, locations, reasons}`; `elf_16k` is the library's ELF-layout verdict, `locations` carry `{entry, split, compression, offset_mod_16384, zip_16k}` (`zip_16k` is null for deflated entries, which `zipalign -c -P 16` does not judge), and `reasons` names the failure in words. Verified per app against `zipalign -v -c -P 16 4` and Google's `check_elf_alignment.sh` (see `tests/scripts/android/verify_16k_verdict.py`).
  - `sanitizers` (optional): sanitizer runtime markers in the dynamic symbol table; `{sanitizers: ["hwasan"|"asan"|"ubsan"|"tsan"|"msan", ...], cfi}` where `cfi` reports the `__cfi_check` entry point. The NDK links the runtime statically, so markers appear as imports or exports.
  - `fortify` (optional): `{symbols: [...]}`; the bionic `__*_chk` imports (`__memcpy_chk`, `__read_chk`, ...; the NDK r28 sysroot headers declare 37). `__stack_chk_*` is the canary's signal and is deliberately not here.
  - `unwind` (optional): `{eh_frame, arm_exidx, gnu_debugdata}`; unwind-table presence (`.eh_frame` everywhere, `.ARM.exidx` on arm32) and the stripped mini-debuginfo.
  - `shadow_call_stack` (optional, `--disassemble` only): `{functions, function_count}`; functions whose disassembly text shows the arm64 shadow-call-stack `x18` push/pop pair (`str x30, [x18], #8` / `ldr x30, [x18, #-8]!`).
  - `jni` (optional, A5.1): the statically registered JNI surface, decoded from the defined dynamic `FUNC` symbols (so an unstripped and a stripped twin of the same build carry an identical block). Absent when the library has no `Java_*` export and neither lifecycle hook; which for this fact is the whole answer.
    - `static_methods`: one entry per `Java_*` export, `{symbol, class, method, address}` with `signature` present only when the name carries the spec's overloaded `__<parameters>` form (the decoded parameter descriptors, e.g. `I`, `Ljava/lang/String;`, `[I`); a name that does not decode keeps `{symbol, address, decode_error}`; never dropped silently.
    - `on_load` / `on_unload`: `{symbol, address}` for `JNI_OnLoad`/`JNI_OnUnload`, or null.
    - `counts`: `{java_exports, decoded, decode_errors}`.
    - `register_natives` (optional, A5.2 F1): `JNINativeMethod` tables recovered without disassembly, from the relocations of `.data.rel.ro`/`.data`: relative (`R_*_RELATIVE`, RELR and Android's packed tables as LIEF decodes them) or, for fbjni's merged registration shape (A8 N2), absolute relocations against preemptible weak dynsym symbols _defined in this object_ (`jmethod_traits<F>::kDescriptor` for the signature, `MethodWrapper<...>::call` for `fnPtr`), which the linker cannot fold to `RELATIVE`. A triple is accepted only when `name` is a Java identifier, `signature` matches the JNI method-signature grammar, and `fnPtr` lands on a function start in an executable section (the Thumb bit is allowed on arm32). `{tables: [{address, count, entries: [{name, signature, fn_addr, thumb?, fn_name?, slot}]}], counts: {tables, entries}}`; `slot` is the triple's own address (A8 N3: the FindClass confirmer maps registrations to address ranges). The class stays unset here (it lives in the `FindClass` call beside `RegisterNatives`, which needs the call-site layer); `scan_incomplete` names a packed-relocation table that could not be decoded instead of guessing around it.
      The decoding follows the [JNI specification](https://docs.oracle.com/en/java/javase/24/docs/specs/jni/index.html)'s "Resolving Native Method Names" (Java SE 24); `tests/scripts/android/jni_probe.py` compares the block against `llvm-nm -D` plus the spec decode on every fixture.

- **Memory-safety facts (`memory_safety`, every ELF):** one nested block, emitted for every ELF file whatever libc or linkage it was built for; the format-neutral twin of the `android.sanitizers`/`android.fortify` facts above (which stay as they are for compatibility and read the dynamic table only). Evidence comes from both symbol buckets, so a dynamically linked sanitizer runtime shows up through its imports and a statically linked one through `.symtab`.
  - `sanitizers`: sorted list from `["asan", "hwasan", "ubsan", "tsan", "msan"]`; empty means no sanitizer runtime markers, which is not the same claim as "not instrumented": trap-mode UBSan (`-fsanitize-trap`) and minimal runtimes link no marker symbols, so their builds cannot be told from uninstrumented ones by the binary alone.
  - `cfi`: Clang CFI instrumentation. True for the cross-DSO `__cfi_check` entry point (the NDK shape, also mirrored into `android.sanitizers.cfi`) or for any `.cfi`-suffixed jump-table symbol in either symbol table, imports included (the single-DSO shape a plain `clang -fsanitize=cfi -flto -fvisibility=hidden` build leaves).
  - `cet` (x86 only, 32- and 64-bit): `{ibt, shstk, instructions}`. `ibt` and `shstk` are decoded from the `GNU_PROPERTY_X86_FEATURE_1_AND` entry of `.note.gnu.property` (lief's `NoteGnuProperty` does the decoding). Both spellings of "off" report false: a note without the feature bits (`-fcf-protection=none` keeps the note) and no note at all (older toolchains; Ubuntu 24.04's i386 gcc and clang both build this way), because the binary is unmarked either way. The marking says that all of the binary's code is compatible with a feature and enables nothing by itself. Shadow stacks (SHSTK) work for 64-bit programs on Linux 6.6 and later; upstream glibc keeps them off unless the `glibc.cpu.hwcaps=SHSTK` tunable is set, and then uses them only for a marked program. By default an unmarked library that is loaded at startup turns them off for the process, and `dlopen` of one fails. Neither the mainline kernel nor glibc enables IBT for user-space code, and 32-bit x86 programs get neither feature. Absent for other CPUs: an ABI without the property never reads as "missing" it. `instructions` is the measured half, separate because the linker drops a bit as soon as one input object lacks it: `{status, function_count, landing_pad_function_count, pointer_only_function_count, pointer_only_landing_pad_count, code_has_landing_pads}`. The first two counts are the disassembled functions and those that start with `endbr64` or `endbr32`, without the PLT. The pointer-only functions are those that no direct call or jump reaches, without the functions of the C runtime start files. A compiler that emits landing pads gives each of them one and leaves many directly called functions without, so `code_has_landing_pads` is true when more than half of the pointer-only functions have one. The landing pads that the start files and `libc_nonshared.a` bring into a `-fcf-protection=none` build do not make it true. `status` is `not determined` and the other values are `null` without `--disassemble`.
  - `fortify`: `{status, reason, symbols}`. A wrapper counts when the program imports it. A wrapper the image defines itself counts only in a statically linked musl build and only under `--disassemble`, when a call is named for it: a dynamically linked program reaches its libc's wrappers through imports, so a locally defined one came with a statically linked runtime (a sanitizer's interceptors, zig's TSan runtime) and says nothing about the program's build, and a static glibc calls its own wrappers from inside `libc.a`, so a named call there cannot be told from the program's. Calls into sanitizer interception bodies (`__interceptor_`, `___interceptor`, `__interception::`) never count. `symbols` lists the wrappers the evidence names; canary's `__stack_chk_*` stays excluded, as in the Android fact. `status` is `fortified` when an imported or counted wrapper exists; `unfortified` when a glibc binary's dynamic table imports `printf`, `fprintf`, `vprintf`, `vfprintf`, `dprintf` or `vdprintf` (which glibc's headers route through their wrappers unconditionally at level 2 and above) and no wrapper is imported; `not determined` otherwise, with `reason` `no_fortifiable_imports` (a glibc or unidentified-libc build with no such import), `static_calls_not_visible` (a static build whose wrapper calls have no name until `--disassemble` names them), `static_libc_calls_its_own_wrappers` (a static glibc build whose named wrapper calls may be libc's own), `musl_fortify_is_inline` (musl's fortify-headers, as Alpine ships them, check inline and leave no wrapper, so a wrapper-less musl build may still be fortified) or `bionic_wrappers_need_known_sizes` (bionic's wrappers fire only for known destination sizes, so a wrapper-less Android build may still be fortified). Size-checked calls such as `strcpy`, `snprintf` or `memcpy` are not used as evidence: the compiler keeps the plain call whenever the destination size is unknown, fortified or not. A `-D_FORTIFY_SOURCE=1` build does not route `printf` through its wrapper, so it reads `unfortified` unless some size-checked call was wrapped. Levels 2 and 3 are not told apart, because nothing in the binary separates them: level 3 changes only how the object-size argument of the same wrappers is computed, and a level 2 build already imports `__memcpy_chk` and `__memset_chk` wherever the destination size is known and the length is not (`tests/data/elf-memory-safety/sized.c`). The `CHECK_FORTIFY` rule fires only on the glibc `unfortified` shape.
  - `stack_clash_protection` (`--disassemble` only): `{status, reason, probed_function_count, unprobed_function_count, probed_functions, unprobed_functions}`. `-fstack-clash-protection` leaves no note and no symbol; its evidence is the probe store right after each page-sized stack adjustment (GCC `or qword ptr [rsp + N], 0` and Clang `mov qword ptr [rsp], 0` on x86, `str xzr, [sp, #1024]` and `str xzr, [sp]` on AArch64), so the verdict needs the instruction stream. Only functions that grow the stack by 4096 bytes or more in one adjustment are classified (an immediate, or on AArch64 a register loaded with `mov` just before), and a probe counts only when it follows a stack adjustment in such a function within 16 instructions and before the next branch, so zero stores to stack locals elsewhere are not mistaken for probes. `status` is `protected` when every classified function probes, `unprotected` when none does, `partial` when the binary mixes both (objects built with different flags, often a statically linked runtime), and `not determined` (with `reason: no_function_with_page_crossing_frame`) when no function was classified. On AArch64 a frame smaller than GCC's 64 KiB guard whose allocation is followed by a register save at the new stack top is left unclassified: GCC uses that store as its only probe for such frames, and an unprotected build emits the same store. The block is absent entirely when disassembly did not run.
  - `security_properties` mirrors the determined booleans for diffing and dep-scan: `cet_ibt`, `cet_shadow_stack` (matching the PE key of that name), `fortified` and `stack_clash_protection` (false for `partial`). Keys whose fact was not determined are omitted rather than guessed, so a missing key never reads as a negative verdict. `blint diff` classifies all four as hardening.
  - `branch_protection` (AArch64 only): `{note, instructions}`, the two halves of the branch-protection answer, reported separately because one can exist without the other: an executable whose start files carry no property still runs guarded instructions (the linker ANDs `GNU_PROPERTY_AARCH64_FEATURE_1_AND` over every input), and a forced note (`-z force-bti`) says nothing about the code. `note` is `{bti, pac, gcs}` decoded from `.note.gnu.property` for every arm64 ELF, not only Android ones (the Android block keeps its own `aarch64_features` list beside it); a note the linker ANDed away reports all false, which is what the loader acts on. `instructions` is the measured half: `{status, landing_pad_function_count, pac_signed_nonleaf_function_count, gcs_instruction_count}`. `landing_pad_function_count` counts the functions whose first instruction is `bti`, `paciasp` or `pacibsp` (the PAC sign is an implicit `bti c`), with the hint-space encodings (`hint #34/36/38`, `hint #25/27`) for objects that disassemble as hints, so a count above zero means landing pads or PAC signs, not BTI alone; `pac_signed_nonleaf_function_count` counts non-leaf functions holding both a sign (`paciasp`/`pacibsp`/`paciaz`/`pacibz`, the FEAT_PAuth_LR `paciasppc`/`pacibsppc` forms, and the hint forms `hint #24` to `#27`) and an authenticate (`autiasp`/`autibsp`/`autiaz`/`autibz`/`retaa`/`retab`, their `*sppc` forms, and `hint #28` to `#31`); `gcs_instruction_count` counts the Guarded Control Stack mnemonics. `status` is `measured` only where `--disassemble` produced functions; otherwise it is `not determined` with every count `null`, and never false.
  - `pauth_abi` (AArch64 only, optional): `{platform, version}`, the core information of the `GNU_PROPERTY_AARCH64_FEATURE_PAUTH` property (the PAuth ABI ELF document's marking; the note's payload is two 64-bit words). Present only where the property exists: no property means no marking, which is not the reserved incompatible pair `(0, 0)`, and only the note itself can assert that.
  - `memtag` (AArch64 only): `{mode, heap, stack, globals}` from the generic MemTag ABI dynamic tags `DT_AARCH64_MEMTAG_MODE` (`sync`/`async`, `null` when the tag is absent, so "no request" never reads as "synchronous"), `_HEAP` and `_STACK` (true only when the tag's value is 1: lld writes both whenever a mode is set, with 0 for a feature that is off) and `_GLOBALS` (true when present). Read for every arm64 ELF beside the Android note (which stays in `android.memtag`): the NDK emits both, a Linux MTE build emits only the tags.
  - `riscv_cfi` (RISC-V only): `{note, instructions}` for the `GNU_PROPERTY_RISCV_FEATURE_1_AND` property (the RISC-V ELF psABI; lief has no decoder for it, so the note description is parsed directly). `note` is `{landing_pad_unlabeled, shadow_stack, landing_pad_func_sig}` (bit 0, the Zicfilp unlabeled-landing-pads bit; bit 1, the Zicfiss shadow-stack bit; bit 2, Zicfilp landing pads labelled with the function signature). Property entries are padded to 8 bytes on ELF64 and 4 on ELF32. `instructions` mirrors the branch-protection shape: `{status, landing_pad_function_count, shadow_stack_instruction_count}`, `landing_pad_function_count` counting functions that start with `lpad` and `shadow_stack_instruction_count` the decoded `sspush`/`sspopchk` instructions; `not determined` with `null` counts without `--disassemble`.
  - `kcfi` (x86-64, AArch64 and RISC-V): `{status, check_count}` for `-fsanitize=kcfi`, which leaves no note and is visible only in the check before each indirect call: x86-64 lowers it to `add r10d, dword ptr [target - N]` followed by the `ud2` trap, AArch64 to a load at a negative offset, a compare and the `brk #0x8xxx` trap (UBSan's `brk #0x55xx` traps never match), RISC-V to an `lw` at a negative offset, a compare branch and `ebreak`. The offset is -4, or -(prefix + 4) when functions carry patchable prefix NOPs (`-fpatchable-function-entry`, as the Linux kernel builds). `measured` counts the checks found in the disassembled functions; without `--disassemble` the status is `not determined` and `check_count` is `null`.
  - `sanitizer_checks`: `{shipped_sanitizers, shipped_sanitizer_count, cxx_hardening, trap_checks, pattern_init_likely?}`. `shipped_sanitizers` maps each detected runtime or instrumentation (`asan`, `hwasan`, `msan`, `tsan`, `ubsan_runtime`, `coverage`, `libfuzzer`) to the marker families its symbols show; a statically linked runtime defines its symbols rather than importing them, and both symbol tables are read, so zig's linked-in runtimes are caught too. An entry here means a sanitizer shipped in release code, which widens the attack surface and points at a debug build; an empty map on a `baseline` build is the expected answer. `trap_checks` counts the checks whose trap encodes its kind (x86 `ud1 kind(%eax),%eax` in both its AT&T and Intel spellings, AArch64 `brk #0x55kk` for UBSan and `-fbounds-safety` and `brk #0x8xxx` for kCFI, with the kind ordinals of clang's `SanitizerHandler` list, which depend on the clang version; an ordinal the table does not name, and ordinal 5, which the local-bounds pass also writes, appear as `kind_0xNN`). `trap_checks` is always an object with a `determined` flag. `{determined: true, bounds_checks, overflow_checks, kcfi_checks, kinds, functions_with_checks, functions_disassembled, traps_outside_function_extents, bytes_scanned, text_bytes, per_function}` is a result, zeros included: the bytes of every function the symbol table or the disassembly names, plus the gap after each (at most 64 KiB, to the next function), were read; AArch64 literal pools marked by `$d` mapping symbols are skipped, x86 bytes are decoded as instructions (only the `ud1` form clang emits for a check, ModRM 0x40 with a one-byte kind, or ModRM 0x00 for kind 0, counts), and `bounds_checks` counts the out-of-bounds and bounds-safety kinds and `overflow_checks` the add, sub, mul, neg and divrem kinds. `per_function` maps the first 64 functions that carry checks to `{kinds, bounds, overflow, kcfi}`; a trap goes to the smallest function extent (symbol size or disassembled length) that holds it. `{determined: false, reason, lower_bound?}` carries no counts: the architecture is not decoded (32-bit ARM, RISC-V, PowerPC and others), the file is not an ELF (the printed disassembly of PE and Mach-O images misses traps outside the function extents), no function extents or `.text` exist, nothing decodes, or the run was not disassembled (`--disassemble`). `lower_bound` holds the traps the printed disassembly shows, a floor and not a count. Traps without a kind (plain `ud2`, `brk #0`) are not counted. `cxx_hardening` holds `glibcxx_assertions` (`{present, confidence: "strong", symbols}` from `std::__glibcxx_assert_fail`) and `libcxx_hardening` (`{present, confidence: "likely", evidence: [verbose_abort_calls|trap_messages], symbols}` from `__libcpp_verbose_abort` calls and `__clang_trap_msg` frames) when either shows. `pattern_init_likely` (only with `--disassemble`) is true when the disassembly fills locals with clang's repeated `0xAA` pattern immediate at least four times, the code trace of `-ftrivial-auto-var-init=pattern`; the zero mode has no code trace at all.
  - `build_records` (ELF only): `{sources, annobin?, compile_units?, go_build_settings?, summary}`. See [Build records](#build-records-build_records-elf-only) below.
  - `gpu_code_objects` (ELF only): `{objects, runtime}`. `objects` lists the GPU device-code components nested in the binary, identified from the carriers themselves and never analysed: a CUDA fatbin container (`kind: "fatbin"`, from `.nv_fatbin` or `__nv_relfatbin`, its `entries` naming each cubin or PTX payload with the `sm_XX` architecture the entry header states and whether the entry header flags the payload as compressed; the section may chain several containers, each with the `0xBA55ED50` header magic), a clang offload bundle (`kind: "offload-bundle"`, either one section per target with the triple from the section name, or a binary bundle such as `.hip_fatbin` whose `entries` list each target identifier with its offset and size; the modern `.llvm_offloading` image reports `kind: "offload-image"`), a SPIR-V module (`kind: "spirv"`, found by the SPIR-V magic in either byte order), and ELF objects that are themselves GPU code (`kind: "amdgpu-elf"` with the `gfx` model from `e_flags` when it states one, `kind: "cuda-elf"` for the CUDA machine type). A binary with none of these carries no `gpu_code_objects` key at all. `runtime` names the GPU runtime sonames the binary needs (`cuda` for `libcudart.so.*`, `rocm` for `libamdhip64.so.*`); the dotted version of the runtime is not invented from a soname. The memory-safety coverage record gains a binary-level `device-code` not-assessed note when any component exists, and `has_gpu_call` on host functions names only the resolved GPU runtime kernel launch APIs the function calls (`cudaLaunchKernel`, `cuLaunchKernel`, `hipLaunchKernel`, `hipModuleLaunchKernel` and their relatives, not the memory copy APIs), never the device instruction mnemonics.

- **App security facts (`android_app_security`, app-level):** what the manifest and the network security configuration say about the whole app, on the app's own metadata file and never on its libraries. `docs/ANDROID.md` states the platform defaults and the rules that read the block.
  - `status`: `read`, or `unreadable` with a `reason` and no other key (`manifest_unreadable`, `base_apk_not_found`, `base_apk_unreadable`, `protobuf_manifest`, `analysis_error`).
  - `target_sdk`: the targetSdk the platform applies (the declared one, else minSdk, else 1); null when it is declared but not a number.
  - `debuggable`, `uses_cleartext_traffic`: `{value, source}`; `source` is `manifest`, `platform_default`, or `unreadable` with a `reason` and a null `value`.
  - `network_security_config`: `status` is `absent`, `read` or `unreadable` (with a `reason`). A referenced configuration carries `reference` (the resource id), `file` (its path in the APK) and, for a resource with variants, `other_files`. When read, `base_config` holds `{cleartext_permitted, cleartext_declared, trust_anchors, trust_anchors_declared}` with platform defaults filled in; `domain_configs` is the flattened list of `domain-config` elements in document order, each with `domains` (`{name, include_subdomains}`), `parent` (the index of the enclosing entry, or null), the four `base_config` keys, `pin_set` (`{expiration, pins: [{digest, value}]}` or null) and `pin_set_declared`. Values are the effective ones after inheritance; the `*_declared` keys say whether the element sets them itself. `debug_overrides` holds its `trust_anchors`. `truncated: true` marks a list cut at its limit.
  - A trust anchor is `{source, override_pins}`; `source` is `system`, `user` or `resource`, the last with the certificate's `file`, or `unresolved` when the reference could not be followed.
  - `cleartext`, `user_ca`: `{app_wide, source, domains}`, the answer that holds on API 24 and later. `app_wide` is null when unknown; `source` is `network_security_config`, `manifest`, `platform_default` or `unreadable`; `domains` lists the domains that permit it when the app as a whole does not (`*.` marks included subdomains).
- **Native TLS stacks (`android_tls_stacks`, app-level):** `{libraries_assessed, distinct, stacks}`, present when the app ships native libraries. `libraries_assessed` counts the library and ABI pairs that were parsed, `distinct` names the stacks found, and each entry of `stacks` is `{stack, library, abis, versions, grade, evidence}`. `stack` is one of `aws-lc`, `boringssl`, `botan`, `gnutls`, `libressl`, `mbedtls`, `nss`, `openssl`, `rustls` or `wolfssl`; `grade` is `identified` or `hint`; each `evidence` item is `{from, what, value}`, where `from` names the block it was read from (`frameworks` or `crypto`), at most eight per entry.
- **Android native guide:** [`docs/ANDROID.md`](./ANDROID.md) is the user-facing guide to what blint does with Android native code: inputs, per-ABI facts and rules, framework identification, the SBOM shape, the JNI join and its known limits. The field reference below stays authoritative for every emitted key.
- **App dex↔native JNI join (`android_jni`, app-level, A5.2 E2):** the static half of the join between the app's dex `native` declarations and its libraries' `android.jni` surfaces, one result per ABI (rule 36); never a silent first-or-best. Each ABI's rows come from that ABI's own copy of every library (tables, surfaces and FindClass confirmations are parsed per `(abi, library)`), so an `fn_addr` always names an address in that ABI's bytes; a library that does not ship in an ABI answers nothing there; never another ABI's tables in its place. A library whose first parsed copy owns neither a static surface nor a recovered table is not parsed again for its other ABIs (the same sources build every ABI's copy). Absent when the app declares no natives and has no loadLibrary site. Matching is by class and method name, and by parameter descriptors whenever the dex class overloads the name or the export carries the `__<sig>` form.
  - `counts`: `{dex_natives, load_library_sites, abis}`.
  - `load_library`: every `System.loadLibrary(<literal>)` call site as `{class, library, member, abis}`; `member` is `lib<name>.so` and `abis` the ABIs where that member actually ships (empty when the app does not carry it).
  - `per_abi.<abi>`: `{counts: {libraries, bound, bound_dynamic, jna_direct, ambiguous_dynamic, unbound_dex_natives, undeclared_exports}}` plus the five lists, each capped at 256 entries with a `<list>_truncated` flag beside (counts always reflect the full sets, and the callgraph's JNI edges and the reviews read the full sets, not the capped listing; `jna_direct` counts the `bound_dynamic` rows bound through JNA direct mapping).
    - `bound`: `{class, method, descriptor, abi, library, symbol}`; each dex declaration with the export that implements it.
    - `bound_dynamic`: declarations no static export answers but a recovered `JNINativeMethod` table entry does; matched on name and signature (the table carries no class, so signature equality is required); `{class, method, descriptor, abi, library, fn_addr, fn_name?}`. With `--disassemble`, an entry bound through the FindClass confirmer carries `confirmed_by: "findclass"` (or `confirmed_by: "runtime_table"` when the entry itself came from the registrar walk's stores; a `JNINativeMethod` table the registrar built at run time, so no static triple exists; it binds only a declaration on the class that registration's `FindClass` named (or, for a registrar that names a class only below its `RegisterNatives` call, the one class it names there), only the i386 and arm32 word-store shapes recover, every word is a store the walk saw, and every fnPtr is a function start): the registering function chain's constant class name named exactly one declaring class and exactly one candidate entry sat in that registration's address range. The confirmer runs on the arm64, x86_64, x86 (i386) and armeabi-v7a (arm32, in both its Thumb and ARM instruction set states) call-site layers only (the absint models over nyxstone text; on i386 the arguments are read from the cdecl stack slots, GOT slot loads resolve through the relocation maps, and the pc idioms (the inline `call .+0; pop` and the named `__x86.get_pc_thunk.*`) fold the GOT base; on arm32 the arguments come from r2/r3, the pc-relative literal-pool loads and GOT slot reads resolve against the section bytes and the relocation maps beside the model, and the ARM-mode PLT stubs (`add ip, pc, #A; add ip, ip, #B; ldr pc, [ip, #C]!`) decode into names so a staging call through the preemptible registerHybrid symbols reaches its callee); other ABIs never bind through it. Also with `--disassemble`, a declaration no table answers can bind through JNA direct mapping with `confirmed_by: "jna_direct"`. JNA binds the native methods of the class a `Native.register` call registers, at run time, to the exported symbols of the same name in the registered library, so all of these must hold: a `com.sun.jna.Native.register` call in the dex registers the declaring class (the call's `Class` argument is that class's literal on every path to the call, or, for the overloads without one, the calling class or the nearest enclosing class that declares a native method; a class that only calls another class's registrar is not registered); `libjnidispatch.so` ships in that ABI (JNA's dispatch library; without it no binding can load); and exactly one same-ABI library exports the name as a defined dynamic `FUNC`. The register call's library name decides the candidate library when the dex yields one (a string constant held on every path to the call, or the one constant the invoked helper returns: uniffi's `findLibraryName` fallback, followed through its `access$` accessor; calls that register the same class with different names yield none), with JNA's own mapping `foo` → `libfoo.so`; a registered name the named library does not export stays unbound. `fn_addr` is the symbol's address in that ABI's own copy. The evidence is a dex bytecode walk the default join does not run, so no row ever binds this way without `--disassemble`.
    - `ambiguous_dynamic`: declarations whose name and signature match a recovered table entry, but that pair is declared by more than one dex class or matches more than one entry in the ABI, so the class-less table cannot say which declaration it implements; each carries `table_candidates`. Bound only through `confirmed_by` above; a class the confirmer cannot name (a runtime-composed class name, a chain that names two declaring classes, two clean entries) stays here. With `--disassemble` such a row may carry `candidates_registered_elsewhere: true`: every candidate entry sits inside a registration range the confirmer resolved for another class, and no resolved registration in that ABI names this declaration's class. None of the recovered entries implements it; its own registration, if any, is in a table the join did not recover (for example one the registrar builds at run time). A mark, not a binding. It cannot appear without the confirmer, and a row with any candidate outside every resolved range stays plain ambiguous. A JNA-registered declaration whose register call yields no library name, where more than one same-ABI library exports the method name, stays here too, carrying `jna_exporters`: every exporting library listed, no arbitrary pick.
    - `unbound_dex_natives`: declarations no library in the ABI answers statically or through a recovered table; loaded from another library, obfuscated, or missing.
    - `undeclared_exports`: the ABI's `Java_*` exports no dex declaration claims (plus any that do not decode).
  - With `--disassemble`, the app callgraph (`metadata["callgraph"]`, normally the merged dex graph) also carries the native side and the JNI edges (A5.2 F2): each bound declaration's dex node gains an edge of kind `jni_static` (to the decoded export's node) or `jni_dynamic` (to the recovered table entry's node). The native nodes merge in under a `<library>@<abi>:` id namespace with `library`/`abi` fields, the member graphs' internal edges ride along namespaced, and their unresolved external edges (PLT thunks, indirect hints) ride along under the same namespace so a path can leave a JNI function the way it leaves a standalone native callgraph. Edges are drawn only where both nodes exist; without `--disassemble` there is no native side, the join stays the fact above, and no edge is drawn. `jni_edge_count` states how many JNI edges the graph carries.

- **ABI Requirements (`abi_analysis`):** The runtime the binary requires and the ABI features that constrain where it can run. See [`abi_analysis`](#abi_analysis) below.

- **Runtime Loading (`runtime_loading`, `recovered_dependencies`):** Libraries the binary opens at runtime rather than linking against, recovered from the image itself rather than from a declarative note. See [`runtime_loading` and `recovered_dependencies`](#runtime_loading-and-recovered_dependencies) below.

- **Link Closure (`link_closure`, optional):** The result of resolving the dependency graph the way the dynamic loader would. See [`link_closure`](#link_closure) below.

- **Layout Coherence (`entry_point_section`, `segments_summary`, `layout_anomalies`):** Where execution starts, the full program-header table, and the contradictions between them. See [`layout_anomalies`](#layout_anomalies) below.

### For PE Binaries

PE (Portable Executable) files are the standard for Windows.

- **Canary and FORTIFY facts (`has_canary`, `memory_safety.fortify`):** mingw-w64 links `__stack_chk_fail` and the `__*_chk` wrappers into every image statically, so a defined symbol proves nothing and the facts read from calls: a call to `__stack_chk_fail` (or, on MSVC, `__security_check_cookie`) proves a canary, a call to a `__*_chk` wrapper proves FORTIFY. The names come from the CodeView PDB beside the image or from the function entries of a COFF symbol table the image kept (each at its section's RVA plus the symbol's offset). blint reads the PDB's public `S_PUB32` symbols only from a regular file, joined by GUID and age: a PDB from another build, or one whose info stream is too short to hold its GUID and age, names nothing, and a malformed symbol-record stream names nothing rather than part of the image. Strings in `.rdata` that look like file names are not a name source. Every verdict exists only under `--disassemble`: without the call naming, `has_canary` stays unset and `memory_safety.fortify` is absent, which is the "not determined" answer. `memory_safety.fortify` carries the same `{status, reason, symbols}` shape as the ELF block, with `reason` `no_chk_call_named` (a call naming with no wrapper call) or `no_chk_call_names` (no source names the image's internals, so no verdict may be given); `not fortified` and `fortified` mirror into `security_properties.fortified`. A canary or FORTIFY verdict the import table or load configuration already proved is never turned negative by the call evidence. A PE that imports the stack-protector runtime still answers from its import table, and an MSVC `/GS` image still answers from its load configuration (`SecurityCookie`), both without disassembly.

- **Unreadable tables (`pe_unreadable_tables`):** A sorted list of the tables that could not be read, or were read only in part; the key is absent when everything was read. Each table is read on its own, so a failure leaves that table's keys empty (or absent, for TLS) and the rest of the metadata intact. The names are `authenticode`, `signatures`, `code_signature`, `resources`, `symbols`, `imports`, `delay_imports`, `exports`, `exceptions`, `functions`, `ctor_functions`, `exception_functions` and `tls`. `exceptions` is also listed when an x64 entry, or the entry it chains to, has no readable unwind information; such an entry keeps its address range and has none of the unwind fields. A failed `exports` read also sets `exports_read_status: "failed"`. Each name appears in `analysis_coverage.degradations` as `pe_<name>_unreadable`, except that an unread export table is reported once, as `export_table_unreadable`. A symbol, section or export name that is not valid UTF-8 is kept, with U+FFFD in place of the undecodable bytes, and does not count as unreadable.
- **Headers (`dos_header`, `header`, `optional_header`):**
  - `machine_type`: The target architecture (e.g., `AMD64`, `I386`), rendered from the COFF `Machine` field.
  - `machine_type_value`: The raw numeric `IMAGE_FILE_MACHINE_*` value (e.g., `0x8664`). Rule `machine_types:` gates and the arch mapping resolve names through blint's own PE-spec table (`blint/lib/pe_constants.py`), never through a dependency's enum rendering.
  - `subsystem`: The subsystem (e.g., `WINDOWS_GUI`, `WINDOWS_CUI`).
  - `subsystem_value`: The raw numeric `IMAGE_SUBSYSTEM_*` value (e.g., `2`).
  - `dll_characteristics_structured`: The DLL characteristics bitfield decoded by blint, not by the parsing library: `{"value": 352, "flags": ["HIGH_ENTROPY_VA", "DYNAMIC_BASE", "NX_COMPAT"], "source": "optional_header"}`. Unknown bits surface as `UNKNOWN(<bit>)`; names follow the PE specification.
  - `dll_characteristics`: Compat alias for one release; the joined form of `dll_characteristics_structured.flags` (`"HIGH_ENTROPY_VA, DYNAMIC_BASE, NX_COMPAT"`). Consumers should move to the structured block; the string is scheduled for removal.

- **Load Configuration (`load_configuration`):** This structure is the bridge between the static binary and the OS Loader/Hypervisor security features.
  - `guard_flags`: The raw integer flags indicating various security settings processed by the OS loader.
  - `guard_cf_flags`: List of active Guard features, such as `CF_INSTRUMENTED` (Control Flow Guard) and `RF_INSTRUMENTED` (Return Flow Guard/PAC).
  - `code_integrity`: Configuration for **Hypervisor-Protected Code Integrity (HVCI)**.
    - `flags`: Settings determining how the kernel verifies the digital signature of this binary at runtime.
    - `catalog`: Indicates if the signature is stored in an external catalog file rather than embedded in the binary.
  - `enclave_config`: Metadata for running inside a **Trusted Execution Environment (TEE)**, such as Intel SGX or Windows VBS (Virtualization-based Security) Enclaves.
    - `policy_flags`: Security policies enforced by the enclave (e.g., debugging allowed).
    - `imports`: Specific functions imported by the enclave code from the host process.
  - `volatile_metadata`: Information used by **Virtual Secure Mode (VSM)**.
    - Defines memory ranges that are mutable vs. executable, allowing the Hypervisor to enforce W^X (Write XOR Execute) policies more granularly than standard page tables.
  - `runtime_checks`: A dictionary of specific function pointers present in the binary that correspond to hardware-backed security checks.
    - `guard_rf_verify_stackpointer`: Indicates the binary expects the OS to verify the Stack Pointer using ARM64 PAC keys (Key B).
    - `guard_xfg_check`: Indicates support for Extended Flow Guard (Type-based CFI).
    - `guard_eh_continuation`: Indicates support for Intel CET (Shadow Stack) during exception handling.

- **Authenticode (`authenticode`, `signatures`):** Detailed information about the binary's digital signature.
  - Provides hashes (`authentihash_*`) of the signed content.
  - Extracts information about the signer, including the issuer (`cert_signer`) and serial number. This is vital for trust verification and threat intelligence.
  - Kept for one release after the structured `code_signature` block below landed (additive rule); `verification_flags` is LIEF's _structural_ verdict, not trust.

- **Code signature (`code_signature`):** the structured Authenticode block, parsed by `blint/lib/pe_signature.py` from the certificate table's DER (`WIN_CERTIFICATE` entries of type `PKCS_SIGNED_DATA`), mirroring the Mach-O `code_signature` block so both formats answer the same questions (W2.1/W2.2). `trust_validation` is `not_performed` in band; blint names chains, it never validates trust (no root-store anchoring, no revocation), so "signed" is never readable as "trusted".
  - `parse_status`: `parsed`, `malformed`, or `absent`. A present-but-unwalkable table or signature is `malformed` with a `parse_error` reason and per-signature `signature_errors`; never folded into a confident "unsigned".
  - `scope`: `embedded` when a certificate table exists, `catalog` when a `--catalog-dir` lookup matched the file's authentihash against a catalog member (W2.3; `blint/lib/pe_catalog.py`), `none` otherwise. Embedded wins: a table present is `embedded` even when a catalog would also match, because Windows uses the embedded blob first.
  - `catalog_lookup`: the three states, and the honesty each requires: `not_performed` (no `--catalog-dir` supplied; a catalog-signed file cannot be distinguished from an unsigned one, so nothing may read `is_signed: false`), `positive` (the authentihash matched a catalog member), `negative` (the lookup was performed against a **complete** index and the file is in none of its catalogs; the only state from which "genuinely unsigned" follows; `CHECK_AUTHENTICODE` fires only here), and `index_incomplete` (a directory was supplied, the hash was **not found**, and the index refused or truncated catalogs, or found none; "not found in the part of the index we built" is not "not signed"). Only the negative needs a complete index: a hash the index did store is proof regardless, so a positive match still resolves against an incomplete index and carries `catalog_index_incomplete: true` beside it. `catalog_lookup_error: "authentihash_unavailable"` names the rare case where the file's reference hashes could not be computed at all.
  - `catalog` (on a `positive` match): `path` (the matching `.cat` file), `member_hash` (the hex that matched) and `member_hash_algorithm` (`SHA256` preferred, `SHA1` fallback; catalogs store one entry per width and do not name the algorithm in band; it is implied by the digest width). `catalog_directory` states the `--catalog-dir` the index was built from whenever one was supplied. On a positive match `signatures[]` is repopulated from the catalog's own signer through the same walk, so a consumer reads one block for both scopes (rule 21), and `structural_integrity` states the byte equality between blint's computed authentihash and the catalog's stored member hash. `catalog_signature_errors` marks a member match whose catalog signer could not be read; a structural match, not a readable one.
  - Catalog files as input (W2.3): a `.cat` is PKCS#7 `SignedData` whose encapsulated content is a CTL (`1.3.6.1.4.1.311.10.1`). Both layouts parse by member-entry shape; simplified package catalogs (entries in a plain SEQUENCE, every member as a SHA-1 + SHA-256 entry pair) and the classic RFC 5283-style CTL (version INTEGER first, entries under `[1] IMPLICIT`, `CatalogNameValue`/`CatalogMemberInfo` attributes naming member and indirect-catalog files). Index limits (ground rule 30): 32 MiB per catalog file, 65,536 members per catalog, 8,192 catalogs and 1,000,000 entries per index, 65,536 files walked; tripping any of them is a recorded degradation that marks the index incomplete, and counts beside capped stores stay exact.
  - `certificate_entries` (exact), `certificate_revision`, and `unparsed_certificate_entries` for non-PKCS#7 table entries.
  - `signatures`: a **list**; dual signing is the normal case, not an exception. `signature_count` is exact unless `signature_walk_truncated` is present, which says the hostile-input walk window (64 signatures, nested included) stopped short; the count is then a floor, and so is the listing beside it. Each entry:
    - `digest_algorithm`: the SignerInfo digest (`SHA256`, `SHA1`, dotted OID when unmapped).
    - `signer`: `cn`, `o`, `serial` (hex), `not_before`/`not_after` (ISO 8601 Z), `issuer_cn`, `eku` (named: `codeSigning`, `whql`, `kernelModeCodeSigning`, …; dotted OIDs when unmapped).
    - `chain`: the certificates the blob ships above the signer (leaf's issuer upward); `cn`, `o`, `serial`, `is_ca`, `issuer_cn`. `chain_length` is exact and `chain_truncated` marks a listing past the 16-entry window; unless `chain_length_exact: false` says the chain ran past the certificate parse window (32), in which case the length is a floor and `chain_terminates_at`/`chain_complete` are `null`: a walk that ran out of parsed certificates found the end of the window, not the end of the chain. Otherwise `chain_terminates_at` names the last link's CN and `chain_complete` says whether that link is self-signed (a root); a chain the blob leaves incomplete says so rather than implying a root it never carried. `signer_certificate_not_parsed` marks the case where the signer's own certificate was past that window, so a `null` signer is not read as one the blob never carried.
    - `timestamp`: `{"present": true, "kind": "rfc3161"|"pkcs9", "time": "<ISO>", "tsa_cn": "<CN>", "signature_valid_at_timestamp": true|false}`; both countersignature forms are extracted (`countersignatures` lists every one) and validity is stated **relative to the timestamp**, because short-lived certificates make "is the cert expired?" the wrong question. Nested signatures state `inherited: true` when they reuse the outer signature's timestamp. With no timestamp at all: `{"present": false}` and `expires_hard: true`; such a signature really does stop being verifiable at certificate expiry (`CHECK_SIGNATURE_NOT_TIMESTAMPED`).
    - `page_hashes`: `{"present": true, "count": <exact>, "algorithm": "SHA256"}` from the `SpcPeImageData` moniker. Presence is a hardening property; blint does not recompute them and claims no verification.
    - `opus_info` (`program_name`, `url` when present), `statements` (individual/commercial code signing), and `digest`: the per-signature `structural_integrity`: `algorithm`, `embedded`, `computed` (the authentihash blint recomputed) and `digest_match`. When blint does not recompute (unsupported algorithm), the block says `recompute: "not_performed"` instead of echoing the embedded value.
  - `structural_integrity`: the same facts for the first signature whose digest blint recomputed.
  - `weak_digest_only`: true only when **no** signature, nested ones included, uses a modern digest; the outer SHA-1 of a dual-signed binary is not a SHA-1-signed binary (`CHECK_WEAK_SIGNATURE_DIGEST`). `null` when `signature_walk_truncated` cut the walk short before a modern digest was seen: the verdict needs every signature, so a walk that saw only some of them declines it rather than guessing true.
  - `signing_class` (W2.4, plan 02/C): what _kind_ of signed this file is, derived from facts the walk already carries; `self_signed` (the signer certificate is its own root), `kernel_mode` (EKU `1.3.6.1.4.1.311.61.1.1`), `attestation_signed` (EKU `1.3.6.1.4.1.311.10.3.5.1`, `szOID_ATTEST_WHQL_CRYPTO`: attested rather than HLK-tested; a signer certificate carrying both this and the WHQL EKU (the Hardware Compatibility Publisher cert does) decides as `attestation_signed`, the stricter child OID), `whql` (EKU `1.3.6.1.4.1.311.10.3.5`), `microsoft_1st_party` (a Microsoft leaf (the exact subject organization from `blint/data/pe_publisher_identities.yml`) whose chain anchors at a Microsoft root, either by fingerprint when the blob ships the root or by the top shipped link's issuer naming a Microsoft root in the anchor snapshot; `signing_class_anchor` says which of the two, and it is worth reading: 223 of the 224 first-party classes measured across tiers 0/1/5 are `issuer_name`, an issuer CN the signer wrote rather than a root blint hashed), `commercial_ev` / `commercial_ov` (code-signing EKU plus, respectively, the CA/Browser Forum EV policy OID `2.23.140.1.3`, or an OV policy / an organization on the signer), `unknown_root` (a complete chain whose self-signed root's SHA-256 fingerprint is outside the shipped snapshot), and `unsigned`, which follows **only** from `catalog_lookup: "negative"`, a performed lookup against a complete index. When the inputs do not determine a class the key is **absent, and its absence means undetermined; never `unsigned`**: no catalog directory was supplied, the index was incomplete, the signature walk was truncated, or the signer's facts (no EKU, no policy, no organization, no anchor) name nothing in the class table. A truncated walk never yields a class; a verdict is not decided from a sample, the same discipline `weak_digest_only` follows. Within one signature the chain decides before the leaf: `self_signed` and `unknown_root` outrank the leaf-stated classes, because a self-issued chain shipped whole still carries a code-signing EKU and an organization name and would otherwise read as `commercial_ov`. The class is decided by the first signature in walk order whose facts determine one (the primary signature first, the order Windows evaluates them); `signing_class_signature` names the deciding index when it is not the first. Catalog-scope blocks derive the class from the catalog's own signer, the same way.
  - Root-anchor facts, per signature: `root_fingerprint` (SHA-256 of the self-signed certificate the chain terminates at), `root_known` (whether that fingerprint is in the shipped snapshot) and `root_microsoft` (whether the snapshot flags it as a Microsoft-operated root); stated only when the walk actually reached a self-signed certificate. Where the blob ships leaf and intermediates but no root (the normal Authenticode shape) nothing is claimed about the root; the top shipped link's `issuer_cn` is still the anchor name a consumer can read.
  - The shipped root snapshot (`blint/data/pe_roots.yml`) is **data with provenance**: what was hashed (the DER of every trusted root certificate), from which stores (`LocalMachine\Root`, `LocalMachine\AuthRoot`), on which date, at which Windows build; regenerate with `tests/scripts/generate_pe_roots.py` against a newer store export. Matching a chain's terminating root against it is a statement about the file, not about the world: blint performs no trust validation, consults no live store, fetches no CRL/OCSP data and builds no chain beyond what the signature blob itself ships (`trust_validation` stays `not_performed`), so a root outside the snapshot reads as "outside the shipped snapshot", never as untrusted in the CryptoAPI sense; blint does not claim parity with `signtool verify`, which resolves live trust; blint states structure.
  - `signer.policies` (when the signer carries certificatePolicies): the CA/Browser Forum code-signing policy OIDs, named (`evCodeSigning` `2.23.140.1.3`, `ovCodeSigning` `2.23.140.1.2.1`, `individualCodeSigning` `2.23.140.1.2.2`; dotted OIDs when unmapped).
  - Rules that consume the block: `CHECK_SIGNATURE_NOT_TIMESTAMPED` and `CHECK_WEAK_SIGNATURE_DIGEST` (W2.2), and the W2.4 additions; `CHECK_SELF_SIGNED` (the signer vouches only for itself), `CHECK_SIGNATURE_UNKNOWN_ROOT` (complete chain to a root outside the shipped snapshot; a chain that stops below the root is never reported, because the blob not carrying a root says nothing about the root), `CHECK_KERNEL_SIGNING_CLASS` (informational; the kernel-signing class, consumed by the driver lane), and `CHECK_SIGNER_MISMATCH` (the VERSIONINFO `CompanyName` claims a publisher from `blint/data/pe_publisher_identities.yml` whose identity tokens the signature's signer does not carry; the one-directional impersonation check; the reverse, a publisher signing software whose CompanyName names an acquired brand or an upstream project, is normal and never a finding). All four follow the class verdict and stay silent when it is withheld.

- **Managed metadata (`dotnet`):** the [ECMA-335](https://ecma-international.org/publications-and-standards/standards/ecma-335/) CLI block, parsed by `blint/lib/pe_dotnet.py` from the `#~`/`#-` table stream and the `#Strings`, `#Blob`, `#GUID` and `#US` heaps (W3.1, plan 03/A.1). Present only for binaries carrying a CLI header (data directory 14); those binaries are also `exe_type: "dotnetbinary"`, decoupled from bitness (the other half of #114), with `is_dotnet` keeping its old meaning for existing consumers.
  - `parse_status`: `parsed` (clean), `partial` (read with named degradations), `malformed` (structure unusable). Partial and malformed both land in `analysis_coverage.degradations` (`dotnet_metadata_partial`, `dotnet_metadata_malformed`) so a thin result never reads as clean. Absence of the whole block means "no CLI header", never "assembly without dependencies".
  - `runtime_version`: the metadata root's version string (`v4.0.30319`, `v2.0.50727`).
  - `cli_flags` / `cli_flags_value`: the `COMIMAGE_FLAGS` decoded through blint's own name table (`ILONLY`, `32BITREQUIRED`, `IL_LIBRARY`, `STRONGNAMESIGNED`, `NATIVE_ENTRYPOINT`, `TRACKDEBUGDATA`, `32BITPREFERRED`) plus the raw bitfield.
  - `assembly`: identity from the Assembly table; `name`, `version` (four-part), `culture` (`neutral` when the string index is 0), `public_key_token` (the eight-byte token; for full-key blobs the low eight bytes of SHA-1 reversed, for eight-byte blobs the blob itself, absent when there is no key), `hash_algorithm` (+ `hash_algorithm_id`), `mvid` (the module GUID, dumpbin canonical form).
  - `target_framework`: the `System.Runtime.Versioning.TargetFrameworkAttribute` value (`.NETFramework,Version=v4.5`, `.NETCoreApp,Version=v8.0`), decoded from the custom-attribute blob (prolog + SerString). Absent when the attribute is absent, .NET Framework 2.0-4.0 assemblies legitimately carry none.
  - `assembly_refs`: the AssemblyRef table as `{name, version, culture, public_key_token}` rows, in table order. These become `pkg:nuget/<name>@<version>` SBOM components whose purl carries the public key token as a `token` qualifier (`pkg:nuget/Newtonsoft.Json@13.0.0.0?token=30ad4fe6b2a6aeed`, W3.5; a non-neutral culture rides as an `internal:culture` property). The version is the four-part _assembly_ version, which is not the NuGet package version, Newtonsoft.Json 13.0.3 ships assembly version 13.0.0.0, so every such component carries `internal:version_source: assembly_version`, and where a `.deps.json` overlay already named the package the overlay's component wins: one package, one component, never the same library twice at two kinds of version. Listing capped at 1,024 with `assembly_refs_listed_capped`; `counts.assembly_ref` stays exact. The SBOM parent of a managed file mirrors how complete this table's evidence is as `internal:dotnet_assemblyref_state` (see `docs/CUSTOM_PROPERTIES.md`).
  - `module_refs`: the ModuleRef table; the native DLLs named as P/Invoke scopes. Capped at 256 with `module_refs_listed_capped`.
  - `pinvoke`: the ImplMap surface; `{module, entry_point, method}` rows, the managed analogue of the import table. Capped at 512 with `pinvoke_listed_capped`. Mixed-mode C++/CLI images ship ImplMap rows for native IJW methods with an empty `ImportName`; the Windows oracle treats an empty import name as no P/Invoke entry (SRM skips `Name.IsNil` rows), blint matches, and the rows still count in `counts.implmap`. Each distinct module also joins `dynamic_entries` under the `PINVOKE` tag: a DllImport maps at first call, not at image load, so it is a declared dependency the import table never carries; the declaration set, the dependency graph and `CHECK_UNDECLARED_DEPENDENCIES` (whose scope includes `dotnetbinary` since W3.2) read it.
  - `typerefs` (W3.2): the TypeRef table as `{name, scope}` rows in table order; the referenced types with the assembly (or module of this assembly) each comes from. An AssemblyRef scope renders as the assembly's bare name (`mscorlib`); a ModuleRef or the Module row renders as `module:<name>`; a type provided by a module of this assembly is a different fact from one provided by another assembly, and the two never collapse. A nested TypeRef (scope naming an enclosing type) follows its enclosing row to the scope that names a provider. Rows whose scope cannot be resolved are omitted and named (`typeref_scope_unresolved`) rather than read as module-provided; listing capped at 1,024 with `typerefs_listed_capped`.
  - `memberrefs` (W3.2): the MemberRef table as `{name, parent}` rows in table order; the referenced members with the type, module or method that defines them (`Type::member`, `module:<name>`, `method:<name>`). A TypeSpec parent is a generic instantiation (a signature blob, not a name) so those rows are not rendered; `memberrefs_typespec_parents` carries their count as a fact (it is not a degradation and does not flip `parse_status`). Unresolvable parents are omitted and named (`memberref_parent_unresolved`); listing capped at 16,384 with `memberrefs_listed_capped`. The cap is deliberately far above the largest table measured (8,126 rows across 790 assemblies) because it is a _detection_ boundary and not only a listing one; `review_managed_dotnet` matches on this list, so a row past the cap is a capability blint never looks for.
  - `user_strings_count` / `user_strings_sha256` (W3.2): facts about the `#US` heap walk; the exact number of entries decoded, and a SHA-256 over each value's UTF-8 bytes plus a 0x00 separator in heap order (the digest the ground-truth oracle computes, so the two walks compare byte for byte). Absent entirely when the assembly ships no `#US` heap (`us_heap_missing`; legitimate for facade assemblies, and never read as "zero strings"); a clean empty heap reports a zero count and the empty-input digest.
  - `strings` (block-level, W3.2): the walked #US literals promoted to the top-level `strings` key by `binary.parse` (which also sets `strings_source` to `user_strings_heap`, or `user_strings_heap+binary_scan` where the native byte scan contributed values the heap cannot know; mixed-mode native strings). Admission is by length only (4–4,096 characters; the native scan needs an entropy gate because a byte scan cannot tell a literal from noise, but a #US entry _is_ the literal; the dex path ships raw strings the same way). Capped at 4,096 entries with `user_strings_listed_capped`; walk-level bounds: 262,144 entries, 64 MiB decoded, 1 MiB per entry (a longer entry is skipped and named, not fatal); a walk that stops early reports the prefix's count and digest and names `user_strings_heap_truncated`.
  - `counts`: declared row counts for the tables the block consumes (`typedef`, `methoddef`, `field`, `typeref`, `memberref`, `assembly_ref`, `module_ref`, `implmap`, `assembly`). Real streams leave zero-row tables out of the Valid mask, so an unset bit means zero rows (the reader looked); only a table the overrun logic dropped stays absent.
  - `entry_point`: from the CLI header token; `{token, method, type}` when the token resolves through MethodDef (or through MethodSpec to one), with `type` the declaring TypeDef's namespace-qualified name; `{token, kind: "native"}` when `NATIVE_ENTRYPOINT` is set (the token is an RVA, not a metadata token; mixed-mode images); token-only plus `entry_point_unresolved` when the token names no readable row. Absent for DLLs without an entry point.
  - `shape` (W3.3, plan 03/A.3): how the application was **published**, as `{kind, evidence}` and (for a single-file publish) the decoded `bundle` manifest. `kind` is one of `il_only`, `ready_to_run`, `mixed_mode`, `native_image_unknown`, `single_file_bundle`, `native_aot` or `apphost`, and `evidence` names the facts that decided it. Unlike the rest of this block, `shape` is also emitted for PEs with **no** CLI header: a single-file bundle and a NativeAOT image are .NET applications whose managed origin is invisible to a metadata reader, and reporting them as ordinary native binaries would be exactly the "absence reads as clean" that ground rule 32 forbids. Those two carry `parse_status: "no_cli_metadata"`; `is_dotnet` stays false and `exe_type` is unchanged, because there is no CLI metadata for the managed rules to read.
    - `ready_to_run` is decided from the CLI header's ManagedNativeHeader pointing at an `RTR\0` signature, and is decided _before_ the `ILONLY` flag is consulted: the ReadyToRun assemblies the .NET 11 SDK produces have `cli_flags_value` `0x4`, so ILONLY is clear on an ordinary R2R build and a mixed-mode test that ran first would call every one of them C++/CLI. A ManagedNativeHeader that is present but is not an R2R one is `native_image_unknown`, never folded into `il_only`.
    - `single_file_bundle` vs `apphost` turns on the `int64` immediately _before_ the 32-byte bundle signature, not on the signature itself: every .NET apphost embeds the signature as a placeholder whether it was bundled or not (measured at offset 71,856 in the framework-dependent, self-contained and trimmed apphosts), and what the bundler writes is the manifest's file offset. Zero means unbundled. A written offset whose manifest cannot be decoded still reports `single_file_bundle` with `bundle_header_unreadable`; a bundle blint could not read, not a host with no payload.
    - `bundle` carries `version`, `bundle_id`, `member_count`, the `deps.json`/`runtimeconfig.json` sizes and `members`: one `{path, offset, size, type}` entry per embedded file (`type` is `assembly`, `native_binary`, `deps_json`, `runtime_config_json`, `symbols` or `unknown`), listed up to 4,096 with `members_listing_capped`. No rule reads that list, so the cap bounds metadata size and not detection. A manifest that stops mid-entry is `members_truncated` instead; blint's own bound and a damaged file are different facts (ground rule 14).
    - `native_aot` requires **two** conditions, because neither alone is specific: a `DotNetRuntimeContractDescriptor`/`DotNetRuntimeDebugHeader` export _and_ an `RTR\0` header in an initialized, non-executable section. `coreclr.dll` exports the same descriptor and is an ordinary native runtime DLL; the measured NativeAOT image also contains the four signature bytes inside `.text` as instruction encoding, which is why the section restriction is part of the test.
    - Measured false positives before it shipped: over a full `C:\Windows\System32` (3,984 PEs, 0 parse errors) the classifier emits a shape for 15 files and stays silent on 3,969; 7 `il_only` and 8 `mixed_mode`, the latter all real C++/CLI images (the MFC managed-interop DLLs, `dnscmmc`, `NAPCRYPT`), and not one `native_aot`, `single_file_bundle` or `apphost` among the native PEs.
    - A self-contained single-file publish embeds the managed assemblies but not the native runtime: the measured bundle lists 182 assemblies plus `deps.json` and `runtimeconfig.json`, and the 15 native runtime files beside the equivalent self-contained publish (`coreclr.dll`, `clrjit.dll`, `hostfxr.dll` and the rest) are not members; the runtime is linked into the host image itself, whose sections total 11.7 MB against the plain apphost's 76 KB. So the member list is the shipped _managed_ set, which is what it says and all it says.
    - What `shape` deliberately does **not** claim: whether a publish was framework-dependent, self-contained or trimmed. Those differ only in the contents of the output _directory_ (5, 200 and 27 files in the measurement), not in any byte of the binary blint is handed.
  - `strong_name` (W3.4, plan 03/A.4): the strong-name facts as **separate presence facts, never one verdict**. Strong names are distinct from Authenticode and are never merged with the `code_signature` block: a strong name says the assembly's identity is bound to a key, Authenticode says a publisher vouched for the file, and an assembly can have either, both or neither. The block carries no verification result anywhere; blint does not hash the assembly with the signature region excluded, so no field here may be read as "the signature verifies".
    - `declares_public_key` / `public_key_size` / `public_key_token`: whether the Assembly row's `PublicKey` blob is present, its size in bytes (160 for the 1024-bit RSA keys every assembly measured ships; 8 when the column holds a bare token), and the token **computed** from the key (the same `public_key_token()` the identity block flows from; the two tokens can never disagree). Absent rather than false when the Assembly table itself could not be read.
    - `strongnamesigned_flag`: the CLI header's `COMIMAGE_FLAGS_STRONGNAMESIGNED` bit, restated beside the facts it belongs with. It is a header bit, not a verdict: a `/publicsign` build sets it over an all-zero signature region.
    - `signature_present` / `signature_size` (and `signature_all_zero`): the CLI header's `StrongNameSignature` directory (RVA/size at offset 32; the field W3.3 did not read, two fields before the `ManagedNativeHeader` it did). `signature_all_zero` states whether the region's bytes are all zero, **the fact a delay-signed assembly ships**, and a public-signed one too (measured: 215 of 1,186 .NET 10 shared-framework assemblies carry a null signature with the flag set; a delay-signed build carries one with the flag clear). It is emitted only over bytes blint read in full: an unmapped RVA (`strong_name_signature_unmapped`), a declared size past the 4 KiB read bound (`strong_name_signature_exceeds_cap`) a region running past end of file (`strong_name_signature_short_read`) or a directory whose two halves contradict each other (a size with no RVA, or an RVA with no size, reported as `signature_present: false` because no region exists, with the contradiction in the degradation rather than in a number; `strong_name_signature_directory_half_declared`) withholds the field and names the reason; an absent region reports `signature_present: false` and **omits** `signature_all_zero` rather than vacuously calling it true.
    - `delay_sign`: an `AssemblyDelaySignAttribute(true)` row exists. This is the one metadata location that names DelaySign, and it is rarely written: Roslyn consumes the pseudo-attribute and emits no row (measured with and without `/delaysign`, attribute in source or not), so a Roslyn delay-signed assembly reports `delay_sign: false` and shows its shape in `signature_all_zero` instead. Rows survive from toolchains that write them; the MSVC-managed MFC pair (`mfcm140.dll`) carries one **over a fully-written signature**, which is exactly why this is a fact and not a verdict.
    - `internals_visible_to` / `internals_visible_to_count`: the friend assembly names the `InternalsVisibleToAttribute` rows name; an attack-surface fact, because a friend name is a name anyone can build an assembly under when the key does not constrain it. Each entry is `{name, public_key?, public_key_token?}`: the name byte-exactly as stored, any `PublicKey=` the string names, byte-exactly as the string writes it (a value that is not parseable hex is still reported, with `internals_visible_to_public_key_invalid` named and no token emitted), and the token computed from that key. Only rows parented on the Assembly row are listed; the scope the runtime honours and the ground-truth oracle walks. A strong-named parent must key its friends (CS1726); a keyless friend under an unsigned parent is legal and reports `name` alone. Listing capped at 128 with `internals_visible_to_listed_capped` and the exact count in `internals_visible_to_count`; **no rule reads this list**, so the cap bounds metadata size and not detection. The largest count measured across 1,248 assemblies is 55 (`System.Private.Windows.Core.dll`).
  - Bounds (ground rule 30): stream count ≤ 16, version area ≤ 1 KiB, string reads ≤ 4 KiB (a longer entry is `strings_entry_truncated_by_cap` when a NUL exists beyond the window, `strings_entry_unterminated` when one does not), blob reads ≤ 64 KiB, declared rows must fit the stream (`tables_exceed_stream` drops the tables from the first overrun on, and their counts stay absent rather than being reported as facts), unknown tables (`0x30+`, portable-PDB space) stop the layout instead of guessing row widths. Every refusal is a named degradation in the block; a table blint could not read never reads as "this assembly has no X".
  - `table_stream_heapsizes_unhandled:<byte>`: the table stream's HeapSizes byte carries a bit beyond the three heap-index widths. Those bits mark delta-only and extra-data metadata and move where the rows begin; no assembly measured sets one, so blint names the shape rather than laying rows out on an assumption.
  - Layout cross-check: a correct row layout accounts for the whole table stream bar an alignment tail (measured at 0, 2 or 4 bytes over 375 real assemblies). A larger shortfall means the computed column widths are not the writer's, so every row read under them is some other table's bytes; `tables_layout_short:<bytes>` is named and every row-derived fact (`assembly`, `assembly_refs`, `module_refs`, `pinvoke`, `entry_point`, `target_framework`, the strong-name block's key/attribute facts) is withheld rather than reported. `counts` survives, because the row-count array is header data independent of the widths. The CLI-header half of `strong_name` (`signature_present`, `signature_size`, `signature_all_zero`, `strongnamesigned_flag`) survives too; those are header facts, not row-derived.

- **Resources (`resources`):** Metadata extracted from the `.rsrc` section.
  - `version_metadata`: Contains key-value pairs like `ProductName`, `CompanyName`, and `FileVersion`. Useful for identifying the software and its origin.
  - `manifest`: The embedded XML application manifest, which controls privileges, dependencies, and UI settings.
- **Debug directory (`debug`):** one block per image, decoded in `blint/lib/pe_debug.py`. Added with the W1.1 packet (plan 01/A.4-A.5); an image with no debug directory reports nothing, and the security-properties gaps carry the absence.
  - `entries`: one row per `IMAGE_DEBUG_DIRECTORY` entry; `type` (named from blint's winnt.h table in `pe_constants`, `UNKNOWN(<value>)` for untabled values), `type_value`, `timestamp`, `size`, plus the raw addresses. More than 64 entries are counted under `entries_truncated` rather than decoded.
  - `codeview`: the PDB lookup key; `signature` (`RSDS` or the legacy `NB10`), `guid` (canonical dumpbin form for RSDS), `age`, `pdb_path` and `pdb_filename` (split on both `\` and `/`). This block is the single source feeding `security_properties.debug_info` / `debug_info_pdb_path`.
  - `repro`: `{"present": true, "hash": "<hex>"}` (the length-prefixed image hash, 32 bytes on current `/Brepro` builds) when the image carries an `IMAGE_DEBUG_TYPE_REPRO` entry, `{"present": false}` when a directory exists without one. This is the authoritative reproducibility answer; `is_reproducible_build` (LIEF, timestamp-based) stays alongside as the legacy heuristic; when they disagree, `repro` wins.
  - `vc_feature`: the `IMAGE_DEBUG_TYPE_VC_FEATURE` counters (`c_cpp`, `gs`, `guards`, `sdl`, `pre_vcpp`).
  - `pogo`: the PGO section list (`sections`, capped at 256 with `sections_truncated`/`sections_total`) and the `signature` (`PGO`/`PGU`).
  - `ex_dllcharacteristics`: the `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` payload decoded through blint's `EX_DLL_CHARACTERISTICS` bit table (`CET_COMPAT`, ...).
- **Rich header (`rich_header`):** decoded and validated at the byte level in `pe_debug.py`; replaces the raw LIEF entry dump when the header can be read (the LIEF shape stays as the fallback). Entries are in file order.
  - `key`: the XOR key, rendered as `0x...`.
  - `checksum_valid`: the stored key is the checksum of the DOS region plus the header itself (algorithm per the RichHeaderResearch RichPE tooling, validated on real MSVC images); a `false` here is a repacking/tampering signal, never a parse error.
  - `entries`: the raw records, `{id, build_id, count}` in file order.
  - `decoded`: each record named through the generated comp.id tables in `blint/data/pe_rich_compids.yml` (provenance in the file header; regenerate with `tests/scripts/generate_pe_rich_compids.py`): `{product_id, tool, label, build_id, count}`; the label names the exact Visual Studio drop, e.g. python313.dll's `LNK VS2022 v17.14.9 build 35213`. Unknown pairs still name the tool from the 16-bit product id; wholly unknown products render `UNKNOWN(<id>)`.
  - `toolchain`: `linker_build_id` and `linker_label` from the linker record, `comp_id_builds`, and `mixed_toolchain` (objects built by more than one drop; vendored static libraries are the benign case, a rewritten header the interesting one). This also feeds the `toolchain` block's `msvc` compiler entry.
- **VERSIONINFO (`version_info`, top level):** the full VERSIONINFO decode, added with W1.3 (plan 01/A.7); the string tables are parsed from the raw resource by blint because LIEF 1.0 drops valid tables and merges adjacent language tables. This block is the input for the Windows SBOM identity work (03/D) and the tier 0-1 presence gate.
  - `present`, `languages`: sorted language keys (`040904b0`, ...).
  - `strings`: `{language: {KeyName: value}}`; every key of every language table.
  - `fixed`: the `VS_FIXEDFILEINFO` block decoded from the raw resource (LIEF 1.0 does not expose it): `file_version`/`product_version` in `MS.LS` dotted form, `file_flags` through the mask (`DEBUG`, `PRERELEASE`, `PATCHED`, `PRIVATEBUILD`, `INFOINFERRED`, `SPECIALBUILD`), `file_os`, `file_type`, `file_subtype`. Absent when the resource carries strings only.
  - `mismatches`: which of `FileVersion`/`ProductVersion` disagree between the fixed block and the string table; the classic tampering tell. The comparison is semantic (first two numeric components), so a fixed `3.13.7150.1013` beside a marketing string `3.13.7` is agreement, not a finding.
- **Resources depth (`resources` extensions):** the legacy `has_*` booleans, the raw `manifest` XML and the flattened `version_metadata` are unchanged; W1.3 adds:
  - `manifest_parsed`: the manifest decoded; `requestedExecutionLevel`, `uiAccess`, `dpiAware`/`dpiAwareness`, `longPathAware`, `activeCodePage`, `supportedOS` GUIDs mapped to Windows names, and `assembly_identities` (side-by-side dependencies). A present-but-unparseable manifest records `parse_status: failed` rather than reading as "no elevation requested".
  - `tree_summary`: resource type → `{count, bytes, entropy}`. Type names come from blint's RT_* table; entropy samples two 64 KiB windows (start and end) per resource so a multi-MB blob is summarized without being read in full.
  - `hashes`: per-resource SHA-256 (`type`, `id`, `lang`, `size`, `sha256`), truncated at 1 MiB per resource with `hash_truncated` and a recorded degradation beyond a 32 MiB total budget.
  - `icon_hash`: deterministic SHA-256 over the sorted per-icon digests; the cluster key for "same icon" identity.
  - `embedded_pe`: resources whose data starts with a structurally valid PE image (MZ, e_lfanew inside the data, `PE\0\0` there), each with its `type`, `id`, `file_offset` and `size`; a dropper indicator reported as a fact, not a finding.
  - `degradations`: every limit the tree hit (node count, depth, hash budgets, embedded-PE report cap) is recorded here, never silently skipped (ground rule 30: the resource tree is attacker-controlled input).
- **Imports and Exports (`imports`, `exports`):**
  - `imports`: A list of all functions imported from external DLLs, grouped by library. Forms the basis of the `imphash`.
  - `exports`: A list of all functions this binary provides to other executables.
  - W1.2 import depth (`blint/lib/pe_imports.py`):
    - Ordinal-only imports are resolved through the generated ordinal snapshot (`blint/data/pe_ordinals.yml`, sourced from the six DLLs whose ordinals are stable and common: `ws2_32`, `mpr`, `oleaut32`, `shlwapi`, `netapi32`, `wsock32`; the snapshot records the Windows build and the source files' sha256). A resolved entry carries `ordinal` plus `resolution: "ordinal_table"`; an ordinal outside the snapshot stays an ordinal; its `short_name` renders `#<ordinal>` and `resolution: "unresolved"`. The two outcomes are never conflated.
    - API set contracts (`api-ms-win-*`, `ext-ms-*`) resolve through the generated snapshot of `apisetschema.dll` (`blint/data/pe_apisets.yml`, which records the Windows build it came from; contract versions the schema dropped are restored from the `System32\downlevel` stub DLLs' forwarder exports). A resolved entry's dependency identity is the host DLL, with the original contract name kept in `apiset` (per entry) and `apisets` (per dependency-list entry); a contract missing from the snapshot keeps its own name. Regenerators live in `tests/scripts/`.
    - `delay_imports[]`: the delay-load import table in the same shape as `imports` (never merged with it, the distinction is the signal) plus `delay_import_hash`, the same normalization as `import_hash` over the delay table only.
    - `import_resolution`: exact counts for the image (`ordinals_resolved`, `ordinals_unresolved`, `apisets_resolved`, `apisets_unresolved`) with capped (`ordinals_unresolved_capped`, `apisets_unresolved_samples`) samples naming what fell back.
    - `dynamic_entries` gains a `tag` vocabulary beside `NEEDED`: `DELAYLOAD` for a DLL reached only through the delay-load table and `FORWARDER` for an export-forwarder target (see below), so the SBOM sees the dependency without conflating the tables. An apiset-resolved NEEDED entry carries `apisets: [...]` listing the contract names it stands in for.
  - Export forwarders: an export whose target lives in another DLL records `forwarded_to` in dumpbin's form (`"NTDLL.RtlAllocHeap"`) beside the existing `fwd_library`/`fwd_function`, and the target DLL joins `dynamic_entries` (tag `FORWARDER`) and the `import_dependencies` graph (library type `forwarder_target`); the loader maps it even though no import-table entry names it.
- **Layout forensics (`layout`):** the section-table and header facts of B.5, each a named field, computed from the section table, optional header and file size. Fields that would be vacuous are omitted, not defaulted (a zero entry point computes no placement fields; a single-section image omits `entry_point_in_last_section`, which is vacuous there):
  - `entry_point_section`, `entry_point_outside_text` (computed only when a `.text` exists to be outside of), `entry_point_in_last_section`, `entry_point_outside_any_section`.
  - `sizeof_image_expected` and `sizeof_image_mismatch`: what the section table adds up to versus what the optional header claims.
  - `zero_raw_size_sections`, `large_virtual_zero_raw_sections` (no file bytes, a page or more of mapped space: the unpacker-stub shape; the ordinary `.bss` appears here too, it is a fact list, not a verdict), `raw_exceeds_virtual_sections`.
  - `non_standard_sections` and `section_naming_toolchain`: names outside the named toolchain's section set (MSVC's documented `.00cfg`, `.hexpthk`, `.a64xrm`/`fothk` ARM64X/EC sections count as standard; `/nnn` COFF string-table long names are the spec's encoding, not custom names). The toolchain comes from the rich header (W1.1), the Go and .NET markers, else `unknown` (key omitted; the generic prefix set applies).
  - `truncated_last_section`: the last section's raw bytes run past end of file.
  - `timestamp` (header `TimeDateStamp`), `timestamp_epoch_zero` (the `/Brepro` shape), `timestamp_in_future`. A future stamp on a `/Brepro` build is expected: correlate with `debug.repro.present`.
- **Pre-main execution (`pre_main_execution`):** the one summary of what runs before `main` (B.1); the legacy top-level `tls_callbacks` address list keeps its shape.
  - `tls_callbacks`: one row per callback; `address`, and `function`/`resolved: true` when the address matched a discovered function.
  - `tls_directory_writable` and `tls_callback_array_writable` (with `tls_callback_array_section`): the writability of the TLS directory struct and of the callback array the loader walks; a writable array is the runtime-patchable shape. Both are stated either way; the array pair is omitted only when no section covers the array.
  - `ctor_functions` (static initializers) or, when LIEF's PE initializers are exactly the TLS callbacks (it derives them from the callback array), `initializers_are_tls_callbacks: true`: one fact, not a duplicate list.
  - `callback_count`, `initializer_count`: exact counts, never the size of the capped listing; `tls_callbacks_truncated` and `initializers_truncated` say when the listings stop short of them.
  - `anti_debug_reachable_functions`: only when disassembly ran and a resolved callback's call targets reach one of a fixed set of debugger-awareness imports (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtSetInformationThread`, `NtQueryInformationProcess`).
- **Thread Local Storage (TLS) Callbacks:**
  - `tls_callbacks`: List of the callbacks associated with the current TLS. These functions are called before any other functions.
  - `tls_address_index`: The location to receive the TLS index assigned by the loader. This location should be located in a writable section like .data.
  - `tls_sizeof_zero_fill`: Size in bytes of the zeros to be padded after the data specified by data_template.
  - `tls_data_template_len`: Length of the initial content used to initialize TLS data.
  - `tls_characteristics`: The four bits [23:20] describe alignment info. Possible values are those defined as LIEF.IMAGE*SCN_ALIGN*\*, which are also used to describe alignment of section in object files. The other 28 bits are reserved for future use.
  - `tls_section_name`: Section associated with the TLS object (or absent if not linked)
  - `tls_directory_type`: Name of the DataDirectory associated with the TLS object (or absent if not linked)
- **Exceptions (exceptions):** For x86-64 and ARM64 PE binaries, this section provides detailed stack unwinding information extracted from the IMAGE_DIRECTORY_ENTRY_EXCEPTION.
  - Attributes:
    - `rva_start` and `rva_end`: The memory boundaries of the function code.
    - `unwind_info`: metadata including sizeof_prologue, frame_reg (frame pointer register), and flags.
    - `opcodes`: The specific machine instructions (e.g., PUSH_NONVOL, ALLOC_SMALL) used to set up the stack frame.
    - `handler_rva`: The address of the language-specific exception handler (e.g., \_\_C_specific_handler).
    - An x64 entry whose unwind information cannot be read carries its address range only; see `pe_unreadable_tables`.
  - Use Cases:
    - _Function Discovery in Stripped Binaries_: Even if the symbol table is removed, the Exception Directory must remain valid for the OS to handle crashes. This makes rva_start and rva_end the most reliable way to discover function boundaries in stripped malware or commercial software.
    - _Stack Frame Reconstruction_: By analyzing the opcodes and prologue_size, analysts can reconstruct exactly how the stack is manipulated. This is vital for understanding where local variables are stored and identifying potential buffer overflow conditions.
    - _Anti-Analysis Detection_: Malware sometimes employs custom exception handlers (handler_rva) to obscure control flow or detect debuggers. Identifying non-standard handlers is a key indicator of obfuscation.

- **Embedded cryptography (`crypto_material`):** Recovered from the raw bytes of `.rdata`, `.data`, `.text` and `.rodata`, so it is available without `--disassemble`. Complements the behavioural `CRYPTO_BEHAVIOR` function review, which can say a routine looks like a cipher but not which one.
  - `algorithms`: Sorted list of algorithm names identified from specification-fixed constants.
  - `constants`: One entry per matched constant, with `algorithm`, `constant` (what the bytes are), `section`, `offset` and `confidence`. A 16-byte round-constant table is `high` confidence; a 4-byte polynomial that could occur as an unrelated immediate is `medium`.
  - `permutation_tables`: 256-byte tables holding every byte value exactly once; a substitution box, including a custom or modified one that matches no published constant.
  - `opaque_regions`: Contiguous high-entropy regions that match no known table, with `size`, `entropy`, `section_size` and `section_fraction`. The fraction is what separates an embedded encrypted payload from the certificates and compressed assets that fill a large program's `.rdata`.
  - Note that absence of a constant is not absence of the algorithm: an AES built against AES-NI carries no tables, and mbedTLS with runtime table generation leaves only zero-filled BSS.

- **Stack-built strings (`stack_strings`, requires `--disassemble`):** String literals the binary assembles on its stack from arithmetic rather than storing in a data section. These appear in no other string channel, so without this they are invisible to string scanning, to YARA rules written against literals, and to a reviewer reading the file.
  - Each entry carries `value`, `encoding` (`utf-16le` or `ascii`), the `function` and `address` it was built in, and the `frame` slot.
  - Recovery is a fixed-point dataflow over the function's CFG: a register or frame byte survives a control-flow merge only when every incoming path agrees on its value, and blocks unreachable from the entry contribute nothing. In x86-64 and AArch64 ELF files, C++ catch and cleanup code counts as reachable from the calls that can throw into it (see `exception_tables`), so such an entry shows what the program builds when an exception is thrown. A value assembled on one branch of a conditional is therefore not reported; treat entries as paths that certainly execute, and confirm the reconstruction before acting on it.
  - `stack_strings_coverage` records how the pass covered the binary: `functions_total`, `functions_dataflow` (CFG fixed point), `functions_fallback` (no usable CFG; straight-line pass), and `functions_iteration_cap_hit` (the loop iteration cap was reached; those functions contribute no entries, because a half-converged state is residue rather than evidence).

- **Decoded strings (`decoded_strings`, requires `--disassemble`):** Strings that a function decodes from constant bytes in the binary with a constant key, through a loop or the unrolled and vectorised code a compiler makes of one. The encoded bytes are in the image, but the text is not, so a string scan does not find it. x86-64, i386 and AArch64 are read.
  - Each entry carries `value`, `encoding` (`ascii` or `utf-16le`), `source` (the address of the encoded bytes), `length` (the number of encoded bytes), `operation` (for example `xor`, `add`, `not` or `rotate`), `at` (the loop, or the instruction when there is no loop), `function` and `address`. `key` is present, in hex, for a single xor, add or subtract with a short repeating key. `source_writable` is present and true when the source lies in writable data, which the program may change before it is read.
  - Recovery is a bounded evaluation of the decoded instructions and never executes the binary. A decoder that receives its source, length or key as an argument is not followed to its call sites, and a large binary can use up the evaluation budget, so a missing entry does not show that a function decodes nothing.

- **Control-flow evidence (`control_flow_evidence`, requires `--disassemble`):** One entry per function whose control flow shows signs of having been obscured, or that dispatches like an interpreter, sorted by address and capped at 256. When the list is full, functions that only dispatch like an interpreter are left out first. Each has `function`, `address` and `reasons` (`control_flow_flattening`, `opaque_predicates`, `interpreter_dispatch`), with `state_count` and `handler_count`, `opaque_predicate_count` or `dispatch_count` for the reasons that apply. The full evidence is on the function record (see `docs/DISASSEMBLE.md`).

- **Call-site constant arguments (`call_site_arguments`, requires `--disassemble`):** The integer constants an image passes at calls the disassembler resolved to a named callee: the ABI's integer argument registers, and on i386, ARM32, MIPS, RISC-V and PowerPC 64 also the stack slots the caller provably wrote since the previous call, at the offsets the convention states (on 32-bit PE the Windows API table says what an import pops and how many argument bytes it takes; the rules that bound which slots count, and what a position means for 64-bit values and floats, are in the calling-conventions section of docs/DISASSEMBLE.md). A capability review can only say an image is _linked_ to an API; this block says _what_ it passes to it, which control code reaches `DeviceIoControl`, which algorithm constant reaches `CCCrypt`, which path string reaches `CreateFile` when the constant points into a string section.
  - One entry per distinct `(callee, argument, value)` triple, sorted, each with `argument` (0-based position in the callee's integer argument list), `site_count` (how many call sites were collapsed), up to three citing `functions`, and an `example` citation (`function`, `line`, `instruction`) so every value can be checked against the disassembly. When a constant points at a mapped section and decodes as text, the string rides along as `string`. A plain integer is offered for decoding only from 0x10000 up (below that it is a flag, size or count); a pointer folded from a pc-relative form is offered wherever it lands, since shared objects map read-only data from address zero. In ELF images only allocated, non-executable `PROGBITS` sections are read, never symbol or string tables, notes or code. Both encodings a pointed-at literal uses are read: ASCII and UTF-16LE little-endian (the wide form the `W` Windows APIs take), under the stack-string decoder's character filter and a four-character minimum that counts decoded characters, not bytes.
  - A constant is reported only where every CFG path reaching the call agrees on it; unresolved call sites contribute a coverage counter, never an entry: an integer with no resolved destination stays out of the block. Callee names come from the disassembler's resolved call targets; for ELF shared libraries the PLT stubs are decoded into those names (arm64 `adrp x16`/`ldr x17`, x86-64 `jmp [rip+disp32]` and arm32 `add ip, pc, #A; add ip, ip, #B; ldr pc, [ip, #C]!` stub forms, resolved through the JUMP_SLOT relocations), and each recorded target carries the emitting instruction's `site_index`; nyxstone prints ARM branch targets pc-relative, so two sites can share an operand text while reaching different callees, and resolution is by site with operand text as the fallback (an operand resolving to more than one callee still refuses rather than guessing). x86 tail `jmp imm` operands read end-relative, like `call`'s. When the resolved target is a local _pure thunk_ (at most four register-move or constant-load instructions, then one unconditional tail branch to a named callee: the machine outliner's `OUTLINED_FUNCTION_*` and hand-written forwarders), the entry names the thunk's final callee and carries the thunk in `callee_via_thunk`. Its arguments are read after the thunk's instructions are stepped over the caller's state, so a constant the thunk loads replaces the caller's.
  - The block is bounded: `BLINT_MAX_CALLSITE_ARGUMENTS` (default 4096, `0` disables the block) caps entries per binary, one function contributes at most 256 distinct entries, and every tripped bound is named in `call_site_arguments_coverage` (`entries_truncated`, `functions_entries_capped`, `functions_entries_capped_names`).
  - `call_site_arguments_coverage` also records the per-function analysis method counts (`functions_total`, `functions_dataflow`, `functions_no_cfg`, `functions_cfg_mismatch`, `functions_cap_hit`, `functions_no_abi` (the ABI table has no convention for this binary; the per-function method string is `abi_not_modelled`), `functions_model_not_available` (the table has the convention but no instruction model), `functions_skipped`) and `records_unresolved_callee`, so what the block cannot say is a number, not a silence.
  - 32-bit x86 code can take the address of a string with `lea reg, [address]`, which clang writes at `-O0`. The number counts as an address in a COFF object when a relocation fills it in, in a PE when it lies in a section, and in an ELF file when it lies in a loaded segment. An ELF file that can be loaded anywhere also needs an `R_386_RELATIVE` relocation at the operand, because its addresses start at zero, where any small number is mapped. Other relocation types add the address of a symbol, so the stored number is not an address.
  - Position-independent code materialises string addresses in two instructions (ARM64 `adrp` + `add`, x86-64 rip-relative `lea`). When the disassembly can locate each instruction, those pairs are folded into the absolute address they compute and reported as the constant, so a `string` in this block is the text actually living at the address a call received. Each disassembled function therefore also carries `instruction_lengths` (per-line instruction sizes aligned with `assembly`; reconstruct a line's address by prefix-summing lengths from its CFG block's start VA; except on 32-bit ARM functions that carry `data_spans`, where each span's size must be added once the running offset passes its address). Materialisation failures are named, never silent: `functions_no_line_addresses` (blocks without usable VAs or without exported lengths), `functions_extent_mismatch` (a block's extent contradicts the strides its lines claim), `functions_unmodelled_pc_relative` (an `adr` the model deliberately does not fold), `arguments_materialised` / `pointer_values_page_only` (how many argument values were folded pointers, and how many of those are bare uncompleted pages), and `strings_resolved` (entries whose constant resolved to text). The same reasons appear in `analysis_coverage.degradations` as `callsite_*`, together with `callsite_abi_not_modelled` (the ABI table has no convention for this binary, so the block is empty whatever the code does; the calling-conventions section of docs/DISASSEMBLE.md lists the modelled conventions) and `callsite_entries_truncated` (the block hit its entry bound, so an absent constant proves nothing).
  - Three per-function fields exist only on 32-bit ARM (armeabi-v7a) disassembly and are absent everywhere else: `instruction_mode` (`"thumb"` or `"arm"`, the instruction set state the bytes were decoded in; from `$a`/`$t` mapping symbols, the symbol's Thumb bit, call or data-pointer interworking evidence, or the scored both-state decode arbiter; see `docs/DISASSEMBLE.md`), `instruction_mode_source` (what decided it: `mapping_symbol`, `symbol_parity`, `call`, `data_pointer` or `arbiter`) and, when `$d` data islands were skipped inside the function's extent, `data_spans` (a list of `{address, size}` ranges that sit between the instruction lines).

- **Privileged-host plugin surface (`host_plugin`, PE only):** Present only when the binary's export set (plus, for the two COM contracts, an in-binary registration reference) satisfies a documented Windows extension-point contract; absent otherwise, and absence reads as "no plugin contract evidenced", never as "verified not a plugin". A binary whose export directory is declared but unreadable carries `exports_read_status: "failed"` beside the empty `exports` list and an `export_table_unreadable` degradation in `analysis_coverage`, so a detection gap is never mistaken for a clean result.
  - `contracts`: one entry per satisfied contract, in table order, each with `id`, `title`, `host_process` (the process the contract loads the DLL into; `lsass.exe`, `spoolsv.exe`, the W32Time `svchost.exe`, `winlogon.exe` and WNet callers, `LogonUI.exe`, `audiodg.exe`, or the set of calling processes for the Winsock/AppCert contracts), `host_privilege` (`system`, `local_service`, `protected` or `inherited`), and `matched_exports` (the exact names that satisfied the contract).
  - `protected_process: true` appears on contracts whose host runs protected (LSA under PPL, `audiodg.exe` for protected content); `credential_exposure` names what a contract sees in the clear (`lsa_password_filter`: account passwords on every change; `network_provider`: logon credentials via `NPLogonNotify` under winlogon); `registration_hint` names the registry key the host registers the DLL under.
  - The export-keyed contracts are exact-name matches against the table in `blint/data/pe_host_plugin_contracts.yml`, which is pinned against Microsoft's documentation with each contract's full-System32 hit count recorded in its header. The two COM contracts (`credential_provider`, `audio_processing_object`) additionally require an in-binary reference to their registration path (`Authentication\Credential Providers`, `AudioEngine\AudioProcessingObjects`), scanned from section bytes in ASCII and UTF-16LE: not from the `strings` list, whose gates and fallback cap must not bound detection. Their entries carry `evidence.registration_strings` (the readable spans around each reference, listed up to 4; a listing bound no rule reads past the first entry of). Recall on these two is partial by construction: only the registry knows which CLSID is registered, so the finding text qualifies with "when registered".
  - For ARM64X images whose primary and nested export listings disagree on the contract set, `host_plugin_slice_variance` names the differing contracts; when the primary listing is unreadable but the nested one read cleanly, `host_plugin_scope: "nested_binary"` says which listing speaks. Both are mirrored in `analysis_coverage`.
  - `performance_library` is the one contract matched by shape rather than by name: performance counter libraries record their entry point names in the registry (`Services\<name>\Performance` `Open`/`Collect`/`Close`), so the contract is an exported Open/Collect/Close triple sharing one stem (`OpenDiskObject`/`CollectDiskObjectData`/`CloseDiskObject`, `PerfMon_Open`/`PerfMon_Collect`/`PerfMon_Close`); the PDH consumer API (`Pdh`-prefixed triples) is excluded. WMI loads these into `WmiPrvSE.exe` as SYSTEM, which is the code-execution step of the Plug&Pwn research.
  - Ordinal-only exports cannot satisfy any contract here, which is sound rather than a gap: every host in the table resolves its entry points by name.

- **Driver identity (`driver`, PE only):** Present for every Windows image whose subsystem is NATIVE or WINDOWS_BOOT_APPLICATION, that imports `ntoskrnl.exe`, or that imports the UMDF framework (the one addition to the plan's gate sentence: a UMDF driver is a user-mode DLL and would otherwise never reach the block, yet `umdf` is a kind the model names). Identity, not verdicts; the `driver_ioctls` block (below) stays the IOCTL surface of record.
  - `input_length_constraints` (W5.3, requires `--disassemble`): per handler function, the `InputBufferLength` constants the code compares against (the IRP stack-location load at `+0xB8`/`+0x60` followed by an access of the length field at `+0x0C`), and `input_length_checked` rides each recovered `driver_ioctls` entry whose handler function contains such a comparison. The verdict is function-level and says so; it is a correlation with the function the code was recovered from, not a proof the check guards that branch; a handler blint's function discovery split into fragments may hide its check.
  - `device_acl` (W5.3): the device-object security descriptor, from SDDL strings scanned in `.rdata`/`.data` in both ASCII and UTF-16LE; the `DefaultSDDLString` an `IoCreateDeviceSecure` call installs. `world_accessible: true` names grants to Everyone/Anonymous/Users/Authenticated Users (`WD`/`AN`/`BU`/`AU`); the canonical restricted shape `D:P(A;;GA;;;SY)(A;;GA;;;BA)` is listed but never flagged. Absent when no descriptor exists; the no-descriptor shape is carried by the W5.1 device-creation facts, not by an empty block here. Measured: 53 of 330 benign VM drivers install a descriptor, 18 grant something to a world SID (typically read-only), so the ACL fact is evidence for the reviewer and for the review rules, not a finding by itself.
  - `vulnerable_driver` (W5.3, every PE): exact-digest (SHA-256/MD5) matching against the shipped snapshot of the [loldrivers.io](https://www.loldrivers.io/) dataset and the [Microsoft recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/microsoft-recommended-driver-block-rules) (`blint/data/pe_vulnerable_drivers.json`, with both sources' URLs, fetch dates and the blocklist policy version; refreshing it is a data PR; **no network call at scan time, ever**). `lookup_status` is one of `matched` / `no_match` (hashes checked, none listed; the only state from which "not in the snapshot" may be read) / `no_hash` / `snapshot_unavailable`. Filename or signer matches never fire: driver filenames collide across vendors, and this accusation is specific enough that a name match would be a false positive by construction.
  - `kind` is determined from the signal table `blint/data/pe_driver_kinds.yml` (`wdm`/`kmdf`/`umdf`/`wdf_static`/`minifilter`/`ndis`/`storport`/`wfp`) and **never defaulted**: an image for which no signal matches carries `kind: "unknown"` as a value. Every matched signal is listed in `kind_evidence` (kind + the establishing import) even when precedence picked another kind, so a KMDF minifilter shows both. When a driver matches several, the reported kind follows the table's precedence; the specific I/O model (filter, storage, network) says more about what the IOCTL surface means than the framework wrapping it.
  - `wdf` (when a WDF binding is imported): `library` (`WdfLdr.sys` for the dynamic binding, the statically linked runtime DLL otherwise) and `static`. `wdf.version` is deliberately `None` with `version_note: "not_decoded_statically"`; the version lives in the WDF_BIND_INFO struct behind a pointer argument, and decoding it would mean guessing a non-public layout, i.e. fabricating metadata.
  - `device_names`, `symbolic_links`, `client_device_paths`, `registry_paths`: the kernel objects the image names, scanned from section bytes in ASCII and UTF-16LE (so the `strings` list's gates never bound identity evidence; `object_paths_source: "section_scan"` says so). The empty case is stated (`device_names: []`), not left ambiguous with "not scanned". `object_paths_truncated` names any per-bucket matches past the listing bound of 16; a listing bound only, no rule reads past the first entries.
  - `wdm_callbacks` (requires `--disassemble`): the WDM callbacks the driver's _code_ registers (`DriverUnload`, `DriverStartIo`, `AddDevice`) recovered from stores at the DRIVER_OBJECT field offsets (both layout widths, gated by the image's machine type, in Intel and AArch64 syntax), plus `fast_io_dispatch`. Two refusal shapes keep it honest: a NULL store (`str xzr` / a zeroed register) is the driver stating "no callback", not a registration, and a store counts only in a function that also stores a MajorFunction slot; the shared context proving the base register holds a DRIVER_OBJECT (a KMDF driver's runtime context structs collide with these offsets; cdrom.sys stores non-NULL pointers at +0x60/+0x68 into exactly such a struct). `callback_evidence` names the registering functions. Absent when no disassembly ran; absence of a run is not absence of callbacks.
  - `dispatch_routines` (requires `--disassemble`): the IRP_MJ_* handler summary, mirrored from `driver_ioctls.dispatch_handlers` with `dispatch_routines_source` naming the block of record.
  - `signing`: the W2.4 `signing_class` (and its anchor) carried in from `code_signature` with `source: "code_signature"`; summarised, never re-derived, so the two blocks cannot drift.
  - `hvci_compatibility` (W5.2): Microsoft's documented HVCI (memory integrity) ruleset as individually evidenced conditions, `machine_64_bit`, `no_writable_executable_sections`, `section_alignment_page_sized` (≥ 0x1000), `relocations_present`, each with a `verdict` of `pass`/`fail`/`undetermined` and its evidence (`compatible` is `true` only when every condition passes; a condition whose header source is unreadable is `undetermined`, never failed). `CHECK_HVCI_COMPATIBLE` fires naming each failed condition. Measured: all 330 VM `System32\drivers` pass every condition.
  - `kernel_hardening` (W5.2): `kernel_cfg` (GuardFlags `CFW_INSTRUMENTED`, the kernel-mode CFG bit), `cfg_instrumented`, `retpoline`, `xfg`, `rfg` (all from `load_configuration.guard_flags` via blint's winnt.h table), `force_integrity` (from `security_properties`), `enclave_config`; each key omitted when its source is absent, never `False` by omission. `boot_start` is determined only from the `WINDOWS_BOOT_APPLICATION` subsystem (`boot_start_basis` names the basis; for every other driver StartType is registry state blint does not read, so the fact is `null`). The plan's "import optimization" has no GuardFlags bit of its own in the SDK table; retpoline presence is the flag that carries it.
  - `dangerous_imports` (W5.2, requires `--disassemble` for the `msr_port_io` family): the BYOVD primitive families; `physical_memory` (MmMapIoSpace, ZwMapViewOfSection, …), `process_tampering` (KeStackAttachProcess, ZwOpenProcess, …), `pci_config` (Hal{Get,Set}BusDataByOffset, …), `callback_registration` (ObRegisterCallbacks, PsSet*NotifyRoutine, …), `msr_port_io` (rdmsr/wrmsr/… instructions found in disassembly); each with its matched imports (listed up to 8, a listing bound; `import_count` states the rest), and a `capability_score` summing family weights. **This block is context, not a finding**: measured over the 330-driver benign sub-tier, MmMapLockedPagesSpecifyCache is imported by 138 benign drivers (42%), MmMapIoSpace by 3, and 72 drivers carry ≥ 2 families, so no rule fires on family counts alone at any severity (ground rule 34). The findings that need this capability live in the review rules that also require missing access checks (`DRIVER_INSECURE_DEVICE_OBJECT` and siblings).

- **Kernel-adjacent user-mode surface (W5.4, PE only):** `com_registration` (CLSIDs/AppIDs the image references, from `CLSID\{...}`/`AppID\{...}` registry-path strings scanned in section bytes, both encodings; `clsid_count`/`appid_count` exact with `listing_truncated` naming the listing bound), `persistence_surfaces` (references to Run keys, IFEO, AppInit/AppCert, WMI event consumers, scheduled-task XML, and the Services control set; exact counts, bounded evidence snippets, "a reference is not a write" stated in band), `amsi_references` (AmsiScanBuffer references), and `rpc_interfaces` (requires `--disassemble`: interface UUIDs read from the `RPC_SERVER_INTERFACE` structures an `RpcServerRegisterIf*` call site receives, GUID at +0x04 per rpcdce.h, plausibility-gated; call-site anchored only, with the recall limit stated, ARM64 images resolve few import callees, so MIDL servers there are mostly invisible). The review rules that judge these surfaces (`review_usermode_win.yml`; direct syscalls closing issue #2, the injection chain, ETW/AMSI tampering, persistence references) carry their [ATT&CK](https://attack.mitre.org/) (issue #1) and [D3FEND](https://d3fend.mitre.org/) (issue #126) tags as `attack`/`d3fend` fields, mirrored into the capability catalog; D3FEND mappings are stated only where unambiguous.

- **Privilege markers (`privilege_markers`, PE only):** strings the SYSTEM-foothold reviews (`blint/lib/privilege_reviews.py`) weigh, scanned from section bytes in ASCII and UTF-16LE like `persistence_surfaces`: `interactive_desktop` (`WinSta0\Default`), `local_system_sid` (`S-1-5-18`), `user_writable_config` (an `.ini` path inside `ProgramData`, `\Users\Public`, `%PUBLIC%` or `%ALLUSERSPROFILE%`, within one string), `ini_file_name` (any `*.ini` name) and `device_id_template` (`USB\VID_`, `HID\VID_`, `BTHENUM\`). `markers` holds exact counts per name and `evidence` up to four snippets each. Present only when something matched; a marker is a reference, not behaviour.

- **Driver package context (`driver_package`, PE only):** added by the runner, not by `parse()`, when an INF in the binary's directory or its parent names the binary as a LocalSystem service binary, a co-installer, AddSoftware installer software or a copied file. `packages` lists each such INF with `inf` (relative to the binary, or to the container root for CAB members), `provider`, `class`, `external_bus`, `external_ids`, `roles` (`system_service`, `co_installer`, `installer_software`, each naming the declaring entry) and `copied_to` (DIRID, subdirectory and, when standard users can write there, `writable`). Microsoft framework co-installers and kernel drivers carry no role. See the INF section below.

- **Windows posture summary (`windows_posture`, W5.5, PE only):** the at-a-glance answer to "what am I looking at", built last so every block it summarises already exists. `signing_class` (the W2.4 class, only when determined), `hardening` split into `present` / `absent` / `unknown` (computed-and-off vs source-unreadable, from `security_properties` and `security_properties_gaps`; **absent and unknown are different values** and are never merged; `security_properties_scope`/`slice_variance` pass through when an ARM64X image's slices disagree), `driver_kind` (from the `driver` block), `container_origin` (the W4 package kind), `managed_shape` (the W3.3 shape kind; an IL assembly without shape evidence reads `il_assembly`, and a file with no evidence is not stamped "native"). `sources` names the block of record behind each fact: the posture reads, it never recomputes (rule 21), so it cannot drift from the blocks it summarises.

- **Windows-aware `blint diff` (W5.5):** the diff gains a `windows` layer for update triage; `signer_changed` (signer CN/serial of the class-deciding signature), `signing_class_changed`, `driver_kind_changed`, `ioctl_surface_changed` (recovered control codes gained/lost, counts exact, names capped), `pinvoke_changed` (the managed/native boundary moved), `manifest_execution_level_changed` (an update quietly asking for more privilege), and `vulnerable_driver_status_changed` (the blocklist caught up with (or dropped) this exact binary). Lost hardening flags are deliberately **not** restated here: the hardening layer owns and classifies those (rule 21).

In the case of ARM64X, a single PE file encapsulates ARM64 and ARM64EC architectures. For `ARM64EC` nested PE binaries, an additional attribute `nested_binary` would contain the information such as `exports`, `exceptions`, `functions`, `ctor_functions`, and `dotnet_dependencies`.

### For COFF Object Files

A COFF object (`.obj`, `.o`, or a member of a static `.lib`) is compiler output that no linker has processed. It has sections, relocations and a symbol table, but no optional header, import table or addresses. blint reads the ordinary format and the `/bigobj` format.

- **Identity:** `binary_type` is `COFF`, `exe_type` is `coffobject`, and `machine_type` and `machine_type_value` are spelled as for a PE. `is_bigobj`, `num_sections`, `num_symbols` (auxiliary records included) and `time_date_stamps` come from the file header. `llvm_target_tuple` names a Windows target. MinGW objects have the same header, so they get the same `-msvc` triple.
- **`sections`:** `name` (long names resolved from the string table), `raw_size`, `virtual_size`, `entropy`, `characteristics`, `alignment` in bytes when the header states one, and `relocation_count`. There is no `virtual_address`.
- **`symtab_symbols`:** `name`, `raw_name` when demangling changed it, `value`, `size`, `id` (the section name, or `UNDEFINED`, `ABSOLUTE` or `DEBUG`), `base_type`, `complex_type`, `storage_class` and `is_imported`.
- **`functions`:** the functions the object defines, each with `section`, `section_index` (one-based, because many COMDAT sections share a name) and `section_offset` in place of an `address`. A symbol counts when the compiler typed it as a function, or when it is an external in a code section, because assemblers leave the type out.
- **`imports`:** the undefined externals. `name` has the `__imp_` prefix removed, and on 32-bit x86 the calling convention decoration as well; `short_name` is the function alone, demangled; `raw_name` is the symbol as written; `weak` marks a weak external without a definition in the object. A weak symbol whose default is defined here is a function of the object and no import. An object names no library for an ordinary external. A name written as `MODULE$Function` does state one, so `__imp_SECUR32$LsaConnectUntrusted` becomes `SECUR32.dll::LsaConnectUntrusted` with `module` and `dynamic_function_resolution: true`. A module that already has an extension (`ntdll.dll$NtClose`) keeps it.
- **`import_dependencies`:** the stated modules, and every other undefined external under `unattributed`, with `unattributed_symbol_count`.
- **`security_properties`** is empty and `security_properties_scope` is `relocatable_object`. NX, ASLR, signing and the rest are decided when the object is linked and loaded, so no hardening check runs on an object and none is reported as passed. `binary_composition.linking_type` is `relocatable`.
- **`coff_table_status`** (optional): the `sections`, `symbols` or `relocations` tables that were read only in part (`partial`), not at all (`unreadable`) or up to a bound (`truncated`). A name is cut at 64 KiB, and long names are left out once the listed ones add up to eight times the string table and 4 MiB, because many records can point at one long string. Each entry also appears in `analysis_coverage.degradations` as `coff_<table>_<state>`. When the tables cannot be parsed at all, the header fields are still reported.

With `--disassemble`, the functions of x86, x86-64 and ARM64 objects are decoded as [DISASSEMBLE.md](./DISASSEMBLE.md#coff-object-files) describes, and these are added:

- **`coff_layout`:** the addresses blint gave the sections in order to decode them. `synthetic_addresses` is always `true`: nothing in the file states these addresses. `image_base` and `sections` (`section_index`, `address`, `size`) describe the layout, `relocations_applied` counts the relocations written into the copy, and `relocations_skipped` counts the others by reason. These counts are present when they are not zero: `unplaced_sections` (sections too large for the layout), `short_sections` (sections whose data lies outside the file, in whole or in part), `functions_not_decoded` (functions of the symbol table without bytes to decode) and `code_sections_not_searched` (code sections without a function symbol beyond the first 8192).
  `import_slots` maps the synthetic address of each undefined symbol's slot to its name.
- **`disassembled_functions`:** each record has `section`, `section_index` and `section_offset` besides its synthetic `address`, and `synthetic_addresses: true`, which holds for every address in the record. `callgraph` has the same mark. On x86, `relocated_operands` names the operands whose numbers come from the layout; see [DISASSEMBLE.md](./DISASSEMBLE.md#coff-object-files).
- **Evidence:** nothing in an object has an address, so evidence names a place. In reviews, `stack_strings`, `decoded_strings` and `control_flow_evidence`, `address` is null beside a `section_location` with `section`, `section_index`, `section_offset` and the `synthetic_address` of the layout. Other address fields follow the same pattern: `at` with `at_section_location`, `source` with `source_section_location`, `header` with `header_section_location`, `table_address` with `table_section_location` and `dispatch_addresses` with the list `dispatch_section_locations`. Reviews show the place (`.text[1]+0x0`) for a function without a symbol. This is the shape of the [memory-safety output](./MEMORY_SAFETY.md#coff-objects).
- **`call_site_arguments`:** an argument that points into the object has a null `value` and a `section_location`, or a `symbol_location` (`symbol` and `synthetic_address`) when it points to an undefined or common symbol. Only an operand with a relocation, or a distance that the code adds to its own address, makes a pointer. A constant with the value of an address of the layout stays a `value` and gets no `string`.
  - The place is counted from the section or symbol that the relocation names. A pointer to the end of a table is `.rdata[2]+0x10` even when another section follows in the layout, and `section_offset` can be negative or larger than the section. Such a pointer has no `string`. A distance from a symbol is part of its name (`fp+0x200`), and the start of the image is the symbol `__ImageBase`.
  - A `symbol_location` with a null `symbol` and a `note` means that nothing of the object is known to be at the address.
  - An argument is left out, as unknown, when a relocation gives a number that is not an address (a distance from the image base or from the start of a section) and when arithmetic on an address does not give another address, as in the difference of two addresses. A distance from the image base becomes a pointer again when the code adds it to `__ImageBase`.
- **`analysis_coverage.degradations`:** `coff_relocations_skipped`, `coff_sections_not_laid_out`, `coff_sections_short`, `coff_functions_not_decoded` and `coff_code_sections_not_searched` when part of the object was not analyzed, and `coff_machine_not_supported` or `coff_layout_failed` when nothing was decoded.

**Beacon Object Files (`bof`, optional).** A Beacon Object File is a COFF object written for an in-memory loader, a format Cobalt Strike introduced and other frameworks and standalone loaders accept. The block is present only when undefined symbols show that the object needs such a loader. One of these is required:

- an exact name from the published loader headers: the 54 `Beacon*` functions of Cobalt Strike's `beacon.h`, or `AxAddScreenshot` and `AxDownloadMemory` from AdaptixC2;
- an `__imp_MODULE$Function` symbol, a name no import library provides;
- a `MODULE$Function` symbol without the prefix, in an object that also uses a loader function or defines the entry point `go` (`_go` on 32-bit x86).

Objective-C runtime names such as `OBJC_CLASS_$_NSObject` have the same shape and are not read as a module and a function. An entry point called `go` proves nothing on its own, and neither does `toWideChar`. Functions the object defines are never evidence, because a loader's own source defines the same names.

| Field | Meaning |
| ----- | ------- |
| `basis` | The kinds of evidence found: `loader_api`, `dynamic_function_resolution` or both. |
| `loader_api` | The loader functions the object calls. |
| `resolved_modules` | The modules named by `MODULE$Function` symbols. |
| `resolved_function_count` | The number of those symbols. |
| `entry_function` | The entry point, when the object defines it. |

The `BEACON_OBJECT_FILE` review reports the block. The import and symbol reviews written for PE images run on every COFF object as well.

### For Mach-O Binaries

Mach-O files are the standard for macOS, iOS, and other Apple operating systems.

- **Header (`header`):**
  - `cpu_type`: The target architecture (e.g., `ARM64`).
  - `file_type`: Identifies the binary as an `EXECUTABLE`, `DYLIB` (shared library), etc.
  - `magic`: The Mach-O magic as a name (observed `"MAGIC_64"` on an arm64 macOS executable). A top-level key, like the other header fields here.
  - `is_neural_model`: `true` only when the header magic is Apple's neural-model file magic (`0xbeefface`, LIEF's `MACHO_TYPES.NEURAL_MODEL`); `false` on ordinary Mach-O images (observed `false` on `/bin/ls`, `gh`, and Go toolchain binaries). Present on every Mach-O metadata; it names the file type the header declares, not an analysis verdict, so `false` is the expected value for binaries and libraries.

- **Load Commands:** Mach-O uses load commands instead of a dynamic section.
  - `libraries`: A list of required dylibs, equivalent to `NEEDED` entries in ELF. Each entry carries `name`, `timestamp`, `version` (the `current_version` the load command recorded), `compatibility_version` and `command`, the load command it came from (`LOAD_DYLIB`, `LOAD_WEAK_DYLIB`, `REEXPORT_DYLIB`, ...). LIEF also lists a dylib's own `ID_DYLIB` here; that entry is the dylib's identity, not a dependency, so the SBOM, the dependency graph, link hygiene, binary diffs, SDK attribution, dlopen recovery and banner corroboration all skip it.
  - `uuid`: A unique identifier for the binary, used by debuggers and crash report symbolication tools.
  - `rpath`: A runtime search path for libraries.
  - `code_signature`: The embedded code-signature SuperBlob, parsed into semantic detail (see below).

- **Code signature (`code_signature`):** The SuperBlob that `LC_CODE_SIGNATURE` points at, parsed by `blint/lib/codesign_macho.py`; what the binary _claims_ about itself, never a trust judgment. `trust_validation` fields say `not_performed` in band, so "signed" is never read as "trusted"; blint does not validate certificate chains, revocation, or notarization.
  - `available`: `true` when the slice carries an embedded signature blob.
  - `parse_status`: `parsed`, `parse_failed`, or `absent`. A present-but-corrupt blob is `parse_failed`; never folded into a confident "unsigned" or an empty entitlements answer; it lands in `analysis_coverage` (`security_properties_gaps` gains `code_signature_detail`, and `degradations` gains `code_signature_parse_failed`).
  - `size`, `data_size`: legacy keys (strings); the load-command size and the blob size in the file. `data_offset`: the load command's `dataoff`, which is **slice-relative**; `file_offset`: the absolute position of the SuperBlob in the file (`fat_offset + dataoff`; the two differ for every slice of a universal binary). `blob_source`: `lief_content` or `file_range`, i.e. which read path produced the bytes.
    The former `data` key (removed, an explicit additive-only exception) held the hex of the 16-byte load command itself under a name claiming signature content: it had never held signature data. Its entire information content (cmd, cmdsize, dataoff, datasize) is preserved by `size`, `data_offset`/`file_offset` and `data_size`.
  - `superblob.blobs`: the blob index; `slot_type`, `offset`, `size`, `magic` per member.
  - `superblob.code_directories[]`: every CodeDirectory (primary and alternates) with `version`, `identifier`, `team_id`, `flags` (named booleans: `adhoc`, `hard`, `kill`, `restrict`, `runtime` (hardened runtime), `library_validation`, `get_task_allow`, `linker_signed`, …), `flags_raw`, `hash_type`/`hash_size`, `page_size`, `code_slots`/`special_slots`, `code_limit`, `platform_id`, `runtime_version` (v0x20500+), `exec_seg_flags` (v0x20400+), and the **cdhash**; `cdhash` (20-byte truncated, the form `codesign -dvvv` displays and the identity the system keys on) plus `cdhash_full` and `cdhash_algorithm`.
  - `superblob.effective_cdhash` / `effective_cdhash_slot`: the cdhash this signature is known by, the one `codesign -dvvv` prints as `CDHash`. It comes from the strongest CodeDirectory, which is not `code_directories[0]` when a SHA-1 directory is kept for old systems beside a SHA-256 alternate. The per-slice `code_signature.cdhash` uses the same rule, and `cdhash_slot` names the directory it came from.
  - `superblob.entitlements`: parsed key/value pairs from the XML-plist slot; `superblob.entitlements_der`: the same from the DER slot (modern Apple binaries). A payload that fails to decode yields `{"decode_error": ...}` rather than an empty dict, so "no entitlements" and "undecodable entitlements" stay distinct.
  - `superblob.requirements`: internal-requirements inventory (`count`, `types`).
  - `superblob.cms`: the CMS (PKCS#7) signature; `content_type`, `signer_cn` (the signing certificate, identified by SignerInfo issuerAndSerialNumber, not blob position), `certificates[]` with `subject_cn`/`subject_organization`/`issuer_cn`/`serial`, and `trust_validation: "not_performed"`.
  - `superblob.provenance`: `adhoc`, `linker_signed`, `cms_signed`, or `unknown`; a claim read off the blob's flags and CMS presence.
- **Signature-derived security properties:** when the SuperBlob parsed, `security_properties` gains explicit `hardened_runtime`, `library_validation` and `get_task_allow` booleans from the primary CodeDirectory flags (`False` is reported too; for hardening properties the negative is the finding). `is_signed` remains presence-only (the blob exists), so a corrupt blob still reads `is_signed: true` with the failure recorded as a gap.

- **Memory Integrity Enforcement (`security_properties.memory_integrity_enforcement`, `security_properties.memory_integrity_soft_mode`):** presence-only. `memory_integrity_enforcement` is `true` when the parsed signature's entitlement slots set `com.apple.security.hardened-process.checked-allocations` to true without `checked-allocations.soft-mode`: Apple's "Enabling enhanced security for your app" names checked-allocations as the hardware memory tagging entitlement. With soft mode on, a tag mismatch produces a simulated crash report instead of terminating the process, so `memory_integrity_soft_mode` is reported instead. The other `com.apple.security.hardened-process` keys (the bare key, `hardened-heap`, `dyld-ro`, `platform-restrictions`) are Enhanced Security, not memory tagging, and set neither key. Absence is the platform norm, so both keys are omitted rather than reported `false`, and omitted too when no entitlement slot decoded.

- **Typed allocation (`typed_allocation`, `security_properties.typed_allocation`):** the top-level fact `{present, imports, untyped_imports}` lists the Apple libmalloc `_malloc_type_*` allocation functions the symtab imports and the untyped allocators (`_malloc`, `_calloc`, `_realloc` and relatives) it imports (undefined symbols survive a strip, so the fact holds for shipped binaries); the security property mirrors `present`, and is omitted for a binary that imports no allocator at all. Apple's typed allocation attaches a `malloc_type_id_t` to every allocation, which is what xzone malloc's type isolation and, on supported hardware, Memory Integrity Enforcement tagging read.

- **Encryption (`is_encrypted`, `encryption_info`):** Derived from `LC_ENCRYPTION_INFO(_64)`. `is_encrypted` is `true` when `crypt_id` is non-zero (FairPlay-protected App Store binaries); developer, ad-hoc, and enterprise builds report `false`. `encryption_info` carries `crypt_id`, `crypt_offset`, and `crypt_size`. An encrypted `__TEXT` segment cannot be meaningfully disassembled without on-device decryption.

- **Objective-C metadata (`objc_metadata`):** Recovered by walking the raw `__objc_*` sections (LIEF's community build does not expose this). Internal pointers are resolved via relocation targets, with a chained-fixup fallback that decodes raw `dyld` chained pointers (validated against mapped section ranges) when no relocation map is present; external class pointers are resolved via the dyld binding table. Present only when the binary contains 64-bit Objective-C metadata (32-bit armv7/i386 layouts are skipped).
  - `class_count`, `protocol_count`, `selector_count`: summary counters.
  - `classes`: each entry has `name`, `superclass` (internal class name or external framework class), `method_count`, `methods` (selector names), and optional `protocols`.
  - `protocols`: declared protocols with their `name` and `methods`.
  - `selectors`: distinct selectors referenced at message-send sites (`__objc_selrefs`).
  - `external_classes`: framework/runtime classes the binary links against (e.g. `CLLocationManager`, `CTTelephonyNetworkInfo`). Selectors and external classes feed the capability review, surfacing iOS privacy capabilities.
  - `method_imps`: recovered method implementations as `{name, address}`, where `name` is the readable `-[Class selector]` form and `address` is the implementation's virtual address. These seed and label the `functions` list (see below) so message handlers are disassembled and named even in stripped binaries.
  - `category_count`, `categories`: categories from `__objc_catlist`; named extensions that patch existing (usually framework) classes. Each carries `name`, `class_name` (from the dyld binding table for external classes, otherwise the internal `class_ro_t` name), instance/class `methods`, `protocols` and `properties`. Category methods are seeded like class methods, spelled `-[Class(Category) selector]`.
  - `nonlazy_class_count`, `nonlazy_classes`: classes in `__objc_nlclslist`; the runtime runs their `+load` before `main`. Each entry names the class (`runs_before_main: true`) and, when recovered, the `+load` implementation address; these seed `+[Name load]` functions. `nonlazy_category_count`/`nonlazy_categories` cover `__objc_nlcatlist`. Rule `CHECK_OBJC_LOAD_METHODS` (info) names the classes.
  - `classes[].ivars` / `classes[].properties`: declared ivars (`name`, `type`) and properties (`name`, type-encoding `attributes` such as `T@"NSString",R,N`) from the class's read-only data, in both the legacy pointer and relative small encodings.
  - `parse_degradations`, `parse_degradation_count`: counted tokens for every unresolvable pointer or unparsable list; partial reads are reported, never silent.

- **Function recovery (`functions`):** For stripped release builds (the common case for shipped iOS/macOS apps) the symbol table exposes little beyond `__mh_execute_header`. blint augments the function list from the `LC_FUNCTION_STARTS` table; every entry point is recovered, reusing a surviving symbol name when one exists and synthesising a `sub_<address>` name otherwise. Recovered Objective-C implementations then upgrade matching `sub_<address>` entries to their `-[Class selector]` names. This is what allows disassembly and callgraph construction to work on stripped apps.

- **One address space for Mach-O functions:** every address in `functions`, `ctor_functions`, `unwind_functions`, `discovered_functions` and the `disassembled_functions` keys is a **virtual address** (executables are typically `0x100000000`-based; dylibs are typically `0x0`-based, where the virtual and file-relative spaces coincide). LIEF's aggregate mixes symtab virtual addresses with file-relative `LC_FUNCTION_STARTS` offsets; blint classifies each entry against the image's segment ranges (an address inside a content-bearing segment's virtual range is virtual, one inside its file range is file-relative and is rebased by `imagebase`) so a reader never has to guess which space an address is in. Subtract `imagebase` to recover the file-relative offset. Entries that collapsed onto one address after rebasing are merged (a real symbol name wins over the synthetic `sub_<addr>` twin, the largest known size survives). The `macho_function_address_space` block records what happened: `normalized_to` (`"virtual"`), the `imagebase` anchor, `rebased_entries`, `duplicates_merged`, `names_recovered`, and `ambiguous_entries`/`unresolved_entries` for addresses the segment ranges could not place (left in their raw space, never guessed; also mirrored into `analysis_coverage.degradations`). Zero-file-size segments such as `__PAGEZERO` are excluded from classification; their virtual range covers the whole low half of the address space and would swallow every file-relative address.

- **Skipped disassembly (`disassembly_skipped`):** When `--disassemble` is requested for a FairPlay-encrypted binary (`is_encrypted` is `true`), disassembly is skipped and this field is set to `fairplay_encrypted` rather than producing meaningless instructions from the encrypted `__TEXT`.

- **Universal binaries (`is_universal`, `slices`):** A fat (universal) Mach-O contains one image per architecture. blint summarizes _every_ slice, not just the one the generic parser auto-selects. The existing top-level keys (`cpu_type`, `functions`, `security_properties`, …) keep describing the **primary slice** (the first fat entry; the same slice that was analyzed before this field existed, so consumers of those keys see no change); `is_universal` is `true` only for fat inputs, and `slices` carries one lean entry per slice in fat order:
  - `index`, `cpu_type`, `cpu_subtype`, `arch`, `is_primary`: slice identity. `arch` uses the names lipo and `codesign --arch` use, so `arm64`, `arm64e` and `arm64e.x1` (the extra slice macOS 27 system binaries carry) stay distinct. It matters because only the arm64e-family slices get pointer authentication. An arm64 subtype blint does not know is named `arm64.subtype<N>` rather than folded into `arm64`.
  - `security_properties`: the same property set as the top-level block, computed from _this slice's_ bytes. Hardening that differs between slices (a signature present on one slice but not another, PAC only on the arm64e slice) is reported per slice and is never merged into a single optimistic or pessimistic answer.
  - `code_signature`: the slice's own parsed signature summary (`parse_status`, `provenance`, `identifier`, `team_id`, `cdhash`, `hash_type`, `flags`, `entitlements`, `entitlements_der`). Signatures are per slice (every slice has its own CodeDirectory and its own cdhash, and entitlements can differ between slices) so a single top-level cdhash for a fat binary would be a wrong answer.
  - `functions`, `symbols`, `imports`: counters evidencing the slice was really parsed.
  - `is_encrypted`: per-slice FairPlay state (set when the slice's `crypt_id` is non-zero).
    Because the top-level block speaks for the primary slice, a fat input also carries `security_properties_scope: "primary_slice"` and, when the slices do not agree, `security_properties_slice_variance` naming every property they differ on (both mirrored into `analysis_coverage`). `/usr/bin/git` is the case in point: PAC is on its arm64e slice, so the top level has no `pac` key and would otherwise read exactly like a binary checked and found to lack it. Nothing is merged across slices (a merge would have to pick between an optimistic and a pessimistic lie) so the per-slice truth stays in `slices` and the summary states its own scope.
    The same rule applies to signatures: the top-level `code_signature` block declares `code_signature_scope: "primary_slice"` and, when slices disagree, `code_signature_slice_variance` names the aspects (`cdhash`, `entitlements`, `flags`, …); also mirrored into `analysis_coverage`. cdhash differs by construction across slices; differing entitlements are the signal to look for.

  Disassembly, entropy and string-based reviews run on the primary slice only; slice summaries are metadata-level. A slice whose summary fails is isolated and recorded in [`analysis_coverage`](#analysis_coverage) under `slices`: the file is not aborted.

> **Swift symbols** are demangled automatically (e.g. `Foundation.URL.appendingPathComponent(...)`), including the Mach-O underscore-prefixed manglings (`_$s…`/`_$S…`/`_T0…`) which the bundled demangler recognises directly. When `--disassemble` is enabled, Mach-O imported calls made through `__stubs` and the GOT are resolved to their demangled symbol names, so call sites reference real Foundation/libswiftCore/libc APIs rather than anonymous stubs.

### For iOS/macOS Apps (`.ipa`)

An `.ipa` is a zip archive containing a `Payload/<App>.app/` bundle. blint unpacks it and analyzes every Mach-O it contains, the main executable, embedded frameworks and dylibs (`Frameworks/`), and app extensions (`PlugIns/*.appex`), each producing its own `*-metadata.json`. The application context from the bundle's `Info.plist` is attached to each binary's metadata.

| Attribute            | Description                                                                                                                                                                                                                                                                                                   |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ios_bundle`         | Bundle context: `bundle_identifier`, `bundle_name`, `bundle_version`, `bundle_build`, `minimum_os_version`, `platform_name`, `application_category`, `role` (`main`/`framework`/`dylib`/`plugin`), `bundle_path`, and the optional `app_transport_security`, `url_schemes`, and privacy keys described below. |
| `bundle_identifier`  | Convenience top-level copy of the app's `CFBundleIdentifier`.                                                                                                                                                                                                                                                 |
| `bundle_version`     | Convenience top-level copy of `CFBundleShortVersionString`.                                                                                                                                                                                                                                                   |
| `minimum_os_version` | Minimum supported OS version from the bundle.                                                                                                                                                                                                                                                                 |

The bundle context can also carry two security-relevant keys parsed from the `Info.plist`:

- `app_transport_security`: present only when the App Transport Security policy weakens the secure default. Carries `allows_arbitrary_loads`, `allows_arbitrary_loads_media`, `allows_arbitrary_loads_web`, and an `insecure_exception_domains` list. For the main executable these are also projected into `informative_strings` as `ATS_*` tokens so the rule engine can flag a weakened transport posture (rule `IOS_INSECURE_TRANSPORT_ATS`).
- `url_schemes`: the custom URL schemes the app registers (`CFBundleURLTypes`), useful as deep-link / inter-app entry points.

The bundle context also carries the app's privacy posture, parsed from the `Info.plist` and the `PrivacyInfo.xcprivacy` privacy manifest(s):

- `privacy_usage_descriptions`: the `NS...UsageDescription` consent-string keys the app declares (e.g. `NSCameraUsageDescription`), indicating the sensitive resources it is provisioned to access.
- `query_schemes`: the `LSApplicationQueriesSchemes` the app can probe via `canOpenURL` to detect other installed apps.
- `bonjour_services`: the `NSBonjourServices` the app browses for on the local network.
- `privacy_manifest`: present when any component ships a `PrivacyInfo.xcprivacy`. Aggregated across the app, embedded frameworks and extensions, it carries `present`, `manifest_count`, `tracking`, `tracking_domains`, `collected_data_types`, and `accessed_api_categories` (the declared "required reason" API categories).

For the main executable these are projected into `informative_strings` as `PRIV_*` tokens (mirroring the `ATS_*` tokens above) so the rule engine can flag the privacy surface: for example `PRIV_NSCameraUsageDescription`, `PRIV_LSApplicationQueriesSchemes`, `PRIV_NSPrivacyTracking`, `PRIV_PrivacyManifestMissing`, and `PRIV_UNDECLARED_<category>` for a required-reason API referenced by the binary without a matching manifest declaration.

Embedded framework and app-extension binaries are additionally enriched with their _own_ `Info.plist` identity (`bundle_identifier`, `bundle_version`) so the SBOM can report the real product version of a bundled dependency rather than inheriting the host app's version.

### Node.js addons

A binary that exports a Node.js registration entry point gets a `node_addon` block. An addon's export table names only that entry point, so the block is where the functions it offers to JavaScript are listed.

| Attribute    | Description |
| ------------ | ----------- |
| `node_addon` | `abi` is `node-api` or `v8`. For addons built with napi-rs, `binding` is `napi-rs`, `functions` lists the registered native functions by their Rust names (at most 2000, `functions_truncated` when there are more) and `function_count` is the full count. Without `functions` the names are unknown, which does not mean the addon has none. |

### macOS Bundle Directories (`.app` / `.framework` / `.dSYM` / plugin kinds)

A macOS bundle is a directory (unlike an `.ipa`, there is nothing to unpack). blint walks it: the main executable under `Contents/MacOS` (named by `CFBundleExecutable`), embedded frameworks (`Contents/Frameworks`), app extensions (`Contents/PlugIns/*.appex`), XPC services (`Contents/XPCServices/*.xpc`), login-item and LaunchServices helper apps under `Contents/Library`, command-line tools under `Contents/Helpers`, the native addons and tools an Electron app keeps in `Contents/Resources/*.asar.unpacked` (roles `addon` and `helper`), a framework's own `Versions/` tree, and a `.dSYM`'s DWARF slices, and analyzes every Mach-O it finds. The plugin bundle kinds are recognized and walked the same way: `.driver`, `.plugin`, `.component`, `.qlgenerator`, `.mdimporter`, `.systemextension` and `.dext` (all measured to use the app `Contents/Info.plist` + `Contents/MacOS` layout). Auxiliary executables beside the main binary (installer tools, privileged helpers) are collected with role `tool`/`helper` so a bundle scan never loses them relative to a plain directory scan. Members are deduplicated through `Versions/Current` symlink aliasing, and a 2000-binary walk cap records `binary_walk_truncated` instead of stopping silently. In SBOM output the bundle is the parent application component and each binary a component with `pkg:macos` purls keyed by bundle-relative path.

| Attribute      | Description                                                                                                                                                              |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `macos_bundle` | The same bundle-context shape as `ios_bundle` below (identity, role, `bundle_path`, ATS/URL-scheme/privacy keys) for binaries analyzed through a macOS bundle directory. |

#### macOS host-plugin surface (`host_plugin`, Mach-O bundle members only)

Present on every binary entry of a plugin-kind bundle when the kind names a host: `.driver` (Audio Server Plug-In), `.plugin` **under a `CoreMediaIO/Plug-Ins/DAL` path** (camera DAL plugin; a `.plugin` anywhere else names no host and gets no block at all, because the suffix alone does not determine one), `.component` (Audio Unit), `.qlgenerator` (QuickLook), `.mdimporter` (Spotlight), `.systemextension` and `.dext`. Absent otherwise; never an empty block that reads as "not a plugin".

- `kind`, `title`, `host`, `host_privilege`, `activation`: the plugin kind, the process it loads into, that host's privilege, and how the plugin is activated. The activation difference is stated in band because it is the point of the block: a `.driver` is installed with an administrator password once and loaded on every boot with no consent surface after; a `.systemextension`/`.dext` activates through a one-time user-approval dialog from its containing application. The table is data (`blint/data/macos_host_plugin_kinds.yml`) with its provenance and the per-key measurements in the header.
- `install_scope`: `system` (`/System/...`, Apple's own), `machine` (`/Library/...`, admin install, loaded for every user) or `user` (`~/Library/...`). **Absent when blint is looking at the bundle out of context**; a `.driver` in a downloads folder has no install scope yet. A `.systemextension`/`.dext` found inside an application also gets none, because the copy that runs is the activated one under `/Library/SystemExtensions`, which blint is not looking at.
- `declarations` (Audio Server Plug-Ins only): the `Info.plist` capability declarations, worded as declarations and never as observed behaviour; `network` (`AudioServerPlugIn_Network`, reported exactly as declared; the rule fires only on a real boolean `true`), `mach_services` (`AudioServerPlugIn_MachServices`, a list of Mach service names) and `iokit_user_clients` (`AudioServerPlugIn_IOKitUserClients`, a list of IOKit user-client class names). Each name list is capped at 64 entries, a listing bound no rule reads past, and 4x the largest list measured on a stock system (16), with `mach_services_listing_capped`/`iokit_user_clients_listing_capped` recording the cap. `AudioServerPlugIn_LoadingConditions` and `AudioServerPlugIn_Create` are not reported: they govern when a plugin loads, not what it may do. When the plist could not be read there is no `declarations` key and `declarations_status` (`info_plist_absent`, `info_plist_unreadable`, `info_plist_not_a_dict`) names why, so "declared nothing" and "could not be read" stay distinguishable.
- `containing_app` (`.systemextension`/`.dext` only): the bundle identifier of the `.app` the extension ships inside, when one is in the ancestry. A DriverKit extension's process cannot open sockets, but its containing application can, with data flowing between them, so the block either names the containing application or says nothing; **it never carries any field that reads as "this software cannot reach the network"**.

Measured on the machine this shipped on (macOS 15.8, 12 Apple HAL plugins, no third-party plugins): `AudioServerPlugIn_Network` 0 of 12 (including Apple's own network-audio `AirPlay.driver`/`AppleAVBAudio.driver`, which hand off to companion processes over Mach IPC), `_MachServices` 7 of 12, `_IOKitUserClients` 6 of 12, `_LoadingConditions` 5 of 12, `_Create` 0 of 12. That is why `CHECK_AUDIO_PLUGIN_MACH_SERVICES` does not exist: bare `_MachServices` presence fires on the operating system's own plugins, so the service names are recorded and no rule fires on them.

Rules: `CHECK_MACOS_HOST_PLUGIN` (info, context, names the host and activation), `CHECK_AUDIO_PLUGIN_NETWORK` (medium: the network _declaration_, explicitly not observed behaviour), `CHECK_UNSIGNED_HOST_PLUGIN` (high: a plugin bundle in a system or machine-wide install scope that is neither an Apple platform binary (any CodeDirectory `platform_id`, what `codesign -dv` prints as `Platform identifier`) nor Developer-ID-signed (the CMS `signer_cn`, what `spctl -a -vv` prints as the origin)). The unsigned verdict follows the primary slice's parsed signature and stays silent on undetermined ones. There is no macOS plugin corpus in the blint corpus plan: the third-party plugin directories on a stock development machine are typically empty (they were on this one), `CHECK_AUDIO_PLUGIN_NETWORK` has no positive example on any stock system, and the positive coverage is synthetic fixtures built to the measured bundle layout.

### Windows Containers: MSIX / Appx (`.msix` / `.appx` / `.msixbundle` / `.appxbundle`)

An MSIX/Appx package is a zip whose `AppxManifest.xml` states identity and capabilities; a bundle is a zip of packages. blint walks the container (`blint/lib/msix.py` through the shared bounded framework in `blint/lib/container.py`), analyzes every `exe`/`dll` member through the normal PE path, and attributes each member to its place in the package (`container_path`, e.g. `CascadiaPackage_1.22.12111.0_ARM64.msix/wt.exe`). The container itself is an analyzed unit whose metadata carries:

| Attribute                                         | Description                                                                                                                                                                                                                                                                                                                                                                                                                |
| ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `container.kind`                                  | `msix`, `appx`, `msixbundle` or `appxbundle`: also the metadata `exe_type`, so container-scoped rules gate on it.                                                                                                                                                                                                                                                                                                          |
| `container.identities`                            | Bundle identity plus each package's `AppxManifest` facts: `identity` (`name`, `version`, `publisher`, `architecture`), `display_name`, `publisher_display_name`, `target_device_families`, `package_dependencies`, `applications` (entry executables).                                                                                                                                                                     |
| `container.capabilities`                          | `{general, restricted, device}` capability names from the manifest. Restricted capabilities are recognised by their `rescap` namespace, not a name list, so capabilities Microsoft adds later still class correctly. Listed per class up to 128; `restricted_capability_count` is the counted total the rule reads, so a past-the-cap manifest still fires.                                                                |
| `container.signature`                             | Facts from `AppxSignature.p7x` (a `PKCX`-prefixed PKCS#7) parsed through the same signature walker the PE certificate table uses: `signer_cn`, `signer_o`, `digest_algorithm`, `signature_count`. No trust validation is performed.                                                                                                                                                                                        |
| `container.blockmap`                              | The `AppxBlockMap.xml` declaration: `hash_method` (SHA-256 only; anything else records `blockmap_hash_method_unsupported`), `file_count`, `total_size`.                                                                                                                                                                                                                                                                    |
| `container.blockmap_verification`                 | Block hashes recomputed for every extracted member: `verified_files`, `verified_blocks`, and `mismatches` (member + mismatched-block count). Unextracted files are declared, not verified; the scope is stated by the counts, never implied.                                                                                                                                                                               |
| `container.package_count` / `member_binary_count` | How many nested packages were walked and how many member binaries were analyzed.                                                                                                                                                                                                                                                                                                                                           |
| `container.refusals`                              | Every named refusal (ground rule 30): `member_path_unsafe`, `member_is_symlink`, `member_size_exceeds_cap`, `member_count_exceeds_cap`, `total_uncompressed_exceeds_cap`, `member_compression_ratio_exceeds_cap`, `appx_manifest_missing`, `manifest_xml_malformed`, `nested_package_unreadable`, `archive_unreadable` and friends. Sorted, deliberately not de-duplicated: a package with ten unsafe members reports ten. |

Caps are measured (module docstring, `blint/lib/msix.py`): ≥2x the Windows Terminal 1.22 reference bundle; 2048 members, 512 MiB total, 64 MiB per member, depth 16, compression ratio 128, 64 nested packages. `CHECK_MSIX_RESTRICTED_CAPABILITY` (info, by measurement; 17 of 56 ordinary Store packages declare a restricted capability) names the declared surface. In SBOM output the package is the parent component (`pkg:appx/<name>@<version>` from the manifest identity) and each member a component keyed by container path with a SHA-256 hash; container refusals reach the BOM as `internal:container_refusals`.

### Provisioning Profiles (`provisioning_profile`)

Bundles signed for direct distribution carry a provisioning profile: `embedded.mobileprovision` (iOS shape) or `embedded.provisionprofile` (macOS, under `Contents/`). The profile is a CMS envelope around a plist; blint decodes it (`blint/lib/provisioning.py`) into:

| Attribute                               | Description                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `parse_status`                          | `parsed` or `parse_failed` (with `parse_error`). A failed CMS or plist decode is reported, never guessed.                                                                                                                                                                                                                                                                       |
| `name`, `team_name`, `team_identifiers` | The profile's identity and signing team.                                                                                                                                                                                                                                                                                                                                        |
| `created`, `expires`                    | ISO-8601 validity window. Validity is evaluated by the checks at scan time, keeping parse output deterministic.                                                                                                                                                                                                                                                                 |
| `entitlements`                          | Every entitlement key the profile grants, with its value, spelled exactly as signed: no allow-list, the same policy as the code-signature `superblob.entitlements` block. iOS profiles sign `application-identifier`; macOS profiles sign `com.apple.application-identifier`; both spellings are the same entitlement and are reported verbatim (consumers should read either). |
| `provisioned_device_count`              | Count only: device UDIDs never enter metadata.                                                                                                                                                                                                                                                                                                                                  |
| `provisions_all_devices`                | Enterprise (in-house) distribution marker.                                                                                                                                                                                                                                                                                                                                      |
| `signer_cn`                             | Common name of the CMS signer chain (names only; no trust validation).                                                                                                                                                                                                                                                                                                          |

Three rules consume the block: `CHECK_PROFILE_EXPIRED` (high), `CHECK_PROFILE_DEVELOPMENT` (medium, a `get-task-allow` profile in a shipping bundle) and `CHECK_PROFILE_WILDCARD` (medium, a `team-id.*` application identifier).

### For WASM Binaries

WASM (WebAssembly) binaries are parsed via `wasm_tools` and then normalized into blint's common metadata model.

- **Detection:** blint treats a file as WASM when the extension is `.wasm` or the magic bytes are `00 61 73 6d`.
- **Normalization:** blint preserves common cross-format keys (`imports`, `dynamic_entries`, `functions`, `symtab_symbols`, `dynamic_symbols`) so dependency and review workflows continue to work.
- **Raw passthrough export:** the complete parser output is written as a separate report artifact (`*-wasm-report.json`) in the reports directory.

| Attribute                 | Description                                                                                       | Notes                                                                                                                       |
| ------------------------- | ------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `binary_type`             | Set to `WASM`.                                                                                    | Distinguishes the format in downstream logic.                                                                               |
| `exe_type`                | Set to `wasmbinary`.                                                                              | Format hint used by review logic.                                                                                           |
| `machine_type`            | WASM architecture class: `WASM32` or `WASM64`.                                                    | Derived from memory limits (`memories[].limits.is_64`) or the `isa.memory64` capability when the 64-bit memory is imported. |
| `module_version`          | WebAssembly module version from header.                                                           | Usually `1` for core wasm modules.                                                                                          |
| `section_count`           | Number of parsed sections.                                                                        | Mirrors parser report.                                                                                                      |
| `sections`                | Parsed section records (`id`, `name`, `size`, `offset`, etc.).                                    | Format-specific detail for structural analysis.                                                                             |
| `wasm_imports`            | Detailed WASM imports with `module`, `name`, `kind`, `type_index`.                                | Use this for function-level import analysis.                                                                                |
| `imports`                 | Compatibility dependency list.                                                                    | For WASM this is normalized to module-level `{name, tag:"NEEDED"}` entries.                                                 |
| `dynamic_entries`         | Same dependency-style list as `imports`.                                                          | Keeps dependency processing consistent with ELF/PE/Mach-O.                                                                  |
| `exports`                 | WASM exports with `name`, `kind`, `ref_index`.                                                    | Export-level capability and surface analysis.                                                                               |
| `functions`               | Parsed functions mapped to blint shape (`index`, `name`, `address`, `size`, `instruction_count`). | `address` is the body's file offset (`body_offset`, wasm-tools 2.2+; `offset` before).                                                       |
| `dynamic_symbols`         | Synthetic imported symbol list used by dependency graph logic.                                    | Built from WASM imports; includes `is_imported` markers.                                                                    |
| `symtab_symbols`          | Synthetic exported symbol list used by review logic.                                              | Built from WASM exports; includes `is_exported` markers.                                                                    |
| `wasm_analysis`           | Structured analysis from `wasm_tools` (detections, capabilities, profiles, findings).             | Preserved as provided by parser API.                                                                                        |
| `wasm_errors`             | Parser-reported errors, if any.                                                                   | Non-fatal parse warnings/errors can appear here.                                                                            |
| `is_component`            | `true` when the binary is a Component Model artifact.                                             | Added by blint from the wasm-tools 2.0 report.                                                                              |
| `wasm_toolchain`          | Toolchain fingerprint (`languages`, `processed_by`, `sdks`, `target_features`).                   | Decoded from `producers` / `target_features` custom sections.                                                               |
| `wasm_posture`            | Memory-safety posture of the module: stack placement, protector, traps, Emscripten checks, memory shape, producers. | See `wasm_posture` below.                                                                                                   |
| `wasm_strings_summary`    | Strings/IoC digest: `detected`, `string_count`, `signals`, `counts`, masked `samples`.            | Summary only; the full string list stays in `*-wasm-report.json`.                                                           |
| `wasm_call_graph_summary` | Call graph digest: `node_count`, `edge_count`, `truncated`, `edge_kinds`.                         | Edge kinds: `direct`, `indirect-approx`, `typed-approx`. Full graph stays in `*-wasm-report.json`.                          |
| `wasm_unknown_opcodes`    | Distinct unknown instruction mnemonics from the analysis summary.                                 | Empty when the decoder recognizes every instruction.                                                                        |
| `wasm_isa_capabilities`   | Sorted `isa.*` instruction-set capability tokens (e.g. `isa.simd`, `isa.gc`, `isa.memory64`).     | Added with wasm-tools 2.1; derived from decoded opcodes, type definitions, and memory limits.                               |
| `wasm_types_summary`      | Type-section digest: `total` plus per-kind counts (`func`, `struct`, `array`).                    | Added with wasm-tools 2.1; GC composite types decoded from plain and rec-group entries.                                     |
| `wasm_debug_info_present` | `true` when the module still carries DWARF (`.debug_*`) custom sections.                          | Added with wasm-tools 2.1; mirrors the `debug_info_present` format signal.                                                  |
| `wasm_bytecode_vm`        | Bytecode interpreter digest: `detected`, `encoded_fetch`, `interpreter_count`.                    | Added with wasm-tools 2.3; the functions are in `wasm_analysis.detections.bytecode_vm`.                                     |
| `build_info`              | WASI runtime/variant and JS-interface hints (see below), plus toolchain and component version.    | `wasi_variants` use `preview1`/`preview2`/`preview3`/`legacy`.                                                              |
| `errors`                  | blint-level error list for WASM parsing.                                                          | Set when parser reports issues or parse fails. A parser crash names the wasm-tools version.                                                      |

The `build_info` block for WASM binaries is assembled from the parser detections and report blocks:

- `runtime: "WASI"` and `wasi_variants` when WASI imports are detected. Variant naming follows wasm-tools 2.0: `preview1`, `preview2` (renamed from `preview2-like`), `preview3` (WASI 0.3 / async components), and `legacy`.
- `host_interface: "JavaScript"` when JS-interface modules are detected.
- `languages` and `processed_by` when a toolchain fingerprint was decoded from `producers` custom sections.
- `component_version` and `layer_version` for Component Model binaries.

For Component Model binaries, `module_version` carries the raw 32-bit header value (for example `65549` = component version 13, layer 1) rather than the core-module version `1`, and the section lists in both the metadata and `*-wasm-report.json` are aggregations across all nested core modules, with each entry carrying a `core_module` index.

The findings computed by the `wasm_tools` analysis layer (`WASM-CAP-001` through `WASM-STR-007`, plus `WASM-ISA-008` and `WASM-VM-011`) are passed through into blint's findings output (`findings.json` and the console/HTML report). Each finding keeps its stable `WASM-*` id and severity (they top out at `high`, so CI builds that fail only on `critical` findings are unaffected), maps the upstream `remediation` text to `description`, and carries `confidence` plus the parser `evidence` dict. These findings are checks, not reviews: they appear even when runs are invoked with `--no-reviews`.

##### The module's memory-safety posture (`wasm_posture`)

What the module's build shows about memory safety, one block beside the
toolchain facts:

- `stack_placement`: `{stack_pointer_initial, stack_pointer_source,
  lowest_data_offset, stack_first, data_segment_count}`. The shadow
  stack's placement is read from the initial value of `__stack_pointer`
  against the lowest active data
  segment's offset. The pointer is taken from the global the name
  section calls `__stack_pointer` (`stack_pointer_source` is
  `name_section`), or else from the only mutable global when the module
  imports no global (`sole_mutable_global`). Otherwise (reordered
  globals, an imported global, several mutable globals) the pointer and
  `stack_first` are `null`. The stack grows down, so `stack_first` is true when
  the pointer starts at or below every data offset: that is wasm-ld's
  `--stack-first` layout, where an overflow runs off the low addresses
  and traps instead of corrupting data. `stack_first` is `null` when
  the module has no data segments, since there is nothing to corrupt.
- `stack_protector`: true when `__stack_chk_guard` or
  `__stack_chk_fail` (or their double-underscore Mach-O spellings)
  appear as a global, import, function or export. Absence is normal on
  wasm: the LLVM stack-protector pass is rarely enabled for wasm
  targets.
- `ubsan_handlers` lists the `__ubsan_handle_*` functions or imports
  the module carries (the runtime forms; a trap-only build has none),
  and `trap_instruction_count` counts the `unreachable` opcodes. Wasm
  encodes no check kind in its traps, so the count says nothing about
  which checks produced them; the tier-1m probe builds distinguish a
  UBSan-trap build from its baseline only by that count.
- `safe_heap` and `stack_overflow_check` list the names that show
  Emscripten's `SAFE_HEAP` instrumentation and its stack overflow
  checks (`safeHeap*`, `__report_legal_*`, `emscripten_stack_*`,
  `__set_stack_limits`).
- `memory_count` (defined memories plus memory imports; more than one
  means the module can isolate data in a separate memory),
  `memory64` (a 64-bit memory limit), `shared_memory`,
  `bulk_memory_ops` (the `memory.copy`/`memory.fill`/`memory.init`
  instructions, whose bounds the engine checks), and `producers`
  (`languages`, `processed_by` from the producers section).

WebAssembly has no NX and no ASLR inside linear memory: every address is
reachable from any data pointer, writable data stays writable for the
module's lifetime, and there are no guard pages between the stack, the
heap and the data. What that means for a defect inside a module is
documented in [`MEMORY_SAFETY.md`](./MEMORY_SAFETY.md), citing Lehmann,
Kinder and Pradel, "Everything Old is New Again: Binary Security of
WebAssembly", USENIX Security 2020.

With wasm-tools 2.1, `WASM-DOS-003` fires only when a `memory.grow` executes inside a loop body (allocator startup growth alone no longer triggers it) and its evidence reports `loop_memory_grow_ops` plus the responsible functions. The new `WASM-ISA-008` advisory (severity `low`) reports relaxed-SIMD instructions, the principal source of cross-engine numeric non-determinism.

#### wasm-tools 2.1 attributes

These attributes were added with wasm-tools 2.1:

- **Instruction-set capability tokens.** The analysis `capabilities` list gains `isa.*` tokens derived from decoded opcodes, type definitions, and memory limits: `isa.simd`, `isa.relaxed-simd`, `isa.atomics`, `isa.gc`, `isa.function-references`, `isa.tail-call`, `isa.memory64`, `isa.wide-arithmetic`, `isa.legacy-exceptions`, and `isa.exceptions`. blint re-exports the `isa.*` subset as `wasm_isa_capabilities` and also uses `isa.memory64` to classify `machine_type` when a module imports its 64-bit memory (Emscripten-style) instead of defining it in the memory section.
- **GC type decoding.** Type-section entries now decode GC composite types, including rec groups that expand one entry per member of the group's type-index slots. Each `types[]` entry in `*-wasm-report.json` carries a `kind` (`func`, `struct`, or `array`); `struct`/`array` entries carry no signature. blint summarizes this as `wasm_types_summary` (`total`, `func`, `struct`, `array`, plus a key for any further kind a newer wasm-tools decodes, so the per-kind counts always sum to `total`), and the mere presence of composite types raises the `isa.gc` capability.
- **Legacy exception handling.** The pre-renumbering `try`/`catch`/`catch_all`/`rethrow`/`delegate` opcodes still emitted by older toolchains now decode (raising `isa.legacy-exceptions`) instead of surfacing as unknown opcodes; the current `try_table`/`throw`/`throw_ref` form raises `isa.exceptions`.
- **DWARF awareness.** `.debug_*` custom sections are detected and raise a `debug_info_present` signal in `analysis.detections.format.signals`; printable strings from a `.debug_str` section are appended to the report `strings` with a `source: "custom:.debug_str"` label and a separate 250-entry budget. Secret/IoC detection (and therefore `WASM-STR-007` and `wasm_strings_summary`) still considers data-segment strings only. blint surfaces the signal as the `wasm_debug_info_present` boolean.

#### wasm-tools 2.3 attributes

blint requires wasm-tools 2.3, which detects functions that interpret bytecode. The imports and strings of such a module describe only part of what it does. blint summarizes the detection as `wasm_bytecode_vm`, and the capability list in `wasm_analysis` gains `vm.bytecode-interpreter`. The finding `WASM-VM-011` is reported when `encoded_fetch` is true, which means that every opcode is XORed with a value derived from its own address. Its severity is `medium`, or `high` when the module also carries a packed segment. Ordinary interpreters such as QuickJS and SQLite are detected without a finding.

WASM binaries also receive common derived fields like `hashes`, `import_dependencies`, `llvm_target_tuple` (for example `wasm32-unknown-unknown`), `security_properties`, and `binary_composition`.

blint writes the raw parser payload to a companion file named `*-wasm-report.json` alongside `*-metadata.json`. With wasm-tools 2.0 this payload additionally includes `is_component`, the extracted `strings` with linear-memory provenance (capped), the labeled `call_graph`, the `toolchain` fingerprint, and (for components) the `component` block with interfaces, interface packages, and nested core modules. With wasm-tools 2.1, `types[]` entries carry a `kind` attribute, the `strings` list may include `.debug_str` entries labeled with a `source` field, and the analysis block carries the `isa.*` capabilities and the `loop_memory_grow_ops` memory profile metric.

#### Report-size guards

Two CLI opt-outs and one default guard bound the wasm report size:

- `--no-wasm-strings` skips string extraction. `strings` becomes empty in the report, `wasm_strings_summary` reports `detected: false`, and the string-derived findings (e.g. `WASM-STR-007`) disappear along with their evidence source.
- `--no-wasm-call-graph` skips call-graph construction. `call_graph` becomes empty, `wasm_call_graph_summary` zeroes out, and wasm callgraph exports (`--export-callgraph-*`) produce no artifacts even with `--disassemble`.
- Function instruction streams are capped at `BLINT_MAX_WASM_INSTRUCTIONS` instructions per report (default `50000`, `0` disables). This is the only unbounded part of the parser output (strings and graph edges are already capped by wasm-tools) and for large modules it dominates the report size (a 1 MB module produced a 33 MB report, 98% instructions).

  The budget covers every function in the report, including those inside core modules and nested components. It is divided max-min fair rather than first-come: each function is offered an equal share, and a function needing less than its share releases the remainder to the longer ones. This keeps a trimmed report a sample of the whole module instead of the first few functions in section order; at the default budget a 3000-function module leaves every function with at least some of its body, where a greedy split would empty all but the first few dozen.

  Trimmed functions keep a truthful `instruction_count` and gain an `instructions_truncated` count. When anything was dropped the report gains a top-level `blint_truncation` block (`instruction_budget`, `instructions_dropped`, `functions_truncated`), so the artifact is self-describing and a consumer can distinguish a small module from a trimmed large one without the log line. A log hint also names the environment variable.

#### Callgraphs and SBOM components

The wasm callgraph is converted from the `wasm_tools` static call graph rather than from disassembly; see [Callgraph Analysis](./CALLGRAPH.md#webassembly-callgraphs) for the edge kinds and confidence semantics. The `rust_dependencies`, `rust_package` and `rust_crate_list` attributes are present as for native binaries, read from the custom section `.dep-v0` of the module or of the modules in a component. For SBOM generation, a file with that section is always listed with its crates, and `blint sbom --wasm-sbom` turns a Component Model binary's imported WIT interface packages into components; see [Custom Properties](./CUSTOM_PROPERTIES.md#webassembly-component-model-properties) for the properties involved.

Representative WASM fixtures used by tests are available under `tests/data/*.wasm`.

---

## Symbol and Function Information

This collection of attributes describes the functions and data within the binary, providing insight into its structure and capabilities.

### Scanned file paths in the SBOM

`blint sbom` writes the file it read in `internal:srcFile` and in the identity evidence method value as a forward-slash path relative to the scanned directory (`bin/release/prog`). A file given directly with `-i` is named by its file name, and a path outside every scanned directory (an extracted temporary copy) is left as it is.

### Symbol Tables: `symtab_symbols` and `dynamic_symbols`

Symbols are names for locations in memory, typically corresponding to functions or global variables. BLint extracts symbols from two primary sources, which serve different purposes.

```
+------------------------------------+
|        Your Executable File        |
|                                    |
| +-----------------+  (for static   |
| | .symtab         |   linking &    |
| | (symtab_symbols)|   debugging)   |
| +-----------------+                |
|         ^                          |
|         | (often stripped)         |
|                                    |
| +-----------------+  (for dynamic  |
| | .dynsym         |   linking at   |
| |(dynamic_symbols)|   runtime)     |
| +-----------------+                |
|                                    |
+------------------------------------+
```

- **`symtab_symbols`**: This is the full symbol table (`.symtab` in ELF), containing names for _all_ functions and global variables, including internal, non-exported ones.
  - **Purpose**: Provides a comprehensive map of the binary's internal structure.
  - **Use Case**: Invaluable for reverse engineering, as it gives names to internal functions.
  - **File records**: ELF `STT_FILE` entries and the Mach-O debug-map stabs `N_SO`, `N_OSO` and `N_SOL` name source and object files, usually with the paths of the machine that built the binary, rather than symbols. The Mach-O entries carry `"debug_map_path": true`. They stay in this metadata, and `blint sbom` leaves them out of `internal:symtab_symbols` so a BOM does not carry the build machine's layout.
  - **Limitation**: This table is often stripped from production binaries to reduce size and hinder reverse engineering. Its absence is a key indicator (`"stripped": true` in `security_properties`).

- **`dynamic_symbols`**: This is the smaller symbol table (`.dynsym` in ELF) used by the dynamic linker at runtime. It only contains symbols that are imported from or exported to other shared libraries.
  - **Purpose**: To resolve dependencies between shared libraries.
  - **Use Case**: Understanding the binary's public API (what it exports) and its direct dependencies on functions from other libraries (what it imports).
  - **Strength**: This table is almost never stripped from dynamically linked executables, as it is essential for the program to run.

Each symbol entry contains details like its `name`, `type` (`FUNC` or `OBJECT`), `binding` (`GLOBAL`, `LOCAL`, `WEAK`), and whether it is `is_imported` or `is_exported`.

- **`name`** is the demangled form where one exists, which is what a reader wants to see.
- **`raw_name`** is the linkage name, present only when demangling changed it (ELF and Mach-O symbol entries). This is the name that appears in another object's export table, so it is the only key that matches a C++ or Rust symbol across binaries. It is what [symbol attribution](#symbol-attribution) and version-aware database lookups match on.
- **`version`** is the symbol version node the symbol binds to, such as `GLIBC_2.28`. See [`abi_analysis`](#abi_analysis).

### Function Lists: `functions`, `ctor_functions`, `dtor_functions`

While symbol tables provide the names, these lists represent a curated set of functions that LIEF identifies as code entry points.

- **`functions`**: A list of general functions identified by the parser, often corresponding to exported symbols or entries in specific sections.

- **`ctor_functions`**: A list of **constructors**. These are special functions that are executed _before_ the program's main entry point (`main` or `WinMain`).
  - **Purpose**: To initialize the program's state or set up runtime environments.
  - **Use Case for Analysts**: Malware and legitimate programs alike use constructors for early initialization. Examining these functions can reveal anti-debugging checks, environment setup, or other critical startup logic that occurs before the main code path.

- **`dtor_functions`**: A list of **destructors**. These are special functions that are executed when the program exits cleanly.
  - **Purpose**: To perform cleanup tasks like flushing files or releasing resources.
  - **Use Case for Analysts**: Malware may use destructors to cover its tracks, delete files, or send a final beacon upon exit. These are important to check for cleanup or anti-forensic activities.

### `discovered_functions` and `function_discovery`

Recovered function starts for binaries whose symbol tables are stripped or incomplete. Two structures are additive to the symbol-driven lists:

- **`discovered_functions`**: every function start recovered from the structures the runtime itself depends on, which survive `strip`:
  - **Mach-O `__TEXT,__unwind_info`** (compact unwind): `source: "unwind"`, with exact function sizes derived from the sorted offset table and its sentinel entry.
  - **ELF `.eh_frame_hdr` / `.eh_frame`**: `source: "eh_frame"`. Starts come from the binary-search table when present; sizes come from the exact FDE `pc_range` values. A CIE/FDE walk covers binaries whose header table is missing or malformed.
  - **ELF `.ARM.exidx` (ARM EHABI, 32-bit ARM only)**: `source: "arm_exidx"`. One row per function the runtime can unwind, decoded from PREL31 offsets; the table replaces `.eh_frame` on armeabi-v7a and survives `strip`. EHABI stores no extents, so sizes are 0 and disassembly bounds these entries with the next-known-start window.
  - Each entry carries `name` (the real symbol name when one exists, `sub_<address>` otherwise), `address`, `size` and `source`. Addresses already claimed by a symbol bucket enrich the existing entry with the exact unwind size when its size was unknown.
- **`function_discovery`**: summary of the merge; `sources` (per-source counts) and `merged_count` (addresses that were genuinely new, i.e. not claimed by any symbol bucket).

Entries whose addresses already appear in the symbol-driven buckets never replace or duplicate them; only genuinely new addresses are appended to `functions` (with `"discovered": true`, `size` 0). Call-site promotion, the prologue scan and PE `.pdata` gap discovery (see the disassembly docs) record their additions in `discovered_functions` with `source: "callsite"`, `"prologue"` and `"pdata-gap"`.

On ELF, `function_extent` records the size reconciliation that follows the merge (see `docs/DISASSEMBLE.md`, "Function extents"): `sizes_rejected` (impossible sizes dropped), `sizes_corrected` (sizes replaced by a higher-precedence source) and `entries_checked`. The first two are also surfaced in `analysis_coverage.functions`. On Mach-O the block counts the functions that were cut back to the next known start in `sizes_corrected`.

### `stubbed_functions` and `tls_certificate_check` (ELF)

`stubbed_functions` is present for every ELF file and needs no disassembly. It
lists functions whose first instructions only set the return register to a
constant and return (or only return), although the unwind table still
describes a longer function. Compilers drop code that cannot be reached and
shorten the unwind record with it, so the combination points to machine code
edited after the build. arm64, x86-64 and 32-bit Arm (Thumb and ARM) are read.

- `assessed`: `true`, `"partial"` (32-bit Arm) or `false`. Only `true` with a `count` of 0 means that every function with an unwind record was looked at.
- `reason`: why the assessment is partial or missing: `architecture_not_supported`, `no_loaded_code` (kernel modules, object files, detached debug files), `no_unwind_table` (Go, for example), `unreadable_unwind_table`, `arm32_unwind_table_has_no_extents` or `unreadable_file`.
- `functions_checked`, `count`: function starts looked at, and stubbed functions found. `count` is never capped.
- `functions`: at most 64 records, with `truncated` saying whether some were left out. Each has `name`, `address`, `extent_size` (bytes the unwind record covers), `extent_exact`, `entry_size` (bytes of the returning sequence), `returned_constant` (unsigned, at the width the instruction writes; null for a bare return), `evidence` and, when only padding follows the entry, `body_erased`.
  - `frame_never_built`: the unwind record has the stack frame in place within the bytes that now return, or, on 32-bit Arm, says that the function saves registers.
  - `unreachable_body`: the record has no frame that early, but at least 16 bytes of code follow that no other function start, symbol, relocated pointer or direct branch enters.
- `excluded` (optional): entries that return at once but were not reported, counted by reason: `second_entry_point`, `symbol_smaller_than_extent`, `entered_by_branch`, `only_padding_follows`.
- `entries_not_assessed` (optional): entries that return at once whose unwind record could not settle the question.

The 32-bit Arm table (`.ARM.exidx`) stores function starts and no lengths, and
linkers fold neighbours with the same unwind word into one row. `extent_size`
is therefore the distance to the next known start (`extent_exact` is false),
only functions whose row describes saved registers are claimed, and a folded
function is seen only when a symbol or a relocated function pointer names it.

`tls_certificate_check` appears when the file contains both of the strings
`ssl_client` and `ssl_server`. It answers for BoringSSL's session certificate
verification, found without symbols as the member of a method table (at least
four consecutive relocated function pointers) whose body refers to both
strings.

- `state`: `present` (found, and its entry is not a stub), `stubbed` (found, and listed by `stubbed_functions`), `not_found` or `not_assessed`. `present` does not say that the check is correct, and `not_found` does not say that it is missing.
- `reason`: for `not_found`, `no_function_references_both_strings` (also the result when a patch overwrote the whole body) or `referencing_function_not_in_a_method_table` (OpenSSL); for `not_assessed`, the reason of `stubbed_functions`, `android_packed_relocations_undecoded`, or `entry_returns_but_stub_not_confirmed`.
- `evidence`, `functions`, `function_count`: how the function was recognised, and at most eight records of `{address, state, table_slot, table_run_length, returned_constant?}`.
- `stubbed_method_table_members`, `stubbed_method_table_member_count` (with `not_found` only): stubbed functions that some method table points to. One of them may be the overwritten check, which the file no longer shows.

Neither block can see hooks installed at run time, an edit past a function's
entry, or a changed caller.

### Embedded library identification (`embedded_libraries`)

ELF, PE and Mach-O. One record per embedded library or runtime that leaves no
version banner for the banner layer to read, from `blint/lib/embedded_ident.py`.
The key is absent when nothing matched, which never means "verified absent":

```json
{
  "library": "brotli",
  "purl": "pkg:generic/brotli?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2Fgoogle%2Fbrotli",
  "evidence": [
    {
      "what": "BrotliDecoderErrorString error-name table (prefixed names)",
      "where": "strings",
      "value": "_ERROR_FORMAT_EXUBERANT_NIBBLE, _ERROR_FORMAT_EXUBERANT_META_NIBBLE, ..."
    },
    {
      "what": "CVE-2026-111497 fix marker (google/brotli 0ed4268)",
      "where": "strings",
      "value": "_ERROR_FORMAT_BLOCK_SWITCH absent"
    }
  ],
  "properties": {
    "brotli_block_switch_fix": "absent",
    "brotli_error_table": "prefixed"
  }
}
```

- `library`: `brotli` (the google/brotli C decoder) or `dotnet-runtime` (a .NET
  runtime pack native library, the JIT, or the `dotnet` muxer or an apphost).
- `purl`: the library the file embeds, shared by every file that embeds it.
  The brotli purl is cdxgen's identity for the decoder.
- `version` and `cpe`: present only when exact evidence names the version.
  Brotli records are never versioned: the decoder stores its version as an
  immediate, not as data.
- `properties`: describe this file's copy, so the SBOM puts them on the file's
  own component; see the
  [embedded library properties](CUSTOM_PROPERTIES.md#embedded-library-properties).
  `brotli_error_table` is `prefixed`, `bare`, `constant` (Node.js's
  `BROTLI_DECODER_ERROR_FORMAT_*` names beside the decoder, where lld `-O2`
  merged the decoder's names into them) or `none` (the API or the decoding
  tables alone). A universal Mach-O adds `brotli_slice_fix_states`.
- The strings are read as whole NUL-terminated C strings from the
  string-bearing sections (PE `.rsrc` excepted), so the decoder's own table is
  told apart from Node.js's `BROTLI_DECODER_ERROR_*` constant names, and a
  prefixed name is never read as its bare form. Each name is counted, so two
  copies of the table of which only one carries `BLOCK_SWITCH` read `absent`.
- The Rust port (`brotli-decompressor`), which defines the same C API and
  carries the same tables but is not affected, is recognised by its crate name
  and never reported; nor are the tables in a Go binary.

### Runtime identity strings (`identity_strings`)

ELF, PE and Mach-O. Node.js release URLs and inspector strings, and the
version strings of other runtimes that carry Node.js's URLs (Bun, Deno), found
on the section bytes but missing from `strings`. A large Mach-O or PE holds more
strings than `strings` keeps (50,000), and the identity string can sit past that
cap. The banner layer reads these together with `strings`. Absent when every
such string is already in `strings`.

### Framework and runtime identification (`frameworks`, ELF only)

One record per identified framework or runtime, emitted only when evidence
named in `blint/lib/framework_ident.py` matches (rule 38): a file name alone
is a _hint_, never a component. The key is absent when no evidence matched
(ELF) or the pass never ran (non-ELF) - both read as "no framework
evidence", never as "verified not a framework":

```json
{
  "framework": "ndk-libcxx",
  "version": "r26-canary",
  "evidence": [
    {
      "what": ".note.android.ident NDK version",
      "where": "notes",
      "value": "r26-canary"
    }
  ],
  "hints": [],
  "static": false
}
```

- `version` is present only when the named evidence pins one; hashes that
  no published table maps to a version are reported as hashes in `evidence`.
- The Flutter engine embeds its own revision and its Skia revision as bare
  40-character strings. `blint/data/flutter_engines.json` maps every engine
  revision in Flutter's published release lists to its releases and to the
  `skia_revision` of its `DEPS` file, and
  `tests/scripts/generate_flutter_engines.py` regenerates it. A known engine
  revision is labelled `Flutter engine revision`. When one release ships it,
  that release is the `version`. When several do (3.41.0 and 3.41.1 share an
  engine), there is no `version` and the evidence lists the candidates. A
  known Skia revision is labelled too and becomes a nested `skia` record
  whose version is the commit. Any other hash stays in the unlabelled entry
  and gives no version: a release newer than the table, a build from the main
  branch or a private engine. The Dart version never stands in for the
  Flutter one, because several releases share it.
- Engines before Flutter 3.24 export no `InternalFlutterGpu_*` names. They
  are identified when a released engine revision and that engine's own Skia
  revision are both embedded, which holds back to 1.12. The 1.0.0 engine
  embeds neither and is not identified.
- `static: true` marks a framework found inside a host library (a nested
  identification, carried in the host record's `nested` list).
- TLS grades (H4/J2): OpenSSL is identified by the `OPENSSL_VERSION_TEXT`
  banner (versioned; replace-grade only under a `libcrypto.so` SONAME, a
  static copy elsewhere), or banner-less by exported `ossl_*` names (static,
  versionless). OpenSSL's shared libcrypto hides that internal namespace, so
  exporting it means a static copy (realm-core's inside `librealm-jni.so`);
  BoringSSL has none. BoringSSL keeps its three H4 grades (provider replace,
  re-exported static copy, hint-only strings).
- In `blint sbom` on Android apps, a replace-grade identification takes
  over the library file's component slot (`pkg:generic/android-ndk/libcxx@`
  for the NDK C++ runtime, for example), keeping the file's provenance
  properties and adding one `blint:identification:evidence` property
  per evidence entry plus `blint:hint:file_name`. Files that merely bundle
  a framework statically keep their own component: a copy with exact
  evidence (the Dart VM, Skia and BoringSSL inside `libflutter.so`, or a
  re-exported `BORINGSSL_*` surface) is a child component whose bom-ref is
  scoped by the host's, and weaker evidence is a
  `blint:identification:<framework>` property. App-level facts ride the
  parent application component as properties (`blint:ndk_versions`: the
  distinct NDK note versions per ABI, per ground rule 36;
  `blint:hermes_bytecode_version`: the Hermes bytecode header version of
  each bundle).

- An ELF file scanned on its own (`blint sbom -i <dir>`) keeps its
  `pkg:generic/<file name>` component and depends on the framework's
  component, which has the same nested children as in an app and no `abi`
  qualifier. In an app the library is known only through the app, so the
  framework can take its place; here the file is what was scanned, and
  replacing it would change the bom-ref that names it. OpenSSL, BoringSSL and
  NSS records make no framework component on this path. The crypto inventory
  and the vendored-banner layer report those libraries, and they do not take
  the banner of the headers a program was compiled against for a library it
  carries.

The committed evidence fixtures (`tests/data/android/<framework>-evidence.json`)
carry the corpus side of every detector, with the extracting command and the
llvm oracle read recorded in each file.

### blintdb identification of Android native libraries (`--use-blintdb`)

With `--use-blintdb`, every native library of an Android app (one call per
unique sha256) is matched against the local blintdb through the same
`detect_binaries_utilized` the standalone binary path uses
(`blint/lib/android_blintdb.py`, A6.3). A match is symbol evidence, not
identity, and lands in the SBOM in one of three shapes:

- **Nested (the default):** a static copy inside a host library becomes a
  child component of the host's, bom-ref scoped by the host's
  (`<host purl>|<child purl>`), purl from the database row's project
  identity with the artifact-derived version and the ABI qualifier.
- **Replace:** only when the host structurally _is_ the project's library;
  its declared `DT_SONAME` equals one of the project's own library names in
  the database (the same SONAME rule the NDK libc++ and BoringSSL provider
  identifications use). A file name alone is a hint.
- **Dropped:** a framework identification for the same bytes wins. A
  BoringSSL record contradicts an `openssl` match; an OpenSSL or NSS record
  duplicates the match for its own project, which the APK path already
  emits. Drops are counted in the host's
  `blint:blintdb:superseded_by_framework` property (`<framework>:<project>`).
  The standalone binary path emits no TLS framework component, so there only a
  contradiction drops a match (`internal:blintdb_superseded_by_framework`).
- **Refused:** an `openssl` match on a host whose SONAME is `libcrypto.so`
  or `libssl.so` (vendor-prefixed ones included) needs one of OpenSSL 3's
  own names among its dynamic symbols, defined or imported: the public
  `OSSL_*` API or the internal `ossl_*` namespace. BoringSSL shares the rest
  of the `SSL_*`/`EVP_*` API, and none of the 78 tier-0 BoringSSL
  `libcrypto.so`/`libssl.so` files carries either namespace; OpenSSL 3.6.2's
  `libssl.so` defines 5 `OSSL_*` names and imports 45. The refusal is
  counted in `blint:blintdb:refused_provider_shape`
  (`internal:blintdb_refused_provider_shape` on the standalone path).

Component versions come from the artifact, never from the database row (the
row carries the vcpkg port's version; the corpus OsmAnd ships PROJ 8.2.0
against a 9.8.1 row). The strings are read under one rule table,
`blint.lib.banners.VERSION_RULES`, shared with the standalone vendored-banner
layer; each rule names the upstream file that defines its string. The
banner rules (zlib's `deflate_copyright`/`inflate_copyright`, Lua's
`LUA_COPYRIGHT`, OpenSSL's `OPENSSL_VERSION_TEXT`, curl's `curl_version()`,
expat's `XML_ExpatVersion()`, libpng's `PNG_HEADER_VERSION_STRING`) name the
library in the string. The others only date a project the match already
identified: `libopus x.y.z` (libopus `celt/celt.c`), PROJ's `pj_release`
(`src/release.cpp`), SQLite's `SQLITE_SOURCE_ID` date mapped through
sqlite.org's `chronology.html`, and the bare `ZSTD_VERSION_STRING`,
`PNG_LIBPNG_VER_STRING` and `SENTRY_SDK_VERSION`, each accepted only as the
artifact's single distinct bare version. Named strings are read before bare
ones, and named strings that disagree leave the component versionless, as
do several bare candidates. The database row's purl is recorded as the
`blint:blintdb:project_purl` property.

Matched components carry `blint:identification:evidence` entries naming the
symbol match (count and sample) and the version evidence, plus
`blint:blintdb:score`, and on a replace `blint:blintdb:soname_match` (the
host SONAME and the project's library names it equals). A child's `abi`
qualifier lists only the ABIs whose copy matched. The committed evidence fixture
(`tests/data/android/blintdb-zstd-evidence.json`) carries both sides of the
R1 match: the vcpkg build's symbol names (llvm-nm) and the corpus library's
exported symbols (llvm-nm -D), with the extracting commands recorded.

---

## Build and Dependency Information

These attributes provide insight into the toolchain, programming language, and third-party libraries used to create the binary. This is critical for Supply Chain Security and vulnerability analysis.

### `build_info`

This object summarizes key information about the toolchain and primary language used to compile the binary.

| Property           | Description                                                                                                                                                                                                                                                                                                   | Use Case                                                                                                                       |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `language`         | The primary programming language detected (e.g., `Go`, `Rust`, `.NET`). This is inferred from language-specific sections or symbols.                                                                                                                                                                          | Guides the reverse engineering process by setting expectations for runtime behavior, calling conventions, and data structures. |
| `go_version`       | If the language is Go, the Go toolchain version copied from `go_formulation.go_version` (e.g. `go1.27.1`), read length-prefixed from the raw buildinfo blob. **Absent** when the version cannot be recovered (e.g. a pre-1.18 pointer-layout buildinfo or a truncated blob) rather than set to a placeholder. | Checking against known vulnerabilities in specific versions of the Go compiler or standard library.                            |
| `linker_version`   | The version of the linker program (e.g., from `ld` or `link.exe`) that produced the final executable, if this information is present in the binary.                                                                                                                                                           | Can help fingerprint the build environment (e.g., a specific Linux distribution or version of Visual Studio).                  |
| `compiler_version` | The compiler identification string, often extracted from the `.comment` section in ELF files (e.g., `GCC: (Ubuntu 11.2.0-19ubuntu1) 11.2.0`).                                                                                                                                                                 | Precisely identifies the compiler and its version, which is useful for tracking toolchain vulnerabilities.                     |

### `*_dependencies`

These attributes provide detailed lists of third-party libraries and packages compiled into the binary.

| Attribute             | Description                                                                                                                                                                                                                                                         | Use Case                                                                                                                                                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `go_dependencies`     | A list of Go packages used to build the binary, extracted from the embedded `.go.buildinfo` section. Includes package names, exact versions, and checksums (`h1:` hashes). A module that a `replace` directive replaced also has a `replace` object, see [`go_dependencies` replacements](#replaced-go-modules).                                                                                          | **Gold Standard for SCA.** Allows for precise identification of Go libraries and their versions, enabling direct mapping to known vulnerabilities (CVEs) in those packages.                                                                    |
| `rust_dependencies`   | A list of the Rust crates in the binary. The crates of the `.dep-v0` section, which `cargo auditable` writes, come first with their name, version, source, kind and dependencies (positions in this list). `transitive` is `true` for a crate that the package of the program needs only through another crate. The crates that only the source paths of panic messages name follow. `evidence` is a list with `cargo-auditable`, `source-path` or both, `source_path` is the directory of the crate's sources as the binary names it, and `standard_library` is `true` for a crate that only the standard library uses. | Similar to Go, this enables precise SCA for Rust applications, mapping crates to known CVEs. **Limitation**: Without the section the list is incomplete, see [Rust crate properties](CUSTOM_PROPERTIES.md#rust-crate-properties). |
| `rust_package`        | The package the program was built from, with name, version and source, as `cargo auditable` names it. Missing without one root package. | Names the program in terms of its source, which the file name need not do. |
| `rust_crate_list`     | `embedded` when the program has the list of `cargo auditable`, `partial` when its crates are known from source paths alone. Missing for other programs. | Tells whether the crates above are the whole list. |
| `dotnet_dependencies` | A structured list of NuGet packages and their versions, extracted from the `deps.json` manifest: read from the bundle of a single-file program (ELF, Mach-O and PE) at the position its header names, embedded in the overlay of other PE and ELF files, or read from the `<stem>.deps.json` file a framework-dependent build keeps beside the binary (`app.dll`/`app`/`app.exe` beside `app.deps.json`), for every binary that carries .NET evidence (CLI metadata, a bundle/apphost shape, or an embedded `dotnet-runtime` host record). | Provides precise SCA for .NET applications, allowing for vulnerability mapping, for self-contained and framework-dependent builds alike. **Limitation**: the sibling file is read only when its stem matches the binary exactly; a manifest belonging to another application in the same directory is not picked up by a differently-named binary. |
| `dotnet_dependencies_source` | `single_file_bundle` when `dotnet_dependencies` was read from the bundle inside a single-file program, `sibling_file` when it came from the `<stem>.deps.json` beside the binary rather than from the binary's own bytes. A PE bundle is also recorded as `dotnet.shape.deps_json_source`; the embedded-overlay source records nothing. | Distinguishes manifest evidence that lives outside the binary, which matters when the file is moved without its sibling. |
| `graalvm_sbom` | The CycloneDX document a GraalVM native image embeds behind its global `sbom` and `sbom_length` symbols, present on images built with `quarkus.cyclonedx.embedded.enabled` or Oracle GraalVM's `--enable-sbom`. The payload is gzip-compressed CycloneDX JSON; `sbom_length` is an 8-byte little-endian unsigned integer at its own symbol's address. The reader keeps both reads inside the mapped region that holds each symbol, refuses a stored or decompressed size over 32 MiB, and accepts only a JSON object whose `bomFormat` is `CycloneDX`. In SBOM mode every component in this document with a purl, nested ones included, becomes an SBOM component with an `internal:embedded_sbom` property and its original scope (Quarkus marks build-time libraries `excluded`); the document's `metadata` is never copied. | Dependency inventory straight from the build, for the JVM components a native image carries, which symbol matching alone cannot name. Absent (the key holds `null`) when either symbol is missing, the declared size lies past the mapping or over a cap, the payload is not gzip, or the JSON is not CycloneDX; the absence is never an error. |
| `import_dependencies` | A structured graph detailing which shared libraries (`.dll`, `.so`, `.dylib`) are imported by the main binary and which specific symbols are used from each library. See [Symbol attribution](#symbol-attribution) for what the attribution is based on per format. | Provides a clear, high-level view of runtime dependencies. Helps identify the use of sensitive APIs (e.g., crypto, networking) and from which library they originate. This is a foundational element for behavior analysis.                    |

### Replaced Go modules

A `=>` line in the build information follows the `dep` line of a module that a `replace` directive replaced, and names what was compiled in instead. The entry in `go_dependencies` keeps the original module as its key, with the `version` of the `dep` line and a null `hash`, and gains a `replace` object. A reader that wants to know which code is in the program has to use `replace` when it is there:

```json
{
  "rsc.io/quote": {
    "version": "v1.5.2",
    "hash": null,
    "replace": { "path": "rsc.io/quote", "version": "v1.5.1", "hash": "h1:ptSemFtf...", "local": false }
  },
  "example.com/lib": {
    "version": "v1.2.3",
    "hash": null,
    "replace": { "path": "../lib", "version": null, "hash": null, "local": true }
  }
}
```

`local` is true when the replacement is a directory, which Go writes with the version `(devel)`. A directory has no published version, so `version` and `hash` are null. `path` is kept only when it is relative to the main module. An absolute path belongs to the machine that built the program, so `path` is null then. A dependency whose `=>` line names nothing is left out, because the line proves that the module on the `dep` line was not compiled in.

### `go_formulation`

Companion to `go_dependencies`: the Go build's own description of itself, parsed from the embedded buildinfo (`.go.buildinfo` on ELF, `__go_buildinfo` on Mach-O, a `.data` section scan on PE). A flat object:

- `go_version` is the Go toolchain version (e.g. `"go1.27.1"`, `devel …` strings keep their full shape, e.g. `"go1.26.4-X:jsonv2"`). It is read at the byte level from the raw buildinfo blob: the 32-byte `\xff Go buildinf:` header, then the uvarint-length-prefixed version string exactly as laid out by `go/src/debug/buildinfo` (inline since Go 1.18; observed on go1.26.4/1.26.5/1.27.0/1.27.1 builds, on ELF, Mach-O and PE alike), so it cannot be confused with module paths that merely contain a `go` token. On pre-1.18 pointer-layout buildinfo the version lives outside the blob and `go_version` stays **absent**; absent, not a placeholder, is the contract for "not determined".
- `path` and `module` come from the same byte-level blob read, not from the NUL-stripped text: after the version, the blob carries the modinfo string framed by 16-byte sentinels (`cmd/go/internal/modload`'s `infoStart`/`infoEnd`), and inside that frame the lines are tab-separated exactly as `go/src/runtime/debug.ParseBuildInfo` expects. `path` is the single field of the `path` line; `module` is the **name column only** of the `mod` line; the version and `h1:` hash columns are real data, not part of the module identity, and never appear in the value. A dependency whose name ends in `path` (e.g. `…/jsonpath`) cannot leak into `path`, because lines are anchored on their `keyword\t` prefix rather than matched as substrings. When the blob cannot be read (pre-1.18 layout, truncation, failed sentinel check), both keys are **absent**; never a partial or concatenated string. A module-less build (`go build main.go`) reports `"path": "command-line-arguments"` and no `module` key at all.
- `module_replacement` is present when the main module itself was replaced, which happens when a program of a dependency is built from another module. It is `<module>@<version>` for a published replacement and `local` for a directory. `module` keeps the name from the `mod` line.
- One entry per `build KEY=VALUE` setting with `-` stripped from the key (e.g. `-buildmode=exe` → `"buildmode": "exe"`, `-compiler=gc` → `"compiler": "gc"`, while environment-style keys keep their spelling: `"CGO_ENABLED": "1"`, `"GOARCH": "arm64"`). The value is cut at the **first** `=`, so values that themselves contain `=` survive whole; `DefaultGODEBUG=tracebacklabels=0,x509sslcertoverrideplatform=0` is stored in full (observed on `gh` 2.100.0).
- The key is present on every binary parsed by the ELF/PE/Mach-O readers, `{}` for non-Go binaries (observed `{}` on `/bin/ls`), so an empty object means "not a Go binary or no readable buildinfo", not "Go with no build settings". On PE the blob (magic, version, framed modinfo) is located by searching the whole `.data` section, since the modinfo string can be larger than the text window used by the fallback; `go_dependencies` and `build` settings are also recovered from that full-section blob read.

---

### Build records (`build_records`, ELF only)

What the toolchain wrote about its own build, read from the records that
compilers and linkers leave: the annobin notes of `.gnu.build.attributes`
(the classic `GA<type><attribute>` notes: the type is `*` numeric, `$`
string, `+` or `!` for a true or false boolean, the attribute a
predefined id byte 1 to 8 or a NUL-terminated name, a numeric value
follows as little-endian bytes and a string value as text, and the
description is empty or the start and end address of the covered range,
each of the ELF class's address size and in the file's byte order) and of
`.annobin.notes` (the newer `CODE:value[ filename]` string notes), the
`.GCC.command.line` switches of `-frecord-gcc-switches` and
`-frecord-command-line`, the `DW_AT_producer` switches and
`DW_AT_language` of every compile unit (from the debug-information
reader, without it a units-only read of the DWARF), the `.comment`
section, and the Go build settings of `go_formulation` (`race`, `msan`,
`asan`, `buildmode`, `CGO_ENABLED`, `compiler`). LIEF's note reader cannot
parse the build-attribute layout, so the note sections are parsed directly.
A producer that comes back as a bare number is a reference into the string
pool of a dwz alternate file, the shape of Fedora's compressed debuginfo,
and is resolved through the `.gnu_debugaltlink` file when the corpus or
debug directory holds it; the link must be a relative path that stays in
the file's own directory or the `.dwz` directory of its debug tree, and
the linked file's build-id must be the one the link names. Without a file
that passes both checks the producer stays unset rather than guessed.

- `sources` lists the record kinds found (`annobin_notes`,
  `gcc_command_line`, `comment`, `dwarf_producers`,
  `gnu_property_note` for an x86 GNU property note,
  `go_build_settings`); an empty list means the binary records nothing.
- `annobin` holds the parsed notes when any exist: `notes` (the classic
  entries, each `{type: open|func, name, kind: numeric|bool|string,
  setting?, value?, ranges?}`) and `string_notes` (each `{code, value,
  fact?, file?}`, the known codes mapped to their fact:
  `FL` fortify level, `GA` glibcxx assertions,
  `PI` pic, `SP` stack protector, `SC` stack clash,
  `SE` short enums, `FP` frame pointer, `iS` i686 stack realign, `aB`
  aarch64 BTI, `aA`/`pA`/`xA` ABI names, `PF` profiling).
- `annobin.note_count` counts the classic entries when any exist. The
  `summary` block beside `facts` carries `gcc_command_line` (the
  `.GCC.command.line` string, when one was read) and `producer_compilers`
  (the distinct DWARF producer compiler names).
- `compile_units` is one record per compile unit: `{name, language,
  language_code?, producer?, switches?}`, `switches` the hardening
  switches the producer string carries.
- `go_build_settings` repeats the safety-relevant Go build settings
  found, so a Go binary's `-race`, `-msan` and `-asan` answers sit
  beside the other records.
- `summary.facts` is the per-binary answer, one entry per mitigation:
  `fortify` (level 0 to 3), `stack_protector` (`none` to `explicit`,
  or `present` from the canary symbols), `stack_clash`, `cf_protection`
  (`none`, `branch`, `return`, `full`), `pic`, `pie`,
  `glibcxx_assertions`, `auto_var_init` (`zero`, `pattern`,
  `uninitialized` or the pattern-store code trace), `flex_arrays`,
  `hardened` (only a record that names `-fhardened` asserts it; the
  expanded constituent set is not inferred) and `optimization`. Each
  entry is `{value, source, origin?, detail?}` where `source` is
  `record` (a build record says so), `code` (the instructions or
  symbols show it) or `not determined` (nothing said either way). A
  value is stated only when every record that speaks to the fact
  agrees; when records state different values the fact is `not
  determined` and `detail.conflicting_values` maps each value to the
  records that stated it, and when several records agree `origin` is
  the first and `detail.origins` lists all. A binary with no records
  reports `not determined` and never `off`: only a record may say a
  mitigation was absent. `origin` names the record kind that answered
  (`annobin_strings`, `annobin_notes`, `gcc_command_line`,
  `producer_switches`, `gnu_property_note`, `elf_type`,
  `canary_symbols`, `pattern_stores`, `probe_protected`,
  `probe_partial`).
  The switches (from each `.GCC.command.line` string, kept apart per
  compilation, and each `DW_AT_producer`) are read in order like a
  compiler command line: the last switch of a kind wins, `-U` cancels an
  earlier `-D` of the same macro (`fortify` 0), a `-fno-` form cancels
  its positive form and a bare `-O` is `-O1`. `cf_protection` also
  reads the x86 GNU property note: a note that exists and carries no
  IBT or SHSTK bit records `none` for the linked output (the linker
  ANDs the bits of every input), while no note records nothing. Annobin's
  own cf-protection and `GW` option-word values are not mapped, because
  their encodings were not verified. `pie` is stated only from the
  linker's own computed answer: a shared object is neither PIE nor
  non-PIE and reads `not determined`.
- `summary.conflicts` lists every fact the records disagree on, per
  source, as the value counts. Records from objects built with
  different flags (a glibc start file beside the program's own
  objects) disagree routinely; those facts stay `not determined`.

---

---

### `languages`, `language_checks`, `cross_language_calls` and `bundled_allocators`

These four fields record the language facts of a native binary without
changing `build_info.language`, which keeps its existing values.

`languages` has four maps. `functions` counts the attributed functions per
language (`C`, `C++`, `Objective-C`, `Objective-C++`, `Rust`, `Go`, `Swift`,
`Zig`, `D`, `Nim`, `Mojo`, `.NET` and `unknown`), `code_bytes` sums their
sizes, `evidence_counts` counts the evidence each attribution read (`dwarf`,
`pclntab`, `mangling`, `runtime marker`, `producer`, `none`), and `markers`
lists the runtime marker symbols, sections or producer records found (for
example `rust-runtime` with `rust_eh_personality` or `__rust_alloc`,
`swift-sections` with `__swift5_types`, `wasm-producers` with `Rust`, or
`dotnet` for a managed assembly).

Evidence is read strongest first. The compile unit's `DW_AT_language` comes
first when `--debug-info` read the DWARF; every code of the DWARF 5 table
and the dwarfstd.org registry that names a listed language is mapped (the
C and C++ dialect codes, `DW_LANG_Zig`, `DW_LANG_Mojo`, `DW_LANG_Nim`,
`DW_LANG_C_sharp` as `.NET`, and the vendor `DW_LANG_Rust_old`), and a unit
whose producer is `zig <version>` is Zig, because Zig's LLVM backend writes
`DW_LANG_C99`. Assembly and unlisted codes leave the decision to the next
source. Go's pclntab comes next; it survives stripping and is read for every
table version (go1.2, go1.16, go1.18 and go1.20 headers) in either byte
order. Symbol mangling follows, read from the linkage name (the Mach-O and
PE metadata keep only demangled names, so the parsed object's own symbols
supply it) after the one leading underscore Mach-O and 32-bit x86 PE add to
C-level names is removed: Itanium `_Z` with a valid encoding start, MSVC
`?`, Rust legacy (an exact `_ZN...17h<hash>E` nested name with nothing
after the `E` but an LLVM suffix) and v0 `_R`, Swift `$s`, `_T0` and `_Tt`
class names, D `_D` names the D grammar accepts, Nim 2
`<name>__<module>_u<n>`, and Zig module paths. Runtime markers come next,
then a WASM producers section that names one language for the module's
still unknown functions. A function with no evidence is counted as
`unknown`, never as C; a stripped WASM module whose producers section is
gone stays `unknown`.

`language_checks` is present only when the binary carries Rust or Go code
with facts to report. Its `rust` object is present when disassembly resolved
at least one Rust panic call: `overflow_checks` and `bounds_checks` state
whether the code calls the `core::panicking::panic_const_*_overflow` family
and `panic_bounds_check` / `slice_index_*_fail`, with
`overflow_panic_functions` and `bounds_panic_functions` naming up to eight
of the resolved call targets and `evidence` fixed to `calls`. A defined or
exported panic symbol that no call reaches does not count, and without a
listing the Rust block is absent rather than inferred from symbols. Its `go`
object states for each of `race`, `msan` and `asan` both `build_setting`
(true when the build info records `-race=true`, `-msan=true` or
`-asan=true`, read through `go_formulation`) and `runtime_function`
(whether `runtime.racefuncenter`, `runtime.msanread` or `runtime.asanread`
is named by the symbol tables or the Go pclntab), plus `cgo_enabled` from
the build settings.

`cross_language_calls` is a list present only when disassembly produced a
listing with a crossing. Each entry has `caller` (the caller's demangled or
pclntab name), `caller_language`, `callee`, `callee_language`, `address`
(the call instruction) and, for a Go call through cgo, `via`
(`cgo (<runtime function>)`) with the reached C wrapper in `callee`; an
older cgo marker form also carries `c_function`. The list is computed from
the disassembled call targets: a branch that lands inside the caller is not
a call, and a register-carried target the disassembler only guessed is not
used (a rip-relative slot is). A callee counts when it is C, C++,
Objective-C or Zig (the libc a zig-linked binary carries is Zig code, which
keeps no checks in release builds); a callee defined in the binary counts
only when its own evidence names one of these, so a statically linked C
function without debug information or mangling is not a crossing. An
imported callee is classified from its linkage name (`raw_name` on the
imported symbol entry), so a Swift stdlib import such as
`$ss5ErrorP5_codeSivgTj` is Swift even though the Mach-O metadata shows it
demangled, and a language runtime's own entry points (`swift_allocError`,
`__rust_alloc`) belong to that language rather than to C. A stripped binary
names less, and with no usable listing the field is omitted rather than
guessed.

`bundled_allocators` is a list, present only when a bundled allocator's
symbol or string evidence was found. Each entry has `name` (Scudo,
hardened_malloc, PartitionAlloc, mimalloc, jemalloc, tcmalloc), `evidence`
(`symbols` or `strings`, the latter weak), up to eight `symbols` and up to
four `strings` that matched. A symbol matches when its name, without the
format's underscore, a library prefix or an ELF version, is one of the
allocator's own function names (`mi_malloc`, `je_mallocx`, `tc_new`, ...)
or carries its C++ namespace or the `_rjem_` prefix of tikv-jemallocator;
a name that merely contains one (`semi_free`) does not.

## Derived and Analytical Attributes

This is where blint provides the most value, by interpreting low-level data and presenting high-level security and compositional insights.

### `callgraph` (optional, requires `--disassemble`)

When disassembly output is available, blint derives a deterministic top-level callgraph:

- `version`: Schema version for downstream compatibility.
- `node_count` / `edge_count`: Number of internal nodes and internal edges.
- `nodes`: Stable list of functions with `{id, key, name, address, aliases}` where `aliases` includes other names sharing the same entry address.
- `edges`: Internal call edges as `{src, dst, count, kind, confidence}` where `kind` is one of `direct`, `tailcall`, `indirect_hint`.
- `external`: Unresolved or ambiguous call targets as `{src, target, count, reason, confidence}`, plus `library` when the target can be attributed to the library that supplies it.
- `external_attribution_sources` / `attributed_external_count`: What the library attribution was based on, and how many external edges carry one.

Notes:

- The graph includes direct edges, tail-call approximations, and register-tracked indirect hints.
- `confidence` indicates edge trust level (`high`, `medium`, `low`) for analyst triage.
- Duplicate call instructions are preserved via edge `count`.
- Address/name collisions and misses are surfaced in `external` with reason buckets such as `ambiguous_address`, `ambiguous_name`, and `address_space_miss`.
- An external edge carries a `library` only when the resolver recovered a symbol name for the target and that name is a known import. Edges whose target is a register-indirect operand cannot be attributed, so `library` is absent on most of them. Where it is present, `confidence` is raised from `low` to `medium`: the target is still unresolved as an internal edge, but the library it reaches is evidence rather than a guess.
- Same-address symbol aliases are collapsed into a canonical node to reduce false ambiguity while preserving alias visibility.

For WASM binaries the same payload is produced by converting the `wasm_tools` static call graph instead of disassembly, so the callgraph export flags work for `.wasm` inputs under `--disassemble` too. Differences from the native graph:

- Imported host functions become `external` targets with reason `import` (e.g. `wasi_snapshot_preview1.fd_write`) rather than nodes; the nodes are the locally defined functions.
- Edge `kind` keeps the upstream semantics: `direct` edges are exact, `indirect-approx` (element-segment over-approximation for `call_indirect`) and `typed-approx` (signature-based approximation for `call_ref`) are candidates, and only `direct` edges carry `high` confidence.
- Call sites to the same target collapse into edge `count`; node `key` uses the function body offset as its address.

### `exception_tables` (ELF, requires `--disassemble`)

What blint read from the C++ exception tables (`.gcc_except_table`) of an x86-64, i386 or AArch64 file: `table_count` (the functions or function parts that name a table) and `landing_pad_count` (the distinct landing pads in them). `unread_table_count` is added when tables could not be read to their end, because of damage or a form that is not supported, and landing pads may be missing then. The pads themselves are in the `cfg` of each function, described in `docs/DISASSEMBLE.md`. The key is absent when the file has no such table.

### `import_call_addresses` (Mach-O, requires `--disassemble`)

A top-level dict mapping Mach-O import landing addresses to the imported symbol's name, built once when disassembly starts (`blint/lib/disassembler.py::build_macho_import_address_map`). Mach-O has no ELF-style PLT/GOT relocations, so imported calls would otherwise land on anonymous `sub_*` stub nodes; this table is what lets the callgraph builder classify such calls as external import edges instead of misattributing them to whichever internal function happens to span the slot address (the mechanism the Swift-symbols note above refers to).

- Two address families are covered: dyld binding-table slots (`__got` and the lazy/non-lazy symbol-pointer sections) and `__stubs` entries (indexed through the indirect symbol table via the section's `reserved1`/`reserved2`).
- A COFF object has the same table under `coff_layout.import_slots`, because its keys are synthetic addresses.
- Keys are hex virtual-address strings; values are demangled symbol names. Observed on `/bin/ls` (175 entries), e.g. `"0x100005000": "__DefaultRuneLocale"`, and on `/usr/bin/log` (793 entries), where the C++ mangled binding `__ZNSt3__112__next_primeEm` appears as `"0x100037340": "std::__1::__next_prime(unsigned long)"`.
- The key appears only for Mach-O inputs, and only when disassembly runs; without `--disassemble` it is absent (not empty). An empty dict would mean a Mach-O with no bindings and no stubs: distinct from the key never having been built. ELF needs no such table: imported names are resolved from GOT/PLT relocations directly.
- The callgraph's `external` edges consume it: a call target that lands on a known slot is a call out to a dynamic library, never an internal edge, and the recovered name is what makes the edge's `library` attribution (and its confidence raise from `low` to `medium`) possible.

### `abi_analysis`

ELF only. Describes the runtime the binary requires and the ABI features that constrain where it can be deployed. Every value is derived from the _imported_ symbols, not from the version definition table, because a version node appearing in `.gnu.version_r` does not mean any symbol binds to it.

| Property                                  | Description                                                                                                                                                                                                                                                                                                                                                                                                                              |
| :---------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `libc`                                    | The C library the binary is linked against: `glibc`, `musl`, `bionic`, or empty when it cannot be determined. Inferred from the interpreter first, then from the version providers and `DT_NEEDED`.                                                                                                                                                                                                                                      |
| `min_glibc_version`                       | The minimum glibc the binary can run on, as a dotted version. Empty when no glibc version node is bound.                                                                                                                                                                                                                                                                                                                                 |
| `requirements`                            | One entry per version provider. See the table below.                                                                                                                                                                                                                                                                                                                                                                                     |
| `features`                                | Symbol-level ABI features: `ifunc_symbols`, `imported_ifunc_symbols`, `tls_symbols`, `unique_symbols`, and `implementation_specific_imports` split by measured libc availability into `glibc_specific_imports`, `musl_specific_imports`, `shared_libc_imports` (both glibc 2.41 and musl 1.2.6 export them) and `non_libc_runtime_imports` (neither libc exports them; libgcc/loader interfaces). Each is a capped list of symbol names. |
| `uses_symbol_versioning`                  | True when any imported symbol carries a version node.                                                                                                                                                                                                                                                                                                                                                                                    |
| `uses_ifunc`                              | True when the binary defines or imports an indirect function, which requires a loader that runs IFUNC resolvers.                                                                                                                                                                                                                                                                                                                         |
| `uses_tls`                                | True when thread-local storage symbols are present.                                                                                                                                                                                                                                                                                                                                                                                      |
| `uses_unique_symbols`                     | True when the binary defines `STB_GNU_UNIQUE` symbols, which prevent the object from being unloaded.                                                                                                                                                                                                                                                                                                                                     |
| `uses_private_symbol_versions`            | True when a symbol binds to a private version node such as `GLIBC_PRIVATE`. These are internal interfaces with no stability promise.                                                                                                                                                                                                                                                                                                     |
| `private_version_providers`               | The private providers bound, e.g. `["GLIBC_PRIVATE"]`.                                                                                                                                                                                                                                                                                                                                                                                   |
| `uses_implementation_specific_interfaces` | True when the binary imports any interface outside the portable libc surface (loader introspection, allocator internals, backtrace support, non-portable pthread extensions), classified by measured availability in `features`.                                                                                                                                                                                                         |
| `is_statically_linked`                    | True when there is no interpreter and no `DT_NEEDED` entry.                                                                                                                                                                                                                                                                                                                                                                              |
| `portability_notes`                       | Human-readable sentences summarizing the above, suitable for direct display.                                                                                                                                                                                                                                                                                                                                                             |

Each entry in `requirements` describes one version provider:

| Property                         | Description                                                                                                                                                |
| :------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `provider`                       | The version node provider, e.g. `GLIBC`, `GLIBCXX`, `LIBPAM_EXTENSION`, `GLIBC_PRIVATE`.                                                                   |
| `min_version`                    | The **highest** version node any imported symbol binds to, that is, the minimum the runtime must supply. Empty for providers whose nodes carry no version. |
| `determining_symbols`            | The imported symbols that set `min_version`. Use these to trace an unexpectedly high floor back to the single import responsible.                          |
| `symbol_count`                   | How many imported symbols bind to this provider.                                                                                                           |
| `versions`                       | Every distinct version bound for this provider, sorted numerically.                                                                                        |
| `package_name` / `package_group` | Package coordinates for the provider where known, e.g. `libc` / `gnu` for `GLIBC`. Used to build the SBOM component.                                       |

### `runtime_loading` and `recovered_dependencies`

Libraries opened through `dlopen` never appear in `DT_NEEDED`, so a dependency list built from the dynamic table alone omits them. `dlopen_dependencies` covers the case where the project embeds a declarative note; these two attributes cover everything else by recovering the information from the image.

`runtime_loading` describes the behaviour:

| Property          | Description                                                                                                                                                                                                                                                                              |
| :---------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `entry_points`    | The runtime-loading functions the binary imports (`dlopen`, `dlmopen`, `android_dlopen_ext`, `LoadLibraryW`, `dlsym`, …). A function the binary merely defines does not count: the dynamic loader exports `dlopen` itself, and its own `libc.so` string is its job, not a `dlopen` call. |
| `loads_libraries` | True when at least one entry point actually opens a library. `dlsym` alone operates on a handle the caller already has and does not count.                                                                                                                                               |
| `call_sites`      | Maps each entry point to the functions that call it. Populated only with `--disassemble`.                                                                                                                                                                                                |
| `call_site_count` | Total number of call sites across all entry points.                                                                                                                                                                                                                                      |

`recovered_dependencies` lists the libraries themselves. Names already present in `DT_NEEDED`, `libraries`, or `dlopen_dependencies` are excluded, since those are not gaps.

| Property     | Description                                                                                                                             |
| :----------- | :-------------------------------------------------------------------------------------------------------------------------------------- |
| `name`       | The soname as it appears in the binary, e.g. `libgpm.so.2`.                                                                             |
| `confidence` | `high` when the name is a literal in a read-only data section and looks like a library, `medium` for weaker placement, `low` otherwise. |
| `evidence`   | Why the candidate was accepted: which loading entry point is imported, which section the literal is in, and any absolute path found.    |
| `paths`      | Absolute paths found for the library, when the binary hardcodes one.                                                                    |
| `sections`   | The sections the name was found in.                                                                                                     |

Format templates such as `%s/libfoo.so` are excluded: they are assembled at runtime and are not themselves names. This keeps the pass conservative; it under-reports rather than inventing dependencies.

### `link_closure`

**Opt-in.** Resolving the closure reads the filesystem the scan runs on, which is only meaningful when that filesystem is the binary's intended runtime. Enable it with:

| Environment variable         | Description                                                                                                   |
| :--------------------------- | :------------------------------------------------------------------------------------------------------------ |
| `BLINT_RESOLVE_LINK_CLOSURE` | Set to `1`, `true`, or `yes` to run the resolution.                                                           |
| `BLINT_LINK_ROOT`            | Filesystem root to resolve against. Point this at an unpacked image or sysroot rather than the scanning host. |
| `BLINT_LINK_SEARCH_PATH`     | Extra directories treated as if they were in `LD_LIBRARY_PATH`, separated by the platform path separator.     |

Resolution follows the loader's documented search order: `DT_RPATH` (ignored when `DT_RUNPATH` is present), then `LD_LIBRARY_PATH`, then `DT_RUNPATH`, then the default directories for the machine type plus anything configured in `/etc/ld.so.conf`. The `$ORIGIN`, `$LIB` and `$PLATFORM` tokens are expanded as the loader expands them.

| Property                  | Description                                                                                                                                                                                  |
| :------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `resolved`                | Each object that would be mapped, with `path`, `found_via` (which kind of search path answered), `needed_by`, `relation` (`direct` or `transitive`), and `export_count`.                     |
| `missing`                 | Sonames nothing on the search path supplies. Each is a load-time failure and usually indicates an undeclared packaging dependency.                                                           |
| `unresolved_symbols`      | Imported symbols no object in the closure defines, capped at 64 entries. Weak imports are excluded, since going unresolved is their intended behaviour.                                      |
| `unresolved_symbol_count` | The full count, before the cap.                                                                                                                                                              |
| `symbol_providers`        | Maps each resolved symbol name to the soname that supplies it. This is the edge-level dependency data `dynamic_entries` cannot give you.                                                     |
| `risky_search_paths`      | `DT_RPATH` / `DT_RUNPATH` entries that are relative, empty (which the loader reads as the working directory), or under a world-writable directory. Each carries `path`, `kind`, and `issue`. |
| `complete`                | True only when nothing is missing and no symbol is unresolved.                                                                                                                               |
| `root`                    | The filesystem root the result describes.                                                                                                                                                    |

The closure is capped at 256 objects so a pathological dependency graph cannot stall a run.

### Symbol attribution

`import_dependencies` maps each imported symbol to the library that supplies it. How much evidence exists for that depends entirely on the format:

| Format | Evidence                                                                                                                                                                            | Available                                         |
| :----- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------ |
| PE     | The import table is organised by DLL, so every import names its library.                                                                                                            | Always                                            |
| Mach-O | Each symbol is bound to a dylib, recorded as `library::symbol`. The `is_imported` flag on each symtab entry marks the undefined symbols that are the imports.                       | Always                                            |
| ELF    | The dynamic symbol table and the `DT_NEEDED` list are unrelated flat lists. The connection only exists once the dependency closure is resolved and each library's exports are read. | Only with [`link_closure`](#link_closure) enabled |

Two fields record what the result rests on:

| Property                    | Description                                                                                                                          |
| :-------------------------- | :----------------------------------------------------------------------------------------------------------------------------------- |
| `attribution_sources`       | Which evidence was used: `import_table`, `load_commands`, `sdk_tbd`, `link_closure`. Empty means none was available.                 |
| `unattributed_symbol_count` | How many imported symbols could not be tied to a library. These are collected under a synthetic `unattributed` entry in `libraries`. |

**An ELF binary analysed without closure resolution attributes nothing.** That is deliberate. Assigning a symbol to an arbitrary declared library produces a dependency edge that is indistinguishable downstream from a correct one, and a wrong edge is worse than an honest gap.

C++ and Rust symbols are matched on their linkage name, which blint records as `raw_name` on the symbol whenever demangling changed it. A provider's export table holds mangled names, so the demangled name alone never matches.

Note that `::` is a library separator only in Mach-O, and only when the prefix looks like a library. Everywhere else it separates namespace components, and `APT::PackageContainer::begin` is one symbol rather than a dependency on `APT`.

#### The `.tbd` SDK index (`--sdk-path`)

On a running macOS install the system libraries a binary links against are absent from disk: they live only in the dyld shared cache. `--sdk-path <dir>` (off by default) points blint at an Apple SDK whose `.tbd` text stubs describe what every system library exports, and is the only static oracle for confirming Mach-O dependency questions. The path must contain `.tbd` files; a run given a path with none aborts with an error rather than serving an empty index.

When the option is on, Mach-O imports the binary's own evidence could not pin to a library (flat binds, missing binding info) are attributed to the first declared library (in load-command order, matching dyld's search order) whose export surface provides the symbol. A symbol's surface is the library's own `exports`/`reexports` sections plus, transitively, the exports of everything it names under `reexported-libraries` (v4) or `re-exports` (v2/v3).

A re-exported symbol is attributed to the **declaring** library, never the implementing one. A Mach-O two-level bind records the ordinal of the library in the binary's own load-command list; dyld resolves through that library's re-export edges at runtime, but the bind still names the declared library: `dyld_info -imports /usr/bin/git` reports `_dispatch_once (from libSystem)` although the implementation lives in libdispatch.dylib. Substituting the implementing library would contradict the binary's own bind and re-flag declared umbrellas as unused.

The evidence is marked `sdk_tbd` in `attribution_sources`, always distinct from `load_commands`: **a `.tbd` describes what the SDK ships, not what the machine under the binary ships.** The block records no SDK identity (no paths, versions, or totals of the analyst's environment) only these binary-relative facts:

| Property                          | Description                                                                           |
| :-------------------------------- | :------------------------------------------------------------------------------------ |
| `attributed_symbol_count`         | Imports without a `dylib::symbol` prefix that the index pinned to a declared library. |
| `attributed_symbols`              | Capped, sorted sample of the same, as `symbol: install-name`.                         |
| `confirmed_symbol_count`          | Load-command binds the SDK surface confirms.                                          |
| `reexport_confirmed_symbol_count` | How many of those confirmations needed the re-export closure.                         |
| `unconfirmed_symbol_count`        | Load-command binds the SDK surface cannot back: private or otherwise noteworthy.      |
| `unconfirmed_symbols`             | Capped, sorted sample of the same.                                                    |

Every `_count` above is exact; only the `_symbols` samples are capped, so a large binary's metadata does not grow with its import table. A count that saturated at the sample cap would understate exactly the binaries whose gaps matter most.

The index is built once per run and cached on disk (under the parse-cache directory, keyed by a fingerprint of the SDK's `.tbd` tree), so `--jobs N` workers each pay one load rather than one build.

### `link_hygiene`

Reports declared dependencies that are never used and used libraries that are never declared. Requires symbol attribution, so for ELF it needs closure resolution; the whole block is absent when no attribution evidence was collected at all, because with no evidence every dependency looks unused. A separate shape covers the case where the binary imports symbols but none of them could be pinned to any library:

| Property             | Description                                                                                                                                                                                                                                                                                                            |
| :------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `attribution_status` | `"unresolved"`: the binary imports symbols, but none were attributed, so unused/undeclared answers would be manufactured rather than observed. No `unused_dependencies` or `undeclared_dependencies` keys are present in this state, and `analysis_coverage.degradations` carries `dependency_attribution_unresolved`. |

| Property                    | Description                                                                                                                                                                |
| :-------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `unused_dependencies`       | Declared libraries from which no symbol is imported, each with a `name` and a `reason`. Linking with `--as-needed` removes them.                                           |
| `undeclared_dependencies`   | Libraries supplying symbols without being declared, with `symbol_count` and a sample of `symbols`. These work only for as long as some other dependency keeps them mapped. |
| `attribution_sources`       | The evidence the result is based on, as above.                                                                                                                             |
| `unattributed_symbol_count` | Imports not tied to any library. A high count means the findings are based on partial evidence.                                                                            |
| `imported_symbol_count`     | Present only in the `unresolved` state: how many imports existed for the (failed) attribution to consider.                                                                 |
| `declared_count`            | How many direct dependencies were declared.                                                                                                                                |

`unused_dependencies` answers a similar question to `ldd -u`, but not an identical one. `ldd -u` relocates the whole closure and counts a library as used if anything in it binds to the library, so a library this binary never calls still counts as used when some other dependency calls it. blint reports **direct** use, which is what `--as-needed` acts on. Everything `ldd -u` reports unused will also be reported here; the reverse does not hold.

Over-linking is largely a property of the distribution rather than the project: builds that pass `--as-needed` are almost free of it, while those that do not accumulate it as link lines are inherited between libraries.

### `wx_segments`

Present for every ELF, PE and Mach-O image. Lists the loadable segments or sections the loader maps both writable and executable, each with its `name`, normalized `permissions` (for example `rwx`) and `virtual_address`. An empty list means the image maintains Write XOR Execute: no code mapping is writable and no data mapping is executable.

What counts as a mapping follows what each platform loader actually enforces:

- **ELF:** `PT_LOAD` program headers carrying both `PF_W` and `PF_X`, named `PT_LOAD[<index>]` by program-header position. An executable `PT_GNU_STACK` is deliberately not listed here; it is a stack-executability defect and is reported by the NX signal (`has_nx`) instead.
- **PE:** Sections whose characteristics include both `MEM_WRITE` and `MEM_EXECUTE`.
- **Mach-O:** Segments whose `init_protection` includes both write and execute. `max_protection` is ignored: it describes what a segment may later be remapped to, not what it is mapped with, so a permissive maximum alone does not mean writable code ever existed.

The `CHECK_WX_SEGMENTS` security check turns each entry into a finding naming the segment.

### `layout_anomalies`

ELF only. Three related additions record how an ELF is laid out and where that layout contradicts itself:

- `entry_point_section`: the name of the section containing `e_entry`, the ELF counterpart of the field PE metadata has always carried. An empty string means the entry address falls in no section at all, which is the strongest form of the anomaly below, not a missing computation.
- `segments_summary`: every program header in table order, each with `index`, `type`, normalized `permissions`, `file_offset`, `file_size`, `virtual_address` and `virtual_size`. ELF metadata previously recorded only `numberof_segments`, which is exactly the field that stays constant when a spare program header is retyped in place; exporting the table makes that change visible to anything diffing two builds of the same binary.
- `layout_anomalies`: a list of structural contradictions, each with a `kind`, the addresses and names needed to check it by hand, and a `detail` sentence. An empty list is the normal result.

The anomaly kinds:

| `kind`                                  | What it means                                                                                                              |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `entry_point_outside_any_section`       | `e_entry` is covered by no section header. Toolchain-produced entry points always lie inside a section.                    |
| `entry_point_in_non_executable_section` | `e_entry` is inside a section not marked `SHF_EXECINSTR`. The section table says this is not code; the header says it is.  |
| `entry_point_in_unexpected_section`     | `e_entry` is inside an executable section whose name is outside the small set toolchains emit entry stubs into.            |
| `note_section_without_note_segment`     | The image maps `.note.*` sections but carries no `PT_NOTE` at all, so nothing at run time can reach them.                  |
| `executable_mapping_at_eof`             | An executable `PT_LOAD`'s file range ends on the last byte of the file, where a linker would have placed data and symbols. |

These exist because an implant can be added to a finished ELF without changing one original byte: append the payload at EOF, retype a spare `PT_NOTE` program header into an executable `PT_LOAD` covering it, and redirect `e_entry` and `e_shoff` (arXiv 2607.24888, which carries exactly this through GNU `strip` across the NixOS bootstrap). Nothing is packed, nothing becomes writable-and-executable, and the result is internally consistent enough that `readelf` reports no problem, so neither `wx_segments` nor `entropy` sees it. What the result cannot hide is the disagreement between its parts.

The `ELF_ENTRY_POINT_OUTSIDE_CODE`, `ELF_NOTE_SECTION_WITHOUT_SEGMENT`, `ELF_APPENDED_EXECUTABLE_MAPPING` and `ELF_BUILD_SANDBOX_EVASION_GATE` reviews turn these into findings. Note that `note_section_without_note_segment` requires the _absence_ of any `PT_NOTE` rather than per-section coverage: the Go linker legitimately emits a `PT_NOTE` spanning only `.note.go.buildid` and leaves the adjacent `.note.gnu.build-id` outside it, so per-section coverage fires on every Go binary.

### `entropy`

Per-section Shannon entropy plus packing evidence, collected for every ELF, PE and Mach-O image whether or not disassembly is requested.

- **`sections`**: one entry per non-empty section with `name`, `size`, `entropy` (bits per byte, 0-8), `executable`, `writable`, and `sampled` (true when entropy was computed over the first 8 MB of a larger section; the sample is always the section head, so results stay deterministic).
- **`packing`**: the derived signals:
  - `packed_likelihood`: `high` / `medium` / `low` summary of the evidence below. On PE, an overlay counts as evidence only when its residue is `unknown_high_entropy` and an independent packing signal agrees; a lone overlay (installer payload, appended archive, bundle) is reported without raising the likelihood.
  - `packers`: packer section-name signatures found (UPX, Themida, VMProtect, ASPack, MPRESS and others).
  - `writable_executable_sections`: section-level W+X evidence; the loadable-segment view lives in [`wx_segments`](#wx_segments).
  - `executable_section_entropy` / `max_executable_section_entropy`: per-executable-section entropy values.
  - `high_entropy_code_ranges`: the executable sections with at least 4096 bytes of content whose entropy is 7.5 bits per byte or higher, as a list of `{"name", "start", "end"}` sorted by start and empty when none qualifies. The bounds are hexadecimal virtual addresses (image base included on PE) and `end` is exclusive. Each such section makes `packed_likelihood` `high`. Function reviews skip functions inside these ranges, because their listing was decoded from bytes that are not code on disk; the functions stay in `disassembled_functions`.
  - `overlay_size`: bytes past the last section's file content (ELF/PE only; the Mach-O file tail is the code-signature SuperBlob and is excluded). On PE this is the overlay **residue**; the Authenticode certificate table (`IMAGE_DIRECTORY_ENTRY_SECURITY`) is subtracted first, so a signed stock binary reports `overlay_size: 0` rather than counting its signature as packing evidence.
  - `overlay_classification`: PE only; the magic-based label of the overlay residue (`zip`, `cab`, `msi`, `nsis`, `inno`, `installshield`, `sfx_7z`, `dotnet_single_file_bundle`, `go_buildinfo`, `unknown_high_entropy`, `unknown_low_entropy`; see [`overlay_info`](#overlay_info)).
  - `findings`: the individual evidence strings (`packer_section:`, `writable_executable_section:`, `near_random_executable_section:`, `high_entropy_exec_with_few_imports`, `entrypoint_outside_executable_sections`, `virtual_size_mismatch:`, `file_overlay`).

The `CHECK_PACKED` security check turns `high`/`medium` likelihood into a finding naming the evidence.

### `overlay_info`

PE only. The classified overlay: the region past the last section's raw bytes, minus the Authenticode certificate table.

| Attribute            | Description                                                                                                                                                                                                                                                            |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `offset`, `size`     | File offset and size of the residue: the overlay that is left once the certificate table is subtracted. `size` is 0 for a stock signed binary, whose entire overlay was the signature.                                                                                 |
| `security_directory` | `{offset, size}` of the `IMAGE_DIRECTORY_ENTRY_SECURITY` region (the PE specification defines the certificate table's "RVA" as a file offset), or `null` when absent.                                                                                                  |
| `entropy`            | Shannon entropy of the residue, sampled from its head/tail windows.                                                                                                                                                                                                    |
| `classification`     | Magic-based label: `zip`, `cab`, `msi`, `nsis`, `inno`, `installshield`, `sfx_7z`, `dotnet_single_file_bundle`, `go_buildinfo`, `unknown_high_entropy`, `unknown_low_entropy`. The classifier (`blint/lib/pe_overlay.py`) is shared with the installer/container work. |

### `toolchain`

Compiler and runtime attribution built from binary evidence rather than declared metadata. Every signal carries `source` and `confidence`:

- **`compilers`**: from ELF `.comment` sections (gcc, clang, rustc, lld with versions), Mach-O `LC_BUILD_VERSION` tool entries, and the PE linker version fields.
- **`runtimes`**: Go (buildinfo or `runtime.*` symbols), Rust (buildinfo or `_ZN`/`_R` mangling), Swift (`swift_` stdlib symbols), Objective-C (`objc_*` trampolines), MSVC/MinGW CRT fingerprints, .NET.
- **`libc`**: `glibc`, `musl` or `bionic` from symbol-version requirements, the ELF interpreter and the Android target flag.

Empty lists mean the format carries no such evidence: attribution is never padded with guesses.

### `import_hash`

A stable digest over the normalized import-name set (ELF dynamic symbols marked as imports, or the `imports` list for PE/Mach-O). Normalization strips ELF `@@VERSION` suffixes, PE `__imp_`/`_imp_` thunks and common leading-underscore decoration, so the same dependency set hashes identically across formats and minor version bumps. Empty for binaries that import nothing (fully static images).

### `swift_metadata`

Swift reflection metadata, parsed by `blint/lib/swift_metadata.py` from `__swift5_*` (Mach-O) or `.swift5_*` (ELF) sections: the same parser serves both formats (issue #109). The sections survive stripping and carry every Swift type's name, fields and metadata access functions.

| Attribute                                   | Description                                                                                                                                                             |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `type_count`, `types`                       | Every Swift type: `name`, `kind` (`class`/`struct`/`enum`), the metadata `access_function` address, and the declared `fields` (property names).                         |
| `kind_counts`                               | Per-kind totals.                                                                                                                                                        |
| `protocol_count`, `protocols`               | Protocol names from `__swift5_protos`.                                                                                                                                  |
| `access_function_count`, `access_functions` | Named code addresses (`metadata_access_function_for_<Type>`) seeded into `functions` so disassembly and callgraph work reaches Swift entry points on stripped binaries. |

Swift type and field names also join the ObjC selectors and symbols in the privacy-marker haystack (`_symbol_haystack`), so a Swift property `creationDate` matches the required-reason API categories like the C symbol spellings do.

### `analysis_coverage`

Accounting for what was analyzed versus what was discovered, so a run that disassembled 3 of 400 functions is never indistinguishable from a clean run of 400:

- **`functions`**: `symbolic` (from symbol buckets), `discovered` (recovered from unwind tables, prologues and call sites), `discovered_merged_into_function_list`, `disassembled`. On ELF binaries the extent repair is visible here too: `function_sizes_rejected` (entries whose declared size was impossible (wrapped or past the containing section) and was dropped, leaving the disassembler's next-known-start rule) and `function_sizes_corrected` (entries whose size was replaced by a higher-precedence source: a symbol's `st_size`, then the unwind-table FDE range, over LIEF's `functions` size). `decode_limit_reached` counts the functions of which only the first part was decoded; it is present when there are any, together with `function_decode_limit_reached` in `degradations` (see [DISASSEMBLE.md](./DISASSEMBLE.md#the-longest-function-that-is-decoded)).
- **`degradations`**: reasons parts of the binary were not analyzed, e.g. `fairplay_encrypted`, `disassembly_unavailable`, `slice_summary_failed`. PE tables that could not be read appear as `pe_<name>_unreadable` (see `pe_unreadable_tables`). `high_entropy_code_not_reviewed` means functions were disassembled but `entropy.packing.high_entropy_code_ranges` names executable ranges that look packed or encrypted, so the reviews do not cover the code inside them.
- **`sections_analyzed`**: sections the entropy pass examined.
- **`slices`** (universal Mach-O binaries only): `total`, `summarized` and `failed` slice counts. A slice whose summary failed is isolated; the remaining slices are still reported, and `errors` carries one record per failed slice (`index`, `exception_type`, `message`).
- **`security_properties_gaps`**: properties the format could carry but blint does not compute yet, or whose source could not be read. Their absence from `security_properties` means "not implemented" or "source unreadable", never "checked and clean". Mach-O records its granular `has_nx_stack` / `has_nx_heap` and unreadable signature blobs here; PE records an unreadable load configuration, an absent debug directory, an unresolved Authenticode scope (catalog signing, W2.3) and unparsed page hashes (no `code_signature` block was parsed).

#### Run-level `analysis-coverage.json`

Alongside `findings.json`/`reviews.json`, default-mode runs write an `analysis-coverage.json` summarizing the run's _units_ (a top-level file, or one binary contained in an `.ipa`). A binary that fails to parse no longer aborts the scan (issues #122, #188); the failure lands here instead:

- **`units`**: `attempted` / `succeeded` / `failed` / `skipped`. Totals mix granularities: an `.ipa` archive counts as a unit beside the member units it contains.
- **`units_by_role`**: the same four counters per unit role (`top-level`, plus container member roles such as `ipa-member`, `msix-member`, `cab-member`, `sfx-member`, `msg-attachment` and `apk-so-member`), so a consumer can compute a success rate over just the member binaries or just the top-level inputs.
- **`failures`**: one record per failed unit with `file_path`, `unit_role` (`top-level` or `ipa-member`), `stage`, `exception_type` and `message`.
- **`skipped`**: one record per recognized-but-unanalyzed unit with `file_path`, `unit_role` and a machine-readable `reason` (e.g. `extract_failed`, `no_dex_bytecode`).
- **`cache`**: parse-cache accounting. `enabled` tells a fast run from a cached one; `hits` / `misses` / `stored` count what was served from the content-addressed parse cache; `caches_failures` is always `false`; parse failures are never cached, so every record in `failures` is a fresh failure; `by_role` carries the same three counters per unit role, since not every role can hit the cache (the android app unit itself never goes through `parse()`; its `apk-so-member` units do, and dedupe through the same content-addressed keys).

This file is exported even when the scan produced no findings, so a caller can always tell "clean" from "blind" without reading stderr.

### Parse cache

Default-mode runs can cache parse metadata in a content-addressed SQLite store keyed on `(sha256(file bytes), blint version, options digest)`, separate from blintdb (which is a shipped read-only artifact). A warm run replays byte-identical metadata, including the cross-path case, where the stored path is rewritten to the current one exactly where `parse()` embeds it. The cache is **off by default**; `--cache` opts a run into it, since caching writes to the user's disk and is a caller's choice; `blint cache stats` reports entry count and actual size on disk, and `blint cache clear` deletes the store. Entries are zlib-compressed and bounded by `BLINT_CACHE_MAX_BYTES` (default 1 GiB; `0` disables the bound) with least-recently-used eviction; the store lives at `BLINT_CACHE_DIR` (default: the user cache directory, e.g. `~/.cache/blint` on Linux), in `parse-cache.db`.

### Parallel analysis

`--jobs N` analyzes up to N binaries in parallel worker processes (default `1`, which is the unchanged sequential loop; `0` or `auto` means one worker per CPU). Both the default mode and `blint sbom` accept the flag; the unit of work is one binary, and there is no parallelism within a binary. Output is byte-identical to the sequential run for any N: every worker result carries its input position and the parent merges strictly in that order, which also holds for `analysis-coverage.json` and the cache counters. A worker that dies hard (e.g. a segfault inside LIEF) is recorded in `analysis-coverage.json` as a failure with `stage: "worker"` and `exception_type: "WorkerDied"` naming the file it was analyzing; the remaining files are still analyzed. If the pool cannot start at all, the run falls back to the sequential path with an error logged. With `--cache --jobs N`, every worker opens its own SQLite connection to the same store (WAL mode); hit/miss/stored totals match the equivalent sequential run.

### `security_properties`

This object provides a quick, at-a-glance summary of the most important security mitigations compiled into the binary.

Properties are format-aware: a property the format has no concept of is _omitted_ rather than reported as a negative finding (`relro` never appears for Mach-O, for example), and a property blint does not compute for the format is omitted and listed in [`analysis_coverage`](#analysis_coverage) under `security_properties_gaps`.

| Property                 | Description                                                                                                             | Security Implication                                                                                       |
| :----------------------- | :---------------------------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------- |
| `nx`                     | **Non-eXecutable.** True if data regions (stack/heap) are not executable.                                               | Mitigates code injection attacks.                                                                          |
| `w_xor_x`                | **Write XOR Execute.** True when no loadable segment is mapped both writable and executable.                            | Keeps code pages unmodifiable at runtime; violations are listed in [`wx_segments`](#wx_segments).          |
| `pie` / `aslr`           | **Address Space Layout Randomization.**                                                                                 | Makes memory corruption exploits harder by randomizing locations.                                          |
| `canary`                 | **Stack Cookie.** Confirmed via Load Config or symbols.                                                                 | Mitigates stack-based buffer overflows.                                                                    |
| `control_flow_guard`     | **CFG (Forward-Edge).** Validates indirect call targets.                                                                | Mitigates function pointer corruption (e.g., vtable hijacking).                                            |
| `xfg`                    | **Extended Flow Guard.** A stricter version of CFG that validates function signatures (types) at indirect call sites.   | significantly reduces the number of valid targets for an attacker compared to standard CFG.                |
| `cfg_export_suppression` | **CFG Export Suppression.** Prevents valid exported functions from being called indirectly unless explicitly permitted. | Reduces the attack surface by limiting available gadgets in exported APIs.                                 |
| `cet_shadow_stack`       | **Intel CET / Shadow Stack.** PE: the `CET_COMPAT` bit of the debug directory's EX_DLLCHARACTERISTICS entry. ELF: the SHSTK marking, `memory_safety.cet.shstk`. | Hardware-enforced protection against ROP by maintaining a secondary, immutable stack for return addresses. |
| `retpoline`              | **Retpoline.** Use of return trampolines.                                                                               | Mitigates Spectre Variant 2 (Branch Target Injection) side-channel attacks.                                |
| `cast_guard`             | **CastGuard.** Validates virtual function calls.                                                                        | Mitigates C++ type confusion and vtable hijacking attacks.                                                 |
| `safe_seh`               | **Safe SEH.** (x86) Registers exception handlers at compile time.                                                       | Prevents attackers from overwriting SEH chains on the stack to gain execution.                             |
| `safe_delay_load`        | **Protected Delay-Load IAT.** Marks delay-load tables read-only after initialization.                                   | Prevents hooking of APIs that are loaded lazily during execution.                                          |
| `enclave`                | **Enclave Support.** Binary contains configuration for SGX/VBS.                                                         | Indicates the application uses TEE (Trusted Execution Environment) features for high-security operations.  |
| `packed`                 | **Packing evidence present.** Derived from the [`entropy`](#entropy) block.                                             | Strings, symbols and disassembly-derived findings may be incomplete until the binary is unpacked.          |
| `typed_allocation`       | **Apple typed allocation.** Mach-O: imports of the `_malloc_type_*` entry points (mirrors the top-level `typed_allocation` fact). | Every allocation carries a type id, which xzone malloc's type isolation and Memory Integrity Enforcement tagging read.  |
| `memory_integrity_enforcement` | **MIE enforced.** Mach-O: presence-only, `true` when the parsed signature sets `com.apple.security.hardened-process.checked-allocations` without soft mode. | Hardware memory tagging terminates the process on a tag mismatch; absence is the platform norm and is omitted. |
| `memory_integrity_soft_mode` | **MIE soft mode.** Mach-O: presence-only, `true` when checked-allocations is on with `checked-allocations.soft-mode`. | Tag mismatches are reported, not enforced. |

For PE, the block is computed from named sources (PE-lane packet W0.3): every property answers from the specific header field that defines it, and is **omitted rather than guessed** when that source is absent; the omission is recorded in [`security_properties_gaps`](#analysis_coverage), never reported as a thin `false`. A load configuration that failed to read is a gap; a load configuration that read and lacks a bit is a computed `false`.

PE-specific properties and their sources:

| Property                                                                                                                 | Source                                                                                                                                          | Notes                                                                                                                                                                                                           |
| ------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `aslr` / `high_entropy_va` / `dep` / `force_integrity`                                                                   | optional header `DLLCharacteristics` bitfield, decoded through blint's PE-spec table (`pe_constants`)                                           | `seh` on x86 from the same field's `NO_SEH` bit.                                                                                                                                                                |
| `cfg` / `control_flow_guard` / `xfg` / `rfg` / `retpoline` / `cast_guard` / `safe_delay_load` / `cfg_export_suppression` | load configuration `GuardFlags`, decoded bit by bit through the winnt.h-derived table                                                           | `cfg`/`control_flow_guard` are the `CF_INSTRUMENTED` bit. The `EH_CONTINUATION_TABLE_PRESENT` bit is the `/guard:ehcont` property (`eh_cont`), deliberately **not** read as CET. |
| `gs_canary` / `canary`                                                                                                   | load configuration `SecurityCookie` != 0 and not `SECURITY_COOKIE_UNUSED`                                                                       | one value under the PE name and the cross-format name.                                                                                                                                                          |
| `safe_seh`                                                                                                               | load configuration `SEHandlerCount` (x86 machines)                                                                                              |                                                                                                                                                                                                                 |
| `cet_shadow_stack` / `cet_shadow_stack_strict`                                                                           | debug directory `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` entry (winnt.h type 20), `CET_COMPAT` bits                                             | user-mode CET is a debug-directory claim, not a GuardFlags one.                                                                                                                                                 |
| `debug_info`                                                                                                             | debug directory: `full` when a CodeView entry carries a PDB path, `codeview_only` when entries exist without one, `none` for an empty directory | replaces the COFF-symbol-table `stripped` guess, which modern MSVC images made meaningless; `debug_info_pdb_path` carries the path when present.                                                                |
| `arm64ec` / `arm64x`                                                                                                     | PE header machine type                                                                                                                          |                                                                                                                                                                                                                 |
| `authenticode_scope`                                                                                                     | `embedded` when a signature table exists                                                                                                        | catalog signing is not resolved yet (W2.3), so a non-embedded scope is recorded as a gap rather than guessed as `none`.                                                                                         |
| `signed_page_hashes`                                                                                                     | `code_signature.signatures[].page_hashes`                                                                                                       | stated either way when a signature was parsed (`true` when any signature carries `SpcPeImageData` page hashes); the gaps list carries it when no block was parsed.                                              |
| `eh_cont`                                                                                                                | load configuration `GuardFlags` `IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT` (0x00400000, winnt.h `IMAGE_GUARD`)                                  | the `/guard:ehcont` property read by `CHECK_PE_EH_CONT`. A table count of 0 still counts as EHCONT data, so the GuardFlags bit alone is the fact; Microsoft Learn documents the option for 64-bit processes.     |
| `dll_search_system32`                                                                                                    | load configuration `DependentLoadFlags` has `LOAD_LIBRARY_SEARCH_SYSTEM32` (0x800, the `/DEPENDENTLOADFLAG:0x800` linker option), so the image's dependencies resolve from System32 only and a DLL planted beside it is never loaded |
| `enclave`                                                                                                                | load configuration `EnclaveConfigurationPointer`                                                                                                | presence-only: `true` when an enclave configuration exists, omitted otherwise; absence is the Windows norm, not a computed negative.                                                                            |

`pac`/`pac_strict` are deliberately absent for PE: no PE field records ARM64 pointer authentication (the GuardFlags `RF_*` bits are Return Flow Guard per the Windows SDK headers), so there is no honest source to compute from.

### Windows Containers: MSI databases and CAB archives (`.msi` / `.msp` / `.cab`)

An `.msi` is a CFBF storage whose streams are database tables; a `.cab` is the payload container MSI, drivers and update packages ship. Both parse with pure struct code (`blint/lib/msi.py`, `blint/lib/cab.py`) over the shared CFBF reader (`blint/lib/cfbf.py`): no OLE library, no Windows API.

| Attribute                              | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `msi` (exe_type `msi`)                 | `parse_status`, `table_count`/`tables` (decoded names), `identity` (`product_code`, `upgrade_code`, `package_code`, `product_name`, `product_version`, `manufacturer`), `summary` (the `\x05SummaryInformation` property set: title, author, template, revision number (the PackageCode), timestamps, application name), `file_count`, `component_count`, `custom_action_count`/`custom_actions` (each with the Type field decoded: `kind` dll/exe/jscript/vbscript, `source`, `deferred_in_script`, `no_impersonate`, `rollback`, `async`, `continue_on_error`, `terminal_server_aware`), `binaries` (Binary-table stream names and sizes; stream bytes are never read), `embedded_cabinets` (Media table's Cabinet column: name, `embedded`, `size`), `digital_signature_present`, `refusals`, `degradations`. |
| `cab` / `cab_members` (exe_type `cab`) | `parse_status`, `version`, `folder_count`, `methods` (`none`/`mszip`/`lzx`/`quantum`), `member_count`, `total_uncompressed`, `extracted_member_count`, `extraction_refusals`, plus the member listing (`name`, `size`, `unsafe_path`). Members in stored/MSZIP folders extract and their PE members (`.exe`/`.dll`/`.sys`) analyze as `cab-member` units attributed to the member path; LZX/Quantum folders refuse by name (`member_compression_unsupported`): a stdlib-only constraint, stated rather than worked around.                                                                                                                                                                                                                                                                                       |

CFBF chain sanity is a first-class fact (a malformed chain is a finding, not a swallowed error): `fat_chain_loop`, `minifat_chain_loop`, `sector_out_of_range`, `chain_terminated_early`, `directory_tree_loop`, `stream_chain_broken` are named degradations beside whatever was read. Caps are measured (module docstrings): CFBF 4,096 directory entries / 256 MiB per stream / 512 MiB total read budget; CAB 16,384 members / 512 MiB total / 256 MiB per member. In SBOM output the `.msi` parent carries the product identity and codes (`internal:msiProductCode` etc.) and a `.cab` lists its members as components keyed by member path; refusals and degradations reach the BOM as `internal:msi_refusals` / `internal:cab_refusals` (rule 32).

### Driver package INFs (`.inf`)

blint reads Windows driver package INFs as their own units (`exe_type: "inf"`, `blint/lib/inf.py`): files ending in `.inf` that carry a `[Version]` section, found in scanned directories and inside CAB archives. An INF states what Plug and Play does when a matching device appears: Windows can fetch the package from Windows Update and install it as SYSTEM with no prompt, so these are the declarations that make a pluggable device a code-execution path. The reader reports declarations; it does not resolve which decorated install section a given device would pick.

| Attribute | Description |
| --- | --- |
| `inf.encoding` | `utf-16-le`, `utf-16-be`, `utf-8` or `ansi`. Inbox INFs are UTF-16LE with a BOM. |
| `inf.version` | `[Version]` values: `signature`, `class`, `classguid`, `provider`, `driverver`, `pnplockdown`, `catalog_files`. `%strkey%` tokens are expanded from `[Strings]`; DIRID tokens such as `%13%` stay symbolic. |
| `inf.hardware_ids`, `inf.compatible_ids` | IDs from every models section the `[Manufacturer]` section names, including decorated ones (`Models.NTamd64`). |
| `inf.buses`, `inf.pnp_matchable`, `inf.external_bus`, `inf.external_ids` | The enumerators the IDs name, whether any ID exists, and whether any sits on a bus a person can attach a device to (USB, HID, USBSTOR, USBPRINT, Bluetooth, SD, 1394, PCMCIA), with up to eight such IDs. |
| `inf.services` | `AddService` entries: `name`, `service_type`, `kind` (`kernel_driver`, `file_system_driver`, `win32_own_process`, `win32_share_process`), `start_type`/`start`, `binary`, `binary_name`, `binary_dirid`, and `account` for Win32 services (`StartName`, defaulting to `LocalSystem`). |
| `inf.co_installers` | `CoInstallers32` values (`scope: "device"`) and class co-installers under `Control\CoDeviceInstallers` (`scope: "class"`, with `class_guid`): `dll`, `entry_point`, and `framework: true` for Microsoft's WUDF/WDF/WinUSB co-installers. DelReg sections are not read as additions. |
| `inf.software` | `AddSoftware` entries: `software_type` (1 runs an EXE or MSI as SYSTEM, 2 installs a Store app), `binary`, `arguments`, `version`, `software_id`. |
| `inf.registrations` | AddReg writes to autoload extension points: `performance_library`, `print_monitor`, `lsa_package`, `ifeo`, `run_key`, `appinit`, `winlogon`, `appcert`, `network_provider`, `time_provider`, with the subkey, value name and up to four data values. |
| `inf.copies` | `CopyFiles` targets with `dirid`, `subdir`, `executable` for code and scripts, and `writable` (`system_drive_root`, `programdata`, `public_documents`) for directories standard users can write to under the default ACLs. |
| `inf.refused` | Present instead of the facts when the file is unreadable or larger than 8 MiB. |

Every list is capped at 256 entries, with `<list>_count` beside a capped listing. The `CHECK_PNP_*` rules read this block; packages whose provider is Microsoft are left to Windows servicing except for code copied to a user-writable directory.

### Installers and ClickOnce manifests (W4.3)

A PE whose overlay residue classifies as an installer family (the W0.2 overlay classifier) carries an `installer` block in its metadata; ClickOnce manifests (`.application`, and `.manifest` files whose namespace is ClickOnce's `asm.v2`) parse as their own units.

| Attribute                          | Description                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `installer.family`                 | `nsis`, `sfx_7z`, `inno` or `installshield`: what the overlay classifier matched.                                                                                                                                                                                                                                                                            |
| `installer.extraction`             | States the honesty of the block: `detection_only` (NSIS, Inno, InstallShield, no member extraction) or `members` (7z-SFX, member listing and bounded extraction). **Detection-only is stated in the block, never implied.**                                                                                                                                  |
| `installer.nsis_firstheader`       | The documented NSIS `firstheader`: `flags`, `offset`, `length_of_header`, `length_of_all_following_data`. NSIS member extraction is deliberately not implemented; the data block is a compiled install-script database resolved by emulating the script VM, which is a decompiler, not a container reader. Detection-only, stated.                           |
| `installer.sfx_payload`            | The appended 7z archive (signature-header CRC verified before use): `offset`, `version`, `member_count`, `members` (name, size; exact for LZMA/LZMA2/copy folders), `total_unpacked`. BCJ2-encoded folders (x86-filtered SFX modules) refuse by name (`member_compression_unsupported`, `folder_unpack_sizes_unresolved`) rather than listing as analyzable. |
| `clickonce` (exe_type `clickonce`) | `kind` (`deployment`/`application`), `identity` (name, version, publicKeyToken, culture, architecture), `publisher`, `product`, `update_url` (the `<deploymentProvider>`), `requested_execution_level`, `permission_set_unrestricted`, `compatible_frameworks`, `files` (application manifests), `signature_present` (XML-DSig), `refusals`.                 |

The runner analyzes a 7z-SFX's decodable members (`.exe`/`.dll`/`.sys`) as `sfx-member` units attributed to their member path, beside the stub executable's own top-level unit. The `installer` block rides parse() output, so it changes the stored cache shape; `CACHE_SCHEMA_VERSION` stays frozen at 10 for the rest of v4 pre-release and `blint cache clear` is what a checkout running with `--cache` needs. No rule consumes the installer block yet: a "packed installer" rule needs a measured benign population (software installers are overwhelmingly legitimate), which is not yet measured.

### `slice_disassembly` (universal Mach-O, requires `--disassemble`)

Every slice of a universal (fat) Mach-O is decoded under its own architecture.
The primary slice keeps the top-level keys exactly as a thin build's do; each
other slice lands in this block, keyed by fat index (a string, since JSON
object keys are strings):

| Field | Description |
| --- | --- |
| `index`, `arch`, `binary_type` | The fat index, the slice's cpu type and subtype name (`x86_64`, `x86_64h`, `arm64`, `arm64e`, `arm64e.x1`, `arm64.subtypeN` for an unknown arm64 subtype), and the format. |
| `triple`, `architecture` | The LLVM target triple the slice decodes as and its architecture component. Subtypes do not change the decode: arm64e and arm64e.x1 are AArch64 and decode with the standard feature set (Apple's pointer-authentication instructions included). |
| `convention`, `convention_reason` | The calling convention the slice's call sites are read under (`apple-arm64`, `sysv-x86_64`); `convention_reason: "abi_not_modelled"` replaces `convention` when the ABI table has no record, and call-site recovery then refuses rather than borrowing another convention's registers. |
| `functions`, `ctor_functions`, `unwind_functions`, `discovered_functions` | The slice's own function lists, through the same discovery a thin build's primary slice gets. |
| `disassembled_functions` | The disassembly results, shaped exactly like the top-level block. Every record carries a `slice` field naming the slice it came from (the `arch` spelling). |
| `functions_disassembled` | How many of the slice's functions were decoded. |
| `call_site_arguments`, `call_site_arguments_coverage` | The slice's recovered call-site constants, read under the slice's convention. |
| `disassembly_skipped` | Present instead of a decode when the slice cannot be analysed honestly: `fairplay_encrypted` (the slice's code is encrypted), `slice_not_parseable`, `function_discovery_failed`, or `universal_reparse_failed` (a non-primary slice of a fat binary the reader could not re-parse for disassembly). |

Stack-built strings and the callgraph stay on the primary slice's top-level
keys; they are per-binary facts the slice blocks do not repeat.

### `chpe_code_ranges` (ARM64EC and ARM64X PE images)

An ARM64EC image mixes AArch64 code (built to the ARM64EC ABI) with real
x86-64 code, and an ARM64X image adds a third kind. The COFF machine field
cannot say which is which (an ARM64EC image carries `AMD64` there so x64
tooling accepts the file), so blint reads the code range map from the CHPE
load configuration that Microsoft documents for these images, into this
block, for exactly these images:

| Field | Description |
| --- | --- |
| `status` | `parsed`, `absent` (the image has no CHPE metadata), or `parse_failed` with `parse_error` naming the exception. |
| `version` | The CHPE metadata version the image carries. |
| `ranges` | Sorted, non-overlapping `{start, end, type}` entries with RVA bounds; `type` is `arm64`, `arm64ec` or `x86_64` (LIEF names the last AMD64). |

With `--disassemble`, each range kind decodes under its own triple and the
merged function records carry two extra fields: `code_range` (the kind the
function sits in) and `arch_target` (the target that decoded it; the ARM64EC
kinds keep the `arm64ec-pc-windows-msvc` spelling, which selects the ARM64EC
calling convention in the ABI table rather than plain AAPCS64). The image's
nominal `llvm_target_tuple` is `arm64ec-pc-windows-msvc` or
`arm64x-pc-windows-msvc` rather than the header machine's architecture, which
spoke for the whole image. Stack-built strings and call-site arguments are
recovered per kind under that kind's convention, and a call-site argument
entry recovered from a hybrid image names the kind in its `architecture`
field.

Two refusals are by design. An image whose code range map is missing or
unreadable is not disassembled at all (`disassembly_skipped` carries
`chpe_code_range_map_unavailable`): the header alone must not pick an
architecture for the whole image. A function whose decoded extent crosses a
boundary between range kinds is dropped and listed in
`disassembly_skipped_functions` with the reason `crosses-code-range` and the
function's address and name; the memory-safety coverage record repeats it as
a per-function not-assessed entry under the same reason, and the function is
never decoded with one architecture and reported as clean. Every decoded byte
must lie in the one range that holds the function's start; a function that
starts in a gap no range covers is listed with the reason `outside-code-range`.
