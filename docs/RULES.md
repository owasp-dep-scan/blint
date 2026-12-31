# Authoring Custom Rules

`blint` allows users to define custom rules to extend its analysis capabilities, particularly for identifying specific behaviors or characteristics within binaries. These rules are defined using YAML files.

To see every built-in check and review, with ids, severities, exe types, evidence source, and whether a rule needs `--disassemble` to fire, run `blint capabilities --json`. Rule ids should not collide with existing ones; the catalog's `source_files` field shows where each id is defined today (some ids are deliberately reused across files for the same capability under different exe types).

## Rule File Structure

A custom rules file is a YAML document with the following top-level keys:

- `text` (Optional): A human-readable description of the review group.
- `group`: Specifies the category of the rules. Valid groups are:
  - `METHOD_REVIEWS`: Reviews symbols found in the main symbol table or function lists.
  - `EXE_REVIEWS`: Reviews symbols (often used for general executable characteristics).
  - `SYMBOL_REVIEWS`: Reviews dynamic symbols (e.g., imported symbols in PE, ELF, MachO).
  - `IMPORT_REVIEWS`: Reviews imported library names or function names (e.g., from PE imports, ELF NEEDED entries).
  - `ENTRIES_REVIEWS`: Reviews dynamic entries (e.g., ELF NEEDED entries).
  - `FUNCTION_REVIEWS`: Reviews the `disassembled_functions` metadata generated when using `--disassemble`.
- `exe_type`: A list of executable types this group applies to. Common types include `PE32`, `PE64`, `ELF`, `MachO`, `dotnetbinary`, `genericbinary`, and `coffobject` for an unlinked COFF object. You can use a single string if it applies to only one type.
- `binary_type` (Optional): An additional filter based on the binary format (e.g., `MachO`, `ELF`, `PE`).
- `rules`: A list of individual rule definitions.

A COFF object imports the same Windows APIs a PE does, so the `METHOD_REVIEWS`,
`EXE_REVIEWS`, `SYMBOL_REVIEWS` and `IMPORT_REVIEWS` groups registered for
`PE64` also run on `coffobject` files. `BINARY_REVIEWS` and `FUNCTION_REVIEWS`
run only when they list `coffobject`, and hardening checks never do, because
the properties they read are decided when the object is linked.

## Rule Definition Structure

Each rule within the `rules` list is a dictionary containing the following keys:

- `id` (Required): A unique identifier string for the rule. This ID is used in the output report.
- `title` (Required): A short, descriptive title for the rule.
- `summary` (Required): A brief summary of what the rule detects.
- `description` (Required): A detailed description of the rule, explaining its purpose and the logic behind it.
- `patterns` (Required for `METHOD_REVIEWS`, `SYMBOL_REVIEWS`, `IMPORT_REVIEWS`, `ENTRIES_REVIEWS`): A list of strings (case-insensitive) to search for within the target symbol/function/entry names. By default, one matching pattern is enough to trigger the rule; use `min_patterns` to require more than one distinct pattern match.
- `exclude_patterns` (Optional for pattern-based review groups): A list of strings (case-insensitive). Any candidate value containing one of these substrings is skipped before `patterns` are evaluated, so it can neither trigger the rule nor appear as evidence. Useful for suppressing well-known false positives: for example the `ANDROID_CLEARTEXT_TRAFFIC` rule searches for `http://` but excludes XML/SVG/schema namespace URIs (`http://www.w3.org/`, `http://schemas.android.com/`, …) and loopback hosts, which are identifiers rather than network endpoints.
- `min_patterns` (Optional for pattern-based review groups): Minimum number of distinct patterns from `patterns` that must match before the rule triggers. Each matched pattern must map to a distinct symbol/function/import name (a single name is consumed once per rule). Defaults to `1`.
- `allow_shared_matches` (Optional for pattern-based review groups): If `true`, matched symbol/function/import names used by this rule are not consumed globally and may also satisfy other rules in the same review pass. Defaults to `false`.
- `include_informative_strings` (Optional for `METHOD_REVIEWS` and `EXE_REVIEWS`): If `true`, blint also matches this rule's `patterns` against `informative_strings[*].value` when present in metadata. This is useful for cluster rules that rely on stable operational constants (for example `/dev/net/tun`, `IP_HDRINCL`, `BPF_SOCK_OPS_*`) that may not appear as symbols.
- `check_type` (Required for `FUNCTION_REVIEWS`): Specifies how the rule evaluates the `disassembled_functions` data. Valid types are:
  - `function_flag`: Checks if a specific boolean field within the function's metadata is `true`.
  - `function_metric`: Compares a numerical field within the function's metadata (e.g., `instruction_metrics`) against a threshold using an operator.
  - `function_analysis`: Requires custom logic within the `blint` codebase to evaluate the function's metadata (e.g., `assembly`, `instruction_metrics`, `regs_read`, etc.) based on complex criteria.
- `check_field` (Required for `function_flag` and `function_metric`): The path to the field within the `disassembled_functions` dictionary for the function being analyzed (e.g., `has_system_call`, `instruction_metrics.xor_count`).
- `operator` (Required for `function_metric`): Supports comparison operators (`>`, `>=`, `<`, `<=`, `==`, `!=`), `contains_all`, `contains_any` (or simply `contains`).
- `threshold` (Required only for `function_metric` with comparison operators): The numerical value to compare the `check_field` against using the `operator`.
- `severity` (Optional): Can be used to categorize the rule's output (e.g., `critical`, `high`, `medium`, `low`, `info`). This might influence reporting or filtering.
- `category` (Optional): A free-form grouping label carried through to the finding (e.g., `privacy-fingerprint`, `privacy-tracking`, `privacy-sidechannel`, `privacy-access`, `privacy-posture`). When any review in a run carries a category, blint adds a `Category` column to the capability table so related findings (such as the iOS privacy rules) group together; the value is also emitted in the JSON report.

## Security Check Rules (built-in `rules.yml`)

Separate from the review groups, blint ships hardening checks (`CHECK_*`) whose
YAML carries the fields a check function evaluates: `mandatory_values`
(matched against the structured `dll_characteristics` flags), `allowed_values`
(manifest comparison), `format_limits` (a per-binary-type override of `limit`), `property_key` (a `security_properties` key; the rule
fires only when the key was **computed** and is not `true`; an omitted key
means the source was absent, which is never a failure), `limit` /
`baseline_version` (thresholds), and `exe_types`. Custom rules files can extend
these; ids must not collide with built-ins.

`CHECK_ABI_FLOOR`'s `baseline_version` is the built-in default, not the whole
policy: a run can name its own deployment floor with `--glibc-baseline` or
`BLINT_GLIBC_BASELINE` (the option wins when both are given). A GLIBC floor
above a user-set baseline is a `medium` finding; above the built-in default it
is `info` and the finding says the default was used. Only GLIBC floors are
compared (a glibc baseline says nothing about a GLIBCXX/libstdc++ floor), and
musl and bionic binaries never fire the rule.

- `exe_types` is a scope declaration: a rule only runs on files whose resolved
  `exe_type` is in the list. A file whose type could not be resolved (an
  unparseable input, a `.cat` or `.zip` archive) is outside every declared
  scope and fires none of them.
- `machine_types` (Optional): A list of PE machine-type names (`ARM64`,
  `ARM64EC`, `ARM64X`, `AMD64`, `I386`, …) the rule applies to. **Absent means
  "all machine types"**, so existing rules behave unchanged. The binary's
  machine resolves through blint's own PE-spec table (`blint/lib/pe_constants.py`)
  from the numeric `machine_type_value` in the metadata, never through a
  dependency's enum rendering, and a binary whose machine cannot be resolved
  never fires a machine-gated rule. Use this for architecture-specific
  hardware features (an ARMv8.3-only control must not fire on x86-64).

Removed in W0.3 (PE-lane A.3): `CHECK_PAC`, `CHECK_PAC_STRICT`, `CHECK_XFG`,
`CHECK_CET` and `CHECK_ENCLAVE`. Each fired "missing <feature>" findings on
nearly every PE, including every stock Microsoft-signed binary, because the
underlying properties were opt-in features whose absence was read as a
failure. The properties live on in `security_properties`, computed from their
named sources (`GuardFlags` bit decode, the EX_DLLCHARACTERISTICS debug entry,
the enclave configuration pointer); PAC has no PE source at all, so the PE
`security_properties` block deliberately omits it. Better-scoped rules can
return with the driver/HVCI work.

### Hardening rules over parsed facts (PE, Mach-O, Android)

These rules turn facts blint already computes into findings, with the scope
and the tristate decided by the named source: a rule never fires because the
fact behind it is missing.

| Rule | Evidence it reads | Source document |
| --- | --- | --- |
| `CHECK_PE_CET_COMPAT` | `security_properties.cet_shadow_stack`, computed from the debug directory's `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` entry (type 20) carrying `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT` (0x0001, winnt.h). Fires on x64 images whose debug directory was read and makes no CET claim (Windows enforces shadow stacks only for 64-bit code); x86, ARM64 and ARM64EC images are never assessed, and an image with no debug directory omits the property and is never assessed either | Microsoft Learn, [/CETCOMPAT (CET Shadow Stack compatible)](https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat) ("currently only applicable to the x64 architecture", Visual Studio 2019 16.7 and later) |
| `CHECK_PE_EH_CONT` | `security_properties.eh_cont`, computed from the load configuration's `IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT` guard flag (0x00400000, winnt.h `IMAGE_GUARD`). Fires on x64 images whose load configuration was read and lacks the flag; a table count of 0 still counts as EHCONT data, so the count is never read as evidence of absence | Microsoft Learn, [/guard:ehcont (Enable EH Continuation Metadata)](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-eh-continuation-metadata) ("supported for 64-bit processes on a 64-bit OS", Visual Studio 2019 16.7 and later) |
| `CHECK_MACHO_ALLOW_JIT` | The `com.apple.security.cs.allow-jit` entitlement in any entitlement slot (XML or DER) of the parsed code signature or of any slice's signature in a universal binary. Silent on an explicitly false value, an unparsed signature, and no signature | Apple Developer Documentation, [Hardened Runtime](https://developer.apple.com/documentation/security/hardened-runtime), Runtime Exceptions (and the entitlement's own page under [Bundle Resources > Entitlements](https://developer.apple.com/documentation/bundleresources/entitlements)) |
| `CHECK_MACHO_ALLOW_UNSIGNED_EXECUTABLE_MEMORY` | The `com.apple.security.cs.allow-unsigned-executable-memory` entitlement, read the same way | Apple Developer Documentation, Hardened Runtime, Runtime Exceptions |
| `CHECK_MACHO_DISABLE_EXECUTABLE_PAGE_PROTECTION` | The `com.apple.security.cs.disable-executable-page-protection` entitlement, read the same way | Apple Developer Documentation, Hardened Runtime, Runtime Exceptions |
| `CHECK_ANDROID_RELRO_16K` | `android.relro_end_alignment` in the Android facts: the `PT_GNU_RELRO` end address (`p_vaddr + p_memsz`) read from the program headers of every Android ELF that has one. Runs on 64-bit libraries only (arm64-v8a, x86_64, riscv64), as the 16 KB page requirement does. Fires when the end is not 16 KB aligned and writable data follows in the same LOAD segment; a RELRO segment that fills the rest of its LOAD segment is compliant, and a library without RELRO, or whose RELRO lies in no LOAD segment, is not assessed | Android Developers, [Support 16 KB page sizes](https://developer.android.com/guide/practices/page-sizes), "Check the RELRO security flag" |

Four more Android rules read the app's manifest and network security
configuration (`android_app_security`): `CHECK_ANDROID_DEBUGGABLE` (high),
`CHECK_ANDROID_CLEARTEXT_TRAFFIC` and `CHECK_ANDROID_USER_CA_TRUSTED` (medium,
or low when only an old platform default or some domains are the reason), and
`CHECK_ANDROID_PIN_SET` (low). They fire once per app;
[ANDROID.md](./ANDROID.md) describes each one. An app's dex unit has the
`exe_type` `dexbinary`, and only rules that list it in `exe_types` run there: a
rule without `exe_types` reads native binary properties and is skipped.

`CHECK_X86_CET` (low) reads `memory_safety.cet` and fires on x86 ELF files
whose `.note.gnu.property` lacks the IBT or the SHSTK bit. The bits state that
the code is compatible with a feature. They do not enable it, and the two
features differ in what follows from them. Shadow stacks (SHSTK) are supported
for 64-bit programs since Linux 6.6
([shstk.rst](https://docs.kernel.org/arch/x86/shstk.html)), and glibc uses them
for marked programs when its
[`glibc.cpu.hwcaps=SHSTK` tunable](https://sourceware.org/glibc/manual/latest/html_node/Hardware-Capability-Tunables.html)
is set, which it is not by default. Indirect branch tracking (IBT) protects
only the kernel's own code: neither the mainline kernel nor glibc enables it
for user-space programs, so its bit and the landing pads only prepare a program
for a system that does. 32-bit x86 programs get neither feature.

With `--disassemble` the finding also says whether the code carries landing
pads. If it does and the IBT bit is missing, the compiler option is already in
use and one input object lost the marking, because the linker keeps a bit only
when every object carries it. `-Wl,-z,cet-report=error` makes
[GNU ld](https://sourceware.org/binutils/docs/ld/Options.html) and lld name
each such object. If it does not, the advice is to rebuild with
`-fcf-protection=full`.

Two related facts are properties, not rules. Mach-O reports typed allocation
(`security_properties.typed_allocation`, from imports of Apple libmalloc's
`_malloc_type_*` entry points, documented in Apple open source
[libmalloc](https://github.com/apple-oss-distributions/libmalloc)
`include/malloc/_malloc_type.h`) and Memory Integrity Enforcement
(`security_properties.memory_integrity_enforcement`, presence-only, from the
`com.apple.security.hardened-process.checked-allocations` entitlement without
its `soft-mode` key, and `memory_integrity_soft_mode` with it, as Apple's
[Enabling enhanced security for your app](https://developer.apple.com/documentation/xcode/enabling-enhanced-security-for-your-app)
describes). The PE `security_properties.xfg` and `cast_guard` bits come
from the GuardFlags decode, and Microsoft Learn documents neither `/guard:xfg`
nor CastGuard, which is why they are reported as properties and never as
failing rules.

### Modified code (ELF)

| Rule | Evidence it reads | Source document |
| --- | --- | --- |
| `CHECK_STUBBED_TLS_VERIFY` | `tls_certificate_check.state` is `stubbed`: the BoringSSL method table member that refers to both "ssl_client" and "ssl_server" returns a constant at its entry. High. `not_found` and `not_assessed` never fire | [BoringSSL](https://boringssl.googlesource.com/boringssl/), `ssl/ssl_x509.cc` |
| `CHECK_STUBBED_FUNCTIONS` | `stubbed_functions.count` is above zero: an entry that only returns, under an unwind record that describes a longer function. Medium, because it shows that the code was edited and not why | DWARF 5 section 6.4 (`.eh_frame`), and the Arm [EHABI32](https://github.com/ARM-software/abi-aa/blob/main/ehabi32/ehabi32.rst) for `.ARM.exidx` |

Both need no disassembly and cannot see hooks installed at run time or edits
past a function's entry. The fields are described in
[METADATA.md](./METADATA.md).

## Sample Rules

Here are examples demonstrating different rule types:

### Example 1: `ENTRIES_REVIEWS` (Dynamic Library Dependencies)

This rule checks for common FFmpeg and SDL libraries in the dynamic entries (`.so` files on Linux/macOS).

```yaml
---
text: Review for dynamic entries (.so files) identified in a binary produced by GNU build
group: ENTRIES_REVIEWS
exe_type: genericbinary
rules:
  - id: FFMPEG_LIB
    title: FFMPEG library used
    summary: Can Manipulate Multimedia files
    description: |
      FFmpeg is the leading multimedia framework, able to decode, encode, transcode, mux, demux, stream, filter and play pretty much anything that humans and machines have created. It supports the most obscure ancient formats up to the cutting edge. No matter if they were designed by some standards committee, the community or a corporation. It is also highly portable: FFmpeg compiles, runs, and passes our testing infrastructure FATE across Linux, Mac OS X, Microsoft Windows, the BSDs, Solaris, etc. under a wide variety of build environments, machine architectures, and configurations.
    patterns:
      - libavutil
      - libswscale
      - libswresample
      - libavcodec
      - libavformat
      - libavdevice
      - libavfilter

  - id: SDL_LIB
    title: Simple DirectMedia layer library used
    summary: Can Access Graphics & Input Devices
    description: |
      Simple DirectMedia Layer is a cross-platform development library designed to provide low level access to audio, keyboard, mouse, joystick, and graphics hardware via OpenGL and Direct3D. It is used by video playback software, emulators, and popular games including Valve's award winning catalog and many Humble Bundle games.
    patterns:
      - libsdl2
```

### Example 2: `SYMBOL_REVIEWS` (MachO Symbols)

This rule checks for specific API function calls in a MachO binary.

```yaml
---
text: Review for symbols identified in a MachO binary
group: SYMBOL_REVIEWS
exe_type: MachO
binary_type: MachO
rules:
  - id: FS_API
    title: File System API functions used
    summary: Can Manipulate Files
    description: |
      A convenient interface to the contents of the file system, and the primary means of interacting with it. A file manager object lets you examine the contents of the file system and make changes to it. The FileManager class provides convenient access to a shared file manager object that is suitable for most types of file-related manipulations. A file manager object is typically your primary mode of interaction with the file system. You use it to locate, create, copy, and move files and directories. You also use it to get information about a file or directory or change some of its attributes.
    patterns:
      - NSHomeDirectory
      - NSUserName
      - NSFullUserName
      - homeDirectory
      - NSHomeDirectoryForUser
      - NSTemporaryDirectory
      - NSSearchPathForDirectoriesInDomains
      - NSOpenStepRootDirectory
      - containerURL
      - contentsOfDirectory
      - mountedVolumeURLs
      - subpathsOfDirectory
      - subpaths
      - createDirectory
      - createDirectory
      - createFile
      - removeItem
      - removeItem
      - trashItem
      - replaceItem
      - copyItem
      - moveItem
      - isUbiquitousItem
      - startDownloadingUbiquitousItem
      - evictUbiquitousItem
      - createSymbolicLink
      - linkItem
      - destinationOfSymbolicLink
      - fileExists
      - isReadableFile
      - isWritableFile
      - isExecutableFile
      - isDeletableFile
      - attributesOfFileSystem
      - changeCurrentDirectoryPath
      - NSFileTypeForHFSTypeCode
      - changeFileAttributes
      - fileSystemAttributes
      - directoryContents
      - pathContentOfSymbolicLink
```

### Mobile (MASVS) rules for iOS/macOS

The shipped annotation file `blint/data/annotations/review_ios_masvs.yml` adds a
set of [OWASP MASVS](https://mas.owasp.org/)-aligned rules for Mach-O binaries (`exe_type: MachO`). It
combines a `SYMBOL_REVIEWS` block (matched against symbols, recovered selectors,
and external classes) and an `EXE_REVIEWS` block that sets
`include_informative_strings: true` to also match embedded strings and injected
tokens. Rule IDs include `IOS_WEAK_CRYPTO`, `IOS_CERT_PINNING`,
`IOS_WEBVIEW_JS_BRIDGE`, `IOS_INSECURE_STORAGE`, `IOS_PASTEBOARD_WRITE`,
`IOS_JAILBREAK_DETECTION`, and `IOS_INSECURE_TRANSPORT_ATS`.

The App Transport Security policy lives in the app `Info.plist` rather than the
Mach-O, so blint projects a weakened policy into the main binary's
`informative_strings` as `ATS_*` tokens (e.g. `ATS_NSAllowsArbitraryLoads`) that
`IOS_INSECURE_TRANSPORT_ATS` matches. This is the recommended pattern for any
rule that needs to reason over bundle-level metadata.

### Privacy and fingerprinting rules for iOS/macOS

Four further annotation files add privacy-focused detections for Mach-O
binaries, each rule carrying a `category` and `severity`:

- `review_ios_fingerprint.yml`: passive device fingerprinting that needs no
  permission: low-level platform identifiers, hardware/GPU attributes
  (`sysctl`, Metal), display metrics, font enumeration, network-interface
  enumeration, and device attestation (`DeviceCheck`/App Attest).
- `review_ios_sidechannel.yml`: side channels such as installed-app probing
  (`canOpenURL`), local-network/Bonjour scanning, and Keychain persistence that
  survives reinstalls; plus an `EXE_REVIEWS` block for the bundle-level posture.
- `review_ios_privacy_access.yml`: permission-gated access not covered by the
  generic Mach-O capability rules (EventKit, App Tracking Transparency).
- `review_ios_privacy_posture.yml`: an `EXE_REVIEWS` block reasoning over the
  app's `Info.plist` and `PrivacyInfo.xcprivacy` posture: declared tracking, a
  missing privacy manifest, undeclared "required reason" API usage
  (App Store warning ITMS-91053), large app-query lists, and sensitive consent
  strings.

Bundle-level signals that do not appear in the Mach-O are projected into the
main binary's `informative_strings` as `PRIV_*` tokens (mirroring the `ATS_*`
mechanism above), for example `PRIV_NSPrivacyTracking`,
`PRIV_PrivacyManifestMissing`, `PRIV_LSApplicationQueriesSchemes`, and
`PRIV_UNDECLARED_<category>` for required-reason APIs used without a matching
manifest declaration. The corresponding `EXE_REVIEWS` rules set
`include_informative_strings: true` to match them.

### Example 3: `METHOD_REVIEWS` (Pattern Clusters with Shared Matches)

This rule requires at least two distinct pattern hits before it triggers and allows overlapping rules to reuse the same matched symbol names.
`allow_shared_matches` only matters when another rule in the same review pass overlaps on the same symbol names.

```yaml
---
text: Review for RPC-style server bootstrap symbols
group: METHOD_REVIEWS
exe_type: PE64
rules:
  - id: RPC_BOOTSTRAP_CLUSTER
    title: RPC bootstrap cluster found
    summary: Contains multiple RPC server bootstrap method names.
    description: |
      Useful for triaging binaries that appear to expose a local RPC server surface.
    min_patterns: 2
    allow_shared_matches: true
    patterns:
      - RpcServerRegisterIf
      - RpcServerUseProtseqEp
      - RpcServerListen
```

`include_informative_strings` can be combined with `min_patterns` to create high-signal capability clusters while reducing noise from single-token matches.

Use `exclude_patterns` to suppress known false positives from broad patterns. The candidate is skipped entirely if it contains any excluded substring, so it neither triggers the rule nor shows up as evidence:

```yaml
---
text: Review for cleartext http endpoints
group: METHOD_REVIEWS
exe_type: dexbinary
rules:
  - id: ANDROID_CLEARTEXT_TRAFFIC
    title: References cleartext (http://) endpoints
    summary: References cleartext http endpoints
    include_informative_strings: true
    patterns:
      - "http://"
    # XML/SVG/schema namespace URIs are identifiers, not network endpoints.
    exclude_patterns:
      - "http://www.w3.org/"
      - "http://schemas.android.com/"
      - "http://localhost"
      - "http://127.0.0.1"
```

### Example 4: `FUNCTION_REVIEWS` (Malware Analysis Indicators)

These rules analyze the disassembled function metadata for signs of potentially malicious behavior.

```yaml
---
group: FUNCTION_REVIEWS
exe_type: [PE32, PE64, genericbinary, ELF, MachO]
rules:
  - id: INDIRECT_EXECUTION
    title: Function with Indirect Execution
    summary: Function uses indirect calls or jumps (e.g., call rax), a common technique in malware.
    description: Indirect control flow can be used to hide malicious functionality or implement complex logic like virtual function calls.
    check_type: function_flag
    check_field: has_indirect_call
  - id: HIGH_XOR_USAGE
    title: Function with High XOR Instruction Count
    summary: Function contains a disproportionately high number of XOR instructions.
    description: XOR instructions are common in obfuscation techniques and cryptographic routines. Checks `xor_count` in `instruction_metrics`.
    check_type: function_metric
    check_field: instruction_metrics.xor_count
    operator: ">"
    threshold: 50
  - id: CRYPTO_BEHAVIOR
    title: Function with Cryptographic Behavior
    summary: Function exhibits behavior commonly found in cryptographic routines.
    description: This function contains a high number of bitwise/shift/rotate instructions and uses SIMD registers, which is a strong indicator of cryptographic operations.
    check_type: function_analysis
  - id: HIGH_REGISTER_USAGE
    title: Function with High Register Usage
    summary: Function reads or writes a very high number of unique registers.
    description: Functions performing cryptographic operations or heavy obfuscation often manipulate many registers simultaneously. Checks `unique_regs_read_count` or `unique_regs_written_count` in `instruction_metrics`.
    check_type: function_metric
    check_field: instruction_metrics.unique_regs_read_count
    operator: ">"
    threshold: 25
  - id: POTENTIAL_ANTI_DEBUG
    title: Function Contains Potential Anti-Debugging Checks
    summary: Function contains patterns commonly used for anti-debugging.
    description: This could involve checking specific registers, calling specific APIs (if resolved later), or using instructions like rdtsc for timing.
    check_type: function_analysis
  - id: HIGH_ARITHMETIC_USAGE
    title: Function with High Arithmetic Instruction Count
    summary: Function contains a disproportionately high number of arithmetic/logical instructions (e.g., add, sub, imul, and, or).
    description: High usage of arithmetic instructions can be a sign of cryptographic algorithms or complex mathematical computations often found in malware. Checks `arith_count` in `instruction_metrics`.
    check_type: function_metric
    check_field: instruction_metrics.arith_count
    operator: ">"
    threshold: 50
  - id: COMPLEX_CONTROL_FLOW
    title: Function with Complex Control Flow
    summary: Function contains a high number of conditional jumps, indicating complex logic or obfuscation.
    description: A high `conditional_jump_count` in `instruction_metrics` can suggest complex control flow, often used for obfuscation.
    check_type: function_metric
    check_field: instruction_metrics.conditional_jump_count
    operator: ">"
    threshold: 50
  - id: POTENTIAL_SHELLCODE_CHARS
    title: Function Exhibits Potential Shellcode Characteristics
    summary: Function combines several indicators common in shellcode (e.g., syscalls, indirect calls, high register usage).
    description: A meta-rule combining flags like `has_system_call`, `has_indirect_call`, high `instruction_metrics.conditional_jump_count`, and low `instruction_count` might indicate shellcode-like behavior.
    check_type: function_analysis
  - id: HIGH_JUMP_USAGE
    title: Function with High Unconditional Jump Count
    summary: Function contains a disproportionately high number of unconditional jump instructions.
    description: High `jump_count` in `instruction_metrics` might indicate obfuscation techniques or the implementation of jump tables, common in packed or obfuscated code.
    check_type: function_metric
    check_field: instruction_metrics.jump_count
    operator: ">"
    threshold: 50
  - id: POTENTIAL_ROP_GADGET
    title: Function Resembles a Return-Oriented Gadget
    summary: Short function that moves the stack or loads argument registers from it before returning, with no matching save.
    description: Matches a function of at most 8 instructions that on x86 ends in ret, pushes nothing, and either points the stack at another location (not its own frame) or pops into an argument register right before the ret; on AArch64 pivots the stack or loads both x30 and an argument register from a stack it did not store to; on ARM32 pops argument registers and pc without a push. Ordinary epilogues and getters do not match.
    check_type: function_analysis
  - id: BYOVD_API_CHAIN_IN_FUNCTION
    title: Function Chains BYOVD Memory Mapping APIs
    summary: A single function directly calls the sequence of APIs required to map physical memory.
    description: |
      This function directly invokes HalTranslateBusAddress and ZwMapViewOfSection. This exact behavior 
      matches known BYOVD exploits like CVE-2026-29923. It indicates the function likely accepts a user-provided 
      physical address via an IOCTL and maps it into the calling process's memory.
    check_type: function_metric
    check_field: direct_calls
    operator: "contains_all"
    patterns:
      - HalTranslateBusAddress
      - ZwMapViewOfSection
```

### Example 5: `BINARY_REVIEWS` (Whole-Image Heuristics)

Some findings cannot be expressed over a single symbol or function, because the signal is a
_contradiction between two parts of the image_, or the _absence_ of something that ought to be
present. These rules use `check_type: binary_analysis`, which dispatches to a named evaluator in
`blint/lib/binary_reviews.py` (driver access control), `blint/lib/implant_reviews.py`
(side-loading and passive implants) or `blint/lib/android_reviews.py` (native Android
capabilities) rather than matching a pattern list.

```yaml
---
group: BINARY_REVIEWS
exe_type: [PE32, PE64]
rules:
  - id: PE_IMPERSONATES_SYSTEM_MODULE
    title: Unsigned image claims a Microsoft system module name under another publisher
    summary: The version resource names a Windows system DLL while attributing the file to a different company, and the file is unsigned.
    description: |
      Joins three metadata fields that contradict each other: `resources.version_metadata.OriginalFilename`
      naming a Microsoft-shipped module, a `CompanyName` that is not Microsoft, and an absent or
      invalid Authenticode signature.
    check_type: binary_analysis
```

The implant rule group is defined in `blint/data/annotations/review_implants_pe.yml`:

| Rule                                   | The contradiction it reports                                                                   |
| -------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `PE_IMPERSONATES_SYSTEM_MODULE`        | Version resource claims a Microsoft module name under a different publisher, unsigned          |
| `PE_SYSTEM_MODULE_NAME_WITHOUT_IDENTITY` | File named like a Windows system DLL, unsigned, with no Microsoft version identity           |
| `PE_STUB_EXPORT_THUNK_TABLE`           | Exports at a uniform small stride, with no real forwarders: a generated thunk array            |
| `PE_UNRESOLVED_SIBLING_MODULE_LOAD`    | A `LoadLibrary` target absent from the import table whose name is a near-miss of a real module |
| `PE_HOST_PROCESS_NAME_GATE`            | A DLL comparing its host process against a runtime-assembled `.exe` name                       |
| `PASSIVE_MULTI_TRANSPORT_LISTENER`     | Three or more inbound transports with no outbound destination anywhere                         |
| `COVERT_CHANNEL_DEVICE_ACCESS`         | A hypervisor or IPC device channel that bypasses the network stack                             |
| `RUNTIME_CONSTRUCTED_SECURITY_STRINGS` | Device paths or registry keys that exist only as stack arithmetic                              |
| `HOST_AUTHENTICATION_DOWNGRADE`        | Registry values whose only effect is to lower an authentication boundary                       |
| `EMBEDDED_ENCRYPTED_PAYLOAD`           | An opaque region dominating its section, beside identified crypto primitives                   |
| `CUSTOM_COMMAND_DISPATCH_TABLE`        | A runtime-populated table of code pointers, plus an execution primitive                        |

The SYSTEM-foothold group lives in `blint/data/annotations/review_usermode_win.yml` and dispatches
to `blint/lib/privilege_reviews.py`. Each rule pairs imports with the `privilege_markers` section
scan; with `--disassemble`, a recovered call-site constant confirms the shape, and recovered calls
that all pass a different constant rule it out.

| Rule                           | What it reports                                                                                   |
| ------------------------------ | ------------------------------------------------------------------------------------------------- |
| `DLL_SYSTEM_SESSION_LAUNCH`    | A non-service DLL that moves its token into the console session (`SetTokenInformation(TokenSessionId)`), names `WinSta0\Default` and calls `CreateProcessAsUser` |
| `SERVICE_USER_WRITABLE_CONFIG` | A service that reads INI settings, writes the registry and names an INI file in ProgramData or Public |
| `DEVICE_IDENTITY_SPOOFING`     | SetupDi device creation and driver install in an image carrying USB/HID/Bluetooth hardware-ID templates |

`DEVICE_INSPECTION_SURFACE` lives in `blint/data/annotations/review_device_inspection.yml` and
dispatches to `blint/lib/device_inspection.py`. It sorts the imports of a Mach-O, PE or ELF binary by
what they observe (running processes, open windows, input activity, display identifiers and so on)
and reports a binary with at least six different kinds. The severity is `info`: system monitors,
browsers and automation agents have the same surface. The evidence lists the APIs of each kind, and
says when the binary is a Node addon or looks up more APIs at run time.

The native Android group is defined in `blint/data/annotations/review_binary_android.yml`. Its
call-site rules read the `call_site_arguments` block, so they need `--disassemble` and an arm64 or
x86_64 library; on other ABIs the library's `analysis_coverage.degradations` carries
`callsite_abi_not_modelled` instead of a finding.

| Rule                               | What it reports                                                                          |
| ---------------------------------- | ---------------------------------------------------------------------------------------- |
| `ANDROID_PTRACE_TRACEME`           | `ptrace` called with the constant request `PTRACE_TRACEME`                               |
| `ANDROID_ROOT_PATH_PROBE`          | Constant su paths reaching `access`, `stat`, `fopen` or `open`                           |
| `ANDROID_SU_EXECUTION`             | An exec-family call, or a `std::string` command builder, receiving a su path             |
| `ANDROID_EMULATOR_PROPERTY_PROBE`  | Emulator-only properties read by name, or a hardware property beside a goldfish compare  |
| `ANDROID_WRITABLE_LOCATION_DLOPEN` | `dlopen` of a constant path in shared storage or a writable app directory                |
| `ANDROID_INLINE_SYSCALLS`          | Raw `svc`/`syscall` instructions outside bionic, the sanitizer runtimes and Go libraries |
| `ANDROID_DEX_SU_PATHS_TO_NATIVE`   | A su directory list in the dex beside native methods the JNI join bound                  |

Each rule is deliberately narrow, and several are gated on _correlation_ rather than on a single
observation, because a whole-binary rule that fires on ordinary software makes every report less
useful. None is a malware verdict alone; the finding is the combination.

## Using Custom Rules

To use your custom rules:

1.  **Create a Directory:** Place your YAML rule files (e.g., `my_custom_rules.yml`) in a dedicated directory (e.g., `./my_rules/`).
2.  **Run `blint`:** Use the `--custom-rules-dir` command-line argument when running `blint`, pointing it to your directory containing the YAML files.

    ```bash
    blint --disassemble --custom-rules-dir ./my_rules/ /path/to/binary
    ```

`blint` will load the rules from the specified directory and apply them during the analysis, reporting matches alongside its default checks. Rules in the custom directory are loaded _after_ the default rules, so they will be applied to the analysis process.
