# Hardening-rules fixtures

Twins for the PE, Mach-O and Android hardening rules: one build with the
property, one without it, plus the negative controls each rule must stay
silent on. The `ent-*.plist` files are the entitlement payloads the Mach-O
signatures were built with; `src/` holds the ELF and Mach-O sources.

## PE (built with MSVC on the Windows 11 VM, `vcvarsall arm64_x64`)

Source `ec.c` (the corpus probe source: a `memcpy` plus `snprintf` wrapper),
built with `/MD` so each image stays near 11 KB:

```bat
cl /nologo /O1 /MD /guard:cf /guard:ehcont /Fe:hardening-cetcompat-x64.exe ec.c /link /CETCOMPAT
cl /nologo /O1 /MD /Fe:hardening-baseline-x64.exe ec.c
cl /nologo /O1 /MD /guard:cf /guard:xfg /guard:ehcont /Fe:hardening-xfg-x64.exe ec.c /link /CETCOMPAT
```

`hardening-cetcompat-x64.exe` carries the `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`
debug entry with `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT` (0x0001) and the
`IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT` (0x00400000) guard flag, so both
`CHECK_PE_CET_COMPAT` and `CHECK_PE_EH_CONT` stay silent on it.
`hardening-baseline-x64.exe` is the same program without the options: the
debug directory has no CET claim and the load configuration has no EH
continuation flag, so both rules fire on it. The VS BuildTools used here
(VC 19.44) accepted `/guard:xfg`: `hardening-xfg-x64.exe` sets the XFG bit
(`security_properties.xfg`), which blint reports as a property only.
`/CETCOMPAT` is refused for ARM64 targets, so there is no ARM64 twin.

## Mach-O (signed copies of the tier-1m hardened-runtime build)

The base image is the corpus's `out/mitigations/apple/macos-arm64/hardened-runtime`
(xcrun clang, arm64, ad-hoc signed with the hardened runtime flag). Each
copy was re-signed on macOS:

```sh
codesign -f -s - --entitlements ent-allow-jit.plist -o runtime macho-hardened-runtime-allow-jit
codesign -f -s - --entitlements ent-allow-unsigned-exec-mem.plist -o runtime macho-hardened-runtime-allow-unsigned-exec-mem
codesign -f -s - --entitlements ent-disable-exec-page-protection.plist -o runtime macho-hardened-runtime-disable-exec-page-protection
codesign -f -s - --entitlements ent-hardened-process-mie.plist -o runtime macho-hardened-runtime-mie-entitlements
codesign -f -s - --entitlements ent-hardened-process-mie-enforced.plist -o runtime macho-hardened-runtime-mie-enforced
codesign --remove-signature macho-unsigned-twin
```

`macho-hardened-runtime-mie-entitlements` sets `checked-allocations.soft-mode`, so tag mismatches are only reported; `macho-hardened-runtime-mie-enforced` leaves soft mode out, so they terminate the process.

`macho-hardened-runtime` (the unmodified copy) is the twin without exception
entitlements, and `macho-unsigned-twin` proves the rules stay silent when
there is no signature to read entitlements from. The tier-1m copies are
about 35 KB: a linked arm64 Mach-O has four page-aligned segments, so the
format floor sits above the 20 KB target.

The typed-allocation pair is two dynamic libraries built on macOS with the
Xcode toolchain:

```sh
xcrun clang -arch arm64 -O1 -ftyped-memory-operations -fno-stack-protector -dynamiclib -o macho-typed-allocation typed-alloc-lib.c
xcrun clang -arch arm64 -O1 -fno-stack-protector -dynamiclib -o macho-plain-malloc-twin typed-alloc-lib.c
```

`-ftyped-memory-operations` (the flag behind Apple's typed allocation)
rewrites `malloc` into an import of `_malloc_type_malloc`; the twin imports
plain `_malloc`. Both are about 33 KB for the same segment-floor reason.

## Android (aarch64 ELF, linked with GNU ld and lld)

The shared object source is `src/lib.c` plus `src/note-android.s` (the
`.note.android.ident` note: NT_ANDROID_TYPE_IDENT, API level 35, NDK r28
stamp). Objects were compiled with clang
(`--target=aarch64-linux-android -O1 -fPIC -nostdlib -c`) and linked with
two different linkers to get the two RELRO layouts the Android page-sizes
guidance distinguishes:

```sh
# GNU ld (Ubuntu 24.04 binutils-aarch64-linux-gnu 2.42), r27-style layout:
# one RW LOAD with .data and .got.plt after RELRO.
aarch64-linux-gnu-ld -shared -z max-page-size=4096 -o elf-relro-end-misaligned.so note-android.o lib.o
aarch64-linux-gnu-ld -shared -z max-page-size=16384 -o elf-relro-end-aligned.so note-android.o lib.o
# lld 18, r28-style layout: the writable data left the RELRO LOAD, so the
# RELRO segment fills the rest of its LOAD.
ld.lld -shared -z max-page-size=16384 note-android.o lib.o -o elf-relro-fills-load.so
```

- `elf-relro-end-misaligned.so`: RELRO end 0x2000 (8192 bytes, not 16 KB
  aligned) with writable data after it in the same LOAD.
  `CHECK_ANDROID_RELRO_16K` fires on it. Its LOAD segments are 4 KB aligned
  (GNU ld r27-style), so the pre-existing `CHECK_ANDROID_PAGE_16K` fires on
  it too, which is faithful for an r27-style build.
- `elf-relro-end-aligned.so`: RELRO end 0x8000 (16 KB aligned), same
  layout otherwise: the look-alike that must stay silent.
- `elf-relro-fills-load.so`: RELRO end 0x9000 (not 16 KB aligned) but the
  RELRO segment ends exactly at its LOAD segment's end, the compliant
  shape the guidance lists as its third condition: the negative control
  that proves the rule reads more than the end address.

All three are under 20 KB and verify with `llvm-readelf -lW`.
