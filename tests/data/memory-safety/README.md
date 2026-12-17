# Memory-safety fixtures

Small C and C++ programs with labelled defects, compiled for the formats and
architectures blint reads, with the labels carried to machine addresses
through each build's own debug information. `tests/scripts/memsafe_score.py`
scores a detector's findings against them, and `tests/test_memsafe_corpus.py`
keeps the files consistent. CI does not run those tests; run them with
`BLINT_MEMSAFE_CORPUS_TESTS=1 pytest -m memsafe_corpus --no-cov`.

## What each directory holds

| Path | Contents |
| --- | --- |
| `src/` | The 25 fixtures: thirteen binary-shaped programs in `src/binary`, eleven C files in `src/c` and one C++ file in `src/cpp`. Each defect line carries an `@expect` marker and each correct look-alike a `@nofinding` marker. |
| `bin/<toolchain>/<target>/plain-<opt>/` | The unstripped builds, with DWARF. ELF debug sections are zlib-compressed. A Mach-O build has a `.dSYM` bundle beside it. |
| `stripped/<toolchain>/<target>/plain-<opt>/` | The same code with symbols and debug information removed. |
| `truth/<toolchain>/<target>/plain-<opt>/` | One truth file per unstripped build. |
| `truth-index.json` | One entry per build: the unstripped and stripped paths, the truth file and the label counts. All paths are relative to this directory. |
| `manifest.json` | The SHA-256 and size of every file under `bin/` and `stripped/`, the versions of the tools that built them, and the builds a target could not produce. |
| `build.py`, `truth.py` | Rebuild the binaries and the truth files. |

A fixture name flattens its source path: `src/binary/bin01_libc_call_sizes.c`
is `binary__bin01_libc_call_sizes`, and its x86-64 build at `-O2` is
`bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so`. Every
build maps this directory to `/corpus` in its debug paths, so no binary
records where it was built. No PDB files are kept: every DLL carries DWARF
(`-gdwarf-4`), and the truth files are derived from that.

## What is built

Every build is a shared object, DLL, dylib or WebAssembly module compiled with
nothing but the code (`-g -fno-stack-protector -D_FORTIFY_SOURCE=0`), at `-O0`
or `-O2`. ELF, PE and WebAssembly are built with zig 0.17.1, whose bundled C
libraries supply the runtime. Mach-O is built with Xcode clang.

| Target | Levels | Fixtures |
| --- | --- | --- |
| `zig/linux-x86_64-gnu` | `-O0`, `-O2` | all 25 at `-O2`, the 23 C fixtures at `-O0` |
| `zig/linux-aarch64-gnu` | `-O0`, `-O2` | the 23 C fixtures |
| `zig/linux-armhf-gnu` | `-O0`, `-O2` | the twelve C fixtures in `src/binary` |
| `zig/linux-i386-gnu` | `-O0`, `-O2` | the twelve C fixtures in `src/binary` |
| `zig/wasm32-wasi` | `-O0`, `-O2` | all 25 |
| `apple/macos-arm64` | `-O0`, `-O2` | all 25 at `-O2`, the six `EVERY_FORMAT` fixtures at `-O0` |
| `zig/windows-x86_64-gnu` | `-O2` | the six `EVERY_FORMAT` fixtures |

The six `EVERY_FORMAT` fixtures are `bin01_libc_call_sizes`,
`bin02_format_strings`, `bin04_heap_state`, `bin05_index_bounds`,
`bin06_wrappers_alloca` and `bin08_cpp_families`, all under `src/binary`.

The two C++ fixtures link libc++ statically on ELF, which makes each of them
about 600 KB, and every DLL carries the mingw-w64 runtime, which makes each
about 200 KB. To keep this directory near 10 MB, the table above leaves out
the builds below. They are not missing from the matrix: `./build.py --full
--out DIR` builds every fixture for every target and level in `TARGETS`, and
the full corpus, which is kept outside the repository, has them too.

- i386 and ARM32 (Thumb) ELF builds of the fixtures in `src/c` and `src/cpp`.
- Windows at `-O0`, and Windows fixtures other than the six listed.
- The two C++ fixtures on AArch64 ELF, and on x86-64 ELF at `-O0`.
- Mach-O fixtures other than the six listed, at `-O0`.

Four of the 25 fixtures do not build as DLLs, which `./build.py --full`
records under `not_built` in `manifest.json` with the compiler's message:
`c__cwe134_format_string` includes `syslog.h` and `c__cwe590_free_stack_storage`
includes `alloca.h`, which mingw-w64 does not have, and
`c__cwe415_scope_cleanup` and `c__cwe416_reference_release` call functions
that a DLL cannot leave undefined.

## Rebuilding

```bash
cd tests/data/memory-safety
./build.py                  # compile, strip, compress, write manifest.json
./truth.py                  # derive truth/ and truth-index.json
./build.py --out /tmp/copy  # build somewhere else
./build.py --check /tmp/copy
```

`build.py` needs zig, `wasm-ld`, Xcode's `clang`, `strip` and `dsymutil` (the
last three on macOS only, for the Mach-O builds), and `llvm-strip` and
`llvm-objcopy`. `truth.py` needs `llvm-dwarfdump`. Set `LLVM_BIN` to the
directory of the LLVM tools if they are not in `/opt/homebrew/opt/llvm/bin` or
on `PATH`, and `DSYMUTIL` to a different `dsymutil` than `xcrun dsymutil`.

`--check` compares every file of the unstripped builds in this
directory with the same file under another one: equal bytes, or for an object
file, equal line-table rows.

On one machine the build is reproducible: building into two different
directories gives byte-identical files, and the script's details are what make
it so. Every compiler and linker runs in a fixed directory
(`/tmp/blint-memsafe-build`), and the result is copied to `--out`, because the
PE linker hashes the output path into the file's timestamp, `dsymutil` looks
for an `Info.plist` above the binary, and zig compiles the C++ runtime it links
statically with the working directory as the compilation directory of those
units. zig's global cache and the directory of the Mach-O object files are
fixed too (`/tmp/blint-memsafe-zig-cache` and `/tmp/blint-memsafe-obj`),
because zig records its cache path in the debug information of the runtime
pieces it builds, and the Mach-O linker derives the UUID from the object path
and modification time. Mach-O builds get an `@rpath` install name and padded
load commands, so the code sits at the same addresses wherever the directory
is. Each `.dSYM` has its `Relocations` directory removed, and the dylib's debug
map is stripped after `dsymutil` has used it, because both name absolute paths.
Two builds cannot run at the same time.

zig's cache is kept between builds. zig gives the runtime objects it compiles
into a new cache random names, and those names feed the build ID and timestamp
of a DLL, so on another machine (or after the cache is deleted) a PE build
differs in about 20 bytes while its code and line table stay the same. The
cache key also leaves out the working directory: if a build ever shows a
compilation directory other than `/tmp/blint-memsafe-build`, delete the cache
and build again.

`manifest.json` records the versions of zig, Xcode's clang, `dsymutil`,
`llvm-strip` and `wasm-ld` that built these files. Another zig, Xcode or LLVM
gives different code, most visibly in the Mach-O builds, and `--check` then
reports the differences; rerun `truth.py` after such a rebuild. `wasm-ld` is
taken from `PATH`, so check which one comes first there.

## Auxiliary compiled fixtures

Small directories outside `bin/` hold compiled fixtures for unit tests that
are not part of the scored matrix:

- `allocators/allocators.so` is built from `allocators.c` with
  `zig cc -target x86_64-linux-gnu -O2 -shared -g0 -fno-sanitize=all -o
  allocators.so allocators.c`. It defines one exported symbol for each bundled
  allocator and one high-entropy marker string for `hardened_malloc`.
- `driver/ioctl_driver.sys` is built from `ioctl_driver.c` with MSVC
  19.44.35228 on the Windows VM by the corpus's `tools/build_driver_arm.py`,
  the same source and toolchain as the `msvc-driver-ioctl` precision arm. It
  is a native-subsystem x86-64 PE driver whose `DriverEntry` installs an
  `IRP_MJ_DEVICE_CONTROL` dispatch routine that reads the request's input
  buffer and lengths without bounds.
- `objc/selectors.dylib` is built from `selectors.m` with Xcode clang as a
  dynamic library linked against Foundation:
  `xcrun clang -dynamiclib -O0 -framework Foundation -o selectors.dylib selectors.m`.
  Its `__objc_selrefs` table holds the selector strings the Objective-C
  contract test resolves.
- `guard-after-access/named_mid_symbol.so` is built from
  `named_mid_symbol.c` with `zig cc -target x86_64-linux-gnu -shared -g0 -o
  named_mid_symbol.so named_mid_symbol.c`. Its non-function symbol
  `mid_symbol` sits inside the coherent `outer` function extent.
- `guard-after-access/guard_after_access.so` is built from
  `guard_after_access.s` with `zig cc -target x86_64-linux-gnu -shared -g0 -o
  guard_after_access.so guard_after_access.s`. One function has a raw access
  before a panic branch in the same block and one has the panic branch before
  the access, which exercises the safe-language dominator check.
- `large-function/wide_branch.so` is built from `wide_branch.c` with
  `zig cc -target x86_64-linux-gnu -O0 -shared -fno-sanitize=all -g0 -o
  wide_branch.so wide_branch.c`. Its `wide_branch` symbol is 7703 bytes long
  and its first branch targets an instruction past the first 4096 bytes, which
  exercises the truncated-window span passed to the driver.
- `objc/mrc_release.dylib` and `objc/runtime_families.dylib` are built
  from `mrc_release.m` and `runtime_families.m` with Apple clang, manual
  reference counting and selector stubs:
  `xcrun clang -fno-objc-arc -fno-objc-convert-messages-to-runtime-calls
  -fobjc-msgsend-selector-stubs -O1 -dynamiclib -framework Foundation`
  (`runtime_families.dylib` also links `-L$SDK/usr/lib/swift -lswiftCore`).
  The first holds balanced `-retain`/`-release` pairs that free nothing;
  the second mixes Objective-C, Swift runtime and malloc allocations and
  frees across families.
- `driver/wdk_layout_driver_<arch>.sys` (x86_64, aarch64, i686) are built
  from `wdk_layout_driver.c` with Homebrew clang 23.1.7 and lld-link 23.1.7:
  `clang --target=<arch>-pc-windows-msvc -O1 -c wdk_layout_driver.c` and
  `lld-link /driver /subsystem:native /entry:DriverEntry /nodefaultlib`.
  The source declares IO_STACK_LOCATION the way wdm.h does, and its static
  assertions pin the DeviceIoControl field offsets for each pointer width.
- `pe-carriers/heap_carriers.dll` and `pe-carriers/win32_families.dll` are
  built with the same clang and lld-link from `heap_carriers.c` and
  `win32_families.c` against import libraries made from the `.def` files
  beside them (`llvm-lib /def:<file> /machine:x64`):
  `clang --target=x86_64-pc-windows-msvc -O1 -c <file>.c` and
  `lld-link /dll /noentry /nodefaultlib <file>.obj <libs>`. They link no C
  runtime, the shape of an MSVC `/MT` build or a CRT-free DLL. The first
  calls HeapFree through a callee-saved register and through a register
  copy; the second pairs and mismatches the Heap, Local, Global, Virtual and
  BSTR allocation families.
- `arm64e/pac_epilogue_arm64.dylib` and `arm64e/pac_epilogue_arm64e.dylib`
  are built from `pac_epilogue.c` with
  `xcrun clang -arch <arm64|arm64e> -O1 -fno-builtin -dynamiclib`. The
  arm64e build ends its double-free function with the authenticated
  epilogue and a tail branch to the free() entry in `__auth_stubs`.
- `android/libcopy_overflow.so` is built from `copy_overflow.c` with the NDK
  r27 clang (`aarch64-linux-android30-clang -O1 -fno-builtin -shared`), and
  `android/libcopy_overflow_linux.so` is the same source built with Homebrew
  clang 23.1.7 (`--target=aarch64-linux-gnu -fuse-ld=lld -O1 -fno-builtin
  -nostdlib -shared`) against a stub `libc.so.6`. The pair checks that
  Android ELF is not given the Linux rule claims.
- `pe-pdata/bin09_msvc_x86_64_O2.dll` and
  `pe-pdata/bin09_msvc_aarch64_O2.dll` are copies of the corpus's MSVC
  `/O2 /MD` builds of `bin09_sizes_and_termination.c` from
  `tools/build_msvc.py`. Each has a leaf function with no .pdata entry,
  and the ARM64 one splits a function into contiguous .pdata fragments.
- `pe-stdio/stdio_wrappers.dll` is built from `stdio_wrappers.c` with
  Homebrew clang 23.1.7 and lld-link 23.1.7 against an import library made
  from `ucrt_stdio.def` (`llvm-lib /def:ucrt_stdio.def /machine:x64`):
  `clang --target=x86_64-pc-windows-msvc -O0 -c stdio_wrappers.c` and
  `lld-link /dll /noentry /nodefaultlib stdio_wrappers.obj ucrt_stdio.lib`.
  It writes out the UCRT header and mingw-w64 shapes of `sprintf` and
  `snprintf` as local wrappers over `__stdio_common_vsprintf`.

## How truth is derived

`truth.py` reads each unstripped build's line table and function ranges with
`llvm-dwarfdump`. A label's addresses are the addresses of line-table rows for
that line in that file, plus the start of every inlined call whose call site is
that line. A row that shares its address with the next row and is not a
statement start is a boundary marker and is dropped. A truth file also lists
the line-table rows of the fixture and the ranges of the functions that hold
one, so a scorer maps any finding address to a source line and a function with
the Python standard library alone. Addresses are the ones DWARF uses: virtual
addresses for ELF, Mach-O and PE, and offsets into the code section for
WebAssembly. The stripped twin has the same code at the same addresses, so one
truth file serves both.

Each label has a `status`:

- `present`: the line has code in the build.
- `absent`: the line has no address, because the optimiser removed or merged
  the code. Clang at `-O2` deletes `malloc`, `memset` and a mismatched `free`
  of memory nothing reads, so the defect is not in the binary at all. A scorer
  leaves absent labels out of recall and lists them.
- `shared-with-label`: only for a `@nofinding` line. Every address of the good
  line also carries a labelled line (tail merging, shared cleanup code), so a
  finding there cannot be told from a finding on the defect. The line is not
  scored. Its addresses that belong to the good line alone are in
  `own_addresses`.

A finding that maps to a `present` `@nofinding` line is a negative-control hit.

A fixture marker that has `needs=` names what a detector must be able to do to
find it (`frame-layout`, `dataflow`, `value-range`, `interproc`, `path`,
`loop-carried`, `inlined-copy`); `memsafe_score.py --by needs` slices by it.

## Licences

The fixtures were written for this corpus and are contributed under blint's
licence. The binaries also contain pieces of the runtimes the toolchains link.
An ELF build of a C fixture holds the fixture code and little else. The C++
fixtures link libc++ and libc++abi (Apache-2.0 with the LLVM exception)
statically into the ELF builds that zig links. The ARM32 builds are linked
with `ld.lld` instead, which leaves zig's `compiler_rt` out and its calls
undefined like the libc ones. Every DLL carries the mingw-w64 C runtime
that zig links. The WebAssembly modules hold the fixture code only and leave
libc calls as imports.

The Mach-O builds are dynamic libraries linked with `-undefined
dynamic_lookup`. They hold the fixture code, the lazy-binding stubs the linker
writes (`__stubs` and `__stub_helper`) and a reference to `libSystem.B.dylib`;
no code from Apple's SDK is linked into them.
