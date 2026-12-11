# ELF memory-safety fixtures

Every binary here is built from `probe.c` (`small.c` for the small-frame
variant, `frame.c` for the `*-frame-*` pairs, `sized.c` for
`gcc-fortify2-sized` and `chk_runtime.c` beside `chk_main.c` for the
`musl/x86_64-musl-chk-*` twins) by `build.sh`, so each pair differs only in
the flag its name names. `tests/test_elf_memory_safety.py` reads exactly
these files.

## Rebuilding

`build.sh` runs inside an Ubuntu 24.04 container and detects its platform.
On an Apple Silicon Mac with Docker (OrbStack runs amd64 through Rosetta):

```sh
docker run --rm --platform linux/amd64 -v "$PWD:/work" -w /work ubuntu:24.04 \
    sh -c "apt-get update -qq && apt-get install -y -qq gcc gcc-multilib clang binutils && ./build.sh"
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work ubuntu:24.04 \
    sh -c "apt-get update -qq && apt-get install -y -qq gcc clang binutils && ./build.sh"
```

The `musl/` binaries are cross-built on the host (any platform) with zig:

```sh
zig cc -target x86_64-linux-musl -O2 -o musl/x86_64-musl-plain probe.c
zig cc -target aarch64-linux-musl -O2 -o musl/aarch64-musl-plain probe.c
zig cc -target x86_64-linux-musl -O2 -o musl/x86_64-musl-chk-def chk_runtime.c chk_main.c
zig cc -target x86_64-linux-musl -O2 -DCHK_CALL -o musl/x86_64-musl-chk-call chk_runtime.c chk_main.c
llvm-strip --strip-debug musl/x86_64-musl-chk-def musl/x86_64-musl-chk-call
```

(zig cannot link ASan for these musl targets, so musl stays un-sanitized.
The chk twins are trimmed with `llvm-strip --strip-debug`, which keeps the
symbol table the call naming reads.)

Before committing, the large builds are trimmed with
`llvm-strip --strip-debug`, which removes debug sections and keeps the
symbol tables the facts read; rerun it on anything over ~100 KB.

## What the variants show

Ubuntu 24.04's gcc enables several hardening flags by default, which is why
`gcc-plain` passes the `-fno-`/`-U` forms explicitly and the "on" builds
pass the enabling form: both sides of every pair are pinned regardless of
distro defaults.

| fixture | expected facts |
| --- | --- |
| `gcc-plain` | no sanitizers, no CET, unfortified, stack clash unprotected (disassembly) |
| `gcc-asan` / `gcc-tsan` / `gcc-ubsan` | the matching sanitizer in `memory_safety.sanitizers` |
| `clang-msan` (x86_64) | msan; `clang-hwasan` (aarch64) hwasan |
| `gcc-static-asan` | asan via `.symtab` (runtime linked into the image) |
| `clang-ubsan-trap` | no sanitizer symbols at all: the documented "cannot tell" case |
| `clang-cfi` vs `clang-cfi-none` | `cfi: true` via the `.cfi` jump-table symbols (`__cfi_check` is cross-DSO only) |
| `gcc-cet-full` vs `gcc-cet-none` | x86 IBT+SHSTK present vs absent (the note itself stays in the `none` build, without the feature bits) |
| `gcc-cet-full-32` | ELF32 with no property note at all: Ubuntu's i386 toolchain emits none, so CET is genuinely unmarked |
| `gcc-stack-clash-on` vs `gcc-stack-clash-off` | probes found vs page-crossing frames with no probes |
| `gcc-frame-on/off`, `clang-frame-on/off` | a 20000-byte frame: probed vs unprobed, with zero stores at the stack top in another function that must not count as probes (GCC on AArch64 allocates it through a register) |
| `gcc-small-only` | no page-crossing frame: stack clash "not determined" even though the flag was on |
| `gcc-fortify0` vs `gcc-fortify2`/`gcc-fortify3` | unfortified vs fortified (levels 2 and 3 are not told apart) |
| `gcc-fortify2-sized` | level 2 importing `__memcpy_chk` and `__memset_chk`: those wrappers are not level-3 evidence |
| `gcc-static-fortify3` | "not determined" in both modes: a static glibc calls its own `__*_chk` wrappers from inside `libc.a`, so neither a definition nor a named call can be told from the program's (`static_calls_not_visible` without `--disassemble`, `static_libc_calls_its_own_wrappers` with) |
| `gcc-norelro` | no `GNU_RELRO` segment exists (linked `-Wl,-z,norelro`), so RELRO reads "no" rather than "partial" |
| `musl/*-plain` | built without `_FORTIFY_SOURCE`, and still "not determined": musl's fortify-headers check inline without a wrapper, so a wrapper-less musl build may be fortified (`static_calls_not_visible` without `--disassemble`, `musl_fortify_is_inline` with) |
| `musl/x86_64-musl-chk-def` vs `musl/x86_64-musl-chk-call` | a static runtime that defines `__memcpy_chk`: the definition alone must not read fortified ("not determined" in both modes, since no call reaches it); its twin that calls the wrapper reads "fortified" under `--disassemble` |
