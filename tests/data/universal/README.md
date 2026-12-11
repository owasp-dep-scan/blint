# Universal Mach-O and ARM64EC/ARM64X fixtures

Fixtures for inputs that carry more than one instruction set in one file:
a universal Mach-O's slices, and the code ranges of an ARM64EC or ARM64X
PE. Committed files stay small (9 KB to 50 KB); nothing here is copied
from a shipped operating system binary.

| File | What it is |
| --- | --- |
| `bin05-universal-O0.dylib`, `bin05-universal-O2.dylib` | Two-slice (x86_64 + arm64) universal dylibs of the corpus fixture `bin05_index_bounds.c`. |
| `bin05-thin-arm64-O0.dylib`, `bin05-thin-x86_64-O0.dylib` | Thin builds of the same source at the same flags, the single-architecture look-alikes the universal output is compared against. |
| `ec-arm64ec.exe` | ARM64EC image: one ARM64EC range and one AMD64 (x86-64) range, dynamic CRT. |
| `mix-arm64ec.exe` | ARM64EC image whose ARM64EC `main` calls a real x86-64 function (`x64_fill`) across ranges. |
| `ec-arm64x.exe` | ARM64X image: ARM64, ARM64EC and AMD64 ranges in one file. |

Build commands. The universal dylibs and their thin twins need Apple's
clang (`xcrun`) and the memory-safety corpus fixture
`bin05_index_bounds.c` as the source file:

```bash
xcrun clang -arch x86_64 -arch arm64 -shared -O0 -o bin05-universal-O0.dylib bin05_index_bounds.c
xcrun clang -arch x86_64 -arch arm64 -shared -O2 -o bin05-universal-O2.dylib bin05_index_bounds.c
xcrun clang -arch arm64 -shared -O0 -o bin05-thin-arm64-O0.dylib bin05_index_bounds.c
xcrun clang -arch x86_64 -shared -O0 -o bin05-thin-x86_64-O0.dylib bin05_index_bounds.c
```

The PE images need MSVC on a Windows-on-ARM machine with the ARM64 and
x64 target libraries (VS 2022 Build Tools 14.44): `cl /arm64EC`
produces an ARM64EC object, `cl` under `vcvarsall arm64` an ARM64
object, and `cl` under `vcvarsall arm64_x64` a real x64 object;
`link /machine:arm64ec` with an ARM64EC object (plus the x64 object for
the mixed image) gives an ARM64EC image and `link /machine:arm64x` with
an ARM64EC and an ARM64 object gives an ARM64X image. `/MD` keeps the
CRT dynamic so the committed files stay small:

```bat
call vcvarsall.bat arm64
cl /nologo /c /O1 /MD /arm64EC /Fo:ec_ec.obj ec.c
cl /nologo /c /O1 /MD /Fo:ec_a64.obj ec.c
cl /nologo /c /O1 /MD /arm64EC /Fo:mix_ec.obj mix.c
call vcvarsall.bat arm64_x64
cl /nologo /c /O1 /MD /Fo:x64part.obj x64part.c
call vcvarsall.bat arm64
link /nologo /machine:arm64ec /out:ec-arm64ec.exe ec_ec.obj
link /nologo /machine:arm64x /out:ec-arm64x.exe ec_ec.obj ec_a64.obj
link /nologo /machine:arm64ec /out:mix-arm64ec.exe mix_ec.obj x64part.obj
```

Sources (`ec.c`, `mix.c`, `x64part.c`) are four lines each: a `memcpy`
plus `snprintf` function and a `main`, a `main` that calls across the
range boundary, and the real x64 `memset` wrapper.

`/bin/ls` on a macOS machine is the three-slice check (x86_64, arm64e,
arm64e.x1) but is never committed: tests that use it skip when the file
is missing.
