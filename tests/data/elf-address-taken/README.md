# CET marking and address-taken fixtures

`taken.c` takes the address of functions in every way a compiler expresses it
(a constant table, an argument, a store, a comparison) and names each function
after it. `never_taken*`, `dispatch` and `exported_direct` are only called
directly. `unmarked.S` is a hand-written object without a
`.note.gnu.property` section, `use_asm.c` puts its address in a variable, and
`constant.c` uses numbers that equal the start of a function.
`tests/test_elf_memory_safety.py` and `tests/test_memsafe_coverage.py` read
exactly these files.

## Rebuilding

`build.sh` picks its part by platform and glibc:

```sh
docker run --rm --platform linux/amd64 -v "$PWD:/w" ubuntu:24.04 \
    sh -c "apt-get update -qq && apt-get install -y -qq gcc gcc-multilib clang lld binutils && /w/build.sh"
docker run --rm --platform linux/arm64 -v "$PWD:/w" ubuntu:24.04 \
    sh -c "apt-get update -qq && apt-get install -y -qq gcc binutils && /w/build.sh"
docker run --rm --platform linux/amd64 -v "$PWD:/w" ubuntu:20.04 \
    sh -c "apt-get update -qq && apt-get install -y -qq gcc && /w/build.sh"
```

The committed files come from GCC 13.3, Clang 18.1.3 and glibc 2.39, and from
GCC 9 and glibc 2.31 for `glibc231-none-stripped`.

## What the variants show

The expected values come from `readelf -n`, `nm`, `objdump -d` and the
compilers' `-S` output.

| fixture | expected |
| --- | --- |
| `gcc-pie-full` | marked; the table is found through relocations, the rest through `lea` |
| `gcc-nopie-full-stripped` | no relocations; the jump table of `never_taken_switch` holds the start of its `.cold` fragment, which must not count |
| `clang-nopie-none` | the function table follows a jump table without a gap in `.rodata` |
| `gcc-m32-pie-full` | REL relocations and `lea` relative to the global offset table; Ubuntu's i386 start files carry no property, so the file is unmarked |
| `gcc-mixed-full` | landing pads in the code, no marking: `unmarked.o` lost it |
| `gcc-mixed-none` | no landing pads apart from the start files' five |
| `gcc-number-STORED` | the numbers are stored, compared and added as 32-bit values and must not count |
| `gcc-number-AS_ARGUMENT` | the number is also passed in a register, which looks like a pointer: `victim` counts, a known limit |
| `glibc231-none-stripped` | `__libc_csu_init` and `__libc_csu_fini` bring landing pads into a program built without them |
| `aarch64/gcc-nopie-standard` | `adrp` and `add` pairs, and a table without relocations |

With `-Wl,-z,cet-report=error` GNU ld 2.42 prints
`/tmp/unmarked.o: error: missing IBT and SHSTK properties`, and lld 18.1.3
prints `/tmp/unmarked.o: -z cet-report: file does not have
GNU_PROPERTY_X86_FEATURE_1_IBT property` and the same line for SHSTK.
