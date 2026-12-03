# MIPS64 and PowerPC 64 fixtures

Two shared libraries built from `triples.c` with the GCC cross compilers in Debian trixie:

```bash
mips64el-linux-gnuabi64-gcc -O2 -fPIC -shared -s -Wl,-z,max-page-size=4096 -Wl,-z,common-page-size=4096 -o mips64el-xhash.so triples.c
powerpc64le-linux-gnu-gcc -O2 -fPIC -shared -s -Wl,-z,max-page-size=4096 -Wl,-z,common-page-size=4096 -o ppc64le-traceback.so triples.c
```

`mips64el-xhash.so` has a `.MIPS.xhash` section, which LIEF 1.0 does not read, so LIEF counts more dynamic symbols than `.dynsym` holds. `ppc64le-traceback.so` has GCC's traceback table inside the size of each function, after the final `blr`.

Expected values come from `llvm-objdump -d` and `llvm-readelf -S` on these files: `copy_name` is at 0x8b0 (MIPS64, 0x4c bytes) and 0x790 (PowerPC 64, 0x54 bytes), and `.dynsym` holds 11 entries in the MIPS64 file, where LIEF 1.0 counts 139.
