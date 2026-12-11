# mingw-w64 GCC fixtures with a COFF symbol table

GNU ld keeps a COFF symbol table in the image, so these two name their own
functions without a PDB. A COFF symbol's value is an offset into its
section, which is what `tests/test_pe_memory_safety.py` checks the call
naming against. Both are built from `p2.c` in an Ubuntu 24.04 container:

```sh
docker run --rm -v "$PWD:/w" -w /w ubuntu:24.04 sh -c '
  apt-get update -qq && apt-get install -y -qq gcc-mingw-w64-x86-64 &&
  x86_64-w64-mingw32-gcc -O2 -static -fstack-protector-strong -o gcc-canary-static.exe p2.c &&
  x86_64-w64-mingw32-gcc -O2 -D_FORTIFY_SOURCE=2 -o gcc-fortify.exe p2.c'
```

| fixture | expected facts under `--disassemble` |
| --- | --- |
| `gcc-canary-static.exe` | `has_canary` true: `main` calls the statically linked `__stack_chk_fail` twice (`x86_64-w64-mingw32-objdump -d` shows both calls); `fortify` "not fortified" |
| `gcc-fortify.exe` | `fortify` "fortified" through the locally defined `__strcpy_chk`; `has_canary` false |
