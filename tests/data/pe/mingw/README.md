# mingw PE fact fixtures

Every executable here is built from `probe.c` with zig (`zig cc -target
x86_64-windows-gnu -O2 -g`), one build flag differing per variant:

```sh
zig cc -target x86_64-windows-gnu -O2 -g -o baseline.exe probe.c
zig cc -target x86_64-windows-gnu -O2 -g -DWITH_CANARY -fstack-protector-strong -o canary-strong.exe probe.c
zig cc -target x86_64-windows-gnu -O2 -g -DWITH_FORTIFY -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -o fortify-2.exe probe.c
```

`tests/test_pe_memory_safety.py` reads exactly these files.

mingw-w64 links `__stack_chk_fail` and the `__*_chk` wrappers into every
image statically, so the image itself names none of them; zig's lld-link
emits no COFF symbol table either, and the names live in the PDB it writes
beside the executable. That is why `baseline.exe` ships without its PDB
(it covers the no-names case, where no verdict may be given) and the other
two ship with theirs.

| fixture | expected facts under `--disassemble` |
| --- | --- |
| `baseline.exe` (no PDB) | no canary or FORTIFY verdict at all: without names, the absence of a named call proves nothing; `fortify` reads "not determined" with its reason |
| `canary-strong.exe` (+ PDB) | `has_canary` true (a call reaches `__stack_chk_fail`), `fortify` "not fortified" |
| `fortify-2.exe` (+ PDB) | `fortify` "fortified" through `__strcpy_chk`, `has_canary` false |
