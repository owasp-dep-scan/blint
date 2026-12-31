# Jump-table fixtures

`bin/` holds five builds of `narrow.c`, a freestanding program with one switch for each index type: `unsigned char`, `unsigned short`, 32- and 64-bit integers, the signed types, a byte and a halfword in memory, the second byte of a word, a masked value and a switch in a loop. It never runs. `tests/test_cfg_indirect_jumps.py` compares the jump tables blint reports for them with `truth.json`.

| file | what it adds |
| --- | --- |
| `x86_64-gcc-O2-nopie-cet` | `notrack jmp *table(,%rax,8)`: absolute entries behind a `ds` prefix |
| `x86_64-gcc-Os-pie` | `cmp al, N; movzx eax, al` ahead of a table of offsets |
| `x86_64-clang-Os-nopie` | absolute entries without the prefix |
| `aarch64-clang-Os-pie` | byte tables, and an index extended a second time after the compare |
| `arm32-gcc-Os-nopie-arm` | the ARM32 `ldrls pc, [pc, rN, lsl #2]` dispatch |

The functions named `un_*` have a switch whose default is unreachable or an interpreter loop with computed gotos. Unless the compiler kept a compare, nothing in the code says how long their tables are, and they must stay unresolved.

## The truth file

`truth.py` reads the compiler's assembly output, where a table is a label followed by one entry for each case. It labels every indirect jump, and `build.sh` links the program with its local labels, so the symbol table gives the addresses of the jumps, the tables and the cases. No value comes from blint. `bounded` says whether the switch checks its index, and a record without `address` is a jump whose table the assembly does not describe as a switch.

The ARM32 `addls pc, pc, rN, asl #2` form has no table: the record names the run of branches behind the jump instead.

## Rebuilding

```sh
docker build -t blint-jump-tables .
docker run --rm -v "$PWD:/work" -w /work blint-jump-tables ./build.sh \
    x86_64-gcc-O2-nopie-cet x86_64-gcc-Os-pie x86_64-clang-Os-nopie \
    aarch64-clang-Os-pie arm32-gcc-Os-nopie-arm
rm -r asm
```

The build uses the cross compilers of Ubuntu 24.04 (GCC 13 and Clang 18). Without arguments, `build.sh` builds all 48 combinations of compiler, optimisation level, link mode and CET.
