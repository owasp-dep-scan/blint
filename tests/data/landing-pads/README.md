# Landing-pad programs

`pads.cpp` holds one function for each exception shape: a single handler, nested handlers, a handler that rethrows, destructors without a handler, `noexcept`, `catch (...)`, a function whose error path the compiler moves away, a switch in a try block, a string built in a handler, a call with constant arguments in a handler, and one function without any table. `lpstart-*.s` is a function in two parts whose table counts the pads from the second part.

`build.sh` compiles them inside an Ubuntu 24.04 container of the target platform (g++ 13.3.0, clang 18.1.3, binutils 2.42):

```sh
docker run --rm --platform linux/amd64 -v "$PWD:/work" -w /work ubuntu:24.04 \
    sh -c "apt-get update -qq && apt-get install -y -qq g++ g++-multilib clang binutils && ./build.sh"
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work ubuntu:24.04 \
    sh -c "apt-get update -qq && apt-get install -y -qq g++ clang binutils && ./build.sh"
```

Each program `<arch>/<tag>` has the assembly it was built from (`<tag>.s`) and a twin with its local labels kept (`<tag>.labels`).

| tag | what it adds |
| --- | --- |
| `gcc-O0`, `gcc-O2`, `clang-O0`, `clang-O2` | shared libraries; gcc at `-O2` on x86-64 moves handlers to `.text.unlikely`, each part with its own table |
| `gcc-O2-nopie` | absolute table pointers |
| `gcc-O2-noncall` | `-fnon-call-exceptions`: ranges without a call |
| `gcc-O2-m32` | i386 (x86-64 container only) |
| `clang-O2-bbsections` | a section and a table for each basic block, with an explicit pad base (x86-64 container only) |
| `lpstart` | the hand-written two-part function |

`python3 truth.py [llvm-bin-directory]` writes `truth/<arch>-<tag>.json`. It reads the call-site directives in the `.s` files, places their labels with `llvm-nm`, and lists the calls in each range with `llvm-objdump`. blint is not involved.

Only the programs and truth files that `tests/test_landing_pads.py` reads are committed. The assembly and the `.labels` twins are left out, so `truth.py` needs a rebuild first.
