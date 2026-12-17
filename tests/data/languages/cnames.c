#include <string.h>
__attribute__((noinline)) int ZSTD_compress(char *d, const char *s) { strcpy(d, s); return (int)strlen(d); }
__attribute__((noinline)) int RNG_init(int x) { return x * 7 + 1; }
__attribute__((noinline)) int Ttest_case(int x) { return x ^ 0x55; }
__attribute__((noinline)) int D3DCompile(int x) { return x - 9; }
__attribute__((noinline)) int D2D1Factory2(int x) { return x - 3; }
__attribute__((noinline)) int _Znot_cpp(int x) { return x + 3; }
__attribute__((noinline)) int __lib_u32(int x) { return x + 4; }
__attribute__((noinline)) int plain_c(int x) { return x + 5; }
int main(int argc, char **argv) { char b[32]; return ZSTD_compress(b, argv[0]) + RNG_init(argc) + Ttest_case(argc) + D3DCompile(argc) + D2D1Factory2(argc) + _Znot_cpp(argc) + __lib_u32(argc) + plain_c(argc); }
