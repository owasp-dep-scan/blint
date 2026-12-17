/* A fixed-length copy past a stack buffer, written for the blint
 * memory-safety tests (MIT). Built for Android with the NDK r27 clang
 * (aarch64-linux-android30-clang -O1 -fno-builtin -shared), so the shared
 * object carries .note.android.ident and needs bionic's libc.so. The
 * Linux twin is built with Homebrew clang 23.1.7 (--target=aarch64-linux-gnu
 * -fuse-ld=lld -O1 -fno-builtin -nostdlib -shared) against a stub
 * libc.so.6, so it needs glibc's soname and carries no Android note. The
 * default-on COPY-001 has no precision measured on Android, so the
 * analysis records it as not assessed there instead of applying the Linux
 * measurement. */
void *memcpy(void *dst, const void *src, __SIZE_TYPE__ n);

__attribute__((noinline)) int bad_copy(const char *s)
{
    char b[8];
    memcpy(b, s, 64);
    return b[1];
}
