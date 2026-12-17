/* Built with zig 0.17.1 (mingw-w64 headers and the ucrt import library):
 *   zig cc -target x86_64-windows-gnu -O1 -g0 -fno-inline \
 *     -o secure_copy.exe secure_copy.c
 * Each function copies 32 bytes into a 16-byte stack buffer with a
 * secure CRT copy. C11 K.3.7.1.1 and K.3.7.1.2: the copy runs only when
 * count <= destsz, so a destsz of 16 refuses the 32-byte copy, while a
 * destsz of 64 lets it write 32 bytes into the 16-byte buffer.
 */
#include <string.h>

int sink(const char *p);

__declspec(noinline) int memcpy_s_refused(const char *src) {
    char buf[16];
    memcpy_s(buf, 16, src, 32);
    return sink(buf);
}

__declspec(noinline) int memcpy_s_lying_size(const char *src) {
    char buf[16];
    memcpy_s(buf, 64, src, 32);
    return sink(buf);
}

__declspec(noinline) int memmove_s_refused(const char *src) {
    char buf[16];
    memmove_s(buf, 16, src, 32);
    return sink(buf);
}

__declspec(noinline) int memmove_s_lying_size(const char *src) {
    char buf[16];
    memmove_s(buf, 64, src, 32);
    return sink(buf);
}

__declspec(noinline) int sink(const char *p) { return p[0]; }

int main(int argc, char **argv) {
    return memcpy_s_refused(argv[0]) + memcpy_s_lying_size(argv[0]) + memmove_s_refused(argv[0])
        + memmove_s_lying_size(argv[0]);
}
