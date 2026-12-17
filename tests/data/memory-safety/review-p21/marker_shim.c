/* C code linked into the Rust library under a name that starts with
 * rust_, the way an FFI shim is often named. It is C, so its findings are
 * reported like any other C code. */
#include <string.h>

char *rust_shim_local(void)
{
    char buf[32];
    strcpy(buf, "x");
    return buf; /* returns the address of a local */
}
