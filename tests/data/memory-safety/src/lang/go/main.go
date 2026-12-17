// Memory-safety defects reachable from Go: C code called through cgo, and
// unsafe pointer arithmetic that steps past the end of an array. Pure Go
// indexing keeps its bounds checks (calls to runtime.panicIndex).
package main

/*
#include <stdlib.h>
#include <string.h>

static void copy_name(char *dst, const char *src)
{
    strcpy(dst, src); // @expect cwe=120 kind=unbounded-copy sink=strcpy
}

static int bad_cgo_copy(const char *src)
{
    char buf[16];
    copy_name(buf, src);
    return buf[0];
}

static int good_cgo_copy(const char *src)
{
    char buf[16];
    strncpy(buf, src, sizeof(buf) - 1); // @nofinding
    buf[sizeof(buf) - 1] = 0;
    return buf[0];
}
*/
import "C"

import (
	"fmt"
	"os"
	"unsafe"
)

//go:noinline
func badUnsafeAdd(v byte) byte {
	var arr [16]byte
	*(*byte)(unsafe.Add(unsafe.Pointer(&arr[0]), 20)) = v // @expect cwe=787 kind=out-of-bounds-write sink=store needs=frame-layout
	return arr[0]
}

//go:noinline
func goodIndex(arr []byte, i int) byte {
	return arr[i] // @nofinding
}

func main() {
	name := "probe"
	if len(os.Args) > 1 {
		name = os.Args[1]
	}
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	r := int(C.bad_cgo_copy(cs)) + int(C.good_cgo_copy(cs))
	r += int(badUnsafeAdd(1)) + int(goodIndex([]byte(name), 0))
	fmt.Println(r)
}
