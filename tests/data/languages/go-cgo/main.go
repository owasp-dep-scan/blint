package main

/*
#include <string.h>
static int cfn(char *d, const char *s) { strcpy(d, s); return (int)strlen(d); }
*/
import "C"
import ("fmt"; "unsafe")

func main() {
	buf := make([]byte, 64)
	s := C.CString("hello")
	n := C.cfn((*C.char)(unsafe.Pointer(&buf[0])), s)
	fmt.Println(n)
}
