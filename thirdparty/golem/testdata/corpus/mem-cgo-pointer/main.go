package cgopointer

/*
#include <stdlib.h>

void render(void *p);
void store(void *p);
*/
import "C"
import "unsafe"

// Frame's memory holds Go pointers: the Next field and the string header.
type Frame struct {
	Next *Frame
	Name string
}

// Handing C a pointer to memory that contains Go pointers is the CGO-003
// defect: C could store the pointer and reach the Go heap with it.
func frame(f *Frame) {
	C.render(unsafe.Pointer(f)) // golem:want finding rule=GOLEM-MS-CGO-003 cwe=119
}

// A slice of strings is memory full of string headers, which are pointers.
func strings_(ss []string) {
	C.store(unsafe.Pointer(&ss[0])) // golem:want finding rule=GOLEM-MS-CGO-003 cwe=119
}

// Byte memory holds no pointers, so a view into a byte slice is allowed.
func bytes(b []byte) {
	C.store(unsafe.Pointer(&b[0])) // golem:want-not finding rule=GOLEM-MS-CGO-003
}

// A pointer into C memory is a C pointer, not a Go one.
func cMemory(cs *C.char) {
	C.store(unsafe.Pointer(cs)) // golem:want-not finding rule=GOLEM-MS-CGO-003
}
