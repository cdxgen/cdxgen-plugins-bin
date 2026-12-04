package cgoleak

/*
#include <stdlib.h>
*/
import "C"
import "unsafe"

// The memory C.CString allocated reaches the end of the function with no
// free on this path, which is the CGO-001 leak.
func leak() {
	p := C.CString("hello") // golem:want finding rule=GOLEM-MS-CGO-001 cwe=401
	_ = p
}

// The same allocation, freed on one path only, is the leak-on-a-path shape.
func leakOnAPath(n int) {
	p := C.CString("world") // golem:want finding rule=GOLEM-MS-CGO-001 cwe=401
	if n > 0 {
		C.free(unsafe.Pointer(p))
	}
}

// A free on the straight path releases the allocation.
func freed() {
	p := C.CString("gone")
	C.free(unsafe.Pointer(p)) // golem:want-not finding rule=GOLEM-MS-CGO-001
}

// A deferred free counts on every exit.
func deferred(name string) {
	p := C.CString(name)
	defer C.free(unsafe.Pointer(p)) // golem:want-not finding rule=GOLEM-MS-CGO-001
}
