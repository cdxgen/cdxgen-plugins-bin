package cgodoublefree

/*
#include <stdlib.h>
*/
import "C"
import "unsafe"

// The second free releases memory the first free already released.
func doubleFree() {
	p := C.CString("x")
	C.free(unsafe.Pointer(p))
	C.free(unsafe.Pointer(p)) // golem:want finding rule=GOLEM-MS-CGO-002 cwe=415
}

// Reading through the pointer after the free is the use-after-free shape.
func useAfterFree() {
	p := C.CString("y")
	C.free(unsafe.Pointer(p))
	_ = C.GoString(p) // golem:want finding rule=GOLEM-MS-CGO-002 cwe=416
}

// One use, then one free, is the correct order.
func single() {
	p := C.CString("z")
	_ = C.GoString(p)
	C.free(unsafe.Pointer(p)) // golem:want-not finding rule=GOLEM-MS-CGO-002
}
