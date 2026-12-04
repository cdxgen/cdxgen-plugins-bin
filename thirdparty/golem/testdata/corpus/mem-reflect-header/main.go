package reflheader

import (
	"reflect"
	"unsafe"
)

// Building a header as a value detaches it from the slice it claims to
// describe, which is the HDR-001 defect.
func builtHeader(data unsafe.Pointer, n int) {
	h := reflect.SliceHeader{Data: uintptr(data), Len: n, Cap: n} // golem:want finding rule=GOLEM-MS-HDR-001 cwe=119
	_ = *(*[]byte)(unsafe.Pointer(&h))
}

// A var of a header type is a header built by hand too, whatever fills it
// later.
func declaredHeader() {
	var h reflect.SliceHeader // golem:want finding rule=GOLEM-MS-HDR-001 cwe=119
	h.Len = 1
}

// Taking the address of the real slice keeps the header in sync with the
// runtime's own, which is the documented safe shape.
func realHeader(s []byte) uintptr {
	h := (*reflect.SliceHeader)(unsafe.Pointer(&s)) // golem:want-not finding rule=GOLEM-MS-HDR-001
	return h.Data
}
