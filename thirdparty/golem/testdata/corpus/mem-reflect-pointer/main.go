package reflpointer

import (
	"reflect"
	"unsafe"
)

// The raw address from the reflect API feeds pointer arithmetic, which is
// the REFL-001 defect.
func arithmetic(v reflect.Value) {
	p := v.UnsafePointer()
	_ = unsafe.Add(p, 8) // golem:want finding rule=GOLEM-MS-REFL-001 cwe=119
}

// The raw address from UnsafeAddr reaches unsafe.Slice through the
// conversions that retype it, which is the same defect.
func slice(v reflect.Value) {
	off := v.UnsafeAddr()
	_ = unsafe.Slice((*byte)(unsafe.Pointer(off)), 8) // golem:want finding rule=GOLEM-MS-REFL-001 cwe=119
}

// NewAt reattaches a type to the address instead of doing arithmetic with
// it, which is what the reflect API is for.
func retype(v reflect.Value) {
	_ = reflect.NewAt(v.Type(), v.UnsafePointer()) // golem:want-not finding rule=GOLEM-MS-REFL-001
}
