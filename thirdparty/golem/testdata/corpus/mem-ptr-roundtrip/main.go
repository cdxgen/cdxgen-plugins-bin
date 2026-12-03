package ptrroundtrip

import (
	"syscall"
	"unsafe"
)

// stored holds a uintptr that came from an unsafe.Pointer, in package memory.
var stored uintptr

// The uintptr escapes into package memory here; the round trip itself is the
// conversion back in load.
func store(p *byte) {
	stored = uintptr(unsafe.Pointer(p))
}

// A uintptr that sat in memory converted back is the PTR-001 defect.
func load() {
	_ = *(*byte)(unsafe.Pointer(stored)) // golem:want finding rule=GOLEM-MS-PTR-001 cwe=119
}

// The round trip stays inside one expression, which the unsafe rules allow.
func inline(p *byte) {
	_ = unsafe.Pointer(uintptr(unsafe.Pointer(p)) + 1) // golem:want-not finding rule=GOLEM-MS-PTR-001
}

// A conversion passed straight to a raw syscall is allowed as well.
func raw(p *byte) {
	syscall.Syscall(1, 2, uintptr(unsafe.Pointer(p)), 0) // golem:want-not finding rule=GOLEM-MS-PTR-001
}
