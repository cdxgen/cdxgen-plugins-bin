package ptroffset

import "unsafe"

// The offset is a parameter no guard bounds by the object extent.
func unbounded(p *byte, n int) {
	_ = unsafe.Add(unsafe.Pointer(p), n) // golem:want finding rule=GOLEM-MS-PTR-002 cwe=823
}

// The offset comes from the base slice's own extent.
func bounded(buf []byte) {
	_ = unsafe.Add(unsafe.Pointer(&buf[0]), len(buf)) // golem:want-not finding rule=GOLEM-MS-PTR-002
}

// An early exit bounds the offset by the extent before the arithmetic runs.
func guarded(buf []byte, n int) {
	if n > len(buf) {
		return
	}
	_ = unsafe.Add(unsafe.Pointer(&buf[0]), n) // golem:want-not finding rule=GOLEM-MS-PTR-002
}

// A bound against a bare number is not a bound by the extent: the object p
// points at can be smaller than three bytes.
func constantGuard(p *byte, n int) {
	if n > 3 {
		return
	}
	_ = unsafe.Add(unsafe.Pointer(p), n) // golem:want finding rule=GOLEM-MS-PTR-002 cwe=823
}

// Inline arithmetic with a constant offset stays inside one expression.
func fixedOffset(p *byte) {
	_ = unsafe.Pointer(uintptr(unsafe.Pointer(p)) + 8) // golem:want-not finding rule=GOLEM-MS-PTR-002
}
