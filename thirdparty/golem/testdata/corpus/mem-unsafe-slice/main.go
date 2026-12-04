package unsafeslice

import "unsafe"

// The length is a parameter no guard bounds by the base's extent.
func unbounded(p *byte, n int) []byte {
	return unsafe.Slice(p, n) // golem:want finding rule=GOLEM-MS-SLICE-001 cwe=125
}

// A string built with an unbounded length is the same defect.
func unboundedString(b []byte, n int) string {
	return unsafe.String(&b[0], n) // golem:want finding rule=GOLEM-MS-SLICE-001 cwe=125
}

// The length comes from the base slice's own extent.
func bounded(buf []byte) []byte {
	return unsafe.Slice(&buf[0], len(buf)) // golem:want-not finding rule=GOLEM-MS-SLICE-001
}

// A guard bounds the length by the base's extent before the call.
func guarded(buf []byte, n int) []byte {
	if n > len(buf) {
		return nil
	}
	return unsafe.Slice(&buf[0], n) // golem:want-not finding rule=GOLEM-MS-SLICE-001
}

// The string's length comes from the slice's own extent.
func boundedString(b []byte) string {
	return unsafe.String(&b[0], len(b)) // golem:want-not finding rule=GOLEM-MS-SLICE-001
}
