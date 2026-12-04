package stringalias

import "unsafe"

// The string aliases the slice's storage, so writing the slice while the
// string is still live changes the immutable string's bytes.
func mutated(b []byte) string {
	s := unsafe.String(&b[0], len(b))
	b[0] = 'x' // golem:want finding rule=GOLEM-MS-STR-001 cwe=664
	return s
}

// A copy is a write the alias does not see: copy reallocates nothing and the
// string is dead by then, but the honest safe shape is to copy the bytes into
// a new string.
func safe(b []byte) string {
	s := unsafe.String(&b[0], len(b))
	_ = s
	return string(b) // golem:want-not finding rule=GOLEM-MS-STR-001
}

// The string dies before the write, so no live alias breaks.
func deadAlias(b []byte) []byte {
	{
		_ = unsafe.String(&b[0], len(b))
	}
	b[0] = 'y' // golem:want-not finding rule=GOLEM-MS-STR-001
	return b
}
