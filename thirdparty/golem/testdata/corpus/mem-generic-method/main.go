// The repro of the generic-receiver naming defect: a method of a generic
// type must keep its receiver in the finding's function name, the way
// go/types prints the generic origin, so it cannot collide with a
// package-level function of the same name or with another generic type's
// method.
package main

import "unsafe"

type Box[T any] struct{ addr uintptr }

func (b *Box[T]) Store(p *T) { b.addr = uintptr(unsafe.Pointer(p)) }
func (b *Box[T]) Load() *T   { return (*T)(unsafe.Pointer(b.addr)) } // golem:want finding rule=GOLEM-MS-PTR-001 cwe=119 function=example.com/golem/corpus/mem-generic-method.(*Box[T]).Load

type Plain struct{ addr uintptr }

func (b *Plain) Load() *byte { return (*byte)(unsafe.Pointer(b.addr)) } // golem:want finding rule=GOLEM-MS-PTR-001 cwe=119 function=example.com/golem/corpus/mem-generic-method.(*Plain).Load

func main() {
	v := 1
	b := &Box[int]{}
	b.Store(&v)
	_ = b.Load()
	p := &Plain{}
	_ = p.Load()
}
