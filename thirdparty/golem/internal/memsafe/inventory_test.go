package memsafe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// runSource parses and type-checks one synthetic file with the same faked
// check the textual cgo read uses, walks it, and returns the findings.
func runSource(t *testing.T, code string) []findingLine {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "src/test.go", code, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parsing: %v", err)
	}
	findings, err := Run([]SourceFile{{
		Path:    "/root/src/test.go",
		PkgPath: "example.com/test",
		Fset:    fset,
		File:    file,
		Info:    TypeCheckCgoFile(fset, file),
	}}, "/root")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	out := make([]findingLine, 0, len(findings))
	for _, finding := range findings {
		out = append(out, findingLine{rule: finding.RuleID, cwe: finding.CWE, line: finding.Line})
	}
	return out
}

type findingLine struct {
	rule string
	cwe  int
	line int
}

func has(t *testing.T, findings []findingLine, rule string, line int) {
	t.Helper()
	for _, finding := range findings {
		if finding.rule == rule && (line == 0 || finding.line == line) {
			return
		}
	}
	t.Fatalf("no finding of %s on line %d in %v", rule, line, findings)
}

func none(t *testing.T, findings []findingLine, rule string) {
	t.Helper()
	for _, finding := range findings {
		if finding.rule == rule {
			t.Fatalf("unexpected finding of %s in %v", rule, findings)
		}
	}
}

// noneOn asserts the rule does not fire on the given line, so a test can
// require one site to stay silent while another fires.
func noneOn(t *testing.T, findings []findingLine, rule string, line int) {
	t.Helper()
	for _, finding := range findings {
		if finding.rule == rule && finding.line == line {
			t.Fatalf("unexpected finding of %s on line %d in %v", rule, line, findings)
		}
	}
}

func TestPointerRoundtripThroughMemory(t *testing.T) {
	findings := runSource(t, `package main

import "unsafe"

var stored uintptr

func store(p *byte) {
	stored = uintptr(unsafe.Pointer(p))
}

func load() {
	_ = *(*byte)(unsafe.Pointer(stored))
}

func inline(p *byte) {
	_ = unsafe.Pointer(uintptr(p) + 1)
}
`)
	has(t, findings, "GOLEM-MS-PTR-001", 12)
	none(t, findings, "GOLEM-MS-PTR-002")
}

func TestPointerRoundtripSyscallAllowed(t *testing.T) {
	findings := runSource(t, `package main

import (
	"syscall"
	"unsafe"
)

func raw(p *byte) {
	syscall.Syscall(1, 2, uintptr(unsafe.Pointer(p)), 0)
}
`)
	none(t, findings, "GOLEM-MS-PTR-001")
	none(t, findings, "GOLEM-MS-PTR-002")
}

func TestUnboundedPointerOffset(t *testing.T) {
	findings := runSource(t, `package main

import "unsafe"

func bad(p *byte, n int) {
	_ = unsafe.Add(unsafe.Pointer(p), n)
}

func good(buf []byte) {
	_ = unsafe.Add(unsafe.Pointer(&buf[0]), len(buf))
}

func guarded(buf []byte, n int) {
	if n > len(buf) {
		return
	}
	_ = unsafe.Add(unsafe.Pointer(&buf[0]), n)
}

func unguarded(buf []byte, n int) {
	if n > 3 {
		return
	}
	_ = unsafe.Add(unsafe.Pointer(&buf[0]), n)
}
`)
	has(t, findings, "GOLEM-MS-PTR-002", 6)
	noneOn(t, findings, "GOLEM-MS-PTR-002", 10) // the bounded twin stays silent
	noneOn(t, findings, "GOLEM-MS-PTR-002", 17) // the guarded twin stays silent
	has(t, findings, "GOLEM-MS-PTR-002", 24)    // a constant bound is not a bound by the extent
}

func TestReflectHeaderConstruction(t *testing.T) {
	findings := runSource(t, `package main

import (
	"reflect"
	"unsafe"
)

func bad(data unsafe.Pointer, n int) {
	h := reflect.SliceHeader{Data: uintptr(data), Len: n, Cap: n}
	_ = *(*[]byte)(unsafe.Pointer(&h))
}

func good(s []byte) uintptr {
	h := (*reflect.SliceHeader)(unsafe.Pointer(&s))
	return h.Data
}
`)
	has(t, findings, "GOLEM-MS-HDR-001", 9)
}

func TestUnboundedUnsafeSliceLength(t *testing.T) {
	findings := runSource(t, `package main

import "unsafe"

func bad(p *byte, n int) []byte {
	return unsafe.Slice(p, n)
}

func good(buf []byte) []byte {
	return unsafe.Slice(&buf[0], len(buf))
}
`)
	has(t, findings, "GOLEM-MS-SLICE-001", 6)
}

func TestStringAliasMutated(t *testing.T) {
	findings := runSource(t, `package main

import "unsafe"

func bad(b []byte) string {
	s := unsafe.String(&b[0], len(b))
	b[0] = 'x'
	return s
}

func good(b []byte) string {
	s := unsafe.String(&b[0], len(b))
	return s
}
`)
	has(t, findings, "GOLEM-MS-STR-001", 7)
}

func TestCgoLeakAndDoubleFree(t *testing.T) {
	findings := runSource(t, `package main

/*
#include <stdlib.h>
*/
import "C"
import "unsafe"

func leak() {
	p := C.CString("hello")
	_ = p
}

func freed() {
	p := C.CString("world")
	C.free(unsafe.Pointer(p))
}

func deferred(name string) {
	p := C.CString(name)
	defer C.free(unsafe.Pointer(p))
}

func double() {
	p := C.CString("x")
	C.free(unsafe.Pointer(p))
	C.free(unsafe.Pointer(p))
}

func useAfter() {
	p := C.CString("y")
	C.free(unsafe.Pointer(p))
	_ = C.GoString(p)
}
`)
	has(t, findings, "GOLEM-MS-CGO-001", 10) // the allocation the leak loses
	has(t, findings, "GOLEM-MS-CGO-002", 27) // the double free
	has(t, findings, "GOLEM-MS-CGO-002", 33) // the use after free
}

func TestGoPointerToC(t *testing.T) {
	findings := runSource(t, `package main

/*
#include <stdlib.h>
*/
import "C"
import "unsafe"

type Frame struct {
	Next *Frame
	Name string
}

func bad(f *Frame) {
	C.render(unsafe.Pointer(f))
}

func badSlice(ss []string) {
	C.store(unsafe.Pointer(&ss[0]))
}

func goodBytes(b []byte) {
	C.store(unsafe.Pointer(&b[0]))
}
`)
	has(t, findings, "GOLEM-MS-CGO-003", 15)
	has(t, findings, "GOLEM-MS-CGO-003", 19)
}

func TestMmapUseAfterUnmap(t *testing.T) {
	findings := runSource(t, `package main

import "syscall"

func bad(fd int) {
	m, err := syscall.Mmap(fd, 0, 4096, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return
	}
	syscall.Munmap(m)
	_ = m[0]
}

func good(fd int) {
	m, err := syscall.Mmap(fd, 0, 4096, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return
	}
	_ = m[0]
	syscall.Munmap(m)
}
`)
	has(t, findings, "GOLEM-MS-MMAP-001", 11)
}

func TestFinalizerFieldWithoutKeepAlive(t *testing.T) {
	findings := runSource(t, `package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"runtime"
	"unsafe"
)

type Plane struct {
	raw *C.char
}

func bad(w *Plane) {
	runtime.SetFinalizer(w, func(w *Plane) { C.free(unsafe.Pointer(w.raw)) })
	u := uintptr(unsafe.Pointer(w.raw))
	_ = u
}

func good(w *Plane) {
	runtime.SetFinalizer(w, func(w *Plane) { C.free(unsafe.Pointer(w.raw)) })
	u := uintptr(unsafe.Pointer(w.raw))
	runtime.KeepAlive(w)
	_ = u
}
`)
	has(t, findings, "GOLEM-MS-KEEP-001", 18)
}

func TestReflectPointerArithmetic(t *testing.T) {
	findings := runSource(t, `package main

import (
	"reflect"
	"unsafe"
)

func bad(v reflect.Value) {
	p := v.UnsafePointer()
	_ = unsafe.Add(p, 8)
}

func badSlice(v reflect.Value) {
	off := v.UnsafeAddr()
	_ = unsafe.Slice((*byte)(unsafe.Pointer(off)), 8)
}

func good(v reflect.Value) {
	_ = reflect.NewAt(v.Type(), v.UnsafePointer())
}
`)
	has(t, findings, "GOLEM-MS-REFL-001", 10)
	has(t, findings, "GOLEM-MS-REFL-001", 15)
}

func TestTestOnlyConfidenceDrops(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "/root/src/x_test.go", `package main

import "unsafe"

func bad(p *byte, n int) {
	_ = unsafe.Add(unsafe.Pointer(p), n)
}
`, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Run([]SourceFile{{
		Path: "/root/src/x_test.go",
		Fset: fset,
		File: file,
		Info: TypeCheckCgoFile(fset, file),
	}}, "/root")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %v, want one", findings)
	}
	if findings[0].Confidence != "low" {
		t.Fatalf("confidence = %s, want low after the test-only drop", findings[0].Confidence)
	}
	if findings[0].UsageScopes[0] != "test" {
		t.Fatalf("usageScopes = %v, want test", findings[0].UsageScopes)
	}
}

func TestStringDataAliasMutated(t *testing.T) {
	findings := runSource(t, `package main

import "unsafe"

func bad(b []byte) string {
	p := unsafe.StringData(b)
	s := unsafe.String(p, len(b))
	b[0] = 'x'
	return s
}
`)
	has(t, findings, "GOLEM-MS-STR-001", 8)
}

func TestCanonicalFuncNameDropsReceiverParentheses(t *testing.T) {
	code := `package c

type Plain struct{}
type Box[T any] struct{ v T }

func (p Plain) A()        {}
func (p (Plain)) B()      {}
func (p *Plain) C()       {}
func (p (*Plain)) D()     {}
func (p *(Plain)) E()     {}
func (b ((*Box[T]))) F()  {}
func (b *Box[T]) G()      {}
func Free()               {}
`
	file, err := parser.ParseFile(token.NewFileSet(), "c.go", code, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parsing: %v", err)
	}
	want := map[string]string{
		"A":    "example.com/c.Plain.A",
		"B":    "example.com/c.Plain.B",
		"C":    "example.com/c.(*Plain).C",
		"D":    "example.com/c.(*Plain).D",
		"E":    "example.com/c.(*Plain).E",
		"F":    "example.com/c.(*Box[T]).F",
		"G":    "example.com/c.(*Box[T]).G",
		"Free": "example.com/c.Free",
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if got := canonicalFuncName("example.com/c", fn); got != want[fn.Name.Name] {
			t.Errorf("%s: got %q, want %q", fn.Name.Name, got, want[fn.Name.Name])
		}
	}
}
