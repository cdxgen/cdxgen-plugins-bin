package finalizerkeepalive

/*
#include <stdlib.h>
*/
import "C"
import (
	"runtime"
	"unsafe"
)

// Plane's raw field is the memory the finalizer releases.
type Plane struct {
	raw *C.char
}

// The field is read through uintptr after the object's last use, and no
// runtime.KeepAlive holds the object across the read: the finalizer can run
// first and release the memory the uintptr points at.
func lost(w *Plane) {
	runtime.SetFinalizer(w, func(w *Plane) { C.free(unsafe.Pointer(w.raw)) })
	u := uintptr(unsafe.Pointer(w.raw)) // golem:want finding rule=GOLEM-MS-KEEP-001 cwe=416
	_ = u
}

// runtime.KeepAlive holds the object until after the read, so the finalizer
// cannot run in between.
func kept(w *Plane) {
	runtime.SetFinalizer(w, func(w *Plane) { C.free(unsafe.Pointer(w.raw)) })
	u := uintptr(unsafe.Pointer(w.raw))
	runtime.KeepAlive(w) // golem:want-not finding rule=GOLEM-MS-KEEP-001
	_ = u
}
