// fixture: Kotlin/Native's kotlinx.cinterop as memory-safety findings, on
// the syntax tier of name resolution: the resolved tier analyses against the
// JVM platform, so the cinterop names reach it unresolved and match through
// the file's imports. KN-001 fires where a memScoped allocation is returned
// or stored into a field, the escape that outlives the scope; KN-002 fires
// where a StableRef is used after dispose or never disposed at all. The
// good twins keep the allocation inside the scope and dispose exactly once.
//
// kosi:want-not finding rule=KOSI-MS-KN-001 cwe=562 mode=resolved fn=~goodScoped
// kosi:want-not finding rule=KOSI-MS-KN-002 mode=resolved fn=~goodDispose
// kosi:want finding rule=KOSI-MS-KN-001 cwe=562 mode=resolved fn=~badReturn
// kosi:want finding rule=KOSI-MS-KN-001 cwe=562 mode=resolved fn=~badFieldStore
// kosi:want finding rule=KOSI-MS-KN-002 cwe=416 mode=resolved fn=~badUseAfterDispose
// kosi:want finding rule=KOSI-MS-KN-002 cwe=401 mode=resolved fn=~badNeverDisposed
// mode=resolved: the boundary is read from the lowered KIR.
package dev.memsafe.kn

import kotlinx.cinterop.StableRef
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray

class KnSlices {
    var keep: Any? = null

    fun badReturn(): Any? {
        val holder = allocArray<Byte>(16)
        // The scoped allocation leaves the function.
        return holder
    }

    fun badFieldStore() {
        // The scoped allocation lands in the object's field.
        keep = alloc<ByteVar>()
    }

    fun goodScoped(): Int {
        val holder = allocArray<Byte>(16)
        // The allocation stays inside the scope; the size is a copy.
        return 16
    }

    fun badUseAfterDispose(x: Any): Any? {
        val ref = StableRef.create(x)
        ref.dispose()
        return ref.get()
    }

    fun badNeverDisposed(x: Any): Any {
        val ref = StableRef.create(x)
        // No dispose on any path, and the ref never escapes.
        return x
    }

    fun goodDispose(x: Any) {
        val ref = StableRef.create(x)
        ref.dispose()
    }
}
