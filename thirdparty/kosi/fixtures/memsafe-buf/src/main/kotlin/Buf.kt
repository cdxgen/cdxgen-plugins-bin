// fixture: a direct ByteBuffer's raw address as a memory-safety finding.
// BUF-001 fires where the address is read out through the reflected
// `address` field (or the field offset Unsafe gives on it) and then passed
// on as a raw address. The good twin hands the buffer itself to the native
// side, which is the shape JNI's own direct-buffer support exists for.
//
// kosi:want-not finding rule=KOSI-MS-BUF-001 cwe=119 mode=resolved fn=~goodBuffer
// kosi:want finding rule=KOSI-MS-BUF-001 cwe=119 mode=resolved fn=~badReflect
// kosi:want finding rule=KOSI-MS-BUF-001 cwe=119 mode=resolved fn=~badUnsafeOffset
// mode=resolved: the boundary is read from the lowered KIR.
package dev.memsafe.buf

class BufSlices(private val theUnsafe: sun.misc.Unsafe) {

    fun badReflect(bb: java.nio.ByteBuffer, sink: (Long) -> Unit): Long {
        val field = java.nio.Buffer::class.java.getDeclaredField("address")
        val addr = field.getLong(bb)
        sink(addr)
        return addr
    }

    fun badUnsafeOffset(bb: java.nio.ByteBuffer, sink: (Long) -> Unit): Long {
        val off = theUnsafe.objectFieldOffset(java.nio.Buffer::class.java.getDeclaredField("address"))
        val addr = theUnsafe.getLong(bb, off)
        sink(addr)
        return addr
    }

    fun goodBuffer(bb: java.nio.ByteBuffer, sink: (Int) -> Unit) {
        // The buffer crosses the boundary whole, with its extent attached.
        sink(bb.capacity())
    }
}
