// fixture: JNA's Pointer surface as memory-safety findings. JNA-001 fires
// where a Pointer read or write sits at an offset beyond the extent the
// Memory itself fixed, where the offset is arithmetic or comes from a
// security-pack source, or where a raw Pointer is built from untrusted
// data. The good twins read within the known extent.
//
// The run is classpathless: com.sun.jna reaches the analysis through the
// file's imports, the same route a dependency-tier run takes when the jar
// is absent, so the entry tolerates the resolution errors that spelling
// legitimately carries.
//
// kosi:want-not finding rule=KOSI-MS-JNA-001 cwe=125 mode=resolved fn=~goodWithin
// kosi:want finding rule=KOSI-MS-JNA-001 cwe=125 mode=resolved fn=~badBeyond
// kosi:want finding rule=KOSI-MS-JNA-001 cwe=125 mode=resolved fn=~badUntrustedOffset
// kosi:want finding rule=KOSI-MS-JNA-001 cwe=787 mode=resolved fn=~badUntrustedPointer
// mode=resolved: the boundary is read from the lowered KIR.
package dev.memsafe.jna

import com.sun.jna.Memory
import com.sun.jna.Pointer

class JnaSlices {

    fun badBeyond(): Int {
        val mem = Memory(16)
        // Four bytes starting at 64, over a sixteen-byte allocation.
        return mem.getInt(64)
    }

    fun goodWithin(): Int {
        val mem = Memory(16)
        // Four bytes starting at 4 stay inside the extent.
        return mem.getInt(4)
    }

    fun badUntrustedOffset(): Int {
        val mem = Memory(16)
        val off = readLine()!!.toInt()
        return mem.getInt(off)
    }

    fun badUntrustedPointer(): Long {
        val addr = readLine()!!.toLong()
        // A raw Pointer over an address request data supplied.
        val ptr = Pointer(addr)
        return ptr.getLong(0)
    }
}
