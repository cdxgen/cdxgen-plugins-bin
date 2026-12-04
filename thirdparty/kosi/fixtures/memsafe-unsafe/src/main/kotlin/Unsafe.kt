// fixture: sun.misc.Unsafe as memory-safety findings. UNSAFE-001 fires where
// a read or write sits at an offset beyond the extent the code itself
// allocated, or arithmetic over it, or where the allocation length comes
// from a security-pack source; UNSAFE-002 covers the allocator lifecycle:
// the double free, the use after free, and the allocation no path frees.
// The good twins bound by the extent and free exactly once.
//
// kosi:want-not finding rule=KOSI-MS-UNSAFE-001 cwe=787 mode=resolved fn=~goodBounded
// kosi:want-not finding rule=KOSI-MS-UNSAFE-002 mode=resolved fn=~goodBounded
// The pair frees, so the leak arm must stay quiet on it.
// kosi:want-not finding rule=KOSI-MS-UNSAFE-002 cwe=401 mode=resolved fn=~badDoubleFree
// kosi:want finding rule=KOSI-MS-UNSAFE-001 cwe=787 mode=resolved fn=~badWriteBeyond
// kosi:want finding rule=KOSI-MS-UNSAFE-001 cwe=125 mode=resolved fn=~badReadBeyond
// kosi:want finding rule=KOSI-MS-UNSAFE-002 cwe=415 confidence=high mode=resolved fn=~badDoubleFree
// kosi:want finding rule=KOSI-MS-UNSAFE-002 cwe=416 confidence=high mode=resolved fn=~badUseAfterFree
// kosi:want finding rule=KOSI-MS-UNSAFE-002 cwe=401 confidence=low mode=resolved fn=~badLeak
// kosi:want finding rule=KOSI-MS-UNSAFE-001 cwe=787 mode=resolved fn=~badUntrustedLength
// mode=resolved: the boundary is read from the lowered KIR.
package dev.memsafe.unsafe

class UnsafeSlices(private val theUnsafe: sun.misc.Unsafe) {

    fun badWriteBeyond(base: Long): Long {
        val addr = theUnsafe.allocateMemory(8)
        // The extent is eight bytes; the write sits sixteen bytes in.
        theUnsafe.putLong(addr, 16L, 1L)
        theUnsafe.freeMemory(addr)
        return addr
    }

    fun badReadBeyond(base: Long): Long {
        val addr = theUnsafe.allocateMemory(8)
        val v = theUnsafe.getLong(addr, 40L)
        theUnsafe.freeMemory(addr)
        return v
    }

    fun goodBounded(base: Long): Long {
        val addr = theUnsafe.allocateMemory(8)
        theUnsafe.putLong(addr, 0L, 1L)
        val v = theUnsafe.getLong(addr)
        theUnsafe.freeMemory(addr)
        return v
    }

    fun badDoubleFree(): Long {
        val addr = theUnsafe.allocateMemory(8)
        theUnsafe.freeMemory(addr)
        theUnsafe.freeMemory(addr)
        return 0L
    }

    fun badUseAfterFree(): Long {
        val addr = theUnsafe.allocateMemory(8)
        theUnsafe.freeMemory(addr)
        return theUnsafe.getLong(addr)
    }

    fun badLeak(): Long {
        val addr = theUnsafe.allocateMemory(8)
        theUnsafe.putLong(addr, 0L, 1L)
        // No free on any path, and the address never escapes this function:
        // the allocation is lost here.
        return 1L
    }

    fun badUntrustedLength(): Long {
        // The allocation size comes from a taint-pack source.
        val len = readLine()!!.toLong()
        val addr = theUnsafe.allocateMemory(len)
        theUnsafe.freeMemory(addr)
        return addr
    }
}
