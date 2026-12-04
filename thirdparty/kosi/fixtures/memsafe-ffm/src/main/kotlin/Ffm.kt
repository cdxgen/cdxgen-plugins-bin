// fixture: the Foreign Function and Memory API's restricted methods as
// memory-safety findings. FFM-001 fires where a segment is reinterpreted to
// a size beyond the extent the code itself allocated, arithmetic over its
// own byteSize, or a size from a security-pack source; FFM-002 fires where
// a segment that came from a downcall or an address is reinterpreted into
// an arena that outlives any scope. The good twins reinterpret to the
// segment's own byteSize or into a confined arena.
//
// kosi:want-not finding rule=KOSI-MS-FFM-001 cwe=125 mode=resolved fn=~goodSized
// kosi:want-not finding rule=KOSI-MS-FFM-002 mode=resolved fn=~goodConfined
// kosi:want finding rule=KOSI-MS-FFM-001 cwe=125 mode=resolved fn=~badArithmeticSize
// kosi:want finding rule=KOSI-MS-FFM-001 cwe=125 mode=resolved fn=~badConstantSize
// kosi:want finding rule=KOSI-MS-FFM-001 cwe=125 mode=resolved fn=~badUntrustedSize
// kosi:want finding rule=KOSI-MS-FFM-002 cwe=416 mode=resolved fn=~badGlobalArena
// mode=resolved: the boundary is read from the lowered KIR.
package dev.memsafe.ffm

import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup

class FfmSlices {

    fun badArithmeticSize(arena: Arena): MemorySegment {
        val seg = arena.allocate(16)
        // Twice the extent the allocation fixed.
        return seg.reinterpret(seg.byteSize * 2)
    }

    fun badConstantSize(arena: Arena): MemorySegment {
        val seg = arena.allocate(16)
        // Sixty-four bytes over a sixteen-byte allocation.
        return seg.reinterpret(64)
    }

    fun badUntrustedSize(arena: Arena): MemorySegment {
        val seg = arena.allocate(16)
        val size = readLine()!!.toLong()
        return seg.reinterpret(size)
    }

    fun goodSized(arena: Arena): MemorySegment {
        val seg = arena.allocate(16)
        return seg.reinterpret(seg.byteSize)
    }

    fun badGlobalArena(lookup: SymbolLookup): MemorySegment {
        // A zero-length address segment reinterpreted into the global arena:
        // the memory outlives every scope that could free it.
        val addr = lookup.find("hash_init").orElseThrow()
        return addr.reinterpret(64, Arena.global())
    }

    fun goodConfined(lookup: SymbolLookup): MemorySegment {
        val addr = lookup.find("hash_init").orElseThrow()
        return addr.reinterpret(64, Arena.ofConfined())
    }
}
