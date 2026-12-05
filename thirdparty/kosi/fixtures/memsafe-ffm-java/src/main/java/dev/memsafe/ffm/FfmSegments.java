// fixture: the Foreign Function and Memory API's restricted methods as
// memory-safety findings, in JAVA. This fixture is the Java twin of
// memsafe-ffm: the same six methods, written in Java, annotated the same
// way. FFM-001 fires where a segment is reinterpreted to a size beyond the
// extent the code itself allocated, arithmetic over its own byteSize, or a
// size from a security-pack source; FFM-002 fires where a segment that came
// from a downcall or an address is reinterpreted into an arena that
// outlives any scope. The good twins reinterpret to the segment's own
// byteSize or into a confined arena.
//
// kosi:want-not finding rule=KOSI-MS-FFM-001 cwe=125 mode=resolved fn=~goodSized
// kosi:want finding rule=KOSI-MS-FFM-001 cwe=125 mode=resolved fn=~badArithmeticSize
// kosi:want finding rule=KOSI-MS-FFM-001 cwe=125 mode=resolved fn=~badConstantSize
// kosi:want finding rule=KOSI-MS-FFM-001 cwe=125 mode=resolved fn=~badUntrustedSize
// kosi:want finding rule=KOSI-MS-FFM-002 cwe=416 mode=resolved fn=~badGlobalArena
// kosi:want-not finding rule=KOSI-MS-FFM-002 mode=resolved fn=~goodConfined
// mode=resolved: the boundary is read from the lowered KIR, and the Java
// bodies lower into the same KIR the Kotlin twin's bodies do.
package dev.memsafe.ffm;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;

public class FfmSegments {

    public MemorySegment badArithmeticSize(Arena arena) {
        MemorySegment seg = arena.allocate(16);
        // Twice the extent the allocation fixed.
        return seg.reinterpret(seg.byteSize() * 2);
    }

    public MemorySegment badConstantSize(Arena arena) {
        MemorySegment seg = arena.allocate(16);
        // Sixty-four bytes over a sixteen-byte allocation.
        return seg.reinterpret(64);
    }

    public MemorySegment badUntrustedSize(Arena arena) throws IOException {
        MemorySegment seg = arena.allocate(16);
        // A size read from standard input: the source the taint pack seeds.
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        long size = Long.parseLong(reader.readLine());
        return seg.reinterpret(size);
    }

    public MemorySegment goodSized(Arena arena) {
        MemorySegment seg = arena.allocate(16);
        return seg.reinterpret(seg.byteSize());
    }

    public MemorySegment badGlobalArena(SymbolLookup lookup) {
        // A zero-length address segment reinterpreted into the global arena:
        // the memory outlives every scope that could free it.
        MemorySegment addr = lookup.find("hash_init").orElseThrow();
        return addr.reinterpret(64, Arena.global());
    }

    public MemorySegment goodConfined(SymbolLookup lookup) {
        MemorySegment addr = lookup.find("hash_init").orElseThrow();
        return addr.reinterpret(64, Arena.ofConfined());
    }
}
