// fixture: the JNI boundary as memory-safety findings. JNI-001 fires where a
// call into a native method pairs a buffer with a length that is not an
// extent read of that buffer (a constant, or arithmetic over the size);
// JNI-002 fires where an argument reaches the boundary from a security-pack
// source. The good twins pass the buffer's own size and stay silent.
//
// kosi:want-not finding rule=KOSI-MS-JNI-001 cwe=130 mode=resolved fn=~goodKotlin
// kosi:want-not finding rule=KOSI-MS-JNI-001 cwe=130 mode=resolved fn=~goodJava
// kosi:want-not finding rule=KOSI-MS-JNI-002 mode=resolved fn=~goodKotlin
// JNI-002 owns the untrusted site, so JNI-001 must stay quiet on it.
// kosi:want-not finding rule=KOSI-MS-JNI-001 mode=resolved fn=~badUntrusted
// kosi:want finding rule=KOSI-MS-JNI-001 cwe=130 mode=resolved fn=~badConstant
// kosi:want finding rule=KOSI-MS-JNI-001 cwe=130 mode=resolved fn=~badJavaNative
// kosi:want finding rule=KOSI-MS-JNI-002 cwe=20 mode=resolved fn=~badUntrusted
// mode=resolved: the boundary is read from the lowered KIR (the syntax tier
// sees neither the external fun nor the Java native modifier).
package dev.memsafe.jni

object Bindings {
    // The binding site, in the object's initializer: the JVM runs this as
    // the class's <clinit>, and the lowering carries it under that name.
    init {
        System.loadLibrary("jnitext")
    }
}

// The Kotlin half of the seam: an external fun backed by the JNI library.
external fun nativeCopy(data: ByteArray, len: Int): Int

fun badConstant(input: ByteArray): Int {
    // A fixed length that is not the buffer's size: the native side may
    // read past what the caller allocated.
    return nativeCopy(input, 4096)
}

fun goodKotlin(input: ByteArray): Int {
    // The buffer's own extent: nothing to flag.
    return nativeCopy(input, input.size)
}

fun badUntrusted(): Int {
    // Request data reaching the native boundary from a taint-pack source.
    return nativeCopy(readLine()!!.toByteArray(), readLine()!!.length)
}

fun badJavaNative(data: ByteArray) {
    // The Java twin: a `native` modifier on a Java method, the same seam.
    JniText.copyInto(data, 9999)
}

fun goodJava(data: ByteArray) {
    JniText.copyInto(data, data.size)
}
