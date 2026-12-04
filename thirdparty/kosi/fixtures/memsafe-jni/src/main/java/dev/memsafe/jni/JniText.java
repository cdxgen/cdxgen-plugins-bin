package dev.memsafe.jni;

/**
 * The Java half of the JNI seam: methods whose bodies live outside the JVM.
 * The `native` modifier is the fact the inventory reads, and the length
 * parameter beside the byte array is the pair JNI-001 checks.
 */
public class JniText {

    static {
        System.loadLibrary("jnitext");
    }

    public static native void copyInto(byte[] data, int len);

    public native int hash(byte[] data);
}
