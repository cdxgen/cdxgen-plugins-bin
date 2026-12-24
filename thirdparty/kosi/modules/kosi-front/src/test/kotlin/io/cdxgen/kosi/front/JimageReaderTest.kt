package io.cdxgen.kosi.front

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.writeBytes
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The native image's only way to a JDK's classes, checked against the JDK's own. */
class JimageReaderTest {

    private val javaHome = Path.of(System.getProperty("java.home"))

    @Test
    fun theRunningJdkReadsTheSameAsThroughTheJrtFilesystem() {
        val image = javaHome.resolve("lib").resolve("modules")
        if (!Files.isRegularFile(image)) return
        assertSameModules(JdkModules.readViaJrt(image), JdkModules.readViaImageReader(image))
    }

    @Test
    fun compressedImagesReadTheSameAsPlainOnes() {
        val jlink = javaHome.resolve("bin").resolve("jlink")
        if (!Files.isRegularFile(jlink)) {
            println("JimageReaderTest: no jlink in $javaHome; compressed images not exercised here")
            return
        }
        val root = Files.createTempDirectory("kosi-jlink")
        fun link(name: String, vararg options: String): Path? {
            val home = root.resolve(name)
            val process = ProcessBuilder(
                jlink.toString(), "--add-modules", "java.base", "--output", home.toString(), *options,
            ).redirectErrorStream(true).redirectOutput(root.resolve("$name.log").toFile()).start()
            return if (process.waitFor() == 0) home.resolve("lib").resolve("modules") else null
        }
        try {
            val plain = JdkModules.readViaImageReader(link("plain") ?: return)
            // 1 shares constant pool strings, zip-6 deflates; a JDK that has
            // dropped an option fails to link and that form is not checked.
            for (level in listOf("1", "zip-6")) {
                val image = link(level, "--compress=$level") ?: continue
                assertSameModules(plain, JdkModules.readViaImageReader(image))
            }
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    /** JDK 27 writes version 1.1, which adds the preview flags (attribute 8). */
    @Test
    fun laterMinorVersionsAndTheirAttributesAreRead() {
        for (order in listOf(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
            for (minor in 0..2) {
                val entries = JimageReader.open(write(image(order, major = 1, minor = minor))).let { reader ->
                    reader.entries().associate { "${it.module}/${it.path}" to reader.content(it) }
                }
                assertEquals(setOf("java.base/java/lang/Object.class", "java.base/META-INF/preview/a/B.class"), entries.keys)
                assertContentEquals(byteArrayOf(1, 2, 3), entries["java.base/java/lang/Object.class"])
                assertContentEquals(byteArrayOf(4, 5), entries["java.base/META-INF/preview/a/B.class"])
            }
        }
        val modules = JdkModules.readViaImageReader(write(image(ByteOrder.LITTLE_ENDIAN, 1, 1)))
        assertEquals(setOf("java/lang/Object.class"), modules.getValue("java.base").keys.toSet())
    }

    @Test
    fun anImageThatCannotBeReadSaysWhy() {
        val version = assertFailsWith<IOException> { JimageReader.open(write(image(ByteOrder.LITTLE_ENDIAN, 2, 0))) }
        assertTrue("version 2.0" in version.message!!, version.message)

        val text = Files.createTempFile("kosi-jimage", ".txt")
        text.writeText("not a module image, only text that is long enough to hold a header")
        assertTrue("is not a module image" in assertFailsWith<IOException> { JimageReader.open(text) }.message!!)

        val whole = image(ByteOrder.LITTLE_ENDIAN, 1, 1)
        assertTrue("truncated" in assertFailsWith<IOException> { JimageReader.open(write(whole.copyOf(40))) }.message!!)
        val noContent = JimageReader.open(write(whole.copyOf(whole.size - 5)))
        assertFailsWith<IOException> { noContent.entries().forEach { noContent.content(it) } }
    }

    private fun assertSameModules(
        expected: Map<String, Map<String, ByteArray>>,
        actual: Map<String, Map<String, ByteArray>>,
    ) {
        assertEquals(expected.keys.toList(), actual.keys.toList())
        for ((module, entries) in expected) {
            val read = actual.getValue(module)
            assertEquals(entries.keys.toList(), read.keys.toList(), module)
            val different = entries.keys.filterNot { entries.getValue(it).contentEquals(read.getValue(it)) }
            assertTrue(different.isEmpty(), "$module: ${different.size} differ, first ${different.take(3)}")
        }
    }

    private fun write(bytes: ByteArray): Path = Files.createTempFile("kosi-jimage", ".modules").also { it.writeBytes(bytes) }

    /** An image of two classes, one directory entry and one unused slot. */
    private fun image(order: ByteOrder, major: Int, minor: Int): ByteArray {
        val strings = ByteArrayOutputStream()
        fun string(value: String): Int = strings.size().also {
            strings.write(value.toByteArray())
            strings.write(0)
        }
        string("")
        val base = string("java.base")
        val clazz = string("class")
        val locations = ByteArrayOutputStream().apply { write(0) }
        fun location(vararg attributes: Pair<Int, Int>): Int = locations.size().also {
            for ((kind, value) in attributes) {
                locations.write((kind shl 3) or 1)
                locations.write(value ushr 8)
                locations.write(value)
            }
            locations.write(0)
        }
        val offsets = listOf(
            location(1 to base, 2 to string("java/lang"), 3 to string("Object"), 4 to clazz, 7 to 3, 8 to 1),
            0,
            location(1 to string("modules"), 3 to base, 7 to 4),
            location(1 to base, 2 to string("META-INF/preview/a"), 3 to string("B"), 4 to clazz, 5 to 3, 7 to 2, 8 to 6),
        )
        val content = byteArrayOf(1, 2, 3, 4, 5)
        return ByteBuffer.allocate(28 + offsets.size * 8 + locations.size() + strings.size() + content.size)
            .order(order)
            .putInt(0xCAFEDADA.toInt()).putInt((major shl 16) or minor).putInt(0).putInt(offsets.size)
            .putInt(offsets.size).putInt(locations.size()).putInt(strings.size())
            .also { buffer -> offsets.forEach { _ -> buffer.putInt(0) } }
            .also { buffer -> offsets.forEach { buffer.putInt(it) } }
            .put(locations.toByteArray()).put(strings.toByteArray()).put(content)
            .array()
    }
}
