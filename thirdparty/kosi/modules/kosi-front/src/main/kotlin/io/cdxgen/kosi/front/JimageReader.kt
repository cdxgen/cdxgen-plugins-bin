package io.cdxgen.kosi.front

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/**
 * Reads the module image (`lib/modules`) of any modular JDK, whatever JDK
 * kosi itself was built with.
 *
 * The JDK's own `jdk.internal.jimage.BasicImageReader` opens only the exact
 * version it was compiled for. A native image carries the reader of the
 * GraalVM that built it, so an image built on 25 reads version 1.0 and
 * refuses the 1.1 that JDK 27 writes.
 *
 * Layout, the same in both versions, integers in the byte order of the
 * platform that wrote the image:
 *
 *     header     7 ints: magic, major << 16 | minor, flags, resource count,
 *                table length, locations size, strings size
 *     redirect   int[table length], the hash table (not needed to list)
 *     offsets    int[table length], offsets into locations
 *     locations  attribute streams: kind << 3 | (length - 1), then the value
 *                in `length` big-endian bytes; a kind of 0 ends the stream
 *     strings    NUL-terminated modified UTF-8
 *     resources  the content, compressed or not
 *
 * Version 1.1 adds attribute 8, the preview flags. Every attribute states its
 * own length, so one this reader does not know is stepped over, and any minor
 * version of major version 1 is accepted.
 */
internal class JimageReader private constructor(private val path: Path, private val buffer: ByteBuffer) {

    private val tableLength = buffer.getInt(16)
    private val locationsSize = buffer.getInt(20)
    private val stringsSize = buffer.getInt(24)
    private val offsetsStart = HEADER_SIZE + tableLength.toLong() * 4
    private val locationsStart = offsetsStart + tableLength.toLong() * 4
    private val stringsStart = locationsStart + locationsSize
    private val resourcesStart = stringsStart + stringsSize

    init {
        if (tableLength < 0 || locationsSize < 0 || stringsSize < 0 || resourcesStart > buffer.capacity()) {
            throw IOException("the module image $path is truncated")
        }
    }

    /** One resource: `<module>/<path>` split, and where its content lies. */
    class Entry(
        val module: String,
        val path: String,
        internal val offset: Long,
        internal val compressedSize: Long,
        internal val size: Long,
    )

    /** Every resource that belongs to a module, in table order. */
    fun entries(): Sequence<Entry> = (0 until tableLength).asSequence()
        .map { buffer.getInt((offsetsStart + it * 4L).toInt()) }
        // Offset 0 holds the empty location of an unused table slot.
        .filter { it != 0 }
        .mapNotNull(::entryAt)

    fun content(entry: Entry): ByteArray {
        val stored = if (entry.compressedSize != 0L) entry.compressedSize else entry.size
        val start = resourcesStart + entry.offset
        if (entry.offset < 0 || stored < 0 || entry.size < 0 || start > buffer.capacity() - stored) {
            throw IOException("${entry.module}/${entry.path} lies outside the module image $path")
        }
        val bytes = ByteArray(stored.toInt())
        buffer.get(start.toInt(), bytes)
        return if (entry.compressedSize != 0L) decompress(entry, bytes) else bytes
    }

    private fun entryAt(location: Int): Entry? {
        val attributes = LongArray(ATTRIBUTE_COUNT)
        var position = locationsStart + location
        while (true) {
            if (location < 0 || position >= stringsStart) {
                throw IOException("bad location offset $location in the module image $path")
            }
            val lead = buffer.get(position.toInt()).toInt() and 0xff
            val kind = lead ushr 3
            if (kind == 0) break
            val length = (lead and 7) + 1
            if (position + length >= stringsStart) {
                throw IOException("bad location offset $location in the module image $path")
            }
            if (kind < ATTRIBUTE_COUNT) {
                var value = 0L
                for (i in 1..length) value = (value shl 8) or (buffer.get((position + i).toInt()).toLong() and 0xff)
                attributes[kind] = value
            }
            position += 1 + length
        }
        val module = string(attributes[ATTRIBUTE_MODULE])
        // "modules" and "packages" are the directory and link trees.
        if (module.isEmpty() || module == "modules" || module == "packages") return null
        val parent = string(attributes[ATTRIBUTE_PARENT])
        val extension = string(attributes[ATTRIBUTE_EXTENSION])
        val name = buildString {
            if (parent.isNotEmpty()) append(parent).append('/')
            append(string(attributes[ATTRIBUTE_BASE]))
            if (extension.isNotEmpty()) append('.').append(extension)
        }
        return Entry(
            module,
            name,
            attributes[ATTRIBUTE_OFFSET],
            attributes[ATTRIBUTE_COMPRESSED],
            attributes[ATTRIBUTE_UNCOMPRESSED],
        )
    }

    /** The bytes of the string at [offset], still in modified UTF-8. */
    private fun stringBytes(offset: Long): ByteArray {
        if (offset < 0 || offset >= stringsSize) {
            throw IOException("bad string offset $offset in the module image $path")
        }
        val start = (stringsStart + offset).toInt()
        var end = start
        while (end < resourcesStart && buffer.get(end) != 0.toByte()) end++
        return ByteArray(end - start).also { buffer.get(start, it) }
    }

    /** Module, package and class names: plain UTF-8 but for NUL and
     *  supplementary characters, which no JDK resource name holds. */
    private fun string(offset: Long): String = String(stringBytes(offset), Charsets.UTF_8)

    // ---- compression (`jlink --compress`) --------------------------------------

    /** Undoes the plugins a resource went through, the last applied first. */
    private fun decompress(entry: Entry, stored: ByteArray): ByteArray {
        var bytes = stored
        while (bytes.size >= RESOURCE_HEADER_SIZE) {
            val header = ByteBuffer.wrap(bytes).order(buffer.order())
            if (header.getInt(0) != RESOURCE_MAGIC) break
            val size = header.getLong(12)
            bytes = when (val plugin = string(header.getInt(20).toLong())) {
                "zip" -> inflate(entry, bytes, size)
                "compact-cp" -> restoreConstantPool(bytes)
                else -> throw IOException(
                    "${entry.module}/${entry.path} in the module image $path uses the unknown compression '$plugin'",
                )
            }
        }
        return bytes
    }

    private fun inflate(entry: Entry, bytes: ByteArray, size: Long): ByteArray {
        if (size !in 0..Int.MAX_VALUE) throw IOException("bad size $size for ${entry.module}/${entry.path}")
        val out = ByteArray(size.toInt())
        val inflater = Inflater()
        try {
            inflater.setInput(bytes, RESOURCE_HEADER_SIZE, bytes.size - RESOURCE_HEADER_SIZE)
            var count = 0
            while (count < out.size) {
                val read = inflater.inflate(out, count, out.size - count)
                if (read == 0) throw IOException("truncated content for ${entry.module}/${entry.path}")
                count += read
            }
            return out
        } catch (e: DataFormatException) {
            throw IOException("corrupt content for ${entry.module}/${entry.path}", e)
        } finally {
            inflater.end()
        }
    }

    /**
     * Puts back the UTF-8 constants that `compact-cp` moved to the image's
     * string table: whole strings (tag 23), and descriptors whose class names
     * were taken out as package and name pairs (tag 25).
     */
    private fun restoreConstantPool(bytes: ByteArray): ByteArray {
        val input = ByteBuffer.wrap(bytes)
        input.position(RESOURCE_HEADER_SIZE)
        val out = ByteArrayOutputStream(bytes.size * 2)
        fun copy(count: Int) {
            out.write(bytes, input.position(), count)
            input.position(input.position() + count)
        }
        fun utf8(value: ByteArray) {
            out.write(1)
            out.write(value.size ushr 8)
            out.write(value.size)
            out.write(value)
        }
        copy(8)
        val count = input.getShort(input.position()).toInt() and 0xffff
        copy(2)
        var index = 1
        while (index < count) {
            when (val tag = input.get(input.position()).toInt()) {
                1 -> copy(3 + (input.getShort(input.position() + 1).toInt() and 0xffff))
                23 -> {
                    input.get()
                    utf8(stringBytes(packedInt(input).toLong()))
                }
                25 -> {
                    input.get()
                    utf8(restoreDescriptor(input))
                }
                5, 6 -> {
                    copy(9)
                    index++
                }
                3, 4, 9, 10, 11, 12, 17, 18 -> copy(5)
                15 -> copy(4)
                7, 8, 16, 19, 20 -> copy(3)
                else -> throw IOException("unknown constant pool tag $tag in the module image $path")
            }
            index++
        }
        copy(input.remaining())
        return out.toByteArray()
    }

    private fun restoreDescriptor(input: ByteBuffer): ByteArray {
        val descriptor = stringBytes(packedInt(input).toLong())
        val length = packedInt(input)
        val names = input.slice(input.position(), length)
        input.position(input.position() + length)
        val out = ByteArrayOutputStream()
        for (byte in descriptor) {
            out.write(byte.toInt())
            if (byte != 'L'.code.toByte()) continue
            val pkg = stringBytes(packedInt(names).toLong())
            if (pkg.isNotEmpty()) {
                out.write(pkg)
                out.write('/'.code)
            }
            out.write(stringBytes(packedInt(names).toLong()))
        }
        return out.toByteArray()
    }

    /** `CompressIndexes`: a set top bit means the next two bits hold the
     *  length in bytes; otherwise the value is a plain 4-byte integer. */
    private fun packedInt(input: ByteBuffer): Int {
        val lead = input.get().toInt()
        val packed = lead and 0x80 != 0
        var value = if (packed) lead and 0x1f else lead
        repeat((if (packed) (lead shr 5) and 3 else 4) - 1) { value = (value shl 8) or (input.get().toInt() and 0xff) }
        return value
    }

    companion object {
        private const val MAGIC = 0xCAFEDADA.toInt()
        private const val RESOURCE_MAGIC = 0xCAFEFAFA.toInt()
        private const val MAJOR_VERSION = 1
        private const val HEADER_SIZE = 7 * 4
        private const val RESOURCE_HEADER_SIZE = 29

        private const val ATTRIBUTE_MODULE = 1
        private const val ATTRIBUTE_PARENT = 2
        private const val ATTRIBUTE_BASE = 3
        private const val ATTRIBUTE_EXTENSION = 4
        private const val ATTRIBUTE_OFFSET = 5
        private const val ATTRIBUTE_COMPRESSED = 6
        private const val ATTRIBUTE_UNCOMPRESSED = 7
        private const val ATTRIBUTE_COUNT = 8

        /** Opens [path], or throws an [IOException] that says why it cannot be read. */
        fun open(path: Path): JimageReader {
            // The mapping stays valid once the channel is closed.
            val buffer = FileChannel.open(path, StandardOpenOption.READ).use { channel ->
                if (channel.size() < HEADER_SIZE) throw IOException("$path is not a module image")
                if (channel.size() > Int.MAX_VALUE) throw IOException("the module image $path is too large")
                channel.map(FileChannel.MapMode.READ_ONLY, 0, channel.size())
            }
            val order = listOf(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)
                .firstOrNull { buffer.order(it).getInt(0) == MAGIC }
                ?: throw IOException("$path is not a module image")
            buffer.order(order)
            val version = buffer.getInt(4)
            if (version ushr 16 != MAJOR_VERSION) {
                throw IOException(
                    "the module image $path has version ${version ushr 16}.${version and 0xffff}, " +
                        "and this kosi reads version $MAJOR_VERSION",
                )
            }
            return JimageReader(path, buffer)
        }
    }
}
