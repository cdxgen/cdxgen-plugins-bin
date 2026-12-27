package io.cdxgen.kosi.project

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ExtractionCacheTest {

    private val temp: Path = Files.createTempDirectory("kosi-extraction-test").toRealPath()
    private val posix = "posix" in temp.fileSystem.supportedFileAttributeViews()

    @AfterTest
    fun removeTemp() {
        temp.toFile().deleteRecursively()
    }

    /** The directory every run of this user shares, once a run has made it. */
    private fun shared(): Path = assertNotNull(ExtractionCache(temp).directory("aar")).parent

    private fun aar(content: String): Path {
        val aar = temp.resolve("lib.aar")
        ZipOutputStream(Files.newOutputStream(aar)).use { zip ->
            zip.putNextEntry(ZipEntry("classes.jar"))
            zip.write(content.toByteArray())
            zip.closeEntry()
        }
        return aar
    }

    private fun extracted(aar: Path): Path = ClasspathResolver.usableArtifact(aar, ExtractionCache(temp))

    @Test
    fun runsOfOneUserShareADirectoryThatOnlyTheyCanUse() {
        val first = shared()
        assertEquals(first, shared())
        assertEquals(temp, first.parent)
        if (posix) assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(first)))
        val left = Files.list(temp).use { it.toList() }
        assertEquals(listOf(first), left, "the directory made to learn the owner is gone")
    }

    @Test
    fun anExtractedLibraryIsReusedUntilTheAarChanges() {
        val aar = aar("one")
        val first = extracted(aar)
        assertEquals("one", Files.readString(first))
        val written = FileTime.fromMillis(1000)
        Files.setLastModifiedTime(first, written)
        assertEquals(first, extracted(aar))
        assertEquals(written, Files.getLastModifiedTime(first), "nothing is extracted again")

        aar("another")
        val second = extracted(aar)
        assertNotEquals(first, second)
        assertEquals("another", Files.readString(second))
        assertEquals(1, Files.list(second.parent).use { it.count() }, "no partial file stays")
    }

    @Test
    fun aDirectoryThatOthersCanWriteIsNotUsed() {
        if (!posix) return
        val planted = extracted(aar("real"))
        Files.writeString(planted, "planted")
        val shared = shared()
        for (mode in listOf("rwxrwx---", "rwx----w-")) {
            Files.setPosixFilePermissions(shared, PosixFilePermissions.fromString(mode))
            val used = extracted(temp.resolve("lib.aar"))
            assertFalse(used.startsWith(shared), mode)
            assertEquals("real", Files.readString(used))
            val own = used.parent.parent.parent
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(own)))
        }
    }

    @Test
    fun aLinkInPlaceOfTheDirectoryIsNotFollowed() {
        if (!posix) return
        val shared = shared()
        val elsewhere = temp.resolve("elsewhere")
        Files.move(shared, elsewhere)
        Files.createSymbolicLink(shared, elsewhere)
        val used = extracted(aar("real"))
        assertFalse(used.toRealPath().startsWith(elsewhere))
        assertEquals("real", Files.readString(used))
        assertTrue(Files.list(elsewhere.resolve("aar")).use { it.count() } == 0L)
    }

    @Test
    fun withNoPlaceToWriteTheAarItselfIsReturned() {
        val aar = aar("real")
        val nowhere = ExtractionCache(temp.resolve("missing"))
        assertEquals(null, nowhere.directory("aar"))
        assertEquals(aar, ClasspathResolver.usableArtifact(aar, nowhere))
    }
}
