package io.cdxgen.kosi.project

import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** A symbol belongs to the jar that holds it, and to no jar when that is not certain. */
class LibraryIndexTest {

    private fun jar(name: String, vararg entries: String, purl: String = "pkg:maven/g/$name@1"): ClasspathResolver.ResolvedJar {
        val path = Files.createTempDirectory("kosi-index").resolve("$name.jar")
        ZipOutputStream(Files.newOutputStream(path)).use { zip ->
            for (entry in entries) {
                zip.putNextEntry(ZipEntry(entry))
                zip.closeEntry()
            }
        }
        return ClasspathResolver.ResolvedJar(path, purl, null, name)
    }

    @Test
    fun theLibraryWithTheClassWinsOverOneWithACommonPackagePrefix() {
        val index = LibraryIndex.of(
            listOf(
                jar("guava", "com/google/common/base/Joiner.class", "com/google/thirdparty/Suffix.class"),
                jar(
                    "gson",
                    "META-INF/versions/9/module-info.class",
                    "META-INF/versions/9/com/google/common/base/Fake.class",
                    "module-info.class",
                    "com/google/gson/Gson.class",
                    "com/google/gson/Outer\$Inner.class",
                ),
            ),
        )
        assertEquals("pkg:maven/g/gson@1", index.ofSymbol("com.google.gson.Gson"))
        assertEquals("pkg:maven/g/gson@1", index.ofSymbol("com.google.gson.Gson.toJson"))
        assertEquals("pkg:maven/g/gson@1", index.ofSymbol("com.google.gson.Outer.Inner.run"))
        assertEquals("pkg:maven/g/gson@1", index.ofWildcard("com.google.gson"))
        assertEquals("pkg:maven/g/guava@1", index.ofSymbol("com.google.common.base.Joiner"))
        assertNull(index.ofSymbol("com.google.common.base.Fake"))
        assertNull(index.ofSymbol("com.google.other.Thing"))
    }

    @Test
    fun aFunctionInASharedPackageBelongsToTheJarWithItsClass() {
        val core = jar("core", "META-INF/core.kotlin_module", "k/client/Client.class", "k/client/BuildersKt.class")
        val cio = jar("cio", "META-INF/cio.kotlin_module", "k/client/EngineKt.class", "k/client/cio/Cio.class")
        val index = LibraryIndex.of(listOf(cio, core))
        assertEquals("pkg:maven/g/core@1", index.ofSymbol("k.client.get", setOf("k.client.BuildersKt")))
        assertEquals("pkg:maven/g/cio@1", index.ofSymbol("k.client.cio.helper"))
        assertEquals("", index.ofSymbol("k.client.get"), "two jars have the package and nothing says which holds the function")
        assertEquals("", index.ofWildcard("k.client"))
    }

    @Test
    fun severalVersionsOfOneLibraryGiveAPurlWithoutAVersion() {
        val index = LibraryIndex.of(
            listOf(
                jar("old", "a/Api.class", purl = "pkg:maven/g/lib@1"),
                jar("new", "a/Api.class", "a/Added.class", purl = "pkg:maven/g/lib@2"),
                jar("unstated", "a/Api.class", purl = "pkg:maven/g/lib"),
                jar("vendored", "a/Added.class", purl = ""),
            ),
        )
        assertEquals("pkg:maven/g/lib", index.ofSymbol("a.Api.call"))
        assertEquals("", index.ofSymbol("a.Added"), "a jar of unknown origin holds the class too")
    }

    @Test
    fun thereIsNoPurlWhenTwoLibrariesHoldTheClassOrTheJarHasNone() {
        val index = LibraryIndex.of(
            listOf(
                jar("original", "a/Shared.class"),
                jar("shaded", "a/Shared.class"),
                jar("vendored", "b/Plain.class", purl = ""),
                jar("xml", "javax/xml/Parser.class", "org/xerces/Impl.class"),
            ),
        ) { it.startsWith("javax.xml") }
        assertEquals("", index.ofSymbol("a.Shared"))
        assertEquals("", index.ofSymbol("b.Plain.run"))
        assertNull(index.ofSymbol("javax.xml.Parser"), "the JVM loads the JDK's copy")
        assertEquals("pkg:maven/g/xml@1", index.ofSymbol("org.xerces.Impl"))
    }
}
