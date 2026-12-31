package io.cdxgen.kosi.front

import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.KosiReport
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.JavaFileObject
import javax.tools.SimpleJavaFileObject
import javax.tools.ToolProvider
import kotlin.io.path.writeText
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Projects on disk with real compiled jars in their own Gradle cache, and the edges a report has for them. */
internal object LibraryProjects {

    fun project(vararg files: Pair<String, String>): Path {
        val root = Files.createTempDirectory("kosi-library-calls")
        for ((path, text) in files) {
            val file = root.resolve(path)
            Files.createDirectories(file.parent)
            file.writeText(text.trimIndent())
        }
        return root
    }

    /** Compiles [sources] (class name to Java source), which may use earlier libraries, into the jar the Gradle cache would hold. */
    fun library(root: Path, group: String, artifact: String, version: String, vararg sources: Pair<String, String>) {
        val classes = Files.createTempDirectory("kosi-library-classes")
        val units = sources.map { (name, text) ->
            object : SimpleJavaFileObject(URI.create("string:///${name.replace('.', '/')}.java"), JavaFileObject.Kind.SOURCE) {
                override fun getCharContent(ignoreEncodingErrors: Boolean): CharSequence = text
            }
        }
        val cache = Files.createDirectories(root.resolve(".gradle"))
        val earlier = Files.walk(cache).use { walk -> walk.filter { it.toString().endsWith(".jar") }.toList() }
        val classpath = (earlier + System.getProperty("java.class.path")).joinToString(java.io.File.pathSeparator)
        val compiler = ToolProvider.getSystemJavaCompiler()
        assertTrue(compiler.getTask(null, null, null, listOf("-d", classes.toString(), "-classpath", classpath), null, units).call())
        jar(root, group, artifact, version, classes) { true }
    }

    /** Puts the compiled Kotlin [packageName] of these tests into the jar the Gradle cache would hold. */
    fun kotlinLibrary(root: Path, group: String, artifact: String, version: String, packageName: String) {
        val classes = Path.of(LibraryProjects::class.java.protectionDomain.codeSource.location.toURI())
        jar(root, group, artifact, version, classes) {
            it.startsWith(packageName.replace('.', '/') + "/") || it.endsWith(".kotlin_module")
        }
    }

    private fun jar(root: Path, group: String, artifact: String, version: String, classes: Path, holds: (String) -> Boolean) {
        val dir = Files.createDirectories(root.resolve(".gradle/$group/$artifact/$version/abc"))
        JarOutputStream(Files.newOutputStream(dir.resolve("$artifact-$version.jar"))).use { jar ->
            // The shape of a multi-release jar.
            jar.putNextEntry(JarEntry("META-INF/versions/9/module-info.class"))
            Files.walk(classes).use { walk ->
                for (file in walk.filter { Files.isRegularFile(it) }.sorted()) {
                    val name = classes.relativize(file).toString().replace('\\', '/')
                    if (!holds(name)) continue
                    jar.putNextEntry(JarEntry(name))
                    Files.copy(file, jar)
                }
            }
        }
    }

    fun analyze(root: Path, options: AnalyzeOptions = AnalyzeOptions(backend = Backend.RESOLVED)): KosiReport =
        Analyzer.analyze(root, options, commit = "test")

    /** `caller -> callee [purl]` for every edge out of the workspace. */
    fun libraryEdges(report: KosiReport): List<String> {
        val graph = assertNotNull(report.callGraph)
        val nodes = graph.nodes.associateBy { it.id }
        return graph.edges.filter { nodes.getValue(it.targetId).external }.map {
            val callee = nodes.getValue(it.targetId)
            "${nodes.getValue(it.sourceId).canonicalName} -> ${callee.canonicalName} [${callee.purl}]"
        }.sorted()
    }
}
