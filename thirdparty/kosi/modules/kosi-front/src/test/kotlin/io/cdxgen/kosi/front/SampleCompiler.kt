package io.cdxgen.kosi.front

import java.io.File
import java.io.PrintStream
import javax.tools.ToolProvider

/**
 * Compiles sample programs in a process of its own, because the Kotlin
 * compiler and the analysis cannot share one. Each argument is
 * `<source directory>|<output directory>|<class path>`.
 */
internal object SampleCompiler {

    @JvmStatic
    fun main(args: Array<String>) {
        for (sample in args) {
            val (from, to, classpath) = sample.split('|')
            val sources = File(from).walkTopDown().filter { it.extension == "kt" || it.extension == "java" }.map { it.path }.sorted().toList()
            val log = PrintStream(File("$to.log"))
            val hasKotlin = sources.any { it.endsWith(".kt") }
            if (hasKotlin) kotlin(log, listOf("-no-stdlib", "-no-reflect", "-nowarn", "-jvm-target", "21", "-module-name", "main", "-cp", classpath, "-d", to) + sources)
            val java = sources.filter { it.endsWith(".java") }
            val options = listOf("-nowarn", "-proc:none", "-parameters", "-cp", classpath + File.pathSeparator + to, "-d", to)
            if (java.isNotEmpty()) ToolProvider.getSystemJavaCompiler().run(null, log, log, *(options + java).toTypedArray())
            log.close()
        }
    }

    private fun kotlin(log: PrintStream, arguments: List<String>) {
        val compiler = Class.forName("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
        compiler.getMethod("exec", PrintStream::class.java, Array<String>::class.java)
            .invoke(compiler.getDeclaredConstructor().newInstance(), log, arguments.toTypedArray())
    }
}
