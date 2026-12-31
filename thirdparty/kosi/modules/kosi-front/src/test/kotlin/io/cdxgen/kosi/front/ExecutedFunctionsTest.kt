package io.cdxgen.kosi.front

import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.CallGraphNode
import io.cdxgen.kosi.schema.CallerReasons
import io.cdxgen.kosi.schema.KosiReport
import org.jetbrains.org.objectweb.asm.ClassReader
import org.jetbrains.org.objectweb.asm.ClassWriter
import org.jetbrains.org.objectweb.asm.Opcodes
import org.jetbrains.org.objectweb.asm.tree.ClassNode
import org.jetbrains.org.objectweb.asm.tree.InsnList
import org.jetbrains.org.objectweb.asm.tree.LdcInsnNode
import org.jetbrains.org.objectweb.asm.tree.LineNumberNode
import org.jetbrains.org.objectweb.asm.tree.MethodInsnNode
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Runs the sample programs below `src/test/resources/executed` with a record
 * of every function that executes, and compares it with the report. A function
 * that ran and that nothing runs according to the report is a wrong answer,
 * and so is `public-api` alone, because the samples are applications.
 *
 * `KOSI_SAMPLES` names another directory of samples, and `KOSI_SAMPLES_CP`
 * the jars they need.
 */
class ExecutedFunctionsTest {

    /** A method that ran: its class and descriptor as the JVM has them, and the first line of its code. */
    private data class Executed(val owner: String, val name: String, val descriptor: String, val file: String, val line: Int)

    private val work = Files.createTempDirectory("kosi-executed").toFile()
    private val java = File(System.getProperty("java.home"), "bin/java").path
    private val libraries = System.getProperty("kosi.sampleLibraries").split(File.pathSeparator) +
        System.getenv("KOSI_SAMPLES_CP").orEmpty().split(File.pathSeparator).filter { it.isNotEmpty() }

    @Test
    fun aFunctionThatRunsHasAReason() {
        val samples = File(System.getenv("KOSI_SAMPLES") ?: "src/test/resources/executed").listFiles()!!.filter { it.isDirectory }.sortedBy { it.name }
        assertTrue(samples.isNotEmpty())
        compile(samples)
        val wrong = mutableListOf<String>()
        var functions = 0
        for (sample in samples) {
            val executed = run(sample)
            val log = File(work, "${sample.name}.log").readText()
            if (executed.isEmpty() || "error:" in log || EXCEPTION in log) wrong.add("${sample.name} did not run as it should: ${log.take(3000)}")
            // Without its jars less is known, and that must not turn into a wrong answer.
            for ((known, jars) in listOf("with its jars" to libraries, "without a jar" to emptyList())) {
                val options = AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("main"), classpath = jars)
                val report = Analyzer.analyze(sample.toPath().toAbsolutePath().normalize(), options, commit = "test")
                val (compared, unreached, found) = compare(report, executed)
                functions += compared
                println("${sample.name} $known: ${executed.size} methods ran, $compared compared, $unreached of them not reached, ${found.size} wrong")
                found.forEach { wrong.add("${sample.name} $known: $it") }
            }
        }
        println("$functions comparisons of functions that ran in ${samples.size} samples, ${wrong.size} have a wrong answer")
        assertEquals("", wrong.joinToString("\n"))
    }

    private fun compile(samples: List<File>) {
        val classpath = System.getProperty("kosi.kotlinCompiler") + File.pathSeparator + System.getProperty("java.class.path").split(File.pathSeparator).filter { File(it).isDirectory }.joinToString(File.pathSeparator)
        val arguments = samples.map { sample -> "${sample.path}|${File(work, sample.name).apply { mkdirs() }.path}|${libraries.joinToString(File.pathSeparator)}" }
        val process = ProcessBuilder(listOf(java, "-Djava.awt.headless=true", "-cp", classpath, SampleCompiler::class.java.name) + arguments)
            .redirectErrorStream(true).redirectOutput(File(work, "compiler.log")).start()
        assertTrue(process.waitFor(10, TimeUnit.MINUTES) && process.exitValue() == 0, File(work, "compiler.log").readText().take(4000))
    }

    /** Runs every class of [sample] with a `main` and gives the methods that ran. */
    private fun run(sample: File): Set<Executed> {
        val classes = File(work, sample.name)
        val methods = HashMap<String, Executed>()
        val mains = sortedSetOf<String>()
        for (file in classes.walkTopDown().filter { it.extension == "class" }.toList()) record(file, methods, mains)
        val resources = File(sample, "src/main/resources")
        for (file in resources.walkTopDown().filter { it.isFile }) {
            val target = File(classes, file.relativeTo(resources).path)
            target.parentFile.mkdirs()
            file.copyTo(target, overwrite = true)
        }
        val executed = File(work, "${sample.name}.executed")
        val classpath = (listOf(classes.path) + libraries + System.getProperty("java.class.path").split(File.pathSeparator).filter { File(it).isDirectory }).joinToString(File.pathSeparator)
        for (main in mains) {
            val process = ProcessBuilder(java, "-Djava.awt.headless=true", "-Dkosi.executed=${executed.path}", "-cp", classpath, main)
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.appendTo(File(work, "${sample.name}.log"))).start()
            if (!process.waitFor(60, TimeUnit.SECONDS)) process.destroyForcibly()
        }
        return if (executed.exists()) executed.readLines().mapNotNullTo(LinkedHashSet()) { methods[it] } else emptySet()
    }

    /** Adds a call of [ExecutedRecorder] to the start of every method of a class file. */
    private fun record(file: File, methods: MutableMap<String, Executed>, mains: MutableSet<String>) {
        val bytes = file.readBytes()
        // The reader knows the class files of Java 16. Later ones differ in attributes that are copied as they are.
        val version = bytes[7]
        bytes[7] = minOf(version.toInt(), Opcodes.V16).toByte()
        val reader = ClassReader(bytes)
        val node = ClassNode()
        reader.accept(node, 0)
        for (method in node.methods) {
            if (method.instructions.size() == 0) continue
            val isGenerated = method.access and (Opcodes.ACC_SYNTHETIC or Opcodes.ACC_BRIDGE) != 0
            if (method.name == "main" && method.access and Opcodes.ACC_STATIC != 0 && method.desc in MAINS && (!isGenerated || method.desc != "()V")) mains.add(node.name.replace('/', '.'))
            if (isGenerated) continue
            val line = method.instructions.toArray().filterIsInstance<LineNumberNode>().minOfOrNull { it.line } ?: continue
            val id = "${node.name}.${method.name}${method.desc}"
            methods[id] = Executed(node.name, method.name, method.desc, node.sourceFile ?: continue, line)
            method.instructions.insert(
                InsnList().apply {
                    add(LdcInsnNode(id))
                    add(MethodInsnNode(Opcodes.INVOKESTATIC, ExecutedRecorder::class.java.name.replace('.', '/'), "ran", "(Ljava/lang/String;)V", false))
                },
            )
            method.maxStack++
        }
        val writer = ClassWriter(reader, 0)
        node.accept(writer)
        file.writeBytes(writer.toByteArray().also { it[7] = version })
    }

    /** How many of [executed] the report has, how many of them no root reaches, and the wrong answers. */
    private fun compare(report: KosiReport, executed: Set<Executed>): Triple<Int, Int, List<String>> {
        val graph = report.callGraph!!
        val answers = graph.reachability.associate { it.nodeId to it.possibleCallers }
        val nodes = graph.nodes.filter { it.local && it.position != null }.groupBy { it.position!!.filename.substringAfterLast('/') }
        val creators = report.declarations.filter { it.possibleCreators != null }.associate { it.canonicalName to it.possibleCreators!! }
        val wrong = sortedSetOf<String>()
        val reached = graph.reachability.filter { it.reached }.mapTo(HashSet()) { it.nodeId }
        var compared = 0
        var unreached = 0
        for (method in executed) {
            if (method.name == "<init>") creators[method.owner.replace('/', '.').replace('$', '.')]?.let { if (isWrong(it)) wrong.add("class ${method.owner} $it") }
            val names = setOf(method.name, method.name.substringBefore('$').substringBefore('-'))
            var found = nodes[method.file].orEmpty().filter { it.canonicalName.substringAfterLast('.') in names && it.position!!.line <= method.line }
            val chain = method.owner.replace('/', '.').replace('$', '.')
            for (narrower in listOf<(CallGraphNode) -> Boolean>(
                { it.canonicalName == "$chain.${method.name}" },
                { it.jvmDescriptor?.substringBefore(')') == method.descriptor.substringBefore(')') },
            )) found = found.filter(narrower).ifEmpty { found }
            val nearest = found.maxOfOrNull { it.position!!.line } ?: continue
            val candidates = found.filter { it.position!!.line == nearest }
            compared++
            if (candidates.none { it.id in reached }) unreached++
            val given = candidates.map { answers[it.id] }
            if (given.all { it != null && isWrong(it) }) wrong.add("${method.owner}.${method.name}:${method.line} ${given.first()}")
        }
        return Triple(compared, unreached, wrong.toList())
    }

    private fun isWrong(reasons: List<String>): Boolean = reasons.all { it == CallerReasons.PUBLIC_API }

    private companion object {
        /** What a sample writes when it ends with an exception. */
        const val EXCEPTION = "Exception in thread \"main\""
        val MAINS = setOf("([Ljava/lang/String;)V", "()V")
    }
}
