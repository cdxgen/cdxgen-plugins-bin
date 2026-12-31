package io.cdxgen.kosi.front

import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.CallGraphNode
import io.cdxgen.kosi.schema.CallerReasons
import io.cdxgen.kosi.schema.KosiReport
import org.jetbrains.org.objectweb.asm.ClassReader
import org.jetbrains.org.objectweb.asm.ClassWriter
import org.jetbrains.org.objectweb.asm.Opcodes
import org.jetbrains.org.objectweb.asm.tree.AbstractInsnNode
import org.jetbrains.org.objectweb.asm.tree.ClassNode
import org.jetbrains.org.objectweb.asm.tree.InsnList
import org.jetbrains.org.objectweb.asm.tree.InvokeDynamicInsnNode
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

    /** A method that ran: its class and descriptor as the JVM has them, the first line of its code, and whether that code calls anything. */
    private data class Executed(val owner: String, val name: String, val descriptor: String, val file: String, val line: Int, val calls: Boolean)

    private val work = Files.createTempDirectory("kosi-executed").toFile()
    private val java = File(System.getProperty("java.home"), "bin/java").path
    private val libraries = System.getProperty("kosi.sampleLibraries").split(File.pathSeparator) +
        System.getenv("KOSI_SAMPLES_CP").orEmpty().split(File.pathSeparator).filter { it.isNotEmpty() }

    @Test
    fun aFunctionThatRunsIsReachedOrHasAReason() {
        val samples = File(System.getenv("KOSI_SAMPLES") ?: "src/test/resources/executed").listFiles()!!.filter { it.isDirectory }.sortedBy { it.name }
        assertTrue(samples.isNotEmpty())
        // The visibility of a function decides many answers, so each program is also compared with everything public.
        val all = samples + samples.filter { it.name !in ONLY_PRIVATE }.map { withEverythingPublic(it) }
        compile(all)
        val wrong = mutableListOf<String>()
        val total = Comparison()
        for (sample in all) {
            val log = File(work, "${sample.name}.log")
            val executed = run(sample)
            if (executed.isEmpty() || ERRORS.any { it in log.readText() }) wrong.add("${sample.name} did not run as it should: ${log.readText().take(3000)}")
            // Without its jars less is known, and that must not turn into a wrong answer.
            for ((known, jars) in listOf("with its jars" to libraries, "without a jar" to emptyList())) {
                val options = AnalyzeOptions(backend = Backend.RESOLVED, roots = listOf("main"), classpath = jars)
                val report = Analyzer.analyze(sample.toPath().toAbsolutePath().normalize(), options, commit = "test")
                val found = Comparison(report, isWhole = jars.isNotEmpty())
                executed.forEach(found::compare)
                total.add(found)
                println("${sample.name} $known: ${found.summary()}")
                found.wrong.forEach { wrong.add("${sample.name} $known: $it") }
            }
        }
        println("${all.size} programs: ${total.summary()}")
        for ((why, functions) in total.withoutNode.toSortedMap()) println("no node, $why: ${functions.size}")
        for ((why, functions) in total.unreached.toSortedMap()) println("not reached, $why: ${functions.size}")
        assertEquals("", wrong.joinToString("\n"))
    }

    /** A copy of [sample] without `private` and `internal`. The functions that the JVM finds by their name keep their form. */
    private fun withEverythingPublic(sample: File): File = File(work, "source/${sample.name}-public").also { copy ->
        sample.copyRecursively(copy)
        for (file in copy.walkTopDown().filter { it.extension == "kt" || it.extension == "java" }.toList()) {
            val text = file.readText()
            file.writeText(
                if (file.extension == "kt") {
                    text.replace(Regex("""(?:@PublishedApi )?\b(?:private|internal) (?!set\b|constructor\b|get\b)"""), "")
                } else {
                    // The JVM name of an internal function ends with the module, an interface has no body for a public method,
                    // and the methods that `new Iterator<>() {}` adds are private.
                    text.replace("\$main(", "(").lines().joinToString("\n") { if ("interface " in it || "<>() {" in it) it else it.replace(PRIVATE_IN_JAVA, "") }
                },
            )
        }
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
            if (!process.waitFor(60, TimeUnit.SECONDS)) {
                process.destroyForcibly().waitFor()
                File(work, "${sample.name}.log").appendText("\n$STOPPED $main\n")
            }
        }
        return if (executed.exists()) executed.readLines().mapNotNullTo(LinkedHashSet()) { methods[it] } else emptySet()
    }

    /** True for a call that the source has. The compiler adds null checks, the constructor of the superclass and the list of enum entries. */
    private fun callsCode(instruction: AbstractInsnNode, klass: ClassNode): Boolean = when (instruction) {
        is InvokeDynamicInsnNode -> true
        is MethodInsnNode -> instruction.owner !in setOf("kotlin/jvm/internal/Intrinsics", "kotlin/enums/EnumEntriesKt", "java/lang/Enum") &&
            !(instruction.name == "<init>" && instruction.owner in setOf(klass.superName, klass.name)) && instruction.name !in setOf("\$values", "clone")
        else -> false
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
            // The class of `@JvmMultifileClass` only forwards to the class of each file.
            if (isGenerated || method.instructions.any { it is MethodInsnNode && it.owner.startsWith("${node.name}__") }) continue
            val line = method.instructions.toArray().filterIsInstance<LineNumberNode>().minOfOrNull { it.line } ?: continue
            val id = "${node.name}.${method.name}${method.desc}"
            methods[id] = Executed(node.name, method.name, method.desc, node.sourceFile ?: continue, line, method.instructions.any { callsCode(it, node) })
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

    /** Compares the methods that ran with one report, and collects what is wrong. */
    private class Comparison(report: KosiReport? = null, private val isWhole: Boolean = false) {
        val wrong = sortedSetOf<String>()
        /** The methods that no node stands for, by the reason. */
        val withoutNode = HashMap<String, MutableList<String>>()
        /** The methods that the report does not call reached, by the reasons it gives. */
        val unreached = HashMap<String, MutableList<String>>()
        private var ran = 0
        private var reached = 0

        private val answers = report?.callGraph?.reachability.orEmpty().associateBy { it.nodeId }
        private val all = report?.callGraph?.nodes.orEmpty().filter { it.local }
        private val nodes = all.groupBy { classOf(it.canonicalName.substringBeforeLast('.', "")) }
        private val declared = report?.declarations.orEmpty().filter { it.kind in setOf("class", "interface", "object", "enum") }.mapTo(HashSet()) { classOf(it.canonicalName) }
        private val companions = report?.declarations.orEmpty().filter { "companion" in it.modifiers }.mapTo(HashSet()) { classOf(it.canonicalName) }
        private val creators = report?.declarations.orEmpty().filter { it.possibleCreators != null }.associate { it.canonicalName.replace('$', '.') to it.possibleCreators!! }

        fun add(other: Comparison) {
            ran += other.ran
            reached += other.reached
            for ((why, functions) in other.withoutNode) withoutNode.getOrPut(why) { mutableListOf() }.addAll(functions)
            for ((why, functions) in other.unreached) unreached.getOrPut(why) { mutableListOf() }.addAll(functions)
            wrong.addAll(other.wrong)
        }

        fun summary() = "$ran methods ran, $reached of them are reached, ${unreached.values.sumOf { it.size }} are not, ${withoutNode.values.sumOf { it.size }} have no node, ${wrong.size} wrong"

        fun compare(method: Executed) {
            ran++
            val name = "${method.owner}.${method.name}:${method.line}"
            if (method.name == "<init>") creators[method.owner.replace('/', '.').replace('$', '.')]?.let { if (isUnexplained(it)) wrong.add("class ${method.owner} $it") }
            val found = nodesOf(method).ifEmpty {
                val why = whyWithoutNode(method)
                if (why == null) wrong.add("$name has no node") else withoutNode.getOrPut(why) { mutableListOf() }.add(name)
                return
            }
            if (found.any { answers[it.id]?.reached == true }) {
                reached++
                return
            }
            // A constructor without code has no answer of its own. Its class has one when nothing creates it.
            val ofClass = creators[method.owner.replace('/', '.').replace('$', '.')].takeIf { method.name == "<init>" }
            val reasons = found.map { answers[it.id]?.possibleCallers ?: ofClass }
            unreached.getOrPut(reasons.first()?.joinToString() ?: "no answer") { mutableListOf() }.add(name)
            if (method.name == "<init>" && !method.calls && reasons.all { it == null }) return
            if (NOT_REACHED.keys.any { it.matches("${method.owner}.${method.name}") }) return
            // A call that the graph misses is no explanation when every library is known.
            if (reasons.all { it == null || isUnexplained(it) || isWhole && it.none { reason -> reason in EXPLAINED } }) wrong.add("$name is not reached: ${reasons.first()}")
        }

        /** Why the report has no node for [method], or null when it should have one. */
        private fun whyWithoutNode(method: Executed): String? {
            val name = method.name
            if ("\$\$inlined\$" in method.owner) return "a copy of the body of an inline function"
            if (name in setOf("values", "valueOf", "getEntries")) return "a function of every enum"
            val around = functionAround(method)
            if (around != null) {
                val outer = all.filter { it.position?.filename?.endsWith(method.file) == true && it.canonicalName.substringAfterLast('.') == around }
                return if (outer.isEmpty() || outer.any { answers[it.id]?.reached == true || answers[it.id]?.possibleCallers != null }) "a lambda that is part of the function around it" else null
            }
            if (method.calls) return null
            if (name in INITIALIZATIONS) return "a class without code to initialize it"
            return if (Regex("(?:get|set|is)[A-Z0-9].*").matches(name)) "an accessor that only reads or writes its field" else null
        }

        /** The name of the function that a lambda is written in, or null for a function with a name. */
        private fun functionAround(method: Executed): String? {
            if ("\$lambda" in method.name) return method.name.substringBefore("\$lambda")
            val parts = method.owner.split('$')
            return if (parts.last().all(Char::isDigit)) parts.last { !it.all(Char::isDigit) } else null
        }

        private fun isUnexplained(reasons: List<String>): Boolean = reasons.all { it == CallerReasons.PUBLIC_API }

        /** The nodes that stand for [method], all of them in its own class and file. */
        private fun nodesOf(method: Executed): List<CallGraphNode> {
            val owner = classOf(method.owner.replace('/', '.').replace('$', '.').removeSuffix(".DefaultImpls"))
            // `@JvmStatic` puts a function of the companion object into the class.
            val inClass = (nodesIn(owner) + companions.filter { it.dropLast(1) == owner }.flatMap { nodes[it].orEmpty() })
                .filter { it.position?.filename?.substringAfterLast('/').let { file -> file == null || file == method.file } }
            if (method.name in INITIALIZATIONS) {
                // The initialization has the name of the class, and each initializer that of its property.
                val name = method.owner.replace('/', '.').replace('$', '.')
                val whole = all.filter { it.canonicalName == if (method.name == "<clinit>" && it.canonicalName != name) "$name.<clinit>" else name }
                return whole.ifEmpty { inClass.filter { it.canonicalName.endsWith(">") || it.jvmDescriptor == null && "\$lambda" !in it.canonicalName } }
            }
            val before = inClass.filter { (it.position?.line ?: 0) <= method.line }
            if ("\$lambda" in method.name) return lambdasOf(before)
            val names = setOf(method.name, method.name.substringBefore('-'), method.name.substringBefore('$')) + propertyNames(method.name)
            val signature = signatureOf(method.descriptor)
            val named = before.filter { it.canonicalName.substringAfterLast('.') in names }
            val exact = named.filter { signatureOf(it.jvmDescriptor.orEmpty()).substringBefore(')') == signature.substringBefore(')') }
            // `@JvmName` gives a function another name, with the same signature in the same place.
            val renamed = before.filter { it.position?.line == method.line && signatureOf(it.jvmDescriptor.orEmpty(), CONTINUATION in method.descriptor) == signature }
            return nearest(exact.ifEmpty { named }.ifEmpty { renamed }).ifEmpty { if (functionAround(method) != null) lambdasOf(before) else emptyList() }
        }

        private fun lambdasOf(found: List<CallGraphNode>) = nearest(found.filter { "\$lambda" in it.canonicalName })

        /** A suspending function has one parameter more and another result in the JVM. */
        private fun signatureOf(descriptor: String, isSuspending: Boolean = CONTINUATION in descriptor): String =
            if (isSuspending) descriptor.substringBefore(CONTINUATION).substringBefore(')') + ")" else descriptor

        /** The names of the property that an accessor belongs to, and of the accessor in the report. */
        private fun propertyNames(accessor: String): Set<String> {
            val (prefix, name) = Regex("(get|set|is)([A-Z].*)").matchEntire(accessor)?.destructured ?: return emptySet()
            return setOf(name, name.replaceFirstChar(Char::lowercase), "is$name", if (prefix == "is") "getIs$name" else "${prefix}Is$name")
        }

        private fun nodesIn(owner: List<String>): List<CallGraphNode> {
            nodes[owner]?.let { return it }
            // The report names a local class without the function around it.
            val local = nodes.keys.filter { it.size < owner.size && it.last() == owner.last() && owner.take(it.size - 1) == it.dropLast(1) }.maxByOrNull { it.size }
            if (local != null) return nodes.getValue(local)
            // The class of a file is none of the source, and that of a lambda is the class around it.
            return if (owner in declared) emptyList() else if (owner == ANONYMOUS) all.filter { "\$lambda" in it.canonicalName } else nodes[owner.dropLast(1)].orEmpty()
        }

        private fun nearest(found: List<CallGraphNode>): List<CallGraphNode> = found.filter { it.position?.line == found.maxOf { other -> other.position?.line ?: 0 } }

        /** The class that a full name is about. An anonymous class has no name, and a local one is written in a function. */
        private fun classOf(name: String): List<String> {
            val parts = name.split('.').map { if (it.startsWith("<object@") || it.isNotEmpty() && it.all(Char::isDigit)) "<object>" else it.substringBefore('@').trimStart(Char::isDigit) }
            return if (parts.last() == "<object>") ANONYMOUS else parts.filter { it != "<object>" }
        }
    }

    private companion object {
        const val STOPPED = "stopped after a minute:"

        /** What a sample writes when it does not compile or ends with an exception. */
        val ERRORS = listOf("error:", "Exception in thread \"main\"", STOPPED)
        val MAINS = setOf("([Ljava/lang/String;)V", "()V")
        val EXPLAINED = setOf(CallerReasons.FRAMEWORK, CallerReasons.REFLECTION, CallerReasons.UNREAD_FILE)

        val INITIALIZATIONS = setOf("<init>", "<clinit>", "constructor-impl")
        val ANONYMOUS = listOf("<object>")
        const val CONTINUATION = "Lkotlin/coroutines/Continuation;)"
        val PRIVATE_IN_JAVA = Regex("""\bprivate (?!Object (?:readResolve|writeReplace)|void (?:readObject|writeObject)|static final (?:long|java\.io\.ObjectStreamField))""")

        /** A sample whose files declare the same function, which only private functions can. */
        val ONLY_PRIVATE = setOf("overloads-and-unresolved")

        /** The methods that the report does not call reached without giving a reason, and why that is right. */
        val NOT_REACHED = mapOf(
            Regex("demo/Task2\\.(?:run|liveTask2)") to "a library runs the object it is given, and another call of `run` in the program leaves no reason to give",
        )
    }
}
