package io.cdxgen.kosi.front

import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirBranch
import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirFieldGet
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirModule
import io.cdxgen.kosi.kir.KirNew
import io.cdxgen.kosi.kir.KirPhi
import io.cdxgen.kosi.kir.KirReader
import io.cdxgen.kosi.kir.KirReturn
import io.cdxgen.kosi.kir.KirThrow
import io.cdxgen.kosi.kir.KirValidator
import io.cdxgen.kosi.kir.defs
import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Per-construct tests for the Java half of the KIR lowering, shaped like
 * [KirLoweringTest] for the Kotlin half. The harness dumps the same merged
 * module the analysis reads, so a construct that lowers into an invalid CFG
 * fails here at the construct that caused it, not twenty frames deeper in a
 * consumer engine. Every test reads what the lowering emitted, as control
 * flow and calls, rather than the shape of the source.
 */
class JavaKirLoweringTest {

    private fun project(sources: Map<String, String>): Path {
        val root = Files.createTempDirectory("kosi-java-kir-test")
        for ((path, text) in sources) {
            val file = root.resolve(path)
            Files.createDirectories(file.parent)
            file.writeText(text)
        }
        return root
    }

    /** The lowered functions of a project and the dump's warnings (the failures it counted). */
    private class Lowered(val functions: List<KirFunction>, val warnings: List<String>) {
        val failures: String get() = warnings.firstOrNull { it.startsWith("lowering failures") } ?: ""

        fun fn(name: String, descriptor: String? = null): KirFunction =
            functions.single { it.canonicalName == name && (descriptor == null || it.jvmDescriptor == descriptor) }
    }

    private fun lower(root: Path): Lowered {
        val options = AnalyzeOptions(backend = Backend.RESOLVED)
        val (module, warnings) = KirDumper.dumpWithWarnings(root, options)
        val functions = KirReader.read(module).functions
        // The dump already refuses a module that validates dirty; the check
        // is repeated here so a regression names the finding.
        val findings = KirValidator.validate(KirModule(functions))
        assertTrue(findings.isEmpty(), "the lowered module must validate: ${findings.take(5)}")
        return Lowered(functions, warnings)
    }

    private fun lowerOne(body: String, header: String = ""): Lowered =
        lower(
            project(
                mapOf(
                    "src/main/java/dev/t/T.java" to "package dev.t;\n\n$header\npublic class T {\n$body\n}\n",
                ),
            ),
        )

    // ---- control-flow helpers -------------------------------------------------------

    private fun KirFunction.blocks(): List<KirBlock> = body?.blocks ?: throw AssertionError("$canonicalName has no body")

    private fun calleeName(ins: KirIns): String? = when (ins) {
        is KirCall -> ins.callee.fqn
        is KirDynamicCall -> ins.name
        else -> null
    }

    /** Ids of the blocks that hold a call whose callee ends with [suffix]. */
    private fun KirFunction.callBlocks(suffix: String): List<String> =
        blocks().filter { block -> block.instructions.any { calleeName(it)?.endsWith(suffix) == true } }.map { it.id }

    private fun KirFunction.callBlock(suffix: String): String =
        callBlocks(suffix).firstOrNull() ?: throw AssertionError("no call to *$suffix in $canonicalName: ${dumpShape()}")

    private fun KirFunction.callCount(suffix: String): Int =
        blocks().sumOf { block -> block.instructions.count { calleeName(it)?.endsWith(suffix) == true } }

    private fun KirFunction.dumpShape(): String =
        blocks().joinToString("; ") { block ->
            block.id + "[" + block.instructions.joinToString(",") { ins ->
                when (ins) {
                    is KirBranch -> "br ${ins.thenBlock}/${ins.elseBlock}"
                    is KirCall -> "call ${ins.callee.fqn}"
                    is KirDynamicCall -> "dyn ${ins.name}"
                    is KirReturn -> "ret"
                    is KirThrow -> "throw"
                    else -> ins::class.simpleName ?: "?"
                }
            } + "]"
        }

    private fun KirFunction.successors(id: String): List<String> {
        val list = blocks()
        val index = list.indexOfFirst { it.id == id }
        val block = list[index]
        return when (val last = block.instructions.lastOrNull()) {
            is KirBranch -> listOf(last.thenBlock, last.elseBlock).distinct()
            is KirReturn, is KirThrow -> emptyList()
            else -> listOfNotNull(list.getOrNull(index + 1)?.id)
        }
    }

    private fun KirFunction.reaches(from: String, to: String, avoiding: Set<String> = emptySet()): Boolean {
        val seen = HashSet<String>()
        val work = ArrayDeque(listOf(from))
        while (work.isNotEmpty()) {
            val id = work.removeFirst()
            if (id in avoiding || !seen.add(id)) continue
            if (id == to) return true
            work.addAll(successors(id))
        }
        return false
    }

    private fun KirFunction.entry(): String = blocks().first().id

    // ---- existing coverage ----------------------------------------------------------

    @Test
    fun everyBranchNamesABlockTheBodyCarries() {
        val functions = lowerOne(
            """
            public int pick(int x) {
                int r = 0;
                switch (x) {
                    case 1:
                        r = 10;
                        break;
                    case 2:
                        r = 20;
                        break;
                    default:
                        r = 30;
                }
                return r;
            }
            """.trimIndent(),
        ).functions
        val function = functions.single { "pick" in it.canonicalName }
        val body = function.body ?: throw AssertionError("pick must carry a body")
        val ids = body.blocks.map { it.id }.toSet()
        for (block in body.blocks) {
            for (ins in block.instructions) {
                if (ins is KirBranch) {
                    assertTrue(
                        ins.thenBlock in ids && ins.elseBlock in ids,
                        "branch in ${block.id} targets ${ins.thenBlock}/${ins.elseBlock}, " +
                            "but the body carries only $ids",
                    )
                }
            }
        }
        // The last label's false arm is the switch's exit: falling past the
        // last test leaves the statement, it does not enter a block that no
        // lowerer ever fills.
        val lastTest = body.blocks
            .flatMap { it.instructions }
            .filterIsInstance<KirBranch>()
            .filter { it.elseBlock in ids }
            .isNotEmpty()
        assertTrue(lastTest, "the chained label tests must survive the rewrite")
    }

    // ---- try / catch / finally ------------------------------------------------------

    @Test
    fun aHandlerIsNotOnTheNormalPathOfATry() {
        val lowered = lowerOne(
            """
            static void use(Object p) {}
            static void free(Object p) {}
            static void flow(Object p) {
                try { use(p); } catch (RuntimeException e) { free(p); }
                use(p);
            }
            """.trimIndent(),
        )
        val flow = lowered.fn("dev.t.T.flow")
        val handler = flow.callBlock(".free")
        val lastUse = flow.callBlocks(".use").last()
        assertTrue(
            flow.reaches(flow.entry(), lastUse, avoiding = setOf(handler)),
            "the use after the try must be reachable without entering the handler: ${flow.dumpShape()}",
        )
        // Something forks between entering the handler and carrying on.
        val forks = flow.blocks().mapNotNull { it.instructions.lastOrNull() as? KirBranch }
            .filter { it.thenBlock != it.elseBlock }
        assertTrue(
            forks.any { fork ->
                (flow.reaches(fork.thenBlock, handler) && flow.reaches(fork.elseBlock, lastUse, avoiding = setOf(handler))) ||
                    (flow.reaches(fork.elseBlock, handler) && flow.reaches(fork.thenBlock, lastUse, avoiding = setOf(handler)))
            },
            "a fork must choose between the handler and the normal successor: ${flow.dumpShape()}",
        )
    }

    @Test
    fun aReturnInsideATryLowersToAValidBody() {
        val lowered = lowerOne(
            """
            static int g(int[] a) { return a[0]; }
            static int f(int[] a) {
                try { return g(a); } catch (RuntimeException e) { return -1; }
            }
            """.trimIndent(),
        )
        val f = lowered.fn("dev.t.T.f")
        assertTrue(f.blocks().count { block -> block.instructions.any { it is KirReturn } } >= 2, f.dumpShape())
    }

    @Test
    fun aFinallyRunsOnTheReturnPathAndTheExceptionalPath() {
        val lowered = lowerOne(
            """
            static int a() { return 1; }
            static void b() {}
            static int h() {
                try { return a(); } finally { b(); }
            }
            """.trimIndent(),
        )
        val h = lowered.fn("dev.t.T.h")
        // The block that returns a value runs the finally copy first.
        val returning = h.blocks().first { block -> block.instructions.any { it is KirReturn && it.value != null } }
        val cleanup = returning.instructions.indexOfFirst { calleeName(it)?.endsWith(".b") == true }
        val ret = returning.instructions.indexOfFirst { it is KirReturn }
        assertTrue(cleanup in 0 until ret, "finally must run before the return: ${h.dumpShape()}")
        // And once more for the exception no handler takes.
        assertTrue(h.callCount(".b") >= 2, "the exceptional exit runs the finally too: ${h.dumpShape()}")
    }

    @Test
    fun aFinallyRunsBeforeABreakThatLeavesIt() {
        val lowered = lowerOne(
            """
            static void cleanup() {}
            static void body() {}
            static void loop(int n) {
                for (int i = 0; i < n; i++) {
                    try { if (i > 3) break; body(); } finally { cleanup(); }
                }
            }
            """.trimIndent(),
        )
        val loop = lowered.fn("dev.t.T.loop")
        assertTrue(loop.callCount(".cleanup") >= 3, "normal, break and exceptional copies: ${loop.dumpShape()}")
    }

    @Test
    fun resourcesAreClosedOnTheNormalExit() {
        val lowered = lowerOne(
            """
            static void run(java.io.InputStream in) throws java.io.IOException {
                try (java.io.InputStream a = in) { a.read(); }
            }
            """.trimIndent(),
        )
        assertTrue(lowered.fn("dev.t.T.run").callCount("close") >= 1)
    }

    // ---- jumps ----------------------------------------------------------------------

    @Test
    fun aBreakInASwitchLeavesTheSwitchNotTheLoop() {
        val lowered = lowerOne(
            """
            static void one() {}
            static void after() {}
            static void loop(int[] xs) {
                for (int x : xs) {
                    switch (x) {
                        case 1: one(); break;
                        default: break;
                    }
                    after();
                }
            }
            """.trimIndent(),
        )
        val loop = lowered.fn("dev.t.T.loop")
        assertTrue(
            loop.reaches(loop.callBlock(".one"), loop.callBlock(".after"), avoiding = emptySet()),
            "the code after the switch must be reachable from the break: ${loop.dumpShape()}",
        )
        // Not by going around the loop: the arm's jump lands in the switch's exit.
        val armBlock = loop.callBlock(".one")
        val target = loop.successors(armBlock).single()
        assertTrue(loop.reaches(target, loop.callBlock(".after")) && !loop.callBlocks(".after").contains(armBlock))
        assertFalse(
            loop.blocks().any { block ->
                block.id == target && block.instructions.any { it is KirReturn }
            },
            "the break must not land in a block that returns from the function",
        )
    }

    @Test
    fun labelledBreakAndContinueFindTheirLoop() {
        val lowered = lowerOne(
            """
            static void cont() {}
            static void brk() {}
            static void inner(int c) {}
            static void afterInner() {}
            static void done() {}
            static void lab(java.util.List<java.util.List<Integer>> g) {
                outer:
                for (java.util.List<Integer> r : g) {
                    for (int c : r) {
                        if (c == 0) { cont(); continue outer; }
                        if (c == 1) { brk(); break outer; }
                        inner(c);
                    }
                    afterInner();
                }
                done();
            }
            """.trimIndent(),
        )
        val lab = lowered.fn("dev.t.T.lab")
        val hasNextBlocks = lab.callBlocks("hasNext")
        assertEquals(2, hasNextBlocks.size, lab.dumpShape())
        val outerHasNext = hasNextBlocks[0]
        val contTarget = lab.successors(lab.callBlock(".cont")).single()
        assertEquals(outerHasNext, contTarget, "continue outer re-tests the OUTER loop: ${lab.dumpShape()}")
        val brkTarget = lab.successors(lab.callBlock(".brk")).single()
        assertEquals(lab.callBlock(".done"), brkTarget, "break outer leaves the outer loop: ${lab.dumpShape()}")
    }

    // ---- switch forms ---------------------------------------------------------------

    @Test
    fun aDefaultInTheMiddleDoesNotHideTheCasesAfterIt() {
        val lowered = lowerOne(
            """
            static void d() {}
            static void one() {}
            static void two() {}
            static void g() {}
            static void ord(int k) {
                switch (k) {
                    default: d(); break;
                    case 1: one();
                    case 2: two(); break;
                    case 4:
                    case 5: g(); break;
                }
            }
            """.trimIndent(),
        )
        val ord = lowered.fn("dev.t.T.ord")
        for (marker in listOf(".d", ".one", ".two", ".g")) {
            assertEquals(1, ord.callCount(marker), "$marker must survive: ${ord.dumpShape()}")
        }
        // case 1 does not end in break: it falls into case 2's arm.
        assertTrue(
            ord.reaches(ord.callBlock(".one"), ord.callBlock(".two")),
            "the arm of case 1 falls through to case 2: ${ord.dumpShape()}",
        )
        // Four constants are tested (1, 2, 4, 5), before the default is taken.
        assertEquals(4, ord.callCount("equals"), ord.dumpShape())
        // case 4 has no body of its own: its arm falls into case 5's.
        assertTrue(ord.reaches(ord.entry(), ord.callBlock(".g")))
    }

    @Test
    fun arrowRulesAndSwitchExpressionsAreLowered() {
        val lowered = lowerOne(
            """
            static int one() { return 1; }
            static int two() { return 2; }
            static int three() { return 3; }
            static int arrow(int k) {
                int r = 0;
                switch (k) {
                    case 1 -> r = one();
                    case 2, 3 -> { r = two(); }
                    default -> r = three();
                }
                return r;
            }
            static int expr(int k) {
                return switch (k) {
                    case 1 -> one();
                    case 2 -> { int t = two(); yield t; }
                    default -> three();
                };
            }
            """.trimIndent(),
        )
        for (name in listOf("arrow", "expr")) {
            val fn = lowered.fn("dev.t.T.$name")
            for (marker in listOf(".one", ".two", ".three")) {
                assertEquals(1, fn.callCount(marker), "$name must call $marker: ${fn.dumpShape()}")
            }
        }
        assertFalse("switch-rule" in lowered.failures || "statement:" in lowered.failures, lowered.failures)
        // An arrow arm ends at the exit: no arm falls into the next one.
        val arrow = lowered.fn("dev.t.T.arrow")
        assertFalse(arrow.reaches(arrow.callBlock(".one"), arrow.callBlock(".two")), arrow.dumpShape())
        // The switch expression joins its three values.
        val expr = lowered.fn("dev.t.T.expr")
        val phi = expr.blocks().flatMap { it.instructions.filterIsInstance<KirPhi>() }.single()
        assertEquals(3, phi.inputs.size, expr.dumpShape())
    }

    // ---- registers and captures -----------------------------------------------------

    @Test
    fun noRegisterIsDefinedTwiceAcrossLambdas() {
        val lowered = lowerOne(
            """
            static void use(Object o) {}
            static void use2(Object o, int a) {}
            static void lam(java.util.List<String> xs, int k) {
                xs.forEach(s -> use(s));
                int a = k + 1;
                xs.forEach(s -> use2(s, a));
                int b = a * 2;
                use(b);
            }
            """.trimIndent(),
        )
        for (function in lowered.functions) {
            val temps = function.blocks().flatMap { it.instructions }.flatMap { it.defs }.filter { it.startsWith("t") }
            assertEquals(temps.size, temps.toSet().size, "${function.canonicalName} defines a temporary twice: ${function.dumpShape()}")
        }
    }

    @Test
    fun aLambdaAndAnAnonymousClassSeeTheEnclosingLocals() {
        val lowered = lowerOne(
            """
            static void use(int a) {}
            static void caps(int k) {
                int a = k + 1;
                Runnable r = () -> use(a);
                Runnable q = new Runnable() { public void run() { use(a); } };
            }
            """.trimIndent(),
        )
        assertFalse("unresolved-reference" in lowered.failures, lowered.failures)
        val lambda = lowered.functions.single { it.canonicalName.contains("lambda") }
        assertTrue(lambda.params.any { it.name?.startsWith("capture") == true }, "the lambda captures a: ${lambda.params}")
        val used = lambda.blocks().flatMap { it.instructions }.filterIsInstance<KirCall>().single { it.callee.fqn.endsWith(".use") }
        assertTrue(used.args.single().startsWith("%c"), "the call reads the capture parameter: ${used.args}")
        val anonymous = lowered.functions.single { it.canonicalName.endsWith(".run") }
        assertTrue(anonymous.blocks().flatMap { it.instructions }.filterIsInstance<KirCall>().any { it.args == listOf("va") })
    }

    @Test
    fun aLambdaWithNoParametersDeclaresNone() {
        val lowered = lowerOne(
            """
            static void use() {}
            static void go() { Runnable r = () -> use(); }
            """.trimIndent(),
        )
        val lambda = lowered.functions.single { it.canonicalName.contains("lambda") }
        assertEquals(emptyList(), lambda.params)
    }

    // ---- function identities --------------------------------------------------------

    @Test
    fun anInheritedMethodIsLoweredOnlyWhereItIsDeclared() {
        val lowered = lower(
            project(
                mapOf(
                    "src/main/java/dev/t/Base.java" to "package dev.t;\npublic class Base { void m() { Object o = null; } }\n",
                    "src/main/java/dev/t/Derived.java" to "package dev.t;\npublic class Derived extends Base { void n() {} }\n",
                ),
            ),
        )
        assertEquals(
            listOf("dev.t.Base.m", "dev.t.Derived.<init>", "dev.t.Derived.n"),
            lowered.functions.map { it.canonicalName }.filter { it.startsWith("dev.t.") }.sorted(),
        )
    }

    @Test
    fun overloadsAreDistinctFunctionsAndCallsNameTheirOverload() {
        val lowered = lowerOne(
            """
            void f(int a) {}
            void f(String s) {}
            void g() { f(1); f("x"); }
            """.trimIndent(),
        )
        val descriptors = lowered.functions.filter { it.canonicalName == "dev.t.T.f" }.mapNotNull { it.jvmDescriptor }.sorted()
        assertEquals(listOf("(I)V", "(Ljava/lang/String;)V"), descriptors)
        val calls = lowered.fn("dev.t.T.g").blocks().flatMap { it.instructions }.filterIsInstance<KirCall>()
            .filter { it.callee.fqn == "dev.t.T.f" }
        assertEquals(listOf("(I)V", "(Ljava/lang/String;)V"), calls.map { it.callee.descriptor })
    }

    @Test
    fun overridesSupertypesAndFlagsAreFilledLikeKotlin() {
        val lowered = lowerOne(
            """
            static class Impl implements Runnable { public void run() {} }
            """.trimIndent(),
        )
        val run = lowered.fn("dev.t.T.Impl.run")
        assertEquals(listOf("java.lang.Runnable.run"), run.overrides)
        assertEquals(listOf("java.lang.Runnable"), run.supertypes)
        assertTrue("open" in run.ownerFlags, "${run.ownerFlags}")
    }

    @Test
    fun anAnonymousClassIsAllocatedUnderTheNameItsMembersCarry() {
        val lowered = lowerOne(
            """
            Runnable make() { return new Runnable() { public void run() {} }; }
            """.trimIndent(),
        )
        val allocation = lowered.fn("dev.t.T.make").blocks().flatMap { it.instructions }.filterIsInstance<KirNew>().single()
        val run = lowered.functions.single { it.canonicalName.endsWith(".run") }
        assertTrue(allocation.type.contains("<object@"), allocation.type)
        assertEquals(allocation.type, run.canonicalName.removeSuffix(".run"))
        assertEquals(listOf("java.lang.Runnable"), run.supertypes)
    }

    // ---- shapes the Kotlin lowering shares ------------------------------------------

    @Test
    fun compoundAssignmentKeepsItsOperator() {
        val lowered = lowerOne(
            """
            int f;
            int c(int n, int[] a) {
                n += 8;
                a[0] -= 1;
                this.f *= 2;
                f++;
                return n;
            }
            """.trimIndent(),
        )
        val c = lowered.fn("dev.t.T.c")
        for (operator in listOf("plus", "minus", "times", "inc")) {
            assertTrue(c.callCount("kotlin.$operator") >= 1, "$operator is lost: ${c.dumpShape()}")
        }
        // The value stored back into n is the operator's result, not the right operand.
        val instructions = c.blocks().flatMap { it.instructions }
        val plus = instructions.filterIsInstance<KirCall>().first { it.callee.fqn == "kotlin.plus" }
        val store = instructions.filterIsInstance<io.cdxgen.kosi.kir.KirStore>().first { it.target == "vn" && it.value == plus.result }
        assertNotNull(store)
    }

    @Test
    fun aConstructorIsAConstructorCall() {
        val lowered = lowerOne(
            """
            final String s;
            T(String s) { this.s = s; }
            T() { this("x"); }
            static T make(String v) { return new T(v); }
            """.trimIndent(),
        )
        val make = lowered.fn("dev.t.T.make").blocks().flatMap { it.instructions }
        assertTrue(make.none { it is KirNew }, "a constructor call is not a bare allocation")
        val ctor = make.filterIsInstance<KirCall>().single()
        assertEquals(CallKind.CONSTRUCTOR, ctor.callee.kind)
        assertEquals("dev.t.T", ctor.callee.fqn)
        assertEquals("(Ljava/lang/String;)V", ctor.callee.descriptor)
        // `this("x")` runs the other constructor on the object under
        // construction: a call on `this` that names it, never a second allocation.
        val delegating = lowered.fn("dev.t.T.<init>", "()V").blocks().flatMap { it.instructions }
            .filterIsInstance<KirCall>().single { it.callee.fqn == "dev.t.T.<init>" }
        assertEquals(CallKind.VIRTUAL, delegating.callee.kind)
        assertEquals("vthis", delegating.receiver)
        assertEquals("(Ljava/lang/String;)V", delegating.callee.descriptor)
        assertTrue(
            lowered.fn("dev.t.T.<init>", "()V").blocks().flatMap { it.instructions }
                .none { it is KirCall && it.callee.kind == CallKind.CONSTRUCTOR },
            "no allocation inside a delegating constructor",
        )
    }

    // ---- gaps that used to be silent ------------------------------------------------

    @Test
    fun aLocalClassIsLowered() {
        val lowered = lowerOne(
            """
            static void use(int a) {}
            static void host(int k) {
                class Local { void twice() { use(k); } }
                new Local().twice();
            }
            """.trimIndent(),
        )
        assertTrue(lowered.functions.any { it.canonicalName.contains("Local@") && it.canonicalName.endsWith(".twice") })
    }

    @Test
    fun staticImportsAndEnumConstantsResolveToFieldReads() {
        val lowered = lowerOne(
            """
            enum Color { RED, GREEN }
            static double pi() { return PI; }
            static int pick(Color c) {
                switch (c) { case RED: return 1; default: return 0; }
            }
            """.trimIndent(),
            header = "import static java.lang.Math.PI;",
        )
        assertFalse("unresolved-reference" in lowered.failures, lowered.failures)
        val pi = lowered.fn("dev.t.T.pi").blocks().flatMap { it.instructions }.filterIsInstance<KirFieldGet>().single()
        assertEquals("vstatic:java/lang/Math", pi.receiver)
        assertEquals(listOf(io.cdxgen.kosi.kir.AccessPath.Element.Field("PI")), pi.path.elements)
        val pick = lowered.fn("dev.t.T.pick").blocks().flatMap { it.instructions }.filterIsInstance<KirFieldGet>().single()
        assertEquals("vstatic:dev/t/T/Color", pick.receiver)
    }

    @Test
    fun anArrayAllocationCarriesItsDimensions() {
        val lowered = lowerOne(
            """
            static void alloc(int n) {
                byte[] a = new byte[n];
                byte[] b = new byte[]{1, 2};
                int[] c = {1, 2, 3};
                int[][] d = new int[n][2];
            }
            """.trimIndent(),
        )
        val sizes = lowered.fn("dev.t.T.alloc").blocks().flatMap { it.instructions }.filterIsInstance<KirNew>().map { it.args.size }
        assertEquals(listOf(1, 2, 3, 2), sizes)
        assertFalse(lowered.failures.contains("expression"), lowered.failures)
    }

    @Test
    fun logicalOperatorsBranchAroundTheirRightOperand() {
        val lowered = lowerOne(
            """
            static boolean rhs() { return true; }
            static boolean both(boolean a) { return a && rhs(); }
            static boolean either(boolean a) { return a || rhs(); }
            """.trimIndent(),
        )
        for (name in listOf("both", "either")) {
            val fn = lowered.fn("dev.t.T.$name")
            assertTrue(fn.callBlock(".rhs") != fn.entry(), "the right operand has its own block: ${fn.dumpShape()}")
            assertEquals(1, fn.blocks().flatMap { it.instructions }.filterIsInstance<KirPhi>().size)
        }
    }

    @Test
    fun aConditionalJoinsTheBlocksThatReachIt() {
        val lowered = lowerOne(
            """
            static int pick(boolean a, boolean b, boolean c) { return a ? (b ? 1 : 2) : (c ? 3 : 4); }
            """.trimIndent(),
        )
        val pick = lowered.fn("dev.t.T.pick")
        val phis = pick.blocks().flatMap { block -> block.instructions.filterIsInstance<KirPhi>().map { block.id to it } }
        assertEquals(3, phis.size, pick.dumpShape())
        for ((joinId, phi) in phis) {
            for (predecessor in phi.inputs.keys) {
                assertTrue(joinId in pick.successors(predecessor), "$predecessor must lead to $joinId: ${pick.dumpShape()}")
            }
        }
    }

    // ---- counting -------------------------------------------------------------------

    @Test
    fun theJavaCountCoversOnlyCallablesLoweredInFull() {
        val root = project(
            mapOf(
                "src/main/java/dev/t/T.java" to """
                package dev.t;

                public class T {
                    int field = 3;
                    int clean() { return field; }
                    Object gap() { java.util.function.Supplier<Object> s = Object::new; return s; }
                }
                """.trimIndent() + "\n",
            ),
        )
        val report = io.cdxgen.kosi.front.Analyzer.analyze(root, AnalyzeOptions(backend = Backend.RESOLVED), commit = "test")
        assertEquals(1, report.stats.functionsLoweredJava, "only the callable with no failure counts")
        assertEquals(3, report.stats.javaFunctionsAttempted, "the method with a gap and the field initializer were attempted")
        assertEquals(true, (report.stats.loweringFailures["method-reference"] ?: 0) >= 1, "${report.stats.loweringFailures}")
    }

    // ---- the whole module validates -------------------------------------------------

    // ---- second-review defects ------------------------------------------------------

    private fun KirFunction.instructions(): List<KirIns> = blocks().flatMap { it.instructions }

    private fun KirFunction.callsNamed(fqn: String): List<KirCall> =
        instructions().filterIsInstance<KirCall>().filter { it.callee.fqn == fqn }

    @Test
    fun aNegativeLiteralIsOneConstantAndNotAMinusCall() {
        val lowered = lowerOne(
            """
            long f() { return -1; }
            double g() { return -(2.5); }
            int h(int x) { return -x; }
            """.trimIndent(),
        )
        assertEquals(0, lowered.fn("dev.t.T.f").callsNamed("kotlin.minus").size, lowered.fn("dev.t.T.f").dumpShape())
        assertTrue(lowered.fn("dev.t.T.f").instructions().any { it is io.cdxgen.kosi.kir.KirLoad && "-1" in it.constant.toString() })
        assertEquals(0, lowered.fn("dev.t.T.g").callsNamed("kotlin.minus").size)
        // A negated value is the unary operator, as Kotlin names it; `minus` stays the binary one.
        assertEquals(1, lowered.fn("dev.t.T.h").callsNamed("kotlin.unaryMinus").size)
        assertEquals(0, lowered.fn("dev.t.T.h").callsNamed("kotlin.minus").size)
    }

    @Test
    fun aFinallyCopyReadsTheNamesOfTheTryItBelongsTo() {
        val lowered = lowerOne(
            """
            int count;
            void f() { try { int count = 5; return; } finally { count++; } }
            """.trimIndent(),
        )
        val f = lowered.fn("dev.t.T.f")
        val localStores = f.instructions().filterIsInstance<io.cdxgen.kosi.kir.KirStore>().count { it.target == "vcount" }
        assertEquals(1, localStores, "only `int count = 5` writes the local; the finally writes the field: ${f.dumpShape()}")
        assertTrue(f.instructions().any { it is io.cdxgen.kosi.kir.KirFieldSet && it.receiver == "vthis" }, f.dumpShape())
    }

    @Test
    fun aContinueInAFinallyTargetsTheLoopAroundTheTry() {
        val lowered = lowerOne(
            """
            static boolean ca() { return true; }
            static boolean cb() { return true; }
            static boolean cc() { return true; }
            static void f() {
                while (ca()) {
                    try {
                        while (cb()) { return; }
                    } finally {
                        if (cc()) continue;
                    }
                }
            }
            """.trimIndent(),
        )
        val f = lowered.fn("dev.t.T.f")
        val outerCondition = f.callBlock(".ca")
        val finallyTests = f.callBlocks(".cc")
        assertTrue(finallyTests.size >= 2, "the finally runs on several exits: ${f.dumpShape()}")
        for (test in finallyTests) {
            val branch = f.blocks().first { it.id == test }.instructions.last() as KirBranch
            assertEquals(
                listOf(outerCondition),
                f.successors(branch.thenBlock),
                "every copy's continue leaves for the outer loop's condition: ${f.dumpShape()}",
            )
        }
    }

    @Test
    fun anAnonymousClassInAFinallyIsLoweredOnce() {
        val lowered = lowerOne(
            """
            Object f() {
                try { return 1; } finally { new Thread(new Runnable() { public void run() {} }); }
            }
            """.trimIndent(),
        )
        assertEquals(1, lowered.functions.count { it.canonicalName.contains("<object@") && it.canonicalName.endsWith(".run") })
    }

    @Test
    fun initializersAndEnumConstantsTakeTheDispatchReceiver() {
        val lowered = lower(
            project(
                mapOf(
                    "src/main/java/dev/t/T.java" to "package dev.t;\npublic class T {\n int x = 1;\n static int s = 2;\n { x = 3; }\n static { s = 4; }\n}\n",
                    "src/main/java/dev/t/E.java" to "package dev.t;\npublic enum E { A, B(1); E() {} E(int v) {} }\n",
                ),
            ),
        )
        fun receivers(fn: KirFunction) = fn.params.count { it.receiver }
        assertEquals(1, receivers(lowered.fn("dev.t.T.x")), "an instance field initializer runs on an object")
        assertEquals(0, receivers(lowered.fn("dev.t.T.s")), "a static one does not")
        assertEquals(1, receivers(lowered.functions.single { it.canonicalName == "dev.t.T.<init>" && it.jvmDescriptor == null }))
        assertEquals(0, receivers(lowered.fn("dev.t.T.<clinit>")))
        assertEquals(1, receivers(lowered.fn("dev.t.E.A")), "an enum constant takes the receiver every class member does")
    }

    @Test
    fun theCleanCountIsOverTheCallablesTheDenominatorCounts() {
        val root = project(
            mapOf(
                "src/main/java/dev/t/T.java" to """
                package dev.t;

                public class T {
                    Object gap() {
                        java.util.function.Supplier<Object> s = Object::new;
                        Object a = new Object() { public String toString() { return "a"; } };
                        Object b = new Object() { public String toString() { return "b"; } };
                        return s;
                    }
                }
                """.trimIndent() + "\n",
            ),
        )
        val report = io.cdxgen.kosi.front.Analyzer.analyze(root, AnalyzeOptions(backend = Backend.RESOLVED), commit = "test")
        assertEquals(0, report.stats.functionsLoweredJava, "the anonymous classes' methods are not parsed callables of a member class")
        assertEquals(3, report.stats.javaFunctionsAttempted, "every body is still attempted")
    }

    @Test
    fun overloadsOverUnresolvedTypesStayDistinct() {
        val lowered = lowerOne(
            """
            void f(Foo a) {}
            void f(Bar a) {}
            """.trimIndent(),
        )
        val descriptors = lowered.functions.filter { it.canonicalName == "dev.t.T.f" }.map { it.jvmDescriptor }.sortedBy { it ?: "" }
        assertEquals(listOf("(LBar;)V", "(LFoo;)V"), descriptors)
    }

    @Test
    fun aPatternVariableLeavesScopeWithItsIf() {
        val lowered = lowerOne(
            """
            Object f;
            void sink(Object o) {}
            void g(Object o) {
                if (o instanceof String f) { sink(f); }
                sink(f);
            }
            void h(Object o) {
                if (!(o instanceof String s)) { return; }
                sink(s);
            }
            """.trimIndent(),
        )
        val g = lowered.fn("dev.t.T.g")
        assertTrue(g.instructions().any { it is KirFieldGet && it.receiver == "vthis" }, "after the if, f is the field: ${g.dumpShape()}")
        assertFalse("unresolved" in lowered.failures, lowered.failures)
        // The negated test with a leaving branch keeps the binding in scope after it.
        assertTrue(lowered.fn("dev.t.T.h").instructions().none { it is KirFieldGet }, lowered.fn("dev.t.T.h").dumpShape())
    }

    @Test
    fun aFieldOfAnAnonymousClassHidesTheEnclosingLocal() {
        val lowered = lowerOne(
            """
            Object m() {
                int v = 1;
                return new Object() { int v = 2; int get() { return v; } };
            }
            """.trimIndent(),
        )
        val get = lowered.functions.single { it.canonicalName.endsWith(".get") }
        assertTrue(get.instructions().any { it is KirFieldGet && it.receiver == "vthis" }, get.dumpShape())
        // A lambda in the same method still sees the local, which hides the class's field.
        val lambdaLowered = lowerOne(
            """
            int v;
            java.util.function.IntSupplier m() { int v = 1; return () -> v; }
            """.trimIndent(),
        )
        assertTrue(
            lambdaLowered.functions.filter { it.canonicalName.contains("lambda") }.all { fn -> fn.instructions().none { it is KirFieldGet } },
            "a local captured by a lambda hides the field",
        )
    }

    @Test
    fun aNullAndDefaultLabelIsTheFallBack() {
        val lowered = lowerOne(
            """
            static void cs() {}
            static void cx() {}
            static void f(Object o) {
                switch (o) {
                    case String s -> cs();
                    case null, default -> cx();
                }
            }
            """.trimIndent(),
        )
        val f = lowered.fn("dev.t.T.f")
        val fallBack = f.callBlock(".cx")
        assertTrue(
            f.blocks().any { block -> (block.instructions.lastOrNull() as? KirBranch)?.elseBlock == fallBack },
            "a subject no constant matches enters the null/default arm: ${f.dumpShape()}",
        )
    }

    @Test
    fun anUnresolvedQualifiedThisIsACountedGap() {
        val lowered = lowerOne("Object f() { return Missing.this; }")
        assertTrue("outer-instance-field" in lowered.failures, lowered.failures)
    }

    @Test
    fun aCompoundAssignmentReadsItsTargetBeforeTheRightSide() {
        val lowered = lowerOne(
            """
            int n;
            int g() { return 1; }
            void f() { n += g(); }
            """.trimIndent(),
        )
        val order = lowered.fn("dev.t.T.f").instructions()
        val read = order.indexOfFirst { it is KirFieldGet }
        val call = order.indexOfFirst { it is KirCall && it.callee.fqn.endsWith(".g") || it is KirDynamicCall && it.name == "g" }
        assertTrue(read in 0 until call, "n is read before g() runs: ${lowered.fn("dev.t.T.f").dumpShape()}")
    }

    private fun repoRoot(): Path {
        var dir = Path.of("").toAbsolutePath()
        repeat(6) {
            if (Files.isRegularFile(dir.resolve("corpus.toml")) && Files.isDirectory(dir.resolve("fixtures"))) return dir
            dir = dir.parent ?: return@repeat
        }
        error("could not locate the kosi repository root from ${Path.of("").toAbsolutePath()}")
    }

    @Test
    fun theFfmJavaFixtureModuleValidates() {
        val fixture = repoRoot().resolve("fixtures/memsafe-ffm-java")
        val lowered = lower(fixture)
        assertTrue(lowered.functions.isNotEmpty())
    }

    @Test
    fun aStressFixtureOfEveryConstructValidates() {
        val lowered = lower(project(mapOf("src/main/java/dev/t/Stress.java" to STRESS)))
        val names = lowered.functions.map { it.canonicalName }
        assertTrue("dev.t.Stress.guarded" in names && "dev.t.Stress.sw" in names, "$names")
        // Every construct in the fixture is one the lowering performs.
        assertEquals("", lowered.failures, "the stress fixture must lower without a counted gap")
        for (function in lowered.functions) {
            val temps = function.blocks().flatMap { it.instructions }.flatMap { it.defs }.filter { it.startsWith("t") }
            assertEquals(temps.size, temps.toSet().size, "${function.canonicalName} defines a temporary twice")
        }
    }

    private companion object {
        val STRESS = """
            package dev.t;

            import static java.lang.Math.PI;
            import static java.lang.Math.max;

            import java.util.ArrayList;
            import java.util.List;
            import java.util.function.IntSupplier;

            public class Stress {
                enum Color { RED, GREEN, BLUE; Color next() { return values()[(ordinal() + 1) % 3]; } }

                enum Op {
                    ADD { int apply(int a, int b) { return a + b; } },
                    SUB { int apply(int a, int b) { return a - b; } };
                    abstract int apply(int a, int b);
                }

                record Point(int x, int y) {
                    Point { if (x < 0) throw new IllegalArgumentException("x"); }
                    int sum() { return x + y; }
                }

                interface Shape { double area(); default String label() { return "shape"; } }

                static class Circle implements Shape {
                    final double r;
                    Circle(double r) { this.r = r; }
                    Circle() { this(1.0); }
                    public double area() { return PI * r * r; }
                }

                int field;
                static int counter = 1;
                final List<String> names = new ArrayList<>();

                { field = 7; }
                static { counter += 2; }

                void over(int a) { field += a; }
                void over(String s) { names.add(s); }
                void over(long a, int b) { field -= (int) a * b; }

                static int guarded(int[] data) {
                    try { return data[0]; }
                    catch (ArrayIndexOutOfBoundsException e) { return -1; }
                    finally { counter++; }
                }

                static int nested(String s) {
                    int n = 0;
                    try {
                        try { n = Integer.parseInt(s); }
                        finally { n += 1; }
                    } catch (NumberFormatException | NullPointerException e) {
                        throw new IllegalStateException("bad", e);
                    }
                    return n;
                }

                static void resources(java.io.InputStream in) throws java.io.IOException {
                    try (java.io.InputStream a = in; java.io.InputStream b = in) { a.read(); b.read(); }
                }

                static int sw(int k, Color c) {
                    int r = 0;
                    switch (k) { default: r = -1; break; case 1: r = 10; case 2: r += 5; break; case 3: case 4: r = 3; break; }
                    switch (c) { case RED: r++; break; case GREEN: r--; break; default: break; }
                    int t = switch (k) { case 1, 2 -> 1; case 3 -> { int q = k * 2; yield q; } default -> 0; };
                    String s = switch (c) { case RED -> "r"; case GREEN -> "g"; case BLUE -> "b"; };
                    switch (k) { case 5 -> r += 2; case 6 -> { r += 3; } default -> r += 4; }
                    return r + t + s.length();
                }

                static int loops(int[][] grid) {
                    int sum = 0;
                    outer:
                    for (int i = 0; i < grid.length; i++) {
                        for (int j = 0, m = grid[i].length; j < m; j++) {
                            if (grid[i][j] < 0) continue outer;
                            if (grid[i][j] > 99) break outer;
                            sum += grid[i][j];
                        }
                    }
                    int w = 0;
                    while (w < 3) { w++; if (w == 2) continue; }
                    do { w--; } while (w > 0);
                    found: { if (sum > 3) break found; sum++; }
                    for (int[] row : grid) for (int v : row) sum += v;
                    return sum;
                }

                int lambdas(List<String> xs, int base) {
                    int local = base + 1;
                    IntSupplier s = () -> local + field;
                    Runnable r = () -> { int inner = local * 2; names.add("" + inner); };
                    xs.forEach(x -> names.add(x + local));
                    Runnable anon = new Runnable() { int seen; public void run() { seen += local; names.add("a" + seen); } };
                    class Local { int twice() { return local * 2; } }
                    return s.getAsInt() + new Local().twice() + max(local, 1);
                }

                static boolean logic(int a, int b, boolean f) {
                    boolean x = a > 0 && b > 0 || f;
                    int y = a > 0 ? (b > 0 ? 1 : 2) : (f ? 3 : 4);
                    x &= y > 1;
                    return x && !f;
                }

                static int arrays(int n) {
                    byte[] buf = new byte[n];
                    int[] seeded = {1, 2, 3};
                    int[][] grid = new int[n][2];
                    buf[0] += 1;
                    seeded[1] <<= 2;
                    grid[0][1]++;
                    return buf.length + seeded[0] + grid.length;
                }

                static Object pattern(Object o) {
                    if (o instanceof String s && s.length() > 1) return s;
                    return o;
                }
            }
        """.trimIndent() + "\n"
    }
}
