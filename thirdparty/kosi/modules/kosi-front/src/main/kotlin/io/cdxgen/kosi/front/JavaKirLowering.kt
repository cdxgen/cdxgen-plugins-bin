package io.cdxgen.kosi.front

import com.intellij.psi.JavaRecursiveElementVisitor
import com.intellij.psi.PsiAnonymousClass
import com.intellij.psi.PsiArrayAccessExpression
import com.intellij.psi.PsiAssignmentExpression
import com.intellij.psi.PsiBinaryExpression
import com.intellij.psi.PsiBlockStatement
import com.intellij.psi.PsiBreakStatement
import com.intellij.psi.PsiClass
import com.intellij.psi.PsiClassInitializer
import com.intellij.psi.PsiConditionalExpression
import com.intellij.psi.PsiContinueStatement
import com.intellij.psi.PsiDeclarationStatement
import com.intellij.psi.PsiDoWhileStatement
import com.intellij.psi.PsiExpression
import com.intellij.psi.PsiExpressionStatement
import com.intellij.psi.PsiField
import com.intellij.psi.PsiForeachStatement
import com.intellij.psi.PsiForStatement
import com.intellij.psi.PsiIfStatement
import com.intellij.psi.PsiInstanceOfExpression
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiLambdaExpression
import com.intellij.psi.PsiLiteralExpression
import com.intellij.psi.PsiLocalVariable
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiMethodCallExpression
import com.intellij.psi.PsiMethodReferenceExpression
import com.intellij.psi.PsiNewExpression
import com.intellij.psi.PsiParenthesizedExpression
import com.intellij.psi.PsiPolyadicExpression
import com.intellij.psi.PsiReferenceExpression
import com.intellij.psi.PsiReturnStatement
import com.intellij.psi.PsiSuperExpression
import com.intellij.psi.PsiSwitchLabelStatement
import com.intellij.psi.PsiSwitchStatement
import com.intellij.psi.PsiSynchronizedStatement
import com.intellij.psi.PsiThisExpression
import com.intellij.psi.PsiThrowStatement
import com.intellij.psi.PsiTryStatement
import com.intellij.psi.PsiType
import com.intellij.psi.PsiTypeCastExpression
import com.intellij.psi.PsiUnaryExpression
import com.intellij.psi.PsiWhileStatement
import io.cdxgen.kosi.kir.AccessPath
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirBody
import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirBranch
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirCallee
import io.cdxgen.kosi.kir.KirCast
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirFieldGet
import io.cdxgen.kosi.kir.KirFieldSet
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIndexGet
import io.cdxgen.kosi.kir.KirIndexSet
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirLambda
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirNew
import io.cdxgen.kosi.kir.KirParam
import io.cdxgen.kosi.kir.KirPhi
import io.cdxgen.kosi.kir.KirReturn
import io.cdxgen.kosi.kir.KirStore
import io.cdxgen.kosi.kir.KirThrow
import io.cdxgen.kosi.kir.KirTypeCheck
import io.cdxgen.kosi.kir.defs
import io.cdxgen.kosi.kir.uses
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.analyze
import org.jetbrains.kotlin.analysis.api.projectStructure.KaSourceModule

/**
 * The Java half of the KIR lowering. Kotlin's bodies lower in [KirLowering]
 * over the Kotlin PSI; a workspace's `.java` files carry the same bodies in
 * `com.intellij.psi` trees, and until now they stopped at the declaration
 * evidence the resolved tier collected: every Java method lowered zero KIR
 * functions, so the memory-safety boundary rules never saw a Java caller of
 * the FFM, Unsafe, JNA or JNI APIs.
 *
 * The lowering walks the Java PSI the resolved session already holds and
 * emits the same instruction shapes the Kotlin lowering emits: resolved
 * calls (through the platform's own Java resolution, the same engine the
 * resolved tier reads Java members with), locals and parameters, stores,
 * field reads and writes, allocations, returns, lambdas extracted into
 * their own functions, and explicit control flow (branches, loops, switch,
 * try/catch). Constructs this lowering cannot perform are COUNTED by
 * construct in the same `failures` map the Kotlin lowering fills, with the
 * same meaning: one entry per construct inside a function that stays in
 * the module. Unsupported syntax is countable, never invisible and never
 * a crash.
 *
 * What is deliberately NOT lowered, and what that holds back:
 *  - a method reference (`Foo::bar`) is a counted `method-reference`
 *    failure; the call it stands for reaches no rule.
 *  - switch FALLTHROUGH is not modelled: every case is entered only on its
 *    own label, so a body that relies on falling into the next case lowers
 *    as if it stopped there. The rules read per-statement provenance, so
 *    the shape loses a path, never invents one.
 *  - a `catch` body hangs off one synthetic may-throw branch per try, not
 *    per throwing call: provenance inside the handler is sound, the edge
 *    into it is coarser than the JVM's.
 *  - a call whose receiver type inherits the member from an interface (an
 *    `Arena` receiver calling `allocate`) resolves to the DECLARING class,
 *    `java.lang.foreign.SegmentAllocator.allocate`, in the Java PSI and in
 *    the Kotlin one alike. The inventory names `java.lang.foreign.Arena.allocate`,
 *    so no alloc-role entry matches; the extent still reaches the rules,
 *    because a call that matches no inventory entry is an ordinary call and
 *    an ordinary call merges its arguments' facts into its result, which is
 *    how the `byteSize` arms of FFM-001 keep their extent either way.
 *  - a `switch` on the JVM model keeps the subject register; a `case`
 *    label's constant is an operand of the equality operator call, so a
 *    range the source guarded by fallthrough stays unguarded. The rules
 *    stay silent on unknown extents, as everywhere else.
 */
@OptIn(KaExperimentalApi::class)
object JavaKirLowering {

    /** A shared ordinal counter, so extracted lambdas of one run never collide. */
    private class Lambdas {
        var ordinal = 0
    }

    /** The same result shape [KirLowering] returns; the two merge in the pipeline. */
    fun lower(env: AnalysisEnvironment, module: KaSourceModule): KirLowering.Result {
        val files = env.session.modulesWithFiles.values
            .flatten()
            .filterIsInstance<PsiJavaFile>()
            .sortedBy { it.virtualFile?.path }
        val functions = mutableListOf<KirFunction>()
        val failures = LinkedHashMap<String, Int>()
        var functionCount = 0
        analyze(module) {
            for (file in files) {
                val packageName = file.packageName
                val classes = mutableListOf<PsiClass>()
                collectClasses(file, classes)
                val imports = importPaths(file)
                val lambdas = Lambdas()
                for (klass in classes) {
                    val classChain = classCanonicalChain(klass)
                    for (member in klass.allMethods) {
                        val bodyPsi = member.body ?: continue
                        functionCount++
                        val name = if (member.isConstructor) "<init>" else member.name
                        val canonical =
                            listOf(packageName, classChain, name).filter { it.isNotEmpty() }.joinToString(".")
                        lowerMethod(member, canonical, classChain, imports, failures, lambdas, functions)
                    }
                    for (initializer in klass.initializers) {
                        functionCount++
                        // An instance initializer runs inside every
                        // constructor, a static one in the class's static
                        // initialization: the same <init>/<clinit> slot the
                        // Kotlin lowering names its init blocks with. Two of
                        // one kind take an ordinal suffix, so the function
                        // table never carries two entries under one name
                        // (the validator's duplicate rule).
                        val base = if (initializer.hasModifierProperty("static")) "<clinit>" else "<init>"
                        val sameKind = klass.initializers.count { other ->
                            other.hasModifierProperty("static") == initializer.hasModifierProperty("static")
                        }
                        val name = if (sameKind > 1) "$base${klass.initializers.indexOf(initializer) + 1}" else base
                        val canonical =
                            listOf(packageName, classChain, name).filter { it.isNotEmpty() }.joinToString(".")
                        lowerInitializer(initializer, canonical, classChain, imports, failures, lambdas, functions)
                    }
                    for (field in klass.fields) {
                        val initializer = field.initializer ?: continue
                        functionCount++
                        // A field initializer lowers as the function that
                        // computes the initial value, named for the FIELD —
                        // the same rule the Kotlin lowering applies to a
                        // property initializer.
                        val canonical =
                            listOf(packageName, classChain, field.name).filter { it.isNotEmpty() }.joinToString(".")
                        lowerFieldInitializer(initializer, canonical, field, classChain, imports, failures, lambdas, functions)
                    }
                }
            }
        }
        return KirLowering.Result(
            functions = functions.sortedBy { it.canonicalName },
            failures = failures,
            functionCount = functionCount,
            skippedFiles = emptyList(),
        )
    }

    private fun collectClasses(file: PsiJavaFile, out: MutableList<PsiClass>) {
        for (psiClass in file.classes) collectClass(psiClass, out)
    }

    private fun collectClass(psiClass: PsiClass, out: MutableList<PsiClass>) {
        out.add(psiClass)
        for (inner in psiClass.innerClasses) collectClass(inner, out)
    }

    /** The class chain as written, dotted: outer classes first, the class itself last. */
    private fun classCanonicalChain(klass: PsiClass): String =
        generateSequence(klass) { it.containingClass }
            .toList()
            .reversed()
            .map { outer ->
                outer.name
                    ?: (outer as? PsiAnonymousClass)?.let { "<anon@${lineOf(it)}:${columnOf(it)}>" }
                    ?: "<anonymous>"
            }
            .joinToString(".")

    private fun lowerMethod(
        method: PsiMethod,
        canonical: String,
        classChain: String,
        imports: List<ImportPath>,
        failures: MutableMap<String, Int>,
        lambdas: Lambdas,
        functions: MutableList<KirFunction>,
    ): KirFunction? {
        val bodyPsi = method.body ?: return null
        val lower = BodyLower(failures, imports, canonical, classChain, lambdas, file = method.containingFile ?: return null)
        val params = signatureParams(method, classChain)
        lower.bindParameters(params)
        for (statement in bodyPsi.statements.toList()) lower.lowerStatement(statement)
        lower.returnIfOpen()
        val body = lower.finish()
        functions.addAll(lower.functions)
        val function = KirFunction(
            canonicalName = canonical,
            jvmDescriptor = null,
            purl = "",
            file = method.containingFile?.virtualFile?.path ?: "<memory>",
            line = lineOf(method),
            column = columnOf(method),
            params = params,
            returnType = method.returnType?.canonicalText,
            modifiers = modifiersOf(method),
            visibility = visibilityOf(method),
            enclosingClass = classChain.ifEmpty { null },
            overrides = emptyList(),
            overriddenBy = emptyList(),
            annotations = emptyList(),
            syntheticCause = null,
            body = body,
        )
        functions.add(function)
        return function
    }

    private fun lowerInitializer(
        initializer: PsiClassInitializer,
        canonical: String,
        classChain: String,
        imports: List<ImportPath>,
        failures: MutableMap<String, Int>,
        lambdas: Lambdas,
        functions: MutableList<KirFunction>,
    ): KirFunction? {
        val lower = BodyLower(failures, imports, canonical, classChain, lambdas, file = initializer.containingFile ?: return null)
        for (statement in initializer.body.statements.toList()) lower.lowerStatement(statement)
        lower.returnIfOpen()
        val body = lower.finish()
        functions.addAll(lower.functions)
        val function = KirFunction(
            canonicalName = canonical,
            jvmDescriptor = null,
            purl = "",
            file = initializer.containingFile?.virtualFile?.path ?: "<memory>",
            line = lineOf(initializer),
            column = columnOf(initializer),
            params = emptyList(),
            returnType = null,
            modifiers = modifiersOf(initializer),
            visibility = visibilityOf(initializer),
            enclosingClass = classChain.ifEmpty { null },
            overrides = emptyList(),
            overriddenBy = emptyList(),
            annotations = emptyList(),
            syntheticCause = null,
            body = body,
        )
        functions.add(function)
        return function
    }

    private fun lowerFieldInitializer(
        initializer: PsiExpression,
        canonical: String,
        field: PsiField,
        classChain: String,
        imports: List<ImportPath>,
        failures: MutableMap<String, Int>,
        lambdas: Lambdas,
        functions: MutableList<KirFunction>,
    ): KirFunction? {
        val lower = BodyLower(failures, imports, canonical, classChain, lambdas, file = field.containingFile ?: return null)
        val value = lower.lowerExpr(initializer)
        lower.returnValue(value)
        val body = lower.finish()
        functions.addAll(lower.functions)
        val function = KirFunction(
            canonicalName = canonical,
            jvmDescriptor = null,
            purl = "",
            file = field.containingFile?.virtualFile?.path ?: "<memory>",
            line = lineOf(field),
            column = columnOf(field),
            params = emptyList(),
            returnType = field.type.canonicalText,
            modifiers = modifiersOf(field),
            visibility = visibilityOf(field),
            enclosingClass = classChain.ifEmpty { null },
            overrides = emptyList(),
            overriddenBy = emptyList(),
            annotations = emptyList(),
            syntheticCause = null,
            body = body,
        )
        functions.add(function)
        return function
    }

    private fun signatureParams(method: PsiMethod, classChain: String): List<KirParam> {
        val params = mutableListOf<KirParam>()
        var index = 0
        // An instance method's dispatch receiver is the enclosing object,
        // exactly as the Kotlin lowering binds it; a static method starts at
        // its first declared parameter.
        val isStatic = method.hasModifierProperty("static")
        if (!isStatic && classChain.isNotEmpty()) {
            params.add(KirParam("%${index++}", "this", null, receiver = true))
        }
        for (parameter in method.parameterList.parameters) {
            params.add(
                KirParam(
                    "%${index++}",
                    parameter.name ?: "_",
                    parameter.type.canonicalText,
                    receiver = false,
                ),
            )
        }
        return params
    }

    private fun modifiersOf(member: com.intellij.psi.PsiModifierListOwner): Set<String> {
        val out = mutableSetOf<String>()
        for (modifier in listOf("abstract", "final", "native", "static")) {
            if (member.hasModifierProperty(modifier)) out.add(modifier)
        }
        return out
    }

    private fun visibilityOf(member: com.intellij.psi.PsiModifierListOwner): String = when {
        member.hasModifierProperty("private") -> "private"
        member.hasModifierProperty("protected") -> "protected"
        member.hasModifierProperty("public") -> "public"
        else -> "package-private"
    }

    /** One import statement, flattened the way [KirLowering] reads a Kotlin file's. */
    internal data class ImportPath(val path: String, val onDemand: Boolean)

    private fun importPaths(file: PsiJavaFile): List<ImportPath> {
        val out = mutableListOf<ImportPath>()
        val importList = file.importList ?: return out
        for (statement in importList.allImportStatements) {
            val name = statement.importReference?.qualifiedName ?: continue
            out.add(ImportPath(name, statement.isOnDemand))
        }
        return out
    }

    private fun lineOf(element: com.intellij.psi.PsiElement): Int {
        val file = element.containingFile ?: return 1
        return file.text.take(element.textOffset).count { it == '\n' } + 1
    }

    private fun columnOf(element: com.intellij.psi.PsiElement): Int {
        val file = element.containingFile ?: return 1
        val prefix = file.text.take(element.textOffset)
        return prefix.length - prefix.lastIndexOf('\n')
    }

    // ---- the body lowering ---------------------------------------------------------

    /**
     * One method body at a time, walked in source order, emitting the same
     * instruction vocabulary the Kotlin [KirLowering.BodyLower] emits. The
     * block machinery (goto as a branch on a true constant, unreachable
     * blocks pruned at finish) mirrors that class.
     */
    private class BodyLower(
        private val failures: MutableMap<String, Int>,
        private val imports: List<ImportPath>,
        /** This function's canonical name: the prefix of extracted lambda names. */
        private val enclosingCanonical: String,
        private val classChain: String,
        private val lambdas: Lambdas,
        private val file: com.intellij.psi.PsiFile,
    ) {

        var temp = 0
        private var counter = 1
        private val blocks = LinkedHashMap<String, MutableList<KirIns>>()
        private var currentId = "b0"
        private val definedRegisters = mutableSetOf<String>()

        /**
         * The names in scope and the registers they bind to, innermost
         * scope last. Java resolves a plain name through the lexically
         * enclosing blocks and the class's fields; the lowering answers the
         * same question from this map and the enclosing class's own field
         * list, without the platform's reference resolution.
         */
        private inner class Scope(val parent: Scope? = null) {
            private val names = HashMap<String, String>()

            fun declare(name: String, register: String) {
                names[name] = register
            }

            fun lookup(name: String): String? {
                var scope: Scope? = this
                while (scope != null) {
                    scope.names[name]?.let { return it }
                    scope = scope.parent
                }
                return null
            }
        }

        private var scope = Scope()
        val functions = mutableListOf<KirFunction>()

        /** The loop frames open above the current position, innermost last. */
        private class LoopFrame(val continueId: String, val breakId: String)

        private val loopFrames = ArrayDeque<LoopFrame>()

        init {
            blocks["b0"] = mutableListOf()
        }

        val current: MutableList<KirIns> get() = blocks.getValue(currentId)

        private fun t(): String = "t${temp++}"

        private fun newId(): String = "b${counter++}"

        private fun fail(construct: String) {
            // The same accounting the Kotlin lowering applies: one entry per
            // construct inside a function that STAYS in the module. Every
            // fail site emits a defined register (an explicit null load)
            // before it returns, so the body remains present and valid with
            // the gap counted.
            failures[construct] = (failures[construct] ?: 0) + 1
        }

        private fun emit(ins: KirIns) {
            definedRegisters.addAll(ins.defs)
            current.add(ins)
        }

        private fun startBlock(promised: String? = null): String {
            currentId = promised ?: newId()
            blocks.getOrPut(currentId) { mutableListOf() }
            return currentId
        }

        /** Unconditional edge, expressed as a branch on a true constant. */
        private fun goto(target: String) {
            if (terminates()) return // a terminated arm simply does not join
            val cond = t()
            emit(KirLoad(cond, KirConstant.Bool(true)))
            emit(KirBranch(cond, target, target))
        }

        private fun terminates(): Boolean =
            current.lastOrNull() is KirReturn || current.lastOrNull() is KirThrow || current.lastOrNull() is KirBranch

        fun finish(): KirBody {
            // The same pruning the Kotlin lowering applies: a block no edge
            // reaches (an all-paths-returned if, a switch arm that always
            // threw) is emitted noise, not dead source. Ids stay as
            // emitted; phis and branches only lose the pruned names.
            val ordered = blocks.map { (id, instructions) -> KirBlock(id, id == "b0", instructions) }
            val byId = ordered.associateBy { it.id }
            val indexOf = ordered.withIndex().associate { (i, b) -> b.id to i }
            val reachable = HashSet<String>()
            val work = ArrayDeque<String>()
            work.add(ordered.first().id)
            while (work.isNotEmpty()) {
                val id = work.removeFirst()
                // Existence before reachability: a branch naming a block
                // that was never created must not enter the reachable set,
                // or the rewrite below would keep it and the flow engine
                // would follow the phantom into a missing key.
                if (id !in byId) continue
                if (!reachable.add(id)) continue
                val block = byId.getValue(id)
                var terminatesBlock = false
                for (ins in block.instructions) {
                    if (ins is KirBranch) {
                        work.add(ins.thenBlock)
                        work.add(ins.elseBlock)
                        terminatesBlock = true
                    } else if (ins is KirReturn || ins is KirThrow) {
                        terminatesBlock = true
                    }
                }
                if (terminatesBlock) continue
                ordered.getOrNull((indexOf[id] ?: continue) + 1)?.let { work.add(it.id) }
            }
            val kept = ordered.filter { it.id in reachable }.map { block ->
                KirBlock(
                    block.id,
                    block.entry,
                    block.instructions.mapNotNull { ins ->
                        when (ins) {
                            is KirBranch -> {
                                val then = ins.thenBlock.takeIf { it in reachable }
                                val other = ins.elseBlock.takeIf { it in reachable }
                                when {
                                    then == null && other == null -> null
                                    then == null -> KirBranch(ins.condition, other!!, other!!)
                                    other == null -> KirBranch(ins.condition, then, then)
                                    else -> ins
                                }
                            }
                            else -> ins
                        }
                    },
                )
            }
            return KirBody(
                kept.map { block ->
                    KirBlock(
                        block.id,
                        block.entry,
                        block.instructions.map { ins ->
                            if (ins is KirPhi) ins.copy(inputs = ins.inputs.filterKeys { it in reachable }) else ins
                        },
                    )
                },
            )
        }

        // ---- parameters and returns ------------------------------------------------

        /** Binds each parameter register to its named local, as the Kotlin lowering does. */
        fun bindParameters(params: List<KirParam>) {
            for (param in params) {
                val name = param.name ?: continue
                val local = if (param.receiver) "vthis" else "v$name"
                emit(KirStore(local, param.register))
                scope.declare(name, local)
            }
        }

        fun returnValue(register: String) {
            emit(KirReturn(register))
        }

        fun returnIfOpen() {
            if (!terminates()) emit(KirReturn(null))
        }

        // ---- statements ------------------------------------------------------------

        fun lowerStatement(statement: com.intellij.psi.PsiStatement) {
            when (statement) {
                is PsiExpressionStatement -> lowerExpr(statement.expression)
                is PsiDeclarationStatement -> {
                    for (declared in statement.declaredElements) {
                        if (declared is PsiLocalVariable) {
                            val name = declared.name ?: continue
                            val register = "v$name"
                            declared.initializer?.let { initializer ->
                                val value = lowerExpr(initializer)
                                emit(KirStore(register, value))
                            }
                            // `T x;` defines the name; the default value is
                            // a fact the lowering does not fabricate, so the
                            // register stays unwritten until the first
                            // assignment.
                            scope.declare(name, register)
                        }
                    }
                }
                is PsiReturnStatement -> {
                    emit(KirReturn(statement.returnValue?.let { lowerExpr(it) }))
                }
                is PsiIfStatement -> {
                    val condition = statement.condition?.let { lowerExpr(it) } ?: return
                    val thenId = newId()
                    val elseId = newId()
                    val joinId = newId()
                    emit(KirBranch(condition, thenId, elseId))
                    startBlock(thenId)
                    statement.thenBranch?.let { lowerNested(it) }
                    goto(joinId)
                    startBlock(elseId)
                    statement.elseBranch?.let { lowerNested(it) }
                    goto(joinId)
                    startBlock(joinId)
                }
                is PsiWhileStatement -> lowerLoop(statement.condition, statement.body)
                is PsiDoWhileStatement -> lowerLoop(statement.condition, statement.body, isDoWhile = true)
                is PsiForStatement -> lowerLoop(statement.condition, statement.body, statement.initialization?.let { arrayOf(it) }, statement.update?.let { arrayOf(it) })
                is PsiForeachStatement -> lowerForeach(statement)
                is PsiSwitchStatement -> lowerSwitch(statement)
                is PsiTryStatement -> lowerTry(statement)
                is PsiThrowStatement -> {
                    val exception = statement.exception?.let { lowerExpr(it) } ?: return
                    emit(KirThrow(exception))
                }
                is PsiBreakStatement -> loopFrames.lastOrNull()?.let { goto(it.breakId) }
                is PsiContinueStatement -> loopFrames.lastOrNull()?.let { goto(it.continueId) }
                is PsiBlockStatement -> lowerNested(statement)
                is PsiSynchronizedStatement -> {
                    statement.lockExpression?.let { lowerExpr(it) }
                    statement.body?.statements?.toList()?.let { for (s in it) lowerStatement(s) }
                }
                is com.intellij.psi.PsiLabeledStatement -> statement.statement?.let { lowerStatement(it) }
                is com.intellij.psi.PsiAssertStatement -> {
                    statement.assertCondition?.let { lowerExpr(it) }
                    statement.assertDescription?.let { lowerExpr(it) }
                }
                is com.intellij.psi.PsiEmptyStatement -> {}
                else -> fail("statement:${statement::class.simpleName}")
            }
        }

        /** A branch body that may be a block (its own scope) or a single statement. */
        private fun lowerNested(statement: com.intellij.psi.PsiStatement) {
            if (statement is PsiBlockStatement) {
                val codeBlock = statement.codeBlock
                val outer = scope
                scope = Scope(outer)
                for (inner in codeBlock.statements.toList()) lowerStatement(inner)
                scope = outer
            } else {
                lowerStatement(statement)
            }
        }

        private fun lowerLoop(
            condition: PsiExpression?,
            body: com.intellij.psi.PsiStatement?,
            init: Array<out com.intellij.psi.PsiStatement>? = null,
            update: Array<out com.intellij.psi.PsiStatement>? = null,
            isDoWhile: Boolean = false,
        ) {
            val outer = scope
            scope = Scope(outer)
            init?.forEach { lowerStatement(it) }
            val continueId = newId()
            val bodyId = newId()
            val exitId = newId()
            if (isDoWhile) {
                // do { body } while (cond): the body runs first, the
                // condition sits at the continue edge and branches back.
                startBlock(bodyId)
                loopFrames.addLast(LoopFrame(continueId, exitId))
                body?.let { lowerNested(it) }
                loopFrames.removeLast()
                goto(continueId)
                startBlock(continueId)
                update?.forEach { lowerStatement(it) }
                condition?.let { lowerExpr(it) }?.let { conditionReg ->
                    emit(KirBranch(conditionReg, bodyId, exitId))
                } ?: goto(bodyId)
                startBlock(exitId)
            } else {
                startBlock(continueId)
                update?.forEach { lowerStatement(it) }
                val conditionReg = condition?.let { lowerExpr(it) }
                if (conditionReg != null) {
                    emit(KirBranch(conditionReg, bodyId, exitId))
                } else {
                    goto(bodyId)
                }
                startBlock(bodyId)
                loopFrames.addLast(LoopFrame(continueId, exitId))
                body?.let { lowerNested(it) }
                loopFrames.removeLast()
                goto(continueId)
                startBlock(exitId)
            }
            scope = outer
        }

        private fun lowerForeach(statement: PsiForeachStatement) {
            val outer = scope
            scope = Scope(outer)
            val iterable = statement.iteratedValue?.let { lowerExpr(it) } ?: run { scope = outer; return }
            // `for (T x : xs)` is xs.iterator() stepped by hasNext()/next():
            // the same desugaring the JVM and the Kotlin lowering apply.
            val line = lineOf(statement)
            val iterator = t()
            emit(
                KirCall(
                    iterator,
                    KirCallee("kotlin.collections.iterator", null, CallKind.OPERATOR),
                    iterable,
                    emptyList(),
                    line = line,
                ),
            )
            val continueId = newId()
            val bodyId = newId()
            val exitId = newId()
            startBlock(continueId)
            val hasNext = t()
            emit(
                KirCall(
                    hasNext,
                    KirCallee("kotlin.collections.hasNext", null, CallKind.OPERATOR),
                    iterator,
                    emptyList(),
                    line = line,
                ),
            )
            emit(KirBranch(hasNext, bodyId, exitId))
            startBlock(bodyId)
            loopFrames.addLast(LoopFrame(continueId, exitId))
            val element = t()
            emit(
                KirCall(
                    element,
                    KirCallee("kotlin.collections.next", null, CallKind.OPERATOR),
                    iterator,
                    emptyList(),
                    line = line,
                ),
            )
            statement.iterationParameter?.name?.let { name ->
                emit(KirStore("v$name", element))
                scope.declare(name, "v$name")
            }
            val foreachBody: List<com.intellij.psi.PsiStatement>? = (statement.body as? PsiBlockStatement)?.codeBlock?.statements?.toList()
                ?: statement.body?.let { listOf(it) }
            foreachBody?.let { for (s in it) lowerStatement(s) }
            loopFrames.removeLast()
            goto(continueId)
            startBlock(exitId)
            scope = outer
        }

        private fun lowerSwitch(statement: PsiSwitchStatement) {
            val subject = statement.expression?.let { lowerExpr(it) } ?: return
            val outer = scope
            scope = Scope(outer)
            val exitId = newId()
            val siblings: List<com.intellij.psi.PsiStatement> = statement.body?.statements?.toList() ?: emptyList()
            val labels = siblings.filterIsInstance<PsiSwitchLabelStatement>()
            // One equality test per case label, chained: entering an arm
            // proves the subject equalled its constant. Java's fallthrough
            // between arms is NOT modelled; each arm ends at the switch's
            // exit, and the gap is documented on the object.
            var checkId: String? = null
            val arms = mutableListOf<Pair<PsiSwitchLabelStatement, String>>()
            for ((labelIndex, clause) in labels.withIndex()) {
                val bodyId = newId()
                arms.add(clause to bodyId)
                val hereId = checkId ?: newId()
                checkId = null
                startBlock(hereId)
                if (clause.isDefaultCase) {
                    goto(bodyId)
                } else {
                    val caseValues: List<PsiExpression> = clause.caseValues?.expressions?.toList() ?: emptyList()
                    var last = subject
                    for (case in caseValues) {
                        // A multi-constant label (`case 1, 2 ->`) is an or
                        // over per-constant equality; Java 14 syntax keeps
                        // the same shape.
                        last = binaryOf(operatorName(com.intellij.psi.JavaTokenType.EQEQ), last, lowerExpr(case), clause)
                    }
                    // The false arm of the LAST label falls out of the
                    // switch: no later label exists to test, and a fresh
                    // block here would hang off the branch with no
                    // instructions and no lowerer that ever fills it, a
                    // dangling target the flow engine trips over a whole
                    // analysis later.
                    val elseId = if (labelIndex == labels.lastIndex) exitId else newId()
                    emit(KirBranch(last, bodyId, elseId))
                    checkId = elseId.takeIf { it != exitId }
                }
            }
            for ((clause, bodyId) in arms) {
                startBlock(bodyId)
                val start = siblings.indexOf(clause) + 1
                val end = siblings.drop(start).indexOfFirst { it is PsiSwitchLabelStatement }
                    .let { if (it == -1) siblings.size else start + it }
                for (inner in siblings.subList(start, end)) lowerStatement(inner)
                goto(exitId)
            }
            startBlock(exitId)
            scope = outer
        }

        private fun lowerTry(statement: PsiTryStatement) {
            val outer = scope
            scope = Scope(outer)
            for (resource in statement.resourceList?.children?.filterIsInstance<PsiLocalVariable>().orEmpty()) {
                if (resource is PsiLocalVariable) {
                    val name = resource.name ?: continue
                    resource.initializer?.let { initializer ->
                        emit(KirStore("v$name", lowerExpr(initializer)))
                    }
                    scope.declare(name, "v$name")
                }
            }
            // The body lowers inline; the handlers hang off one synthetic
            // may-throw branch, whose condition register is a dynamic call
            // the engines treat as unknown-propagating.
            val catchId = statement.catchSections.takeIf { it.isNotEmpty() }?.let { newId() }
            val finallyId = statement.finallyBlock?.let { newId() }
            statement.tryBlock?.statements?.toList()?.let { for (s in it) lowerStatement(s) }
            if (catchId != null) {
                val mayThrow = t()
                emit(
                    KirDynamicCall(
                        mayThrow,
                        "<try>",
                        null,
                        emptyList(),
                        line = lineOf(statement),
                    ),
                )
                goto(catchId)
                startBlock(catchId)
                for (catchSection in statement.catchSections) {
                    val outerCatch = scope
                    scope = Scope(outerCatch)
                    // The caught value is unknown at this tier: the
                    // handler's reads see a register with no def, which
                    // every fact pass treats as unknown, never as a guess.
                    catchSection.parameter?.name?.let { scope.declare(it, "v$it") }
                    catchSection.catchBlock?.statements?.let { for (s in it) lowerStatement(s) }
                    scope = outerCatch
                }
            }
            finallyId?.let { id ->
                startBlock(id)
                statement.finallyBlock?.statements?.toList()?.let { for (s in it) lowerStatement(s) }
            }
            startBlock()
            scope = outer
        }

        // ---- expressions ---------------------------------------------------------------

        fun lowerExpr(expression: PsiExpression?): String = when (expression) {
            null -> {
                fail("expression:null")
                unknown(expression)
            }
            is PsiLiteralExpression -> literal(expression)
            is PsiReferenceExpression -> reference(expression)
            is PsiThisExpression -> "vthis"
            is PsiSuperExpression -> "vsuper"
            is PsiMethodCallExpression -> methodCall(expression)
            is PsiNewExpression -> newExpression(expression)
            is PsiAssignmentExpression -> assignment(expression)
            is PsiBinaryExpression -> {
                val left = lowerExpr(expression.lOperand)
                val right = expression.rOperand?.let { lowerExpr(it) }
                binaryOf(operatorName(expression.operationTokenType), left, right, expression)
            }
            is PsiPolyadicExpression -> {
                var last = lowerExpr(expression.operands.first())
                for (operand in expression.operands.drop(1)) {
                    last = binaryOf(operatorName(expression.operationTokenType), last, lowerExpr(operand), expression)
                }
                last
            }
            is PsiUnaryExpression -> unary(expression)
            is PsiConditionalExpression -> conditional(expression)
            is PsiInstanceOfExpression -> instanceOf(expression)
            is PsiTypeCastExpression -> cast(expression)
            is PsiArrayAccessExpression -> arrayAccess(expression)
            is PsiLambdaExpression -> lambda(expression)
            is PsiParenthesizedExpression -> lowerExpr(expression.expression)
            is PsiMethodReferenceExpression -> {
                fail("method-reference")
                unknown(expression)
            }
            else -> {
                fail("expression:${expression::class.simpleName}")
                unknown(expression)
            }
        }

        private fun unknown(expression: PsiExpression?): String {
            val register = t()
            emit(KirLoad(register, KirConstant.Null))
            return register
        }

        private fun literal(expression: PsiLiteralExpression): String {
            val register = t()
            when (val value = expression.value) {
                is Int -> emit(KirLoad(register, KirConstant.IntConst(value.toLong())))
                is Long -> emit(KirLoad(register, KirConstant.IntConst(value)))
                is String -> emit(KirLoad(register, KirConstant.Str(expression.text)))
                is Char -> emit(KirLoad(register, KirConstant.IntConst(value.code.toLong())))
                is Boolean -> emit(KirLoad(register, KirConstant.Bool(value)))
                is Float, is Double -> emit(KirLoad(register, KirConstant.FloatConst((value as Number).toDouble())))
                null -> emit(KirLoad(register, KirConstant.Null))
                else -> {
                    fail("literal:${value::class.simpleName}")
                    emit(KirLoad(register, KirConstant.Str(expression.text)))
                }
            }
            return register
        }

        private fun reference(expression: PsiReferenceExpression): String {
            val name = expression.referenceName ?: return unknown(expression)
            val qualifier = expression.qualifierExpression
            if (qualifier != null) {
                if (qualifierReferenceKind(qualifier) == QualifierKind.TYPE) {
                    // `System.in`, `Integer.MAX_VALUE`: a static field read
                    // through its declaring type. The owner is the resolved
                    // field's containing class, the same vstatic:<owner>
                    // register the unqualified static read below binds.
                    val resolved = expression.reference?.resolve()
                    if (resolved is com.intellij.psi.PsiField && resolved.hasModifierProperty("static")) {
                        val owner = resolved.containingClass?.qualifiedName ?: classChain
                        val register = t()
                        emit(KirFieldGet(register, "vstatic:$owner", AccessPath.field(name)))
                        return register
                    }
                    // A static member this lowering does not attribute an
                    // owner for. Counted, so the gap is visible in the
                    // failures map.
                    fail("static-field-qualified")
                    return unknown(expression)
                }
                val base = lowerExpr(qualifier)
                return fieldOf(base, name)
            }
            scope.lookup(name)?.let { return it }
            // A plain name in a member position may be the enclosing class's
            // field, including an inherited one (`allFields` walks the
            // hierarchy)... the walk here stays on the class chain's own
            // fields, which is where Java finds an unqualified field name.
            fieldOnThis(name)?.let { field ->
                val register = t()
                if (field.hasModifierProperty("static")) {
                    emit(
                        KirFieldGet(
                            register,
                            "vstatic:${field.containingClass?.qualifiedName ?: classChain}",
                            AccessPath.field(name),
                        ),
                    )
                } else {
                    emit(KirFieldGet(register, "vthis", AccessPath.field(name)))
                }
                return register
            }
            // A class or package name: the qualifier of a static call.
            if (imports.any { import -> import.path == name || import.path.endsWith(".$name") } ||
                name.firstOrNull()?.isUpperCase() == true
            ) {
                return name
            }
            fail("unresolved-reference")
            return unknown(expression)
        }

        private fun fieldOnThis(name: String): PsiField? {
            var current: PsiClass? = enclosingClass() ?: return null
            while (current != null) {
                current.fields.firstOrNull { it.name == name }?.let { return it }
                current = current.superClass
            }
            return null
        }

        /**
         * The PsiClass whose chain is [classChain]: the field lookup needs
         * the enclosing class's own and inherited fields. Walking the
         * file's classes by name keeps the lookup a PSI question, free of
         * the platform's reference resolution.
         */
        private fun enclosingClass(): PsiClass? {
            val javaFile = file as? PsiJavaFile ?: return null
            for (candidate in collectAllClasses(javaFile)) {
                if (classCanonicalChain(candidate) == classChain) return candidate
            }
            // The chain may carry a synthetic tail (<init>, <clinit>, a
            // field name); take the class whose chain is the head.
            for (candidate in collectAllClasses(javaFile)) {
                val candidateChain = classCanonicalChain(candidate)
                if (candidateChain.isNotEmpty() && (classChain == candidateChain || classChain.startsWith("$candidateChain."))) {
                    return candidate
                }
            }
            return null
        }

        private fun collectAllClasses(file: PsiJavaFile): List<PsiClass> {
            val out = mutableListOf<PsiClass>()
            for (psiClass in file.classes) {
                out.add(psiClass)
                for (inner in psiClass.innerClasses) out.add(inner)
            }
            return out
        }

        private enum class QualifierKind { TYPE, VALUE }

        private fun qualifierReferenceKind(qualifier: PsiExpression): QualifierKind? {
            if (qualifier is PsiThisExpression) return QualifierKind.VALUE
            if (qualifier !is PsiReferenceExpression) return null
            // A class qualifier is a plain name this lowering did not bind,
            // and the source spells with a capital or the file imports it.
            if (qualifier.qualifier != null) return null
            val name = qualifier.referenceName ?: return null
            if (scope.lookup(name) != null) return QualifierKind.VALUE
            val matchesImport = imports.any { it.path == name || it.path.endsWith(".$name") }
            if (matchesImport || name.firstOrNull()?.isUpperCase() == true) return QualifierKind.TYPE
            return null
        }

        private fun fieldOf(base: String, name: String): String {
            val register = t()
            emit(KirFieldGet(register, base, AccessPath.field(name)))
            return register
        }

        private fun methodCall(expression: PsiMethodCallExpression): String {
            val line = lineOf(expression)
            val resolved = try {
                expression.resolveMethod()
            } catch (_: Throwable) {
                null
            }
            val qualifier = expression.methodExpression.qualifierExpression
            val qualifierIsType = qualifier != null && qualifierReferenceKind(qualifier) == QualifierKind.TYPE
            val receiverRegister = if (qualifier == null || qualifierIsType) {
                null
            } else {
                lowerExpr(qualifier)
            }
            val args = expression.argumentList.expressions.map { lowerExpr(it) }
            val isVoid = resolved?.returnType == PsiType.VOID
            val result = if (isVoid) null else t()
            if (resolved != null) {
                val owner = resolved.containingClass?.qualifiedName
                if (owner != null) {
                    val kind = if (resolved.hasModifierProperty("static")) CallKind.STATIC else CallKind.VIRTUAL
                    emit(KirCall(result, KirCallee("$owner.${resolved.name}", null, kind), receiverRegister, args, line = line))
                    return result ?: "null-reg"
                }
            }
            // Unresolved: the name is kept, no callee is invented, and the
            // file's imports name the candidates the way a classpathless
            // Kotlin call names its own.
            val name = expression.methodExpression.referenceName ?: "call"
            val candidates = mutableListOf<String>()
            for (import in imports) {
                if (import.onDemand) {
                    candidates.add("${import.path}.$name")
                } else if (import.path.endsWith(".$name") || import.path == name) {
                    candidates.add(import.path)
                }
            }
            emit(
                KirDynamicCall(
                    result,
                    name,
                    receiverRegister,
                    args,
                    line = line,
                    importedCallees = candidates.distinct(),
                    importedStatic = qualifierIsType,
                ),
            )
            return result ?: "null-reg"
        }

        private fun newExpression(expression: PsiNewExpression): String {
            val line = lineOf(expression)
            val argumentList = expression.argumentList
            val arrayInitializer = expression.arrayInitializer
            val args: List<String> = when {
                argumentList != null -> argumentList.expressions.map { lowerExpr(it) }
                arrayInitializer != null -> arrayInitializer.initializers.map { lowerExpr(it) }
                else -> emptyList()
            }
            val typeText: String = (expression.classReference?.resolve() as? PsiClass)?.qualifiedName
                ?: expression.classReference?.text
                ?: expression.type?.canonicalText
                ?: "unknown"
            val register = t()
            emit(KirNew(register, typeText, args, line = line))
            // The anonymous class's methods are bodies the class walk never
            // sees (the class is not in `file.classes`): lower them here.
            val anonymous = expression.anonymousClass
            if (anonymous != null) {
                val anonChain = classCanonicalChain(anonymous)
                for (method in anonymous.methods) {
                    val bodyPsi = method.body ?: continue
                    val name = if (method.isConstructor) "<init>" else method.name
                    val canonical = listOf((file as? PsiJavaFile)?.packageName ?: "", anonChain, name).filter { it.isNotEmpty() }.joinToString(".")
                    val inner = BodyLower(failures, imports, canonical, anonChain, lambdas, file)
                    val params = signatureParams(method, anonChain)
                    inner.bindParameters(params)
                    for (s in bodyPsi.statements.toList()) inner.lowerStatement(s)
                    inner.returnIfOpen()
                    functions.add(
                        KirFunction(
                            canonicalName = canonical,
                            jvmDescriptor = null,
                            purl = "",
                            file = file.virtualFile?.path ?: "<memory>",
                            line = lineOf(method),
                            column = columnOf(method),
                            params = params,
                            returnType = method.returnType?.canonicalText,
                            modifiers = modifiersOf(method),
                            visibility = visibilityOf(method),
                            enclosingClass = anonChain.ifEmpty { null },
                            overrides = emptyList(),
                            overriddenBy = emptyList(),
                            annotations = emptyList(),
                            syntheticCause = null,
                            body = inner.finish(),
                        ),
                    )
                    functions.addAll(inner.functions)
                }
            }
            return register
        }

        private fun assignment(expression: PsiAssignmentExpression): String {
            val value = lowerExpr(expression.rExpression)
            when (val target = expression.lExpression) {
                is PsiReferenceExpression -> {
                    val name = target.referenceName
                    val qualifier = target.qualifierExpression
                    if (name != null && qualifier == null) {
                        scope.lookup(name)?.let { bound ->
                            emit(KirStore(bound, value))
                            return value
                        }
                        fieldOnThis(name)?.let { field ->
                            if (field.hasModifierProperty("static")) {
                                emit(
                                    KirFieldSet(
                                        "vstatic:${field.containingClass?.qualifiedName ?: classChain}",
                                        AccessPath.field(name),
                                        value,
                                    ),
                                )
                            } else {
                                emit(KirFieldSet("vthis", AccessPath.field(name), value))
                            }
                            return value
                        }
                    } else if (name != null && qualifier != null) {
                        val base = lowerExpr(qualifier)
                        emit(KirFieldSet(base, AccessPath.field(name), value))
                        return value
                    }
                }
                is PsiArrayAccessExpression -> {
                    val base = lowerExpr(target.arrayExpression)
                    val index = lowerExpr(target.indexExpression)
                    emit(KirIndexSet(base, index, value))
                    return value
                }
                else -> fail("assignment:${expression.lExpression::class.simpleName}")
            }
            // An unresolvable left side: the value stays what the expression
            // produced, and the store is lost (counted, never silent).
            fail("assignment-unresolved")
            return value
        }

        /** Operators to named calls, the same vocabulary the Kotlin lowering emits. */
        private fun binaryOf(name: String?, left: String, right: String?, expression: com.intellij.psi.PsiElement): String {
            val register = t()
            emit(
                KirCall(
                    register,
                    KirCallee("kotlin.${name ?: "unknown"}", null, CallKind.OPERATOR),
                    left,
                    listOfNotNull(right),
                    line = lineOf(expression),
                ),
            )
            return register
        }

        private fun operatorName(token: com.intellij.psi.tree.IElementType): String? = when (token) {
            com.intellij.psi.JavaTokenType.PLUS -> "plus"
            com.intellij.psi.JavaTokenType.MINUS -> "minus"
            com.intellij.psi.JavaTokenType.ASTERISK -> "times"
            com.intellij.psi.JavaTokenType.DIV -> "div"
            com.intellij.psi.JavaTokenType.PERC -> "rem"
            com.intellij.psi.JavaTokenType.EQEQ -> "equals"
            com.intellij.psi.JavaTokenType.NE -> "notEquals"
            com.intellij.psi.JavaTokenType.LT -> "less"
            com.intellij.psi.JavaTokenType.GT -> "greater"
            com.intellij.psi.JavaTokenType.LE -> "lessOrEquals"
            com.intellij.psi.JavaTokenType.GE -> "greaterOrEquals"
            com.intellij.psi.JavaTokenType.ANDAND -> "and"
            com.intellij.psi.JavaTokenType.OROR -> "or"
            com.intellij.psi.JavaTokenType.AND -> "and"
            com.intellij.psi.JavaTokenType.OR -> "or"
            com.intellij.psi.JavaTokenType.XOR -> "xor"
            com.intellij.psi.JavaTokenType.LTLT -> "shl"
            com.intellij.psi.JavaTokenType.GTGT -> "shr"
            com.intellij.psi.JavaTokenType.GTGTGT -> "ushr"
            else -> null
        }

        private fun unary(expression: PsiUnaryExpression): String {
            val operand = lowerExpr(expression.operand)
            val line = lineOf(expression)
            when (expression.operationTokenType) {
                com.intellij.psi.JavaTokenType.EXCL -> {
                    val register = t()
                    emit(KirCall(register, KirCallee("kotlin.not", null, CallKind.OPERATOR), operand, emptyList(), line = line))
                    return register
                }
                com.intellij.psi.JavaTokenType.MINUS -> {
                    val register = t()
                    emit(KirCall(register, KirCallee("kotlin.minus", null, CallKind.OPERATOR), operand, emptyList(), line = line))
                    return register
                }
                com.intellij.psi.JavaTokenType.PLUSPLUS, com.intellij.psi.JavaTokenType.MINUSMINUS -> {
                    // The post-form's old-value semantics are not modelled:
                    // the KIR exposes the inc/dec call and the store back,
                    // which is the evidence a flow engine needs.
                    val name = if (expression.operationTokenType == com.intellij.psi.JavaTokenType.PLUSPLUS) "inc" else "dec"
                    val register = t()
                    emit(KirCall(register, KirCallee("kotlin.$name", null, CallKind.OPERATOR), operand, emptyList(), line = line))
                    storeBack(expression.operand, register)
                    return register
                }
                else -> {
                    fail("unary:${expression.operationTokenType}")
                    return operand
                }
            }
        }

        /** Writes an inc/dec result back into the variable it incremented. */
        private fun storeBack(target: PsiExpression?, value: String) {
            if (target is PsiReferenceExpression) {
                target.referenceName?.let { name ->
                    scope.lookup(name)?.let { emit(KirStore(it, value)) }
                        ?: fieldOnThis(name)?.takeUnless { field -> field.hasModifierProperty("static") }?.let {
                            emit(KirFieldSet("vthis", AccessPath.field(name), value))
                        }
                }
            }
        }

        private fun conditional(expression: PsiConditionalExpression): String {
            val condition = lowerExpr(expression.condition)
            val thenId = newId()
            val elseId = newId()
            val joinId = newId()
            emit(KirBranch(condition, thenId, elseId))
            startBlock(thenId)
            val thenValue = expression.thenExpression?.let { lowerExpr(it) } ?: unknown(expression)
            goto(joinId)
            startBlock(elseId)
            val elseValue = expression.elseExpression?.let { lowerExpr(it) } ?: unknown(expression)
            goto(joinId)
            startBlock(joinId)
            val phi = t()
            emit(KirPhi(phi, mapOf(thenId to thenValue, elseId to elseValue)))
            return phi
        }

        private fun instanceOf(expression: PsiInstanceOfExpression): String {
            val value = lowerExpr(expression.operand)
            val register = t()
            emit(KirTypeCheck(register, value, expression.checkType?.type?.canonicalText ?: "unknown"))
            return register
        }

        private fun cast(expression: PsiTypeCastExpression): String {
            val value = lowerExpr(expression.operand)
            val register = t()
            emit(KirCast(register, value, expression.type?.canonicalText ?: "unknown", checked = false))
            return register
        }

        private fun arrayAccess(expression: PsiArrayAccessExpression): String {
            val base = lowerExpr(expression.arrayExpression)
            val index = lowerExpr(expression.indexExpression)
            val register = t()
            emit(KirIndexGet(register, base, index))
            return register
        }

        /**
         * A lambda lowers as its own function, named under the enclosing
         * method with the same `$lambda$<n>` suffix the Kotlin extraction
         * uses, plus one `KirLambda` value at the site. The captures are
         * the enclosing registers the body reads and nothing in the body
         * defines, discovered the same way the Kotlin extraction discovers
         * them: from the body's own def and use sets.
         */
        private fun lambda(expression: PsiLambdaExpression): String {
            val ordinal = lambdas.ordinal
            lambdas.ordinal += 1
            val canonical = "$enclosingCanonical\$lambda$ordinal"
            val inner = BodyLower(failures, imports, canonical, classChain, lambdas, file)
            val declared = expression.parameterList?.parameters.orEmpty()
            val implicitOnly = declared.isEmpty()
            val valueParams = if (implicitOnly) {
                listOf(KirParam("%p0", "it", null, receiver = false))
            } else {
                declared.mapIndexed { index, param ->
                    KirParam("%p$index", param.name ?: "_$index", param.type.canonicalText, receiver = false)
                }
            }
            inner.bindParameters(valueParams)
            when (val bodyPsi = expression.body) {
                is com.intellij.psi.PsiCodeBlock -> {
                    for (s in bodyPsi.statements.toList()) inner.lowerStatement(s)
                    inner.returnIfOpen()
                }
                is PsiExpression -> inner.returnValue(inner.lowerExpr(bodyPsi))
                else -> inner.returnIfOpen()
            }
            val body = inner.finish()
            temp = inner.temp
            val instructions = body.blocks.flatMap { it.instructions }
            val bodyDefs = instructions.flatMap { it.defs }.toHashSet() + valueParams.map { it.register }
            val captureRegs = instructions
                .flatMap { it.uses }
                .filter { it !in bodyDefs }
                .filter { it in definedRegisters }
                .distinct()
            functions.add(
                KirFunction(
                    canonicalName = canonical,
                    jvmDescriptor = null,
                    purl = "",
                    file = file.virtualFile?.path ?: "<memory>",
                    line = lineOf(expression),
                    column = columnOf(expression),
                    params = captureRegs.mapIndexed { index, reg -> KirParam("%c$index", "capture$reg", null, receiver = false) } +
                        valueParams,
                    returnType = null,
                    modifiers = emptySet(),
                    visibility = "local",
                    enclosingClass = classChain.ifEmpty { null },
                    overrides = emptyList(),
                    overriddenBy = emptyList(),
                    annotations = emptyList(),
                    syntheticCause = null,
                    body = body,
                ),
            )
            functions.addAll(inner.functions)
            val register = t()
            emit(KirLambda(register, canonical, captureRegs))
            return register
        }
    }
}
