package io.cdxgen.kosi.front

import com.intellij.psi.JavaTokenType
import com.intellij.psi.PsiAnonymousClass
import com.intellij.psi.PsiArrayAccessExpression
import com.intellij.psi.PsiArrayInitializerExpression
import com.intellij.psi.PsiArrayType
import com.intellij.psi.PsiAssertStatement
import com.intellij.psi.PsiAssignmentExpression
import com.intellij.psi.PsiBlockStatement
import com.intellij.psi.PsiBreakStatement
import com.intellij.psi.PsiClass
import com.intellij.psi.PsiClassObjectAccessExpression
import com.intellij.psi.PsiClassType
import com.intellij.psi.PsiCodeBlock
import com.intellij.psi.PsiConditionalExpression
import com.intellij.psi.PsiContinueStatement
import com.intellij.psi.PsiDeclarationStatement
import com.intellij.psi.PsiDeconstructionPattern
import com.intellij.psi.PsiDefaultCaseLabelElement
import com.intellij.psi.PsiDoWhileStatement
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiEmptyStatement
import com.intellij.psi.PsiEnumConstant
import com.intellij.psi.PsiExpression
import com.intellij.psi.PsiExpressionListStatement
import com.intellij.psi.PsiExpressionStatement
import com.intellij.psi.PsiField
import com.intellij.psi.PsiFile
import com.intellij.psi.PsiForStatement
import com.intellij.psi.PsiForeachStatement
import com.intellij.psi.PsiIfStatement
import com.intellij.psi.PsiInstanceOfExpression
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiLabeledStatement
import com.intellij.psi.PsiLambdaExpression
import com.intellij.psi.PsiLiteralExpression
import com.intellij.psi.PsiLocalVariable
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiMethodCallExpression
import com.intellij.psi.PsiMethodReferenceExpression
import com.intellij.psi.PsiModifierListOwner
import com.intellij.psi.PsiNewExpression
import com.intellij.psi.PsiPackage
import com.intellij.psi.PsiParenthesizedExpression
import com.intellij.psi.PsiPattern
import com.intellij.psi.PsiPolyadicExpression
import com.intellij.psi.PsiPostfixExpression
import com.intellij.psi.PsiPrefixExpression
import com.intellij.psi.PsiPrimitiveType
import com.intellij.psi.PsiRecordComponent
import com.intellij.psi.util.JavaPsiRecordUtil
import com.intellij.psi.PsiReferenceExpression
import com.intellij.psi.PsiResourceExpression
import com.intellij.psi.PsiResourceVariable
import com.intellij.psi.PsiReturnStatement
import com.intellij.psi.PsiStatement
import com.intellij.psi.PsiSuperExpression
import com.intellij.psi.PsiSwitchBlock
import com.intellij.psi.PsiSwitchExpression
import com.intellij.psi.PsiSwitchLabelStatementBase
import com.intellij.psi.PsiSwitchLabeledRuleStatement
import com.intellij.psi.PsiSwitchStatement
import com.intellij.psi.PsiSynchronizedStatement
import com.intellij.psi.PsiThisExpression
import com.intellij.psi.PsiThrowStatement
import com.intellij.psi.PsiTryStatement
import com.intellij.psi.PsiType
import com.intellij.psi.PsiTypeCastExpression
import com.intellij.psi.PsiTypeTestPattern
import com.intellij.psi.PsiUnaryExpression
import com.intellij.psi.PsiVariable
import com.intellij.psi.PsiWhileStatement
import com.intellij.psi.PsiYieldStatement
import com.intellij.psi.SyntheticElement
import com.intellij.psi.tree.IElementType
import com.intellij.psi.util.ClassUtil
import com.intellij.psi.util.PsiTreeUtil
import com.intellij.psi.util.TypeConversionUtil
import io.cdxgen.kosi.graph.Classification
import io.cdxgen.kosi.kir.AndroidComponents
import io.cdxgen.kosi.kir.AccessPath
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirBody
import io.cdxgen.kosi.kir.KirBranch
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirCallee
import io.cdxgen.kosi.kir.KirCast
import io.cdxgen.kosi.kir.KirElvis
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirFieldGet
import io.cdxgen.kosi.kir.KirFieldSet
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirHandedValue
import io.cdxgen.kosi.kir.KirImplicitCall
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
import io.cdxgen.kosi.kir.KirStringConcat
import io.cdxgen.kosi.kir.KirThrow
import io.cdxgen.kosi.kir.KirTypeCheck
import io.cdxgen.kosi.kir.defs
import io.cdxgen.kosi.kir.mapRegisters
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
 * try/catch/finally). A constructor call is a `CONSTRUCTOR` call on the
 * class, as in Kotlin, so a constructor sink and the argument taint that
 * reaches it read the same shape on both sides. Each callable carries its
 * JVM descriptor, its overridden methods and its owner's direct supertypes,
 * so overloads are distinct functions and dispatch has the facts it reads
 * on Kotlin functions.
 *
 * Constructs this lowering cannot perform are COUNTED by construct in the
 * same `failures` map the Kotlin lowering fills, with the same meaning: one
 * entry per construct inside a function that stays in the module.
 * Unsupported syntax is countable, never invisible and never a crash.
 *
 * Control flow follows the Kotlin lowering's conventions:
 *  - a `try` forks into its body or a dispatch chain with one block per
 *    `catch`, and again at the end of the body; the normal path never
 *    passes through a handler. A `finally` block is lowered once for the
 *    normal join, once for the path an uncaught exception takes, and once
 *    in front of each `return`, `break`, `continue`, `yield` or uncaught
 *    `throw` that leaves the guarded region. Closing a try-with-resources
 *    resource is a `close` call on the same exits.
 *  - `break` and `continue` find their target through a stack of loop,
 *    switch and labelled-statement frames, by label when one is written.
 *  - a `switch` tests every case constant first, in source order, and falls
 *    back to its `default` wherever that sits; the arms are chained in
 *    source order, so a body that does not end in `break` falls into the
 *    next arm. An arrow arm ends at the switch's exit. A switch
 *    expression joins its `yield`ed values in a phi over the blocks the
 *    values came from.
 *  - `&&` and `||` branch around their right operand, and a conditional
 *    expression joins its arms in a phi keyed by the blocks that actually
 *    reach the join.
 *
 * What is deliberately NOT lowered, and what that holds back:
 *  - a method reference (`Foo::bar`) whose target does not resolve is a
 *    counted `method-reference` failure.
 *  - a `case` pattern of a kind this lowering does not know is counted
 *    (`pattern:*`): the arm may always be entered, and the variables of the
 *    pattern stay unbound.
 *  - an exception edge is one synthetic may-throw fork per try region, not
 *    one per throwing call, and a catch dispatch does not test the
 *    exception's type: provenance inside the handler is sound, the edge
 *    into it is coarser than the JVM's.
 *  - an enclosing instance is reached through the JVM's `this$0` field,
 *    one hop per lexically enclosing class; a field whose declaring class is
 *    none of the enclosing classes is a counted `outer-instance-field`
 *    failure.
 *  - an enclosing local read by an anonymous or local class's method is a
 *    free register, as the Kotlin lowering leaves an object literal's
 *    capture; a lambda captures through its `KirLambda`.
 *  - annotations are not carried on Java functions or parameters.
 *  - a call whose receiver type inherits the member from an interface (an
 *    `Arena` receiver calling `allocate`) resolves to the DECLARING class,
 *    `java.lang.foreign.SegmentAllocator.allocate`, in the Java PSI and in
 *    the Kotlin one alike. The inventory names `java.lang.foreign.Arena.allocate`,
 *    so no alloc-role entry matches; the extent still reaches the rules,
 *    because a call that matches no inventory entry is an ordinary call and
 *    an ordinary call merges its arguments' facts into its result, which is
 *    how the `byteSize` arms of FFM-001 keep their extent either way.
 */
@OptIn(KaExperimentalApi::class)
object JavaKirLowering {

    /** What a switch STATEMENT yields: no instruction defines it and nothing reads it. */
    private const val NULL_REG = "null-reg"

    /** A shared ordinal counter, so extracted lambdas of one file never collide. */
    private class Lambdas {
        var ordinal = 0
    }

    /** What the run counted: the denominator and the clean-callable numerator. */
    private class Counters {
        /** Every body the lowering attempted, field initializers and initializer blocks included. */
        var attempted = 0

        /** Methods and constructors whose body lowered with no failure counted. */
        var cleanCallables = 0
    }

    /** What every body lowered from one file shares. */
    private class FileContext(
        val file: PsiFile,
        val packageName: String,
        val imports: List<ImportPath>,
        val failures: MutableMap<String, Int>,
        val lambdas: Lambdas,
        val counters: Counters,
    ) {
        val handed = JavaHandedValues()

        /** Classes whose members already lowered: a finally block is lowered once per exit, its classes once. */
        val loweredClasses = HashSet<PsiClass>()

        fun failureTotal(): Int = failures.values.sum()
    }

    /** The same result shape [KirLowering] returns; the two merge in the pipeline. */
    fun lower(env: AnalysisEnvironment, module: KaSourceModule): KirLowering.Result {
        val files = env.session.modulesWithFiles.values
            .flatten()
            .filterIsInstance<PsiJavaFile>()
            .sortedBy { it.virtualFile?.path }
        val functions = mutableListOf<KirFunction>()
        val failures = LinkedHashMap<String, Int>()
        val counters = Counters()
        val skippedFiles = mutableListOf<KirLowering.SkippedFile>()
        // Read from the PSI alone, so it needs no answers from the compiler.
        val algorithmArguments = AlgorithmArguments(null)
        analyze(module) {
            for (file in files) {
                algorithmArguments.read(file)
                val ctx = FileContext(file, file.packageName, importPaths(file), failures, Lambdas(), counters)
                val classes = mutableListOf<PsiClass>()
                collectClasses(file, classes)
                try {
                    for (klass in classes) lowerClassMembers(klass, ctx, null, functions)
                } catch (_: StackOverflowError) {
                    failures["stack-overflow"] = (failures["stack-overflow"] ?: 0) + 1
                    skippedFiles.add(KirLowering.SkippedFile(file.virtualFile?.path ?: file.name, "stack-overflow"))
                } catch (e: Throwable) {
                    if (e is VirtualMachineError) throw e
                    // One file the PSI could not walk is a counted gap in that
                    // file, not the end of the Java half of the run.
                    if (e is java.util.concurrent.CancellationException) throw e
                    failures["lowering-exception"] = (failures["lowering-exception"] ?: 0) + 1
                    skippedFiles.add(
                        KirLowering.SkippedFile(file.virtualFile?.path ?: file.name, "lowering-exception:${e::class.simpleName}"),
                    )
                }
            }
        }
        return KirLowering.Result(
            functions = functions.sortedBy { it.canonicalName },
            failures = failures,
            functionCount = counters.attempted,
            skippedFiles = skippedFiles,
            callablesLoweredClean = counters.cleanCallables,
            algorithmArguments = algorithmArguments.result(),
        )
    }

    private fun collectClasses(file: PsiJavaFile, out: MutableList<PsiClass>) {
        for (psiClass in file.classes) collectClass(psiClass, out)
    }

    private fun collectClass(psiClass: PsiClass, out: MutableList<PsiClass>) {
        out.add(psiClass)
        for (inner in psiClass.innerClasses) collectClass(inner, out)
    }

    /** The class a declaration sits in lexically: a local or anonymous class has no `containingClass`. */
    private fun lexicalOuterClass(klass: PsiClass): PsiClass? =
        klass.containingClass ?: PsiTreeUtil.getParentOfType(klass, PsiClass::class.java, true)

    /**
     * What a class contributes to a canonical name. A member class is its
     * name; an anonymous class is named by its position, the way
     * [KirLowering] names an object literal, so the allocation site and the
     * members agree on one class; a local class carries its position too,
     * because two methods of one class may each declare a local class of
     * the same name.
     */
    private fun classSegment(klass: PsiClass): String = when {
        klass is PsiAnonymousClass -> "<object@${lineOf(klass)}:${columnOf(klass)}>"
        klass.name == null -> "<anonymous>"
        klass.containingClass == null && klass.parent is PsiDeclarationStatement ->
            "${klass.name}@${lineOf(klass)}:${columnOf(klass)}"
        else -> klass.name!!
    }

    /** The class chain as written, dotted: outer classes first, the class itself last. */
    private fun classCanonicalChain(klass: PsiClass): String =
        generateSequence(klass) { lexicalOuterClass(it) }
            .toList()
            .reversed()
            .joinToString(".") { classSegment(it) }

    /** A class's fully qualified name; a local or anonymous class is named by its package and chain. */
    internal fun classFqn(klass: PsiClass): String? {
        klass.qualifiedName?.let { return it }
        val file = klass.containingFile as? PsiJavaFile ?: return null
        return listOf(file.packageName, classCanonicalChain(klass)).filter { it.isNotEmpty() }.joinToString(".")
    }

    private fun lowerClassMembers(
        klass: PsiClass,
        ctx: FileContext,
        parentScope: Scope?,
        functions: MutableList<KirFunction>,
        countsAsMember: Boolean = true,
    ) {
        val classChain = classCanonicalChain(klass)
        val owner = ownerFacts(klass)
        // `methods` is the class's OWN methods and constructors: an
        // inherited method belongs to the class that declares it, and
        // lowering it again here would mint a second function for one body.
        for (member in klass.methods) {
            if (member.body == null || member is SyntheticElement) continue
            ctx.counters.attempted++
            val name = if (member.isConstructor) "<init>" else member.name
            val canonical = qualify(ctx.packageName, classChain, name)
            val before = ctx.failureTotal()
            lowerMethod(member, canonical, classChain, klass, owner, ctx, parentScope, functions)
            // Only the callables of member classes are counted as clean: the
            // parsed callables the coverage check divides by are the member
            // classes' own, so a local or anonymous class's methods in the
            // numerator would let them stand in for a member nobody read.
            if (countsAsMember && ctx.failureTotal() == before) ctx.counters.cleanCallables++
        }
        lowerDefaultConstructor(klass, classChain, owner, ctx, functions)
        if (klass.isRecord) lowerRecordMembers(klass, classChain, owner, ctx, functions)
        // Instance initializers and field initializers lower as functions of
        // their own, the way the Kotlin lowering keeps init blocks and
        // property initializers, and are not copied into each constructor
        // as javac does. Copying would mint one function per constructor for
        // a single body, and the memory-safety and taint rules read each
        // initializer once, from its own function.
        val initializers = klass.initializers
        for (initializer in initializers) {
            ctx.counters.attempted++
            // An instance initializer runs inside every constructor, a
            // static one in the class's static initialization: the same
            // <init>/<clinit> slot the Kotlin lowering names its init blocks
            // with. Two of one kind take an ordinal suffix, so the function
            // table never carries two entries under one name and
            // descriptor (the validator's duplicate rule).
            val isStatic = initializer.hasModifierProperty("static")
            val base = if (isStatic) "<clinit>" else "<init>"
            val sameKind = initializers.filter { it.hasModifierProperty("static") == isStatic }
            val name = if (sameKind.size > 1) "$base${sameKind.indexOf(initializer) + 1}" else base
            lowerInitializer(initializer, qualify(ctx.packageName, classChain, name), classChain, klass, owner, ctx, parentScope, functions)
        }
        for (field in klass.fields) {
            if (field is PsiEnumConstant) {
                ctx.counters.attempted++
                lowerEnumConstant(field, classChain, klass, owner, ctx, functions)
                continue
            }
            val initializer = field.initializer ?: continue
            ctx.counters.attempted++
            // A field initializer lowers as the function that computes the
            // initial value, named for the FIELD, the same rule the Kotlin
            // lowering applies to a property initializer.
            lowerFieldInitializer(
                initializer, qualify(ctx.packageName, classChain, field.name), field, classChain, klass, owner, ctx, parentScope, functions,
            )
        }
    }

    private fun qualify(vararg parts: String): String = parts.filter { it.isNotEmpty() }.joinToString(".")

    /** The facts of a class every one of its functions carries, computed once per class. */
    private class OwnerFacts(val supertypes: List<String>, val flags: Set<String>, val annotations: List<String>)

    private fun ownerFacts(klass: PsiClass): OwnerFacts {
        val supertypes = try {
            klass.superTypes.mapNotNull { it.resolve()?.let { resolved -> classFqn(resolved) } }
                .filter { it != "java.lang.Object" }
                .distinct()
        } catch (_: Exception) {
            emptyList()
        }
        val flags = buildSet {
            when {
                klass.isInterface -> add("interface")
                klass.isEnum -> add("enum")
            }
            when {
                klass.isInterface || klass.hasModifierProperty("abstract") -> add("abstract")
                klass.hasModifierProperty("sealed") -> add("sealed")
                klass.hasModifierProperty("final") || klass.isEnum || klass.isRecord -> add("final")
                else -> add("open")
            }
            if (AndroidComponents.isComponent(allSupertypes(klass))) add(AndroidComponents.FLAG)
        }
        return OwnerFacts(supertypes, flags, JavaAnnotations.namesOf(klass))
    }

    private fun allSupertypes(klass: PsiClass): Sequence<String> = try {
        val seen = LinkedHashSet<PsiClass>()
        val open = ArrayDeque(listOf(klass))
        while (open.isNotEmpty()) open.addAll(open.removeFirst().supers.filter { seen.add(it) })
        seen.asSequence().mapNotNull { it.qualifiedName }
    } catch (_: Exception) {
        emptySequence()
    }

    private fun lowerMethod(
        method: PsiMethod,
        canonical: String,
        classChain: String,
        klass: PsiClass,
        owner: OwnerFacts,
        ctx: FileContext,
        parentScope: Scope?,
        functions: MutableList<KirFunction>,
    ) {
        val bodyPsi = method.body ?: return
        val lower = BodyLower(ctx, canonical, classChain, klass, parentScope, emptySet(), 0, classBody = true)
        val params = signatureParams(method, classChain)
        lower.bindParameters(params)
        val delegation = constructorCallIn(bodyPsi)
        if (method.isConstructor && delegation == null) lower.callSuperclassConstructor(klass, lineOf(method))
        lower.lowerStatements(bodyPsi)
        if (JavaPsiRecordUtil.isCompactConstructor(method)) lower.storeComponents(klass)
        lower.returnIfOpen()
        val body = lower.finish()
        val initialization = qualify(ctx.packageName, classChain)
        val runsFirst = when {
            method.isConstructor && delegation != "this" &&
                hasInitializers(klass, static = false) -> initialization
            method.hasModifierProperty("static") && hasInitializers(klass, static = true) -> "$initialization.<clinit>"
            else -> null
        }
        functions.addAll(lower.functions)
        functions.add(
            KirFunction(
                canonicalName = canonical,
                jvmDescriptor = methodDescriptor(method),
                purl = "",
                file = ctx.file.virtualFile?.path ?: "<memory>",
                line = lineOf(method),
                column = columnOf(method),
                params = params,
                returnType = method.returnType?.canonicalText,
                modifiers = modifiersOf(method) + setOfNotNull("override".takeIf { mayOverride(method, klass) }),
                visibility = visibilityOf(method),
                enclosingClass = classChain.ifEmpty { null },
                overrides = overridesOf(method),
                overriddenBy = emptyList(),
                annotations = JavaAnnotations.namesOf(method),
                syntheticCause = null,
                body = body,
                supertypes = owner.supertypes,
                ownerFlags = owner.flags,
                ownerAnnotations = owner.annotations,
                implicitCalls = listOfNotNull(runsFirst?.let { initialization(it, lineOf(method)) }) + lower.implicitCalls,
                handedValues = lower.handedValues.toList(),
            ),
        )
    }

    private fun initialization(name: String, line: Int) = KirImplicitCall(name, null, CallKind.CONSTRUCTOR, line)

    /**
     * The constructor the compiler adds to a class without one. It calls the
     * superclass, so it matters only when there is one besides `Object`.
     */
    private fun lowerDefaultConstructor(
        klass: PsiClass,
        classChain: String,
        owner: OwnerFacts,
        ctx: FileContext,
        functions: MutableList<KirFunction>,
    ) {
        if (klass.constructors.isNotEmpty() || klass.isInterface || superclassToConstruct(klass) == null) return
        val canonical = qualify(ctx.packageName, classChain, "<init>")
        val lower = BodyLower(ctx, canonical, classChain, klass, null, emptySet(), 0)
        val params = receiverParams(false, classChain)
        lower.bindParameters(params)
        lower.callSuperclassConstructor(klass, lineOf(klass))
        lower.returnIfOpen()
        functions.add(
            KirFunction(
                canonicalName = canonical,
                jvmDescriptor = "()V",
                purl = "",
                file = ctx.file.virtualFile?.path ?: "<memory>",
                line = lineOf(klass),
                column = columnOf(klass),
                params = params,
                returnType = null,
                modifiers = emptySet(),
                visibility = visibilityOf(klass),
                enclosingClass = classChain.ifEmpty { null },
                overrides = emptyList(),
                overriddenBy = emptyList(),
                annotations = emptyList(),
                syntheticCause = "default-constructor",
                body = lower.finish(),
                supertypes = owner.supertypes,
                ownerFlags = owner.flags,
                ownerAnnotations = owner.annotations,
                initializes = qualify(ctx.packageName, classChain),
            ),
        )
    }

    /**
     * What the compiler adds to a record: a constructor that stores the
     * components, an accessor for each, and `equals`, `hashCode` and
     * `toString`, which call the same function of every component. One that
     * the source writes takes the place of the generated one.
     */
    private fun lowerRecordMembers(klass: PsiClass, classChain: String, owner: OwnerFacts, ctx: FileContext, functions: MutableList<KirFunction>) {
        val base = qualify(ctx.packageName, classChain)
        val components = klass.recordComponents.toList()
        val self = KirParam("%0", "this", null, receiver = true)
        fun add(name: String, descriptor: String?, params: List<KirParam>, body: List<KirIns>, calls: List<KirImplicitCall> = emptyList()) {
            functions.add(
                KirFunction(
                    canonicalName = "$base.$name",
                    jvmDescriptor = descriptor,
                    purl = "",
                    file = ctx.file.virtualFile?.path ?: "<memory>",
                    line = lineOf(klass),
                    column = columnOf(klass),
                    params = listOf(self) + params,
                    returnType = null,
                    modifiers = setOf("final"),
                    visibility = "public",
                    enclosingClass = classChain.ifEmpty { null },
                    overrides = emptyList(),
                    overriddenBy = emptyList(),
                    annotations = emptyList(),
                    syntheticCause = "record",
                    body = KirBody(listOf(KirBlock("b0", entry = true, instructions = body))),
                    supertypes = owner.supertypes,
                    ownerFlags = owner.flags,
                    ownerAnnotations = owner.annotations,
                    initializes = base.takeIf { name == "<init>" },
                    implicitCalls = calls,
                ),
            )
        }
        if (JavaMembers.canonicalConstructor(klass) == null) {
            val params = components.mapIndexed { index, it -> KirParam("%${index + 1}", it.name, it.type.canonicalText, receiver = false) }
            val types = components.map { descriptorOf(it.type) }
            add(
                "<init>", types.takeIf { null !in it }?.joinToString("", "(", ")V"), params,
                params.map { KirFieldSet("%0", AccessPath.field("%0", it.name!!), it.register) } + KirReturn(null),
            )
        }
        for (component in components) {
            if (JavaMembers.written(klass, component.name).any { it.parameterList.isEmpty }) continue
            add(
                component.name, descriptorOf(component.type)?.let { "()$it" }, emptyList(),
                listOf(KirFieldGet("t0", "%0", AccessPath.field("%0", component.name)), KirReturn("t0")),
            )
        }
        for (name in ObjectMembers.NAMES.filter { JavaMembers.isGenerated(klass, it) }) {
            val calls = components.mapNotNull { objectCall(it.type, name, lineOf(it)) }.distinctBy { it.fqn to it.receiverType }
            if (name == "equals") {
                add(name, null, listOf(KirParam("%1", "other", "Object", receiver = false)), listOf(KirReturn(null)), calls)
                continue
            }
            val reads = components.mapIndexed { index, it -> KirFieldGet("t$index", "%0", AccessPath.field("%0", it.name)) }
            val result = "t${components.size}"
            add(name, null, emptyList(), reads + KirStringConcat(result, listOf("%0") + reads.map { it.result }) + KirReturn(result), calls)
        }
    }

    /** The `equals`, `hashCode` or `toString` a value of [type] runs, or null when it is one of the standard library. */
    private fun objectCall(type: PsiType?, name: String, line: Int): KirImplicitCall? {
        val klass = (type as? PsiClassType)?.resolve() ?: return null
        val method = JavaMembers.find(type, name)
        val holder = method?.containingClass?.let { classFqn(it) }
        return when {
            JavaMembers.isGenerated(klass, name) -> KirImplicitCall("${classFqn(klass)}.$name", null, CallKind.VIRTUAL, line)
            holder != null && !Classification.isStdlib(holder) -> KirImplicitCall("$holder.$name", methodDescriptor(method), CallKind.VIRTUAL, line)
            JavaMembers.isExtended(klass) -> KirImplicitCall("${ObjectMembers.ANY}.$name", null, CallKind.VIRTUAL, line, receiverType = classFqn(klass))
            else -> null
        }
    }

    /** `this` or `super` when the constructor body starts with a call to another constructor. */
    private fun constructorCallIn(body: PsiCodeBlock): String? {
        val call = (body.statements.firstOrNull() as? PsiExpressionStatement)?.expression as? PsiMethodCallExpression
        return call?.methodExpression?.referenceName?.takeIf { it == "this" || it == "super" }
    }

    /** The superclass whose constructor every constructor of [klass] runs, or null for `Object`, an enum or a record. */
    private fun superclassToConstruct(klass: PsiClass): PsiClass? =
        klass.superClass?.takeIf { it.qualifiedName !in setOf("java.lang.Object", "java.lang.Enum", "java.lang.Record") }

    /** True when the class body has code of its own for one kind of initialization. */
    private fun hasInitializers(klass: PsiClass, static: Boolean): Boolean =
        klass.initializers.any { it.hasModifierProperty("static") == static } ||
            klass.fields.any { (it is PsiEnumConstant && static) || (it.initializer != null && it.hasModifierProperty("static") == static) }

    private fun lowerInitializer(
        initializer: com.intellij.psi.PsiClassInitializer,
        canonical: String,
        classChain: String,
        klass: PsiClass,
        owner: OwnerFacts,
        ctx: FileContext,
        parentScope: Scope?,
        functions: MutableList<KirFunction>,
    ) {
        val lower = BodyLower(ctx, canonical, classChain, klass, parentScope, emptySet(), 0, classBody = true)
        val params = receiverParams(initializer.hasModifierProperty("static"), classChain)
        lower.bindParameters(params)
        lower.lowerStatements(initializer.body)
        lower.returnIfOpen()
        val body = lower.finish()
        functions.addAll(lower.functions)
        functions.add(
            KirFunction(
                canonicalName = canonical,
                jvmDescriptor = null,
                purl = "",
                file = ctx.file.virtualFile?.path ?: "<memory>",
                line = lineOf(initializer),
                column = columnOf(initializer),
                params = params,
                returnType = null,
                modifiers = modifiersOf(initializer),
                visibility = visibilityOf(initializer),
                enclosingClass = classChain.ifEmpty { null },
                overrides = emptyList(),
                overriddenBy = emptyList(),
                annotations = emptyList(),
                syntheticCause = null,
                body = body,
                supertypes = owner.supertypes,
                ownerFlags = owner.flags,
                ownerAnnotations = owner.annotations,
                initializes = initializationOf(initializer, classChain, ctx),
                implicitCalls = lower.implicitCalls.toList(),
                handedValues = lower.handedValues.toList(),
            ),
        )
    }

    private fun lowerFieldInitializer(
        initializer: PsiExpression,
        canonical: String,
        field: PsiField,
        classChain: String,
        klass: PsiClass,
        owner: OwnerFacts,
        ctx: FileContext,
        parentScope: Scope?,
        functions: MutableList<KirFunction>,
    ) {
        val lower = BodyLower(ctx, canonical, classChain, klass, parentScope, emptySet(), 0, classBody = true)
        val params = receiverParams(field.hasModifierProperty("static"), classChain)
        lower.bindParameters(params)
        lower.returnExpression(initializer)
        val body = lower.finish()
        functions.addAll(lower.functions)
        functions.add(
            KirFunction(
                canonicalName = canonical,
                jvmDescriptor = null,
                purl = "",
                file = ctx.file.virtualFile?.path ?: "<memory>",
                line = lineOf(field),
                column = columnOf(field),
                params = params,
                returnType = field.type.canonicalText,
                modifiers = modifiersOf(field),
                visibility = visibilityOf(field),
                enclosingClass = classChain.ifEmpty { null },
                overrides = emptyList(),
                overriddenBy = emptyList(),
                annotations = JavaAnnotations.namesOf(field),
                syntheticCause = null,
                body = body,
                supertypes = owner.supertypes,
                ownerFlags = owner.flags,
                ownerAnnotations = owner.annotations,
                initializes = initializationOf(field, classChain, ctx),
                implicitCalls = lower.implicitCalls.toList(),
                handedValues = lower.handedValues.toList(),
            ),
        )
    }

    /**
     * An enum constant is a construction of the enum class with the
     * constant's arguments, run in the static initializer; the function is
     * named for the constant, like a field initializer. A constant with a
     * body is an anonymous subclass, lowered with the construction.
     */
    private fun lowerEnumConstant(
        constant: PsiEnumConstant,
        classChain: String,
        klass: PsiClass,
        owner: OwnerFacts,
        ctx: FileContext,
        functions: MutableList<KirFunction>,
    ) {
        val canonical = qualify(ctx.packageName, classChain, constant.name)
        val lower = BodyLower(ctx, canonical, classChain, klass, null, emptySet(), 0)
        // Like every declaration inside a class in the Kotlin lowering, the
        // constant's function takes the dispatch receiver.
        val params = receiverParams(false, classChain)
        lower.bindParameters(params)
        lower.returnEnumConstruction(constant)
        val body = lower.finish()
        functions.addAll(lower.functions)
        functions.add(
            KirFunction(
                canonicalName = canonical,
                jvmDescriptor = null,
                purl = "",
                file = ctx.file.virtualFile?.path ?: "<memory>",
                line = lineOf(constant),
                column = columnOf(constant),
                params = params,
                returnType = constant.type.canonicalText,
                modifiers = modifiersOf(constant),
                visibility = visibilityOf(constant),
                enclosingClass = classChain.ifEmpty { null },
                overrides = emptyList(),
                overriddenBy = emptyList(),
                annotations = emptyList(),
                syntheticCause = null,
                body = body,
                supertypes = owner.supertypes,
                ownerFlags = owner.flags,
                ownerAnnotations = owner.annotations,
                initializes = qualify(ctx.packageName, classChain, "<clinit>"),
                implicitCalls = lower.implicitCalls.toList(),
                handedValues = lower.handedValues.toList(),
            ),
        )
    }

    /** The initialization that runs a field initializer or an initializer block. */
    private fun initializationOf(member: PsiModifierListOwner, classChain: String, ctx: FileContext): String =
        qualify(ctx.packageName, classChain, if (member.hasModifierProperty("static")) "<clinit>" else "")

    /** The dispatch receiver an initializer takes: `this` unless it is static, as a method's is. */
    private fun receiverParams(isStatic: Boolean, classChain: String): List<KirParam> =
        if (!isStatic && classChain.isNotEmpty()) listOf(KirParam("%0", "this", null, receiver = true)) else emptyList()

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
        // A compact constructor of a record has the components as its parameters.
        val declared = if (JavaPsiRecordUtil.isCompactConstructor(method)) method.containingClass?.recordComponents.orEmpty() else method.parameterList.parameters
        for (parameter in declared) {
            params.add(
                KirParam(
                    "%${index++}",
                    parameter.name,
                    parameter.type.canonicalText,
                    receiver = false,
                    annotations = JavaAnnotations.namesOf(parameter),
                ),
            )
        }
        return params
    }

    /** True for a method that says it overrides another, or that may do so because a supertype is not on the class path. */
    private fun mayOverride(method: PsiMethod, klass: PsiClass): Boolean = try {
        method.hasAnnotation("java.lang.Override") ||
            (!method.isConstructor && !method.hasModifierProperty("static") && !method.hasModifierProperty("private") &&
                (klass.superTypes.any { it.resolve() == null }))
    } catch (_: Exception) {
        true
    }

    /** The overridden methods as `Owner.name`, the notation the Kotlin lowering's overrides use. */
    private fun overridesOf(method: PsiMethod): List<String> {
        if (method.isConstructor) return emptyList()
        return try {
            allSuperMethods(method)
                .mapNotNull { superMethod ->
                    KotlinOrigins.functionName(superMethod) ?: superMethod.containingClass?.let { c -> classFqn(c) }?.let { "$it.${superMethod.name}" }
                }
                .distinct()
        } catch (_: Exception) {
            emptyList()
        }
    }

    /** The methods that [method] overrides at any depth, the nearest first. */
    private fun allSuperMethods(method: PsiMethod): Set<PsiMethod> {
        val found = LinkedHashSet<PsiMethod>()
        val open = ArrayDeque(listOf(method))
        while (open.isNotEmpty()) for (overridden in open.removeFirst().findSuperMethods()) if (found.add(overridden)) open.add(overridden)
        return found
    }

    /** The erased JVM descriptor of one type, or null when a class does not resolve. */
    private fun descriptorOf(type: PsiType): String? = when (val erased = TypeConversionUtil.erasure(type)) {
        null -> null
        is PsiPrimitiveType -> when (erased.canonicalText) {
            "int" -> "I"
            "long" -> "J"
            "boolean" -> "Z"
            "byte" -> "B"
            "char" -> "C"
            "short" -> "S"
            "float" -> "F"
            "double" -> "D"
            "void" -> "V"
            else -> null
        }
        is PsiArrayType -> descriptorOf(erased.componentType)?.let { "[$it" }
        // A class that does not resolve keeps the name as written, so two
        // overloads over different unresolved types stay two functions.
        is PsiClassType -> (
            erased.resolve()?.let { ClassUtil.getJVMClassName(it) ?: classFqn(it) }
                ?: erased.canonicalText.substringBefore('<')
            ).let { "L${it.replace('.', '/')};" }
        else -> null
    }

    /** `(params)return` over the erased types; null when any type does not resolve. */
    private fun methodDescriptor(method: PsiMethod): String? {
        val params = StringBuilder("(")
        for (parameter in method.parameterList.parameters) {
            params.append(descriptorOf(parameter.type) ?: return null)
        }
        params.append(')')
        params.append(if (method.isConstructor) "V" else descriptorOf(method.returnType ?: PsiType.VOID) ?: return null)
        return params.toString()
    }

    private fun modifiersOf(member: PsiModifierListOwner): Set<String> {
        val out = mutableSetOf<String>()
        for (modifier in listOf("abstract", "final", "native", "static")) {
            if (member.hasModifierProperty(modifier)) out.add(modifier)
        }
        return out
    }

    private fun visibilityOf(member: PsiModifierListOwner): String = when {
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

    private fun lineOf(element: PsiElement): Int {
        val file = element.containingFile ?: return 1
        return file.text.take(element.textOffset).count { it == '\n' } + 1
    }

    private fun columnOf(element: PsiElement): Int {
        val file = element.containingFile ?: return 1
        val prefix = file.text.take(element.textOffset)
        return prefix.length - prefix.lastIndexOf('\n')
    }

    // ---- the body lowering ---------------------------------------------------------

    /**
     * The names in scope and the registers they bind to, innermost scope
     * last. Java resolves a plain name through the lexically enclosing
     * blocks and the class's fields; the lowering answers the same question
     * from this chain and the enclosing class's own field list. A lambda,
     * anonymous class or local class starts its chain at the scope it was
     * written in, so the locals it reads are found.
     */
    private class Scope(val parent: Scope? = null, private val classBoundary: PsiClass? = null) {
        private val names = HashMap<String, String>()

        /** The names bound directly in this scope. */
        fun bindings(): Map<String, String> = names

        fun declare(name: String, register: String) {
            names[name] = register
        }

        fun lookup(name: String): String? {
            var scope: Scope? = this
            while (scope != null) {
                scope.names[name]?.let { return it }
                // The root scope of a member of a local or anonymous class:
                // a field of that class, or one it inherits, hides a local of
                // the enclosing method with the same name.
                val klass = scope.classBoundary
                if (klass != null && declaresField(klass, name)) return null
                scope = scope.parent
            }
            return null
        }
    }

    private fun declaresField(klass: PsiClass, name: String): Boolean {
        var current: PsiClass? = klass
        while (current != null) {
            if (current.fields.any { it.name == name }) return true
            current = current.superClass
        }
        return false
    }

    /**
     * One method body at a time, walked in source order, emitting the same
     * instruction vocabulary the Kotlin [KirLowering.BodyLower] emits. The
     * block machinery (goto as a branch on a true constant, unreachable
     * blocks pruned at finish) mirrors that class.
     */
    private class BodyLower(
        private val ctx: FileContext,
        /** This function's canonical name: the prefix of extracted lambda names. */
        private val enclosingCanonical: String,
        private val classChain: String,
        /** The class whose fields an unqualified name may name. */
        private val ownerClass: PsiClass?,
        parentScope: Scope?,
        /** Registers the enclosing functions had defined where this body was written. */
        private val visibleFromOuter: Set<String>,
        /** First temporary index: an extracted body starts above its enclosing body's counter. */
        tempStart: Int,
        /** True for a member of a class (not a lambda): its root scope hides enclosing locals its class has fields for. */
        classBody: Boolean = false,
    ) {

        private val failures = ctx.failures
        private val imports = ctx.imports
        private val file = ctx.file

        private var temp = tempStart
        private var counter = 1
        private val blocks = LinkedHashMap<String, MutableList<KirIns>>()
        private var currentId = "b0"
        private val definedRegisters = mutableSetOf<String>()
        private var scope = Scope(parentScope, if (classBody && parentScope != null) ownerClass else null)
        val functions = mutableListOf<KirFunction>()

        /** The initializations of the classes whose static fields the body uses. */
        val implicitCalls = LinkedHashSet<KirImplicitCall>()

        /** The objects the body gives to library code. */
        val handedValues: Collection<KirHandedValue> get() = handed.values
        private val handed = LinkedHashMap<KirHandedValue, KirHandedValue>()

        // ---- jump targets ------------------------------------------------------------

        private enum class FrameKind { LOOP, SWITCH, LABELED }

        /**
         * One open loop, switch or labelled statement. [exitDepth] is how
         * many exit actions (finally blocks, resource closes) were open when
         * the frame was pushed: a jump to the frame runs the ones above it.
         */
        private class JumpFrame(
            val kind: FrameKind,
            val label: String?,
            val breakId: String,
            val continueId: String?,
            val exitDepth: Int,
        )

        private val jumpFrames = ArrayDeque<JumpFrame>()

        /** A label written on the statement about to be lowered, for the loop that follows it. */
        private var pendingLabel: String? = null

        /** One open switch expression: the block `yield` joins, and the values it carries. */
        private class YieldFrame(val exitId: String, val inputs: LinkedHashMap<String, String>, val exitDepth: Int)

        private val yieldFrames = ArrayDeque<YieldFrame>()

        // ---- exceptions --------------------------------------------------------------

        /**
         * One frame per lexically enclosing `try` with catch clauses,
         * innermost LAST. A `throw` lowered while frames are open binds every
         * frame's catch-parameter registers to the thrown value (an inner
         * throw can escape to an outer handler); a body that completes with
         * no visible `throw` seeds the parameters at the dispatch edge
         * instead, from the body's live registers.
         */
        private class TryFrame(val dispatchId: String, val catchParams: List<String>) {
            val bodyRegs = sortedSetOf<String>()
            var visibleThrow = false
        }

        private val tryFrames = ArrayDeque<TryFrame>()

        /**
         * One open `finally` block or resource close. [tryDepth] is how many
         * catch frames were open when it was pushed, so the copy that runs in
         * front of a jump sees the catch frames the jump's source saw, never
         * the ones of the try it belongs to.
         */
        private class ExitAction(
            val tryDepth: Int,
            /** The scope the block was written in: its names, not the jump site's. */
            val scope: Scope,
            /** How many jump and yield frames were open where it was written. */
            val jumpDepth: Int,
            val yieldDepth: Int,
            val run: () -> Unit,
        )

        private val exitActions = ArrayDeque<ExitAction>()

        private fun exitAction(within: Scope, run: () -> Unit): ExitAction =
            ExitAction(tryFrames.size, within, jumpFrames.size, yieldFrames.size, run)

        /** Registers defined by the throw expression currently lowering, or null. */
        private var throwArgRegs: MutableSet<String>? = null

        init {
            blocks["b0"] = mutableListOf()
        }

        private val current: MutableList<KirIns> get() = blocks.getValue(currentId)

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
            // An instruction after a terminator is source-dead code: it goes
            // to a block of its own, which nothing reaches and finish prunes.
            if (terminates()) startBlock()
            definedRegisters.addAll(ins.defs)
            // An enclosing try's dispatch seed reads the registers its body
            // left live, so every instruction emitted under an open frame
            // contributes its registers to that frame.
            for (frame in tryFrames) frame.bodyRegs.addAll(ins.defs + ins.uses)
            throwArgRegs?.addAll(ins.defs)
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

        /** A fork the lowering cannot decide: both arms are may-successors. */
        private fun fork(thenId: String, elseId: String) {
            val cond = t()
            emit(KirLoad(cond, KirConstant.Bool(true)))
            emit(KirBranch(cond, thenId, elseId))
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
                                    then == null -> KirBranch(ins.condition, other!!, other)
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

        fun returnIfOpen() {
            if (!terminates()) emit(KirReturn(null))
        }

        /** An expression body (a lambda's, a field initializer's): its value is the return value. */
        fun returnExpression(expression: PsiExpression) {
            emit(KirReturn(lowerExpr(expression)))
        }

        /** The function body of an enum constant: the construction of the enum with its arguments. */
        fun returnEnumConstruction(constant: PsiEnumConstant) {
            val args = constant.argumentList?.expressions?.map { lowerExpr(it) }.orEmpty()
            val body = constant.initializingClass
            val result = t()
            if (body != null) {
                emit(KirNew(result, classFqn(body) ?: "<anonymous>", args, line = lineOf(constant)))
                lowerLocalClass(body)
            } else {
                val enumClass = constant.containingClass
                val ctor = try {
                    constant.resolveConstructor()
                } catch (_: Exception) {
                    null
                }
                emit(
                    KirCall(
                        result,
                        KirCallee(
                            enumClass?.let { classFqn(it) } ?: constant.name,
                            ctor?.let { methodDescriptor(it) },
                            CallKind.CONSTRUCTOR,
                        ),
                        null,
                        args,
                        line = lineOf(constant),
                    ),
                )
            }
            emit(KirReturn(result))
        }

        /** A method body's statements in the current scope. */
        fun lowerStatements(codeBlock: PsiCodeBlock) {
            for (statement in codeBlock.statements.toList()) lowerStatement(statement)
        }

        /** A block of its own: names it declares leave scope with it. */
        private fun lowerBlock(codeBlock: PsiCodeBlock?) {
            val outer = scope
            scope = Scope(outer)
            codeBlock?.let { lowerStatements(it) }
            scope = outer
        }

        // ---- statements ------------------------------------------------------------

        fun lowerStatement(statement: PsiStatement) {
            when (statement) {
                is PsiExpressionStatement -> lowerExpr(statement.expression)
                is PsiExpressionListStatement -> {
                    for (expression in statement.expressionList.expressions) lowerExpr(expression)
                }
                is PsiDeclarationStatement -> {
                    for (declared in statement.declaredElements) {
                        when (declared) {
                            is PsiLocalVariable -> {
                                val name = declared.name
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
                            // A local class lowers as its own functions; the
                            // declaration itself runs nothing.
                            is PsiClass -> lowerLocalClass(declared)
                            else -> fail("declaration:${declared::class.simpleName}")
                        }
                    }
                }
                is PsiReturnStatement -> {
                    val value = statement.returnValue?.let { lowerExpr(it) }
                    statement.returnValue?.let { handResult(it, statement) }
                    runExits(0)
                    emit(KirReturn(value))
                }
                is PsiIfStatement -> {
                    // A pattern variable the condition binds is in scope in the
                    // branches and, by flow scoping, after the statement only
                    // when the condition is a negation and the then branch
                    // cannot complete normally.
                    val outer = scope
                    val conditionScope = Scope(outer)
                    scope = conditionScope
                    val condition = statement.condition?.let { lowerExpr(it) } ?: run {
                        fail("expression:null")
                        unknown(null)
                    }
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
                    scope = outer
                    val negated = (skipParentheses(statement.condition) as? PsiPrefixExpression)?.operationTokenType == JavaTokenType.EXCL
                    if (negated && statement.elseBranch == null && cannotCompleteNormally(statement.thenBranch)) {
                        for ((name, register) in conditionScope.bindings()) outer.declare(name, register)
                    }
                }
                is PsiWhileStatement -> lowerWhile(statement)
                is PsiDoWhileStatement -> lowerDoWhile(statement)
                is PsiForStatement -> lowerFor(statement)
                is PsiForeachStatement -> lowerForeach(statement)
                is PsiSwitchStatement -> lowerSwitch(statement, wantValue = false)
                is PsiYieldStatement -> lowerYield(statement)
                is PsiTryStatement -> lowerTry(statement)
                is PsiThrowStatement -> {
                    val outerArgs = throwArgRegs
                    val argRegs = sortedSetOf<String>()
                    throwArgRegs = argRegs
                    val value = statement.exception?.let { lowerExpr(it) } ?: run {
                        fail("expression:null")
                        unknown(null)
                    }
                    throwArgRegs = outerArgs
                    emitThrow(value, argRegs.toList(), lineOf(statement))
                }
                is PsiBreakStatement -> jump(statement.labelIdentifier?.text, isContinue = false)
                is PsiContinueStatement -> jump(statement.labelIdentifier?.text, isContinue = true)
                is PsiBlockStatement -> lowerNested(statement)
                is PsiSynchronizedStatement -> {
                    statement.lockExpression?.let { lowerExpr(it) }
                    lowerBlock(statement.body)
                }
                is PsiLabeledStatement -> lowerLabeled(statement)
                is PsiAssertStatement -> {
                    statement.assertCondition?.let { lowerExpr(it) }
                    statement.assertDescription?.let { lowerExpr(it) }
                }
                is PsiEmptyStatement -> {}
                else -> fail("statement:${statement::class.simpleName}")
            }
        }

        /** Whether a statement ends in a jump, so nothing after it in the same branch runs. */
        private fun cannotCompleteNormally(statement: PsiStatement?): Boolean {
            val last = if (statement is PsiBlockStatement) statement.codeBlock.statements.lastOrNull() else statement
            return last is PsiReturnStatement || last is PsiThrowStatement || last is PsiBreakStatement ||
                last is PsiContinueStatement || last is PsiYieldStatement
        }

        /** A branch body that may be a block (its own scope) or a single statement. */
        private fun lowerNested(statement: PsiStatement) {
            if (statement is PsiBlockStatement) {
                lowerBlock(statement.codeBlock)
            } else {
                lowerStatement(statement)
            }
        }

        /** A local, anonymous or enum-constant class: its members lower as functions, reading this scope. */
        private fun lowerLocalClass(klass: PsiClass) {
            if (!ctx.loweredClasses.add(klass)) return
            val all = mutableListOf<PsiClass>()
            collectClass(klass, all)
            for (declared in all) lowerClassMembers(declared, ctx, scope, functions, countsAsMember = false)
        }

        // ---- jumps -----------------------------------------------------------------

        /**
         * Runs the exit actions at or above [downTo], innermost first, each
         * with the exit and catch frames that were open where it was
         * written. The caller then emits the jump.
         */
        private fun runExits(downTo: Int) {
            if (exitActions.size <= downTo) return
            val savedExits = exitActions.toList()
            val savedTry = tryFrames.toList()
            val savedJumps = jumpFrames.toList()
            val savedYields = yieldFrames.toList()
            val savedScope = scope
            try {
                for (index in savedExits.lastIndex downTo downTo) {
                    val action = savedExits[index]
                    while (exitActions.size > index) exitActions.removeLast()
                    while (tryFrames.size > action.tryDepth) tryFrames.removeLast()
                    // A `break` or `continue` written in the block targets the
                    // loops around the block, not the ones around the jump
                    // that runs it.
                    while (jumpFrames.size > action.jumpDepth) jumpFrames.removeLast()
                    while (yieldFrames.size > action.yieldDepth) yieldFrames.removeLast()
                    scope = action.scope
                    action.run()
                }
            } finally {
                scope = savedScope
                exitActions.clear()
                exitActions.addAll(savedExits)
                tryFrames.clear()
                tryFrames.addAll(savedTry)
                jumpFrames.clear()
                jumpFrames.addAll(savedJumps)
                yieldFrames.clear()
                yieldFrames.addAll(savedYields)
            }
        }

        private fun jump(label: String?, isContinue: Boolean) {
            val frame = jumpFrames.lastOrNull { candidate ->
                when {
                    label != null -> candidate.label == label && (!isContinue || candidate.continueId != null)
                    isContinue -> candidate.continueId != null
                    else -> candidate.kind != FrameKind.LABELED
                }
            }
            if (frame == null) {
                fail(if (isContinue) "continue" else "break")
                return
            }
            runExits(frame.exitDepth)
            goto(if (isContinue) frame.continueId!! else frame.breakId)
        }

        private fun lowerLabeled(statement: PsiLabeledStatement) {
            val inner = statement.statement ?: return
            val name = statement.name
            if (inner is PsiWhileStatement || inner is PsiDoWhileStatement || inner is PsiForStatement || inner is PsiForeachStatement) {
                pendingLabel = name
                lowerStatement(inner)
                return
            }
            val exitId = newId()
            jumpFrames.addLast(JumpFrame(FrameKind.LABELED, name, exitId, null, exitActions.size))
            lowerNested(inner)
            jumpFrames.removeLast()
            goto(exitId)
            startBlock(exitId)
        }

        // ---- loops -----------------------------------------------------------------

        private fun takeLabel(): String? = pendingLabel.also { pendingLabel = null }

        private fun lowerWhile(statement: PsiWhileStatement) {
            val label = takeLabel()
            val condId = newId()
            val bodyId = newId()
            val exitId = newId()
            goto(condId)
            startBlock(condId)
            val condition = statement.condition?.let { lowerExpr(it) }
            if (condition != null) emit(KirBranch(condition, bodyId, exitId)) else goto(bodyId)
            startBlock(bodyId)
            jumpFrames.addLast(JumpFrame(FrameKind.LOOP, label, exitId, condId, exitActions.size))
            statement.body?.let { lowerNested(it) }
            jumpFrames.removeLast()
            goto(condId)
            startBlock(exitId)
        }

        private fun lowerDoWhile(statement: PsiDoWhileStatement) {
            val label = takeLabel()
            val bodyId = newId()
            val condId = newId()
            val exitId = newId()
            goto(bodyId)
            startBlock(bodyId)
            jumpFrames.addLast(JumpFrame(FrameKind.LOOP, label, exitId, condId, exitActions.size))
            statement.body?.let { lowerNested(it) }
            jumpFrames.removeLast()
            goto(condId)
            // do { body } while (cond): the condition sits at the continue
            // edge and branches back to the body.
            startBlock(condId)
            val condition = statement.condition?.let { lowerExpr(it) }
            if (condition != null) emit(KirBranch(condition, bodyId, exitId)) else goto(bodyId)
            startBlock(exitId)
        }

        private fun lowerFor(statement: PsiForStatement) {
            val label = takeLabel()
            val outer = scope
            scope = Scope(outer)
            statement.initialization?.let { lowerStatement(it) }
            val condId = newId()
            val bodyId = newId()
            val updateId = newId()
            val exitId = newId()
            goto(condId)
            startBlock(condId)
            val condition = statement.condition?.let { lowerExpr(it) }
            if (condition != null) emit(KirBranch(condition, bodyId, exitId)) else goto(bodyId)
            startBlock(bodyId)
            jumpFrames.addLast(JumpFrame(FrameKind.LOOP, label, exitId, updateId, exitActions.size))
            statement.body?.let { lowerNested(it) }
            jumpFrames.removeLast()
            goto(updateId)
            startBlock(updateId)
            statement.update?.let { lowerStatement(it) }
            goto(condId)
            startBlock(exitId)
            scope = outer
        }

        private fun lowerForeach(statement: PsiForeachStatement) {
            val label = takeLabel()
            val outer = scope
            scope = Scope(outer)
            val iterable = statement.iteratedValue?.let { lowerExpr(it) } ?: run {
                fail("expression:null")
                unknown(null)
            }
            // `for (T x : xs)` is xs.iterator() stepped by hasNext()/next():
            // the same desugaring the JVM and the Kotlin lowering apply. The
            // elements of an array are read without a call.
            val line = lineOf(statement)
            val type = statement.iteratedValue?.type
            val isArray = type is PsiArrayType
            val iteratorOf = JavaMembers.find(type, "iterator")
            val iteratorType = iteratorOf?.returnType
            if (!isArray) hand { listOfNotNull(statement.iteratedValue?.let { ctx.handed.ofLoop(it, iteratorOf) }) }
            fun step(name: String, method: PsiMethod?, receiver: String): String {
                val own = method?.let { calleeOf(it) }?.takeUnless { Classification.isStdlib(it.fqn) }
                val result = t()
                emit(KirCall(result, own ?: KirCallee("kotlin.collections.$name", null, CallKind.OPERATOR), receiver, emptyList(), line = line))
                // What the collection holds reaches its elements, whatever the body of the function shows.
                if (own == null || name == "hasNext") return result
                val value = t()
                val collection = t()
                emit(KirCast(value, result, "T", checked = false))
                emit(KirCast(collection, receiver, "T", checked = false))
                return t().also { emit(KirElvis(it, value, collection)) }
            }
            val iterator = if (isArray) unknown(null) else step("iterator", iteratorOf, iterable)
            val continueId = newId()
            val bodyId = newId()
            val exitId = newId()
            goto(continueId)
            startBlock(continueId)
            val hasNext = if (isArray) unknown(null) else step("hasNext", JavaMembers.find(iteratorType, "hasNext"), iterator)
            emit(KirBranch(hasNext, bodyId, exitId))
            startBlock(bodyId)
            jumpFrames.addLast(JumpFrame(FrameKind.LOOP, label, exitId, continueId, exitActions.size))
            val element = if (isArray) {
                t().also { emit(KirIndexGet(it, iterable, iterator)) }
            } else {
                step("next", JavaMembers.find(iteratorType, "next"), iterator)
            }
            val name = statement.iterationParameter.name
            emit(KirStore("v$name", element))
            scope.declare(name, "v$name")
            statement.body?.let { lowerNested(it) }
            jumpFrames.removeLast()
            goto(continueId)
            startBlock(exitId)
            scope = outer
        }

        // ---- switch ----------------------------------------------------------------

        /** One label of a switch block, with the statements that belong to its arm. */
        private class Arm(val label: PsiSwitchLabelStatementBase, val id: String) {
            val statements = mutableListOf<PsiStatement>()
        }

        private fun lowerSwitch(block: PsiSwitchBlock, wantValue: Boolean): String {
            val subject = block.expression?.let { lowerExpr(it) } ?: run {
                fail("expression:null")
                unknown(null)
            }
            val outer = scope
            scope = Scope(outer)
            val exitId = newId()
            val arms = mutableListOf<Arm>()
            for (statement in block.body?.statements.orEmpty()) {
                if (statement is PsiSwitchLabelStatementBase) {
                    arms.add(Arm(statement, newId()))
                } else {
                    arms.lastOrNull()?.statements?.add(statement) ?: fail("switch-statement-before-label")
                }
            }
            val defaultArm = arms.firstOrNull { isDefaultLabel(it.label) }
            val tested = arms.filter { !isDefaultLabel(it.label) }
            // Every constant is tested first, in source order, and the arm
            // the `default` label heads is the fall-back wherever it sits.
            // Without one a switch statement leaves; a switch expression
            // that matched nothing throws.
            val noMatchId = if (wantValue && defaultArm == null) newId() else null
            val fallBackId = defaultArm?.id ?: noMatchId ?: exitId
            if (tested.isEmpty()) goto(fallBackId)
            for ((index, arm) in tested.withIndex()) {
                val matched = labelMatches(arm.label, subject)
                val elseId = if (index == tested.lastIndex) fallBackId else newId()
                emit(KirBranch(matched, arm.id, elseId))
                if (index != tested.lastIndex) startBlock(elseId)
            }
            val yields = YieldFrame(exitId, LinkedHashMap(), exitActions.size)
            if (wantValue) yieldFrames.addLast(yields)
            jumpFrames.addLast(JumpFrame(FrameKind.SWITCH, null, exitId, null, exitActions.size))
            for ((index, arm) in arms.withIndex()) {
                startBlock(arm.id)
                val label = arm.label
                bindLabelPatterns(label, subject)
                if (label is PsiSwitchLabeledRuleStatement) {
                    lowerRuleBody(label, wantValue, yields)
                    goto(exitId)
                } else {
                    for (inner in arm.statements) lowerStatement(inner)
                    // Falling off the end of an arm enters the next one.
                    goto(arms.getOrNull(index + 1)?.id ?: exitId)
                }
            }
            jumpFrames.removeLast()
            if (wantValue) yieldFrames.removeLast()
            if (noMatchId != null) {
                startBlock(noMatchId)
                val exception = t()
                emit(KirNew(exception, "java.lang.MatchException", emptyList()))
                emit(KirThrow(exception))
            }
            startBlock(exitId)
            scope = outer
            if (!wantValue) return NULL_REG
            if (yields.inputs.isEmpty()) return unknown(null)
            val result = t()
            emit(KirPhi(result, yields.inputs.toMap()))
            return result
        }

        /**
         * `default`, and `case null, default`: the arm every subject no other
         * constant matches enters. A null subject enters it too, so the label
         * needs no test of its own.
         */
        private fun isDefaultLabel(label: PsiSwitchLabelStatementBase): Boolean =
            label.isDefaultCase || label.caseLabelElementList?.elements.orEmpty().any { it is PsiDefaultCaseLabelElement }

        /** The condition register for one label: the subject equals one of its constants. */
        private fun labelMatches(label: PsiSwitchLabelStatementBase, subject: String): String {
            var matched: String? = null
            for (element in label.caseLabelElementList?.elements.orEmpty()) {
                val test = when (element) {
                    is PsiExpression -> binaryOf(operatorName(JavaTokenType.EQEQ), subject, lowerExpr(element), element)
                    is PsiTypeTestPattern -> {
                        val check = t()
                        emit(KirTypeCheck(check, subject, element.checkType?.type?.canonicalText ?: "unknown"))
                        check
                    }
                    is PsiDeconstructionPattern -> {
                        val check = t()
                        emit(KirTypeCheck(check, subject, element.typeElement.type.canonicalText))
                        check
                    }
                    is PsiPattern -> {
                        fail("pattern:${element::class.simpleName}")
                        unknown(null)
                    }
                    else -> continue
                }
                matched = matched?.let { binaryOf(operatorName(JavaTokenType.OROR), it, test, element) } ?: test
            }
            val test = matched ?: unknown(null)
            val guard = label.guardExpression ?: return test
            // The guard reads the variables of the pattern.
            bindLabelPatterns(label, subject)
            return binaryOf(operatorName(JavaTokenType.ANDAND), test, lowerExpr(guard), guard)
        }

        private fun bindLabelPatterns(label: PsiSwitchLabelStatementBase, subject: String) {
            for (element in label.caseLabelElementList?.elements.orEmpty()) {
                if (element is PsiPattern) bindPattern(element, subject)
            }
        }

        private fun lowerRuleBody(rule: PsiSwitchLabeledRuleStatement, wantValue: Boolean, yields: YieldFrame) {
            when (val body = rule.body) {
                is PsiExpressionStatement -> {
                    val value = lowerExpr(body.expression)
                    if (wantValue) {
                        runExits(yields.exitDepth)
                        if (!terminates()) yields.inputs[currentId] = value
                    }
                }
                null -> {}
                else -> lowerNested(body)
            }
        }

        private fun lowerYield(statement: PsiYieldStatement) {
            val frame = yieldFrames.lastOrNull() ?: run {
                fail("yield")
                return
            }
            val value = statement.expression?.let { lowerExpr(it) } ?: run {
                fail("expression:null")
                unknown(null)
            }
            runExits(frame.exitDepth)
            if (terminates()) return
            frame.inputs[currentId] = value
            goto(frame.exitId)
        }

        /** Binds a type-test pattern's variable to the cast subject; other patterns are counted. */
        private fun bindPattern(pattern: PsiPattern?, subject: String) {
            when (pattern) {
                null -> {}
                // Every component is read with its accessor, and matched in turn.
                is PsiDeconstructionPattern -> {
                    val record = (pattern.typeElement.type as? PsiClassType)?.resolve()
                    pattern.deconstructionList.deconstructionComponents.forEachIndexed { index, part ->
                        val component = record?.recordComponents?.getOrNull(index)
                        if (component == null) {
                            bindPattern(part, unknown(null))
                            return@forEachIndexed
                        }
                        val accessor = record.findMethodsByName(component.name, false).firstOrNull { it.parameterList.isEmpty }?.let { calleeOf(it) }
                        if (accessor != null) implicitCalls.add(KirImplicitCall(accessor.fqn, accessor.descriptor, accessor.kind, lineOf(part)))
                        bindPattern(part, fieldOf(subject, component.name))
                    }
                }
                is PsiTypeTestPattern -> {
                    val name = pattern.patternVariable?.name ?: return
                    val cast = t()
                    emit(KirCast(cast, subject, pattern.checkType?.type?.canonicalText ?: "unknown", checked = false))
                    emit(KirStore("v$name", cast))
                    scope.declare(name, "v$name")
                }
                else -> fail("pattern:${pattern::class.simpleName}")
            }
        }

        // ---- try -------------------------------------------------------------------

        private fun lowerTry(statement: PsiTryStatement) {
            val outer = scope
            scope = Scope(outer)
            val line = lineOf(statement)
            // The resources are in scope for the body and closed after it.
            val resources = mutableListOf<Pair<String, KirCallee?>>()
            for (resource in statement.resourceList?.toList().orEmpty()) {
                when (resource) {
                    is PsiResourceVariable -> {
                        val name = resource.name
                        resource.initializer?.let { emit(KirStore("v$name", lowerExpr(it))) }
                        scope.declare(name, "v$name")
                        resources.add("v$name" to JavaMembers.find(resource.type, "close")?.let { calleeOf(it) })
                    }
                    is PsiResourceExpression -> resources.add(
                        lowerExpr(resource.expression) to JavaMembers.find(resource.expression.type, "close")?.let { calleeOf(it) },
                    )
                    else -> fail("resource:${resource::class.simpleName}")
                }
            }
            val finallyBlock = statement.finallyBlock
            val catches = statement.catchSections.filter { it.catchBlock != null }
            val guarded = catches.isNotEmpty() || finallyBlock != null || resources.isNotEmpty()
            val joinId = newId()
            val dispatchId = if (guarded) newId() else null
            val excFinallyId = if (finallyBlock != null) newId() else null

            fun closeResources() {
                for ((resource, close) in resources.asReversed()) {
                    emit(
                        if (close != null) {
                            KirCall(t(), close, resource, emptyList(), line = line)
                        } else {
                            KirDynamicCall(null, "close", resource, emptyList(), line = line)
                        },
                    )
                }
            }

            if (dispatchId != null) {
                // ENTRY fork: continue into the body, or (may-)throw now.
                val bodyId = newId()
                fork(bodyId, dispatchId)
                startBlock(bodyId)
            }
            val finallyAction = finallyBlock?.let { block -> exitAction(outer) { lowerBlock(block) } }
            finallyAction?.let { exitActions.addLast(it) }
            val resourceAction = if (resources.isNotEmpty()) exitAction(scope) { closeResources() } else null
            resourceAction?.let { exitActions.addLast(it) }
            val frame = if (catches.isNotEmpty() && dispatchId != null) {
                TryFrame(dispatchId, catches.mapNotNull { it.parameter?.name }.distinct())
            } else {
                null
            }
            frame?.let { tryFrames.addLast(it) }
            lowerBlock(statement.tryBlock)
            frame?.let { tryFrames.removeLast() }
            resourceAction?.let { exitActions.removeLast() }
            finallyAction?.let { exitActions.removeLast() }
            // END fork, only when the body's last block is still open: the
            // normal completion, or a throw at the last call.
            if (!terminates()) {
                closeResources()
                if (dispatchId != null) fork(joinId, dispatchId) else goto(joinId)
            }
            if (dispatchId != null) {
                startBlock(dispatchId)
                // Where no throw is visible the exception object is unknown and
                // inherits what the body left live: tainted if the body was.
                if (frame != null && !frame.visibleThrow) {
                    for (name in frame.catchParams) {
                        val exc = t()
                        emit(
                            KirDynamicCall(
                                exc,
                                KirLowering.THROWN_EXCEPTION,
                                null,
                                frame.bodyRegs.filter { it != "v$name" }.sorted(),
                            ),
                        )
                        emit(KirStore("v$name", exc))
                    }
                }
                // Resources close before a handler runs.
                closeResources()
                if (catches.isEmpty()) {
                    if (excFinallyId != null) goto(excFinallyId) else rethrow(line)
                }
                var step = dispatchId
                for ((index, section) in catches.withIndex()) {
                    val handlerId = newId()
                    startBlock(step)
                    if (index == catches.lastIndex) {
                        // An exception no handler takes runs the finally block
                        // and leaves; without one the last handler is the catch-all.
                        fork(handlerId, excFinallyId ?: handlerId)
                    } else {
                        val nextStep = newId()
                        fork(handlerId, nextStep)
                        step = nextStep
                    }
                    startBlock(handlerId)
                    val outerCatch = scope
                    scope = Scope(outerCatch)
                    // The caught value is bound on the dispatch edge, in the
                    // register the handler reads.
                    section.parameter?.name?.let { scope.declare(it, "v$it") }
                    finallyAction?.let { exitActions.addLast(it) }
                    lowerBlock(section.catchBlock)
                    finallyAction?.let { exitActions.removeLast() }
                    scope = outerCatch
                    if (!terminates()) {
                        if (excFinallyId != null) fork(joinId, excFinallyId) else goto(joinId)
                    }
                }
            }
            // The finally block is written outside the try: the resources and
            // anything the body declared are not in scope there.
            scope = outer
            if (excFinallyId != null && finallyBlock != null) {
                startBlock(excFinallyId)
                lowerBlock(finallyBlock)
                if (!terminates()) rethrow(line)
            }
            startBlock(joinId)
            finallyBlock?.let { lowerBlock(it) }
        }

        /** Propagates the exception a dispatch chain did not take. */
        private fun rethrow(line: Int) {
            val exc = t()
            emit(KirDynamicCall(exc, KirLowering.THROWN_EXCEPTION, null, emptyList(), line = line))
            emitThrow(exc, emptyList(), line)
        }

        /**
         * A `throw` inside a guarded body reaches the innermost handler
         * chain through a may-edge that carries the freshly bound
         * parameters; outside one it leaves the function, after the finally
         * blocks it passes.
         */
        private fun emitThrow(value: String, argRegs: List<String>, line: Int) {
            if (tryFrames.isEmpty()) {
                runExits(0)
                emit(KirThrow(value))
                return
            }
            val innermost = tryFrames.last()
            val firstInside = exitActions.indexOfFirst { it.tryDepth >= tryFrames.size }
            if (firstInside >= 0) runExits(firstInside)
            // Bind the exception registers of every enclosing try to what this
            // throw threw. The binding is a dynamic call over the thrown
            // register AND its construction arguments: the exception CARRIES
            // its arguments, so a may-analysis must let argument taint reach
            // the handler's parameter, while a clean throw binds clean
            // registers.
            val exc = t()
            emit(KirDynamicCall(exc, KirLowering.THROWN_EXCEPTION, value, argRegs, line = line))
            innermost.visibleThrow = true
            for (frame in tryFrames) {
                for (name in frame.catchParams) emit(KirStore("v$name", exc))
            }
            val cond = t()
            emit(KirLoad(cond, KirConstant.Bool(true)))
            emit(KirBranch(cond, innermost.dispatchId, innermost.dispatchId))
        }

        // ---- expressions ---------------------------------------------------------------

        fun lowerExpr(expression: PsiExpression?): String = when (expression) {
            null -> {
                fail("expression:null")
                unknown(expression)
            }
            is PsiLiteralExpression -> literal(expression)
            // A method reference IS a reference expression in the PSI, so the
            // arm for it has to come first.
            is PsiMethodReferenceExpression -> methodReference(expression)
            is PsiReferenceExpression -> reference(expression)
            is PsiThisExpression -> thisInstance(expression)
            is PsiSuperExpression -> "vsuper"
            is PsiMethodCallExpression -> methodCall(expression)
            is PsiNewExpression -> newExpression(expression)
            is PsiAssignmentExpression -> assignment(expression)
            is PsiPolyadicExpression -> polyadic(expression)
            is PsiUnaryExpression -> unary(expression)
            is PsiConditionalExpression -> conditional(expression)
            is PsiInstanceOfExpression -> instanceOf(expression)
            is PsiTypeCastExpression -> cast(expression)
            is PsiArrayAccessExpression -> arrayAccess(expression)
            is PsiArrayInitializerExpression -> arrayInitializer(expression)
            is PsiLambdaExpression -> lambda(expression)
            is PsiSwitchExpression -> lowerSwitch(expression, wantValue = true)
            is PsiParenthesizedExpression -> lowerExpr(expression.expression)
            is PsiClassObjectAccessExpression -> {
                val register = t()
                emit(KirLoad(register, KirConstant.Str("class ${expression.operand.type.canonicalText}")))
                // `EnumSet.allOf(Kind.class)`: a method that is given the class of an enum creates its constants.
                val enum = (expression.operand.type as? com.intellij.psi.PsiClassType)?.resolve()
                if (enum?.isEnum == true && enum !is com.intellij.psi.PsiCompiledElement && expression.parent is com.intellij.psi.PsiExpressionList) {
                    classFqn(enum)?.let { implicitCalls.add(initialization("$it.<clinit>", lineOf(expression))) }
                }
                register
            }
            else -> {
                fail("expression:${expression::class.simpleName}")
                unknown(expression)
            }
        }

        private fun unknown(@Suppress("UNUSED_PARAMETER") expression: PsiExpression?): String {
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

        private fun resolveQuietly(expression: PsiReferenceExpression): PsiElement? = try {
            expression.resolve()
        } catch (_: Exception) {
            null
        }

        /** The `vstatic:<owner>` base of a static field, the owner spelled with slashes as the Kotlin lowering does. */
        private fun staticOwner(field: PsiField, use: PsiElement): String {
            val owner = field.containingClass?.let { classFqn(it) } ?: classChain
            initialize(field, use)
            val initialization = "$owner.<clinit>"
            val declaring = field.containingClass
            if (declaring?.containingFile is PsiJavaFile && declaring !is com.intellij.psi.PsiCompiledElement &&
                hasInitializers(declaring, static = true) && implicitCalls.none { it.fqn == initialization }
            ) {
                implicitCalls.add(initialization(initialization, lineOf(use)))
            }
            return "vstatic:${owner.replace('.', '/')}"
        }

        /** Records what the use of the static [member] initializes, when a Kotlin object, file or enum holds it. */
        private fun initialize(member: com.intellij.psi.PsiMember, use: PsiElement) {
            val name = KotlinOrigins.initialization(member) ?: return
            if (implicitCalls.none { it.fqn == name }) implicitCalls.add(initialization(name, lineOf(use)))
        }

        /** A function value, named like the one of a Kotlin reference: the function it stands for, or `Type.<init>`. */
        private fun methodReference(expression: PsiMethodReferenceExpression): String {
            val qualifier = expression.qualifierExpression
            // `new Task()::run` makes the object where the reference is written.
            if (qualifier != null && qualifierReferenceKind(qualifier) != QualifierKind.TYPE) lowerExpr(qualifier)
            val target = try {
                expression.resolve()
            } catch (_: Exception) {
                null
            }
            val name = when {
                target is PsiMethod && !target.isConstructor ->
                    KotlinOrigins.functionName(target) ?: target.containingClass?.let { classFqn(it) }?.let { "$it.${target.name}" }
                expression.isConstructor -> (target as? PsiClass ?: (target as? PsiMethod)?.containingClass)?.let { classFqn(it) }?.let { "$it.<init>" }
                else -> null
            }
            if (name == null) {
                // The constructor of an array runs no code of the project.
                if ((expression.qualifierType?.type ?: (qualifier as? PsiExpression)?.type) !is PsiArrayType) fail("method-reference")
                return unknown(expression)
            }
            (target as? PsiMethod)?.takeIf { !it.isConstructor && it.hasModifierProperty("static") }?.let { initialize(it, expression) }
            val register = t()
            makeInstance(expression)
            emit(KirLambda(register, name, emptyList()))
            return register
        }

        /** A constructor that does not name a superclass constructor runs the one without parameters. */
        fun callSuperclassConstructor(klass: PsiClass, line: Int) {
            val superclass = superclassToConstruct(klass) ?: return
            val name = classFqn(superclass) ?: return
            emit(KirCall(t(), KirCallee("$name.<init>", "()V", CallKind.VIRTUAL), "vthis", emptyList(), line = line))
        }

        private fun reference(expression: PsiReferenceExpression): String {
            val name = expression.referenceName ?: return unknown(expression)
            val qualifier = expression.qualifierExpression
            if (qualifier != null) {
                if (qualifierReferenceKind(qualifier) == QualifierKind.TYPE) {
                    // `System.in`, `Integer.MAX_VALUE`, `Color.RED`: a static
                    // field read through its declaring type, the same
                    // vstatic:<owner> register the unqualified static read
                    // below binds.
                    val resolved = resolveQuietly(expression)
                    if (resolved is PsiField && resolved.hasModifierProperty("static")) {
                        val base = staticOwner(resolved, expression)
                        val register = t()
                        emit(KirFieldGet(register, base, AccessPath.field(base, name)))
                        return register
                    }
                    // A static member this lowering does not attribute an
                    // owner for. Counted, so the gap is visible in the
                    // failures map.
                    fail("static-field-qualified")
                    return unknown(expression)
                }
                return fieldOf(lowerExpr(qualifier), name)
            }
            scope.lookup(name)?.let { return it }
            val resolved = resolveQuietly(expression)
            val field = fieldOnThis(name) ?: (resolved as? PsiField)
            if (field != null) return fieldRead(field, name, expression) ?: unknown(expression)
            // A record component named in a method of the record reads the
            // field the JVM stores it in.
            recordComponentOwner(name, resolved)?.let { record ->
                val base = instanceOf(record)
                if (base != null) return fieldOf(base, name)
                fail("outer-instance-field")
                return unknown(expression)
            }
            // A class or package name: the qualifier of a static call.
            return when (resolved) {
                is PsiClass, is PsiPackage -> name
                else -> {
                    fail("unresolved-reference")
                    unknown(expression)
                }
            }
        }

        /** Reads [field] named without a qualifier: a static one by owner, an own or inherited one on `this`. */
        private fun fieldRead(field: PsiField, name: String, use: PsiElement): String? {
            val register = t()
            if (field.hasModifierProperty("static")) {
                val base = staticOwner(field, use)
                emit(KirFieldGet(register, base, AccessPath.field(base, name)))
                return register
            }
            val base = instanceOf(field.containingClass) ?: run {
                fail("outer-instance-field")
                return null
            }
            emit(KirFieldGet(register, base, AccessPath.field(base, name)))
            return register
        }

        /**
         * The register holding the instance of [declaring] a name written in
         * this class refers to: `vthis` when the class is, or inherits from,
         * [declaring], and otherwise the enclosing instance reached through
         * the JVM's `this$0` field, one hop per lexically enclosing class.
         * Null when no enclosing class is [declaring] or a subclass of it.
         */
        private fun instanceOf(declaring: PsiClass?): String? {
            if (declaring == null) return null
            var klass: PsiClass? = ownerClass
            var base = "vthis"
            while (klass != null) {
                if (klass == declaring || klass.isInheritor(declaring, true)) return base
                val outer = lexicalOuterClass(klass) ?: return null
                base = fieldOf(base, "this\$0")
                klass = outer
            }
            return null
        }

        /** `this`, or `Outer.this` through the enclosing instances. */
        private fun thisInstance(expression: PsiThisExpression): String {
            val qualifier = expression.qualifier ?: return "vthis"
            val named = qualifier.resolve() as? PsiClass ?: run {
                fail("outer-instance-field")
                return unknown(expression)
            }
            return instanceOf(named) ?: run {
                fail("outer-instance-field")
                unknown(expression)
            }
        }

        /**
         * The record whose component [name] is, when a plain name in this
         * class reads one: resolution gives the component itself, or nothing
         * for a name used in a compact constructor body or an accessor, in
         * which case the lexically enclosing records are searched.
         */
        private fun recordComponentOwner(name: String, resolved: PsiElement?): PsiClass? {
            if (resolved is PsiRecordComponent) return resolved.containingClass
            if (resolved != null) return null
            var klass: PsiClass? = ownerClass
            while (klass != null) {
                if (klass.recordComponents.any { it.name == name }) return klass
                klass = lexicalOuterClass(klass)
            }
            return null
        }

        private fun fieldOnThis(name: String): PsiField? {
            var current: PsiClass? = ownerClass
            while (current != null) {
                current.fields.firstOrNull { it.name == name }?.let { return it }
                current = current.superClass
            }
            return null
        }

        private enum class QualifierKind { TYPE, VALUE }

        private fun qualifierReferenceKind(qualifier: PsiExpression): QualifierKind? {
            if (qualifier is PsiThisExpression || qualifier is PsiSuperExpression) return QualifierKind.VALUE
            if (qualifier !is PsiReferenceExpression) return null
            val name = qualifier.referenceName ?: return null
            if (qualifier.qualifierExpression == null && scope.lookup(name) != null) return QualifierKind.VALUE
            when (resolveQuietly(qualifier)) {
                is PsiClass, is PsiPackage -> return QualifierKind.TYPE
                is PsiVariable -> return QualifierKind.VALUE
                else -> {}
            }
            // Unresolved: a plain name the source spells with a capital or
            // the file imports is a class.
            if (qualifier.qualifierExpression != null) return null
            val matchesImport = imports.any { it.path == name || it.path.endsWith(".$name") }
            if (matchesImport || name.firstOrNull()?.isUpperCase() == true) return QualifierKind.TYPE
            return null
        }

        private fun fieldOf(base: String, name: String): String {
            val register = t()
            emit(KirFieldGet(register, base, AccessPath.field(base, name)))
            return register
        }

        private fun methodCall(expression: PsiMethodCallExpression): String {
            val line = lineOf(expression)
            val resolved = KotlinOrigins.called(expression)
            val methodExpression = expression.methodExpression
            val referenceName = methodExpression.referenceName
            if (resolved != null) hand { ctx.handed.ofCall(resolved, methodExpression.qualifierExpression, ownerClass, expression.argumentList.expressions.toList(), line) }
            // `this(...)` and `super(...)`: the constructor the call names,
            // as a constructor call on that class, the Kotlin shape.
            if ((referenceName == "this" || referenceName == "super") && resolved?.isConstructor == true) {
                val args = expression.argumentList.expressions.map { lowerExpr(it) }
                val owner = resolved.containingClass
                val result = t()
                // The constructor runs on the object under construction: a
                // call on `this` that names the constructor, not a second
                // allocation.
                emit(
                    KirCall(
                        result,
                        KirCallee("${owner?.let { classFqn(it) } ?: referenceName}.<init>", methodDescriptor(resolved), CallKind.VIRTUAL),
                        "vthis",
                        args,
                        line = line,
                    ),
                )
                return result
            }
            val qualifier = methodExpression.qualifierExpression
            val qualifierIsType = qualifier != null && qualifierReferenceKind(qualifier) == QualifierKind.TYPE
            val receiverRegister = if (qualifier == null || qualifierIsType) {
                null
            } else {
                lowerExpr(qualifier)
            }
            val args = expression.argumentList.expressions.map { lowerExpr(it) }
            // The result register is always allocated: the text form of the KIR
            // reads a resolved call back only with one, and a void call's is
            // simply never read.
            val result = t()
            // `x.toString()` names the method of `Object` when the class of `x` has none in the source.
            if (referenceName in ObjectMembers.NAMES && resolved?.containingClass?.qualifiedName in setOf("java.lang.Object", "java.lang.Record")) {
                objectCall(qualifier?.type, referenceName!!, line)?.let { implicitCalls.add(it) }
            }
            if (resolved != null) {
                val name = KotlinOrigins.functionName(resolved) ?: resolved.containingClass?.let { classFqn(it) }?.let { "$it.${resolved.name}" }
                if (name != null) {
                    // A static method written through an instance is still not
                    // a receiver call: argument indexes follow the pack's
                    // convention, where index 0 is the first argument.
                    val isStatic = resolved.hasModifierProperty("static")
                    if (isStatic) initialize(resolved, expression)
                    // Kotlin calls an extension on its receiver, which Java passes as the first argument.
                    val extended = args.firstOrNull()?.takeIf { isStatic && KotlinOrigins.isTopLevelExtension(resolved) }
                    val kind = if (isStatic && extended == null) CallKind.STATIC else CallKind.VIRTUAL
                    emit(
                        KirCall(
                            result,
                            KirCallee(name, methodDescriptor(resolved), kind),
                            extended ?: receiverRegister.takeUnless { isStatic },
                            if (extended != null) args.drop(1) else args,
                            line = line,
                        ),
                    )
                    return result
                }
            }
            // Unresolved: the name is kept, no callee is invented, and the
            // file's imports name the candidates the way a classpathless
            // Kotlin call names its own.
            val name = referenceName ?: "call"
            val candidates = mutableListOf<String>()
            // `KDF.getInstance(..)` on a class the classpath lacks: the class
            // import names the callee, as it does for a Kotlin call.
            val typeName = (qualifier as? PsiReferenceExpression)?.takeIf { qualifierIsType }?.referenceName
            for (import in imports) {
                if (import.onDemand) {
                    candidates.add("${import.path}.$name")
                    if (typeName != null) candidates.add("${import.path}.$typeName.$name")
                } else if (import.path.endsWith(".$name") || import.path == name) {
                    candidates.add(import.path)
                } else if (typeName != null && import.path.endsWith(".$typeName")) {
                    candidates.add("${import.path}.$name")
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
            return result
        }

        private fun newExpression(expression: PsiNewExpression): String {
            val line = lineOf(expression)
            // `outer().new Inner()` runs `outer()` first.
            expression.qualifier?.let { lowerExpr(it) }
            val arrayInitializer = expression.arrayInitializer
            val dimensions = expression.arrayDimensions
            if (dimensions.isNotEmpty() || arrayInitializer != null) {
                // An array allocation: the dimensions are the extents the
                // memory-safety rules read, the initializer's elements are
                // the contents.
                val args = dimensions.map { lowerExpr(it) } + arrayInitializer?.initializers.orEmpty().map { lowerExpr(it) }
                val register = t()
                emit(KirNew(register, expression.type?.canonicalText ?: "unknown", args, line = line))
                return register
            }
            val args = expression.argumentList?.expressions?.map { lowerExpr(it) }.orEmpty()
            hand { expression.resolveConstructor()?.let { ctx.handed.ofCall(it, null, null, expression.argumentList?.expressions?.toList().orEmpty(), line) }.orEmpty() }
            val anonymous = expression.anonymousClass
            if (anonymous != null) {
                // The allocation names the anonymous class itself, the class
                // its members are lowered under, as an object literal does in
                // Kotlin.
                val register = t()
                emit(KirNew(register, classFqn(anonymous) ?: "<anonymous>", args, line = line))
                lowerLocalClass(anonymous)
                return register
            }
            val constructed = try {
                expression.classReference?.resolve() as? PsiClass
            } catch (_: Exception) {
                null
            }
            if (constructed != null) {
                val constructor = try {
                    expression.resolveConstructor()
                } catch (_: Exception) {
                    null
                }
                val descriptor = if (constructor != null && KotlinOrigins.isShortened(constructor)) null else constructor?.let { methodDescriptor(it) }
                    ?: "()V".takeIf { constructed.constructors.isEmpty() && args.isEmpty() }
                val register = t()
                emit(
                    KirCall(
                        register,
                        KirCallee(classFqn(constructed) ?: constructed.name ?: "unknown", descriptor, CallKind.CONSTRUCTOR),
                        null,
                        args,
                        line = line,
                    ),
                )
                return register
            }
            // An unresolved class: the name is kept and the file's imports
            // name the candidates, the way an unresolved Kotlin constructor
            // call does.
            val name = expression.classReference?.referenceName ?: expression.type?.canonicalText ?: "unknown"
            val candidates = mutableListOf<String>()
            for (import in imports) {
                if (import.onDemand) {
                    candidates.add("${import.path}.$name")
                } else if (import.path.endsWith(".$name") || import.path == name) {
                    candidates.add(import.path)
                }
            }
            val register = t()
            emit(KirDynamicCall(register, name, null, args, line = line, importedCallees = candidates.distinct()))
            return register
        }

        private fun arrayInitializer(expression: PsiArrayInitializerExpression): String {
            val elements = expression.initializers.map { lowerExpr(it) }
            val register = t()
            emit(KirNew(register, expression.type?.canonicalText ?: "unknown", elements, line = lineOf(expression)))
            return register
        }

        // ---- assignment ----------------------------------------------------------------

        /** A place an assignment writes, resolved once so its sub-expressions run once. */
        private class Place(val read: () -> String, val write: (String) -> Unit)

        private fun fieldPlace(base: String, name: String): Place = Place(
            read = { fieldOf(base, name) },
            write = { value -> emit(KirFieldSet(base, AccessPath.field(base, name), value)) },
        )

        private fun placeOf(target: PsiExpression?): Place? {
            when (val place = skipParentheses(target)) {
                is PsiReferenceExpression -> {
                    val name = place.referenceName ?: return null
                    val qualifier = place.qualifierExpression
                    if (qualifier == null) {
                        scope.lookup(name)?.let { bound ->
                            return Place(read = { bound }, write = { value -> emit(KirStore(bound, value)) })
                        }
                        val resolvedPlace = resolveQuietly(place)
                        recordComponentOwner(name, resolvedPlace)?.let { record ->
                            return instanceOf(record)?.let { fieldPlace(it, name) }
                        }
                        val field = fieldOnThis(name) ?: (resolvedPlace as? PsiField) ?: return null
                        if (field.hasModifierProperty("static")) return fieldPlace(staticOwner(field, place), name)
                        val base = instanceOf(field.containingClass) ?: run {
                            fail("outer-instance-field")
                            return null
                        }
                        return fieldPlace(base, name)
                    }
                    if (qualifierReferenceKind(qualifier) == QualifierKind.TYPE) {
                        val field = resolveQuietly(place) as? PsiField ?: return null
                        return if (field.hasModifierProperty("static")) fieldPlace(staticOwner(field, place), name) else null
                    }
                    return fieldPlace(lowerExpr(qualifier), name)
                }
                is PsiArrayAccessExpression -> {
                    val base = lowerExpr(place.arrayExpression)
                    val index = lowerExpr(place.indexExpression)
                    return Place(
                        read = {
                            val register = t()
                            emit(KirIndexGet(register, base, index))
                            register
                        },
                        write = { value -> emit(KirIndexSet(base, index, value)) },
                    )
                }
                else -> return null
            }
        }

        private fun skipParentheses(expression: PsiExpression?): PsiExpression? {
            var current = expression
            while (current is PsiParenthesizedExpression) current = current.expression
            return current
        }

        private fun assignment(expression: PsiAssignmentExpression): String {
            val token = expression.operationTokenType
            // The target's own sub-expressions run before the value.
            val place = placeOf(expression.lExpression)
            if (token == JavaTokenType.EQ) {
                val value = lowerExpr(expression.rExpression)
                if (place == null) {
                    // An unresolvable left side: the value stays what the
                    // expression produced, and the store is lost (counted,
                    // never silent).
                    fail("assignment-unresolved")
                    return value
                }
                place.write(value)
                return value
            }
            val operator = compoundBase(token)?.let { operatorName(it) }
            // The target is read before the right side runs: `x += f()`
            // adds f()'s value to what x held when the statement began.
            val before = if (operator != null) place?.read() else null
            val value = lowerExpr(expression.rExpression)
            if (operator == null) {
                fail("operator:$token")
                return value
            }
            if (place == null || before == null) {
                fail("assignment-unresolved")
                return value
            }
            if (token == JavaTokenType.PLUSEQ) expression.rExpression?.let { textOf(it, expression) }
            val combined = binaryOf(operator, before, value, expression)
            place.write(combined)
            return combined
        }

        /** A compound assignment token to the binary operator it applies. */
        private fun compoundBase(token: IElementType): IElementType? = when (token) {
            JavaTokenType.PLUSEQ -> JavaTokenType.PLUS
            JavaTokenType.MINUSEQ -> JavaTokenType.MINUS
            JavaTokenType.ASTERISKEQ -> JavaTokenType.ASTERISK
            JavaTokenType.DIVEQ -> JavaTokenType.DIV
            JavaTokenType.PERCEQ -> JavaTokenType.PERC
            JavaTokenType.ANDEQ -> JavaTokenType.AND
            JavaTokenType.OREQ -> JavaTokenType.OR
            JavaTokenType.XOREQ -> JavaTokenType.XOR
            JavaTokenType.LTLTEQ -> JavaTokenType.LTLT
            JavaTokenType.GTGTEQ -> JavaTokenType.GTGT
            JavaTokenType.GTGTGTEQ -> JavaTokenType.GTGTGT
            else -> null
        }

        /** The end of a compact constructor stores its parameters. */
        fun storeComponents(record: PsiClass) {
            for (component in record.recordComponents) emit(KirFieldSet("vthis", AccessPath.field("vthis", component.name), "v${component.name}"))
        }

        /** The callee a call of the instance method [method] names. */
        private fun calleeOf(method: PsiMethod): KirCallee? =
            (KotlinOrigins.functionName(method) ?: method.containingClass?.let { classFqn(it) }?.let { "$it.${method.name}" })
                ?.let { KirCallee(it, methodDescriptor(method), CallKind.VIRTUAL) }

        /** `"text" + value` runs the `toString` of the value when its class has one of its own. */
        private fun textOf(value: PsiExpression, expression: PsiExpression) {
            if (expression.type?.equalsToText("java.lang.String") == true) objectCall(value.type, "toString", lineOf(value))?.let { implicitCalls.add(it) }
        }

        // ---- operators -----------------------------------------------------------------

        private fun polyadic(expression: PsiPolyadicExpression): String {
            val token = expression.operationTokenType
            val operands = expression.operands
            if (token == JavaTokenType.ANDAND || token == JavaTokenType.OROR) {
                var result = lowerExpr(operands.first())
                for (operand in operands.drop(1)) result = shortCircuit(result, operand, token == JavaTokenType.ANDAND)
                return result
            }
            if (token == JavaTokenType.PLUS) for (operand in operands) textOf(operand, expression)
            var last = lowerExpr(operands.first())
            for (operand in operands.drop(1)) {
                last = binaryOf(operatorName(token), last, lowerExpr(operand), expression)
            }
            return last
        }

        /**
         * `left && right` and `left || right`: the right operand runs only
         * when the left does not decide, and the value joins the left (when
         * it decided) with the right (when it ran).
         */
        private fun shortCircuit(left: String, right: PsiExpression, isAnd: Boolean): String {
            val rhsId = newId()
            val skipId = newId()
            val joinId = newId()
            if (isAnd) emit(KirBranch(left, rhsId, skipId)) else emit(KirBranch(left, skipId, rhsId))
            startBlock(rhsId)
            val rhs = lowerExpr(right)
            val rhsPredecessor = currentId
            goto(joinId)
            startBlock(skipId)
            goto(joinId)
            startBlock(joinId)
            val phi = t()
            emit(KirPhi(phi, mapOf(rhsPredecessor to rhs, skipId to left)))
            return phi
        }

        /** Operators to named calls, the same vocabulary the Kotlin lowering emits. */
        private fun binaryOf(name: String?, left: String, right: String?, expression: PsiElement): String {
            if (name == null) fail("operator")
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

        private fun operatorName(token: IElementType): String? = when (token) {
            JavaTokenType.PLUS -> "plus"
            JavaTokenType.MINUS -> "minus"
            JavaTokenType.ASTERISK -> "times"
            JavaTokenType.DIV -> "div"
            JavaTokenType.PERC -> "rem"
            JavaTokenType.EQEQ -> "equals"
            JavaTokenType.NE -> "notEquals"
            JavaTokenType.LT -> "less"
            JavaTokenType.GT -> "greater"
            JavaTokenType.LE -> "lessOrEquals"
            JavaTokenType.GE -> "greaterOrEquals"
            JavaTokenType.ANDAND -> "and"
            JavaTokenType.OROR -> "or"
            JavaTokenType.AND -> "and"
            JavaTokenType.OR -> "or"
            JavaTokenType.XOR -> "xor"
            JavaTokenType.LTLT -> "shl"
            JavaTokenType.GTGT -> "shr"
            JavaTokenType.GTGTGT -> "ushr"
            else -> null
        }

        private fun unary(expression: PsiUnaryExpression): String {
            val line = lineOf(expression)
            val token = expression.operationTokenType
            if (token == JavaTokenType.PLUSPLUS || token == JavaTokenType.MINUSMINUS) {
                val place = placeOf(expression.operand)
                if (place == null) {
                    fail("assignment-unresolved")
                    return lowerExpr(expression.operand)
                }
                val old = place.read()
                val name = if (token == JavaTokenType.PLUSPLUS) "inc" else "dec"
                val updated = t()
                emit(KirCall(updated, KirCallee("kotlin.$name", null, CallKind.OPERATOR), old, emptyList(), line = line))
                place.write(updated)
                // A postfix expression's value is the old one.
                return if (expression is PsiPostfixExpression) old else updated
            }
            // A negated numeric literal is one constant, as `-1` is in the
            // source: it must not read as the binary `minus` the arithmetic
            // rules look for.
            if (token == JavaTokenType.MINUS) {
                val literal = skipParentheses(expression.operand) as? PsiLiteralExpression
                val folded: KirConstant? = when (val value = literal?.value) {
                    is Int -> KirConstant.IntConst(-value.toLong())
                    is Long -> KirConstant.IntConst(-value)
                    is Float -> KirConstant.FloatConst(-value.toDouble())
                    is Double -> KirConstant.FloatConst(-value)
                    else -> null
                }
                if (folded != null) {
                    val register = t()
                    emit(KirLoad(register, folded))
                    return register
                }
            }
            val operand = lowerExpr(expression.operand)
            val name = when (token) {
                JavaTokenType.EXCL -> "not"
                JavaTokenType.MINUS -> "unaryMinus"
                JavaTokenType.TILDE -> "inv"
                JavaTokenType.PLUS -> "unaryPlus"
                else -> {
                    fail("unary:$token")
                    return operand
                }
            }
            val register = t()
            emit(KirCall(register, KirCallee("kotlin.$name", null, CallKind.OPERATOR), operand, emptyList(), line = line))
            return register
        }

        private fun conditional(expression: PsiConditionalExpression): String {
            val condition = lowerExpr(expression.condition)
            val thenId = newId()
            val elseId = newId()
            val joinId = newId()
            emit(KirBranch(condition, thenId, elseId))
            val inputs = LinkedHashMap<String, String>()
            startBlock(thenId)
            val thenValue = expression.thenExpression?.let { lowerExpr(it) } ?: unknown(expression)
            // The phi names the block that actually reaches the join: an arm
            // that itself branched (a nested conditional, `&&`) ends in a
            // block other than the one it started in.
            if (!terminates()) inputs[currentId] = thenValue
            goto(joinId)
            startBlock(elseId)
            val elseValue = expression.elseExpression?.let { lowerExpr(it) } ?: unknown(expression)
            if (!terminates()) inputs[currentId] = elseValue
            goto(joinId)
            startBlock(joinId)
            val phi = t()
            emit(KirPhi(phi, inputs))
            return phi
        }

        private fun instanceOf(expression: PsiInstanceOfExpression): String {
            val value = lowerExpr(expression.operand)
            val register = t()
            val pattern = expression.pattern
            val type = expression.checkType?.type?.canonicalText
                ?: (pattern as? PsiTypeTestPattern)?.checkType?.type?.canonicalText
                ?: (pattern as? PsiDeconstructionPattern)?.typeElement?.type?.canonicalText
                ?: "unknown"
            emit(KirTypeCheck(register, value, type))
            bindPattern(pattern, value)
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
         * them (from the body's own def and use sets) and renamed to the
         * body's capture parameters. The body's temporaries start above the
         * enclosing body's counter, which the lambda leaves alone.
         */
        private fun lambda(expression: PsiLambdaExpression): String {
            val ordinal = ctx.lambdas.ordinal
            ctx.lambdas.ordinal += 1
            val canonical = "$enclosingCanonical\$lambda$ordinal"
            val inner = BodyLower(ctx, canonical, classChain, ownerClass, scope, visibleFromOuter + definedRegisters, temp)
            val valueParams = expression.parameterList.parameters.mapIndexed { index, param ->
                KirParam("%p$index", param.name, param.type.canonicalText, receiver = false)
            }
            inner.bindParameters(valueParams)
            when (val bodyPsi = expression.body) {
                is PsiCodeBlock -> {
                    inner.lowerStatements(bodyPsi)
                    inner.returnIfOpen()
                }
                is PsiExpression -> {
                    inner.returnExpression(bodyPsi)
                    inner.handResult(bodyPsi, expression)
                }
                else -> inner.returnIfOpen()
            }
            val body = inner.finish()
            val instructions = body.blocks.flatMap { it.instructions }
            val bodyDefs = instructions.flatMap { it.defs }.toHashSet() + valueParams.map { it.register }
            val captureRegs = instructions
                .flatMap { it.uses }
                .filter { it !in bodyDefs }
                .filter { it in definedRegisters || it in visibleFromOuter }
                .distinct()
            val rename = captureRegs.withIndex().associate { (index, reg) -> reg to "%c$index" }
            val rewritten = body.blocks.map { block ->
                block.copy(instructions = block.instructions.map { ins -> ins.mapRegisters({ rename[it] ?: it }, defsToo = false) })
            }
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
                    body = KirBody(rewritten),
                    implicitCalls = inner.implicitCalls.toList(),
                    handedValues = inner.handedValues.toList(),
                ),
            )
            functions.addAll(inner.functions)
            val register = t()
            makeInstance(expression)
            emit(KirLambda(register, canonical, captureRegs))
            return register
        }

        /** Records objects that go to a library. Code that does not resolve gives none. */
        private fun hand(values: () -> List<KirHandedValue>) {
            try {
                for (value in values()) handed.putIfAbsent(value.copy(line = 0), value)
            } catch (_: Exception) {
                return
            }
        }

        /** Records the result of the method or lambda around [place] when a library can call it. */
        private fun handResult(value: PsiExpression, place: PsiElement) = hand {
            when (val function = generateSequence(place) { it.parent }.firstOrNull { it is PsiMethod || it is PsiLambdaExpression || it is PsiClass }) {
                is PsiMethod -> listOfNotNull(ctx.handed.ofResult(function, value))
                is PsiLambdaExpression -> {
                    val type = (function.functionalInterfaceType as? com.intellij.psi.PsiClassType)?.resolve()
                    if (type is com.intellij.psi.PsiCompiledElement) listOfNotNull(ctx.handed.ofValue(value, null)) else emptyList()
                }
                else -> emptyList()
            }
        }

        /** Records that [value], a lambda or method reference, is an instance of an interface of the project. */
        private fun makeInstance(value: com.intellij.psi.PsiFunctionalExpression) {
            val type = value.functionalInterfaceType
            val types = (type as? com.intellij.psi.PsiIntersectionType)?.conjuncts?.asList() ?: listOfNotNull(type)
            for (klass in types.mapNotNull { (it as? com.intellij.psi.PsiClassType)?.resolve() }) {
                if (klass is com.intellij.psi.PsiCompiledElement) continue
                val name = classFqn(klass) ?: continue
                implicitCalls.add(KirImplicitCall(name, null, CallKind.CONSTRUCTOR, lineOf(value), receiverType = name))
            }
        }
    }
}
