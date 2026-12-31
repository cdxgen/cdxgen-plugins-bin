package io.cdxgen.kosi.front

import org.jetbrains.kotlin.idea.references.mainReference
import io.cdxgen.kosi.graph.Classification
import io.cdxgen.kosi.kir.AccessPath
import java.util.TreeSet
import io.cdxgen.kosi.kir.Accessors
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirBody
import io.cdxgen.kosi.kir.KirCallee
import io.cdxgen.kosi.kir.KirBranch
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirCast
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirElvis
import io.cdxgen.kosi.kir.KirFieldGet
import io.cdxgen.kosi.kir.KirFieldSet
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirIndexGet
import io.cdxgen.kosi.kir.KirIndexSet
import io.cdxgen.kosi.kir.KirLambda
import io.cdxgen.kosi.kir.defs
import io.cdxgen.kosi.kir.mapRegisters
import io.cdxgen.kosi.kir.uses
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirNew
import io.cdxgen.kosi.kir.KirPhi
import io.cdxgen.kosi.kir.KirReturn
import io.cdxgen.kosi.kir.KirStringConcat
import io.cdxgen.kosi.kir.KirStore
import io.cdxgen.kosi.kir.KirSuspendPoint
import io.cdxgen.kosi.kir.KirThrow
import io.cdxgen.kosi.kir.KirTypeCheck
import com.intellij.psi.PsiElement
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirModule
import io.cdxgen.kosi.kir.KirParam
import org.jetbrains.kotlin.analysis.api.analyze
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaFunctionSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.symbol
import org.jetbrains.kotlin.analysis.api.javaInterop.mapToJvmTypeDescriptor
import org.jetbrains.kotlin.KtNodeTypes
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtBreakExpression
import org.jetbrains.kotlin.psi.KtCallElement
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtContinueExpression
import org.jetbrains.kotlin.psi.KtDoWhileExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtForExpression
import org.jetbrains.kotlin.psi.KtIfExpression
import org.jetbrains.kotlin.psi.KtIsExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectLiteralExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtSafeQualifiedExpression
import org.jetbrains.kotlin.psi.KtSecondaryConstructor
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.KtThisExpression
import org.jetbrains.kotlin.psi.psiUtil.containingClassOrObject
import org.jetbrains.kotlin.psi.KtTypeReference
import org.jetbrains.kotlin.psi.KtThrowExpression
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.KtTryExpression
import org.jetbrains.kotlin.psi.KtWhenExpression
import org.jetbrains.kotlin.psi.KtWhileExpression
import org.jetbrains.org.objectweb.asm.Type

/**
 * PSI + one resolution pass -> [KirModule] (02-ARCHITECTURE.md §4). Lives in
 * kosi-front because lowering needs compiler types; nothing it EMITS does —
 * kosi-kir's types are compiler-free, which is the boundary the gate
 * checks.
 *
 * Every desugaring in §4 happens here, at lowering time:
 *   string templates -> StringConcat; `?.` -> branch + phi (the SafeCall
 *   opcode is reserved for safe access the lowering cannot branch through);
 *   `?:` -> phi (Elvis opcode likewise); `!!` -> checked cast plus a throw
 *   branch; delegated properties -> getValue/setValue calls; data class ->
 *   synthesized copy/componentN; destructuring -> componentN calls; `for` ->
 *   iterator/hasNext/next; operators -> named calls; scope functions ->
 *   inlined lambda body with the receiver bound plus a retained call edge;
 *   `use` -> try/finally; suspend call -> Call + SuspendPoint.
 *
 * A construct the lowering cannot perform is COUNTED by construct
 * (loweringFailures) and diagnosed (`lowering-failed`) — unsupported syntax
 * is countable, never invisible and never a crash.
 */
@OptIn(
    org.jetbrains.kotlin.analysis.api.KaExperimentalApi::class,
    org.jetbrains.kotlin.analysis.api.KaIdeApi::class,
)
object KirLowering {

    /**
     * The reserved dynamic-call name for a thrown exception's
     * binding to a catch parameter. A dynamic call routes through the
     * transfer's unknown-value default (receiver and argument taint reach
     * the result, origin `default`) and the call graph's existing
     * unresolved-call bucket — no pseudo function enters the graph. Angle
     * brackets cannot collide with a real callable name.
     */
    internal const val THROWN_EXCEPTION = "<thrown>"

    data class Result(
        val functions: List<KirFunction>,
        /** construct name -> count of functions the lowering could not perform. */
        val failures: Map<String, Int>,
        /** how many functions the lowering attempted — the denominator for the failure rate. */
        val functionCount: Int,
        /**
         * Symbol operations that threw while collecting the dispatch facts
         * (visibility, modality, overrides, supertypes). NOT a lowering
         * failure — the function still lowers — but the graph must know the
         * facts are missing, because missing facts narrow dispatch toward
         * MORE candidates, and a silent shortfall would quietly narrow it
         * toward fewer. Surfaced through `symbol-resolution-failed`.
         */
        val symbolFactFailures: Int = 0,
        /**
         * The JVM classes that hold the library functions and properties the
         * code uses which are declared outside any class, by canonical name.
         * Several libraries may add functions to one package, so the name
         * alone does not say which of them a function is from.
         */
        val topLevelOwners: Map<String, Set<String>> = emptyMap(),
        /** The library functions among them that extend a type, by canonical name and JVM descriptor. */
        val extensions: Set<Pair<String, String?>> = emptySet(),
        /** The names of the operator functions that calls without a known function may mean. */
        val unresolvedOperators: Set<String> = emptySet(),
        /**
         * Files whose lowering was skipped whole — past the walk budget
         * (`psi-depth`), or after a `StackOverflowError` (`stack-overflow`)
         * — with the run completing for every other file. Surfaced as
         * `psi-depth-cap` / `stack-overflow-skipped` diagnostics by the
         * pipeline; never a silent gap.
         */
        val skippedFiles: List<SkippedFile> = emptyList(),
        /**
         * How many callables (methods and constructors that carry a body)
         * lowered with no failure counted. The Java lowering fills it, so a
         * coverage check can ask how many Java callables the rules can read
         * in full, which [functionCount] (every body attempted, initializers
         * included, some with gaps) cannot say. Defaults to [functionCount]
         * for a lowering that does not count it separately.
         */
        val callablesLoweredClean: Int = functionCount,
        /** How the calls that choose an algorithm wrote that argument. */
        val algorithmArguments: Map<io.cdxgen.kosi.crypto.AlgorithmCallSite, io.cdxgen.kosi.crypto.AlgorithmArgument> = emptyMap(),
    )

    /** A file the lowering did not walk, and the reason it was not. */
    data class SkippedFile(val file: String, val reason: String, val depth: Int? = null)

    /** The functions of a property's delegate that the property runs. */
    data class DelegateCalls(val provide: KirCallee?, val get: KirCallee?, val set: KirCallee?)

    /** What the analyze-scoped resolver hands the lowering per call site. */
    data class CallInfo(
        val symbol: KaCallableSymbol,
        val descriptor: String?,
        val isSuspend: Boolean,
        val isOperator: Boolean,
        /**
         * True when this site is a Kotlin SYNTHETIC JAVA PROPERTY read —
         * `editText.text`, `intent.data`, `uri.host` — and [symbol] is the
         * Java getter it compiles to (`getText`, `getData`, `getHost`).
         * Kotlin lets you read a Java getter as a property, and the lowering
         * used to take that syntax at face value: a plain name selector
         * became a `fieldget` whose path is the LOCAL VARIABLE's name
         * (`ve.text`), carrying neither the declaring type nor the fact that
         * a method runs. Model packs match callee symbols, so every such API
         * was invisible to them — and it is the dominant source idiom in
         * Android code, where `EditText.text` is how user input enters an
         * app. Lowering it as the call it actually is on the JVM puts
         * `android.widget.TextView.getText` in front of the matcher. Only
         * synthetic JAVA properties take this route. A Kotlin property read
         * stays a field access, because the field-sensitivity work in keys
         * on those paths.
         */
        val syntheticJavaProperty: Boolean = false,
        /**
         * True for a JAVA STATIC method. `Class.forName(name)` is written
         * with a qualifier, and the lowering used to take that qualifier as
         * a RECEIVER — emitting `kind=virtual recv=<the class>` and shifting
         * every argument index by one, because index 0 means the receiver
         * when there is one. Model packs index arguments that way, so every
         * static-method model silently matched nothing: `Class.forName`,
         * `URI.create`, `Files.*`, `Base64.getDecoder`, the factory methods
         * most SDKs are built from. Constructors were unaffected, which is
         * why the shipped pack — whose every index-0 entry is a constructor
         * — never showed it.
         */
        val isStatic: Boolean = false,
        /** The class a constructor call creates; a type alias is followed to the class it names. */
        val constructedClass: String? = null,
        /** Resolved type arguments in declaration order (`get<Article>()`). */
        val typeArguments: List<String> = emptyList(),
        /**
         * True when the resolved symbol is a classifier's SYNTHESIZED SAM
         * constructor — `Runnable { .. }`, `Bridge { .. }` — as opposed to an
         * ordinary function that merely happens to be named after the type it
         * returns.
         *
         * Nothing downstream can re-derive this. A SAM conversion and
         * `fun Handler(block: (String) -> Unit): Handler` compile to the same
         * KIR shape — STATIC, one `kotlin.jvm.functions.FunctionN` parameter,
         * returning the callee's own name — and P33's first cut recognised the
         * conversion from that shape in `AliasAnalysis`, so a factory that
         * IGNORES its function argument had the argument's body applied at
         * every later call on the result. That is a false flow, and only
         * resolution can tell the two apart.
         */
        val isSamConstructor: Boolean = false,
        /**
         * The lambda whose RECEIVER this call is made on implicitly —
         * `append(raw)` inside `sb.apply { }`, `buildString { }` or
         * `with(sb) { }`. The syntax has no receiver to lower, and the
         * lowering used to emit the call with none, so a model keyed on the
         * receiver (StringBuilder.append writing its builder) had nothing to
         * write. Only resolution knows which enclosing receiver a bare call
         * binds: a class member called from inside `apply { }` still goes to
         * the class's `this`, and keeps the old shape.
         */
        val implicitLambdaReceiver: org.jetbrains.kotlin.psi.KtFunctionLiteral? = null,
        /**
         * True when this call is an implicit `invoke` of a function value that
         * resolved against an EXTENSION receiver — `b.block()` inside
         * `fun build(block: Builder.() -> Unit)`, where `block` is the
         * function and `b` is its receiver.
         *
         * False for `h.f(raw)`, where the qualifier is the object whose MEMBER
         * holds the function. The two are the same syntax, and the pure-PSI
         * name walk that used to separate them picked the wrong one whenever a
         * function-typed local shadowed a member's name — publishing a flow
         * through a lambda the program never invokes.
         */
        val invokeOnExtensionReceiver: Boolean = false,
        /**
         * Which PARAMETER each written argument fills, and how many
         * parameters the callee has. Kotlin lets a call name its arguments
         * and reorder them freely (`target(second = b, third = raw, first =
         * a)`), and the lowering used to emit them in SOURCE order — so the
         * taint in `third` landed on the callee's `second`, every model
         * pack's argument index pointed at the wrong value, and both a
         * missed flow and a fabricated one are possible from the same call.
         * Only the resolver knows the mapping; the syntax carries a name,
         * not a position, and a defaulted parameter has no argument at all.
         *
         * Empty when the resolver could not answer, which the lowering reads
         * as "source order is the parameter order" — the pre-existing
         * behaviour, correct for every call written positionally.
         */
        val argumentParameterIndex: Map<org.jetbrains.kotlin.psi.KtExpression, Int> = emptyMap(),
        val valueParameterCount: Int = 0,
    )

    /**
     * The dispatch facts one declaration carries into the graph: declared
     * visibility, modality/keyword modifiers, resolved canonical names of the
     * symbols it overrides, RESOLVED annotation FQNs (framework roots are
     * type-resolved, never name-matched), the JVM descriptor for overload
     * identity, and the enclosing class's supertypes, kind flags and
     * annotations. `factsAvailable = false` when the symbol could not be
     * read; consumers then treat the function as open and non-exported
     * rather than guessing.
     */
    data class Facts(
        val visibility: String,
        val modifiers: Set<String>,
        val overrides: List<String>,
        val annotations: List<String>,
        val supertypes: List<String>,
        val ownerFlags: Set<String>,
        val ownerAnnotations: List<String>,
        val ownerVisibility: String?,
        val jvmDescriptor: String?,
        val factsAvailable: Boolean,
        /**
         * Resolved annotation FQNs per VALUE parameter, in declaration
         * order. This is where framework semantics enter the KIR:
         * `@RequestParam` / `@PathVariable` / `@RequestBody` / `@QueryParam`
         * distinguish the parameters of an endpoint handler that carry
         * attacker input from the ones a container injects.
         */
        val paramAnnotations: List<List<String>> = emptyList(),
        /**
         * Resolved class-type FQNs per VALUE parameter, in declaration
         * order, aligned with [paramAnnotations]; null where the parameter's
         * type is not a resolvable class. The DI binding reader maps
         * `@Binds` parameters to implementations with these.
         */
        val paramTypes: List<String?> = emptyList(),
        /**
         * The function's own RESOLVED class-type FQN; null for Unit,
         * primitives, type parameters and anything unresolved. Unit is
         * excluded on purpose: every `fun foo()` would carry it, it is
         * already in the JVM descriptor, and the consumers of this fact
         * (binding returns, outbound interface returns) are interested in
         * exactly the non-Unit cases.
         */
        val returnTypeFq: String? = null,
    )

    private val NO_FACTS = Facts(
        visibility = "unknown",
        modifiers = emptySet(),
        overrides = emptyList(),
        annotations = emptyList(),
        supertypes = emptyList(),
        ownerFlags = emptySet(),
        ownerAnnotations = emptyList(),
        ownerVisibility = null,
        jvmDescriptor = null,
        factsAvailable = false,
    )

    /** Supertypes, kind flags and resolved annotations of one enclosing class. */
    data class OwnerFacts(
        val supertypes: List<String>,
        val flags: Set<String>,
        val annotations: List<String>,
        val visibility: String,
    )

    fun lower(env: AnalysisEnvironment, module: org.jetbrains.kotlin.analysis.api.projectStructure.KaSourceModule): Result {
        val files = env.session.modulesWithFiles.values
            .flatten()
            .filterIsInstance<org.jetbrains.kotlin.psi.KtFile>()
            .sortedBy { it.virtualFile?.path }
        val functions = mutableListOf<KirFunction>()
        val failures = LinkedHashMap<String, Int>()
        val skippedFiles = mutableListOf<SkippedFile>()
        var functionCount = 0
        var symbolFactFailures = 0
        val topLevelOwners = HashMap<String, MutableSet<String>>()
        val extensions = HashSet<Pair<String, String?>>()
        val unresolvedOperators = sortedSetOf<String>()
        var readArguments = emptyMap<io.cdxgen.kosi.crypto.AlgorithmCallSite, io.cdxgen.kosi.crypto.AlgorithmArgument>()
        analyze(module) {
            // resolveCall and the JVM-descriptor mapping are Analysis API
            // operations: they resolve only lexically inside this block, so
            // they are captured here and handed to the body lowering as a
            // plain function value.
            fun descriptorOf(symbol: KaCallableSymbol): String? =
                (symbol as? KaFunctionSymbol)?.let {
                    JvmSignatures.methodDescriptor(
                        Type.getType(it.returnType.mapToJvmTypeDescriptor()),
                        buildList {
                            it.receiverParameter?.let { r ->
                                add(Type.getType(r.returnType.mapToJvmTypeDescriptor()))
                            }
                            it.valueParameters.forEach { p ->
                                add(Type.getType(p.returnType.mapToJvmTypeDescriptor()))
                            }
                        },
                    )
                }

            fun recordOwner(symbol: KaCallableSymbol) {
                val id = symbol.callableId ?: return
                if (id.classId != null || symbol.psi?.containingFile is org.jetbrains.kotlin.psi.KtFile) return
                val name = id.asSingleFqName().asString()
                symbol.containingJvmClassName?.let { topLevelOwners.getOrPut(name) { HashSet(1) }.add(it) }
                if (symbol.receiverParameter != null && !Classification.isStdlib(name)) {
                    extensions.add(name to descriptorOf((symbol as? KaPropertySymbol)?.getter ?: symbol))
                }
            }

            /**
             * A plain `a.b` name selector, resolved. Returns non-null when
             * reading `b` RUNS A METHOD on the JVM, in which case the
             * CallInfo describes that accessor; a read of a stored field
             * returns null and stays a field access.
             *
             * Two shapes run a method:
             *
             *  - a synthetic Java property — `editText.text` for
             *    `getText()`; [CallInfo.symbol] is the Java getter.
             *  - a Kotlin property with NO BACKING FIELD — an `abstract val`
             *    or one with a custom getter. `ApplicationCall.parameters`,
             *    `ApplicationRequest.queryParameters` and
             *    `RoutingContext.body` are all of this shape, and they are
             *    how request data enters a Ktor or Vert.x handler. Lowering
             *    them as field reads put a path made of the LOCAL
             *    VARIABLE's name (`vcall.parameters`) in front of a matcher
             *    that matches callees, so every one of the pack's Ktor
             *    sources was dead: the patterns shipped, and no Ktor
             *    application could produce a single taint slice.
             *
             * A property WITH a backing field is a real field on the JVM and
             * keeps its access path, so field sensitivity over data classes
             * and workspace state is unchanged.
             */
            fun resolveProperty(psi: KtNameReferenceExpression): CallInfo? = try {
                val call: org.jetbrains.kotlin.analysis.api.resolution.KaSingleCall<*, *> =
                    psi.resolveCall() ?: return null
                when (val symbol = call.signature.symbol) {
                    is org.jetbrains.kotlin.analysis.api.symbols.KaSyntheticJavaPropertySymbol -> {
                        val getter = symbol.javaGetterSymbol
                        CallInfo(
                            symbol = getter,
                            descriptor = descriptorOf(getter),
                            isSuspend = false,
                            isOperator = false,
                            syntheticJavaProperty = true,
                        )
                    }

                    is org.jetbrains.kotlin.analysis.api.symbols.KaKotlinPropertySymbol -> {
                        // The property's OWN callableId is the name the model
                        // packs carry (`...ApplicationCall.parameters`), which
                        // is also how a Kotlin reader names it; the getter
                        // supplies the descriptor.
                        recordOwner(symbol)
                        if (symbol.hasBackingField) {
                            null
                        } else {
                            CallInfo(
                                symbol = symbol,
                                descriptor = symbol.getter?.let { descriptorOf(it) },
                                isSuspend = false,
                                isOperator = false,
                                syntheticJavaProperty = true,
                            )
                        }
                    }

                    else -> null
                }
            } catch (_: Exception) {
                null
            }

            // A bare name that is a TYPE or PACKAGE qualifier, not a value
            // read: `Deflater` in `Deflater.FULL_FLUSH`, `Holder` in
            // `Holder.PATH`. K2's reference resolution (the Analysis API's own
            // symbol lookup, not PSI `resolve()`).
            fun resolveQualifier(psi: KtNameReferenceExpression): String? = try {
                when (val symbol = psi.mainReference.resolveToSymbol()) {
                    is org.jetbrains.kotlin.analysis.api.symbols.KaClassLikeSymbol ->
                        symbol.classId?.asSingleFqName()?.asString()
                    is org.jetbrains.kotlin.analysis.api.symbols.KaPackageSymbol -> symbol.fqName.asString()
                    else -> null
                }
            } catch (_: Exception) {
                null
            }

            // The container-singleton classes, by PSI, computed once: a
            // stereotype from DiStereotypes.SINGLETON_SCOPED and no scope of
            // its own. Annotations are read at their resolved FQN, or at the
            // FQN the file's imports give them when the classpath lacks them.
            val singletonCache = HashMap<org.jetbrains.kotlin.psi.KtClassOrObject, Boolean>()
            fun isContainerSingleton(owner: org.jetbrains.kotlin.psi.KtClassOrObject): Boolean =
                singletonCache.getOrPut(owner) {
                    val file = owner.containingKtFile
                    val names = owner.annotationEntries.flatMap { entry ->
                        val written = entry.typeReference?.text?.substringBefore('<')?.trim().orEmpty()
                        val resolved = try {
                            entry.typeReference?.type
                                ?.let { (it as? org.jetbrains.kotlin.analysis.api.types.KaClassType)?.classId?.asSingleFqName()?.asString() }
                        } catch (_: Exception) {
                            null
                        }
                        listOfNotNull(resolved) + importedClassNamesIn(file, written)
                    }
                    fun matches(list: List<String>) = names.any { name -> list.any { name == it || it.endsWith(".$name") && '.' in name } }
                    matches(io.cdxgen.kosi.kir.DiStereotypes.SINGLETON_SCOPED) &&
                        !matches(io.cdxgen.kosi.kir.DiStereotypes.SCOPE_ANNOTATIONS)
                }

            // A bare name that reads a STATIC field: a backing-field property
            // of an `object`, a companion object, the file's top level, or a
            // container singleton (see isContainerSingleton). Its owner's
            // FQN, so every function names the one field alike — `last`
            // inside the class, `H.last` outside it, `Holder.v` and a
            // top-level `current` all read `vstatic:<owner>.<name>`.
            fun resolveStaticOwner(psi: KtNameReferenceExpression): String? = try {
                val symbol = psi.mainReference.resolveToSymbol()
                    as? org.jetbrains.kotlin.analysis.api.symbols.KaKotlinPropertySymbol
                if (symbol == null || !symbol.hasBackingField) {
                    null
                } else {
                    val callableId = symbol.callableId
                    val declaration = symbol.psi as? org.jetbrains.kotlin.psi.KtNamedDeclaration
                    val property = declaration as? KtProperty
                    when {
                        callableId == null -> null
                        property?.isTopLevel == true || (declaration == null && callableId.classId == null) ->
                            callableId.packageName.asString()
                        else -> {
                            val owner = when (declaration) {
                                is KtProperty -> (declaration.parent as? org.jetbrains.kotlin.psi.KtClassBody)?.parent
                                // A constructor `val`/`var` is a member too.
                                is org.jetbrains.kotlin.psi.KtParameter ->
                                    declaration.takeIf { it.hasValOrVar() }?.let {
                                        com.intellij.psi.util.PsiTreeUtil.getParentOfType(
                                            it,
                                            org.jetbrains.kotlin.psi.KtClassOrObject::class.java,
                                        )
                                    }
                                else -> null
                            }
                            val static = owner is org.jetbrains.kotlin.psi.KtObjectDeclaration ||
                                (owner is org.jetbrains.kotlin.psi.KtClassOrObject && isContainerSingleton(owner)) ||
                                (declaration == null && callableId.classId?.shortClassName?.asString() == "Companion")
                            if (static) callableId.classId?.asSingleFqName()?.asString() else null
                        }
                    }
                }
            } catch (_: Exception) {
                null
            }

            fun implicitLambdaReceiverOf(call: Any): org.jetbrains.kotlin.psi.KtFunctionLiteral? = try {
                val applied = (call as? org.jetbrains.kotlin.analysis.api.resolution.KaFunctionCall<*>)
                    ?.partiallyAppliedSymbol
                val implicit = (applied?.dispatchReceiver as? org.jetbrains.kotlin.analysis.api.resolution.KaImplicitReceiverValue)
                    ?: (applied?.extensionReceiver as? org.jetbrains.kotlin.analysis.api.resolution.KaImplicitReceiverValue)
                val owner = when (val receiverSymbol = implicit?.symbol) {
                    is org.jetbrains.kotlin.analysis.api.symbols.KaReceiverParameterSymbol ->
                        receiverSymbol.owningCallableSymbol
                    else -> receiverSymbol
                }
                when (val ownerPsi = (owner as? org.jetbrains.kotlin.analysis.api.symbols.KaAnonymousFunctionSymbol)?.psi) {
                    is org.jetbrains.kotlin.psi.KtFunctionLiteral -> ownerPsi
                    is KtLambdaExpression -> ownerPsi.functionLiteral
                    else -> null
                }
            } catch (_: Exception) {
                null
            }

            fun constructedClass(symbol: KaConstructorSymbol): String? {
                val type = symbol.returnType.fullyExpandedType as? org.jetbrains.kotlin.analysis.api.types.KaClassType
                return type?.symbol?.let { nameOf(it) } ?: (type?.classId ?: symbol.containingClassId)?.asSingleFqName()?.asString()
            }

            fun resolve(psi: KtCallElement): CallInfo? = try {
                val resolved = psi.resolveCall()
                val call = resolved ?: agreedCall(psi, ::descriptorOf) ?: return null
                val symbol = (call.symbol as? KaCallableSymbol)?.let { declared(it) } ?: return null
                recordOwner(symbol)
                val descriptor = (symbol as? KaFunctionSymbol)?.let {
                    JvmSignatures.methodDescriptor(
                        Type.getType(it.returnType.mapToJvmTypeDescriptor()),
                        buildList {
                            it.receiverParameter?.let { r ->
                                add(Type.getType(r.returnType.mapToJvmTypeDescriptor()))
                            }
                            it.valueParameters.forEach { p ->
                                add(Type.getType(p.returnType.mapToJvmTypeDescriptor()))
                            }
                        },
                    )
                }
                // Which overload runs is only certain when there is one.
                val isExact = resolved != null || (symbol as? KaFunctionSymbol)?.let { overloadsOf(it) } == 1
                CallInfo(
                    symbol = symbol,
                    descriptor = descriptor.takeIf { isExact },
                    isSuspend = (symbol as? org.jetbrains.kotlin.analysis.api.symbols.KaNamedFunctionSymbol)?.isSuspend == true,
                    isOperator = (symbol as? org.jetbrains.kotlin.analysis.api.symbols.KaNamedFunctionSymbol)?.isOperator == true,
                    isStatic = (symbol as? org.jetbrains.kotlin.analysis.api.symbols.KaNamedFunctionSymbol)?.isStatic == true,
                    constructedClass = (symbol as? KaConstructorSymbol)?.let { constructedClass(it) },
                    typeArguments = call.typeArgumentsMapping.values.mapNotNull { type ->
                        (type as? org.jetbrains.kotlin.analysis.api.types.KaClassType)
                            ?.classId?.asSingleFqName()?.asString()
                    },
                    isSamConstructor =
                        symbol is org.jetbrains.kotlin.analysis.api.symbols.KaSamConstructorSymbol,
                    // The extension receiver of an implicit `invoke` is the
                    // function value's RECEIVER, not the object holding it.
                    // Asking the resolver is the whole point: the syntax
                    // `x.name(args)` cannot distinguish the two cases.
                    invokeOnExtensionReceiver = try {
                        (call as? org.jetbrains.kotlin.analysis.api.resolution.KaFunctionCall<*>)
                            ?.partiallyAppliedSymbol
                            ?.extensionReceiver != null
                    } catch (_: Exception) {
                        false
                    },
                    // The resolver's own argument -> parameter mapping. A
                    // named or reordered argument list is invisible to the
                    // syntax: `f(b = x, a = y)` and `f(x, y)` are the same
                    // PSI shape with different meanings.
                    argumentParameterIndex = if (!isExact) emptyMap() else try {
                        val order = (symbol as? KaFunctionSymbol)
                            ?.valueParameters
                            ?.withIndex()
                            ?.associate { (index, parameter) -> parameter.name to index }
                            .orEmpty()
                        (call as? org.jetbrains.kotlin.analysis.api.resolution.KaFunctionCall<*>)
                            ?.argumentMapping
                            ?.mapNotNull { (expression, signature) ->
                                order[signature.name]?.let { expression to it }
                            }
                            ?.toMap()
                            .orEmpty()
                    } catch (_: Exception) {
                        emptyMap()
                    },
                    valueParameterCount = (symbol as? KaFunctionSymbol)?.valueParameters?.size ?: 0,
                    implicitLambdaReceiver = implicitLambdaReceiverOf(call),
                )
            } catch (_: Exception) {
                null
            }

            val operatorCalls = OperatorCalls(::descriptorOf, ::recordOwner)
            fun resolveOperators(psi: KtElement): Map<OperatorRole, CallInfo> = with(operatorCalls) { of(psi) }
            val objectMembers = ObjectMembers(::descriptorOf)
            fun resolveText(psi: KtExpression): KirCallee? = try {
                with(objectMembers) { call(psi.expressionType, "toString", psi.line(), onlyWorkspace = true) }
                    ?.let { KirCallee(it.fqn, it.descriptor, it.kind) }
            } catch (_: Exception) {
                null
            }

            /** The function one of the calls of a delegated property names. */
            fun calleeOf(attempt: org.jetbrains.kotlin.analysis.api.resolution.KaSingleCallResolutionAttempt?): KirCallee? {
                val symbol = with(operatorCalls) { namedBy(attempt) } ?: return null
                val fqn = nameOf(symbol) ?: return null
                recordOwner(symbol)
                return KirCallee(fqn, descriptorOf(symbol), if (symbol.receiverParameter != null) CallKind.EXTENSION else CallKind.VIRTUAL)
            }

            fun resolveDelegate(psi: org.jetbrains.kotlin.psi.KtPropertyDelegate): DelegateCalls? = try {
                psi.tryResolveCall()?.let {
                    DelegateCalls(
                        provide = calleeOf(it.provideDelegateCallAttempt),
                        get = calleeOf(it.valueGetterCallAttempt),
                        set = calleeOf(it.valueSetterCallAttempt),
                    )
                }
            } catch (_: Exception) {
                null
            }

            /**
             * The full names of the annotations of a declaration. One whose
             * class is not on the class path has the name an import gives it,
             * and without such an import the name as written, which is the
             * name of no framework.
             */
            fun annotationNames(symbol: org.jetbrains.kotlin.analysis.api.symbols.KaSymbol?, entries: List<org.jetbrains.kotlin.psi.KtAnnotationEntry>): List<String> {
                val resolved = (symbol as? org.jetbrains.kotlin.analysis.api.annotations.KaAnnotated)?.annotations.orEmpty()
                    .mapNotNull { it.classId?.asSingleFqName()?.asString() }
                val known = resolved.mapTo(HashSet()) { it.substringAfterLast('.') }
                val unresolved = entries.filter { it.shortName?.asString() !in known }.mapNotNull { entry ->
                    (entry.typeReference?.typeElement as? org.jetbrains.kotlin.psi.KtUserType)?.let { importedClassName(it) } ?: entry.shortName?.asString()
                }
                return (resolved + unresolved).distinct()
            }

            // The dispatch facts for one declaration, computed once per run
            // through the same session (the enclosing class's facts are
            // cached — every member of one class reads them).
            val classFactsCache = HashMap<org.jetbrains.kotlin.psi.KtClassOrObject, OwnerFacts>()
            fun ownerFacts(owner: org.jetbrains.kotlin.psi.KtClassOrObject): OwnerFacts =
                classFactsCache.getOrPut(owner) {
                    val symbol = owner.symbol
                    val classSymbol = symbol as? org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
                    val supertypes = classSymbol
                        ?.superTypes
                        ?.mapNotNull { type -> (type as? org.jetbrains.kotlin.analysis.api.types.KaClassType)?.let { nameOf(it.symbol) } }
                        ?.filter { it != "kotlin.Any" }
                        ?.distinct()
                        ?: emptyList()
                    val flags = buildSet {
                        when (classSymbol?.classKind) {
                            org.jetbrains.kotlin.analysis.api.symbols.KaClassKind.INTERFACE ->
                                add(
                                    // `fun interface` is the FUN keyword on an interface.
                                    if (owner is org.jetbrains.kotlin.psi.KtClass &&
                                        owner.isInterface() &&
                                        owner.hasModifier(org.jetbrains.kotlin.lexer.KtTokens.FUN_KEYWORD)
                                    ) {
                                        "fun-interface"
                                    } else {
                                        "interface"
                                    },
                                )

                            org.jetbrains.kotlin.analysis.api.symbols.KaClassKind.ENUM_CLASS -> add("enum")
                            org.jetbrains.kotlin.analysis.api.symbols.KaClassKind.OBJECT -> add("object")
                            org.jetbrains.kotlin.analysis.api.symbols.KaClassKind.COMPANION_OBJECT -> add("companion")
                            else -> {}
                        }
                        when (classSymbol?.modality) {
                            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.FINAL -> add("final")
                            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.OPEN -> add("open")
                            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.SEALED -> add("sealed")
                            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.ABSTRACT -> add("abstract")
                            else -> {}
                        }
                        val inherited = classSymbol?.defaultType?.allSupertypes
                            ?.mapNotNull { (it as? org.jetbrains.kotlin.analysis.api.types.KaClassType)?.classId?.asSingleFqName()?.asString() }
                        if (inherited != null && io.cdxgen.kosi.kir.AndroidComponents.isComponent(inherited)) add(io.cdxgen.kosi.kir.AndroidComponents.FLAG)
                    }
                    val annotations = annotationNames(symbol, owner.annotationEntries)
                    val visibility = symbol?.let { visibilityName(it) } ?: "unknown"
                    OwnerFacts(supertypes, flags, annotations, visibility)
                }

            fun factsFor(psi: org.jetbrains.kotlin.psi.KtDeclaration): Facts = try {
                val symbol = psi.symbol
                val callable = symbol as? KaCallableSymbol
                val visibility = symbol?.let { visibilityName(it) } ?: "unknown"
                // An accessor overrides what its property overrides. A getter
                // carries the name of the property too, which is how a read
                // of a property without a stored value names its callee.
                val overrides = (if (psi is KtPropertyAccessor) psi.property.symbol else callable)
                    ?.allOverriddenSymbols
                    ?.mapNotNull { nameOf(it) }
                    ?.flatMap { overridden ->
                        if (psi !is KtPropertyAccessor) return@flatMap sequenceOf(overridden)
                        val accessor = Accessors.nameOf(if (psi.isGetter) "get" else "set", overridden.substringAfterLast('.'))
                        sequenceOf("${overridden.substringBeforeLast('.')}.$accessor", overridden.takeIf { psi.isGetter }).filterNotNull()
                    }
                    ?.toList()
                    ?.distinct()
                    ?: emptyList()
                val annotations = annotationNames(symbol, psi.annotationEntries)
                val paramAnnotations = (psi as? KtNamedFunction)?.valueParameters?.map { parameter ->
                    annotationNames(parameter.symbol, parameter.annotationEntries)
                }.orEmpty()
                val owner = generateSequence(psi.parent) { it.parent }
                    .firstOrNull { it is org.jetbrains.kotlin.psi.KtClassOrObject }
                    as? org.jetbrains.kotlin.psi.KtClassOrObject
                val ownerFacts = owner?.let { ownerFacts(it) }
                    ?: OwnerFacts(emptyList(), emptySet(), emptyList(), "unknown")
                val descriptor = when (callable) {
                    is org.jetbrains.kotlin.analysis.api.symbols.KaConstructorSymbol ->
                        JvmSignatures.voidMethodDescriptor(
                            callable.valueParameters.map { Type.getType(it.returnType.mapToJvmTypeDescriptor()) },
                        )

                    is KaFunctionSymbol -> {
                        val params = buildList {
                            callable.receiverParameter?.let { add(Type.getType(it.returnType.mapToJvmTypeDescriptor())) }
                            callable.valueParameters.forEach { p ->
                                add(Type.getType(p.returnType.mapToJvmTypeDescriptor()))
                            }
                        }
                        JvmSignatures.methodDescriptor(
                            Type.getType(callable.returnType.mapToJvmTypeDescriptor()),
                            params,
                        )
                    }

                    else -> null
                }
                // Resolved class-type FQNs for the return and each value
                // parameter — the same suffix-segment-matchable notation the
                // supertypes use. A binding method's signature IS the mapping
                // the container reads, and the signature's source TEXT (what
                // KirParam.type carries) cannot answer it.
                fun classTypeFq(type: org.jetbrains.kotlin.analysis.api.types.KaType?): String? =
                    (type as? org.jetbrains.kotlin.analysis.api.types.KaClassType)
                        ?.classId?.asSingleFqName()?.asString()
                val paramTypes = (callable as? KaFunctionSymbol)
                    ?.valueParameters
                    ?.map { classTypeFq(it.returnType) }
                    .orEmpty()
                val returnTypeFq = when (callable) {
                    is KaFunctionSymbol -> classTypeFq(callable.returnType)?.takeIf { it != "kotlin.Unit" }
                    // A property initializer's "return" is the property's own
                    // type.
                    is KaPropertySymbol -> classTypeFq(callable.returnType)
                    else -> null
                }
                Facts(
                    visibility = visibility,
                    modifiers = (psiModifiers(psi) + listOfNotNull(modalityModifier(callable))).toCollection(TreeSet()),
                    overrides = overrides,
                    annotations = annotations,
                    supertypes = ownerFacts.supertypes,
                    ownerFlags = ownerFacts.flags,
                    ownerAnnotations = ownerFacts.annotations,
                    ownerVisibility = ownerFacts.visibility,
                    jvmDescriptor = descriptor,
                    factsAvailable = true,
                    paramAnnotations = paramAnnotations,
                    paramTypes = paramTypes,
                    returnTypeFq = returnTypeFq,
                )
            } catch (_: Exception) {
                symbolFactFailures++
                NO_FACTS
            }

            /**
             * The canonical name a callable reference NAMES.
             *
             * `::sink`, `obj::method` and `Type::member` are function VALUES
             * exactly as a lambda is, and built the channel that carries
             * taint through one — but the lowering wrote the reference's
             * SOURCE TEXT (`::sink`) as the function value's name, and no
             * table is keyed by source text, so every reference spelling
             * died at the invocation while `{ s -> sink(s) }` went through.
             * Resolved here, in the ambient analysis pass that already
             * answers for call expressions, because the lowering itself may
             * not call `KtReference.resolve()` (it re-enters `analyze` and
             * deadlocks a native image — the rule at `isLocalReference`).
             */
            fun resolveReference(psi: org.jetbrains.kotlin.psi.KtCallableReferenceExpression): String? = try {
                val call: org.jetbrains.kotlin.analysis.api.resolution.KaSingleCall<*, *> =
                    psi.resolveCall() ?: return@resolveReference null
                val symbol = call.signature.symbol as? KaCallableSymbol
                symbol?.let(::recordOwner)
                when (symbol) {
                    is KaConstructorSymbol ->
                        constructedClass(symbol)?.let { "$it.<init>" }

                    else -> symbol?.let { nameOf(it) }
                }
            } catch (_: Exception) {
                null
            }

            /**
             * True when this lambda's EXPECTED type is an extension function
             * type — `Builder.() -> Unit` — so its body's free `this` is a
             * receiver the caller supplies.
             *
             * Resolved here for the same reason [resolveReference] is: the
             * lowering may not re-enter `analyze`. An earlier cut inferred it
             * from the body instead ("a free `vthis` that is written to"),
             * and that inference is wrong for a NESTED lambda: an ordinary
             * lambda inside a DSL block sees the OUTER lambda's receiver as
             * free and stole a receiver parameter of its own, shifting every
             * one of its real parameters by one.
             */
            fun lambdaHasReceiver(psi: KtLambdaExpression): Boolean = try {
                val expected = psi.expectedType
                (expected as? org.jetbrains.kotlin.analysis.api.types.KaFunctionType)?.hasReceiver == true
            } catch (_: Exception) {
                false
            }

            val algorithmArguments = AlgorithmArguments(
                object : AlgorithmArguments.Lookup {
                    override fun declarationOf(reference: KtNameReferenceExpression): PsiElement? = try {
                        reference.mainReference.resolveToSymbol()?.psi
                    } catch (_: Exception) {
                        null
                    }

                    override fun calleeOf(call: KtCallExpression): String? = try {
                        (call.resolveCall()?.symbol as? KaCallableSymbol)?.callableId?.asSingleFqName()?.asString()
                    } catch (_: Exception) {
                        null
                    }

                    override fun readsOwnInstance(
                        reference: KtNameReferenceExpression,
                        owner: org.jetbrains.kotlin.psi.KtClassOrObject,
                    ): Boolean = try {
                        val call: org.jetbrains.kotlin.analysis.api.resolution.KaSingleCall<*, *>? =
                            reference.resolveCall()
                        val receiver = call?.dispatchReceiver
                            as? org.jetbrains.kotlin.analysis.api.resolution.KaImplicitReceiverValue
                        (receiver?.symbol as? org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol)?.psi == owner
                    } catch (_: Exception) {
                        false
                    }

                    override fun enumClassOf(expression: KtExpression): org.jetbrains.kotlin.psi.KtClass? = try {
                        val type = expression.expressionType as? org.jetbrains.kotlin.analysis.api.types.KaClassType
                        (type?.symbol?.psi as? org.jetbrains.kotlin.psi.KtClass)?.takeIf { it.isEnum() }
                    } catch (_: Exception) {
                        null
                    }
                },
            )

            val lambdaContext =
                LambdaContext(
                    failures,
                    ::resolve,
                    ::resolveProperty,
                    ::resolveReference,
                    ::lambdaHasReceiver,
                    ::resolveDelegate,
                    ::resolveQualifier,
                    ::resolveStaticOwner,
                    ::resolveOperators,
                    ::resolveText,
                )
            val implicitCalls = ImplicitCalls(::descriptorOf, ::recordOwner, operatorCalls, objectMembers)
            val handedValues = HandedValues()
            for (file in files) {
                // The walk budget and the per-file boundary, exactly as
                // in ResolvedAnalyzer — the same PSI trees are walked here,
                // so the same file that would take resolution down would
                // take lowering down. A skipped file is recorded and named;
                // the run completes for every other file.
                val psiDepth = WalkBudgets.psiMaxDepth(file)
                if (psiDepth > WalkBudgets.PSI_DEPTH_CAP) {
                    skippedFiles.add(SkippedFile(file.virtualFile?.path ?: file.name, "psi-depth", psiDepth))
                    continue
                }
                try {
                algorithmArguments.read(file)
                val lowered = mutableListOf<LoweredFunction>()
                for (functionLike in collectFunctionLikes(file)) {
                    functionCount++
                    lowerFunction(functionLike, failures, ::resolve, ::resolveProperty, ::factsFor, lambdaContext)
                        ?.let { lowered.add(LoweredFunction(functionLike, it)) }
                }
                for (klass in dataClasses(file)) {
                    functions.addAll(synthesizeDataClassMembers(klass, ownerFacts(klass)))
                }
                for (klass in classesWithGeneratedMembers(file)) {
                    val symbol = klass.classSymbol ?: continue
                    val stored = klass.primaryConstructorParameters.filter { it.hasValOrVar() }
                    for (name in ObjectMembers.NAMES) {
                        val generated = with(objectMembers) { isGenerated(symbol, name) }
                        if (!generated) continue
                        val calls = stored.mapNotNull { with(objectMembers) { call(it.symbol.returnType, name, klass.line()) } }
                        functions.add(generatedMember(klass, ownerFacts(klass), name, stored.mapNotNull { it.name }, calls.distinctBy { it.fqn to it.receiverType }))
                    }
                }
                // Every class with a primary constructor gets its
                // `<init>` lowered as the function it is — one that writes
                // the object's fields. Until now a primary constructor
                // existed in the KIR only as a CALL SITE (`kind=constructor`)
                // with no body anywhere, so `Job(tainted)` could never taint
                // `job.command`: the flow engine had no function to
                // summarise. Secondary constructors were already lowered;
                // this is the primary's turn.
                for (klass in classesWithPrimaryConstructor(file)) {
                    if (Initialization.hasConstructorCode(klass)) {
                        functionCount++
                        lowered.add(LoweredFunction(klass, lowerPrimaryConstructor(klass, ownerFacts(klass), ::factsFor, lambdaContext)))
                    } else {
                        synthesizePrimaryConstructor(klass, ownerFacts(klass))?.let { functions.add(it) }
                    }
                }
                lowered.addAll(lambdaContext.functions)
                lambdaContext.functions.clear()
                val origins = lowered.mapTo(HashSet()) { it.origin }
                val implicit = with(implicitCalls) { of(file, origins) }
                val handed = with(handedValues) { of(file, origins) }
                for ((origin, function) in lowered.map { it.origin to it.function }) {
                    val calls = implicit[origin].orEmpty().filter { it.fqn != function.initializes }
                    functions.add(function.copy(implicitCalls = calls, handedValues = handed[origin].orEmpty()))
                }
                // The forwarders `by`-delegation generates. They have
                // no PSI, so nothing above this line can see them.
                for (klass in classesWithDelegation(file)) {
                    functions.addAll(synthesizeDelegationForwarders(klass, failures))
                }
                } catch (e: StackOverflowError) {
                    failures["stack-overflow"] = (failures["stack-overflow"] ?: 0) + 1
                    skippedFiles.add(SkippedFile(file.virtualFile?.path ?: file.name, "stack-overflow"))
                } catch (e: Exception) {
                    if (e is java.util.concurrent.CancellationException) throw e
                    failures["lowering-exception"] = (failures["lowering-exception"] ?: 0) + 1
                    skippedFiles.add(SkippedFile(file.virtualFile?.path ?: file.name, "lowering-exception:${e::class.simpleName}"))
                }
            }
            readArguments = algorithmArguments.result()
            unresolvedOperators.addAll(lambdaContext.unresolvedOperators)
        }
        return Result(functions, failures, functionCount, symbolFactFailures, topLevelOwners, extensions, unresolvedOperators, skippedFiles, algorithmArguments = readArguments)
    }

    /**
     * The forwarders Kotlin's CLASS DELEGATION generates.
     *
     * `class RequestWithContext(private val delegate: Request, ...): Request
     * by delegate` compiles to one override per member of `Request`, each
     * body `delegate.member(...)`. Not one of them has PSI, and the lowering
     * is PSI-driven, so the whole forwarding layer was absent from the KIR:
     * `wrapped.body` resolved to an interface method with no implementation
     * anywhere, the flow engine had nothing to summarise, and the value the
     * delegate carried stopped at the wrapper.
     *
     * This is the other half of. Taught the summary to say "the
     * source came back inside the returned object's FIELD"; the 22 http4k
     * findings still did not return, because their consumers read that field
     * through exactly these missing forwarders. The channel existed and the
     * bridge did not.
     *
     * The synthesis is deliberately literal — a field read of the delegate
     * and a virtual call on it — so that nothing here is a special case
     * downstream: the summary machinery, the alias class, dispatch and the
     * frames all see an ordinary member function whose body forwards, which
     * is exactly what the JVM runs.
     *
     * Returns null members rather than guessing when the delegate is not a
     * plain name (`: Request by wrap(other)` stores an unnamed
     * `$$delegate_0` the object-identity model never wrote); those count as
     * a `delegation-opaque` lowering failure so the gap is visible instead
     * of silent.
     */
    private fun org.jetbrains.kotlin.analysis.api.KaSession.synthesizeDelegationForwarders(
        klass: org.jetbrains.kotlin.psi.KtClassOrObject,
        failures: MutableMap<String, Int>,
    ): List<KirFunction> {
        val entries = klass.superTypeListEntries
            .filterIsInstance<org.jetbrains.kotlin.psi.KtDelegatedSuperTypeEntry>()
        if (entries.isEmpty()) return emptyList()

        val pkg = (klass.containingFile as? org.jetbrains.kotlin.psi.KtFile)?.packageFqName?.asString() ?: ""
        val chain = containerChain(klass)
        // An object EXPRESSION delegating (`object: Payload by source {}`)
        // has no name of its own; `classSegment` gives it its POSITIONAL
        // one, the same name the literal's allocation carries — the
        // forwarder and the object it belongs to must agree, or a call
        // narrowed to the allocated type finds no member.
        val className = classSegment(klass)
        val base = listOf(pkg, chain, className).filter { it.isNotEmpty() }.joinToString(".")
        val enclosing = listOf(chain, className).filter { it.isNotEmpty() }.joinToString(".")
        val file = klass.containingFile?.virtualFile?.path ?: "<memory>"

        // Members the class declares ITSELF always win: `override fun body()`
        // beside `by delegate` is the idiom for "forward everything except
        // this", and synthesizing over it would publish a forwarder the JVM
        // never runs.
        val declared = klass.declarations.mapNotNull { declaration ->
            when (declaration) {
                is KtNamedFunction -> declaration.name
                is org.jetbrains.kotlin.psi.KtProperty -> declaration.name
                else -> null
            }
        }.toSet()

        val out = mutableListOf<KirFunction>()
        val taken = sortedSetOf<String>()
        for (entry in entries) {
            val delegateName = (entry.delegateExpression as? KtNameReferenceExpression)
                ?.getReferencedName()
            if (delegateName == null) {
                failures.merge("delegation-opaque", 1, Int::plus)
                continue
            }
            val supertype = entry.typeReference?.type as? org.jetbrains.kotlin.analysis.api.types.KaClassType
            val symbol = supertype?.symbol as? org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
            if (symbol == null) {
                failures.merge("delegation-unresolved-supertype", 1, Int::plus)
                continue
            }
            val supertypeFqn = supertype.classId?.asSingleFqName()?.asString() ?: continue

            for (member in symbol.memberScope.callables.sortedBy { it.callableId?.asSingleFqName()?.asString() ?: "" }) {
                val name = member.callableId?.callableName?.asString() ?: continue
                // kotlin.Any's members are on every type and forwarding them
                // says nothing about data.
                if (name in ANY_MEMBERS || name in declared || !taken.add(name)) continue
                val valueParams = (member as? KaFunctionSymbol)?.valueParameters.orEmpty()
                val params = mutableListOf(io.cdxgen.kosi.kir.KirParam("%0", "this", null, receiver = true))
                valueParams.forEachIndexed { index, parameter ->
                    params.add(
                        io.cdxgen.kosi.kir.KirParam(
                            "%${index + 1}",
                            parameter.name.asString(),
                            null,
                            receiver = false,
                            resolvedType = (parameter.returnType as? org.jetbrains.kotlin.analysis.api.types.KaClassType)
                                ?.classId?.asSingleFqName()?.asString(),
                        ),
                    )
                }
                val args = valueParams.indices.map { "%${it + 1}" }
                val delegateReg = "%d0"
                val resultReg = "%d1"
                out.add(
                    KirFunction(
                        canonicalName = "$base.$name",
                        jvmDescriptor = null,
                        purl = "",
                        file = file,
                        line = klass.line(),
                        column = klass.column(),
                        params = params,
                        returnType = (member.returnType as? org.jetbrains.kotlin.analysis.api.types.KaClassType)
                            ?.classId?.asSingleFqName()?.asString()
                            ?.takeIf { it != "kotlin.Unit" },
                        modifiers = setOf("override"),
                        visibility = "public",
                        enclosingClass = enclosing.ifEmpty { null },
                        // The dispatch edge: a call on the INTERFACE resolves
                        // here, which is the whole point of the synthesis.
                        overrides = listOf("$supertypeFqn.$name"),
                        overriddenBy = emptyList(),
                        annotations = emptyList(),
                        syntheticCause = "class-delegation",
                        body = io.cdxgen.kosi.kir.KirBody(
                            listOf(
                                io.cdxgen.kosi.kir.KirBlock(
                                    "b0",
                                    entry = true,
                                    instructions = listOf(
                                        io.cdxgen.kosi.kir.KirFieldGet(
                                            delegateReg,
                                            "%0",
                                            io.cdxgen.kosi.kir.AccessPath.field("%0", delegateName),
                                        ),
                                        io.cdxgen.kosi.kir.KirCall(
                                            result = resultReg,
                                            callee = io.cdxgen.kosi.kir.KirCallee(
                                                "$supertypeFqn.$name",
                                                null,
                                                io.cdxgen.kosi.kir.CallKind.VIRTUAL,
                                            ),
                                            receiver = delegateReg,
                                            args = args,
                                            line = klass.line(),
                                        ),
                                        io.cdxgen.kosi.kir.KirReturn(resultReg),
                                    ),
                                ),
                            ),
                        ),
                    ),
                )
            }
        }
        return out
    }

    /** Members every type has; forwarding them carries no data fact. */
    private val ANY_MEMBERS = setOf("equals", "hashCode", "toString")

    /** The classes and objects whose primary constructor stores a parameter or evaluates an expression. */
    private fun classesWithPrimaryConstructor(file: org.jetbrains.kotlin.psi.KtFile): List<KtClassOrObject> {
        val out = mutableListOf<KtClassOrObject>()
        file.accept(object : KtTreeVisitorVoid() {
            override fun visitClassOrObject(classOrObject: KtClassOrObject) {
                if (classOrObject.primaryConstructorParameters.any { it.hasValOrVar() } ||
                    Initialization.hasConstructorCode(classOrObject)
                ) {
                    out.add(classOrObject)
                }
                super.visitClassOrObject(classOrObject)
            }
        })
        return out
    }

    /**
     * The primary constructor of a class that calls a superclass constructor,
     * evaluates a delegate or computes a default value. It is named `<init>`
     * when it stores parameters, like the one [synthesizePrimaryConstructor]
     * builds, and `<primary>` otherwise. A constructor call finds the former
     * by its name and so learns that the other parameters are dropped, which
     * a class that keeps nothing itself must not claim: the superclass may
     * keep them.
     */
    private fun lowerPrimaryConstructor(
        klass: KtClassOrObject,
        owner: OwnerFacts,
        factsFor: (org.jetbrains.kotlin.psi.KtDeclaration) -> Facts,
        lambdaContext: LambdaContext,
    ): KirFunction {
        val parameters = klass.primaryConstructorParameters
        val stored = parameters.filter { it.hasValOrVar() }
        val base = classNameOf(klass)
        val canonical = if (stored.isEmpty()) "$base.<primary>" else "$base.<init>"
        val params = listOf(KirParam("%0", "this", null, receiver = true)) +
            parameters.mapIndexed { index, it -> KirParam("%${index + 1}", it.name, it.typeReference?.text, receiver = false) }
        val lower = BodyLower(
            lambdaContext.failures, lambdaContext.resolve, lambdaContext.resolveProperty, klass, lambdaContext, enclosingCanonical = canonical,
        )
        lower.bindParameters(params)
        lower.bindDefaultValues(parameters, params)
        for (entry in klass.superTypeListEntries) {
            if (entry is org.jetbrains.kotlin.psi.KtSuperTypeCallEntry) {
                lower.callConstructor(entry)
            } else if (Initialization.delegates(klass, entry)) {
                (entry as org.jetbrains.kotlin.psi.KtDelegatedSuperTypeEntry).delegateExpression
                    ?.let { lower.lowerExpr(it, BodyLower.Pos.NESTED) }
            }
        }
        for (parameter in stored) parameter.name?.let { lower.storeField(it) }
        lower.returnIfOpen()
        return KirFunction(
            canonicalName = canonical,
            jvmDescriptor = null,
            purl = "",
            file = klass.containingFile?.virtualFile?.path ?: "<memory>",
            line = klass.line(),
            column = klass.column(),
            params = params,
            returnType = null,
            modifiers = emptySet(),
            visibility = klass.primaryConstructor?.let { factsFor(it).visibility } ?: "public",
            enclosingClass = listOf(containerChain(klass), classSegment(klass)).filter { it.isNotEmpty() }.joinToString("."),
            overrides = emptyList(),
            overriddenBy = emptyList(),
            annotations = emptyList(),
            syntheticCause = null,
            body = lower.finish(),
            supertypes = owner.supertypes,
            ownerFlags = owner.flags,
            ownerAnnotations = owner.annotations,
            ownerVisibility = owner.visibility,
            initializes = base,
        )
    }

    /**
     * The primary constructor's body: `fieldSet this.<name> = <param>` for
     * each stored parameter, in declaration order — the object-identity
     * content of a construction. The receiver parameter mirrors a member
     * function's `%0`/`this`, so the summary's `paramFieldWrites` reach the
     * caller's NEW OBJECT through the same channel every member uses.
     */
    private fun synthesizePrimaryConstructor(klass: KtClassOrObject, owner: OwnerFacts): KirFunction? {
        val primary = klass.primaryConstructor ?: return null
        val stored = primary.valueParameters.filter { it.hasValOrVar() }
        if (stored.isEmpty()) return null
        val pkg = (klass.containingFile as? org.jetbrains.kotlin.psi.KtFile)?.packageFqName?.asString() ?: ""
        val chain = containerChain(klass)
        val className = klass.name ?: "<anonymous>"
        val base = listOf(pkg, chain, className).filter { it.isNotEmpty() }.joinToString(".")
        val file = klass.containingFile?.virtualFile?.path ?: "<memory>"
        val params = mutableListOf(io.cdxgen.kosi.kir.KirParam("%0", "this", null, receiver = true))
        val writes = mutableListOf<io.cdxgen.kosi.kir.KirIns>()
        // A parameter that is not stored keeps its place, which is the one its argument has at a call.
        primary.valueParameters.forEachIndexed { position, parameter ->
            val name = parameter.name ?: return@forEachIndexed
            params.add(io.cdxgen.kosi.kir.KirParam("%${position + 1}", name, parameter.typeReference?.text, receiver = false))
            if (!parameter.hasValOrVar()) return@forEachIndexed
            writes.add(
                io.cdxgen.kosi.kir.KirFieldSet(
                    "%0",
                    io.cdxgen.kosi.kir.AccessPath.field("%0", name),
                    "%${position + 1}",
                ),
            )
        }
        writes.add(io.cdxgen.kosi.kir.KirReturn(null))
        return KirFunction(
            canonicalName = "$base.<init>",
            jvmDescriptor = null,
            purl = "",
            file = file,
            line = klass.line(),
            column = klass.column(),
            params = params,
            returnType = null,
            modifiers = emptySet(),
            visibility = "public",
            enclosingClass = listOf(chain, className).filter { it.isNotEmpty() }.joinToString("."),
            overrides = emptyList(),
            overriddenBy = emptyList(),
            annotations = emptyList(),
            syntheticCause = "primary-constructor",
            ownerAnnotations = owner.annotations,
            initializes = base,
            body = io.cdxgen.kosi.kir.KirBody(
                listOf(io.cdxgen.kosi.kir.KirBlock("b0", entry = true, instructions = writes)),
            ),
        )
    }

    private fun modalityModifier(symbol: KaCallableSymbol?): String? = when (symbol?.modality) {
        org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.FINAL -> "final"
        org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.OPEN -> "open"
        org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.ABSTRACT -> "abstract"
        org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.SEALED -> "sealed"
        else -> null
    }

    private val MODIFIER_TOKENS = linkedMapOf(
        org.jetbrains.kotlin.lexer.KtTokens.INLINE_KEYWORD to "inline",
        org.jetbrains.kotlin.lexer.KtTokens.SUSPEND_KEYWORD to "suspend",
        org.jetbrains.kotlin.lexer.KtTokens.OPERATOR_KEYWORD to "operator",
        org.jetbrains.kotlin.lexer.KtTokens.INFIX_KEYWORD to "infix",
        org.jetbrains.kotlin.lexer.KtTokens.EXPECT_KEYWORD to "expect",
        org.jetbrains.kotlin.lexer.KtTokens.ACTUAL_KEYWORD to "actual",
        org.jetbrains.kotlin.lexer.KtTokens.EXTERNAL_KEYWORD to "external",
        org.jetbrains.kotlin.lexer.KtTokens.ABSTRACT_KEYWORD to "abstract",
        org.jetbrains.kotlin.lexer.KtTokens.OPEN_KEYWORD to "open",
        org.jetbrains.kotlin.lexer.KtTokens.OVERRIDE_KEYWORD to "override",
        org.jetbrains.kotlin.lexer.KtTokens.CONST_KEYWORD to "const",
        org.jetbrains.kotlin.lexer.KtTokens.TAILREC_KEYWORD to "tailrec",
        org.jetbrains.kotlin.lexer.KtTokens.INNER_KEYWORD to "inner",
        org.jetbrains.kotlin.lexer.KtTokens.LATEINIT_KEYWORD to "lateinit",
    )

    private fun psiModifiers(element: org.jetbrains.kotlin.psi.KtModifierListOwner): List<String> =
        MODIFIER_TOKENS.mapNotNull { (token, name) -> if (element.hasModifier(token)) name else null }

    private fun visibilityName(symbol: org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol): String =
        when (symbol.visibility) {
            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolVisibility.PUBLIC -> "public"
            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolVisibility.PROTECTED -> "protected"
            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolVisibility.INTERNAL -> "internal"
            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolVisibility.PRIVATE -> "private"
            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolVisibility.PACKAGE_PROTECTED,
            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolVisibility.PACKAGE_PRIVATE,
            -> "package-private"

            org.jetbrains.kotlin.analysis.api.symbols.KaSymbolVisibility.LOCAL -> "local"
            else -> "unknown"
        }

    // ---- discovery ---------------------------------------------------------------

    private fun collectFunctionLikes(file: org.jetbrains.kotlin.psi.KtFile): List<KtDeclaration> {
        val out = mutableListOf<KtDeclaration>()
        file.accept(object : KtTreeVisitorVoid() {
            override fun visitNamedFunction(function: KtNamedFunction) {
                out.add(function)
                super.visitNamedFunction(function)
            }

            override fun visitProperty(property: KtProperty) {
                property.getter?.let { out.add(it) }
                property.setter?.let { out.add(it) }
                // An INITIALIZER is executable code — the JVM runs
                // it in the file's <clinit> (top level) or the constructor
                // (a member) — and the KIR had no function for it, so a
                // Koin module at top level (`val appModule = module {
                // single<Api> { ApiImpl() } }`, the framework's own idiom)
                // was invisible to the whole engine: no lambda, no
                // construction, no binding. Only declarations and members
                // are lowered; a LOCAL's initializer is a statement of the
                // enclosing function and lowering it again would duplicate
                // every local. The delegate of a property is evaluated at
                // the same moment, and its functions run when the property
                // is read or written.
                if (property.initializer != null || property.delegateExpression != null) {
                    val parent = property.parent
                    if (parent is org.jetbrains.kotlin.psi.KtFile || parent is org.jetbrains.kotlin.psi.KtClassBody) {
                        out.add(property)
                    }
                }
                super.visitProperty(property)
            }

            override fun visitSecondaryConstructor(constructor: KtSecondaryConstructor) {
                out.add(constructor)
                super.visitSecondaryConstructor(constructor)
            }

            // An INIT block is executable code the JVM runs in the owner's
            // static initializer (an object or a companion) or constructor
            // (a class), and the KIR had no function for it: a
            // `System.loadLibrary` bound in `object Native { init { .. } }`,
            // the JNI seam's own idiom, was invisible to every engine (the
            // native-interop fixture carries the named gap in a comment).
            // Lowered like a property initializer: a body of its own, named
            // after the owner, never visited twice.
            override fun visitClassInitializer(initializer: org.jetbrains.kotlin.psi.KtClassInitializer) {
                out.add(initializer)
                super.visitClassInitializer(initializer)
            }

            override fun visitEnumEntry(enumEntry: org.jetbrains.kotlin.psi.KtEnumEntry) {
                val enumClass = enumEntry.parent?.parent as? KtClassOrObject
                if (enumEntry.initializerList != null || enumEntry.body != null || enumClass?.let { Initialization.of(it) } != null) {
                    out.add(enumEntry)
                }
                super.visitEnumEntry(enumEntry)
            }

            // The default value of a parameter runs in the function that has
            // it. When the function has no body or another one can override
            // it, the value also runs without that function, so it is a
            // function of its own, as it is on the JVM.
            override fun visitParameter(parameter: org.jetbrains.kotlin.psi.KtParameter) {
                val function = parameter.ownerFunction as? KtNamedFunction
                if (function != null && (!function.hasBody() || isOverridable(function)) && Initialization.isComputed(parameter.defaultValue)) out.add(parameter)
                super.visitParameter(parameter)
            }
        })
        return out
    }

    /** True when the source allows another class to override [function]. */
    private fun isOverridable(function: KtNamedFunction): Boolean {
        val owner = function.containingClassOrObject as? KtClass ?: return false
        if (function.isLocal || function.hasModifier(KtTokens.PRIVATE_KEYWORD) || function.hasModifier(KtTokens.FINAL_KEYWORD)) return false
        return owner.isInterface() || function.hasModifier(KtTokens.OPEN_KEYWORD) || function.hasModifier(KtTokens.ABSTRACT_KEYWORD)
    }

    /** Classes with at least one `by`-delegated supertype. */
    private fun classesWithDelegation(
        file: org.jetbrains.kotlin.psi.KtFile,
    ): List<org.jetbrains.kotlin.psi.KtClassOrObject> {
        val out = mutableListOf<org.jetbrains.kotlin.psi.KtClassOrObject>()
        file.accept(object : KtTreeVisitorVoid() {
            override fun visitClassOrObject(classOrObject: org.jetbrains.kotlin.psi.KtClassOrObject) {
                if (classOrObject.superTypeListEntries
                        .any { it is org.jetbrains.kotlin.psi.KtDelegatedSuperTypeEntry }
                ) {
                    out.add(classOrObject)
                }
                super.visitClassOrObject(classOrObject)
            }
        })
        return out
    }

    private fun dataClasses(file: org.jetbrains.kotlin.psi.KtFile): List<org.jetbrains.kotlin.psi.KtClass> =
        classesWithGeneratedMembers(file).filter { it.isData() }

    /** The data classes and value classes of [file]. */
    private fun classesWithGeneratedMembers(file: org.jetbrains.kotlin.psi.KtFile): List<org.jetbrains.kotlin.psi.KtClass> {
        val out = mutableListOf<org.jetbrains.kotlin.psi.KtClass>()
        file.accept(object : KtTreeVisitorVoid() {
            override fun visitClass(klass: org.jetbrains.kotlin.psi.KtClass) {
                if (klass.isData() || klass.isValue()) out.add(klass)
                super.visitClass(klass)
            }
        })
        return out
    }

    /**
     * Data class desugaring: `copy` and `componentN` exist in the KIR as
     * synthetic functions so downstream phases see the copies a data class
     * introduces (the field-sensitivity case) even though no source declares
     * them.
     *
     * Both carry the body they desugar to, because an EMPTY one is not a
     * neutral placeholder: it is a claim that the function moves nothing, and
     * a flow through a data class died inside a function with no
     * instructions. `componentN` returns the property it stands for.
     *
     * The body of `copy` is a chain of diamonds, one per stored property, which is
     * what `copy` actually does: each field either takes the ARGUMENT the
     * caller supplied or KEEPS `this`'s value, and only the caller knows
     * which. Emitting both arms and letting the join merge them is exact for
     * a may-analysis; emitting them in sequence would not be, because a
     * field write is a strong update in both engines, so a second write to
     * the same path would erase the first — and a `copy(token = raw)` that
     * erased `user` is the same silent loss this row was opened for.
     */
    private fun synthesizeDataClassMembers(
        klass: org.jetbrains.kotlin.psi.KtClass,
        owner: OwnerFacts,
    ): List<KirFunction> {
        val base = classNameOf(klass)
        fun synthetic(name: String): KirFunction = generated(klass, owner, name)
        val stored = klass.primaryConstructorParameters.filter { it.hasValOrVar() }
        val functions = mutableListOf(
            synthetic("copy").copy(
                params = listOf(io.cdxgen.kosi.kir.KirParam("%0", "this", null, receiver = true)) +
                    stored.mapIndexed { index, parameter ->
                        io.cdxgen.kosi.kir.KirParam(
                            "%${index + 1}",
                            parameter.name ?: "arg${index + 1}",
                            parameter.typeReference?.text,
                            receiver = false,
                        )
                    },
                returnType = base,
                // The copy is a new object, and making one runs the initialization of the class.
                implicitCalls = listOf(io.cdxgen.kosi.kir.KirImplicitCall(base, null, CallKind.CONSTRUCTOR, klass.line())),
                body = copyBody(base, stored.map { it.name }),
            ),
        )
        stored.forEachIndexed { index, parameter ->
            val body = parameter.name?.let { name ->
                listOf(
                    io.cdxgen.kosi.kir.KirFieldGet("t0", "%0", io.cdxgen.kosi.kir.AccessPath.field("%0", name)),
                    io.cdxgen.kosi.kir.KirReturn("t0"),
                )
            } ?: return@forEachIndexed
            functions.add(
                synthetic("component${index + 1}").copy(
                    params = listOf(io.cdxgen.kosi.kir.KirParam("%0", "this", null, receiver = true)),
                    body = KirBody(listOf(KirBlock("b0", entry = true, instructions = body))),
                ),
            )
        }
        return functions
    }

    /**
     * A function with an empty body that the compiler writes for a data class
     * or a value class. No class extends these, so it is always the one a
     * call runs.
     */
    private fun generated(klass: org.jetbrains.kotlin.psi.KtClass, owner: OwnerFacts, name: String): KirFunction = KirFunction(
        canonicalName = "${classNameOf(klass)}.$name",
        jvmDescriptor = null,
        purl = "",
        file = klass.containingFile?.virtualFile?.path ?: "<memory>",
        line = klass.line(),
        column = klass.column(),
        params = emptyList(),
        returnType = null,
        modifiers = setOf("final"),
        visibility = "public",
        supertypes = owner.supertypes,
        ownerFlags = owner.flags,
        enclosingClass = listOf(containerChain(klass), klass.name ?: "<anonymous>").filter { it.isNotEmpty() }.joinToString("."),
        overrides = emptyList(),
        overriddenBy = emptyList(),
        annotations = emptyList(),
        syntheticCause = "data-class",
        body = KirBody(listOf(KirBlock("b0", entry = true, instructions = listOf(io.cdxgen.kosi.kir.KirReturn(null))))),
    )

    /**
     * The `equals`, `hashCode` or `toString` the compiler writes: each calls
     * the same function of every property, which [calls] name. The text of an
     * object holds the values of its properties, and so does its hash as far
     * as the data flow can tell. A comparison holds nothing of them.
     */
    private fun generatedMember(
        klass: org.jetbrains.kotlin.psi.KtClass,
        owner: OwnerFacts,
        name: String,
        properties: List<String>,
        calls: List<io.cdxgen.kosi.kir.KirImplicitCall>,
    ): KirFunction {
        val receiver = io.cdxgen.kosi.kir.KirParam("%0", "this", null, receiver = true)
        val function = generated(klass, owner, name)
        if (name == "equals") {
            return function.copy(
                params = listOf(receiver, io.cdxgen.kosi.kir.KirParam("%1", "other", "Any?", receiver = false)),
                implicitCalls = calls,
            )
        }
        val reads = properties.mapIndexed { index, property ->
            io.cdxgen.kosi.kir.KirFieldGet("t$index", "%0", io.cdxgen.kosi.kir.AccessPath.field("%0", property))
        }
        val result = "t${properties.size}"
        val body = reads + KirStringConcat(result, listOf("%0") + reads.map { it.result }) + io.cdxgen.kosi.kir.KirReturn(result)
        return function.copy(params = listOf(receiver), implicitCalls = calls, body = KirBody(listOf(KirBlock("b0", entry = true, instructions = body))))
    }

    /**
     * `copy`'s desugaring: allocate, then one diamond per stored property —
     * the argument arm and the keep-`this`'s-value arm — joining before the
     * return. See [synthesizeDataClassMembers] for why both arms exist.
     */
    private fun copyBody(type: String, fields: List<String?>): KirBody {
        val blocks = mutableListOf<KirBlock>()
        val result = "%copy"
        var next = 0
        fun temp(): String = "%t${next++}"
        val entry = mutableListOf<io.cdxgen.kosi.kir.KirIns>(
            io.cdxgen.kosi.kir.KirNew(result, type, emptyList()),
        )
        var current = entry
        var currentId = "b0"
        fields.forEachIndexed { index, name ->
            if (name == null) return@forEachIndexed
            val take = "b${index}_take"
            val keep = "b${index}_keep"
            val join = "b${index}_join"
            val condition = temp()
            current.add(io.cdxgen.kosi.kir.KirLoad(condition, KirConstant.Bool(true)))
            current.add(io.cdxgen.kosi.kir.KirBranch(condition, take, keep))
            blocks.add(KirBlock(currentId, entry = currentId == "b0", instructions = current))
            blocks.add(
                KirBlock(
                    take,
                    entry = false,
                    instructions = listOf(
                        io.cdxgen.kosi.kir.KirFieldSet(
                            result,
                            io.cdxgen.kosi.kir.AccessPath.field(result, name),
                            "%${index + 1}",
                        ),
                        // Explicit jump to the join. Without a terminator
                        // this block FALLS THROUGH to the next in list
                        // order, which is the other arm — and the two arms
                        // in sequence are the strong-update erasure the
                        // diamond exists to avoid.
                        io.cdxgen.kosi.kir.KirBranch(condition, join, join),
                    ),
                ),
            )
            val kept = temp()
            blocks.add(
                KirBlock(
                    keep,
                    entry = false,
                    instructions = listOf(
                        io.cdxgen.kosi.kir.KirFieldGet(kept, "%0", io.cdxgen.kosi.kir.AccessPath.field("%0", name)),
                        io.cdxgen.kosi.kir.KirFieldSet(
                            result,
                            io.cdxgen.kosi.kir.AccessPath.field(result, name),
                            kept,
                        ),
                    ),
                ),
            )
            current = mutableListOf()
            currentId = join
        }
        current.add(io.cdxgen.kosi.kir.KirReturn(result))
        blocks.add(KirBlock(currentId, entry = currentId == "b0", instructions = current))
        return KirBody(blocks)
    }

    // ---- signatures -----------------------------------------------------------------

    /**
     * Per-`lower()`-run context for the standalone-lambda extraction:
     * lambdas passed as VALUES (`runWith { .. }`, a function-valued argument)
     * lower into their own KIR functions so the summary engine can compute
     * and apply them like any other callee. The context owns the ordinal
     * (deterministic naming) and the sink the extracted functions land in.
     */
    internal class LambdaContext(
        val failures: MutableMap<String, Int>,
        val resolve: (KtCallElement) -> CallInfo?,
        val resolveProperty: (KtNameReferenceExpression) -> CallInfo?,
        /** The canonical name a `::reference` names; null when it does not resolve. */
        val resolveReference: (org.jetbrains.kotlin.psi.KtCallableReferenceExpression) -> String? = { null },
        /** True when the lambda's EXPECTED type carries an extension receiver. */
        val lambdaHasReceiver: (KtLambdaExpression) -> Boolean = { false },
        /** What a delegated property calls on its delegate, or null when it does not resolve. */
        val resolveDelegate: (org.jetbrains.kotlin.psi.KtPropertyDelegate) -> DelegateCalls? = { null },
        /** The class, object or package FQN a bare name resolves to, or null (see [BodyLower.reference]). */
        val resolveQualifier: (KtNameReferenceExpression) -> String? = { null },
        /** The owner FQN of the static field a name reads, or null (see [BodyLower.staticField]). */
        val resolveStaticOwner: (KtNameReferenceExpression) -> String? = { null },
        /** The functions an operator, a loop or a destructuring calls. */
        val resolveOperators: (KtElement) -> Map<OperatorRole, CallInfo> = { emptyMap() },
        /** The `toString` of the project that makes the text of a value, or null. */
        val resolveText: (KtExpression) -> KirCallee? = { null },
    ) {
        /** The names of the operators whose function is not known. */
        val unresolvedOperators = sortedSetOf<String>()
        var ordinal = 0
        val functions = mutableListOf<LoweredFunction>()
    }

    /** A lowered function and the element it was lowered from. */
    internal class LoweredFunction(val origin: PsiElement, val function: KirFunction)

    private fun lowerFunction(
        psi: org.jetbrains.kotlin.psi.KtDeclaration,
        failures: MutableMap<String, Int>,
        resolve: (KtCallElement) -> CallInfo?,
        resolveProperty: (KtNameReferenceExpression) -> CallInfo?,
        factsFor: (org.jetbrains.kotlin.psi.KtDeclaration) -> Facts,
        lambdaContext: LambdaContext,
    ): KirFunction? {
        val name = when (psi) {
            is KtNamedFunction -> psi.name ?: "<anonymous>"
            // A property INITIALIZER lowers as the function that computes
            // the initial value: the JVM runs it in <clinit> or the
            // constructor, and until now the expression was invisible to the
            // engine. Named for the PROPERTY — the accessor naming rule
            // (get/set + property) is for accessors, and this is not one.
            is KtProperty -> psi.name ?: return null
            // An accessor has no PSI name of its own; the JVM name is
            // get/setX after its PROPERTY. `<accessor>` gave every custom
            // accessor of one class the SAME canonical name — InsecureShop's
            // Prefs object lowered six colliding `Prefs.<accessor>` functions
            // (found promoting the repo into the corpus; the validator
            // named the duplicates and `kir dump` refused the module).
            is KtPropertyAccessor -> psi.name ?: accessorName(psi)
            is KtSecondaryConstructor -> "<init>"
            // An INIT block takes the slot the JVM runs it in: `<clinit>`
            // on an object or a companion (the static initializer), `<init>`
            // on a class (constructor code). A class whose primary
            // constructor is synthesized here too would collide with it on
            // the validator's name-plus-descriptor key (both carry no
            // descriptor), so that one case falls back to `<clinit>` as the
            // canonical handle.
            is org.jetbrains.kotlin.psi.KtClassInitializer -> initBlockName(psi)
            // An enum entry is the construction of the enum with the
            // entry's arguments, named for the entry.
            is org.jetbrains.kotlin.psi.KtEnumEntry -> psi.name ?: return null
            is org.jetbrains.kotlin.psi.KtParameter -> "${psi.ownerFunction?.name}\$default\$${psi.name}"
            else -> return null
        }
        val chain = containerChain(psi)
        val canonical = qualify(psi, chain, name)

        val facts = if (psi is org.jetbrains.kotlin.psi.KtParameter) {
            // Only the descriptor of the function tells the overloads apart;
            // the value overrides nothing and no framework calls it.
            factsFor(psi.ownerFunction as KtNamedFunction).copy(overrides = emptyList(), annotations = emptyList())
        } else {
            factsFor(psi)
        }
        val lower = BodyLower(failures, resolve, resolveProperty, psi, lambdaContext, enclosingCanonical = canonical)
        val bodyPsi: KtExpression? = when (psi) {
            is KtNamedFunction -> psi.bodyExpression
            is KtProperty -> psi.initializer
            is org.jetbrains.kotlin.psi.KtParameter -> psi.defaultValue
            is KtPropertyAccessor -> psi.bodyExpression
            is org.jetbrains.kotlin.psi.KtClassInitializer -> psi.body
            else -> null
        }
        val valueParameters = (psi as? org.jetbrains.kotlin.psi.KtFunction)?.valueParameters.orEmpty()
        val body: KirBody? = when {
            psi is KtProperty && psi.hasDelegate() -> {
                lower.bindParameters(signatureParams(psi))
                lower.returnValue(lower.lowerDelegate(psi))
                lower.finish()
            }
            psi is org.jetbrains.kotlin.psi.KtEnumEntry -> {
                lower.bindParameters(signatureParams(psi))
                lower.returnValue(lower.constructEntry(psi))
                lower.finish()
            }
            psi is KtSecondaryConstructor -> {
                val params = signatureParams(psi)
                lower.bindParameters(params)
                lower.bindDefaultValues(valueParameters, params)
                lower.callConstructor(psi.getDelegationCall())
                for (statement in psi.bodyExpression?.statements.orEmpty()) lower.lowerStatement(statement)
                lower.returnIfOpen()
                lower.finish()
            }
            bodyPsi == null -> null // abstract/external/expect
            bodyPsi is KtBlockExpression -> {
                // Bind each parameter register to its named local so body
                // references (%0 vs v<name>) meet in the store.
                val params = signatureParams(psi)
                lower.bindParameters(params)
                lower.bindDefaultValues(valueParameters, params)
                for (statement in bodyPsi.statements) lower.lowerStatement(statement)
                lower.returnIfOpen()
                lower.finish()
            }
            else -> {
                // Expression body: the value is the return value.
                val params = signatureParams(psi)
                lower.bindParameters(params)
                lower.bindDefaultValues(valueParameters, params)
                val value = lower.lowerExpr(bodyPsi, BodyLower.Pos.STATEMENT)
                lower.returnValue(value)
                lower.finish()
            }
        }
        return KirFunction(
            canonicalName = canonical,
            jvmDescriptor = facts.jvmDescriptor,
            purl = "",
            file = psi.containingFile?.virtualFile?.path ?: "<memory>",
            line = psi.line(),
            column = psi.column(),
            params = signatureParams(psi, facts),
            returnType = facts.returnTypeFq,
            modifiers = facts.modifiers,
            visibility = facts.visibility,
            enclosingClass = chain.ifEmpty { null },
            overrides = facts.overrides,
            overriddenBy = emptyList(),
            annotations = facts.annotations,
            syntheticCause = null,
            body = body,
            supertypes = facts.supertypes,
            ownerFlags = facts.ownerFlags,
            ownerAnnotations = facts.ownerAnnotations,
            ownerVisibility = facts.ownerVisibility,
            initializes = Initialization.running(psi),
        )
    }

    private fun signatureParams(
        psi: org.jetbrains.kotlin.psi.KtDeclaration,
        facts: Facts = NO_FACTS,
    ): List<KirParam> {
        val receiverType: KtTypeReference? = when (psi) {
            is KtNamedFunction -> psi.receiverTypeReference
            is KtPropertyAccessor -> (psi.parent as? KtProperty)?.receiverTypeReference
            else -> null
        }
        val params = mutableListOf<KirParam>()
        var index = 0
        val hasDispatch = containerChain(psi).isNotEmpty() || receiverType != null
        if (hasDispatch) {
            params.add(KirParam("%${index++}", "this", null, receiver = true))
        }
        val valueParameters = when (psi) {
            is org.jetbrains.kotlin.psi.KtFunction -> psi.valueParameters
            is KtPropertyAccessor -> listOfNotNull(psi.parameter)
            is org.jetbrains.kotlin.psi.KtParameter -> psi.ownerFunction?.valueParameters.orEmpty()
            else -> emptyList()
        }
        for ((position, p) in valueParameters.withIndex()) {
            params.add(
                KirParam(
                    "%${index++}",
                    p.name,
                    p.typeReference?.text,
                    receiver = false,
                    resolvedType = facts.paramTypes.getOrNull(position),
                    annotations = facts.paramAnnotations.getOrElse(position) { emptyList() },
                ),
            )
        }
        return params
    }

    /**
     * The canonical name a declaration's lowered function carries: package,
     * enclosing class chain, then the name (`<anonymous>` for an anonymous
     * `fun`, which is exactly what the collector names it). The same three
     * parts `lowerFunction` joins — kept here so a USE of a function as a
     * value can name it the way its DECLARATION is named.
     */
    internal fun nameOfFunction(psi: KtNamedFunction): String =
        qualify(psi, containerChain(psi), psi.name ?: "<anonymous>")

    /** The canonical name of a member or top-level property, which its initializer or delegate is lowered under. */
    internal fun qualifiedName(property: KtProperty): String = qualify(property, containerChain(property), property.name ?: "property")

    /**
     * The full name of a function or property. A local function, and a member
     * of a local class or an object literal, has no name of its own outside
     * its file, so it has the name its body is lowered under. Null for a local
     * variable.
     */
    internal fun nameOf(symbol: KaCallableSymbol): String? {
        val name = symbol.callableId?.asSingleFqName()?.asString()
        if (name != null && "<anonymous>" !in name) return name
        return when (val declaration = symbol.psi) {
            is KtNamedFunction -> nameOfFunction(declaration)
            is KtProperty -> if (declaration.isLocal) name else qualifiedName(declaration)
            else -> name
        }
    }

    /** The full name of a class, and for a local class the name its members are lowered under. */
    internal fun nameOf(symbol: org.jetbrains.kotlin.analysis.api.symbols.KaClassLikeSymbol): String? {
        val id = symbol.classId
        val declaration = (symbol.psi as? KtClassOrObject)?.takeIf { id == null || id.isLocal } ?: return id?.asSingleFqName()?.asString()
        return classNameOf(declaration)
    }

    /** The fully qualified name of a class, with [classSegment]'s name for an object literal. */
    internal fun classNameOf(klass: KtClassOrObject): String = qualify(klass, containerChain(klass), classSegment(klass))

    /** Package, enclosing class chain and name of something in the file of [psi]. */
    internal fun qualify(psi: PsiElement, chain: String, name: String): String {
        val pkg = (psi.containingFile as? org.jetbrains.kotlin.psi.KtFile)?.packageFqName?.asString() ?: ""
        return listOf(pkg, chain, name).filter { it.isNotEmpty() }.joinToString(".")
    }

    internal fun containerChain(psi: com.intellij.psi.PsiElement): String =
        generateSequence(psi.parent) { it.parent }
            .filterIsInstance<org.jetbrains.kotlin.psi.KtClassOrObject>()
            .toList()
            .reversed()
            .joinToString(".") { classSegment(it) }

    /**
     * The slot name for a lowered INIT block; the <init>/<clinit> choice is
     * explained at the name `when` in [lowerFunction]. A second and later
     * init block of one owner takes an ordinal suffix, so the function table
     * never carries two entries under one canonical name (the validator's
     * duplicate rule).
     */
    private fun initBlockName(initializer: org.jetbrains.kotlin.psi.KtClassInitializer): String {
        val owner = com.intellij.psi.util.PsiTreeUtil.getParentOfType(
            initializer,
            org.jetbrains.kotlin.psi.KtClassOrObject::class.java,
        )
        val body = initializer.parent as? org.jetbrains.kotlin.psi.KtClassBody
        val base = when {
            owner == null -> "<clinit>"
            // A class's init block runs inside every constructor: `<init>`
            // is the JVM's name for it, taken only when the class has no
            // synthesized primary constructor to collide with (one with
            // `val`/`var` constructor parameters). Objects and companions
            // run their init blocks in the static initializer.
            owner is org.jetbrains.kotlin.psi.KtClass &&
                owner.primaryConstructor?.valueParameters?.any { it.hasValOrVar() } != true ->
                "<init>"

            else -> "<clinit>"
        }
        val index = body?.children?.filterIsInstance<org.jetbrains.kotlin.psi.KtClassInitializer>()
            ?.indexOf(initializer) ?: -1
        return if (index > 0) "$base${index + 1}" else base
    }

    /**
     * The name a class contributes to a canonical name. An object EXPRESSION
     * (`object : Writer { ... }`) declares no name, and `<anonymous>` — the
     * placeholder every earlier phase used — is not one either: two literals
     * in the same file, and an anonymous `fun` beside them, all collided on
     * it, so the members of one object could not be told from the members of
     * another and nothing could name the class a literal creates.
     *
     * The literal's POSITION names it. It is unique within a file by
     * construction, stable across runs, and readable in a KIR dump, which is
     * where these names are read.
     */
    private fun classSegment(klass: org.jetbrains.kotlin.psi.KtClassOrObject): String =
        klass.name ?: if (klass.parent is org.jetbrains.kotlin.psi.KtObjectLiteralExpression) {
            "<object@${klass.line()}:${klass.column()}>"
        } else {
            "<anonymous>"
        }

    /**
     * The fully qualified name of the class an object literal creates —
     * package, enclosing class chain, then [classSegment]'s positional name.
     * The literal's SITE and its MEMBERS must agree on it, or a call on the
     * literal names a class no function belongs to.
     */
    private fun objectLiteralType(declaration: org.jetbrains.kotlin.psi.KtObjectDeclaration): String = classNameOf(declaration)

    /**
     * The JVM name of a property accessor: `getData` / `setData` after the
     * property it belongs to. The accessor PSI node carries no name of its
     * own, and a constant placeholder made every custom accessor of one
     * class COLLIDE on the same canonical name (InsecureShop's `Prefs`
     * lowered six `Prefs.<accessor>` functions).
     */
    private fun accessorName(accessor: org.jetbrains.kotlin.psi.KtPropertyAccessor): String {
        return Accessors.nameOf(if (accessor.isGetter) "get" else "set", accessor.property.name ?: "property")
    }

    internal fun lineOf(psi: PsiElement): Int = psi.line()

    private fun com.intellij.psi.PsiElement.line(): Int {
        val file = containingFile ?: return 1
        return file.text.take(textOffset).count { it == '\n' } + 1
    }

    private fun com.intellij.psi.PsiElement.column(): Int {
        val file = containingFile ?: return 1
        val prefix = file.text.take(textOffset)
        return prefix.length - prefix.lastIndexOf('\n')
    }

    // ---- the body lowering ----------------------------------------------------------

    private class BodyLower(
        private val failures: MutableMap<String, Int>,
        private val resolveCallInfo: (KtCallElement) -> CallInfo?,
        /** Resolves a plain `a.b` selector; non-null only for synthetic Java properties. */
        private val resolvePropertyInfo: (KtNameReferenceExpression) -> CallInfo?,
        /** The lowered function's PSI: the fallback position for synthesized calls. */
        private val functionPsi: org.jetbrains.kotlin.psi.KtDeclaration,
        /** Non-null when extracted standalone lambdas land somewhere (the `lower()` run's context). */
        private val lambdaContext: LambdaContext? = null,
        /** This function's canonical name: the prefix of extracted lambda names. */
        private val enclosingCanonical: String = "",
        /** First temporary index: an extracted body starts above its enclosing body's counter. */
        tempStart: Int = 0,
    ) {

        enum class Pos { STATEMENT, NESTED }

        private var temp = tempStart
        private var counter = 1
        private val blocks = LinkedHashMap<String, MutableList<KirIns>>()
        private var currentId = "b0"

        /**
         * Every register this body has DEFINED so far (parameters, instruction
         * results, store targets). The lambda extraction reads it to decide
         * which of a lambda body's free registers are captures of the
         * enclosing scope.
         */
        private val definedRegisters = mutableSetOf<String>()

        /**
         * The `emit(x)` / `send(x)` sinks of inlined flow/channel builders,
         * innermost first. While non-empty, a receiver-less `emit`/`send`
         * call assigns its argument into the builder's value register — how
         * `flow { emit(tainted) }` puts the element's taint on the flow
         * value the downstream operator and `collect` see.
         */
        private val emitSinks = mutableListOf<String>()

        /**
         * One frame per lexically enclosing `try` with catch
         * clauses, innermost LAST. A `throw` lowered while frames are open
         * binds every frame's catch-parameter registers to the thrown value
         * (an inner throw can escape to an outer handler); a body that
         * completes with no visible `throw` seeds the parameters at the
         * dispatch edge instead, from the body's live registers.
         */
        private class TryFrame(val dispatchId: String, val catchParams: List<String>, val exitDepth: Int) {
            val bodyRegs = sortedSetOf<String>()
            var visibleThrow = false
        }

        private val tryFrames = ArrayDeque<TryFrame>()

        /** Code that runs however the code before it is left: a `finally` block, or the `close` of `use`. */
        private class Exit(val id: String) {
            /** Where the ways through this code go on, by the block for it. */
            val ways = LinkedHashMap<String, () -> Unit>()
        }

        /** The exits around the current position, innermost last. */
        private val exits = ArrayDeque<Exit>()

        /** Runs the [exits] down to [depth], and [then] what leaves the code. */
        private fun leave(depth: Int, then: () -> Unit) {
            if (exits.size <= depth) return then()
            val exit = exits.last()
            val id = newId()
            exit.ways[id] = { leave(depth, then) }
            goto(exit.id)
        }

        /** Lowers [code] of the innermost of the [exits] once, and goes on with every way that leads through it. */
        private fun lowerExit(completes: Boolean, code: () -> Unit) {
            val exit = exits.removeLast()
            startBlock(exit.id)
            code()
            if (exit.ways.isEmpty()) return
            if (terminates()) {
                startBlock()
                return
            }
            val endId = newId()
            for (id in exit.ways.keys + listOfNotNull(endId.takeIf { completes })) {
                val cond = t()
                val otherId = newId()
                emit(KirLoad(cond, KirConstant.Bool(true)))
                emit(KirBranch(cond, id, otherId))
                startBlock(otherId)
            }
            goto(if (completes) endId else exit.ways.keys.last())
            for ((id, goOn) in exit.ways) {
                startBlock(id)
                goOn()
            }
            startBlock(endId)
        }

        /** A lambda whose body is lowered in the function around it: `return@label` goes to its end. */
        private class InlinedLambda(val labels: Set<String>, val exitDepth: Int) {
            var endId: String? = null

            /** The value of the lambda by the block that gives it. */
            val values = LinkedHashMap<String, String>()
        }

        private val inlinedLambdas = ArrayDeque<InlinedLambda>()

        private fun endLambda(lambda: InlinedLambda, value: String?) {
            lambda.values[currentId] = value ?: "null-reg"
            goto(lambda.endId ?: newId().also { lambda.endId = it })
        }

        /** The names a `return` can give [lambda]: its own label, or the function it is an argument of. */
        private fun labelsOf(lambda: KtLambdaExpression): Set<String> {
            val label = (lambda.parent as? org.jetbrains.kotlin.psi.KtLabeledExpression)?.getLabelName()
            val call = com.intellij.psi.util.PsiTreeUtil.getParentOfType(lambda, KtCallExpression::class.java)
            return setOfNotNull(label, (call?.calleeExpression as? KtNameReferenceExpression)?.getReferencedName())
        }

        /** Registers defined by the throw expression currently lowering, or null. */
        private var throwArgRegs: MutableSet<String>? = null

        init {
            blocks["b0"] = mutableListOf()
        }

        val current: MutableList<KirIns> get() = blocks.getValue(currentId)

        fun t(): String = "t${temp++}"

        private fun newId(): String = "b${counter++}"

        private fun emit(ins: KirIns) {
            definedRegisters.addAll(ins.defs)
            // An enclosing try's dispatch seed reads the registers
            // its body left live, so every instruction emitted under an open
            // frame contributes its registers to that frame. The throw-site
            // binding also needs the registers its own thrown expression
            // defined — the exception OBJECT is a fresh KirNew (clean by the
            // transfer's rule); its construction ARGUMENTS are where thrown
            // taint lives (IllegalStateException(tainted)), and they are
            // captured here while that expression lowers.
            for (frame in tryFrames) frame.bodyRegs.addAll(ins.defs + ins.uses)
            throwArgRegs?.addAll(ins.defs)
            current.add(ins)
        }

        /** Continues in a fresh block; [promised] uses an id already branched to. */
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
            // The emitted block list can contain blocks no edge reaches —
            // an all-paths-returned `if/else` still starts its join block,
            // and a `try` whose body and handlers all returned still starts
            // its continuation. A block nothing reaches is not dead SOURCE
            // (the source never runs it either); it is emitted noise the KIR
            // validator rejects and the engines simply never analyse — but
            // noise that will mask a REAL unreachable block (a lowering bug)
            // the day one appears. Drop unreachable blocks here, and strip
            // their ids from phis so the remaining inputs name only real
            // predecessors. Ids stay as emitted (no renumbering): every
            // consumer that names a block by id stays stable.
            val ordered = blocks.map { (id, instructions) -> KirBlock(id, id == "b0", instructions) }
            val byId = ordered.associateBy { it.id }
            val indexOf = ordered.withIndex().associate { (i, b) -> b.id to i }
            val reachable = HashSet<String>()
            val work = ArrayDeque<String>()
            work.add("b0")
            while (work.isNotEmpty()) {
                val id = work.removeFirst()
                if (!reachable.add(id)) continue
                val block = byId[id] ?: continue
                var terminates = false
                for (ins in block.instructions) {
                    when (ins) {
                        is KirBranch -> {
                            work.add(ins.thenBlock)
                            work.add(ins.elseBlock)
                            terminates = true
                        }
                        is KirReturn, is KirThrow -> terminates = true
                        else -> {}
                    }
                }
                if (terminates) continue
                ordered.getOrNull((indexOf[id] ?: continue) + 1)?.let { work.add(it.id) }
            }
            if (reachable.size == ordered.size) {
                return KirBody(ordered)
            }
            val cleaned = ordered.filter { it.id in reachable }.map { block ->
                if (block.instructions.none { it is KirPhi }) block else KirBlock(
                    block.id,
                    block.entry,
                    block.instructions.map { ins ->
                        if (ins is KirPhi && ins.inputs.keys.any { it !in reachable }) {
                            ins.copy(inputs = ins.inputs.filterKeys { it in reachable })
                        } else {
                            ins
                        }
                    },
                )
            }
            return KirBody(cleaned)
        }

        /** A terminator is already in place; do not add a second return. */
        fun returnIfOpen() {
            if (!terminates()) emit(KirReturn(null))
        }

        fun returnValue(register: String) {
            emit(KirReturn(register))
        }

        /** `v<name> = %<n>` for every named parameter, at function entry. */
        fun bindParameters(params: List<KirParam>) {
            for (param in params) {
                val name = param.name ?: continue
                emit(KirStore("v$name", param.register))
            }
        }

        /**
         * A parameter may hold its default value, so the local holds either.
         * A literal is left out: it runs nothing and carries no taint.
         */
        fun bindDefaultValues(declared: List<org.jetbrains.kotlin.psi.KtParameter>, params: List<KirParam>) {
            for (parameter in declared) {
                val value = parameter.defaultValue?.takeIf { Initialization.isComputed(it) } ?: continue
                val default = lowerExpr(value, Pos.NESTED)
                val register = params.firstOrNull { it.name == parameter.name && !it.receiver }?.register ?: continue
                val either = t()
                emit(KirElvis(either, register, default))
                emit(KirStore("v${parameter.name}", either))
            }
        }

        /** `this.<name> = <name>`, the store a `val` or `var` constructor parameter stands for. */
        fun storeField(name: String) {
            emit(KirFieldSet("vthis", AccessPath.field("vthis", name), "v$name"))
        }

        /**
         * A superclass constructor call or `this(...)`: the constructor runs
         * on the object under construction, so it is a call on `this` that
         * names the constructor and not a second allocation.
         */
        fun callConstructor(psi: KtCallElement) {
            val info = resolveCallInfo(psi)
            val owner = info?.constructedClass
            if (owner == "kotlin.Any" || owner == "java.lang.Object") return
            val args = arguments(psi, info)
            if (owner != null) {
                emit(KirCall(t(), KirCallee("$owner.<init>", info.descriptor, CallKind.VIRTUAL), "vthis", args, line = psi.line()))
                return
            }
            val name = (psi as? org.jetbrains.kotlin.psi.KtSuperTypeCallEntry)?.typeAsUserType?.referencedName ?: return
            val imported = importedClassNames(psi.containingKtFile, name)
            emit(KirDynamicCall(t(), name, null, args, line = psi.line(), importedCallees = imported))
        }

        /** The construction of an enum entry with the arguments the entry has. */
        fun constructEntry(psi: org.jetbrains.kotlin.psi.KtEnumEntry): String {
            val call = psi.initializerList?.initializers?.firstNotNullOfOrNull { it as? KtCallElement }
            val info = call?.let { resolveCallInfo(it) }
            val args = call?.let { arguments(it, info) }.orEmpty()
            val enumClass = (psi.parent?.parent as? KtClassOrObject)?.let { classNameOf(it) } ?: "<constructor>"
            val entry = t()
            emit(KirCall(entry, KirCallee(enumClass, info?.descriptor, CallKind.CONSTRUCTOR), null, args, line = psi.line()))
            // An entry with a body is an instance of a class of its own.
            if (psi.body != null) emit(KirNew(entry, classNameOf(psi), args, line = psi.line()))
            return entry
        }

        /** Written arguments lowered in source order and placed in parameter order. */
        private fun arguments(psi: KtCallElement, info: CallInfo?, leading: Int = 0): List<String> {
            val written = psi.valueArguments.mapNotNull { arg ->
                arg.getArgumentExpression()?.let { it to lowerExpr(it, Pos.NESTED) }
            }
            return placeArguments(written, info, leading)
        }

        /**
         * The value a property gets from its delegate: `provideDelegate` runs
         * once, then `getValue` for a read and `setValue` for a write.
         */
        fun lowerDelegate(psi: KtProperty): String {
            val calls = psi.delegate?.let { lambdaContext?.resolveDelegate?.invoke(it) }
            fun call(callee: KirCallee?, receiver: String): String {
                val result = t()
                emit(
                    if (callee != null) {
                        KirCall(result, callee, receiver, emptyList(), line = psi.line())
                    } else {
                        KirDynamicCall(result, "getValue", receiver, emptyList(), line = psi.line())
                    },
                )
                return result
            }
            val written = psi.delegateExpression?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            val delegate = calls?.provide?.let { call(it, written) } ?: written
            val value = call(calls?.get, delegate)
            calls?.set?.let { call(it, delegate) }
            return value
        }

        /**
         * A DESTRUCTURED lambda parameter — `{ (key, value) -> ... }` — binds
         * no name of its own, so [bindParameters] had nothing to store and
         * every read of `key` or `value` in the body became a register
         * nothing defines: the component carrying the taint was lost at the
         * destructuring and the flow died, while every other lambda spelling
         * in the gallery was found.
         *
         * The desugaring is the one the `for` loop already uses — `componentN`
         * calls on the parameter — placed at the top of the body, which is
         * where the compiler places it.
         */
        fun bindDestructuredParameters(psi: KtLambdaExpression, params: List<KirParam>) {
            for ((index, declared) in psi.valueParameters.withIndex()) {
                val entries = declared.destructuringDeclaration?.entries ?: continue
                if (params.getOrNull(index) == null) continue
                // `bindParameters` has already stored the synthetic name,
                // so the components read the same local any named parameter
                // would be read through.
                val register = "v\$destructured$index"
                bindComponents(entries, register, line = null)
            }
        }

        /** `val (a, b) = value`: every named entry is a `componentN` call. A `_` calls nothing. */
        private fun bindComponents(entries: List<org.jetbrains.kotlin.psi.KtDestructuringDeclarationEntry>, value: String, line: Int?) {
            entries.forEachIndexed { index, entry ->
                val name = entry.name?.takeUnless { it == "_" } ?: return@forEachIndexed
                val standard = KirCallee("kotlin.component${index + 1}", null, CallKind.EXTENSION)
                val info = operators(entry)[OperatorRole.OPERATION]
                emit(KirStore("v$name", operatorCall(info, standard, value, emptyList(), line ?: entry.line(), entry.line())))
            }
        }

        private fun operators(psi: KtElement): Map<OperatorRole, CallInfo> = lambdaContext?.resolveOperators?.invoke(psi).orEmpty()

        /**
         * One call that an operator or a loop makes. A function of the
         * project or of a library is called by its own name. For one of the
         * standard library, and for one that is not known, the call has the
         * name the models use, [standard].
         *
         * The operands of an operator reach its result, whatever the body of
         * a workspace function shows, except for a function that answers a
         * question about them.
         */
        private fun operatorCall(
            info: CallInfo?,
            standard: KirCallee,
            receiver: String?,
            args: List<String>,
            line: Int = io.cdxgen.kosi.kir.KIR_NO_LINE,
            calleeLine: Int = line,
        ): String {
            val name = standard.fqn.substringAfterLast('.')
            if (info == null) lambdaContext?.unresolvedOperators?.add(name)
            val own = info?.let { ownFunction(it) }
            if (own == null) {
                val reg = t()
                emit(KirCall(reg, standard, receiver, args, line = line))
                return reg
            }
            val reg = callOwn(own, info, receiver, args, calleeLine)
            val declaredHere = info.symbol.origin.let {
                it == org.jetbrains.kotlin.analysis.api.symbols.KaSymbolOrigin.SOURCE ||
                    it == org.jetbrains.kotlin.analysis.api.symbols.KaSymbolOrigin.SOURCE_MEMBER_GENERATED
            }
            if (!declaredHere || name in QUESTIONS) return reg
            return anyOf(listOfNotNull(reg, receiver) + args)
        }

        private fun callOwn(callee: KirCallee, info: CallInfo, receiver: String?, args: List<String>, line: Int): String {
            val reg = t()
            emit(KirCall(reg, callee, receiver, args, line = line))
            if (info.isSuspend) emit(KirSuspendPoint(reg))
            return reg
        }

        /**
         * A value that may hold what any of [values] holds. The casts keep it
         * from having their types: `a + b` need not be of the class of `a` or
         * `b`, and a call on it may run any implementation.
         */
        private fun anyOf(values: List<String>): String = values.map { value ->
            t().also { emit(KirCast(it, value, "T", checked = false)) }
        }.reduce { value, other ->
            t().also { emit(KirElvis(it, value, other)) }
        }

        /** The callee of an operator that the project or a library declares, or null for the standard library. */
        private fun ownFunction(info: CallInfo): KirCallee? {
            val symbol = info.symbol
            val fqn = nameOf(symbol) ?: return null
            if (isStandard(fqn)) return null
            return KirCallee(fqn, info.descriptor, operatorKind(symbol, fqn))
        }

        /** An operator that is a member may have several implementations, one that is an extension has one. */
        private fun operatorKind(symbol: KaCallableSymbol, fqn: String): CallKind =
            if (!isStandard(fqn) && (symbol.callableId == null || symbol.callableId?.classId != null)) CallKind.VIRTUAL else CallKind.OPERATOR

        /** True for a member that a subclass can override. */
        private fun isOverridable(symbol: KaCallableSymbol): Boolean =
            symbol.modality != org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.FINAL &&
                (symbol.callableId?.classId != null || com.intellij.psi.util.PsiTreeUtil.getParentOfType(symbol.psi, org.jetbrains.kotlin.psi.KtDeclaration::class.java) is KtClassOrObject)

        /** `javax` is also the package of libraries. */
        private fun isStandard(fqn: String): Boolean = Classification.isStdlib(fqn) && !fqn.startsWith("javax.")

        fun fail(construct: String) {
            failures[construct] = (failures[construct] ?: 0) + 1
        }

        // ---- statements ----

        fun lowerStatement(psi: KtExpression) {
            when (psi) {
                is KtBlockExpression -> for (s in psi.statements) lowerStatement(s)
                is KtProperty -> lowerPropertyDeclaration(psi)
                is org.jetbrains.kotlin.psi.KtDestructuringDeclaration -> lowerDestructuring(psi)
                is KtReturnExpression -> {
                    val value = psi.returnedExpression?.let { lowerExpr(it, Pos.NESTED) }
                    val lambda = psi.getLabelName()?.let { label -> inlinedLambdas.lastOrNull { label in it.labels } }
                    leave(lambda?.exitDepth ?: 0) { if (lambda != null) endLambda(lambda, value) else emit(KirReturn(value)) }
                }
                is KtThrowExpression -> {
                    throwArgRegs = sortedSetOf()
                    val value = psi.thrownExpression?.let { lowerExpr(it, Pos.NESTED) } ?: throwNull()
                    val argRegs = throwArgRegs?.toList() ?: emptyList()
                    throwArgRegs = null
                    // Bind the exception registers of every enclosing
                    // try to what this throw threw. The binding is a dynamic
                    // call over the thrown register AND its construction
                    // arguments: `throw RuntimeException(userInput)` puts no
                    // fact on the fresh object's register (KirNew clears it),
                    // but the exception CARRIES its arguments — the message is
                    // the argument — so a may-analysis must let argument taint
                    // reach the handler's parameter. A clean throw binds clean
                    // registers and the handler's sink stays silent.
                    if (tryFrames.isNotEmpty()) {
                        val exc = t()
                        emit(KirDynamicCall(exc, THROWN_EXCEPTION, value, argRegs, line = psi.line()))
                        // INNERMOST frame gets the CFG edge (one terminator
                        // per block): the throw reaches its handlers
                        // directly. OUTER frames get only the parameter
                        // store — their handlers are reached through the
                        // outer body's own may-edges, and the bound state
                        // travels with them; and the outer seed stays armed,
                        // because the throw is not ITS body's direct value.
                        val innermost = tryFrames.last()
                        innermost.visibleThrow = true
                        for (frame in tryFrames) {
                            for (name in frame.catchParams) emit(KirStore("v$name", exc))
                        }
                        // The throw itself becomes the exceptional edge: a
                        // KirThrow terminates its block with no successor,
                        // and inside a guarded body the throw's DESTINATION
                        // is exactly the dispatch chain. The may-edge carries
                        // the freshly bound parameters; a fresh block absorbs
                        // any (source-dead) trailing statements, and the
                        // dead-block elimination drops it when empty.
                        leave(innermost.exitDepth) { goto(innermost.dispatchId) }
                        startBlock()
                    } else {
                        leave(0) { emit(KirThrow(value)) }
                    }
                }
                is KtBreakExpression -> {
                    val target = loopExits.lastOrNull() ?: run { fail("break"); return }
                    leave(target.exitDepth) { goto(target.id) }
                }
                is KtContinueExpression -> {
                    val target = loopContinues.lastOrNull() ?: run { fail("continue"); return }
                    leave(target.exitDepth) { goto(target.id) }
                }
                is KtForExpression -> lowerFor(psi)
                is KtWhileExpression -> lowerWhile(psi)
                is KtDoWhileExpression -> lowerDoWhile(psi)
                is KtIfExpression -> lowerIfStatement(psi)
                is KtWhenExpression -> lowerWhen(psi, wantValue = false)
                is KtTryExpression -> lowerTry(psi)
                else -> lowerExpr(psi, Pos.STATEMENT)
            }
        }

        /** A block that `break` or `continue` leads to, and how many of the [exits] are around the loop. */
        private class LoopTarget(val id: String, val exitDepth: Int)

        private val loopExits = ArrayDeque<LoopTarget>()
        private val loopContinues = ArrayDeque<LoopTarget>()

        /**
         * Inlined bodies of `apply`/`run`/`with` run with the scope
         * function's receiver bound as `this`: member reads and writes inside
         * the lambda target the receiver register, not the enclosing
         * function's `this`. Stacked so nested scope functions restore the
         * outer binding when their body ends.
         */
        private val thisOverrides = ArrayDeque<String>()

        /**
         * The register each lambda's implicit receiver is bound to while its
         * body is lowered: an inlined `apply`/`run`/`with` body's receiver,
         * an inlined builder's builder, or `vthis` for an extracted
         * extension lambda (renamed to its `%r0` afterwards). A bare call
         * whose resolved implicit receiver is one of these lambdas is made
         * on that register (see [CallInfo.implicitLambdaReceiver]).
         */
        private val lambdaReceivers = HashMap<org.jetbrains.kotlin.psi.KtFunctionLiteral, String>()

        fun bindLambdaReceiver(literal: org.jetbrains.kotlin.psi.KtFunctionLiteral, register: String) {
            lambdaReceivers[literal] = register
        }

        // The implicit receiver register is the ENTRY PARAMETER STORE (`v$this`
        // from bindParameters) — not a distinct "v this" register nothing
        // ever defines: with the old name, member reads and writes on the
        // implicit receiver never saw the receiver's state, and a member
        // function's own parameters never reached its fields.
        private fun currentThis(): String = thisOverrides.lastOrNull() ?: "vthis"

        private fun throwNull(): String {
            val reg = t()
            emit(KirNew(reg, "kotlin.NullPointerException", emptyList()))
            return reg
        }

        private fun lowerPropertyDeclaration(psi: KtProperty) {
            val register = "v${psi.name ?: "local$temp"}"
            when {
                psi.hasDelegate() -> emit(KirStore(register, lowerDelegate(psi)))
                psi.initializer != null -> {
                    // A property declaration is a statement: `?:` and `?.` in
                    // the initializer join through the CFG like any other.
                    val value = lowerExpr(psi.initializer!!, Pos.STATEMENT)
                    emit(KirStore(register, value))
                }
                else -> {
                    // lateinit / abstract / open-with-override: declared
                    // elsewhere; the local simply starts null here.
                    val reg = t()
                    emit(KirLoad(reg, KirConstant.Null))
                    emit(KirStore(register, reg))
                }
            }
        }

        /** `val (a, b) = pair` -> componentN calls (§4). */
        private fun lowerDestructuring(psi: org.jetbrains.kotlin.psi.KtDestructuringDeclaration) {
            val value = psi.initializer?.let { lowerExpr(it, Pos.NESTED) } ?: run { fail("destructuring"); return }
            bindComponents(psi.entries, value, psi.line())
        }

        private fun lowerFor(psi: KtForExpression) {
            // `for (x in xs) BODY` -> iterator/hasNext/next (§4).
            val iterated = psi.loopRange?.let { lowerExpr(it, Pos.NESTED) } ?: run { fail("for"); return }
            val calls = operators(psi)
            fun step(role: OperatorRole, name: String, receiver: String) = operatorCall(
                calls[role], KirCallee("kotlin.collections.$name", null, CallKind.EXTENSION), receiver, emptyList(), psi.line(),
            )
            val iterator = step(OperatorRole.ITERATOR, "iterator", iterated)
            val headerId = newId()
            val bodyId = newId()
            val exitId = newId()
            // The iterator call stays in the entry block (executed once);
            // the header block carries hasNext + the loop branch.
            startBlock(headerId)
            val hasNext = step(OperatorRole.HAS_NEXT, "hasNext", iterator)
            emit(KirBranch(hasNext, bodyId, exitId))
            startBlock(bodyId)
            val next = step(OperatorRole.NEXT, "next", iterator)
            val loopParameter = psi.loopParameter
            val destructuring = psi.destructuringDeclaration
            if (destructuring != null) {
                // Destructuring -> componentN calls (§4).
                bindComponents(destructuring.entries, next, psi.line())
            } else if (loopParameter?.name != null) {
                emit(KirStore("v${loopParameter.name}", next))
            }
            loopExits.addLast(LoopTarget(exitId, exits.size))
            loopContinues.addLast(LoopTarget(headerId, exits.size))
            psi.body?.let { lowerStatement(it) }
            loopContinues.removeLast()
            loopExits.removeLast()
            goto(headerId)
            startBlock(exitId)
        }

        private fun lowerWhile(psi: KtWhileExpression) {
            val headerId = newId()
            goto(headerId)
            startBlock(headerId)
            val cond = psi.condition?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            val bodyId = newId()
            val exitId = newId()
            emit(KirBranch(cond, bodyId, exitId))
            startBlock(bodyId)
            loopExits.addLast(LoopTarget(exitId, exits.size))
            loopContinues.addLast(LoopTarget(headerId, exits.size))
            psi.body?.let { lowerStatement(it) }
            loopContinues.removeLast()
            loopExits.removeLast()
            goto(headerId)
            startBlock(exitId)
        }

        private fun lowerDoWhile(psi: KtDoWhileExpression) {
            val bodyId = newId()
            val condId = newId()
            val exitId = newId()
            goto(bodyId)
            startBlock(bodyId)
            loopExits.addLast(LoopTarget(exitId, exits.size))
            loopContinues.addLast(LoopTarget(condId, exits.size))
            psi.body?.let { lowerStatement(it) }
            loopContinues.removeLast()
            loopExits.removeLast()
            goto(condId)
            startBlock(condId)
            val cond = psi.condition?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            emit(KirBranch(cond, bodyId, exitId))
            startBlock(exitId)
        }

        private fun lowerIfStatement(psi: KtIfExpression) {
            lowerIf(psi, wantValue = false)
        }

        /**
         * `if` lowering: branch, arms, join; with a value the join carries a
         * phi over the arm results (`?:` uses the same shape).
         */
        private fun lowerIf(psi: KtIfExpression, wantValue: Boolean): String? {
            val cond = psi.condition?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            val thenId = newId()
            val elseId = newId()
            val joinId = newId()
            emit(KirBranch(cond, thenId, elseId))
            startBlock(thenId)
            val thenResult = psi.then?.let { lowerExpr(it, if (wantValue) Pos.NESTED else Pos.STATEMENT) }
            goto(joinId)
            startBlock(elseId)
            val elseResult = psi.`else`?.let { lowerExpr(it, if (wantValue) Pos.NESTED else Pos.STATEMENT) }
            goto(joinId)
            startBlock(joinId)
            if (wantValue) {
                val phi = t()
                emit(
                    KirPhi(
                        phi,
                        buildMap {
                            put(thenId, thenResult ?: "null-reg")
                            put(elseId, elseResult ?: "null-reg")
                        },
                    ),
                )
                return phi
            }
            return null
        }

        private fun lowerWhen(psi: KtWhenExpression, wantValue: Boolean): String? {
            // Condition blocks chain: entry i's checks live in the block the
            // previous entry's branch jumped to for "no match"; a match goes
            // to that entry's body, which rejoins at the end.
            val subject = psi.subjectExpression?.let { lowerExpr(it, Pos.NESTED) }
            val joinId = newId()
            val arms = mutableListOf<Pair<String, String>>() // body block -> result register
            val bodyIds = psi.entries.map { newId() }
            psi.entries.forEachIndexed { index, entry ->
                val bodyId = bodyIds[index]
                val nextId = if (index == psi.entries.lastIndex) joinId else newId()
                val cond = if (entry.isElse) {
                    val cond = t()
                    emit(KirLoad(cond, KirConstant.Bool(true)))
                    cond
                } else {
                    entry.conditions.fold(null as String?) { acc, condition ->
                        val matched = when (condition) {
                            is org.jetbrains.kotlin.psi.KtWhenConditionWithExpression -> {
                                val expected = condition.expression?.let { lowerExpr(it, Pos.NESTED) } ?: run {
                                    val reg = t()
                                    emit(KirLoad(reg, KirConstant.Null))
                                    reg
                                }
                                if (subject != null) {
                                    val own = operators(condition)[OperatorRole.OPERATION]?.takeUnless { isNull(condition.expression) }
                                    val callee = own?.let { ownFunction(it) }
                                    if (callee != null) {
                                        callOwn(callee, own, subject, listOf(expected), condition.line())
                                    } else {
                                        val call = t()
                                        emit(
                                            KirCall(
                                                call,
                                                KirCallee("kotlin.equals", null, CallKind.STATIC),
                                                null,
                                                listOf(subject, expected),
                                                line = psi.line(),
                                            ),
                                        )
                                        call
                                    }
                                } else {
                                    expected
                                }
                            }
                            is org.jetbrains.kotlin.psi.KtWhenConditionIsPattern -> {
                                val check = t()
                                emit(
                                    KirTypeCheck(
                                        check,
                                        subject ?: "null-reg",
                                        condition.typeReference?.text ?: "unknown",
                                    ),
                                )
                                check
                            }
                            is org.jetbrains.kotlin.psi.KtWhenConditionInRange -> {
                                val range = condition.rangeExpression?.let { lowerExpr(it, Pos.NESTED) }
                                operatorCall(
                                    operators(condition)[OperatorRole.OPERATION],
                                    KirCallee("kotlin.collections.contains", null, CallKind.EXTENSION),
                                    range,
                                    listOfNotNull(subject),
                                    psi.line(),
                                    condition.line(),
                                )
                            }
                            else -> {
                                fail("when-condition")
                                null
                            }
                        }
                        acc ?: matched
                    } ?: run {
                        val cond = t()
                        emit(KirLoad(cond, KirConstant.Bool(true)))
                        cond
                    }
                }
                emit(KirBranch(cond, bodyId, nextId))
                startBlock(bodyId)
                val result = entry.expression?.let { lowerExpr(it, Pos.NESTED) } ?: "null-reg"
                arms.add(bodyId to result)
                goto(joinId)
                startBlock(nextId)
            }
            // The join phi is the when's value; statement-form whens just
            // fall through.
            if (wantValue) {
                val phi = t()
                emit(KirPhi(phi, arms.ifEmpty { listOf(joinId to "null-reg") }.toMap()))
                return phi
            }
            return null
        }

        private fun lowerTry(psi: KtTryExpression) {
            // try body, one catch path per clause, finally last — the shape
            // `use` lowering produces directly and source try lowers into.
            //
            // the CFG has no exceptional-edge instruction, so catch
            // handlers lowered as standalone blocks had NO incoming edge at
            // all — structurally unreachable, never analysed, and taint
            // through them silently dropped (InsecureShop's
            // `catch (e) { throw RuntimeException(e) }` and
            // `catch (e: Exception) { return null }` were dead code to the
            // engine). The fix is an explicit may-edge into a DISPATCH CHAIN
            // over the handlers: any call in the try body may throw, and
            // which handler runs depends on the exception's type, which the
            // KIR cannot express — so every handler is reachable from the
            // chain and no handler flows into another (running h1 to
            // completion does not run h2). Two may-edges feed the chain:
            // from the try body's ENTRY (a throw at the first call carries
            // the pre-body state; the only edge possible when the body ends
            // terminated) and from the body's open END (a throw at the last
            // call; over-approximates mid-body throws — conservative for a
            // may-analysis). The transfer treats a branch's two arms as
            // may-successors without evaluating the condition, so a
            // true-condition branch is exactly this may-edge.
            val finallyId = newId()
            val catches = psi.catchClauses
            val finally = psi.finallyBlock?.finalExpression
            if (finally != null) exits.addLast(Exit(finallyId))
            // False when the body and the handlers all return or throw.
            var completes = false
            if (catches.isEmpty()) {
                psi.tryBlock?.let { lowerStatement(it) }
                completes = !terminates()
                goto(finallyId)
            } else {
                val dispatchId = newId()
                val bodyId = newId()
                // ENTRY fork: continue into the body, or (may-)throw now.
                val entryCond = t()
                emit(KirLoad(entryCond, KirConstant.Bool(true)))
                emit(KirBranch(entryCond, bodyId, dispatchId))
                startBlock(bodyId)
                // The handler's own PARAMETER is a value a handler is
                // written to read, and until now it existed nowhere in the KIR —
                // `catch (e: Exception)` read `e` as a FIELD on `this`. The
                // parameter is bound on the dispatch chain's edge in two shapes:
                // at a VISIBLE `throw` site the thrown register (and its
                // construction arguments) flows into every enclosing handler's
                // parameter register (see the KtThrowExpression arm); where NO
                // throw is visible the body may still throw implicitly (a
                // platform call failing), and the exception object is modelled as
                // an UNKNOWN value that inherits whatever taint the body left
                // live on the dispatch edge — tainted-if-the-body-was, the same
                // sound-leaning default an unresolved call gets, and clean when
                // the body was clean (a handler for a clean body must not
                // report). A visible CLEAN throw suppresses the seed: the thrown
                // value is then known, and blanket body-taint would report flows
                // the guarded code cannot produce.
                val frame = TryFrame(dispatchId, catches.mapNotNull { it.catchParameter?.name }.distinct(), exits.size)
                tryFrames.addLast(frame)
                psi.tryBlock?.let { lowerStatement(it) }
                tryFrames.removeLast()
                // END fork, only when the body's last block is still open.
                if (!terminates()) {
                    completes = true
                    val endCond = t()
                    emit(KirLoad(endCond, KirConstant.Bool(true)))
                    emit(KirBranch(endCond, finallyId, dispatchId))
                }
                // The dispatch chain: one block per handler step, each
                // branching to its handler and to the next step. The seed
                // (no visible throw) is emitted at the head of the chain,
                // where both may-edges join, so it reads the union of the
                // try-entry and try-end states.
                startBlock(dispatchId)
                if (!frame.visibleThrow) {
                    for (name in frame.catchParams) {
                        val exc = t()
                        emit(
                            KirDynamicCall(
                                exc,
                                THROWN_EXCEPTION,
                                null,
                                frame.bodyRegs.filter { it != "v$name" }.sorted(),
                            ),
                        )
                        emit(KirStore("v$name", exc))
                    }
                }
                var step = dispatchId
                for ((index, catch) in catches.withIndex()) {
                    val handlerId = newId()
                    startBlock(step)
                    val cond = t()
                    if (index == catches.lastIndex) {
                        emit(KirLoad(cond, KirConstant.Bool(true)))
                        emit(KirBranch(cond, handlerId, handlerId))
                    } else {
                        val nextStep = newId()
                        emit(KirLoad(cond, KirConstant.Bool(true)))
                        emit(KirBranch(cond, handlerId, nextStep))
                        step = nextStep
                    }
                    startBlock(handlerId)
                    catch.catchBody?.let { lowerStatement(it) }
                    if (!terminates()) completes = true
                    goto(finallyId)
                }
            }
            if (finally != null) lowerExit(completes) { lowerStatement(finally) } else startBlock(finallyId)
        }

        // ---- expressions ----

        fun lowerExpr(psi: KtExpression, pos: Pos): String = when (psi) {
            is KtConstantExpression -> constant(psi)
            is KtStringTemplateExpression -> stringTemplate(psi)
            is org.jetbrains.kotlin.psi.KtParenthesizedExpression -> psi.expression?.let { lowerExpr(it, pos) } ?: run { fail("paren"); unknown(psi) }
            is KtBlockExpression -> blockValue(psi)
            is KtIfExpression -> lowerIf(psi, wantValue = true) ?: unknown(psi)
            is KtWhenExpression -> lowerWhen(psi, wantValue = true) ?: unknown(psi)
            is KtBinaryExpression -> binary(psi, pos)
            is org.jetbrains.kotlin.psi.KtBinaryExpressionWithTypeRHS -> typeCast(psi)
            is org.jetbrains.kotlin.psi.KtPostfixExpression -> postfix(psi)
            is org.jetbrains.kotlin.psi.KtPrefixExpression -> prefix(psi)
            is KtDotQualifiedExpression -> dotChain(psi)
            is KtSafeQualifiedExpression -> safeCall(psi)
            is KtCallExpression -> call(psi)
            is KtThisExpression -> thisReg()
            is org.jetbrains.kotlin.psi.KtSuperExpression -> "v super"
            is KtLambdaExpression -> lambda(psi)
            is org.jetbrains.kotlin.psi.KtAnnotatedExpression -> psi.baseExpression?.let { lowerExpr(it, pos) } ?: unknown(psi)
            is org.jetbrains.kotlin.psi.KtClassLiteralExpression -> {
                // `Foo::class` carries evidence, not computation: a named
                // constant keeps the reference visible without pretending to
                // model class objects.
                val reg = t()
                emit(KirLoad(reg, KirConstant.Str("kclass ${psi.receiverExpression?.text ?: psi.text}")))
                reg
            }
            is org.jetbrains.kotlin.psi.KtCallableReferenceExpression -> {
                // The RESOLVED target, not the source text. A reference is
                // a function value whose target is known at its allocation
                // site — which is exactly what the invoke-bind channel
                // needs to carry taint through it — and naming it `::sink`
                // made that channel unreachable for every reference
                // spelling in the language. The text survives as the
                // fallback so an unresolvable reference is still visible as
                // a function value rather than vanishing.
                val reg = t()
                // `Task()::run` makes the object where the reference is written.
                psi.receiverExpression?.takeIf { com.intellij.psi.util.PsiTreeUtil.findChildOfType(it, KtCallExpression::class.java, false) != null }
                    ?.let { lowerExpr(it, Pos.NESTED) }
                emit(KirLambda(reg, lambdaContext?.resolveReference?.invoke(psi) ?: psi.text, emptyList()))
                reg
            }
            is KtNamedFunction -> {
                // A local or anonymous function at value position: its body
                // lowers as its own KIR function (collectFunctionLikes
                // visits it), and the use site must name it the way that
                // function is NAMED — package-qualified, container chain and
                // all. The bare `sink` / `<local-fun>` written here before
                // matched no function in any table, so an anonymous `fun`
                // and a `::reference` were function values pointing at
                // nothing (the sweep).
                val reg = t()
                emit(KirLambda(reg, nameOfFunction(psi), emptyList()))
                reg
            }
            is KtProperty -> {
                // A property at value position (last statement of an inlined
                // lambda): lower the declaration, the value is the local.
                lowerPropertyDeclaration(psi)
                "v${psi.name ?: "local$temp"}"
            }
            is KtObjectLiteralExpression -> {
                // An anonymous object IS an object. The site used to lower to
                // `load "object <Writer>"` — a STRING — so nothing typed the
                // register, no allocation existed for the receiver-type
                // narrowing to see, and a call on the literal resolved to
                // nothing at all. Its members lowered fully formed the whole
                // time (`overrides`, `supertypes`, a real body); what was
                // missing was the value they belong to.
                val declaration = psi.objectDeclaration
                val reg = t()
                if (declaration == null) {
                    emit(KirLoad(reg, KirConstant.Str("object <>")))
                }
                declaration?.let { lowerObjectLiteral(it, reg, psi.line()) }
                reg
            }
            is KtIsExpression -> {
                val value = lowerExpr(psi.leftHandSide, Pos.NESTED)
                val check = t()
                emit(KirTypeCheck(check, value, psi.typeReference?.text ?: "unknown"))
                check
            }
            is KtNameReferenceExpression -> reference(psi)
            is org.jetbrains.kotlin.psi.KtArrayAccessExpression -> arrayAccess(psi)
            is KtReturnExpression, is KtThrowExpression, is KtBreakExpression, is KtContinueExpression -> {
                // A control-flow statement at a value position (an inlined
                // lambda arm): the function's control flow leaves, the
                // position yields no value.
                lowerStatement(psi)
                "null-reg"
            }
            is KtForExpression, is KtWhileExpression, is KtDoWhileExpression, is KtTryExpression -> {
                // Loop/try at value position (inlined lambda arm).
                lowerStatement(psi)
                "null-reg"
            }
            is org.jetbrains.kotlin.psi.KtLabeledExpression -> {
                // The label decorates a loop/block; the KIR's explicit edges
                // already carry what the label named.
                psi.baseExpression?.let { lowerStatement(it) }
                "null-reg"
            }
            is org.jetbrains.kotlin.psi.KtClass -> {
                // A local class: members lower as their own functions; the
                // site names the class.
                val reg = t()
                emit(KirLoad(reg, KirConstant.Str("local class ${psi.name ?: "<anonymous>"}")))
                reg
            }
            else -> {
                fail("expression:${psi.javaClass.simpleName}")
                unknown(psi)
            }
        }

        /** A block at value position: its statements, then the last value. */
        private fun blockValue(psi: KtBlockExpression): String {
            val statements = psi.statements
            if (statements.isEmpty()) return unknown(psi)
            for (statement in statements.dropLast(1)) lowerStatement(statement)
            return lowerExpr(statements.last(), Pos.NESTED)
        }

        /** `as` / `as?` -> Cast (§4's cast family). The operation reference's
         *  text is `as` or `as?` on every PSI build. */
        private fun typeCast(psi: org.jetbrains.kotlin.psi.KtBinaryExpressionWithTypeRHS): String {
            val value = lowerExpr(psi.left, Pos.NESTED)
            val reg = t()
            val safe = psi.operationReference.text == "as?"
            emit(KirCast(reg, value, psi.right?.text ?: "unknown", checked = !safe))
            return reg
        }

        private fun unary(psi: org.jetbrains.kotlin.psi.KtUnaryExpression, name: String, operand: String): String = operatorCall(
            operators(psi)[OperatorRole.OPERATION],
            KirCallee("kotlin.$name", null, CallKind.OPERATOR),
            operand,
            emptyList(),
            psi.line(),
            psi.operationReference.line(),
        )

        /** Unary `-`/`+`/`!`/`++`/`--` -> named calls. */
        private fun prefix(psi: org.jetbrains.kotlin.psi.KtPrefixExpression): String {
            val base = psi.baseExpression?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            val name = when (psi.operationToken) {
                KtTokens.PLUS -> "unaryPlus"
                KtTokens.MINUS -> "unaryMinus"
                KtTokens.EXCL -> "not"
                KtTokens.PLUSPLUS -> "inc"
                KtTokens.MINUSMINUS -> "dec"
                else -> {
                    fail("prefix:${psi.operationToken}")
                    return base
                }
            }
            return unary(psi, name, base)
        }

        /**
         * A Kotlin integer literal's VALUE: decimal, hex and binary, with
         * the underscores and the `L`/`u`/`U` suffixes Kotlin allows. A
         * literal that does not parse stays its source text (a Str), which
         * is what every integer literal used to be — losing the digits to a
         * silent 0 would be worse than the untyped form it replaces.
         */
        private fun parseInteger(text: String): KirConstant {
            val cleaned = text.replace("_", "").removeSuffix("L").removeSuffix("u").removeSuffix("U")
            val value = when {
                cleaned.startsWith("0x") || cleaned.startsWith("0X") -> cleaned.drop(2).toLongOrNull(16)
                cleaned.startsWith("0b") || cleaned.startsWith("0B") -> cleaned.drop(2).toLongOrNull(2)
                else -> cleaned.toLongOrNull()
            }
            return value?.let { KirConstant.IntConst(it) } ?: KirConstant.Str(text)
        }

        private fun constant(psi: KtConstantExpression): String {
            val reg = t()
            // A KtConstantExpression's element type is its NODE type
            // (KtNodeTypes.INTEGER_CONSTANT, ..., NULL) — never the lexer
            // TOKEN (KtTokens.INTEGER_LITERAL, ...). Matching tokens here
            // meant every arm missed and every literal lowered through the
            // `else`: `5`, `true` and `null` all became KirConstant.Str of
            // their source TEXT, so the typed constants were unreachable and
            // a null literal was indistinguishable from the string "null"
            // (a later review). The distinction is not cosmetic: the contract
            // DSL's `security = null` is the ABSENCE of a requirement, and
            // it read as a value.
            val constant = when (psi.node.elementType) {
                KtNodeTypes.INTEGER_CONSTANT -> parseInteger(psi.text)
                KtNodeTypes.FLOAT_CONSTANT ->
                    KirConstant.FloatConst(psi.text.removeSuffix("f").removeSuffix("F").toDoubleOrNull() ?: 0.0)
                KtNodeTypes.BOOLEAN_CONSTANT -> KirConstant.Bool(psi.text == "true")
                KtNodeTypes.NULL -> KirConstant.Null
                else -> KirConstant.Str(psi.text)
            }
            emit(KirLoad(reg, constant))
            return reg
        }

        /** The text of [value]: what it holds itself, and what a `toString` of the project makes of it. */
        private fun textOf(psi: KtExpression, value: String): String {
            val callee = lambdaContext?.resolveText?.invoke(psi) ?: return value
            val text = t()
            emit(KirCall(text, callee, value, emptyList(), line = psi.line()))
            return t().also { emit(KirStringConcat(it, listOf(value, text))) }
        }

        private fun stringTemplate(psi: KtStringTemplateExpression): String {
            // String template -> StringConcat (§4); all-literal templates stay a Load.
            val parts = psi.entries.mapNotNull { entry ->
                when (entry) {
                    is org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry -> entry.text.takeIf { it.isNotEmpty() }
                    is org.jetbrains.kotlin.psi.KtSimpleNameStringTemplateEntry ->
                        entry.expression?.let { textOf(it, lowerExpr(it, Pos.NESTED)) }
                    is org.jetbrains.kotlin.psi.KtBlockStringTemplateEntry ->
                        entry.expression?.let { textOf(it, lowerExpr(it, Pos.NESTED)) }
                    else -> null
                }
            }
            val reg = t()
            val allConstant = psi.entries.all { it is org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry }
            if (allConstant) {
                emit(KirLoad(reg, KirConstant.Str(psi.text)))
            } else {
                emit(KirStringConcat(reg, parts))
            }
            return reg
        }

        private fun reference(psi: KtNameReferenceExpression): String {
            val name = psi.getReferencedName()
            if (isLocalReference(psi)) {
                return "v$name"
            }
            // Not a local. A BARE-NAME read can still RUN A METHOD on the JVM
            // — the sibling: `call` inside a Ktor route lambda is an
            // implicit-receiver property whose getter runs, and lowering it
            // as `fieldget vthis vthis.call` hides the callee from every
            // pack exactly the way `a.b` did previously. The same rule as
            // dotChain: resolve the reference, and lower as a call only when
            // the property demonstrably has NO backing field. A property with
            // a backing field keeps its access path, so field
            // sensitivity is untouched.
            val propertyInfo = resolvePropertyInfo(psi)
            if (propertyInfo != null) {
                val fqn = propertyInfo.symbol.callableId?.asSingleFqName()?.asString()
                if (fqn != null) {
                    // A member property's getter dispatches virtually. A
                    // TOP-LEVEL EXTENSION property's getter is static on the
                    // JVM but still READS its receiver — `val
                    // ApplicationRequest.uri` is exactly that shape — so it
                    // takes the implicit receiver even though its kind is
                    // static. Only a receiverless top-level property gets
                    // neither, or taint arriving on the receiver would stop
                    // at every extension accessor.
                    val member = propertyInfo.symbol.callableId?.className != null
                    val extension = propertyInfo.symbol.receiverParameter != null
                    val reg = t()
                    emit(
                        KirCall(
                            reg,
                            KirCallee(fqn, propertyInfo.descriptor, if (member) CallKind.VIRTUAL else CallKind.STATIC),
                            if (member || extension) currentThis() else null,
                            emptyList(),
                            line = psi.line(),
                        ),
                    )
                    return reg
                }
            }
            // A TYPE or PACKAGE qualifier is not a field of `this`. It was
            // lowered as one: `Deflater.FULL_FLUSH` became `fieldget vthis
            // vthis.Deflater` then `.FULL_FLUSH`, so every static constant a
            // method touched was a fake field path of its receiver. On
            // http4k the summary engine derived receiver facts along those
            // paths until the depth cap (`deflationBuffer.Deflater.FULL_FLUSH
            // .Deflater.FULL_FLUSH.*`), over a thousand facts per key, and
            // the run did not finish (atom-tools#95). One register per
            // qualifier per function, never stored, like `v super` (but spaceless: the KIR text form splits on spaces): a static
            // member read through it carries only what was written through
            // it in this function (a Kotlin `object`'s field).
            staticField(psi)?.let { (base, path) ->
                val reg = t()
                emit(KirFieldGet(reg, base, path))
                return reg
            }
            lambdaContext?.resolveQualifier?.invoke(psi)?.let { return "vstatic:" + it.replace('.', '/') }
            // A stored field read, carried by the access path over the
            // CURRENT `this` (a scope function's receiver when inside an
            // inlined apply/run/with).
            val thisReg = currentThis()
            val reg = t()
            emit(
                KirFieldGet(
                    reg,
                    thisReg,
                    AccessPath.of(thisReg, listOf(AccessPath.Element.Field(name))),
                ),
            )
            return reg
        }

        /**
         * Pure-PSI scope check: the name is declared as this function's
         * parameter or as a local property/destructuring entry in an
         * enclosing block. NO `KtReference.resolve()` here — K1's reference
         * resolution re-enters the analysis machinery under its own
         * `analyze`, which deadlocks in a native image (observed: every
         * `kir dump` hung; the JVM tolerated the re-entry). The lowering's
         * only resolution is the ambient `resolveCall` pass, which
         * ResolvedAnalyzer had already proven image-safe.
         */
        private fun isLocalReference(psi: KtNameReferenceExpression): Boolean {
            val name = psi.getReferencedName()
            // Kotlin's implicit lambda parameter: the scope-function lowering
            // binds it as a plain local (`v it` <- receiver), so a read of it
            // must be a local read, not a member access on `this`.
            if (name == "it") return true
            var inside: PsiElement = psi
            var cursor: com.intellij.psi.PsiElement? = psi.parent
            while (cursor != null) {
                when (cursor) {
                    is KtNamedFunction, is KtSecondaryConstructor -> {
                        if ((cursor as org.jetbrains.kotlin.psi.KtFunction).valueParameters.any { it.name == name }) return true
                    }

                    is KtPropertyAccessor -> if (cursor.parameter?.name == name) return true

                    // A constructor parameter in an argument of the
                    // superclass, a delegate or another default value. The
                    // members of the class read what the constructor stored.
                    is KtClassOrObject -> {
                        val inConstructor = inside is org.jetbrains.kotlin.psi.KtSuperTypeList || inside is org.jetbrains.kotlin.psi.KtPrimaryConstructor
                        if (inConstructor && cursor.primaryConstructorParameters.any { it.name == name }) return true
                    }

                    // A NAMED lambda parameter (`collect { value -> .. }`):
                    // the lowering binds it as a plain local exactly like the
                    // implicit `it`, so a read of it must be a local read.
                    is KtLambdaExpression -> {
                        if (cursor.valueParameters.any { it.name == name }) return true
                        // A DESTRUCTURED lambda parameter's entries are
                        // locals too (`{ (key, value) -> }`), bound by the
                        // component calls the extraction emits. Without this
                        // arm a read of `key` lowered as `fieldget vthis
                        // vthis.key` — a field of an implicit receiver that
                        // does not exist — so the component the taint was in
                        // was written to one register and read from another,
                        // and the flow died between two adjacent
                        // instructions.
                        if (cursor.valueParameters.any { parameter ->
                                parameter.destructuringDeclaration?.entries?.any { it.name == name } == true
                            }
                        ) {
                            return true
                        }
                    }

                    is org.jetbrains.kotlin.psi.KtForExpression -> {
                        // A `for` loop parameter is bound to the next() result
                        // by the lowering (`v<name>` <- iterator.next()); a
                        // read of it must stay a local read.
                        if (cursor.loopParameter?.name == name) return true
                        if (cursor.destructuringDeclaration?.entries?.any { it.name == name } == true) return true
                    }

                    // A catch parameter is bound at the dispatch edge
                    // (`v<name>` <- the thrown value, or the unknown-exception
                    // seed); a read of it inside the handler is a local read,
                    // not a field on `this`.
                    is org.jetbrains.kotlin.psi.KtCatchClause -> {
                        if (cursor.catchParameter?.name == name) return true
                    }

                    is KtBlockExpression, is org.jetbrains.kotlin.psi.KtClassBody -> {
                        for (child in cursor.children) {
                            when (child) {
                                is KtProperty -> if (child.isLocal && child.name == name) return true
                                is org.jetbrains.kotlin.psi.KtDestructuringDeclaration ->
                                    if (child.entries.any { it.name == name }) return true
                                else -> {}
                            }
                        }
                    }

                    else -> {}
                }
                inside = cursor
                cursor = cursor.parent
            }
            return false
        }

        private fun thisReg(): String = currentThis()

        private fun arrayAccess(psi: org.jetbrains.kotlin.psi.KtArrayAccessExpression): String {
            val receiver = psi.arrayExpression?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            val indexes = indexes(psi)
            return readIndex(receiver, indexes, operators(psi)[OperatorRole.OPERATION], psi.line())
        }

        private fun indexes(psi: org.jetbrains.kotlin.psi.KtArrayAccessExpression): List<String> =
            psi.indexExpressions.map { lowerExpr(it, Pos.NESTED) }.ifEmpty { listOf(unknown(psi)) }

        /** `x[i]` reads an element, and calls `get` when the project or a library declares it. */
        private fun readIndex(receiver: String, indexes: List<String>, info: CallInfo?, line: Int): String {
            val element = t()
            emit(KirIndexGet(element, receiver, indexes.first()))
            if (info == null) lambdaContext?.unresolvedOperators?.add("get")
            val own = info?.let { ownFunction(it) } ?: return element
            return anyOf(listOf(element, callOwn(own, info, receiver, indexes, line)))
        }

        /** `x[i] = v` writes an element, and calls `set` when the project or a library declares it. */
        private fun writeIndex(receiver: String, indexes: List<String>, value: String, info: CallInfo?, line: Int) {
            emit(KirIndexSet(receiver, indexes.first(), value))
            if (info == null) lambdaContext?.unresolvedOperators?.add("set")
            ownFunction(info ?: return)?.let { callOwn(it, info, receiver, indexes + value, line) }
        }

        private fun isNull(psi: KtExpression?): Boolean = psi?.text == "null"

        private fun unknown(psi: KtExpression): String {
            val reg = t()
            emit(KirLoad(reg, KirConstant.Null))
            return reg
        }

        private fun binary(psi: KtBinaryExpression, pos: Pos): String {
            val token = psi.operationToken
            return when (token) {
                KtTokens.EQ -> assign(psi)
                KtTokens.PLUSEQ, KtTokens.MINUSEQ, KtTokens.MULTEQ, KtTokens.DIVEQ, KtTokens.PERCEQ ->
                    compoundAssign(psi)
                KtTokens.ELVIS -> elvis(psi, pos)
                KtTokens.EXCLEXCL -> notNull(psi)
                else -> namedOperator(psi)
            }
        }

        private fun assign(psi: KtBinaryExpression): String {
            val value = psi.right?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            when (val target = psi.left) {
                is KtNameReferenceExpression -> {
                    val static = if (isLocalReference(target)) null else staticField(target)
                    if (static != null) {
                        emit(KirFieldSet(static.first, static.second, value))
                    } else if (!isLocalReference(target)) {
                        // A member field of the enclosing receiver.
                        val receiver = target.receiverExpressionSafe()
                        emit(
                            KirFieldSet(
                                receiver,
                                AccessPath.of(receiver, listOf(AccessPath.Element.Field(target.getReferencedName()))),
                                value,
                            ),
                        )
                    } else {
                        emit(KirStore("v${target.getReferencedName()}", value))
                    }
                }
                is KtDotQualifiedExpression -> {
                    val name = (target.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()
                    if (name == null) {
                        fail("assignment-target")
                    } else {
                        // The whole qualifier chain, so the key this write
                        // lands on is the key the matching read looks at.
                        val selector = target.selectorExpression as KtNameReferenceExpression
                        val (base, path) = staticField(selector) ?: fieldAccess(target.receiverExpression, name)
                        emit(KirFieldSet(base, path, value))
                    }
                }
                is org.jetbrains.kotlin.psi.KtArrayAccessExpression -> {
                    val receiver = target.arrayExpression?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
                    val indexes = indexes(target)
                    writeIndex(receiver, indexes, value, operators(target)[OperatorRole.OPERATION], target.line())
                }
                is KtSafeQualifiedExpression -> {
                    val receiver = lowerExpr(target.receiverExpression, Pos.NESTED)
                    val name = (target.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()
                    if (name == null) {
                        fail("assignment-target:safe:${target.text.take(60)}")
                    } else {
                        emit(
                            KirFieldSet(
                                receiver,
                                AccessPath.of(receiver, listOf(AccessPath.Element.Field(name))),
                                value,
                            ),
                        )
                    }
                }
                else -> fail("assignment-target:${target?.javaClass?.simpleName}:${target?.text?.take(60)}")
            }
            return value
        }

        /**
         * `x += y` desugars to `x = x.plus(y)` for every assignment target
         * shape: read, named call, write back.
         */
        private fun compoundAssign(psi: KtBinaryExpression): String {
            val value = psi.right?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            val simpleToken = when (psi.operationToken) {
                KtTokens.PLUSEQ -> KtTokens.PLUS
                KtTokens.MINUSEQ -> KtTokens.MINUS
                KtTokens.MULTEQ -> KtTokens.MUL
                KtTokens.DIVEQ -> KtTokens.DIV
                else -> KtTokens.PERC
            }
            val opName = operatorName(simpleToken) ?: run {
                fail("operator:${psi.operationToken}")
                return value
            }
            val calls = operators(psi)
            // An unknown `+=` may be a `plusAssign` as well as a `plus`.
            if (OperatorRole.OPERATION !in calls) lambdaContext?.unresolvedOperators?.add("${opName}Assign")
            fun call(left: String): String = operatorCall(
                calls[OperatorRole.OPERATION],
                KirCallee("kotlin.$opName", null, CallKind.OPERATOR),
                left,
                listOf(value),
                psi.line(),
                psi.operationReference.line(),
            )
            when (val target = psi.left) {
                is KtNameReferenceExpression -> {
                    if (!isLocalReference(target)) {
                        val receiver = target.receiverExpressionSafe()
                        val path = AccessPath.of(receiver, listOf(AccessPath.Element.Field(target.getReferencedName())))
                        val read = t()
                        emit(KirFieldGet(read, receiver, path))
                        val combined = call(read)
                        emit(KirFieldSet(receiver, path, combined))
                    } else {
                        val name = "v${target.getReferencedName()}"
                        val read = t()
                        emit(KirFieldGet(read, name, AccessPath.of(name, emptyList())))
                        val combined = call(read)
                        emit(KirStore(name, combined))
                    }
                }
                is KtDotQualifiedExpression -> {
                    val name = (target.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()
                    if (name == null) {
                        // `items() += x` calls `plusAssign` on what the call returns.
                        call(lowerExpr(target, Pos.NESTED))
                    } else {
                        val (base, path) = fieldAccess(target.receiverExpression, name)
                        val read = t()
                        emit(KirFieldGet(read, base, path))
                        emit(KirFieldSet(base, path, call(read)))
                    }
                }
                is org.jetbrains.kotlin.psi.KtArrayAccessExpression -> {
                    val receiver = target.arrayExpression?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
                    val indexes = indexes(target)
                    val read = readIndex(receiver, indexes, calls[OperatorRole.GET], target.line())
                    writeIndex(receiver, indexes, call(read), calls[OperatorRole.SET], target.line())
                }
                is KtSafeQualifiedExpression -> {
                    val name = (target.selectorExpression as? KtNameReferenceExpression)?.getReferencedName()
                    if (name == null) {
                        call(lowerExpr(target, Pos.NESTED))
                    } else {
                        val receiver = lowerExpr(target.receiverExpression, Pos.NESTED)
                        val path = AccessPath.field(receiver, name)
                        val read = t()
                        emit(KirFieldGet(read, receiver, path))
                        emit(KirFieldSet(receiver, path, call(read)))
                    }
                }
                null -> fail("assignment-target:${psi.text.take(60)}")
                else -> call(lowerExpr(target, Pos.NESTED))
            }
            return value
        }

        private fun KtNameReferenceExpression.receiverExpressionSafe(): String {
            val parentDot = parent as? KtDotQualifiedExpression
            return if (parentDot != null) lowerExpr(parentDot.receiverExpression, Pos.NESTED) else currentThis()
        }

        /** `?:` -> phi at statement/return positions (§4); Elvis opcode nested. */
        private fun elvis(psi: KtBinaryExpression, pos: Pos): String {
            val left = psi.left?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            // A fallback that itself leaves the function (`x ?: return`) must
            // lower INSIDE the null arm's block — a terminator can never land
            // in the middle of the current one. Plain expressions at nested
            // positions keep the Elvis opcode (the §4 shape pinned).
            val fallbackLeaves = psi.right.let { it is KtReturnExpression || it is KtThrowExpression }
            if (pos == Pos.NESTED && !fallbackLeaves) {
                val fallback = psi.right?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
                val reg = t()
                emit(KirElvis(reg, left, fallback))
                return reg
            }
            val isNull = t()
            emit(KirCall(isNull, KirCallee("kotlin.isNull", null, CallKind.STATIC), null, listOf(left), line = psi.line()))
            val nullId = newId()
            val valueId = newId()
            val joinId = newId()
            emit(KirBranch(isNull, nullId, valueId))
            startBlock(nullId)
            val fallback = psi.right?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            goto(joinId)
            startBlock(valueId)
            goto(joinId)
            startBlock(joinId)
            val phi = t()
            emit(KirPhi(phi, mapOf(nullId to fallback, valueId to left)))
            return phi
        }

        /** `!!` -> checked cast plus a throw branch on the null path (§4). */
        private fun notNull(psi: KtBinaryExpression): String {
            val left = psi.left?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            return notNullOf(left, psi.line())
        }

        /** `x!!` (checked cast) and `x++`/`x--` (inc/dec). The post-form's
         *  old-value semantics are not modelled: the KIR exposes the inc/dec
         *  call, which is the evidence a flow engine needs. */
        private fun postfix(psi: org.jetbrains.kotlin.psi.KtPostfixExpression): String {
            val left = psi.baseExpression?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            when (psi.operationToken) {
                KtTokens.EXCLEXCL -> return notNullOf(left, psi.line())
                KtTokens.PLUSPLUS, KtTokens.MINUSMINUS -> {
                    val name = if (psi.operationToken == KtTokens.PLUSPLUS) "inc" else "dec"
                    return unary(psi, name, left)
                }
            }
            fail("postfix:${psi.operationToken}")
            return left
        }

        private fun notNullOf(left: String, line: Int): String {
            val isNull = t()
            emit(KirCall(isNull, KirCallee("kotlin.isNull", null, CallKind.STATIC), null, listOf(left), line = line))
            val throwId = newId()
            val okId = newId()
            emit(KirBranch(isNull, throwId, okId))
            startBlock(throwId)
            val npe = t()
            emit(KirNew(npe, "kotlin.KotlinNullPointerException", emptyList()))
            emit(KirThrow(npe))
            startBlock(okId)
            val reg = t()
            emit(KirCast(reg, left, "T", checked = true))
            return reg
        }

        /** Operators -> named calls (§4); `&&`/`||` lower with real branches. */
        private fun namedOperator(psi: KtBinaryExpression): String {
            val token = psi.operationToken
            if (token == KtTokens.ANDAND || token == KtTokens.OROR) return shortCircuit(psi, token)
            val left = psi.left?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            val right = psi.right?.let { lowerExpr(it, Pos.NESTED) }
            val name = when {
                token == KtTokens.IN_KEYWORD || token == KtTokens.NOT_IN -> "contains"
                token == KtTokens.IDENTIFIER ->
                    // An infix function call (`x until y`, `a to b`): the
                    // operation reference IS the callee name.
                    psi.operationReference.text.takeIf { IDENTIFIER.matches(it) } ?: run {
                        fail("operator:${psi.operationToken}")
                        return left
                    }
                else -> operatorName(token) ?: run {
                    fail("operator:${psi.operationToken}")
                    return left
                }
            }
            // Identity compares references and calls nothing.
            if (token == KtTokens.EQEQEQ || token == KtTokens.EXCLEQEQEQ) return unknown(psi)
            val calleeLine = psi.operationReference.line()
            val info = operators(psi)[OperatorRole.OPERATION]
            val standard = KirCallee("kotlin.$name", null, CallKind.OPERATOR)
            return when {
                // `x in xs` is xs.contains(x): the range is the receiver.
                token == KtTokens.IN_KEYWORD || token == KtTokens.NOT_IN -> operatorCall(
                    info, KirCallee("kotlin.collections.contains", null, CallKind.OPERATOR), right, listOf(left), psi.line(), calleeLine,
                )
                // A comparison with `null` is decided without `equals`.
                token != KtTokens.IDENTIFIER && name == "equals" && (isNull(psi.left) || isNull(psi.right)) -> {
                    val reg = t()
                    emit(KirCall(reg, standard, left, listOfNotNull(right)))
                    reg
                }
                token == KtTokens.IDENTIFIER -> {
                    // An infix call is a written call, and so only its function says what reaches the result.
                    val own = info?.let { ownFunction(it) }
                    if (own != null) {
                        callOwn(own, info, left, listOfNotNull(right), calleeLine)
                    } else {
                        operatorCall(info, standard, left, listOfNotNull(right))
                    }
                }
                token == KtTokens.PLUS && info?.symbol?.callableId?.asSingleFqName()?.asString() in ObjectMembers.TEXT_PLUS ->
                    operatorCall(info, standard, left, listOfNotNull(right?.let { textOf(psi.right!!, it) }), calleeLine = calleeLine)
                else -> operatorCall(info, standard, left, listOfNotNull(right), calleeLine = calleeLine)
            }
        }

        /** Operators whose result says something about the operands and holds nothing of them. */
        private val QUESTIONS = setOf("equals", "contains", "hasNext")

        private val IDENTIFIER = Regex("""[A-Za-z_][A-Za-z0-9_]*""")

        /** `&&`/`||` with short-circuit shape: branch, right arm, join phi. */
        private fun shortCircuit(psi: KtBinaryExpression, token: com.intellij.psi.tree.IElementType): String {
            val left = psi.left?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            val rhsId = newId()
            val skipId = newId()
            val joinId = newId()
            if (token == KtTokens.ANDAND) {
                emit(KirBranch(left, rhsId, skipId))
            } else {
                // `a || b`: skip the right arm when a is true.
                emit(KirBranch(left, skipId, rhsId))
            }
            startBlock(rhsId)
            val right = psi.right?.let { lowerExpr(it, Pos.NESTED) } ?: unknown(psi)
            goto(joinId)
            startBlock(skipId)
            goto(joinId)
            startBlock(joinId)
            val phi = t()
            emit(KirPhi(phi, mapOf(rhsId to right, skipId to left)))
            return phi
        }

        private fun operatorName(token: com.intellij.psi.tree.IElementType): String? = when (token) {
            KtTokens.PLUS -> "plus"
            KtTokens.MINUS -> "minus"
            KtTokens.MUL -> "times"
            KtTokens.DIV -> "div"
            KtTokens.PERC -> "rem"
            KtTokens.PLUSEQ -> "plusAssign"
            KtTokens.MINUSEQ -> "minusAssign"
            KtTokens.MULTEQ -> "timesAssign"
            KtTokens.DIVEQ -> "divAssign"
            KtTokens.PERCEQ -> "remAssign"
            // Comparisons are compareTo under the hood — the same name the
            // syntax tier publishes for them (one naming, two tiers).
            KtTokens.EQEQ -> "equals"
            KtTokens.EXCLEQ -> "equals"
            KtTokens.EQEQEQ -> "equals"
            KtTokens.EXCLEQEQEQ -> "equals"
            KtTokens.LT, KtTokens.GT, KtTokens.LTEQ, KtTokens.GTEQ -> "compareTo"
            KtTokens.RANGE, KtTokens.RANGE_UNTIL -> "rangeTo"
            else -> null
        }

        /**
         * Flattens a syntactic `a.b.c` qualifier chain into ONE base register
         * and a multi-element field path.
         *
         * `AccessPath` has carried `elements: List<Element>` with a depth cap
         * of 5, and both dataflow engines join those elements into
         * the key they read and write — but the lowering only ever emitted
         * paths of length ONE. `o.inner.a = tainted` became `t4 = fieldget vo
         * vo.inner; fieldset t4 t4.a`, and the read `o.inner.a` became a
         * fieldget off a DIFFERENT temp, so the write and the read never met:
         * every nested field flow was lost, intraprocedurally and across
         * summaries alike. Composing here fixes both engines at once,
         * and `AccessPath.of` still collapses past the cap.
         *
         * The walk stops at anything that is not a plain name selector — a
         * call, an index, a safe call — so `f().inner.a` still lowers its
         * receiver as an expression and composes only the part that is a
         * syntactic field chain.
         */
        private fun fieldChain(psi: KtExpression): Pair<String, List<AccessPath.Element>> {
            val names = ArrayDeque<String>()
            var current: KtExpression = psi
            // A chain through a STATIC field (`H.shared.x`, or `shared.x`
            // inside `H`) is rooted at that field's canonical base, so a
            // write and a read spelled either way meet (see staticField).
            fun rootedAtStatic(name: KtNameReferenceExpression): Pair<String, List<AccessPath.Element>>? =
                staticField(name)?.let { (base, path) -> base to path.elements + names.map { AccessPath.Element.Field(it) } }
            while (current is KtDotQualifiedExpression) {
                val selector = current.selectorExpression as? KtNameReferenceExpression ?: break
                rootedAtStatic(selector)?.let { return it }
                names.addFirst(selector.getReferencedName())
                current = current.receiverExpression
            }
            (current as? KtNameReferenceExpression)
                ?.takeIf { !isLocalReference(it) }
                ?.let { rootedAtStatic(it) }
                ?.let { return it }
            return lowerExpr(current, Pos.NESTED) to names.map { AccessPath.Element.Field(it) }
        }

        /**
         * The canonical key of a STATIC field [name] reads (see
         * `resolveStaticOwner`): one base per owner, never stored, so the
         * engine can carry what one function writes there to every function
         * that reads it. Null for anything else.
         */
        private fun staticField(name: KtNameReferenceExpression): Pair<String, AccessPath>? {
            val owner = lambdaContext?.resolveStaticOwner?.invoke(name) ?: return null
            val base = "vstatic:" + owner.ifEmpty { "<root>" }.replace('.', '/')
            return base to AccessPath.of(base, listOf(AccessPath.Element.Field(name.getReferencedName())))
        }

        /** The base register and full path for reading or writing `<receiver>.<name>`. */
        private fun fieldAccess(receiverPsi: KtExpression, name: String): Pair<String, AccessPath> {
            val (base, prefix) = fieldChain(receiverPsi)
            return base to AccessPath.of(base, prefix + AccessPath.Element.Field(name))
        }

        private fun dotChain(psi: KtDotQualifiedExpression): String {
            val selector = psi.selectorExpression
            // A plain name selector is USUALLY a field read: compose the
            // whole qualifier chain into one path instead of one temp per
            // hop. The exception is a synthetic Java property — `e.text`
            // for `e.getText()` — which is a method call on the JVM and
            // must lower as one, or no model pack can see it (see
            // CallInfo.syntheticJavaProperty).
            if (selector is KtNameReferenceExpression) {
                val propertyInfo = resolvePropertyInfo(selector)
                if (propertyInfo != null) {
                    val receiverReg = lowerExpr(psi.receiverExpression, Pos.NESTED)
                    val fqn = propertyInfo.symbol.callableId?.asSingleFqName()?.asString()
                    if (fqn != null) {
                        val reg = t()
                        emit(
                            KirCall(
                                reg,
                                KirCallee(fqn, propertyInfo.descriptor, CallKind.VIRTUAL),
                                receiverReg,
                                emptyList(),
                                line = psi.line(),
                            ),
                        )
                        return reg
                    }
                }
                val (base, path) = staticField(selector) ?: fieldAccess(psi.receiverExpression, selector.getReferencedName())
                val reg = t()
                emit(KirFieldGet(reg, base, path))
                return reg
            }
            if (selector is KtCallExpression) {
                qualifiedFunctionValueCall(psi, selector)?.let { return it }
            }
            val receiver = lowerExpr(psi.receiverExpression, Pos.NESTED)
            return when (selector) {
                is KtCallExpression -> {
                    // `x.let { .. }` and friends: qualified scope functions
                    // inline their lambda with the receiver bound (§4), like
                    // the receiver-less `with(x) { .. }` form.
                    val name = (selector.calleeExpression as? KtNameReferenceExpression)?.getReferencedName()
                    if (name in SCOPE_FUNCTIONS && selector.hasLambdaArgument()) {
                        inlineScopeFunction(selector, name!!, receiver)
                    } else if (name != null && selector.hasLambdaArgument()) {
                        // `flow { .. }.map { .. }.collect { .. }`: the flow
                        // operators inline their lambda with the flow value
                        // bound.
                        inlineCoroutineBuilder(selector, name, receiver) ?: callWithReceiver(selector, receiver)
                    } else {
                        callWithReceiver(selector, receiver)
                    }
                }
                else -> {
                    fail("selector:${selector?.javaClass?.simpleName ?: "null"}")
                    receiver
                }
            }
        }

        /**
         * `?.` -> branch + phi (§4): null arm loads null, value arm lowers the
         * selector, the join merges. Short and long forms both branch — this
         * IS the desugaring, at any expression position.
         */
        private fun safeCall(psi: KtSafeQualifiedExpression): String {
            val receiver = lowerExpr(psi.receiverExpression, Pos.NESTED)
            val isNull = t()
            emit(KirCall(isNull, KirCallee("kotlin.isNull", null, CallKind.STATIC), null, listOf(receiver), line = psi.line()))
            val nullId = newId()
            val valueId = newId()
            val joinId = newId()
            emit(KirBranch(isNull, nullId, valueId))
            startBlock(valueId)
            val valueResult = when (val selector = psi.selectorExpression) {
                is KtCallExpression -> {
                    val name = (selector.calleeExpression as? KtNameReferenceExpression)?.getReferencedName()
                    if (name in SCOPE_FUNCTIONS && selector.hasLambdaArgument()) {
                        // `x?.let { .. }`: the inlining runs on the non-null
                        // arm, where the receiver register is the value.
                        inlineScopeFunction(selector, name!!, receiver)
                    } else if (name != null && selector.hasLambdaArgument()) {
                        inlineCoroutineBuilder(selector, name, receiver) ?: callWithReceiver(selector, receiver)
                    } else {
                        callWithReceiver(selector, receiver)
                    }
                }
                is KtNameReferenceExpression -> {
                    val reg = t()
                    emit(
                        KirFieldGet(
                            reg,
                            receiver,
                            AccessPath.of(receiver, listOf(AccessPath.Element.Field(selector.getReferencedName()))),
                        ),
                    )
                    reg
                }
                else -> {
                    fail("safe-selector:${selector?.javaClass?.simpleName ?: "null"}")
                    receiver
                }
            }
            goto(joinId)
            startBlock(nullId)
            val nullReg = t()
            emit(KirLoad(nullReg, KirConstant.Null))
            goto(joinId)
            startBlock(joinId)
            val phi = t()
            emit(KirPhi(phi, mapOf(valueId to valueResult, nullId to nullReg)))
            return phi
        }

        private fun call(psi: KtCallExpression): String {
            val name = (psi.calleeExpression as? KtNameReferenceExpression)?.getReferencedName()
                ?: run {
                    // The callee is an EXPRESSION, not a name — `fs[0](raw)`,
                    // `(pick())(raw)`. When it resolves to `FunctionN.invoke`
                    // that expression IS the function value, and it has to
                    // reach the invoke as the receiver: without it the call
                    // lowered with no receiver at all, so nothing downstream
                    // could say which function ran.
                    //
                    // The same holds for any OTHER `invoke` operator the
                    // expression resolves to — the router DSL's
                    // `"/status" { }` is `String.invoke(handler)`, whose
                    // extension receiver is the string: dropping it lost the
                    // route's path. The callee is evaluated at run time
                    // either way, so lowering it is the program's order.
                    val callee = psi.calleeExpression
                    val receiver = if (callee != null && (isFunctionTypeInvoke(psi) || callee !is KtLambdaExpression)) {
                        lowerExpr(callee, Pos.NESTED)
                    } else {
                        null
                    }
                    return callWithReceiver(psi, receiver)
                }
            // `buildString { }` / `buildList { }` are, by the standard
            // library's own definition, `StringBuilder().apply(action)
            // .toString()` and `ArrayList().apply(action)`, and are inlined as
            // that: the builder the lambda's bare `append`/`add` calls write is
            // the value the call returns.
            if (name in BUILDER_FUNCTION_NAMES && psi.hasLambdaArgument()) {
                inlineBuilderFunction(psi)?.let { return it }
            }
            // A receiver-less scope-function call (`with(x) { }`, `run { }`)
            // or a plain call that happens to carry a lambda.
            if (name in SCOPE_FUNCTIONS && psi.hasLambdaArgument()) {
                val receiver: String = if (name == "with" || name == "run") {
                    psi.valueArguments.firstNotNullOfOrNull { arg ->
                        (arg.getArgumentExpression() as? KtExpression)
                            ?.takeIf { it !is KtLambdaExpression }
                            ?.let { lowerExpr(it, Pos.NESTED) }
                    } ?: "vthis"
                } else {
                    "vthis"
                }
                return inlineScopeFunction(psi, name, receiver)
            }
            // Coroutine builders and flow operators: their trailing lambda is
            // analysed in the caller's context.
            if (psi.hasLambdaArgument()) {
                inlineCoroutineBuilder(psi, name, receiver = null)?.let { return it }
            }
            // A function-valued local invoked by name (`block(x)`): the
            // invoked VALUE is the dispatch receiver of the invoke call. The
            // lowering keeps it on the receiver so the graph's edge and the
            // summary engine's invoked-parameter facts both see which local
            // was invoked — without it, an invocation site loses the one
            // fact higher-order analysis needs.
            // Resolution first — it knows whether what runs is a function
            // VALUE. [isFunctionValueLocal] stays as the fallback for a site
            // that did not resolve, where a name walk is all there is.
            val calleeRef = psi.calleeExpression as? KtNameReferenceExpression
            if (calleeRef != null) {
                // Either witness suffices, and they cover different gaps:
                // resolution knows an invoke through a typed value, the name
                // walk still catches a local whose invoke resolution reports
                // as the REFERENT (`val f = ::exec; f(x)` resolves to `exec`,
                // not to `Function1.invoke`). Unlike the qualified case there
                // is no qualifier to mistake the local for, so the walk
                // cannot pick a wrong receiver here.
                val info = resolveCallInfo(psi)
                val isValueInvoke = (info != null && isFunctionTypeInvoke(info)) || isFunctionValueLocal(calleeRef)
                if (isValueInvoke || (info != null && isInvokeOf(info, calleeRef))) return callWithReceiver(psi, lowerExpr(calleeRef, Pos.NESTED))
            }
            return callWithReceiver(psi, receiver = null)
        }

        /**
         * Written arguments, in the order the CALLEE declares its
         * parameters. Kotlin's named arguments make source order and
         * parameter order two different things, and everything downstream —
         * the summary engine's parameter indexes, the model packs' argument
         * indexes, `paramToSink` — reads the KIR's argument list as
         * parameter positions.
         *
         * A parameter with no written argument took its DEFAULT: it gets a
         * placeholder register so the parameters after it keep their
         * positions. The placeholder carries no facts, which is right for
         * the constant defaults that dominate real code and an
         * under-approximation for a default that is an expression — the
         * callee's own lowering does not evaluate defaults either, so this
         * adds no claim the rest of the engine would not already make.
         * Trailing defaults are trimmed rather than padded: nothing reads a
         * position no argument can occupy.
         *
         * A VARARG parameter takes several written arguments; they stay
         * adjacent in its slot, which is the shape the lowering has always
         * emitted for a spread.
         */
        private fun placeArguments(
            written: List<Pair<org.jetbrains.kotlin.psi.KtExpression, String>>,
            info: CallInfo?,
            /**
             * Parameters already filled by [callWithReceiver]'s leading
             * arguments. An extension lambda's invoke is the case: the
             * receiver IS parameter 0 of `FunctionN.invoke`, supplied from
             * the qualifier rather than written in the argument list, so the
             * written arguments start at parameter 1 and padding position 0
             * would shift every one of them — which is exactly the
             * one-position shift the receiver convention was fixed to end.
             */
            leading: Int = 0,
        ): List<String> {
            val order = info?.argumentParameterIndex.orEmpty()
                .mapValues { (_, index) -> index - leading }
                .filterValues { it >= 0 }
            if (order.isEmpty()) return written.map { it.second }
            // Every written argument must be placeable, or the reordering
            // would silently DROP one — a lambda passed outside the
            // parentheses, a spread the mapping does not carry. Source order
            // is then the honest answer, exactly as before.
            if (written.any { it.first !in order }) return written.map { it.second }
            val slots = sortedMapOf<Int, MutableList<String>>()
            for ((expression, register) in written) {
                slots.getOrPut(order.getValue(expression)) { mutableListOf() }.add(register)
            }
            val last = slots.lastKey()
            val out = mutableListOf<String>()
            for (index in 0..last) {
                val filled = slots[index]
                if (filled != null) {
                    out.addAll(filled)
                } else {
                    val placeholder = t()
                    emit(KirLoad(placeholder, KirConstant.Str("default")))
                    out.add(placeholder)
                }
            }
            return out
        }

        /**
         * The allocation an object literal is. A DELEGATING literal
         * (`object : Payload by source {}`) also captures its delegate, and
         * the forwarders the class synthesis emits read it back as a FIELD
         * of `this` — so the allocation writes it. Nothing did before, and
         * the flow stopped at an object whose delegate field was never
         * assigned.
         */
        private fun lowerObjectLiteral(
            declaration: org.jetbrains.kotlin.psi.KtObjectDeclaration,
            reg: String,
            line: Int,
        ) {
            val delegates = declaration.superTypeListEntries
                .filterIsInstance<org.jetbrains.kotlin.psi.KtDelegatedSuperTypeEntry>()
                .mapNotNull { entry -> entry.delegateExpression?.let { it to lowerExpr(it, Pos.NESTED) } }
            emit(KirNew(reg, objectLiteralType(declaration), delegates.map { it.second }, line = line))
            for ((expression, value) in delegates) {
                val field = (expression as? KtNameReferenceExpression)?.getReferencedName() ?: continue
                emit(KirFieldSet(reg, io.cdxgen.kosi.kir.AccessPath.field(reg, field), value))
            }
        }

        private fun callWithReceiver(
            psi: KtCallExpression,
            receiver: String?,
            /**
             * Registers bound BEFORE the written arguments. Only an extension
             * lambda's receiver uses this: `b.block()` passes `b` in the
             * position the lambda body's implicit `this` occupies.
             */
            leadingArgs: List<String> = emptyList(),
        ): String {
            val info = resolveCallInfo(psi)
            // Arguments are LOWERED in source order — that is the order the
            // program evaluates them, and a lowering that reordered the
            // instructions would move a side effect — and then PLACED in
            // PARAMETER order, which is the order every consumer of the KIR
            // reads them in.
            val argRegs = leadingArgs + arguments(psi, info, leading = leadingArgs.size)
            // A bare call on an enclosing lambda's implicit receiver is a call
            // ON that receiver.
            val boundReceiver = receiver ?: info?.implicitLambdaReceiver?.let { lambdaReceivers[it] }
            val symbol = info?.symbol
            val simpleName = (psi.calleeExpression as? KtNameReferenceExpression)?.getReferencedName() ?: "<unknown>"
            if (symbol == null) {
                val reg = t()
                val imported = importNamedCallees(psi, simpleName)
                // `value(x)` is a call of `invoke` when `value` is not a function.
                lambdaContext?.unresolvedOperators?.add("invoke")
                emit(
                    KirDynamicCall(
                        reg, simpleName, boundReceiver, argRegs, line = psi.line(),
                        typeArguments = psi.typeArguments.mapNotNull { it.typeReference?.text?.substringBefore('<')?.trim() },
                        importedCallees = imported.first,
                        importedStatic = imported.second,
                    ),
                )
                hookEmitSink(boundReceiver, simpleName, argRegs)
                return reg
            }
            // A Java static method written with its class qualifier is NOT
            // a receiver call: drop the qualifier register so argument
            // indexes line up with the pack's convention (index 0 is the
            // first argument when there is no receiver).
            val receiver = if (info.isStatic) null else boundReceiver
            val kind: CallKind
            val fqn: String
            when (symbol) {
                is KaConstructorSymbol -> {
                    kind = CallKind.CONSTRUCTOR
                    fqn = info.constructedClass ?: "<constructor>"
                }
                is KaPropertySymbol -> {
                    kind = if (receiver != null || isOverridable(symbol)) CallKind.VIRTUAL else CallKind.STATIC
                    fqn = nameOf(symbol) ?: "<property>"
                }
                else -> {
                    kind = when {
                        info.isOperator -> operatorKind(symbol, symbol.callableId?.asSingleFqName()?.asString().orEmpty())
                        receiver != null -> CallKind.VIRTUAL
                        // Without a receiver in the source it is called on `this`, which may be of a subclass.
                        !info.isStatic && isOverridable(symbol) -> CallKind.VIRTUAL
                        else -> CallKind.STATIC
                    }
                    fqn = nameOf(symbol) ?: "<function>"
                }
            }
            val reg = t()
            emit(
                KirCall(
                    reg,
                    KirCallee(fqn, info.descriptor, kind, samConstructor = info.isSamConstructor),
                    receiver,
                    argRegs,
                    line = psi.line(),
                    typeArguments = info.typeArguments,
                ),
            )
            if (info.isSuspend) emit(KirSuspendPoint(reg))
            hookEmitSink(receiver, simpleName, argRegs)
            return reg
        }

        /**
         * Inside an inlined `flow { }` / `channelFlow { }` body, a
         * receiver-less `emit(x)` / `send(x)` is the body handing a value to
         * the flow: the argument's taint lands on the builder's value
         * register, which is what the operators and `collect` downstream
         * read. Receiver-ful calls (`stateFlow.emit(x)`) are real member
         * calls on other objects and keep their own semantics. The move is an
         * ASSIGN, so multiple emits leave the LAST element's facts — a
         * named approximation, documented in docs/KOSI.md.
         */
        private fun hookEmitSink(receiver: String?, simpleName: String, argRegs: List<String>) {
            val sink = emitSinks.lastOrNull() ?: return
            if (receiver != null) return
            if (simpleName != "emit" && simpleName != "send") return
            val arg = argRegs.firstOrNull() ?: return
            emit(io.cdxgen.kosi.kir.KirAssign(sink, arg))
        }

        /**
         * Scope functions (let/run/apply/also/with/use) and `use`: inline the
         * lambda body with the receiver bound and retain the call edge for
         * evidence (§4). Two bindings, matching Kotlin's semantics:
         *   - `let`/`also`/`use` bind the receiver to the lambda's parameter
         *     (`it` unless named) as a plain local;
         *   - `apply`/`run`/`with` bind the receiver as `this` for the body,
         *     so member reads and writes inside the lambda target it.
         * `apply`/`also` return the receiver; the others return the body's
         * value. `use` shapes the inlined body as try/finally with the close
         * call in the finally arm.
         */
        /**
         * The callee FQNs an UNRESOLVED call names through its file's
         * imports (see [KirDynamicCall.importedCallees]). A qualified call is
         * named by its qualifier's TYPE — the declared type of the parameter,
         * property or local it reads, or the class a constructor call or a
         * class-name qualifier spells — and a bare call by its own name (an
         * unresolved constructor such as `HttpGet(url)`). Syntax only: the
         * whole point is a run whose classpath lacks the class, so there is
         * no symbol to ask.
         */
        private fun importNamedCallees(psi: KtCallExpression, name: String): Pair<List<String>, Boolean> {
            if (name == "<unknown>") return emptyList<String>() to false
            val file = psi.containingKtFile
            val qualified = (psi.parent as? org.jetbrains.kotlin.psi.KtQualifiedExpression)
                ?.takeIf { it.selectorExpression == psi }
            if (qualified == null) return importedClassNames(file, name) to false
            val (owner, static) = qualifierTypeName(qualified.receiverExpression) ?: return emptyList<String>() to false
            return importedClassNames(file, owner).map { "$it.$name" } to static
        }

        /**
         * The type name an expression's value has, as the source spells it,
         * and whether the expression is a CLASS name rather than a value (the
         * call on it is then static).
         */
        private fun qualifierTypeName(expression: KtExpression): Pair<String, Boolean>? {
            fun clean(type: String?): String? =
                type?.substringBefore('<')?.removeSuffix("?")?.trim()?.takeIf { it.isNotEmpty() }
            return when (expression) {
                is org.jetbrains.kotlin.psi.KtParenthesizedExpression ->
                    expression.expression?.let { qualifierTypeName(it) }
                // `JdbcTemplate(ds).queryForList(..)`: the constructor names the class.
                is KtCallExpression -> clean(
                    (expression.calleeExpression as? KtNameReferenceExpression)
                        ?.getReferencedName()
                        ?.takeIf { it.firstOrNull()?.isUpperCase() == true },
                )?.let { it to false }
                // `this.jdbc.queryForList(..)`: a member read off `this`.
                is KtDotQualifiedExpression -> clean(
                    (expression.selectorExpression as? KtNameReferenceExpression)
                        ?.takeIf { expression.receiverExpression is KtThisExpression }
                        ?.let { declaredTypeText(it) },
                )?.let { it to false }
                is KtNameReferenceExpression -> clean(declaredTypeText(expression))?.let { it to false }
                    // `Jsoup.connect(url)`: a class name used as the qualifier.
                    ?: expression.getReferencedName()
                        .takeIf { it.firstOrNull()?.isUpperCase() == true }
                        ?.let { it to true }
                else -> null
            }
        }

        /**
         * The written type of the declaration a name reads, found by the
         * language's own scoping walked outward over the syntax tree: a local
         * declared earlier in an enclosing block, a lambda's or function's
         * parameter, a constructor `val`/`var`, a class property, a top-level
         * property. A property with no written type takes a constructor call
         * initializer's class (`val jdbc = JdbcTemplate(ds)`).
         */
        private fun declaredTypeText(reference: KtNameReferenceExpression): String? {
            val name = reference.getReferencedName()
            fun propertyType(property: KtProperty): String? = property.typeReference?.text
                ?: ((property.initializer as? KtCallExpression)?.calleeExpression as? KtNameReferenceExpression)
                    ?.getReferencedName()
                    ?.takeIf { it.firstOrNull()?.isUpperCase() == true }
            var node: PsiElement? = reference.parent
            while (node != null) {
                when (node) {
                    is KtBlockExpression -> node.statements
                        .filterIsInstance<KtProperty>()
                        .lastOrNull { it.name == name && it.textOffset < reference.textOffset }
                        ?.let { return propertyType(it) }
                    is org.jetbrains.kotlin.psi.KtFunctionLiteral -> node.valueParameters
                        .firstOrNull { it.name == name }
                        ?.let { return it.typeReference?.text }
                    is KtNamedFunction -> node.valueParameters
                        .firstOrNull { it.name == name }
                        ?.let { return it.typeReference?.text }
                    is org.jetbrains.kotlin.psi.KtClassOrObject -> {
                        node.primaryConstructorParameters
                            .firstOrNull { it.name == name && it.hasValOrVar() }
                            ?.let { return it.typeReference?.text }
                        node.declarations
                            .filterIsInstance<KtProperty>()
                            .firstOrNull { it.name == name }
                            ?.let { return propertyType(it) }
                    }
                    is org.jetbrains.kotlin.psi.KtFile -> return node.declarations
                        .filterIsInstance<KtProperty>()
                        .firstOrNull { it.name == name }
                        ?.let { propertyType(it) }
                }
                node = node.parent
            }
            return null
        }

        /**
         * The FQNs a class name written in [file] can mean: itself when
         * already qualified, the explicit import that names it (by alias or
         * last segment), else one candidate per star import.
         */
        private fun importedClassNames(file: org.jetbrains.kotlin.psi.KtFile, written: String): List<String> =
            importedClassNamesIn(file, written)

        /**
         * A standard-library builder call inlined as its definition (see
         * [BUILDER_FUNCTIONS]), with the resolved call kept as the evidence
         * edge. Null when the call is not one of them.
         */
        private fun inlineBuilderFunction(psi: KtCallExpression): String? {
            val info = resolveCallInfo(psi) ?: return null
            val fqn = info.symbol.callableId?.asSingleFqName()?.asString() ?: return null
            val (builderType, finish) = BUILDER_FUNCTIONS[fqn] ?: return null
            val lambdaPsi = psi.valueArguments
                .mapNotNull { it.getArgumentExpression() as? KtLambdaExpression }
                .firstOrNull() ?: return null
            // A capacity argument is evaluated where the program evaluates it.
            psi.valueArguments
                .mapNotNull { it.getArgumentExpression() }
                .filter { it !is KtLambdaExpression }
                .forEach { lowerExpr(it, Pos.NESTED) }
            val builder = t()
            emit(KirCall(builder, KirCallee(builderType, null, CallKind.CONSTRUCTOR), null, emptyList(), line = psi.line()))
            emit(KirCall(t(), KirCallee(fqn, info.descriptor, CallKind.STATIC), null, listOf(builder), line = psi.line()))
            thisOverrides.addLast(builder)
            lambdaReceivers[lambdaPsi.functionLiteral] = builder
            lowerLambdaBody(lambdaPsi)
            lambdaReceivers.remove(lambdaPsi.functionLiteral)
            thisOverrides.removeLast()
            if (finish == null) return builder
            val result = t()
            emit(KirCall(result, KirCallee(finish, null, CallKind.VIRTUAL), builder, emptyList(), line = psi.line()))
            return result
        }

        private fun inlineScopeFunction(psi: KtCallExpression, name: String, receiver: String): String {
            val lambdaPsi = psi.valueArguments
                .mapNotNull { it.getArgumentExpression() as? KtLambdaExpression }
                .firstOrNull() ?: return callWithReceiver(psi, receiver)
            // The retained evidence edge.
            val edge = t()
            emit(
                KirCall(
                    edge,
                    KirCallee("kotlin.$name", null, CallKind.EXTENSION),
                    receiver,
                    emptyList(),
                    line = psi.line(),
                ),
            )
            val bindsParameter = name == "let" || name == "also" || name == "use"
            val paramReg = "v${lambdaPsi.valueParameters.firstOrNull()?.name ?: "it"}"
            if (bindsParameter) emit(KirStore(paramReg, receiver))
            val rebindsThis = name == "apply" || name == "run" || name == "with"
            if (rebindsThis) {
                thisOverrides.addLast(receiver)
                lambdaReceivers[lambdaPsi.functionLiteral] = receiver
            }
            val isUse = name == "use"
            val bodyResult = if (isUse) {
                // use -> try/finally (§4): body in the try arm, close in the
                // finally arm.
                val tryId = newId()
                val finallyId = newId()
                goto(tryId)
                startBlock(tryId)
                // `kotlin.io.use` closes a Closeable, and `kotlin.use` any other AutoCloseable.
                val isAutoCloseable = resolveCallInfo(psi)?.symbol?.callableId?.asSingleFqName()?.asString() == "kotlin.use"
                val closed = if (isAutoCloseable) "java.lang.AutoCloseable.close" else "java.io.Closeable.close"
                exits.addLast(Exit(finallyId))
                val result = lowerLambdaBody(lambdaPsi)
                val completes = !terminates()
                goto(finallyId)
                lowerExit(completes) {
                    emit(KirCall(t(), KirCallee(closed, "()V", CallKind.VIRTUAL), receiver, emptyList(), line = psi.line()))
                }
                result
            } else {
                lowerLambdaBody(lambdaPsi)
            }
            if (rebindsThis) {
                thisOverrides.removeLast()
                lambdaReceivers.remove(lambdaPsi.functionLiteral)
            }
            // apply/also hand the receiver back; let/run/with/use the value.
            return if (name == "apply" || name == "also") receiver else bodyResult
        }

        /**
         * Coroutine builders and flow operators: the trailing lambda body is
         * lowered INTO the caller's context under the binding the builder
         * names, with the RESOLVED call retained as the evidence edge —
         * the same shape the scope functions use. Returns the expression's
         * value register, or null when this call is not a builder the
         * lowering inlines (the caller falls through to the plain call path).
         */
        private fun inlineCoroutineBuilder(psi: KtCallExpression, name: String, receiver: String?): String? {
            val info = resolveCallInfo(psi)
            val fqn = (info?.symbol as? org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol)
                ?.callableId?.asSingleFqName()?.asString()
            val binding = coroutineBuilderBinding(name, fqn) ?: return null
            val lambdaPsi = psi.valueArguments
                .mapNotNull { it.getArgumentExpression() as? KtLambdaExpression }
                .firstOrNull() ?: return null
            // Only the NON-lambda arguments are argument values (a context, a
            // dispatcher, Compose keys); the lambda is the body being inlined.
            val argRegs = psi.valueArguments.mapNotNull { arg ->
                (arg.getArgumentExpression() as? KtLambdaExpression)?.let { return@mapNotNull null }
                arg.getArgumentExpression()?.let { lowerExpr(it, Pos.NESTED) }
            }
            // The retained evidence edge: the real callee where resolution
            // succeeded, the plain name where it did not.
            val edge = t()
            val symbol = info?.symbol
            if (symbol == null) {
                emit(KirDynamicCall(edge, name, receiver, argRegs, line = psi.line()))
            } else {
                val calleeFqn = (symbol as? org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol)
                    ?.callableId?.asSingleFqName()?.asString() ?: "<function>"
                val kind = if (receiver != null) CallKind.VIRTUAL else CallKind.STATIC
                emit(KirCall(edge, KirCallee(calleeFqn, info!!.descriptor, kind), receiver, argRegs, line = psi.line()))
                if (info.isSuspend) emit(KirSuspendPoint(edge))
            }

            when (binding) {
                "value-builder" -> {
                    // The builder's value register IS the flow value: every
                    // receiver-less emit/send in the body assigns into it.
                    val valueReg = t()
                    emitSinks.addLast(valueReg)
                    lowerLambdaBody(lambdaPsi)
                    emitSinks.removeLast()
                    return valueReg
                }

                "element-operator" -> {
                    if (receiver != null) {
                        val paramReg = "v${lambdaPsi.valueParameters.firstOrNull()?.name ?: "it"}"
                        emit(io.cdxgen.kosi.kir.KirStore(paramReg, receiver))
                    }
                    return lowerLambdaBody(lambdaPsi)
                }

                "async" -> {
                    // async's value is the body's value: `async { t }.await()`
                    // then moves the body value to the await result through
                    // the Deferred.await pack passthrough.
                    return lowerLambdaBody(lambdaPsi)
                }

                else -> return lowerLambdaBody(lambdaPsi) // "plain"
            }
        }

        /**
         * True when this call site resolves to `kotlin.FunctionN.invoke` —
         * that is, when what runs is a function VALUE rather than a declared
         * function. Resolution answers this; the syntax does not, because
         * `f(x)`, `h.f(x)`, `fs[0](x)` and `b.block()` are all spelled like
         * ordinary calls and only one of them was being lowered as an invoke.
         */
        private fun isFunctionTypeInvoke(psi: KtCallExpression): Boolean =
            isFunctionTypeInvoke(resolveCallInfo(psi) ?: return false)

        private fun isFunctionTypeInvoke(info: CallInfo): Boolean {
            val fqn = info.symbol.callableId?.asSingleFqName()?.asString() ?: return false
            return FUNCTION_INVOKE.matches(fqn)
        }

        /** True for `value(args)` where the class of `value` declares `invoke`, or an extension does. */
        private fun isInvokeOf(info: CallInfo, callee: KtNameReferenceExpression): Boolean =
            info.isOperator && info.symbol.callableId?.callableName?.asString() == "invoke" && callee.getReferencedName() != "invoke"

        /**
         * `qualifier.name(args)` where the call resolves to an invoke of a
         * function VALUE. Two different shapes wear that syntax, and telling
         * them apart is the whole job:
         *
         *  - **the value is the qualifier's member** — `h.f(raw)` for
         *    `class FunctionHolder(val f: (String) -> Unit)`. The function
         *    value is `h.f`, so the invoke's receiver must be a READ of that
         *    field. Lowering it with `h` on the receiver (what happened
         *    before) hands the invoke the holder instead of the function, and
         *    the callee becomes unnameable.
         *  - **the value is in scope and the qualifier is its RECEIVER** —
         *    `b.block()` inside `fun build(block: Builder.() -> Unit)`. Here
         *    the function value is `block` and `b` is the extension receiver,
         *    so the invoke takes `block` as its receiver and `b` as its first
         *    argument, which is the position [lowerLambdaBody] gives the
         *    body's implicit `this`.
         *
         * RESOLUTION is the discriminator, not the syntax and not a name walk:
         * an implicit `invoke` that resolved against an EXTENSION receiver is
         * the second shape, anything else the first. An earlier cut asked
         * [isFunctionValueLocal] — a pure-PSI walk that matches by NAME — and
         * it second-guessed the resolver: with a function-typed local `f` in
         * scope, `h.f(raw)` bound the LOCAL's body to the holder and published
         * a process-exec flow through a lambda the program never invokes.
         * `onClick`, `handler` and `callback` are exactly the names that
         * collide this way in real UI code.
         */
        private fun qualifiedFunctionValueCall(psi: KtDotQualifiedExpression, selector: KtCallExpression): String? {
            val calleeRef = selector.calleeExpression as? KtNameReferenceExpression ?: return null
            val info = resolveCallInfo(selector) ?: return null
            val functionType = isFunctionTypeInvoke(info)
            if (!functionType && !isInvokeOf(info, calleeRef)) return null
            if (functionType && info.invokeOnExtensionReceiver) {
                val function = lowerExpr(calleeRef, Pos.NESTED)
                val extensionReceiver = lowerExpr(psi.receiverExpression, Pos.NESTED)
                return callWithReceiver(selector, function, leadingArgs = listOf(extensionReceiver))
            }
            val (base, path) = fieldAccess(psi.receiverExpression, calleeRef.getReferencedName())
            val value = t()
            emit(KirFieldGet(value, base, path))
            return callWithReceiver(selector, value)
        }

        /**
         * True when [psi] names a function-valued LOCAL: a parameter or local
         * property whose declared type is a function type, or whose
         * initializer is a lambda. Invoking one by name (`block(x)`) is an
         * invoke on that VALUE, and the lowering must keep the value on the
         * call's receiver. A local FUNCTION is not function-valued — its call
         * is a plain call to the KIR function the visitor already lowered.
         * Pure-PSI like [isLocalReference]: no reference re-resolution.
         */
        private fun isFunctionValueLocal(psi: KtNameReferenceExpression): Boolean {
            val name = psi.getReferencedName()
            var cursor: com.intellij.psi.PsiElement? = psi.parent
            while (cursor != null) {
                when (cursor) {
                    is KtNamedFunction -> {
                        val param = cursor.valueParameters.firstOrNull { it.name == name }
                        if (param != null) {
                            return param.typeReference?.text?.contains("->") == true
                        }
                    }

                    is KtBlockExpression, is org.jetbrains.kotlin.psi.KtClassBody -> {
                        for (child in cursor.children) {
                            if (child is KtProperty && child.isLocal && child.name == name) {
                                // Every expression that PRODUCES a function
                                // value, not only the lambda spelling: a
                                // `::reference` and an anonymous `fun` are
                                // function values too, and treating them as
                                // ordinary locals dropped the receiver from
                                // their invocation — which is the one fact
                                // higher-order analysis needs.
                                when (child.initializer) {
                                    is KtLambdaExpression,
                                    is org.jetbrains.kotlin.psi.KtCallableReferenceExpression,
                                    -> return true

                                    is KtNamedFunction ->
                                        return (child.initializer as KtNamedFunction).name == null

                                    else -> {}
                                }
                                return child.typeReference?.text?.contains("->") == true
                            }
                        }
                    }

                    else -> {}
                }
                cursor = cursor.parent
            }
            return false
        }

        private fun lowerLambdaBody(lambdaPsi: KtLambdaExpression): String {
            val statements = lambdaPsi.bodyExpression?.statements ?: return unknown(lambdaPsi)
            var result = unknown(lambdaPsi)
            val inlined = InlinedLambda(labelsOf(lambdaPsi), exits.size)
            inlinedLambdas.addLast(inlined)
            statements.forEachIndexed { index, statement ->
                if (index == statements.lastIndex) {
                    // The last statement carries the lambda's value WHEN it is
                    // a value expression; a return/throw arm yields no value.
                    result = when (statement) {
                        is KtReturnExpression, is KtThrowExpression, is KtBlockExpression -> {
                            lowerStatement(statement)
                            "null-reg"
                        }
                        is KtProperty -> {
                            lowerStatement(statement)
                            "v${statement.name ?: "local$temp"}"
                        }
                        else -> lowerExpr(statement, Pos.NESTED)
                    }
                } else {
                    lowerStatement(statement)
                }
            }
            inlinedLambdas.removeLast()
            val end = inlined.endId ?: return result
            if (!terminates()) endLambda(inlined, result)
            startBlock(end)
            return t().also { emit(KirPhi(it, inlined.values.toMap())) }
        }
        private fun lambda(psi: KtLambdaExpression): String {
            // A standalone lambda value (an argument to a higher-order call,
            // a function-valued local) is EXTRACTED into its own KIR function
            // so the summary engine can compute a summary for the body and
            // apply it where the lambda is passed or invoked (the higher-
            // order item; the `lambda-inlined` deviation named this as the
            // missing lowering). The KirLambda instruction keeps the
            // canonical name of the extracted body plus the CAPTURES: the
            // enclosing registers the body reads, in the order the extracted
            // function's capture parameters expect them.
            val reg = t()
            val extracted = lambdaContext?.let { extractLambda(psi, it) }
            emit(
                KirLambda(
                    reg,
                    extracted?.first ?: "<lambda>",
                    extracted?.second ?: emptyList(),
                ),
            )
            return reg
        }

        /**
         * Lowers [psi]'s body into a fresh [BodyLower], discovers the free
         * registers it reads from this scope, renames them into capture
         * parameters (`%c<i>`), and registers the extracted function.
         *
         * Naming rules that make the rewrite unambiguous without a register
         * namespace prefix: the extracted body's temporaries start ABOVE this
         * body's counter (they can never collide with a capture name), and
         * captures are renamed at USE positions only, so a body-local that
         * shares a name with an enclosing local stays a body-local (Kotlin's
         * shadowing). The rewrite renames a capture read even when the body
         * later defines the same v-name — the pre-definition read is the
         * capture, which is the semantics that matters for taint.
         */
        /**
         * Does this lambda body read the implicit `it` that belongs to THIS
         * lambda? An inner lambda that declares no parameter of its own owns
         * the `it` inside it, so the scan stops there; an inner lambda that
         * declares one shadows nothing, and an `it` under it is still ours.
         * Missing a reference costs a parameter that carries no taint;
         * inventing one would mis-address every later argument, so the doubt
         * is resolved toward not inventing.
         */
        private fun referencesImplicitIt(body: KtExpression): Boolean {
            var found = false
            body.accept(object : KtTreeVisitorVoid() {
                override fun visitLambdaExpression(expression: KtLambdaExpression) {
                    if (expression.valueParameters.isNotEmpty()) super.visitLambdaExpression(expression)
                }

                override fun visitSimpleNameExpression(expression: org.jetbrains.kotlin.psi.KtSimpleNameExpression) {
                    if (expression.getReferencedName() == "it") found = true
                    super.visitSimpleNameExpression(expression)
                }
            })
            return found
        }

        private fun extractLambda(psi: KtLambdaExpression, context: LambdaContext): Pair<String, List<String>>? {
            val bodyPsi = psi.bodyExpression ?: return null
            val ordinal = context.ordinal++
            val canonical = "$enclosingCanonical\$lambda$ordinal"
            val bodyLower = BodyLower(
                context.failures,
                context.resolve,
                context.resolveProperty,
                functionPsi,
                lambdaContext = context,
                enclosingCanonical = canonical,
                tempStart = temp,
            )
            val valueParams = if (psi.valueParameters.isEmpty() && referencesImplicitIt(bodyPsi)) {
                // Kotlin's implicit lambda parameter is a REAL parameter with
                // no PSI: `{ exec(it) }` declares nothing, so the extraction
                // gave the body no value parameter and the read of `it`
                // became a register nothing defines. Every interprocedural
                // channel that speaks parameter indices — the invoke-binds
                // above all — then had nothing to bind, and the taint died at
                // the invocation. The review's probe found this: `viaLambda {
                // s -> exec(s) }` publishes the flow and `viaLambda {
                // exec(it) }`, the far commoner spelling, does not. Declared
                // here so the two spellings are one capability.
                listOf(KirParam("%p0", "it", null, receiver = false))
            } else {
                psi.valueParameters.mapIndexed { index, param ->
                    // A DESTRUCTURED parameter — `{ (a, b) -> }` — has no
                    // name of its own, and a nameless parameter is not a
                    // parameter the rest of the engine can bind: it is named
                    // here so the value arrives, and the entries are then
                    // bound off it by `bindDestructuredParameters`.
                    val name = param.name
                        ?: param.destructuringDeclaration?.let { "\$destructured$index" }
                    KirParam("%p$index", name, param.typeReference?.text, receiver = false)
                }
            }
            bodyLower.bindParameters(valueParams)
            bodyLower.bindDestructuredParameters(psi, valueParams)
            // An extension lambda's bare calls on its receiver are made on
            // `vthis`, which becomes `%r0` below.
            if (context.lambdaHasReceiver(psi)) bodyLower.bindLambdaReceiver(psi.functionLiteral, "vthis")
            val statements = bodyPsi.statements
            for ((index, statement) in statements.withIndex()) {
                if (index < statements.lastIndex) {
                    bodyLower.lowerStatement(statement)
                    continue
                }
                // The last statement carries the lambda's value WHEN it is a
                // value expression; a return/throw arm yields no value.
                when (statement) {
                    is KtReturnExpression, is KtThrowExpression -> bodyLower.lowerStatement(statement)
                    is KtProperty -> {
                        bodyLower.lowerStatement(statement)
                        bodyLower.returnValue("v${statement.name ?: "local"}")
                    }

                    else -> bodyLower.returnValue(bodyLower.lowerExpr(statement, Pos.NESTED))
                }
            }
            bodyLower.returnIfOpen()
            val body = bodyLower.finish()
            val instructions = body.blocks.flatMap { it.instructions }
            val bodyDefs = instructions.flatMap { it.defs }.toHashSet() + valueParams.map { it.register }
            // An extension lambda's `vthis` is its OWN receiver (renamed to
            // `%r0` below), never the enclosing function's `this`: collected
            // as a capture as well, it added a parameter nothing read and
            // shifted every later parameter's index.
            val ownReceiver = context.lambdaHasReceiver(psi)
            val captureRegs = instructions
                .flatMap { it.uses }
                .filter { it !in bodyDefs }
                .filter { it in definedRegisters }
                .filter { !(ownReceiver && it == "vthis") }
                .distinct()
            val captureParams = captureRegs.mapIndexed { index, reg -> KirParam("%c$index", "capture$reg", null, receiver = false) }
            // An EXTENSION lambda's implicit `this`. `build { cmd = raw }` for
            // `block: Builder.() -> Unit` lowers its body to
            // `fieldset vthis vthis.cmd = ...`, and `vthis` is free: not
            // defined in the body and not a register of the enclosing scope,
            // because the enclosing function has no `this` of its own. That
            // is precisely the signature of an implicit receiver, so the body
            // takes it as a parameter and the invoke site binds it. Without
            // it the write landed on a register nobody owned, and a DSL
            // block — the idiom Gradle and Android code is made of — moved
            // nothing to its caller.
            //
            // RESOLUTION decides ALONE (the receiver convention, documented
            // on KirLambda): the invoke site ALWAYS passes the extension
            // receiver as argument 0, so the body ALWAYS takes it as `%r0`
            // when the expected type carries one. Earlier cuts also asked the
            // body — first "a free `vthis` that is written to" (wrong twice:
            // a class-qualified call lowers its qualifier as a `fieldget` on
            // `vthis`, and an ORDINARY lambda nested inside a DSL block sees
            // the outer lambda's receiver as free, so it stole an `%r0` of
            // its own and shifted every one of its real parameters by one),
            // then merely "the body touches `vthis` at all" — and a lambda
            // that IGNORES its receiver declined the parameter while the
            // invoke still passed the argument, binding every value parameter
            // one position off. The expected type is the only thing that
            // knows, and a body that never mentions `this` still receives
            // one.
            val implicitReceiver = context.lambdaHasReceiver(psi)
            val receiverParams = if (implicitReceiver) {
                listOf(KirParam("%r0", "this", null, receiver = false))
            } else {
                emptyList()
            }
            val rename = captureRegs.withIndex().associate { (index, reg) -> reg to "%c$index" } +
                if (implicitReceiver) mapOf("vthis" to "%r0") else emptyMap()
            val rewritten = body.blocks.map { block ->
                block.copy(instructions = block.instructions.map { ins -> ins.mapRegisters({ rename[it] ?: it }, defsToo = false) })
            }
            val function =
                KirFunction(
                    canonicalName = canonical,
                    jvmDescriptor = null,
                    purl = "",
                    file = psi.containingFile?.virtualFile?.path
                        ?: functionPsi.containingFile?.virtualFile?.path ?: "<memory>",
                    line = psi.line(),
                    column = psi.column(),
                    params = captureParams + receiverParams + valueParams,
                    returnType = null,
                    modifiers = emptySet(),
                    visibility = "private",
                    enclosingClass = null,
                    overrides = emptyList(),
                    overriddenBy = emptyList(),
                    annotations = emptyList(),
                    syntheticCause = null,
                    body = KirBody(rewritten),
                    supertypes = emptyList(),
                    ownerFlags = emptySet(),
                    ownerAnnotations = emptyList(),
                    ownerVisibility = null,
                )
            context.functions.add(LoweredFunction(psi, function))
            return canonical to captureRegs
        }
    }

    /**
     * The FQNs a class name written in [file] can mean: itself when already
     * qualified, the explicit import that names it (by alias or last
     * segment), else one candidate per star import. Syntax only.
     */
    internal fun importedClassNamesIn(file: org.jetbrains.kotlin.psi.KtFile, written: String): List<String> {
        if (written.isEmpty()) return emptyList()
        val head = written.substringBefore('.')
        val rest = written.removePrefix(head)
        // `org.springframework.jdbc.core.JdbcTemplate` is already an FQN.
        if (head.firstOrNull()?.isLowerCase() == true && rest.isNotEmpty()) return listOf(written)
        val imports = file.importDirectives
        imports.firstOrNull { directive ->
            !directive.isAllUnder && (directive.aliasName ?: directive.importedFqName?.shortName()?.asString()) == head
        }?.importedFqName?.asString()?.let { return listOf(it + rest) }
        return imports
            .filter { it.isAllUnder }
            .mapNotNull { it.importedFqName?.asString() }
            .map { "$it.$written" }
            .distinct()
    }

    /** `kotlin.Function0.invoke` .. `kotlin.FunctionN.invoke`: an invoke of a function VALUE. */
    private val FUNCTION_INVOKE = Regex("""kotlin\.Function\d+\.invoke""")

    private val SCOPE_FUNCTIONS = setOf("let", "run", "apply", "also", "with", "use")

    /**
     * Standard-library builders, by resolved FQN, with the builder each one's
     * lambda receives and the call that turns it into the result (none: the
     * builder is the result). `buildString(action)` is defined as
     * `StringBuilder().apply(action).toString()`.
     */
    private val BUILDER_FUNCTIONS: Map<String, Pair<String, String?>> = mapOf(
        "kotlin.text.buildString" to ("java.lang.StringBuilder" to "java.lang.StringBuilder.toString"),
        "kotlin.collections.buildList" to ("java.util.ArrayList" to null),
        "kotlin.collections.buildSet" to ("java.util.LinkedHashSet" to null),
        "kotlin.collections.buildMap" to ("java.util.LinkedHashMap" to null),
    )

    private val BUILDER_FUNCTION_NAMES = BUILDER_FUNCTIONS.keys.map { it.substringAfterLast('.') }.toSet()

    /**
     * Coroutine builders whose trailing lambda produces the builder's own
     * value: `flow { emit(x) }` — the body's `emit` (and `channelFlow`'s
     * `send`) calls assign their argument into the builder's value register,
     * which is what the downstream operators and `collect` read.
     */
    private val FLOW_VALUE_BUILDERS = setOf("flow", "channelFlow")

    /**
     * Flow operators whose trailing lambda receives the flow's element: the
     * flow value (the receiver) is bound to the lambda's parameter, so
     * `collect { sink(it) }` reads the flow value and `map { it }` passes it
     * through; the operator's value is the body's value, so a sanitizing
     * `map` body sanitizes everything downstream of it.
     */
    private val FLOW_ELEMENT_OPERATORS = setOf(
        "map", "mapNotNull", "transform", "filter", "filterNot", "onEach",
        "collect", "collectLatest", "forEach", "single", "first", "last",
    )

    /**
     * Suspending builders whose body is analysed plainly in the caller's
     * context: `launch`, `withContext`, `runBlocking`, `LaunchedEffect`
     * capture their closure and run it; `async` additionally values as its
     * body's value, which is what makes `async { t }.await()` a
     * receiver-to-result passthrough on the body value (`Deferred.await` is
     * a pack entry).
     */
    private val SUSPEND_BUILDERS = setOf("launch", "async", "withContext", "runBlocking", "LaunchedEffect")

    /** The flow/channel packages an inlining-eligible callee must resolve into. */
    private const val FLOW_PACKAGE = "kotlinx.coroutines.flow."
    private const val COROUTINES_PACKAGE = "kotlinx.coroutines."

    /**
     * Which binding a builder call gets. When resolution FAILED the call's
     * FQN is unknown and the NAME decides: an unresolved `collect { }` is
     * modelled the same way as the resolved one, because skipping the body
     * (the earlier behaviour) loses the very flows this change exists for. A
     * RESOLVED callee outside the coroutines packages never inlines —
     * `xs.map { }` over a collection keeps its pack passthrough, and the
     * lambda parameter keeps collection element semantics.
     */
    private fun coroutineBuilderBinding(name: String, fqn: String?): String? = when {
        name in FLOW_VALUE_BUILDERS && (fqn == null || fqn.startsWith(FLOW_PACKAGE)) -> "value-builder"
        name in FLOW_ELEMENT_OPERATORS && (fqn == null || fqn.startsWith(FLOW_PACKAGE)) -> "element-operator"
        name == "async" && (fqn == null || fqn.startsWith(COROUTINES_PACKAGE)) -> "async"
        name in SUSPEND_BUILDERS && (fqn == null || fqn.startsWith(COROUTINES_PACKAGE) || fqn == "androidx.compose.runtime.LaunchedEffect") -> "plain"
        else -> null
    }

    private fun KtCallExpression.hasLambdaArgument(): Boolean =
        valueArguments.any { it.getArgumentExpression() is KtLambdaExpression }
}

private typealias KtDeclaration = org.jetbrains.kotlin.psi.KtDeclaration
