package io.cdxgen.kosi.front

import com.intellij.psi.SyntheticElement
import com.intellij.psi.PsiClass
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiModifierListOwner
import io.cdxgen.kosi.schema.AnnotationEvidence
import io.cdxgen.kosi.schema.Diagnostic
import io.cdxgen.kosi.schema.DiagnosticCodes
import io.cdxgen.kosi.schema.ImportUsage
import io.cdxgen.kosi.schema.Position
import io.cdxgen.kosi.schema.Severity
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.analyze
import org.jetbrains.kotlin.analysis.api.components.KaDiagnosticCheckerFilter
import org.jetbrains.kotlin.analysis.api.diagnostics.KaSeverity
import org.jetbrains.kotlin.analysis.api.components.allOverriddenSymbols
import org.jetbrains.kotlin.analysis.api.projectStructure.KaSourceModule
import org.jetbrains.kotlin.analysis.api.resolution.KaFunctionCall
import org.jetbrains.kotlin.analysis.api.resolution.symbols
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaFunctionSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.symbol
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.analysis.api.javaInterop.mapToJvmTypeDescriptor
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtDeclaration
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtModifierListOwner
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.KtTypeAlias
import org.jetbrains.org.objectweb.asm.Type

/**
 * The resolved tier: symbol-resolved declarations, imports and usages over the
 * standalone session's merged workspace module. Facts the syntax tier reads
 * from PSI text stay text-shaped here (names, signatures, modifiers), so the
 * tiers differ only in what resolution ADDS: `jvmOwner`/`jvmDescriptor`,
 * `supertypes`, `overrides`, Java-source declarations, resolved-call counting
 * and resolution diagnostics.
 *
 * Structural rule: the 2.4 Analysis API resolves its operations only inside
 * the `analyze` block it gives a session to, so every symbol fact below is
 * computed in straight-line loops inside that block, keyed by symbol, and the
 * (pure-PSI) emission reads the maps. No `Ka*` value leaves this object.
 */
@OptIn(
    org.jetbrains.kotlin.analysis.api.KaExperimentalApi::class,
    org.jetbrains.kotlin.analysis.api.KaIdeApi::class,
    org.jetbrains.kotlin.analysis.api.KaContextParameterApi::class,
    org.jetbrains.kotlin.analysis.api.KaNonPublicApi::class,
)
object ResolvedAnalyzer {

    class ResolvedDeclaration(
        val name: String,
        val qualifiedName: String,
        val canonicalName: String,
        val kind: String,
        val signature: String?,
        val returnType: String?,
        val extensionReceiverType: String?,
        val visibility: String,
        val modifiers: List<String>,
        val annotations: List<AnnotationEvidence>,
        val overrides: List<String>,
        val supertypes: List<String>,
        val jvmOwner: String?,
        val jvmDescriptor: String?,
        val position: Position,
        val parameterAnnotations: Map<String, List<AnnotationEvidence>> = emptyMap(),
        /**
         * Supertype SHORT names as PSI writes them, for the entries
         * resolution could not type (no jar for them on the classpath).
         */
        val unresolvedSupertypes: List<String> = emptyList(),
    )

    data class ResolvedFileFacts(
        val relativePath: String,
        val modulePath: String,
        val packageName: String,
        val imports: List<ImportUsage>,
        val declarations: List<ResolvedDeclaration>,
        val usages: List<SyntaxAnalyzer.RawUsage>,
        val diagnostics: List<Diagnostic>,
        val callsTotal: Int,
        val callsResolved: Int,
        val resolutionErrorCodes: Map<String, Int>,
        /**
         * Symbol operations that threw. The Analysis API is not total — a
         * symbol can fail to build on broken or partially-resolvable code —
         * and this tier degrades to text-derived evidence when it does. The
         * count is what makes that degradation visible: without it, an API
         * change that broke resolution wholesale would produce a report that
         * merely looks like the syntax tier.
         */
        val symbolFailures: Int,
        /**
         * Annotation SHORT name -> the fully-qualified names it resolved to
         * in this file. Declarations carry only the short name (the report's
         * `AnnotationEvidence`), and the endpoint detector matches framework
         * patterns on the FQN, so the two were bridged by scanning KIR
         * FUNCTION annotations — which cannot see a class whose only members
         * are properties. Ktor's `@Resource("/articles")` on such a class
         * then resolved to the bare name `Resource`, matching no pattern.
         */
        val annotationFqnsByShortName: Map<String, Set<String>> = emptyMap(),
        /** Null for a file that was not read in full. */
        val callerFacts: CallerFacts? = null,
    )

    /**
     * Whether a throwable must abort the run instead of degrading the one
     * symbol read that surfaced it: the JVM's own failures (out of memory,
     * an internal VM error) leave the machine unable to keep analysing, and
     * counting one as another unreadable symbol would publish a report that
     * looks like clean code. The platform's assertion Errors, which the
     * Throwable catches exist for, degrade the single read; a stack overflow
     * keeps the per-unit degrade the syntax tier already applies.
     */
    private fun isJvmFatal(t: Throwable): Boolean =
        t is VirtualMachineError && t !is StackOverflowError

    fun run(
        env: AnalysisEnvironment,
        module: KaSourceModule,
        fileRelPathByAbsolute: Map<String, Pair<String, String>>,
    ): List<ResolvedFileFacts> {
        val files = mutableListOf<Triple<KtFile?, PsiElement, Pair<String, String>>>()
        for ((_, psiFiles) in env.session.modulesWithFiles) {
            for (psi in psiFiles) {
                val abs = psi.virtualFile?.path ?: continue
                val rel = fileRelPathByAbsolute[abs] ?: continue
                when (psi) {
                    is KtFile -> files.add(Triple(psi, psi, rel))
                    is PsiJavaFile -> files.add(Triple(null, psi, rel))
                }
            }
        }
        files.sortBy { it.third.first }

        val out = mutableListOf<ResolvedFileFacts>()
        // The Analysis API resolves its operations only lexically inside the
        // `analyze` block it hands a session to, so the whole per-file pass
        // lives in this one scope: loops only, no helper functions calling
        // session operations.
        analyze(module) {
        fileLoop@ for ((ktFile, psi, rel) in files) {
        val relativePath = rel.first
        val modulePath = rel.second
        val lines = SyntaxAnalyzer.LineIndex(psi.text)
        val declarations = mutableListOf<ResolvedDeclaration>()
        val usages = mutableListOf<SyntaxAnalyzer.RawUsage>()
        val diagnostics = mutableListOf<Diagnostic>()
        var callsTotal = 0
        var callsResolved = 0
        // Every symbol operation below degrades to text-derived evidence when
        // it throws; each such degrade is counted so the report can say so.
        // The catches are Throwable: the platform raises assertion Errors on
        // symbols it cannot build (observed: an FIR cache inconsistency on a
        // Java nested class of lwjgl3), and an Error that escaped the degrade
        // boundary killed the whole run instead of the one symbol read.
        var symbolFailures = 0
        val unresolvedSample = mutableListOf<String>()
        val errorCodes = LinkedHashMap<String, Int>()

        // The file's walk budget. The measure is iterative; everything
        // below descends the PSI (or Java) tree recursively — kosi's
        // visitors, the syntax pass, the platform's own flattener inside the
        // default visitBinaryExpression — and is safe only under the cap. A
        // file over it ships with package-level facts only and the
        // diagnostic names it and its depth.
        val psiDepth = WalkBudgets.psiMaxDepth(psi)
        if (psiDepth > WalkBudgets.PSI_DEPTH_CAP) {
            diagnostics.add(
                Diagnostic(
                    code = DiagnosticCodes.PSI_DEPTH_CAP,
                    severity = Severity.WARNING,
                    message = "$relativePath nests $psiDepth syntax level(s), past the " +
                        "${WalkBudgets.PSI_DEPTH_CAP}-level walk budget; its declarations, usages and " +
                        "lowering were not derived",
                    position = Position(relativePath, 1, 1),
                    count = 1,
                ),
            )
            out.add(
                ResolvedFileFacts(
                    relativePath = relativePath,
                    modulePath = modulePath,
                    packageName = (ktFile as? KtFile)?.packageFqName?.asString()
                        ?: (psi as? PsiJavaFile)?.packageName ?: "",
                    imports = emptyList(),
                    declarations = emptyList(),
                    usages = emptyList(),
                    diagnostics = diagnostics,
                    callsTotal = 0,
                    callsResolved = 0,
                    resolutionErrorCodes = emptyMap(),
                    symbolFailures = 0,
                ),
            )
            continue@fileLoop
        }

        // The per-file boundary. Whatever below throws
        // StackOverflowError degrades THIS file to a named diagnostic; the
        // run completes for every other file.
        try {

            if (ktFile != null) {
                // Usages keep the syntax tier's text shapes (model matching).
                val syntax = SyntaxAnalyzer(env, relativePath, modulePath, collectDeclarations = false, targets = ResolvedUsageTargets(this))
                val syntaxResult = syntax.analyze(ktFile)
                usages.addAll(syntaxResult.usages)
                diagnostics.addAll(syntaxResult.diagnostics)

                val imports = ktFile.importDirectives.mapNotNull { directive ->
                    val fqName = directive.importedFqName?.asString() ?: return@mapNotNull null
                    ImportUsage(
                        name = SyntaxAnalyzer.normalizeName(fqName),
                        alias = directive.aliasName,
                        star = directive.isAllUnder,
                        purl = null,
                        filePath = relativePath,
                        position = positionAt(lines, relativePath, directive.textOffset),
                    )
                }

                val walked = mutableListOf<KtDeclaration>()
                val callExpressions = mutableListOf<KtCallExpression>()
                ktFile.accept(object : KtTreeVisitorVoid() {
                    override fun visitDeclaration(declaration: KtDeclaration) {
                        // A parameter of a function type such as `(Int) -> Unit` declares nothing and has no symbol.
                        if (declaration !is KtParameter || !declaration.isFunctionTypeParameter) walked.add(declaration)
                        super.visitDeclaration(declaration)
                    }

                    override fun visitCallExpression(expression: KtCallExpression) {
                        callExpressions.add(expression)
                        super.visitCallExpression(expression)
                    }
                })

                // Pass 1: resolve every walked declaration to its symbol.
                data class Sym(
                    val declaration: KtDeclaration,
                    val symbol: org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol?,
                )
                val resolved = walked.map { declaration ->
                    val symbol = try {
                        declaration.symbol
                    } catch (t: Throwable) {
                        if (isJvmFatal(t)) throw t
                        symbolFailures++
                        null
                    }
                    Sym(declaration, symbol)
                }

                // Pass 2: compute every symbol-derived fact up front, keyed by
                // symbol, so emission is pure data assembly.
                val visibilityOf = HashMap<org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol, String>()
                val overridesOf = HashMap<org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol, List<String>>()
                val supertypesOf = HashMap<org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol, List<String>>()
                val annotationsOf = HashMap<org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol, List<AnnotationEvidence>>()
                val annotationFqns = HashMap<String, MutableSet<String>>()
                val modifiersOf = HashMap<org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol, List<String>>()
                val jvmOf = HashMap<org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol, Pair<String?, String?>>()
                for ((_, symbol) in resolved) {
                    if (symbol == null || visibilityOf.containsKey(symbol)) continue
                    visibilityOf[symbol] = visibilityName(symbol)
                    overridesOf[symbol] = try {
                        if (symbol is org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol) {
                            symbol.allOverriddenSymbols
                                .mapNotNull { it.callableId?.asSingleFqName()?.asString() }
                                .toList()
                                .distinct()
                        } else {
                            emptyList()
                        }
                    } catch (t: Throwable) {
                        if (isJvmFatal(t)) throw t
                        symbolFailures++
                        emptyList()
                    }
                    supertypesOf[symbol] = try {
                        if (symbol is KaClassSymbol) {
                            symbol.superTypes.mapNotNull { (it as? KaClassType)?.classId?.asSingleFqName()?.asString() }
                                .filter { it != "kotlin.Any" }
                                .distinct()
                        } else {
                            emptyList()
                        }
                    } catch (t: Throwable) {
                        if (isJvmFatal(t)) throw t
                        symbolFailures++
                        emptyList()
                    }
                    annotationsOf[symbol] = try {
                        (symbol as? org.jetbrains.kotlin.analysis.api.annotations.KaAnnotated)
                            ?.annotations
                            ?.onEach { annotation ->
                                val short = annotation.classId?.shortClassName?.asString()
                                val fqn = annotation.classId?.asSingleFqName()?.asString()
                                if (short != null && fqn != null) {
                                    annotationFqns.getOrPut(short) { mutableSetOf() }.add(fqn)
                                }
                            }
                            ?.map { AnnotationEvidence(
                                name = it.classId?.shortClassName?.asString()
                                    ?: it.classId?.asSingleFqName()?.asString()
                                    ?: "<annotation>",
                                value = it.arguments.asSequence()
                                    .mapNotNull { arg -> arg.expression }
                                    .mapNotNull { v -> (v as? org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue.ConstantValue)?.value?.toString() }
                                    .firstOrNull(),
                                // The argument's NAME is the difference between
                                // `consumes` and `produces`; without this map the
                                // endpoint detector cannot tell them apart.
                                // A POSITIONAL argument lands under `value` — the
                                // JAX-RS spellings (`@Consumes("application/json")`,
                                // `@RolesAllowed(["admin"])`) read theirs from
                                // there.
                                namedValues = it.arguments.mapNotNull { arg ->
                                    val argName = arg.name?.asString() ?: "value"
                                    val constants = constantValuesOf(arg.expression) ?: referenceTextOf(arg.expression)?.let(::listOf)
                                        ?: return@mapNotNull null
                                    argName to constants
                                }.toMap(),
                                // An argument the resolver typed but could not
                                // evaluate (a constant from a library that is
                                // not on the classpath) keeps its source text,
                                // marked a reference: the endpoint detector
                                // folds it against the sources or reports the
                                // path unresolved, instead of reading nothing
                                // and publishing the class path alone.
                                references = it.arguments.mapNotNullTo(HashSet()) { arg ->
                                    if (constantValuesOf(arg.expression) == null) referenceTextOf(arg.expression) else null
                                },
                                // Placeholder: the real offset comes from the
                                // declaration's PSI annotation entry at emission.
                                position = positionAt(lines, relativePath, 0),
                                fqn = it.classId?.asSingleFqName()?.asString(),
                                classes = it.arguments.mapNotNull { arg ->
                                    val literal = arg.expression as? org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue.ClassLiteralValue
                                    literal?.classId?.let { id -> (arg.name?.asString() ?: "value") to id.asSingleFqName().asString() }
                                }.toMap(),
                            ) }
                            ?: emptyList()
                    } catch (t: Throwable) {
                        if (isJvmFatal(t)) throw t
                        symbolFailures++
                        emptyList()
                    }
                    modifiersOf[symbol] = when (symbol) {
                        is org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol ->
                            if (symbol.modality == org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.ABSTRACT) {
                                listOf("abstract")
                            } else {
                                emptyList()
                            }

                        is KaClassSymbol -> buildList {
                            if (symbol.modality == org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.ABSTRACT) add("abstract")
                            if (symbol.modality == org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality.SEALED) add("sealed")
                        }

                        else -> emptyList()
                    }
                    jvmOf[symbol] = try {
                        val callable = symbol as? KaCallableSymbol
                        if (callable == null) {
                            null to null
                        } else {
                            val owner = callable.containingJvmClassName?.replace('.', '/')
                            val descriptor = when (callable) {
                                is KaConstructorSymbol ->
                                    JvmSignatures.voidMethodDescriptor(
                                        callable.valueParameters.map { Type.getType(it.returnType.mapToJvmTypeDescriptor()) },
                                    )

                                is KaPropertySymbol -> null // no single JVM member; accessors carry it

                                is KaFunctionSymbol -> {
                                    val params = buildList {
                                        callable.receiverParameter?.let { add(Type.getType(it.returnType.mapToJvmTypeDescriptor())) }
                                        callable.valueParameters.forEach { add(Type.getType(it.returnType.mapToJvmTypeDescriptor())) }
                                    }
                                    JvmSignatures.methodDescriptor(
                                        Type.getType(callable.returnType.mapToJvmTypeDescriptor()),
                                        params,
                                    )
                                }

                                else -> null
                            }
                            owner to descriptor
                        }
                    } catch (t: Throwable) {
                        if (isJvmFatal(t)) throw t
                        symbolFailures++
                        null to null
                    }
                }

                // Pass 3: emission, pure PSI + computed facts.
                for ((declaration, symbol) in resolved) {
                    val shape = declarationShapes(declaration) ?: continue
                    val name = declaration.name ?: "<anonymous>"
                    val pkg = ktFile.packageFqName.asString()
                    val canonical = SyntaxAnalyzer.joinCanonical(pkg, containerChain(declaration), name)
                    declarations.add(
                        ResolvedDeclaration(
                            name = name,
                            qualifiedName = "$modulePath:$canonical",
                            canonicalName = canonical,
                            kind = shape.kind,
                            signature = shape.signature,
                            returnType = shape.returnType,
                            extensionReceiverType = shape.extensionReceiver,
                            visibility = symbol?.let { visibilityOf[it] } ?: psiVisibility(declaration) ?: "public",
                            // Distinct: `abstract`/`sealed` are visible both in
                            // the PSI modifier list and in the symbol's modality,
                            // and the same word twice in modifiers[] is not two
                            // facts.
                            modifiers = (psiModifiers(declaration) + (symbol?.let { modifiersOf[it] } ?: emptyList()))
                                .distinct(),
                            annotations = run {
                                val typed = ((symbol?.let { annotationsOf[it] } ?: emptyList()).map { evidence ->
                                val entry = declaration.annotationEntries.firstOrNull { candidate ->
                                    candidate.shortName?.asString() == evidence.name
                                }
                                // An argument the resolver could not evaluate is
                                // absent from the typed annotation (a constant
                                // from a library not on the classpath): PSI still
                                // has it, as a reference the endpoint detector
                                // folds or reports unresolved (atom-tools#95).
                                val written = entry?.let { SyntaxAnalyzer.annotationEvidenceOf(it) }
                                // PSI's values replace the typed ones for an
                                // argument that holds a reference the resolver
                                // DROPPED: absent altogether, or an array that
                                // lost the elements it could not evaluate
                                // (`value = [LibPaths.X, "/lit"]` typed to
                                // `["/lit"]`, silently one path short).
                                val missing = written?.namedValues.orEmpty().filter { (key, values) ->
                                    val typedValues = evidence.namedValues[key]
                                    values.any { it in written!!.references } &&
                                        (typedValues == null || typedValues.size < values.size)
                                }
                                evidence.copy(
                                    position = positionAt(
                                        lines,
                                        relativePath,
                                        entry?.textOffset ?: declaration.textOffset,
                                    ),
                                    namedValues = evidence.namedValues + missing,
                                    references = evidence.references + missing.values.flatten().filter { it in written!!.references },
                                )
                            }).filter { it.name != "<error>" }
                                // Entries the resolver could not type (no jar
                                // on the classpath): PSI's short name and
                                // literal arguments, resolved later through
                                // the file's explicit import.
                                val typedNames = typed.mapTo(HashSet()) { it.name }
                                typed + declaration.annotationEntries
                                    .filter { entry -> entry.shortName?.asString()?.let { it !in typedNames } == true }
                                    .map { entry ->
                                        SyntaxAnalyzer.annotationEvidenceOf(entry, positionAt(lines, relativePath, entry.textOffset)).copy(
                                            // An annotation of an accessor or a field is not among those of the property.
                                            fqn = nameOfAnnotation(entry),
                                        )
                                    }
                            },
                            overrides = symbol?.let { overridesOf[it] } ?: emptyList(),
                            supertypes = symbol?.let { supertypesOf[it] } ?: emptyList(),
                            unresolvedSupertypes = (declaration as? org.jetbrains.kotlin.psi.KtClassOrObject)?.let { klass ->
                                val typed = (symbol?.let { supertypesOf[it] } ?: emptyList()).mapTo(HashSet()) { it.substringAfterLast('.') }
                                klass.superTypeListEntries.mapNotNull { entry ->
                                    entry.typeReference?.text?.substringBefore('<')?.substringAfterLast('.')?.trim()
                                        ?.takeIf { it.isNotEmpty() && it !in typed }
                                }
                            } ?: emptyList(),
                            jvmOwner = symbol?.let { jvmOf[it]?.first },
                            jvmDescriptor = symbol?.let { jvmOf[it]?.second },
                            position = positionAt(lines, relativePath, declaration.textOffset),
                            parameterAnnotations = when {
                                declaration is org.jetbrains.kotlin.psi.KtNamedFunction -> declaration.valueParameters
                                declaration is KtClass && declaration.isAnnotation() -> declaration.primaryConstructorParameters
                                else -> emptyList()
                            }.let { parameters -> SyntaxAnalyzer.parameterAnnotationsOf(parameters) { nameOfAnnotation(it) } },
                        ),
                    )
                }

                // Resolved-call counting: resolveCall yields the single-or-multi
                // call container; a container with symbols is a resolved call.
                for (expression in callExpressions) {
                    callsTotal++
                    val call = try {
                        expression.resolveCall()
                    } catch (t: Throwable) {
                        if (isJvmFatal(t)) throw t
                        null
                    }
                    val resolved = try {
                        call?.symbols?.isNotEmpty() == true
                    } catch (t: Throwable) {
                        if (isJvmFatal(t)) throw t
                        false
                    }
                    if (resolved) {
                        callsResolved++
                    } else if (System.getenv("KOSI_TRACE") != null && unresolvedSample.size < 25) {
                        unresolvedSample.add(relativePath + ": " + expression.text.take(80))
                    }
                }
                for (u in unresolvedSample) System.err.println("UNRESOLVED: " + u)

                // Resolution diagnostics, summarised: per-error floods would dwarf
                // the evidence on real projects; the count is the signal. Only
                // ERROR-severity factories count: the summary's own code is
                // `resolution-errors`, but it used to include DEPRECATION and the
                // other warning factories, which drowned the signal the §3 corpus
                // gate ratchets on — a stub that stops TYPECHECKING is
                // indistinguishable from one that is merely deprecated.
                val fileDiagnostics = try {
                    ktFile.collectDiagnostics(KaDiagnosticCheckerFilter.ONLY_COMMON_CHECKERS)
                        .filter { it.severity == KaSeverity.ERROR }
                } catch (t: Throwable) {
                    if (isJvmFatal(t)) throw t
                    emptyList()
                }
                for (d in fileDiagnostics) {
                    val code = d.factoryName ?: continue
                    errorCodes[code] = (errorCodes[code] ?: 0) + 1
                }
                if (errorCodes.isNotEmpty()) {
                    val summary = errorCodes.entries.sortedWith(
                        compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key },
                    ).joinToString(", ") { "${it.key}=${it.value}" }
                    diagnostics.add(
                        Diagnostic(
                            code = DiagnosticCodes.RESOLUTION_ERRORS,
                            severity = Severity.WARNING,
                            message = "frontend resolution reported ${fileDiagnostics.size} diagnostic(s) in " +
                                "$relativePath: $summary",
                            position = Position(relativePath, 1, 1),
                            count = fileDiagnostics.size,
                        ),
                    )
                }

                out.add(
                    ResolvedFileFacts(
                        relativePath = relativePath,
                        modulePath = modulePath,
                        packageName = ktFile.packageFqName.asString(),
                        imports = imports,
                        declarations = declarations,
                        usages = usages,
                        diagnostics = diagnostics,
                        callsTotal = callsTotal,
                        callsResolved = callsResolved,
                        resolutionErrorCodes = errorCodes,
                        symbolFailures = symbolFailures,
                        annotationFqnsByShortName = annotationFqns.mapValues { (_, v) -> v.toSet() },
                        callerFacts = CallerFacts().also { KotlinCallerFacts(this, it).read(ktFile) }
                            .takeIf { syntaxResult.diagnostics.isEmpty() && symbolFailures == 0 },
                    ),
                )
                continue@fileLoop
            }

            // Java source: same evidence through the same symbols, same pattern —
            // resolve up front in the loop, emit from the maps.
            val javaFile = psi as PsiJavaFile
            if (javaFile.moduleDeclaration != null) {
                out.add(
                    ResolvedFileFacts(
                        relativePath, modulePath, packageName = "", imports = emptyList(), declarations = emptyList(), usages = emptyList(), diagnostics = diagnostics,
                        callsTotal = 0, callsResolved = 0, resolutionErrorCodes = emptyMap(), symbolFailures = 0, callerFacts = JavaCallerFacts.ofModule(javaFile),
                    ),
                )
                continue@fileLoop
            }
            val positionOf = { element: PsiElement -> positionAt(lines, relativePath, element.textOffset) }
            val javaUsages = JavaUsages(positionOf)
            usages.addAll(javaUsages.usagesOf(javaFile))
            val javaClasses = mutableListOf<PsiClass>()
            collectJavaClasses(javaFile, javaClasses)
            val classSymbols = javaClasses.associateWith { psiClass ->
                try {
                    psiClass.namedClassSymbol
                } catch (t: Throwable) {
                    if (isJvmFatal(t)) throw t
                    symbolFailures++
                    null
                }
            }
            val javaMembers = javaClasses.flatMap { psiClass ->
                (psiClass.methods.toList<com.intellij.psi.PsiMember>() + psiClass.fields).filter { it !is SyntheticElement }
            }
            val memberSymbols = HashMap<com.intellij.psi.PsiMember, org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol?>()
            for (member in javaMembers) {
                memberSymbols[member] = try {
                    member.callableSymbol
                } catch (t: Throwable) {
                    if (isJvmFatal(t)) throw t
                    symbolFailures++
                    null
                }
            }
            val jvmByMember = HashMap<org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol, Pair<String?, String?>>()
            val visibilityByMember = HashMap<org.jetbrains.kotlin.analysis.api.symbols.KaDeclarationSymbol, String>()
            for ((_, symbol) in memberSymbols) {
                if (symbol == null || jvmByMember.containsKey(symbol)) continue
                visibilityByMember[symbol] = visibilityName(symbol)
                jvmByMember[symbol] = try {
                    val callable = symbol as? KaCallableSymbol
                    if (callable == null) {
                        null to null
                    } else {
                        val owner = callable.containingJvmClassName?.replace('.', '/')
                        val descriptor = when (callable) {
                            is KaConstructorSymbol ->
                                JvmSignatures.voidMethodDescriptor(
                                    callable.valueParameters.map { Type.getType(it.returnType.mapToJvmTypeDescriptor()) },
                                )

                            is KaPropertySymbol -> null

                            is KaFunctionSymbol -> {
                                val params = buildList {
                                    callable.receiverParameter?.let { add(Type.getType(it.returnType.mapToJvmTypeDescriptor())) }
                                    callable.valueParameters.forEach { add(Type.getType(it.returnType.mapToJvmTypeDescriptor())) }
                                }
                                JvmSignatures.methodDescriptor(
                                    Type.getType(callable.returnType.mapToJvmTypeDescriptor()),
                                    params,
                                )
                            }

                            else -> null
                        }
                        owner to descriptor
                    }
                } catch (t: Throwable) {
                    if (isJvmFatal(t)) throw t
                    symbolFailures++
                    null to null
                }
            }
            for (psiClass in javaClasses) {
                val name = psiClass.name ?: "<anonymous>"
                val canonical = javaCanonicalName(psiClass)
                val symbol = classSymbols[psiClass]
                declarations.add(
                    ResolvedDeclaration(
                        name = name,
                        qualifiedName = "$modulePath:$canonical",
                        canonicalName = canonical,
                        kind = when {
                            psiClass.isAnnotationType -> "annotation"
                            psiClass.isEnum -> "enum"
                            psiClass.isInterface -> "interface"
                            else -> "class"
                        },
                        signature = null,
                        returnType = null,
                        extensionReceiverType = null,
                        visibility = symbol?.let { visibilityByMember[it] } ?: javaVisibility(psiClass),
                        modifiers = javaModifiers(psiClass),
                        annotations = JavaAnnotations.evidenceOf(psiClass, positionOf),
                        overrides = emptyList(),
                        supertypes = try {
                            symbol?.let { s ->
                                (s as? KaClassSymbol)?.superTypes
                                    ?.mapNotNull { (it as? KaClassType)?.classId?.asSingleFqName()?.asString() }
                                    ?.filter { it != "kotlin.Any" }
                                    ?.distinct()
                            } ?: emptyList()
                        } catch (t: Throwable) {
                            if (isJvmFatal(t)) throw t
                            symbolFailures++
                            emptyList()
                        },
                        jvmOwner = symbol?.let { jvmByMember[it]?.first },
                        jvmDescriptor = symbol?.let { jvmByMember[it]?.second },
                        position = positionAt(lines, relativePath, psiClass.textOffset),
                    ),
                )

                for (method in psiClass.methods.filter { it !is SyntheticElement }) {
                    val methodSymbol = memberSymbols[method]
                    val callable = methodSymbol as? KaCallableSymbol
                    val params = method.parameterList.parameters.joinToString(", ") { p ->
                        "${p.name ?: "_"}: ${p.type.canonicalText.normalized()}"
                    }
                    declarations.add(
                        ResolvedDeclaration(
                            name = method.name,
                            qualifiedName = "$modulePath:${canonical}.${method.name}",
                            canonicalName = "${canonical}.${method.name}",
                            kind = if (method.isConstructor) "constructor" else "method",
                            signature = "fun ${method.name}($params)" +
                                method.returnType?.let { ": ${it.canonicalText.normalized()}" }.orEmpty(),
                            returnType = method.returnType?.canonicalText?.normalized(),
                            extensionReceiverType = null,
                            visibility = methodSymbol?.let { visibilityByMember[it] } ?: javaVisibility(method),
                            modifiers = javaModifiers(method),
                            annotations = JavaAnnotations.evidenceOf(method, positionOf),
                            overrides = try {
                                if (callable != null) {
                                    callable.allOverriddenSymbols
                                        .mapNotNull { it.callableId?.asSingleFqName()?.asString() }
                                        .toList().distinct()
                                } else {
                                    emptyList()
                                }
                            } catch (t: Throwable) {
                                if (isJvmFatal(t)) throw t
                                symbolFailures++
                                emptyList()
                            },
                            supertypes = emptyList(),
                            jvmOwner = methodSymbol?.let { jvmByMember[it]?.first },
                            jvmDescriptor = methodSymbol?.let { jvmByMember[it]?.second },
                            position = positionAt(lines, relativePath, method.textOffset),
                            parameterAnnotations = JavaAnnotations.parametersOf(method, positionOf),
                        ),
                    )
                }
                for (field in psiClass.fields.filter { it !is SyntheticElement }) {
                    val fieldSymbol = memberSymbols[field]
                    val callable = fieldSymbol as? KaCallableSymbol
                    declarations.add(
                        ResolvedDeclaration(
                            name = field.name,
                            qualifiedName = "$modulePath:${canonical}.${field.name}",
                            canonicalName = "${canonical}.${field.name}",
                            kind = "property",
                            signature = "val ${field.name}: ${field.type.canonicalText.normalized()}",
                            returnType = field.type.canonicalText.normalized(),
                            extensionReceiverType = null,
                            visibility = fieldSymbol?.let { visibilityByMember[it] } ?: javaVisibility(field),
                            modifiers = javaModifiers(field),
                            annotations = JavaAnnotations.evidenceOf(field, positionOf),
                            overrides = emptyList(),
                            supertypes = emptyList(),
                            jvmOwner = fieldSymbol?.let { jvmByMember[it]?.first },
                            jvmDescriptor = fieldSymbol?.let { jvmByMember[it]?.second },
                            position = positionAt(lines, relativePath, field.textOffset),
                        ),
                    )
                }
            }
            out.add(
                ResolvedFileFacts(
                    relativePath = relativePath,
                    modulePath = modulePath,
                    packageName = javaFile.packageName,
                    imports = javaUsages.importsOf(javaFile),
                    declarations = declarations,
                    usages = usages,
                    diagnostics = diagnostics,
                    callsTotal = 0,
                    callsResolved = 0,
                    resolutionErrorCodes = emptyMap(),
                    symbolFailures = symbolFailures,
                    annotationFqnsByShortName = JavaAnnotations.resolvedNamesOf(
                        javaClasses + javaMembers + javaMembers.filterIsInstance<com.intellij.psi.PsiMethod>().flatMap { it.parameterList.parameters.asList() },
                    ),
                    callerFacts = CallerFacts().also { JavaCallerFacts.read(javaFile, it) }
                        .takeIf { com.intellij.psi.util.PsiTreeUtil.findChildOfType(javaFile, com.intellij.psi.PsiErrorElement::class.java) == null },
                ),
            )
        } catch (t: Throwable) {
            if (isJvmFatal(t) || t is java.util.concurrent.CancellationException) throw t
            out.add(
                ResolvedFileFacts(
                    relativePath = relativePath,
                    modulePath = modulePath,
                    packageName = "",
                    imports = emptyList(),
                    declarations = emptyList(),
                    usages = emptyList(),
                    diagnostics = listOf(
                        if (t !is StackOverflowError) {
                            Diagnostic(
                                code = DiagnosticCodes.FILE_SKIPPED,
                                severity = Severity.ERROR,
                                message = "resolving $relativePath failed with ${t::class.simpleName}; the file was skipped and every other file was analysed",
                                position = Position(relativePath, 1, 1),
                                count = 1,
                            )
                        } else Diagnostic(
                            code = DiagnosticCodes.STACK_OVERFLOW_SKIPPED,
                            severity = Severity.ERROR,
                            message = "resolving $relativePath exhausted the stack; the file was skipped and " +
                                "every other file was analysed (the analysis runs on a " +
                                "${WalkBudgets.ANALYSIS_STACK_BYTES / (1L shl 20)} MB analysis stack)",
                            position = Position(relativePath, 1, 1),
                            count = 1,
                        ),
                    ),
                    callsTotal = 0,
                    callsResolved = 0,
                    resolutionErrorCodes = emptyMap(),
                    symbolFailures = 0,
                ),
            )
            continue@fileLoop
        }
        }
        }
        return out
    }

    /** Every class in the file, at any nesting depth. */
    private fun collectJavaClasses(file: PsiJavaFile, out: MutableList<PsiClass>) {
        for (psiClass in file.classes) collectJavaClass(psiClass, out)
    }

    private fun collectJavaClass(psiClass: PsiClass, out: MutableList<PsiClass>) {
        out.add(psiClass)
        for (inner in psiClass.innerClasses) collectJavaClass(inner, out)
    }

    private fun positionAt(lines: SyntaxAnalyzer.LineIndex, filename: String, offset: Int): Position =
        lines.positionAt(offset).copy(filename = filename)

    /**
     * The constant STRINGS one annotation argument carries, flattening array
     * arguments (`consumes = ["application/json"]` -> the elements). Null when
     * the argument is not constant-backed — an unprovable value is reported
     * as nothing rather than as a guess.
     */
    private fun constantValuesOf(value: org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue?): List<String>? {
        if (value == null) return null
        val constants = when (value) {
            is org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue.ConstantValue ->
                listOfNotNull(value.value?.toString())
            is org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue.ArrayValue ->
                value.values.flatMap { constantValuesOf(it) ?: emptyList() }
            // `method = [RequestMethod.POST]`: an enum entry is a constant
            // too, published under its entry name.
            is org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue.EnumEntryValue ->
                listOfNotNull(value.callableId?.callableName?.asString())
            else -> null
        }
        return constants?.map { it.removeSurrounding("\"") }?.ifEmpty { null }
    }

    /** The full name of the annotation that [entry] uses, or null when it does not resolve. */
    private fun org.jetbrains.kotlin.analysis.api.KaSession.nameOfAnnotation(entry: org.jetbrains.kotlin.psi.KtAnnotationEntry): String? = try {
        (entry.typeReference?.type as? KaClassType)?.classId?.asSingleFqName()?.asString()
    } catch (_: Exception) {
        null
    }

    /** The source text of a non-constant argument written as a (qualified) name, else null. */
    private fun referenceTextOf(value: org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue?): String? {
        if (value == null || value is org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue.ConstantValue ||
            value is org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue.ArrayValue ||
            value is org.jetbrains.kotlin.analysis.api.annotations.KaAnnotationValue.EnumEntryValue
        ) return null
        val text = value.sourcePsi?.text?.trim() ?: return null
        // A name, or a template / concatenation over names (`"${Lib.API}/x"`,
        // `Lib.API + "/x"`): the source text, which the endpoint detector
        // folds against the sources or reports unresolved.
        return text.takeIf { REFERENCE_TEXT.matches(it) || (it.startsWith("\"") && '$' in it) || '+' in it }
    }

    private val REFERENCE_TEXT = Regex("""[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*""")

    /** Kind/signature from PSI text, matching the syntax tier's forms. */
    private fun declarationShapes(declaration: KtDeclaration): Shape? = when (declaration) {
        is KtClass -> Shape(
            kind = when {
                declaration.hasModifier(KtTokens.ENUM_KEYWORD) -> "enum"
                declaration.hasModifier(KtTokens.ANNOTATION_KEYWORD) -> "annotation"
                declaration.hasModifier(KtTokens.DATA_KEYWORD) -> "data-class"
                declaration.hasModifier(KtTokens.SEALED_KEYWORD) -> "sealed-class"
                declaration.isInterface() -> "interface"
                else -> "class"
            },
        )

        is KtObjectDeclaration -> Shape(
            kind = if (declaration.isCompanion()) "companion" else "object",
        )

        is KtNamedFunction -> {
            val name = declaration.name ?: "<anonymous>"
            val params = declaration.valueParameters.map { param ->
                "${param.name ?: "_"}: ${param.typeReference?.text?.normalized() ?: "?"}"
            }
            val returnType = declaration.typeReference?.text?.normalized()
            val signature = buildString {
                append("fun ")
                declaration.receiverTypeReference?.let { append(it.text.normalized()).append('.') }
                append(name)
                append('(').append(params.joinToString(", ")).append(')')
                returnType?.let { append(": ").append(it) }
            }
            Shape(
                kind = when {
                    declaration.receiverTypeReference != null -> "extension-function"
                    declaration.isTopLevel -> "function"
                    else -> "method"
                },
                signature = signature,
                returnType = returnType,
                extensionReceiver = declaration.receiverTypeReference?.text?.normalized(),
            )
        }

        is KtProperty -> {
            val typeText = declaration.typeReference?.text?.normalized()
            val signature = buildString {
                append(if (declaration.isVar) "var " else "val ")
                declaration.receiverTypeReference?.let { append(it.text.normalized()).append('.') }
                append(declaration.name ?: "<anonymous>")
                typeText?.let { append(": ").append(it) }
            }
            Shape(
                kind = "property",
                signature = signature,
                returnType = typeText,
                extensionReceiver = declaration.receiverTypeReference?.text?.normalized(),
            )
        }

        is KtTypeAlias -> {
            val name = declaration.name ?: "<anonymous>"
            val target = declaration.getTypeReference()?.text?.normalized() ?: "?"
            Shape(
                kind = "typealias",
                signature = "typealias $name = $target",
                returnType = target,
            )
        }

        // Constructors, accessors and init blocks are JVM evidence on their
        // owner, not separate declarations at the resolved tier.
        else -> null
    }

    data class Shape(
        val kind: String,
        val signature: String? = null,
        val returnType: String? = null,
        val extensionReceiver: String? = null,
    )

    // ---- helpers called inside the analyze scope ------------------------------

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

    private fun javaCanonicalName(psiClass: PsiClass): String {
        val outer = psiClass.containingClass
        return if (outer != null) {
            "${javaCanonicalName(outer)}$${psiClass.name}"
        } else {
            psiClass.qualifiedName ?: psiClass.name ?: "<anonymous>"
        }
    }

    // ---- pure PSI helpers (shape parity with the syntax tier) ------------------

    private fun psiVisibility(element: KtModifierListOwner): String? = when {
        element.hasModifier(KtTokens.PRIVATE_KEYWORD) -> "private"
        element.hasModifier(KtTokens.INTERNAL_KEYWORD) -> "internal"
        element.hasModifier(KtTokens.PROTECTED_KEYWORD) -> "protected"
        element.hasModifier(KtTokens.PUBLIC_KEYWORD) -> "public"
        else -> null
    }

    private fun javaVisibility(member: PsiModifierListOwner): String = when {
        member.hasModifierProperty("private") -> "private"
        member.hasModifierProperty("protected") -> "protected"
        member.hasModifierProperty("public") -> "public"
        else -> "package-private"
    }

    private fun psiModifiers(element: KtModifierListOwner): List<String> {
        val out = mutableListOf<String>()
        for ((token, name) in MODIFIER_NAMES) {
            if (element.hasModifier(token)) out.add(name)
        }
        return out
    }

    private fun javaModifiers(member: PsiModifierListOwner): List<String> {
        val out = mutableListOf<String>()
        // `native` joins the kept set because it IS the JNI seam: a method
        // whose body lives outside the JVM, the Java twin of a Kotlin
        // `external fun`, and the boundary the memory-safety inventory
        // reports on. A method merely named like a native one never carries
        // the modifier, so the fact stays a compiler-resolved one.
        for (modifier in listOf("abstract", "final", "native", "static")) {
            if (member.hasModifierProperty(modifier)) out.add(modifier)
        }
        return out
    }

    private fun containerChain(element: PsiElement): List<String> {
        val chain = mutableListOf<String>()
        var current: PsiElement? = element.parent
        while (current != null) {
            if (current is KtClassOrObject) {
                current.name?.let { chain.add(0, it) }
            }
            current = current.parent
        }
        return chain
    }

    private val MODIFIER_NAMES = linkedMapOf(
        KtTokens.INLINE_KEYWORD to "inline",
        KtTokens.SUSPEND_KEYWORD to "suspend",
        KtTokens.OPERATOR_KEYWORD to "operator",
        KtTokens.INFIX_KEYWORD to "infix",
        KtTokens.EXPECT_KEYWORD to "expect",
        KtTokens.ACTUAL_KEYWORD to "actual",
        KtTokens.EXTERNAL_KEYWORD to "external",
        KtTokens.ABSTRACT_KEYWORD to "abstract",
        KtTokens.OPEN_KEYWORD to "open",
        KtTokens.OVERRIDE_KEYWORD to "override",
        KtTokens.CONST_KEYWORD to "const",
        KtTokens.TAILREC_KEYWORD to "tailrec",
        KtTokens.SEALED_KEYWORD to "sealed",
        KtTokens.DATA_KEYWORD to "data",
        KtTokens.VALUE_KEYWORD to "value",
        KtTokens.INNER_KEYWORD to "inner",
        KtTokens.LATEINIT_KEYWORD to "lateinit",
        KtTokens.COMPANION_KEYWORD to "companion",
    )

    private fun String.normalized(): String = SyntaxAnalyzer.normalizeName(this)


}
