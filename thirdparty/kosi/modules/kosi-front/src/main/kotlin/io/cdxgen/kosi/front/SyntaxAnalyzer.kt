package io.cdxgen.kosi.front

import io.cdxgen.kosi.schema.AnnotationEvidence
import io.cdxgen.kosi.schema.Diagnostic
import io.cdxgen.kosi.schema.DiagnosticCodes
import io.cdxgen.kosi.schema.ImportUsage
import io.cdxgen.kosi.schema.LibraryUsage
import io.cdxgen.kosi.schema.Position
import io.cdxgen.kosi.schema.Severity
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiErrorElement
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCallableReferenceExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassInitializer
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtImportDirective
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtModifierListOwner
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtPrimaryConstructor
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtSecondaryConstructor
import org.jetbrains.kotlin.psi.KtSuperTypeCallEntry
import org.jetbrains.kotlin.psi.KtTypeAlias
import org.jetbrains.kotlin.psi.KtValueArgument

/**
 * PSI-only extraction for the syntax tier: imports, declarations and
 * usages-by-name, with parse errors surfaced as diagnostics. No resolution is
 * performed and none is pretended (the report carries
 * `syntax-backend-no-resolution`).
 */
class SyntaxAnalyzer internal constructor(
    private val env: AnalysisEnvironment,
    private val filePath: String,
    private val modulePath: String,
    /**
     * False when the caller (the resolved tier) wants only usage names and
     * parse errors: declaration facts then come from resolved symbols instead
     * of PSI text, and emitting both would duplicate every declaration.
     */
    private val collectDeclarations: Boolean = true,
    /** What the names refer to, or null on the syntax tier, which has only the text. */
    private val targets: UsageTargets? = null,
) {

    data class FileResult(
        val packageName: String,
        val imports: List<ImportUsage>,
        val declarations: List<RawDeclaration>,
        val usages: List<RawUsage>,
        val diagnostics: List<Diagnostic>,
    )

    data class RawDeclaration(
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
        val position: Position,
        /** A function's parameter name -> the annotations ON that parameter, with values. */
        val parameterAnnotations: Map<String, List<AnnotationEvidence>> = emptyMap(),
    )

    data class RawUsage(
        val name: String,
        val usageKind: String,
        val position: Position,
        /** The functions and lambdas around the usage, innermost first. */
        val enclosing: List<EnclosingFunction> = emptyList(),
        /** What the usage refers to, or null when that is not known. */
        val target: UsageTarget? = null,
    )

    data class EnclosingFunction(val position: Position, val isLambda: Boolean)

    fun analyze(text: String): FileResult = analyze(env.parseFile(text))

    fun analyze(file: KtFile): FileResult {
        val lines = LineIndex(file.text)
        val diagnostics = mutableListOf<Diagnostic>()
        val imports = file.importDirectives.mapNotNull { directive -> importUsage(directive, lines) }
        val declarations = mutableListOf<RawDeclaration>()
        val usages = mutableListOf<RawUsage>()
        val pkg = file.packageFqName.asString()
        // The walk budget. The measure is iterative (it cannot die of
        // the disease it diagnoses); the recursive visitors below — ours and
        // the platform's own descent, which the default visitBinaryExpression
        // runs for every `+` chain — are safe only under it. A file past the
        // cap keeps its package, imports and parse errors and loses
        // everything the walks would have derived, with the depth named.
        val psiDepth = WalkBudgets.psiMaxDepth(file)
        if (psiDepth > WalkBudgets.PSI_DEPTH_CAP) {
            diagnostics.add(depthCapDiagnostic(psiDepth))
            return FileResult(pkg, imports, declarations, usages, diagnostics)
        }
        for (error in collectParseErrors(file)) {
            diagnostics.add(
                Diagnostic(
                    code = "parse-error",
                    severity = Severity.ERROR,
                    message = error.errorDescription ?: "syntax error",
                    position = lines.positionAt(error.textOffset).copy(filename = filePath),
                ),
            )
        }
        file.accept(DeclarationVisitor(lines, pkg, declarations, usages, collectDeclarations))
        // Stamp the filename on every position now that we know it.
        declarations.replaceAll { it.copy(position = it.position.copy(filename = filePath)) }
        usages.replaceAll { it.copy(position = it.position.copy(filename = filePath)) }
        return FileResult(pkg, imports, declarations, usages, diagnostics)
    }

    private fun depthCapDiagnostic(depth: Int): Diagnostic =
        Diagnostic(
            code = DiagnosticCodes.PSI_DEPTH_CAP,
            severity = Severity.WARNING,
            message = "$filePath nests $depth syntax level(s), past the ${WalkBudgets.PSI_DEPTH_CAP}-level walk " +
                "budget; its declarations, usages and lowering were not derived (a generated or machine-written " +
                "file, most likely), while the rest of the run completed",
            position = Position(filePath, 1, 1),
            count = 1,
        )

    private fun collectParseErrors(file: KtFile): List<PsiErrorElement> = env.collectParseErrors(file)

    private fun importUsage(directive: KtImportDirective, lines: LineIndex): ImportUsage? {
        val offset = directive.textOffset
        val fqName = directive.importedFqName?.asString() ?: return null
        return ImportUsage(
            name = normalizeName(fqName),
            alias = directive.aliasName,
            star = directive.isAllUnder,
            purl = null,
            filePath = filePath,
            position = lines.positionAt(offset).copy(filename = filePath),
        )
    }

    private inner class DeclarationVisitor(
        private val lines: LineIndex,
        private val pkg: String,
        private val declarations: MutableList<RawDeclaration>,
        private val usages: MutableList<RawUsage>,
        private val emitDeclarations: Boolean,
    ) : KtTreeVisitorVoid() {

        private fun pos(element: PsiElement): Position =
            lines.positionAt(element.textOffset).copy(filename = filePath)

        private fun emit(
            element: PsiElement,
            name: String,
            containers: List<String>,
            kind: String,
            signature: String? = null,
            returnType: String? = null,
            extensionReceiverType: String? = null,
            visibility: String = "public",
            modifiers: List<String> = emptyList(),
            annotations: List<AnnotationEvidence> = emptyList(),
            parameterAnnotations: Map<String, List<AnnotationEvidence>> = emptyMap(),
        ) {
            val fqName = joinCanonical(pkg, containers, name)
            declarations.add(
                RawDeclaration(
                    name = name,
                    qualifiedName = "$modulePath:$fqName",
                    canonicalName = fqName,
                    kind = kind,
                    signature = signature,
                    returnType = returnType,
                    extensionReceiverType = extensionReceiverType,
                    visibility = visibility,
                    modifiers = modifiers,
                    annotations = annotations,
                    position = pos(element),
                    parameterAnnotations = parameterAnnotations,
                ),
            )
        }

        override fun visitClass(klass: KtClass) {
            if (!emitDeclarations) {
                super.visitClass(klass)
                return
            }
            val kind = when {
                klass.hasModifier(KtTokens.ENUM_KEYWORD) -> "enum"
                klass.hasModifier(KtTokens.ANNOTATION_KEYWORD) -> "annotation"
                klass.hasModifier(KtTokens.DATA_KEYWORD) -> "data-class"
                klass.hasModifier(KtTokens.SEALED_KEYWORD) -> "sealed-class"
                klass.isInterface() -> "interface"
                else -> "class"
            }
            val name = klass.name ?: "<anonymous>"
            emit(
                klass, name, containerChainOf(klass), kind,
                visibility = visibilityOf(klass) ?: "public",
                modifiers = modifiersOf(klass),
                annotations = annotationsOf(klass),
            )
            super.visitClass(klass)
        }

        override fun visitObjectDeclaration(declaration: KtObjectDeclaration) {
            if (!emitDeclarations) {
                super.visitObjectDeclaration(declaration)
                return
            }
            val name = declaration.name ?: "<anonymous>"
            emit(
                declaration, name, containerChainOf(declaration),
                if (declaration.isCompanion()) "companion" else "object",
                visibility = visibilityOf(declaration) ?: "public",
                modifiers = modifiersOf(declaration),
                annotations = annotationsOf(declaration),
            )
            super.visitObjectDeclaration(declaration)
        }

        override fun visitNamedFunction(function: KtNamedFunction) {
            if (!emitDeclarations) {
                super.visitNamedFunction(function)
                return
            }
            val name = function.name ?: "<anonymous>"
            val containers = containerChainOf(function)
            val kind = when {
                function.receiverTypeReference != null -> "extension-function"
                function.isTopLevel -> "function"
                else -> "method"
            }
            val params = function.valueParameters.map { param ->
                "${param.name ?: "_"}: ${param.typeReference?.text?.normalized() ?: "?"}"
            }
            val returnType = function.typeReference?.text?.normalized()
            val signature = buildString {
                append("fun ")
                function.receiverTypeReference?.let { append(it.text.normalized()).append('.') }
                append(name)
                append('(').append(params.joinToString(", ")).append(')')
                returnType?.let { append(": ").append(it) }
            }
            emit(
                function, name, containers, kind,
                signature = signature,
                returnType = returnType,
                extensionReceiverType = function.receiverTypeReference?.text?.normalized(),
                visibility = visibilityOf(function) ?: "public",
                modifiers = modifiersOf(function),
                annotations = annotationsOf(function),
                parameterAnnotations = parameterAnnotationsOf(function.valueParameters),
            )
            super.visitNamedFunction(function)
        }

        override fun visitProperty(property: KtProperty) {
            if (!emitDeclarations) {
                super.visitProperty(property)
                return
            }
            val name = property.name ?: "<anonymous>"
            val typeText = property.typeReference?.text?.normalized()
            val signature = buildString {
                append(if (property.isVar) "var " else "val ")
                property.receiverTypeReference?.let { append(it.text.normalized()).append('.') }
                append(name)
                typeText?.let { append(": ").append(it) }
            }
            emit(
                property, name, containerChainOf(property), "property",
                signature = signature,
                returnType = typeText,
                extensionReceiverType = property.receiverTypeReference?.text?.normalized(),
                visibility = visibilityOf(property) ?: "public",
                modifiers = modifiersOf(property),
                annotations = annotationsOf(property),
            )
            super.visitProperty(property)
        }

        override fun visitPropertyAccessor(accessor: KtPropertyAccessor) {
            if (!emitDeclarations) {
                super.visitPropertyAccessor(accessor)
                return
            }
            val property = accessor.property
            val name = property?.name ?: "<anonymous>"
            val fqName = joinCanonical(pkg, containerChainOf(accessor), name) +
                if (accessor.isGetter) ".get" else ".set"
            declarations.add(
                RawDeclaration(
                    name = name,
                    qualifiedName = "$modulePath:$fqName",
                    canonicalName = fqName,
                    kind = if (accessor.isGetter) "getter" else "setter",
                    signature = null,
                    returnType = null,
                    extensionReceiverType = property?.receiverTypeReference?.text?.normalized(),
                    visibility = visibilityOf(accessor)
                        ?: property?.let { visibilityOf(it) }
                        ?: "public",
                    modifiers = emptyList(),
                    annotations = annotationsOf(accessor),
                    position = pos(accessor),
                ),
            )
            super.visitPropertyAccessor(accessor)
        }

        override fun visitPrimaryConstructor(constructor: KtPrimaryConstructor) {
            if (!emitDeclarations) {
                super.visitPrimaryConstructor(constructor)
                return
            }
            val container = constructor.getContainingClassOrObject()
            val containerName = container?.name ?: "<anonymous>"
            emit(
                constructor, containerName, containerChainOf(constructor), "constructor",
                signature = constructor.valueParameterList?.text?.normalized()
                    ?.let { "$containerName$it" },
                visibility = visibilityOf(constructor) ?: "public",
                annotations = annotationsOf(constructor),
            )
            super.visitPrimaryConstructor(constructor)
        }

        override fun visitSecondaryConstructor(constructor: KtSecondaryConstructor) {
            if (!emitDeclarations) {
                super.visitSecondaryConstructor(constructor)
                return
            }
            val container = constructor.getContainingClassOrObject()
            val containerName = container?.name ?: "<anonymous>"
            emit(
                constructor, containerName, containerChainOf(constructor), "constructor",
                signature = constructor.valueParameterList?.text?.normalized()
                    ?.let { "$containerName$it" },
                visibility = visibilityOf(constructor) ?: "public",
                annotations = annotationsOf(constructor),
            )
            super.visitSecondaryConstructor(constructor)
        }

        override fun visitClassInitializer(initializer: KtClassInitializer) {
            if (!emitDeclarations) {
                super.visitClassInitializer(initializer)
                return
            }
            val container = initializer.parent as? KtClassOrObject
            val containerName = container?.name ?: "<anonymous>"
            val fqName = joinCanonical(pkg, containerChainOf(initializer), containerName) + ".<init-block>"
            declarations.add(
                RawDeclaration(
                    name = containerName,
                    qualifiedName = "$modulePath:$fqName",
                    canonicalName = fqName,
                    kind = "init",
                    signature = null,
                    returnType = null,
                    extensionReceiverType = null,
                    visibility = "public",
                    modifiers = emptyList(),
                    annotations = emptyList(),
                    position = pos(initializer),
                ),
            )
            super.visitClassInitializer(initializer)
        }

        override fun visitTypeAlias(typeAlias: KtTypeAlias) {
            if (!emitDeclarations) {
                super.visitTypeAlias(typeAlias)
                return
            }
            val name = typeAlias.name ?: "<anonymous>"
            val target = typeAlias.getTypeReference()?.text?.normalized() ?: "?"
            emit(
                typeAlias, name, containerChainOf(typeAlias), "typealias",
                signature = "typealias $name = $target",
                returnType = target,
                visibility = visibilityOf(typeAlias) ?: "public",
                annotations = annotationsOf(typeAlias),
            )
            super.visitTypeAlias(typeAlias)
        }

        // ---- usages --------------------------------------------------------

        override fun visitCallExpression(expression: KtCallExpression) {
            val callee = expression.calleeExpression
            if (callee != null) {
                // `stmt.executeQuery(...)` parses as a qualified expression with
                // the call as its selector; the usage name carries the receiver
                // chain so model patterns can match on the dotted form.
                val parent = expression.parent
                val name = if (parent is org.jetbrains.kotlin.psi.KtQualifiedExpression &&
                    parent.selectorExpression == expression
                ) {
                    qualifiedNameWithoutArgs(parent)
                } else {
                    calleeName(normalizeName(callee.text))
                }
                add(name, LibraryUsage.KIND_CALL, callee, targets?.ofCall(expression))
            }
            super.visitCallExpression(expression)
        }

        override fun visitBinaryExpression(expression: org.jetbrains.kotlin.psi.KtBinaryExpression) {
            val calls = targets?.ofOperator(expression).orEmpty()
            emitOperator(expression.operationReference, calls[OperatorRole.OPERATION])
            // `x[i] += y` also reads and writes the element.
            emitUnnamed(listOf(calls[OperatorRole.GET], calls[OperatorRole.SET]), expression.left ?: expression)
            super.visitBinaryExpression(expression)
        }

        override fun visitUnaryExpression(expression: org.jetbrains.kotlin.psi.KtUnaryExpression) {
            val calls = targets?.ofOperator(expression).orEmpty()
            emitOperator(expression.operationReference, calls[OperatorRole.OPERATION])
            emitUnnamed(listOf(calls[OperatorRole.GET], calls[OperatorRole.SET]), expression.baseExpression ?: expression)
            super.visitUnaryExpression(expression)
        }

        override fun visitArrayAccessExpression(expression: org.jetbrains.kotlin.psi.KtArrayAccessExpression) {
            // The operator around it has the usages of `x[i] += y` and `x[i]++`.
            val parent = expression.parent
            val isStep = when (parent) {
                is org.jetbrains.kotlin.psi.KtBinaryExpression -> parent.left == expression && parent.operationToken in COMPOUND_ASSIGNMENTS
                is org.jetbrains.kotlin.psi.KtUnaryExpression -> parent.operationToken in KtTokens.INCREMENT_AND_DECREMENT
                else -> false
            }
            if (!isStep) emitUnnamed(expression, expression)
            super.visitArrayAccessExpression(expression)
        }

        override fun visitForExpression(expression: org.jetbrains.kotlin.psi.KtForExpression) {
            emitUnnamed(expression, expression)
            super.visitForExpression(expression)
        }

        override fun visitDestructuringDeclarationEntry(entry: org.jetbrains.kotlin.psi.KtDestructuringDeclarationEntry) {
            if (entry.name != "_") emitUnnamed(entry, entry)
            super.visitDestructuringDeclarationEntry(entry)
        }

        override fun visitWhenConditionInRange(condition: org.jetbrains.kotlin.psi.KtWhenConditionInRange) {
            emitUnnamed(condition, condition)
            super.visitWhenConditionInRange(condition)
        }

        override fun visitWhenConditionWithExpression(condition: org.jetbrains.kotlin.psi.KtWhenConditionWithExpression) {
            if (condition.expression?.text != "null") emitUnnamed(condition, condition)
            super.visitWhenConditionWithExpression(condition)
        }

        /** The functions of the project or a library that [element] calls although no operator or name says so. */
        private fun emitUnnamed(element: org.jetbrains.kotlin.psi.KtElement, place: PsiElement) =
            emitUnnamed(targets?.ofOperator(element).orEmpty().values.toList(), place)

        private fun emitUnnamed(called: List<UsageTarget?>, place: PsiElement) {
            for (target in called.filterNotNull().filterNot { it.isStandard }) {
                add(target.fqn.substringAfterLast('.'), LibraryUsage.KIND_OPERATOR, place, target)
            }
        }

        private fun add(name: String, kind: String, place: PsiElement, target: UsageTarget?) {
            usages.add(RawUsage(name, kind, pos(place), enclosingFunctions(place), target))
        }

        // The names of an import or a package are no usages.
        override fun visitImportDirective(importDirective: KtImportDirective) = Unit

        override fun visitPackageDirective(directive: org.jetbrains.kotlin.psi.KtPackageDirective) = Unit

        override fun visitAnnotationEntry(annotationEntry: org.jetbrains.kotlin.psi.KtAnnotationEntry) {
            val target = targets?.ofAnnotation(annotationEntry)
            if (target != null) {
                val name = annotationEntry.typeReference?.text?.substringBefore('<') ?: return
                add(normalizeName(name), LibraryUsage.KIND_ANNOTATION, annotationEntry, target)
            }
            super.visitAnnotationEntry(annotationEntry)
        }

        override fun visitUserType(type: org.jetbrains.kotlin.psi.KtUserType) {
            // `Outer` in `Outer.Inner` needs no usage, and a constructor call or an annotation has its own.
            val isPart = type.parent is org.jetbrains.kotlin.psi.KtUserType ||
                type.parent?.parent is org.jetbrains.kotlin.psi.KtConstructorCalleeExpression
            if (!isPart) targets?.ofType(type)?.let { add(normalizeName(type.text.substringBefore('<')), LibraryUsage.KIND_TYPE, type, it) }
            super.visitUserType(type)
        }

        /** A property, or a class or object that is used as a value or for a member that is not its own. */
        override fun visitSimpleNameExpression(expression: org.jetbrains.kotlin.psi.KtSimpleNameExpression) {
            super.visitSimpleNameExpression(expression)
            if (expression !is KtNameReferenceExpression || targets == null) return
            val parent = expression.parent
            val isNamedElsewhere = parent is org.jetbrains.kotlin.psi.KtUserType || parent is org.jetbrains.kotlin.psi.KtValueArgumentName ||
                parent is KtCallableReferenceExpression || (parent as? KtCallExpression)?.calleeExpression == expression
            if (isNamedElsewhere) return
            val (kind, target) = targets.ofName(expression) ?: return
            val qualified = (parent as? org.jetbrains.kotlin.psi.KtQualifiedExpression)
            if (kind != LibraryUsage.KIND_PROPERTY && qualified?.receiverExpression == expression && memberOf(qualified)?.startsWith(target.fqn + ".") == true) return
            val whole = if (qualified?.selectorExpression == expression) qualifiedNameWithoutArgs(qualified) else normalizeName(expression.text)
            add(whole, kind, expression, target)
        }

        /** The full name of what is used of the receiver of [expression]. */
        private fun memberOf(expression: org.jetbrains.kotlin.psi.KtQualifiedExpression): String? = when (val selector = expression.selectorExpression) {
            is KtCallExpression -> targets?.ofCall(selector)?.fqn
            is KtNameReferenceExpression -> targets?.ofName(selector)?.second?.fqn
            else -> null
        }

        /**
         * Emits an operator usage only when the operator denotes a *callable*
         * (`+` -> `plus`, an infix function by its own name). `=`, `&&`, `!!`,
         * `as` and friends resolve to no function, so naming them as usages
         * would put unmatchable names in `usages[]`; [operatorFunctionName]
         * returning null means "not a call".
         */
        private fun emitOperator(ref: org.jetbrains.kotlin.psi.KtSimpleNameExpression, target: UsageTarget?) {
            val written = operatorFunctionName(ref.text) ?: return
            // `a += b` calls `plus` or `plusAssign`, and only the compiler knows which.
            val name = target?.fqn?.substringAfterLast('.')?.takeIf { ref.text.endsWith("=") && it == written.removeSuffix("Assign") } ?: written
            add(name, LibraryUsage.KIND_OPERATOR, ref, target)
        }

        override fun visitCallableReferenceExpression(expression: KtCallableReferenceExpression) {
            val name = expression.callableReference.getReferencedName()
            val receiver = expression.receiverExpression?.text?.normalized()?.let(::nameSuffix)
            usages.add(
                RawUsage(
                    name = receiver?.takeIf { it.isNotEmpty() }?.let { "$it::$name" } ?: name,
                    usageKind = LibraryUsage.KIND_REFERENCE,
                    position = pos(expression),
                    enclosing = enclosingFunctions(expression),
                    target = targets?.ofReference(expression),
                ),
            )
            super.visitCallableReferenceExpression(expression)
        }

        override fun visitSuperTypeCallEntry(call: KtSuperTypeCallEntry) {
            usages.add(
                RawUsage(
                    normalizeName(call.calleeExpression.text),
                    LibraryUsage.KIND_CALL,
                    pos(call.calleeExpression),
                    enclosingFunctions(call),
                    targets?.ofCall(call),
                ),
            )
            super.visitSuperTypeCallEntry(call)
        }

        // ---- shared helpers -------------------------------------------------

        private fun enclosingFunctions(element: PsiElement): List<EnclosingFunction> =
            generateSequence(element.parent) { it.parent }
                .filter {
                    it is KtNamedFunction || it is KtPropertyAccessor || it is KtSecondaryConstructor || it is KtLambdaExpression ||
                        it is org.jetbrains.kotlin.psi.KtClassInitializer || (it is KtProperty && !it.isLocal)
                }
                .map { EnclosingFunction(pos(it), it is KtLambdaExpression) }
                .toList()

        private fun containerChainOf(element: PsiElement): List<String> {
            val chain = mutableListOf<String>()
            var current: PsiElement? = element.parent
            while (current != null) {
                when (val node = current) {
                    is KtClassOrObject -> node.name?.let { chain.add(0, it) }
                    else -> {}
                }
                current = current.parent
            }
            return chain
        }

        private fun annotationsOf(element: KtAnnotated): List<AnnotationEvidence> =
            element.annotationEntries.map { entry ->
                AnnotationEvidence(
                    name = entry.shortName?.asString() ?: entry.text.normalized(),
                    value = entry.valueArgumentList?.arguments?.firstOrNull()
                        ?.argumentStringTemplateExpression()?.text?.normalized()?.removeSurrounding("\""),
                    // The same named-argument channel the resolved tier
                    // carries: `consumes = [..]` vs `produces = [..]` differ
                    // only in the argument's name. A positional
                    // argument lands under `value`, matching the resolved
                    // tier's mapping.
                    namedValues = entry.valueArgumentList?.arguments?.mapNotNull { argument ->
                        val name = argument.getArgumentName()?.asName?.asString() ?: "value"
                        val constants = constantStringsOf(argument) ?: return@mapNotNull null
                        name to constants
                    }?.toMap() ?: emptyMap(),
                    position = pos(entry),
                )
            }

        /**
         * The constant strings one annotation argument names, flattening
         * collections. Null when the argument is not a literal or a
         * collection of literals — the syntax tier guesses nothing.
         */
        private fun constantStringsOf(argument: KtValueArgument): List<String>? {
            val expression = argument.getArgumentExpression() ?: return null
            val elements = when (expression) {
                is org.jetbrains.kotlin.psi.KtCollectionLiteralExpression -> expression.getInnerExpressions()
                else -> listOf(expression)
            }
            val out = elements.mapNotNull { element ->
                when (element) {
                    is org.jetbrains.kotlin.psi.KtStringTemplateExpression ->
                        (if (element.entries.size == 1 && element.entries[0] is org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry)
                            (element.entries[0] as org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry).text else null)
                            ?.removeSurrounding("\"")
                    is org.jetbrains.kotlin.psi.KtNameReferenceExpression -> element.getReferencedName()
                    // `RequestMethod.POST`: the qualified enum entry, kept
                    // whole so a reader decides what the qualifier means.
                    is org.jetbrains.kotlin.psi.KtDotQualifiedExpression ->
                        element.text.takeIf { text -> text.all { it.isLetterOrDigit() || it == '.' || it == '_' } }
                    else -> null
                }
            }
            return out.ifEmpty { null }
        }

        private fun visibilityOf(element: KtModifierListOwner): String? = when {
            element.hasModifier(KtTokens.PRIVATE_KEYWORD) -> "private"
            element.hasModifier(KtTokens.INTERNAL_KEYWORD) -> "internal"
            element.hasModifier(KtTokens.PROTECTED_KEYWORD) -> "protected"
            element.hasModifier(KtTokens.PUBLIC_KEYWORD) -> "public"
            else -> null
        }

        private fun modifiersOf(element: KtModifierListOwner): List<String> =
            MODIFIER_NAMES.filter { (token, _) -> element.hasModifier(token) }.values.toList()

        private fun KtValueArgument.argumentStringTemplateExpression(): PsiElement? =
            getArgumentExpression()
    }

    companion object {
        /**
         * The annotations on each of [parameters], with their
         * literal values: `@PathVariable("idProduct") id: String` names the
         * URL variable `idProduct`, and the Kotlin name `id` is not a path
         * parameter at all. Literal strings and collections of them only —
         * nothing is guessed from a non-literal.
         */
        fun parameterAnnotationsOf(
            parameters: List<org.jetbrains.kotlin.psi.KtParameter>,
            nameOf: (org.jetbrains.kotlin.psi.KtAnnotationEntry) -> String? = { null },
        ): Map<String, List<AnnotationEvidence>> =
            parameters.mapNotNull { parameter ->
                val name = parameter.name ?: return@mapNotNull null
                val entries = parameter.annotationEntries.map { annotationEvidenceOf(it).copy(fqn = nameOf(it)) }
                if (entries.isEmpty()) null else name to entries
            }.toMap()

        /**
         * One annotation entry as PSI states it: its SHORT name and its
         * literal arguments (strings, collections of them, enum entries as
         * written). The resolved tier uses this for an entry it could not
         * type — the analysis API names such an annotation `<error>` and
         * drops its arguments, and the declaring file's import is then the
         * only route to its FQN.
         */
        fun annotationEvidenceOf(entry: org.jetbrains.kotlin.psi.KtAnnotationEntry, position: Position = Position("", 0, 0)): AnnotationEvidence {
            val references = mutableSetOf<String>()
            val named = entry.valueArgumentList?.arguments?.mapNotNull { argument ->
                val key = argument.getArgumentName()?.asName?.asString() ?: "value"
                val expression = argument.getArgumentExpression() ?: return@mapNotNull null
                val elements = (expression as? org.jetbrains.kotlin.psi.KtCollectionLiteralExpression)?.getInnerExpressions()
                    ?: listOf(expression)
                val values = elements.mapNotNull { element ->
                    when (element) {
                        is org.jetbrains.kotlin.psi.KtStringTemplateExpression -> {
                            val only = element.entries.singleOrNull() as? org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry
                            // Literal text and escapes only (`"\${app.base}/x"`,
                            // a Spring property placeholder): a literal, as
                            // the compiler folds it.
                            val literal = element.entries.takeIf { entries ->
                                entries.size > 1 && entries.all {
                                    it is org.jetbrains.kotlin.psi.KtLiteralStringTemplateEntry ||
                                        it is org.jetbrains.kotlin.psi.KtEscapeStringTemplateEntry
                                }
                            }?.joinToString("") { entry ->
                                (entry as? org.jetbrains.kotlin.psi.KtEscapeStringTemplateEntry)?.unescapedValue ?: entry.text
                            }
                            only?.text ?: literal ?: if (element.entries.isEmpty()) "" else
                                // A TEMPLATE (`"${API_V2_PREFIX}/monitors"`):
                                // its text, marked a reference, folds against
                                // the sources or is reported unresolved. It
                                // used to be dropped, so a class prefix built
                                // this way silently published `/{id}` for
                                // `/api/v2/monitors/{id}` (kuvasz).
                                element.text.also { references.add(it) }
                        }
                        // An enum entry (`HttpMethod.GET`), kept as written.
                        is org.jetbrains.kotlin.psi.KtDotQualifiedExpression, is org.jetbrains.kotlin.psi.KtNameReferenceExpression ->
                            element.text.takeIf { text -> text.all { it.isLetterOrDigit() || it == '.' || it == '_' } }
                                ?.also { references.add(it) }
                        // `API + "/x"`, `(A + "/x")`: a concatenation, the same way.
                        is org.jetbrains.kotlin.psi.KtBinaryExpression, is org.jetbrains.kotlin.psi.KtParenthesizedExpression ->
                            element.text.takeIf { element !is org.jetbrains.kotlin.psi.KtBinaryExpression || element.operationToken == org.jetbrains.kotlin.lexer.KtTokens.PLUS }
                                ?.also { references.add(it) }
                        is org.jetbrains.kotlin.psi.KtConstantExpression -> element.text
                        else -> null
                    }
                }
                if (values.isEmpty()) null else key to values
            }?.toMap() ?: emptyMap()
            return AnnotationEvidence(
                name = entry.shortName?.asString() ?: entry.text,
                value = named["value"]?.firstOrNull(),
                namedValues = named,
                position = position,
                references = references,
                classes = entry.valueArgumentList?.arguments.orEmpty().mapNotNull { argument ->
                    val literal = argument.getArgumentExpression() as? org.jetbrains.kotlin.psi.KtClassLiteralExpression
                    literal?.receiverExpression?.text?.let { (argument.getArgumentName()?.asName?.asString() ?: "value") to it }
                }.toMap(),
            )
        }

        /**
         * Renders a qualified expression as a dotted name with argument lists
         * elided (`a.b(x).c()` -> `a.b.c`), so usage names are comparable to
         * model-pack patterns regardless of call arguments.
         *
         * Iterative on the receiver chain (the chain is the axis an
         * unbounded recursive form would overflow on — `a.b.c.d...` nests
         * one level per selector), and the selector side recurses at most
         * one level (a call's callee, or a qualified selector).
         *
         * Only plain names are kept. A receiver that is a literal or any other
         * expression (`"s3cret".toCharArray()`, `xs["k"]!!.trim()`,
         * `("a" + b).trim()`) is source text the analysed code wrote, which can
         * hold a password, a key or a URL with credentials, so the name keeps
         * only the segments after it (`toCharArray`, `trim`).
         */
        fun qualifiedNameWithoutArgs(expression: com.intellij.psi.PsiElement): String =
            calleeName(renderQualified(expression))

        /**
         * One dotted segment of a usage name: an identifier, optionally
         * non-null asserted, or `::`-joined identifiers (`File::class`).
         */
        private val NAME_SEGMENT =
            Regex("""[\p{L}_][\p{L}\p{N}_]*(?:!!)?(?:::[\p{L}_][\p{L}\p{N}_]*(?:!!)?)*""")

        /** `this` or `super`, optionally labelled (`this@main`). */
        private val SELF_SEGMENT = Regex("""(?:this|super)(?:@[\p{L}_][\p{L}\p{N}_]*)?""")

        /**
         * The trailing segments of [dotted] that are plain names: everything up
         * to and including the last segment that is not one is removed. Empty
         * when the last segment is not a name.
         */
        fun nameSuffix(dotted: String): String {
            val segments = dotted.split('.')
            val firstName = segments.indexOfLast { !NAME_SEGMENT.matches(it) && !SELF_SEGMENT.matches(it) } + 1
            return segments.drop(firstName).joinToString(".")
        }

        /**
         * [nameSuffix] for a call. A callee that is not a name at all (a
         * lambda or a parenthesised expression called directly) is called
         * through `invoke`, which is the name it gets.
         */
        fun calleeName(dotted: String): String = nameSuffix(dotted).ifEmpty { "invoke" }

        private fun renderQualified(element: com.intellij.psi.PsiElement): String {
            // Walk DOWN the receiver chain collecting selectors, then render
            // the base. For `a.b(x).c`: selectors collected c, then b(x)'s
            // callee b; base a.
            val selectors = ArrayDeque<String>()
            var current = element
            while (current is org.jetbrains.kotlin.psi.KtQualifiedExpression) {
                val selector = current.selectorExpression
                selectors.addFirst(renderQualifiedSelector(selector ?: current))
                current = current.receiverExpression
            }
            val base = renderQualifiedSelector(current)
            return (listOf(base) + selectors).joinToString(".")
        }

        private fun renderQualifiedSelector(element: com.intellij.psi.PsiElement): String =
            when (element) {
                is org.jetbrains.kotlin.psi.KtQualifiedExpression -> renderQualified(element)
                is org.jetbrains.kotlin.psi.KtCallExpression ->
                    element.calleeExpression?.let { renderQualifiedSelector(it) } ?: element.text.normalized()
                else -> normalizeName(element.text)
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

        /**
         * Maps operator spellings to the Kotlin operator function names
         * (02-ARCHITECTURE.md §4, "operators -> named calls"). The operation
         * token is rendered by PSI as its debug text (PLUS, MUL, IDENTIFIER,
         * ...); mapping here keeps usages matching the model-pack notation.
         */
        fun operatorFunctionName(text: String): String? = when (text) {
            "+" -> "plus"
            "-" -> "minus"
            "*" -> "times"
            "/" -> "div"
            "%" -> "rem"
            "+=" -> "plusAssign"
            "-=" -> "minusAssign"
            "*=" -> "timesAssign"
            "/=" -> "divAssign"
            "%=" -> "remAssign"
            "in" -> "contains"
            "!in" -> "contains"
            ".." -> "rangeTo"
            "..<" -> "rangeUntil"
            "<", ">", "<=", ">=" -> "compareTo"
            "==", "!=" -> "equals"
            "++" -> "inc"
            "--" -> "dec"
            // Infix functions arrive as their own names, which are
            // identifiers; every remaining symbolic operator (`=`, `===`, `&&`,
            // `||`, `!!`, `?:`, `as`, ...) resolves to no function and is
            // deliberately not a usage. Keywords are identifiers too, so the
            // ones that are operators rather than calls are named here.
            else -> text.takeIf { IDENTIFIER.matches(it) && it !in NON_CALL_KEYWORD_OPERATORS }
        }

        private val COMPOUND_ASSIGNMENTS =
            setOf(KtTokens.PLUSEQ, KtTokens.MINUSEQ, KtTokens.MULTEQ, KtTokens.DIVEQ, KtTokens.PERCEQ)

        private val IDENTIFIER = Regex("""[A-Za-z_][A-Za-z0-9_]*""")

        /** Keyword operators that are not function calls. */
        private val NON_CALL_KEYWORD_OPERATORS = setOf("as", "is", "in")

        fun normalizeName(raw: String): String =
            raw.replace(Regex("\\s+"), "")
                .replace("?.", ".")
                .replace("`", "")

        private fun String.normalized(): String = normalizeName(this)

        fun joinCanonical(pkg: String, containers: List<String>, name: String): String =
            (listOf(pkg).filter { it.isNotBlank() } + containers + name)
                .filter { it.isNotBlank() }
                .joinToString(".")

        fun positionAt(text: String, offset: Int): Position = LineIndex(text).positionAt(offset)
    }

    /**
     * Offset -> (line, column) over one file. The line starts are indexed once
     * and binary-searched per lookup; scanning the prefix per element made
     * position stamping quadratic in file length.
     */
    class LineIndex(text: String) {
        private val length = text.length
        private val lineStarts: IntArray = buildList {
            add(0)
            for (i in text.indices) if (text[i] == '\n') add(i + 1)
        }.toIntArray()

        fun positionAt(offset: Int): Position {
            val safeOffset = offset.coerceIn(0, length)
            val found = lineStarts.binarySearch(safeOffset)
            // binarySearch returns -(insertionPoint) - 1 when absent; the line
            // is the one whose start is the greatest <= safeOffset.
            val index = if (found >= 0) found else -found - 2
            val lineStart = lineStarts[index]
            return Position(filename = "", line = index + 1, column = safeOffset - lineStart + 1)
        }
    }
}
