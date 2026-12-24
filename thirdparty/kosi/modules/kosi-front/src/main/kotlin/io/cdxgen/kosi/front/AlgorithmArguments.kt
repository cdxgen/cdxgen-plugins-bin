package io.cdxgen.kosi.front

import com.intellij.psi.PsiElement
import com.intellij.psi.PsiEnumConstant
import com.intellij.psi.PsiField
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiLiteralExpression
import com.intellij.psi.PsiMethodCallExpression
import com.intellij.psi.PsiModifier
import com.intellij.psi.util.PsiTreeUtil
import io.cdxgen.kosi.crypto.AlgorithmArgument
import io.cdxgen.kosi.crypto.AlgorithmCallSite
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.*
import org.jetbrains.kotlin.psi.psiUtil.containingClassOrObject

/**
 * Says, for each call that can choose an algorithm, how its first argument
 * was written. That argument is the name given to `getInstance`, the curve or
 * parameter set given to `ECGenParameterSpec` or `NamedParameterSpec`, and the
 * constant given to JWT `signWith`. A key size given to `initialize` or `init`
 * does not choose the algorithm, so only a `NamedParameterSpec` static field
 * given to them is read.
 *
 * Anything that cannot be shown is absent: a value changed on the way, a
 * property with a getter, delegate or override, a `var` whose values are not
 * all known, a lambda parameter, or a call into other code.
 *
 * A property that holds a constructor parameter unchanged counts as
 * `parameter` when it is read on the current instance, because the value is
 * still the one a caller passed in. A `var` or overridable one does not.
 */
internal class AlgorithmArguments(lookups: Lookup?) {
    /** Null for Java sources, which are read from the PSI alone. */
    private val lookup: Lookup by lazy { requireNotNull(lookups) }


    /** The questions that need the compiler, answered inside an `analyze` block. */
    interface Lookup {
        fun declarationOf(reference: KtNameReferenceExpression): PsiElement?

        /** The fully qualified name of the function a call resolves to. */
        fun calleeOf(call: KtCallExpression): String?

        /** True when the read is of [owner]'s own instance, not another object or a lambda receiver. */
        fun readsOwnInstance(reference: KtNameReferenceExpression, owner: KtClassOrObject): Boolean

        fun enumClassOf(expression: KtExpression): KtClass?
    }

    /** [text] is the constant value when it is known; it never leaves this class. */
    private data class Origin(val kind: String, val key: String? = null, val text: String? = null)

    private val sites = HashMap<AlgorithmCallSite, AlgorithmArgument?>()
    private val assignments = HashMap<PsiElement, Map<String, List<KtBinaryExpression>>>()
    private val visiting = HashSet<PsiElement>()
    private var steps = 0

    fun result(): Map<AlgorithmCallSite, AlgorithmArgument> =
        sites.entries.mapNotNull { (site, argument) -> argument?.let { site to it } }.toMap()

    fun read(file: KtFile) {
        val path = file.virtualFile?.path ?: return
        val lines = SyntaxAnalyzer.LineIndex(file.text)
        PsiTreeUtil.processElements(file) { element ->
            if (element is KtCallExpression) readCall(path, lines, element)
            true
        }
    }

    /** Java sources: a string literal at the call is the only form read. */
    fun read(file: PsiJavaFile) {
        val path = file.virtualFile?.path ?: return
        val lines = SyntaxAnalyzer.LineIndex(file.text)
        PsiTreeUtil.processElements(file) { element ->
            if (element is PsiMethodCallExpression && element.methodExpression.referenceName == "getInstance") {
                val first = element.argumentList.expressions.firstOrNull()
                val literal = (first as? PsiLiteralExpression)?.value is String
                val argument = if (literal) AlgorithmArgument(LITERAL) else null
                // The Java lowering takes the line of the whole call.
                record(AlgorithmCallSite(path, lineOf(lines, element), "getInstance"), argument)
            }
            true
        }
    }

    private fun readCall(path: String, lines: SyntaxAnalyzer.LineIndex, call: KtCallExpression) {
        val name = (call.calleeExpression as? KtNameReferenceExpression)?.getReferencedName() ?: return
        if (name !in CHOOSING_CALLS) return
        val expression = call.valueArguments.firstOrNull()?.getArgumentExpression()
        steps = 0
        visiting.clear()
        val origin = try {
            expression?.let {
                when (name) {
                    "signWith" -> staticName(it)
                    "initialize", "init" -> parameterSet(it)
                    else -> classify(it)
                }
            }
        } catch (t: Throwable) {
            // The compiler raises assertion errors on some symbols; the call
            // then says nothing and the run goes on.
            if (t is OutOfMemoryError || t is java.util.concurrent.CancellationException) throw t
            null
        }
        val argument = origin?.let { AlgorithmArgument(it.kind, it.key) }
        record(AlgorithmCallSite(path, lineOf(lines, call), name), argument)
        // A qualified call that breaks over lines may be lowered at the line
        // its receiver starts on.
        val qualified = (call.parent as? KtQualifiedExpression)?.takeIf { it.selectorExpression == call }
        if (qualified != null && lineOf(lines, qualified) != lineOf(lines, call)) {
            record(AlgorithmCallSite(path, lineOf(lines, qualified), name), argument)
        }
    }

    private fun record(site: AlgorithmCallSite, argument: AlgorithmArgument?) {
        if (site !in sites) sites[site] = argument else if (sites[site] != argument) sites[site] = null
    }

    /** The line the lowerings give a call. */
    private fun lineOf(lines: SyntaxAnalyzer.LineIndex, element: PsiElement): Int =
        lines.positionAt(element.textOffset).line

    private fun staticName(expression: KtExpression): Origin? {
        val reference = when (expression) {
            is KtNameReferenceExpression -> expression
            is KtDotQualifiedExpression -> expression.selectorExpression as? KtNameReferenceExpression
            else -> null
        } ?: return null
        val declaration = lookup.declarationOf(reference)
        return if (declaration is PsiEnumConstant || declaration is KtEnumEntry) Origin(LITERAL) else null
    }

    /** `NamedParameterSpec.X25519` at the call, or a `val` holding it. */
    private fun parameterSet(expression: KtExpression): Origin? {
        val reference = (expression as? KtDotQualifiedExpression)?.selectorExpression ?: expression
        return when (val declaration = (reference as? KtNameReferenceExpression)?.let { lookup.declarationOf(it) }) {
            is PsiField -> Origin(LITERAL).takeIf { isNamedParameterSet(declaration) }
            is KtProperty -> {
                if (!declaration.isLocal || declaration.isVar) return null
                if (!visiting.add(declaration)) return null
                declaration.initializer?.let { parameterSet(it) }?.let { Origin(CONSTANT) }
            }
            else -> null
        }
    }

    private fun isNamedParameterSet(field: PsiField): Boolean =
        field.containingClass?.qualifiedName == "java.security.spec.NamedParameterSpec"

    private fun classify(expression: KtExpression?): Origin? {
        if (expression == null || ++steps > MAX_STEPS) return null
        return when (expression) {
            is KtParenthesizedExpression -> classify(expression.expression)
            is KtAnnotatedExpression -> classify(expression.baseExpression)
            is KtBinaryExpressionWithTypeRHS -> classify(expression.left)
            is KtPostfixExpression ->
                if (expression.operationToken == KtTokens.EXCLEXCL) classify(expression.baseExpression) else null
            is KtStringTemplateExpression -> template(expression)
            is KtNameReferenceExpression -> reference(expression, null)
            is KtDotQualifiedExpression -> when (val selector = expression.selectorExpression) {
                is KtNameReferenceExpression -> reference(selector, expression.receiverExpression)
                is KtCallExpression -> call(selector, expression.receiverExpression)
                else -> null
            }
            is KtCallExpression -> call(expression, null)
            is KtArrayAccessExpression -> expression.indexExpressions.singleOrNull()
                ?.let { element(expression.arrayExpression, it) }
            is KtIfExpression ->
                if (expression.`else` == null) null else oneOf(listOf(expression.then, expression.`else`))
            is KtWhenExpression -> oneOf(expression.entries.map { it.expression })
            is KtBinaryExpression -> if (expression.operationToken == KtTokens.ELVIS) elvis(expression) else null
            else -> null
        }
    }

    private fun template(expression: KtStringTemplateExpression): Origin? {
        val text = StringBuilder()
        var known = true
        var conditional = false
        var computed = 0
        for (entry in expression.entries) {
            when (entry) {
                is KtLiteralStringTemplateEntry -> text.append(entry.text)
                is KtEscapeStringTemplateEntry -> text.append(entry.unescapedValue)
                else -> {
                    val part = classify(entry.expression) ?: return null
                    // "$name" alone is the name's own value.
                    if (expression.entries.size == 1) return part
                    if (part.kind !in FIXED) return null
                    computed++
                    conditional = conditional || part.kind == CONDITIONAL
                    if (part.text == null) known = false else text.append(part.text)
                }
            }
            if (text.length > MAX_TEXT) return null
        }
        val kind = when {
            conditional -> CONDITIONAL
            computed > 0 -> CONSTANT
            else -> LITERAL
        }
        return Origin(kind, text = text.toString().takeIf { known })
    }

    /** One of [branches]; a branch that never returns is not one of them. */
    private fun oneOf(branches: List<KtExpression?>): Origin? {
        val values = mutableListOf<Origin>()
        for (branch in branches) {
            var value = branch
            while (value is KtBlockExpression) value = value.statements.lastOrNull()
            if (value != null && neverReturns(value)) continue
            values.add(classify(value)?.takeIf { it.kind in FIXED } ?: return null)
        }
        return merge(values)
    }

    /** Several known values: `constant` when they are all the same string. */
    private fun merge(values: List<Origin>): Origin? {
        if (values.isEmpty()) return null
        val texts = values.map { it.text }
        val same = texts.all { it != null } && texts.distinct().size == 1
        return if (same) Origin(CONSTANT, text = texts.first()) else Origin(CONDITIONAL)
    }

    private fun neverReturns(expression: KtExpression): Boolean =
        expression is KtThrowExpression || expression is KtReturnExpression ||
            expression is KtCallExpression && lookup.calleeOf(expression) in NEVER_RETURNS

    private fun elvis(expression: KtBinaryExpression): Origin? {
        val left = classify(expression.left) ?: return null
        val right = expression.right ?: return null
        if (neverReturns(right)) return left
        val fallback = classify(right) ?: return null
        return when {
            left.kind == CONFIGURATION && (fallback.kind in FIXED || fallback.kind == CONFIGURATION) -> left
            left.kind == CONDITIONAL && fallback.kind in FIXED -> Origin(CONDITIONAL)
            else -> null
        }
    }

    private fun reference(reference: KtNameReferenceExpression, receiver: KtExpression?): Origin? {
        if (reference.getReferencedName() == "name" && receiver != null) enumName(receiver)?.let { return it }
        return when (val declaration = lookup.declarationOf(reference)) {
            is KtParameter -> parameter(declaration, reference, receiver)
            is KtProperty -> property(declaration, reference, receiver)
            is PsiField -> javaConstant(declaration)
            else -> null
        }
    }

    private fun javaConstant(field: PsiField): Origin? {
        if (!field.hasModifierProperty(PsiModifier.STATIC) || !field.hasModifierProperty(PsiModifier.FINAL)) return null
        val value = (field.initializer as? PsiLiteralExpression)?.value as? String ?: return null
        return Origin(CONSTANT, text = value)
    }

    /** `value.name` of an enum: the entry written there, or any of them. */
    private fun enumName(receiver: KtExpression): Origin? {
        if (lookup.enumClassOf(receiver) == null) return null
        val entry = entryWritten(receiver)
        return if (entry != null) Origin(CONSTANT, text = entry.name) else Origin(CONDITIONAL)
    }

    private fun entryWritten(expression: KtExpression): KtEnumEntry? {
        val reference = (expression as? KtDotQualifiedExpression)?.selectorExpression ?: expression
        return (reference as? KtNameReferenceExpression)?.let { lookup.declarationOf(it) } as? KtEnumEntry
    }

    private fun parameter(
        parameter: KtParameter,
        reference: KtNameReferenceExpression,
        receiver: KtExpression?,
    ): Origin? {
        val function = parameter.ownerFunction
        val owner = (function as? KtPrimaryConstructor)?.getContainingClassOrObject()
        if (parameter.hasValOrVar()) {
            if (owner == null) return null
            if (owner is KtClass && owner.isEnum()) return enumProperty(owner, parameter, receiver)
            if (parameter.isMutable || overridable(parameter, owner)) return null
            if (!ownInstance(reference, receiver, owner)) return null
            return injected(parameter, owner) ?: Origin(PARAMETER)
        }
        return when {
            function == null || function is KtFunctionLiteral -> null
            function is KtNamedFunction && function.name == null -> null
            function is KtConstructor<*> ->
                injected(parameter, function.getContainingClassOrObject()) ?: Origin(PARAMETER)
            else -> Origin(PARAMETER)
        }
    }

    /** `@Value("${'$'}{key}")` on a parameter of a Spring bean's constructor. */
    private fun injected(parameter: KtParameter, owner: KtClassOrObject): Origin? {
        if (owner.annotationEntries.none { springAnnotation(it, STEREOTYPES) }) return null
        val key = placeholderKey(parameter.annotationEntries) ?: return null
        return Origin(CONFIGURATION, key)
    }

    private fun springAnnotation(entry: KtAnnotationEntry, names: Map<String, String>): Boolean {
        val written = entry.typeReference?.text ?: return false
        if (written in names.values) return true
        val qualified = names[written] ?: return false
        val imports = entry.containingKtFile.importDirectives
        val explicit = imports.firstOrNull { !it.isAllUnder && (it.aliasName ?: it.importedFqName?.shortName()?.asString()) == written }
        if (explicit != null) return explicit.importedFqName?.asString() == qualified
        return imports.any { it.isAllUnder && it.importedFqName?.asString() == qualified.substringBeforeLast('.') }
    }

    private fun placeholderKey(annotations: List<KtAnnotationEntry>): String? {
        val annotation = annotations.firstOrNull { springAnnotation(it, VALUE) } ?: return null
        val argument = annotation.valueArguments.singleOrNull()?.getArgumentExpression()
        val written = (argument as? KtStringTemplateExpression)?.let { template(it)?.text } ?: return null
        return PLACEHOLDER.matchEntire(written)?.groupValues?.get(1)
    }

    private fun overridable(declaration: KtModifierListOwner, owner: KtClassOrObject): Boolean {
        if (declaration.hasModifier(KtTokens.OPEN_KEYWORD) || declaration.hasModifier(KtTokens.ABSTRACT_KEYWORD)) return true
        if (owner is KtClass && owner.isInterface()) return true
        // An override stays open in an open class unless it says otherwise.
        return declaration.hasModifier(KtTokens.OVERRIDE_KEYWORD) && !declaration.hasModifier(KtTokens.FINAL_KEYWORD) &&
            owner is KtClass && (owner.hasModifier(KtTokens.OPEN_KEYWORD) ||
            owner.hasModifier(KtTokens.ABSTRACT_KEYWORD) || owner.hasModifier(KtTokens.SEALED_KEYWORD))
    }

    private fun ownInstance(
        reference: KtNameReferenceExpression,
        receiver: KtExpression?,
        owner: KtClassOrObject,
    ): Boolean {
        if (receiver == null) {
            // Initializers and `init` blocks name the constructor's own
            // parameter, which has no receiver to check.
            val direct = PsiTreeUtil.getParentOfType(reference, KtNamedFunction::class.java, KtLambdaExpression::class.java, KtClassOrObject::class.java)
            return direct == owner || lookup.readsOwnInstance(reference, owner)
        }
        if (receiver !is KtThisExpression || receiver.getTargetLabel() != null) return false
        var parent: PsiElement? = receiver.parent
        while (parent != null && parent != owner) {
            if (parent is KtFunctionLiteral || parent is KtClassOrObject) return false
            if (parent is KtNamedFunction && parent.receiverTypeReference != null) return false
            parent = parent.parent
        }
        return parent == owner
    }

    /** A constructor `val` of an enum: the value of the entry written, or of any entry. */
    private fun enumProperty(enum: KtClass, parameter: KtParameter, receiver: KtExpression?): Origin? {
        if (parameter.isMutable) return null
        val name = parameter.name ?: return null
        val position = enum.primaryConstructorParameters.indexOf(parameter)
        val entry = receiver?.let { entryWritten(it) }
        val entries = if (entry != null) listOf(entry) else enum.declarations.filterIsInstance<KtEnumEntry>()
        val values = mutableListOf<Origin>()
        for (each in entries) {
            if (each.declarations.any { (it as? KtNamedDeclaration)?.name == name }) return null
            val arguments = (each.initializerList?.initializers?.singleOrNull() as? KtSuperTypeCallEntry)
                ?.valueArguments.orEmpty()
            val argument = arguments.firstOrNull { it.getArgumentName()?.asName?.asString() == name }
                ?: arguments.getOrNull(position)?.takeIf { it.getArgumentName() == null }
            val written = argument?.getArgumentExpression() ?: parameter.defaultValue
            values.add(classify(written)?.takeIf { it.kind == LITERAL || it.kind == CONSTANT } ?: return null)
        }
        return merge(values)
    }

    private fun property(
        property: KtProperty,
        reference: KtNameReferenceExpression,
        receiver: KtExpression?,
    ): Origin? {
        if (property.containingKtFile.isCompiled) return null
        if (property.hasDelegate() || property.getter != null || property.receiverTypeReference != null) return null
        if (property.hasModifier(KtTokens.EXPECT_KEYWORD) || property.hasModifier(KtTokens.EXTERNAL_KEYWORD)) return null
        val owner = if (property.isLocal) null else property.containingClassOrObject
        if (owner != null && overridable(property, owner)) return null
        if (property.isVar) {
            return when {
                property.isLocal -> variable(property, reference)
                else -> injectedField(property, owner)
            }
        }
        if (visiting.size >= MAX_CHAIN || !visiting.add(property)) return null
        val value = try {
            classify(property.initializer)
        } finally {
            visiting.remove(property)
        } ?: return null
        if (value.kind == PARAMETER && owner != null && !ownInstance(reference, receiver, owner)) return null
        return if (value.kind == LITERAL) value.copy(kind = CONSTANT) else value
    }

    /**
     * A private `lateinit var` with `@Value` that the class never assigns: the
     * container is the only thing that can give it a value.
     */
    private fun injectedField(property: KtProperty, owner: KtClassOrObject?): Origin? {
        if (owner == null || !property.hasModifier(KtTokens.LATEINIT_KEYWORD)) return null
        if (!property.hasModifier(KtTokens.PRIVATE_KEYWORD) || property.setter != null) return null
        val key = placeholderKey(property.annotationEntries) ?: return null
        if (assignedIn(owner, property).isNotEmpty()) return null
        return Origin(CONFIGURATION, key)
    }

    private fun assignedIn(scope: PsiElement, property: KtProperty): List<KtBinaryExpression> {
        val byName = assignments.getOrPut(scope) {
            val found = HashMap<String, MutableList<KtBinaryExpression>>()
            PsiTreeUtil.processElements(scope) { element ->
                if (element is KtBinaryExpression && element.operationToken in KtTokens.ALL_ASSIGNMENTS) {
                    val left = element.left
                    val target = (left as? KtQualifiedExpression)?.selectorExpression ?: left
                    (target as? KtNameReferenceExpression)?.let {
                        found.getOrPut(it.getReferencedName()) { mutableListOf() }.add(element)
                    }
                }
                true
            }
            found
        }
        return byName[property.name].orEmpty().filter { assignment ->
            val left = assignment.left
            val target = (left as? KtQualifiedExpression)?.selectorExpression ?: left
            ++steps <= MAX_STEPS && lookup.declarationOf(target as KtNameReferenceExpression) == property
        }
    }

    /**
     * A local `var`. With one value it reads as a `val`. With several, all of
     * them have to be known, written before the read, and each assignment has
     * to be one that may or may not run.
     */
    private fun variable(property: KtProperty, reference: KtNameReferenceExpression): Origin? {
        val scope = property.parent ?: return null
        val assigned = assignedIn(scope, property)
        if (steps > MAX_STEPS || visiting.size >= MAX_CHAIN || !visiting.add(property)) return null
        try {
            if (assigned.isEmpty()) {
                val value = classify(property.initializer) ?: return null
                return if (value.kind == LITERAL) value.copy(kind = CONSTANT) else value
            }
            val use = reference.textRange.startOffset
            if (assigned.any { it.operationToken != KtTokens.EQ || it.textRange.endOffset > use }) return null
            val written = listOfNotNull(property.initializer) + assigned.map { it.right ?: return null }
            val values = written.map { classify(it)?.takeIf { value -> value.kind in FIXED } ?: return null }
            val merged = merge(values) ?: return null
            if (merged.kind == CONDITIONAL) {
                // A plain reassignment replaces the value, so the read sees
                // only the last one, which this does not work out.
                if (assigned.any { !mayNotRun(it, scope) }) return null
            }
            return merged
        } finally {
            visiting.remove(property)
        }
    }

    private fun mayNotRun(element: PsiElement, scope: PsiElement): Boolean {
        var parent = element.parent
        while (parent != null && parent != scope) {
            if (parent is KtIfExpression || parent is KtWhenExpression || parent is KtLoopExpression ||
                parent is KtLambdaExpression || parent is KtCatchClause
            ) {
                return true
            }
            parent = parent.parent
        }
        return false
    }

    /** One element of a read-only list or map of constants, picked at run time. */
    private fun element(container: KtExpression?, index: KtExpression): Origin? {
        if (container is KtCallExpression || container is KtDotQualifiedExpression && container.selectorExpression is KtCallExpression) {
            // System.getenv()["NAME"]
            val call = (container as? KtDotQualifiedExpression)?.selectorExpression ?: container
            val environment = (call as KtCallExpression).valueArguments.isEmpty() &&
                lookup.calleeOf(call) == GETENV
            return if (environment) Origin(CONFIGURATION, keyOf(index)) else null
        }
        val reference = (container as? KtDotQualifiedExpression)?.selectorExpression ?: container
        val property = (reference as? KtNameReferenceExpression)?.let { lookup.declarationOf(it) } as? KtProperty
            ?: return null
        if (property.isVar || property.hasDelegate() || property.getter != null) return null
        val owner = if (property.isLocal) null else property.containingClassOrObject
        if (owner != null && overridable(property, owner)) return null
        // An index written in the code picks one element, which is not worked out here.
        if (index is KtConstantExpression || index is KtStringTemplateExpression || constantName(index)) return null
        val creation = property.initializer as? KtCallExpression ?: return null
        val map = when (lookup.calleeOf(creation)) {
            in MAP_OF -> true
            in LIST_OF -> false
            else -> return null
        }
        val values = creation.valueArguments.map { argument ->
            var written = argument.getArgumentExpression()
            if (map) {
                written = (written as? KtBinaryExpression)
                    ?.takeIf { it.operationReference.getReferencedName() == "to" }?.right
            }
            classify(written)?.takeIf { it.kind == LITERAL || it.kind == CONSTANT } ?: return null
        }
        return merge(values)
    }

    private fun constantName(expression: KtExpression): Boolean {
        val reference = (expression as? KtDotQualifiedExpression)?.selectorExpression ?: expression
        val declaration = (reference as? KtNameReferenceExpression)?.let { lookup.declarationOf(it) }
        return (declaration as? KtProperty)?.hasModifier(KtTokens.CONST_KEYWORD) == true
    }

    private fun call(call: KtCallExpression, receiver: KtExpression?): Origin? {
        val name = (call.calleeExpression as? KtNameReferenceExpression)?.getReferencedName() ?: return null
        val arguments = call.valueArguments.map { it.getArgumentExpression() }
        val callee = lookup.calleeOf(call) ?: return null
        if (callee in LOOKUPS) {
            val key = arguments.firstOrNull() ?: return null
            if (arguments.size > 1) {
                if (arguments.size > 2 || callee == GETENV) return null
                val fallback = classify(arguments[1]) ?: return null
                if (fallback.kind !in FIXED && fallback.kind != CONFIGURATION) return null
            }
            return Origin(CONFIGURATION, keyOf(key))
        }
        if (receiver == null) return null
        if (name != "get" && name != "getValue" && name != "getOrDefault") return null
        if (!callee.startsWith("kotlin.collections.") && !callee.startsWith("java.util.")) return null
        val index = arguments.firstOrNull() ?: return null
        val picked = element(receiver, index) ?: return null
        if (name == "getOrDefault") {
            val fallback = arguments.getOrNull(1)?.let { classify(it) } ?: return null
            if (fallback.kind !in FIXED) return null
            if (picked.kind != CONFIGURATION) return Origin(CONDITIONAL)
        }
        return picked
    }

    /** The name of the variable or property read, when it is written as a constant. */
    private fun keyOf(expression: KtExpression): String? =
        classify(expression)?.takeIf { it.kind == LITERAL || it.kind == CONSTANT }
            ?.text?.takeIf { it.isNotEmpty() && it.length <= MAX_TEXT }

    private companion object {
        const val LITERAL = "literal"
        const val CONSTANT = "constant"
        const val CONFIGURATION = "configuration"
        const val PARAMETER = "parameter"
        const val CONDITIONAL = "conditional"

        /** The kinds whose values are all written in the program. */
        val FIXED = setOf(LITERAL, CONSTANT, CONDITIONAL)

        /** Bounds the walk behind one call, so declarations that fan out cannot stall a run. */
        const val MAX_STEPS = 2000
        const val MAX_CHAIN = 16
        const val MAX_TEXT = 200

        val CHOOSING_CALLS =
            setOf("getInstance", "ECGenParameterSpec", "NamedParameterSpec", "signWith", "initialize", "init")
        const val GETENV = "java.lang.System.getenv"
        val LOOKUPS = setOf(
            GETENV,
            "java.lang.System.getProperty",
            "java.util.Properties.getProperty",
            "org.springframework.core.env.PropertyResolver.getProperty",
            "org.springframework.core.env.PropertyResolver.getRequiredProperty",
            "org.springframework.core.env.Environment.getProperty",
        )
        val NEVER_RETURNS = setOf("kotlin.error", "kotlin.TODO")
        val LIST_OF = setOf("kotlin.collections.listOf")
        val MAP_OF = setOf("kotlin.collections.mapOf")
        val VALUE = mapOf("Value" to "org.springframework.beans.factory.annotation.Value")
        val STEREOTYPES = listOf(
            "org.springframework.stereotype.Component",
            "org.springframework.stereotype.Service",
            "org.springframework.stereotype.Repository",
            "org.springframework.stereotype.Controller",
            "org.springframework.web.bind.annotation.RestController",
            "org.springframework.context.annotation.Configuration",
        ).associateBy { it.substringAfterLast('.') }
        val PLACEHOLDER = Regex("""\$\{([^:{}$]{1,200})(?::[^{}$]*)?}""")
    }
}
