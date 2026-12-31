package io.cdxgen.kosi.front

import com.intellij.psi.PsiElement
import io.cdxgen.kosi.front.ObjectValues.isSingleton
import io.cdxgen.kosi.graph.Classification
import io.cdxgen.kosi.kir.Accessors
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirImplicitCall
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassKind
import org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaEnumEntrySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaJavaFieldSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaKotlinPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSamConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolOrigin
import org.jetbrains.kotlin.analysis.api.symbols.KaSyntheticJavaPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaTypeAliasSymbol
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.idea.references.mainReference
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassInitializer
import org.jetbrains.kotlin.psi.KtClassLiteralExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtCollectionLiteralExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtDeclaration
import org.jetbrains.kotlin.psi.KtDelegatedSuperTypeEntry
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtEnumEntry
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtImportList
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtPackageDirective
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtSecondaryConstructor
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.KtSuperTypeCallEntry
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.KtTypeReference
import org.jetbrains.kotlin.psi.KtUnaryExpression
import org.jetbrains.kotlin.psi.KtValueArgument
import org.jetbrains.kotlin.psi.KtWhenConditionWithExpression
import org.jetbrains.kotlin.psi.KtWhenExpression
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Which code runs when a class, an object or a file is initialized, by the
 * names [io.cdxgen.kosi.kir.KirFunction.initializes] documents.
 */
internal object Initialization {

    /** The initialization that runs [declaration], a property, an `init` block or an enum entry. */
    fun running(declaration: KtDeclaration): String? = when (declaration) {
        is KtEnumEntry -> container(declaration)?.let { "${nameOf(it)}.<clinit>" }
        is KtProperty -> if (runs(declaration)) container(declaration)?.let { nameOf(it) } else null
        is KtClassInitializer -> container(declaration)?.let { nameOf(it) }
        else -> null
    }

    /** The initialization of a file or class, or null when it has nothing to run. */
    fun of(container: PsiElement): String? {
        val declarations = when (container) {
            is KtFile -> container.declarations
            is KtClassOrObject -> container.declarations
            else -> return null
        }
        val any = declarations.any { it is KtClassInitializer || (it is KtProperty && runs(it)) } ||
            (container is KtClassOrObject && (hasConstructorCode(container) || storesParameters(container)))
        return if (any) nameOf(container) else null
    }

    /**
     * The initialization that using a member of [declaration]'s owner
     * triggers: that of an object, a companion object or a file. A member of a
     * class triggers none, because its instance exists already.
     */
    fun ofOwner(declaration: PsiElement): String? = when (val owner = container(declaration)) {
        is KtFile -> of(owner)
        is KtObjectDeclaration -> if (owner.isObjectLiteral()) null else of(owner)
        else -> null
    }

    /** True when the primary constructor evaluates an expression: an argument, a delegate or a default value. */
    fun hasConstructorCode(klass: KtClassOrObject): Boolean =
        klass !is KtEnumEntry &&
            (klass.superTypeListEntries.any { it is KtSuperTypeCallEntry || delegates(klass, it) } ||
                klass.primaryConstructorParameters.any { isComputed(it.defaultValue) })

    /** The delegate of an object literal is evaluated where the literal is written. */
    fun delegates(klass: KtClassOrObject, entry: PsiElement): Boolean =
        entry is KtDelegatedSuperTypeEntry && !(klass is KtObjectDeclaration && klass.isObjectLiteral())

    /** True for a value that runs code, unlike a literal or the `[...]` of an annotation. */
    fun isComputed(value: KtExpression?): Boolean =
        value != null && value !is KtConstantExpression && value !is KtCollectionLiteralExpression &&
            !(value is KtStringTemplateExpression && !value.hasInterpolation())

    private fun storesParameters(klass: KtClassOrObject) = klass.primaryConstructorParameters.any { it.hasValOrVar() }

    /** The compiler writes the value of a `const val` into its readers. */
    private fun runs(property: KtProperty): Boolean =
        !property.isLocal && !property.hasModifier(KtTokens.CONST_KEYWORD) &&
            (property.initializer != null || property.delegateExpression != null)

    /** The class or file around [element]; the declaration of a class is outside that class. */
    private fun container(element: PsiElement): PsiElement? =
        generateSequence(element.parent) { it.parent }.firstOrNull { it is KtClassOrObject || it is KtFile }

    fun nameOf(container: PsiElement): String = when (container) {
        is KtFile -> KirLowering.qualify(container, "", container.name.removeSuffix(".kt").replaceFirstChar { it.uppercaseChar() } + "Kt")
        else -> KirLowering.classNameOf(container as KtClassOrObject)
    }
}

/**
 * Finds the calls that names imply ([KirImplicitCall]): every reference of a
 * file is resolved, and what it runs belongs to the innermost lowered
 * function around it. [recordOwner] is told about library properties outside
 * a class, as for every other use of one.
 */
internal class ImplicitCalls(
    private val descriptorOf: (KaCallableSymbol) -> String?,
    private val recordOwner: (KaCallableSymbol) -> Unit,
    private val operators: OperatorCalls,
    private val objectMembers: ObjectMembers,
) {

    /** The implicit calls of [file] by the element of the function that makes them; [owners] are those elements. */
    fun KaSession.of(file: KtFile, owners: Set<PsiElement>): Map<PsiElement, List<KirImplicitCall>> {
        val calls = HashMap<PsiElement, LinkedHashMap<Triple<String, String?, String?>, KirImplicitCall>>()
        fun add(owner: PsiElement, found: List<KirImplicitCall>) {
            val known = calls.getOrPut(owner) { LinkedHashMap() }
            for (call in found) known.putIfAbsent(Triple(call.fqn, call.descriptor, call.receiverType), call)
        }
        for (owner in owners) add(owner, ofFunction(owner))
        file.accept(object : KtTreeVisitorVoid() {
            // The names in these are not evaluated when the function runs.
            override fun visitTypeReference(typeReference: KtTypeReference) {}
            override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {}
            override fun visitImportList(importList: KtImportList) {}
            override fun visitPackageDirective(directive: KtPackageDirective) {}

            private fun find(element: PsiElement, calls: () -> List<KirImplicitCall>) {
                val owner = generateSequence(element.parent) { it.parent }.firstOrNull { it in owners } ?: return
                val found = try {
                    calls()
                } catch (_: Exception) {
                    return
                }
                add(owner, found)
            }

            override fun visitReferenceExpression(expression: org.jetbrains.kotlin.psi.KtReferenceExpression) {
                super.visitReferenceExpression(expression)
                if (expression is KtNameReferenceExpression) find(expression) { ofReference(expression) }
                if (expression is KtCallExpression) find(expression) { listOfNotNull(ofWrittenCall(expression)) }
            }

            override fun visitStringTemplateExpression(expression: KtStringTemplateExpression) {
                super.visitStringTemplateExpression(expression)
                for (part in expression.entries.mapNotNull { it.expression }) find(part) { listOfNotNull(objectCall(part, "toString", part)) }
            }

            override fun visitArgument(argument: KtValueArgument) {
                super.visitArgument(argument)
                val value = argument.getArgumentExpression() ?: return
                find(value) { listOfNotNull(ofFunctionValue(value)) }
            }

            override fun visitClassLiteralExpression(expression: KtClassLiteralExpression) {
                super.visitClassLiteralExpression(expression)
                find(expression) { listOfNotNull(ofEnumLiteral(expression)) }
            }

            override fun visitBinaryExpression(expression: KtBinaryExpression) {
                super.visitBinaryExpression(expression)
                find(expression) { listOfNotNull(ofBinary(expression)) }
            }

            override fun visitWhenExpression(expression: KtWhenExpression) {
                super.visitWhenExpression(expression)
                val subject = expression.subjectExpression ?: return
                val compared = expression.entries.flatMap { it.conditions.asList() }.filterIsInstance<KtWhenConditionWithExpression>()
                    .firstOrNull { it.expression?.text != "null" } ?: return
                find(expression) { listOfNotNull(objectCall(subject, "equals", compared).takeUnless { namesFunction(compared) }) }
            }
        })
        return calls.mapValues { (_, found) -> found.values.toList() }
    }

    /** A lambda or function value given where a functional interface of the project is expected, or to the constructor of one. */
    @OptIn(KaExperimentalApi::class)
    private fun KaSession.ofFunctionValue(value: KtExpression): KirImplicitCall? {
        val call = value.getParentOfType<KtCallExpression>(true)?.takeIf { call -> call.valueArguments.any { it.getArgumentExpression() == value } }
        val constructed = call?.resolveCall()?.symbol as? KaSamConstructorSymbol
        val type = constructed?.returnType ?: value.expectedType?.takeIf { it.isFunctionalInterface && value.expressionType?.isFunctionType != false } ?: return null
        val symbol = (type.fullyExpandedType as? KaClassType)?.symbol as? KaClassSymbol ?: return null
        if (symbol.origin != KaSymbolOrigin.SOURCE && symbol.origin != KaSymbolOrigin.JAVA_SOURCE) return null
        val name = KirLowering.nameOf(symbol) ?: return null
        return KirImplicitCall(name, null, CallKind.CONSTRUCTOR, KirLowering.lineOf(value), receiverType = name)
    }

    /** `EnumSet.allOf(Kind::class.java)`: a function that is given the class of an enum creates its entries. */
    private fun KaSession.ofEnumLiteral(literal: KtClassLiteralExpression): KirImplicitCall? {
        val value = generateSequence<PsiElement>(literal) { it.parent }.first { it.parent !is KtQualifiedExpression }
        if (value.parent !is KtValueArgument) return null
        val enum = (literal.receiverType as? KaClassType)?.symbol as? KaClassSymbol ?: return null
        if (enum.classKind != KaClassKind.ENUM_CLASS || enum.origin != KaSymbolOrigin.SOURCE && enum.origin != KaSymbolOrigin.JAVA_SOURCE) return null
        return KirLowering.nameOf(enum)?.let { initialization("$it.<clinit>", KirLowering.lineOf(literal)) }
    }

    /** What the text of [value], or a comparison with it, runs. The instructions of the body have the calls the lowering can name. */
    private fun KaSession.objectCall(value: KtExpression, name: String, place: PsiElement): KirImplicitCall? =
        with(objectMembers) { call(value.expressionType, name, KirLowering.lineOf(place)) }

    /** `a == b` runs an `equals`, and `"text" + b` a `toString`. */
    private fun KaSession.ofBinary(expression: KtBinaryExpression): KirImplicitCall? {
        val left = expression.left ?: return null
        val right = expression.right ?: return null
        return when (expression.operationToken) {
            KtTokens.EQEQ, KtTokens.EXCLEQ ->
                if (left.text == "null" || right.text == "null" || namesFunction(expression)) null else objectCall(left, "equals", expression.operationReference)
            KtTokens.PLUS, KtTokens.PLUSEQ -> {
                val plus = with(operators) { of(expression) }[OperatorRole.OPERATION]?.symbol?.callableId?.asSingleFqName()?.asString()
                if (plus in ObjectMembers.TEXT_PLUS) objectCall(right, "toString", expression.operationReference) else null
            }
            else -> null
        }
    }

    /** True when the lowering calls a function of the project or of a library here. */
    private fun KaSession.namesFunction(element: KtElement): Boolean {
        val owner = with(operators) { of(element) }[OperatorRole.OPERATION]?.symbol?.callableId?.asSingleFqName()?.asString()
        return owner != null && !Classification.isStdlib(owner)
    }

    /** `x.toString()` names the function of `Any` when the source of the class of `x` has none. */
    private fun KaSession.ofWrittenCall(call: KtCallExpression): KirImplicitCall? {
        val name = (call.calleeExpression as? KtNameReferenceExpression)?.getReferencedName()?.takeIf { it in ObjectMembers.NAMES } ?: return null
        val receiver = (call.parent as? KtQualifiedExpression)?.takeIf { it.selectorExpression == call }?.receiverExpression ?: return null
        val callee = (call.calleeExpression as KtNameReferenceExpression).mainReference.resolveToSymbol() as? KaCallableSymbol
        if (callee?.callableId?.classId?.asSingleFqName()?.asString() !in ObjectMembers.ANY_NAMES) return null
        return objectCall(receiver, name, call)
    }

    /** What a function runs first: its file's or object's initialization, or for a constructor that of its class. */
    private fun ofFunction(element: PsiElement): List<KirImplicitCall> {
        val initialization = when (element) {
            is KtNamedFunction, is KtPropertyAccessor -> Initialization.ofOwner(element)
            is KtSecondaryConstructor ->
                if (element.getDelegationCall().isCallToThis) null else Initialization.of(element.getContainingClassOrObject())
            else -> null
        }
        return listOfNotNull(initialization?.let { initialization(it, KirLowering.lineOf(element)) })
    }

    private fun initialization(name: String, line: Int) = KirImplicitCall(name, null, CallKind.CONSTRUCTOR, line)

    private fun KaSession.ofReference(reference: KtNameReferenceExpression): List<KirImplicitCall> {
        val line by lazy(LazyThreadSafetyMode.NONE) { KirLowering.lineOf(reference) }
        val symbol = reference.mainReference.resolveToSymbol()
        (symbol as? KaCallableSymbol)?.let { enumEntries(it, reference) }?.let { return listOf(initialization("$it.<clinit>", line)) }
        return when (symbol) {
            is KaSyntheticJavaPropertySymbol -> accessors(
                reference,
                { symbol.javaGetterSymbol to nameOf(symbol.javaGetterSymbol) },
                { symbol.javaSetterSymbol?.let { it to nameOf(it) } },
                virtual = true,
                line,
            )

            is KaKotlinPropertySymbol -> {
                val property = symbol.fakeOverrideOriginal as? KaKotlinPropertySymbol ?: symbol
                if (property.origin == KaSymbolOrigin.SOURCE) ofSource(property, reference, line) else ofLibrary(property, reference, line)
            }

            is KaJavaFieldSymbol ->
                if (symbol.isStatic && symbol.origin == KaSymbolOrigin.JAVA_SOURCE) staticsOf(symbol, line) else emptyList()

            is KaEnumEntrySymbol ->
                if (symbol.origin == KaSymbolOrigin.SOURCE || symbol.origin == KaSymbolOrigin.JAVA_SOURCE) {
                    staticsOf(symbol, line)
                } else {
                    emptyList()
                }

            is KaClassSymbol -> {
                val declaration = symbol.psi as? KtObjectDeclaration
                if (declaration == null || symbol.origin != KaSymbolOrigin.SOURCE || !symbol.classKind.isSingleton()) return ofLibraryObject(reference, line)
                listOfNotNull(Initialization.of(declaration)?.let { initialization(it, line) })
            }

            is KaTypeAliasSymbol -> ofLibraryObject(reference, line)

            else -> emptyList()
        }
    }

    /** The enum of the project whose entries a use of [symbol] creates: `Kind.entries`, `Kind.valueOf(x)`, `enumValues<Kind>()`. */
    @OptIn(KaExperimentalApi::class)
    private fun KaSession.enumEntries(symbol: KaCallableSymbol, reference: KtNameReferenceExpression): String? {
        val id = symbol.callableId ?: return null
        val enum = if (id.asSingleFqName().asString() in ENUM_FUNCTIONS) {
            val type = (reference.parent as? KtCallExpression)?.resolveCall()?.typeArgumentsMapping?.values?.singleOrNull()
            (type as? KaClassType)?.symbol as? KaClassSymbol
        } else {
            id.classId?.takeIf { id.callableName.asString() in ENUM_MEMBERS }?.let { findClass(it) }?.takeIf { it.classKind == KaClassKind.ENUM_CLASS }
        } ?: return null
        return if (enum.origin == KaSymbolOrigin.SOURCE || enum.origin == KaSymbolOrigin.JAVA_SOURCE) KirLowering.nameOf(enum) else null
    }

    /** The instance of a library object runs its constructor. */
    private fun KaSession.ofLibraryObject(reference: KtNameReferenceExpression, line: Int): List<KirImplicitCall> {
        val symbol = with(ObjectValues) { objectOf(reference) }?.takeIf { it.origin == KaSymbolOrigin.LIBRARY } ?: return emptyList()
        return listOfNotNull(symbol.classId?.let { initialization(it.asSingleFqName().asString(), line) })
    }

    private fun staticsOf(symbol: KaCallableSymbol, line: Int): List<KirImplicitCall> =
        listOfNotNull(nameOf(symbol)?.let { initialization("${it.substringBeforeLast('.')}.<clinit>", line) })

    /** A property of the workspace runs its accessor or its delegate, and the initialization of its object or file. */
    private fun ofSource(property: KaKotlinPropertySymbol, reference: KtNameReferenceExpression, line: Int): List<KirImplicitCall> {
        val declaration = property.psi
        if (declaration is KtProperty && declaration.isLocal) return emptyList()
        val calls = mutableListOf<KirImplicitCall>()
        if (declaration is KtProperty) {
            Initialization.ofOwner(declaration)?.let { calls.add(initialization(it, line)) }
            if (declaration.hasDelegate()) {
                calls.add(KirImplicitCall(KirLowering.qualifiedName(declaration), null, CallKind.STATIC, line))
                return calls
            }
        }
        val overridable = property.modality != KaSymbolModality.FINAL
        val name = nameOf(property) ?: return calls
        fun accessorName(prefix: String) =
            "${name.substringBeforeLast('.', "")}.${Accessors.nameOf(prefix, name.substringAfterLast('.'))}".removePrefix(".")
        calls += accessors(
            reference,
            { property.getter?.takeIf { overridable || it.isNotDefault }?.let { it to accessorName("get") } },
            { property.setter?.takeIf { overridable || it.isNotDefault }?.let { it to accessorName("set") } },
            virtual = property.callableId?.classId != null,
            line,
        )
        return calls
    }

    /** A property of a library runs its accessor, which the library names after the property. */
    private fun ofLibrary(property: KaKotlinPropertySymbol, reference: KtNameReferenceExpression, line: Int): List<KirImplicitCall> {
        if (property.isConst) return emptyList()
        recordOwner(property)
        val name = nameOf(property)
        return accessors(
            reference,
            { (property.getter ?: property) to name },
            { (property.setter ?: property) to name },
            virtual = property.callableId?.classId != null,
            line,
        )
    }

    private fun accessors(
        reference: KtNameReferenceExpression,
        getter: () -> Pair<KaCallableSymbol, String?>?,
        setter: () -> Pair<KaCallableSymbol, String?>?,
        virtual: Boolean,
        line: Int,
    ): List<KirImplicitCall> {
        val (reads, writes) = access(reference)
        return listOfNotNull(if (reads) getter() else null, if (writes) setter() else null).mapNotNull { (symbol, name) ->
            name?.let { KirImplicitCall(it, descriptorOf(symbol), if (virtual) CallKind.VIRTUAL else CallKind.STATIC, line) }
        }
    }

    private fun nameOf(symbol: KaCallableSymbol): String? = KirLowering.nameOf(symbol)

    /** Whether the source reads the variable a name refers to, and whether it writes it. */
    private fun access(reference: KtNameReferenceExpression): Pair<Boolean, Boolean> {
        var place: PsiElement = reference
        while ((place.parent as? KtQualifiedExpression)?.selectorExpression == place) place = place.parent
        return when (val parent = place.parent) {
            is KtBinaryExpression -> when {
                parent.left != place -> true to false
                parent.operationToken == KtTokens.EQ -> false to true
                parent.operationToken in KtTokens.AUGMENTED_ASSIGNMENTS -> true to true
                else -> true to false
            }

            is KtUnaryExpression -> true to (parent.operationToken == KtTokens.PLUSPLUS || parent.operationToken == KtTokens.MINUSMINUS)
            else -> true to false
        }
    }

    companion object {
        /** The members the compiler adds to an enum that lead to its entries. */
        val ENUM_MEMBERS = setOf("entries", "values", "valueOf")
        private val ENUM_FUNCTIONS = setOf("kotlin.enumValues", "kotlin.enumValueOf", "kotlin.enums.enumEntries")
    }
}
