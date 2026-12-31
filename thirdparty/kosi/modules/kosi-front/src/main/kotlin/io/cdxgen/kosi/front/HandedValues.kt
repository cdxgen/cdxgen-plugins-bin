package io.cdxgen.kosi.front

import com.intellij.psi.CommonClassNames
import com.intellij.psi.PsiArrayType
import com.intellij.psi.PsiAssignmentExpression
import com.intellij.psi.PsiClass
import com.intellij.psi.PsiClassType
import com.intellij.psi.PsiCodeBlock
import com.intellij.psi.PsiCompiledElement
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiExpression
import com.intellij.psi.PsiFunctionalExpression
import com.intellij.psi.PsiIntersectionType
import com.intellij.psi.PsiLocalVariable
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiNewExpression
import com.intellij.psi.PsiParenthesizedExpression
import com.intellij.psi.PsiReferenceExpression
import com.intellij.psi.PsiSuperExpression
import com.intellij.psi.PsiType
import com.intellij.psi.PsiTypeParameter
import com.intellij.psi.PsiVariable
import com.intellij.psi.PsiWildcardType
import com.intellij.psi.util.PsiTreeUtil
import io.cdxgen.kosi.kir.KirHandedValue
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.components.allOverriddenSymbols
import org.jetbrains.kotlin.analysis.api.resolution.KaCallResolutionSuccess
import org.jetbrains.kotlin.analysis.api.resolution.KaCompoundAccessCall
import org.jetbrains.kotlin.analysis.api.resolution.KaCompoundArrayAccessCall
import org.jetbrains.kotlin.analysis.api.resolution.KaExplicitReceiverValue
import org.jetbrains.kotlin.analysis.api.resolution.KaFunctionCall
import org.jetbrains.kotlin.analysis.api.resolution.KaMultiCallResolutionAttempt
import org.jetbrains.kotlin.analysis.api.resolution.KaReceiverValue
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassKind
import org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSamConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolOrigin
import org.jetbrains.kotlin.analysis.api.symbols.KaVariableSymbol
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.analysis.api.types.KaIntersectionType
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.KaTypeParameterType
import org.jetbrains.kotlin.builtins.jvm.JavaToKotlinClassMap
import org.jetbrains.kotlin.idea.references.mainReference
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.name.FqName
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtArrayAccessExpression
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCallableReferenceExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtConstructorDelegationCall
import org.jetbrains.kotlin.psi.KtDeclaration
import org.jetbrains.kotlin.psi.KtDeclarationWithBody
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExperimentalApi
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtForExpression
import org.jetbrains.kotlin.psi.KtImportList
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectLiteralExpression
import org.jetbrains.kotlin.psi.KtPackageDirective
import org.jetbrains.kotlin.psi.KtParenthesizedExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtPropertyDelegate
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.KtSuperExpression
import org.jetbrains.kotlin.psi.KtSuperTypeCallEntry
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.KtTypeReference
import org.jetbrains.kotlin.psi.psiUtil.getStrictParentOfType
import org.jetbrains.kotlin.resolution.KtResolvableCall

/** The types above a library type, for telling which members of an object a library knows. */
internal object LibraryTypes {
    val ROOTS = setOf("kotlin.Any", CommonClassNames.JAVA_LANG_OBJECT)

    /** Library functions that only pass on what they are given. They call no member of it. */
    val PASSING_ON = setOf("let", "run", "apply", "also", "with", "takeIf", "takeUnless", "requireNotNull", "checkNotNull").mapTo(HashSet()) { "kotlin.$it" }

    fun isSource(symbol: KaSymbolOrigin): Boolean =
        symbol == KaSymbolOrigin.SOURCE || symbol == KaSymbolOrigin.JAVA_SOURCE || symbol == KaSymbolOrigin.SOURCE_MEMBER_GENERATED

    /** [klass] and all types above it, each with the names Kotlin and Java have for it. */
    fun above(klass: KaClassSymbol): Set<String> {
        val seen = LinkedHashSet<String>(ROOTS)
        val queue = ArrayDeque(listOf(klass))
        while (queue.isNotEmpty()) {
            val next = queue.removeFirst()
            val name = next.classId?.asSingleFqName()?.asString() ?: continue
            if (name !in ROOTS && name in seen) continue
            seen.addAll(namesOf(name))
            next.superTypes.mapNotNullTo(queue) { (it as? KaClassType)?.symbol as? KaClassSymbol }
        }
        return seen.toSortedSet()
    }

    fun above(klass: PsiClass): Set<String> {
        val seen = LinkedHashSet<String>(ROOTS)
        val queue = ArrayDeque(listOf(klass))
        while (queue.isNotEmpty()) {
            val next = queue.removeFirst()
            val name = next.qualifiedName ?: continue
            if (name !in ROOTS && name in seen) continue
            seen.addAll(namesOf(name))
            queue.addAll(next.supers)
        }
        return seen.toSortedSet()
    }

    private fun namesOf(name: String): Set<String> = buildSet {
        add(name)
        val fqName = FqName(name)
        JavaToKotlinClassMap.mapKotlinToJava(fqName.toUnsafe())?.let { add(it.asSingleFqName().asString()) }
        // `java.util.List` is both `List` and `MutableList` in Kotlin.
        JavaToKotlinClassMap.mapJavaToKotlin(fqName)?.asSingleFqName()?.let { kotlin ->
            add(kotlin.asString())
            JavaToKotlinClassMap.readOnlyToMutable(kotlin.toUnsafe())?.let { add(it.asString()) }
        }
    }
}

/**
 * Finds the objects that the functions of a Kotlin file give to library code
 * ([KirHandedValue]): the arguments and the receiver of a call of a library
 * function, the value assigned to a library property, and the result of a
 * function or lambda that a library calls.
 */
@OptIn(KaExperimentalApi::class, KtExperimentalApi::class)
internal class HandedValues {

    /** The values by the element of the function that gives them; [owners] are those elements. */
    fun KaSession.of(file: KtFile, owners: Set<PsiElement>): Map<PsiElement, List<KirHandedValue>> {
        val values = HashMap<PsiElement, LinkedHashMap<KirHandedValue, KirHandedValue>>()
        file.accept(object : KtTreeVisitorVoid() {
            override fun visitTypeReference(typeReference: KtTypeReference) {}
            override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {}
            override fun visitImportList(importList: KtImportList) {}
            override fun visitPackageDirective(directive: KtPackageDirective) {}

            private fun find(element: PsiElement, values: () -> List<KirHandedValue>) {
                val owner = generateSequence(element.parent) { it.parent }.firstOrNull { it in owners } ?: return
                add(owner, values)
            }

            private fun add(owner: PsiElement, found: () -> List<KirHandedValue>) {
                val known = values.getOrPut(owner) { LinkedHashMap() }
                val given = try {
                    found()
                } catch (_: Exception) {
                    return
                }
                for (value in given) known.putIfAbsent(value.copy(line = 0), value)
            }

            override fun visitCallExpression(expression: KtCallExpression) {
                super.visitCallExpression(expression)
                find(expression) { ofCall(expression) }
                for ((lambda, result) in resultsOfLambdas(expression)) if (lambda in owners) add(lambda) { listOfNotNull(valueOf(result, null)) }
            }

            override fun visitSuperTypeCallEntry(call: KtSuperTypeCallEntry) {
                super.visitSuperTypeCallEntry(call)
                find(call) { ofCall(call) }
            }

            override fun visitConstructorDelegationCall(call: KtConstructorDelegationCall) {
                super.visitConstructorDelegationCall(call)
                find(call) { ofCall(call) }
            }

            override fun visitArrayAccessExpression(expression: KtArrayAccessExpression) {
                super.visitArrayAccessExpression(expression)
                find(expression) { ofCall(expression) }
            }

            override fun visitBinaryExpression(expression: KtBinaryExpression) {
                super.visitBinaryExpression(expression)
                find(expression) { if (expression.operationToken == KtTokens.EQ) ofAssignment(expression) else ofCall(expression) }
            }

            override fun visitForExpression(expression: KtForExpression) {
                super.visitForExpression(expression)
                find(expression) { ofLoop(expression) }
            }

            override fun visitPropertyDelegate(delegate: KtPropertyDelegate) {
                super.visitPropertyDelegate(delegate)
                find(delegate) { ofCalls(listOfNotNull((delegate.tryResolveCall()?.valueGetterCallAttempt as? KaCallResolutionSuccess)?.call), delegate) }
            }

            override fun visitReturnExpression(expression: KtReturnExpression) {
                super.visitReturnExpression(expression)
                val value = expression.returnedExpression ?: return
                if (expression.getTargetLabel() != null) return
                find(expression) {
                    val function = generateSequence(expression.parent) { it.parent }.firstOrNull { it is KtNamedFunction || it is KtPropertyAccessor }
                    ofResult(function as? KtDeclarationWithBody, value)
                }
            }

            override fun visitDeclaration(declaration: KtDeclaration) {
                super.visitDeclaration(declaration)
                if (declaration !is KtDeclarationWithBody || declaration !in owners || declaration.hasBlockBody()) return
                declaration.bodyExpression?.let { value -> add(declaration) { ofResult(declaration, value) } }
            }
        })
        return values.mapValues { (_, found) -> found.values.toList() }.filterValues { it.isNotEmpty() }
    }

    private fun KaSession.ofCall(element: KtElement): List<KirHandedValue> {
        val calls = when (val attempt = (element as? KtResolvableCall)?.tryResolveCall()) {
            is KaCallResolutionSuccess -> listOf(attempt.call)
            is KaMultiCallResolutionAttempt -> attempt.call.let { call ->
                listOfNotNull((call as? KaCompoundAccessCall)?.operationCall, (call as? KaCompoundArrayAccessCall)?.getterCall, (call as? KaCompoundArrayAccessCall)?.setterCall)
            }
            else -> emptyList()
        }
        return ofCalls(calls, element)
    }

    /** `for (x in values)` asks a library for an iterator, or calls one that the project returns as a library type. */
    private fun KaSession.ofLoop(loop: KtForExpression): List<KirHandedValue> {
        val attempt = loop.tryResolveCall() ?: return emptyList()
        val iterator = (attempt.iteratorCallAttempt as? KaCallResolutionSuccess)?.call ?: return emptyList()
        if (isLibrary(declared(iterator.symbol))) return ofCalls(listOf(iterator), loop)
        val hasNext = (attempt.hasNextCallAttempt as? KaCallResolutionSuccess)?.call?.symbol ?: return emptyList()
        val type = iterator.symbol.returnType
        return listOfNotNull(if (isLibrary(declared(hasNext))) valueOf(type, typeName(type), KirLowering.lineOf(loop)) else null)
    }

    private fun KaSession.ofCalls(calls: List<Any>, element: KtElement): List<KirHandedValue> {
        val line by lazy(LazyThreadSafetyMode.NONE) { KirLowering.lineOf(element) }
        return calls.filterIsInstance<KaFunctionCall<*>>().flatMap { call ->
            val called = declared(call.symbol)
            if (!isLibrary(called)) return@flatMap emptyList()
            val owner = called.callableId?.classId?.asSingleFqName()?.asString()
            val dispatched = call.dispatchReceiver?.let { valueOf(it, owner, line) }
                ?.copy(called = called.callableId?.callableName?.asString())
            val extended = call.extensionReceiver?.let { valueOf(it, typeName(called.receiverParameter?.returnType), line) }
            listOfNotNull(dispatched, extended) + call.valueArgumentMapping.mapNotNull { (argument, parameter) ->
                valueOf(argument, typeName(declaredParameter(called, parameter.symbol)?.returnType ?: parameter.symbol.returnType))
            }
        }
    }

    /** The parameter of the declaration, whose type is not the one the call gives a type parameter. */
    private fun declaredParameter(called: KaCallableSymbol, parameter: KaVariableSymbol): KaVariableSymbol? =
        (called as? org.jetbrains.kotlin.analysis.api.symbols.KaFunctionSymbol)?.valueParameters?.firstOrNull { it.name == parameter.name }

    /** `thread.uncaughtExceptionHandler = handler` */
    private fun KaSession.ofAssignment(expression: KtBinaryExpression): List<KirHandedValue> {
        val value = expression.right ?: return emptyList()
        val place = expression.left
        if (place is KtArrayAccessExpression) return emptyList()
        val name = (if (place is KtQualifiedExpression) place.selectorExpression else place) as? KtNameReferenceExpression ?: return emptyList()
        val property = name.mainReference.resolveToSymbol() as? KaVariableSymbol ?: return emptyList()
        if (!isLibrary(declared(property))) return emptyList()
        return listOfNotNull(valueOf(value, typeName(property.returnType)))
    }

    /** The result of a function goes to a library when the library can call the function. */
    private fun KaSession.ofResult(function: KtDeclarationWithBody?, value: KtExpression): List<KirHandedValue> {
        val declaration = (if (function is KtPropertyAccessor) function.property else function) ?: return emptyList()
        val member = (declaration.symbol as? KaCallableSymbol)?.allOverriddenSymbols?.firstOrNull { !LibraryTypes.isSource(it.origin) } ?: return emptyList()
        return listOfNotNull(valueOf(value, typeName(member.returnType)))
    }

    /** The last expression and the labelled returns of the lambdas that a call of a library function is given. */
    private fun KaSession.resultsOfLambdas(call: KtCallExpression): List<Pair<KtLambdaExpression, KtExpression>> {
        val lambdas = call.valueArguments.mapNotNull { unwrapped(it.getArgumentExpression()) as? KtLambdaExpression }
        if (lambdas.isEmpty()) return emptyList()
        val called = try {
            call.resolveCall()?.symbol as? KaCallableSymbol
        } catch (_: Exception) {
            null
        }
        if (called == null || !isLibrary(declared(called))) return emptyList()
        return lambdas.flatMap { lambda ->
            val results = mutableListOf<Pair<KtLambdaExpression, KtExpression>>()
            lambda.bodyExpression?.statements?.lastOrNull()?.takeIf { it !is KtReturnExpression }?.let { results.add(lambda to it) }
            val label = (lambda.parent as? org.jetbrains.kotlin.psi.KtLabeledExpression)?.getLabelName() ?: (call.calleeExpression as? KtNameReferenceExpression)?.getReferencedName()
            lambda.accept(object : KtTreeVisitorVoid() {
                override fun visitReturnExpression(expression: KtReturnExpression) {
                    super.visitReturnExpression(expression)
                    if (expression.getLabelName() == label) expression.returnedExpression?.let { results.add(lambda to it) }
                }
            })
            results
        }
    }

    private fun isLibrary(called: KaCallableSymbol): Boolean {
        val id = called.callableId
        val owner = (id?.classId ?: (called as? KaConstructorSymbol)?.containingClassId)?.asSingleFqName()?.asString()
        return !LibraryTypes.isSource(called.origin) && id?.asSingleFqName()?.asString() !in LibraryTypes.PASSING_ON &&
            // A function value is mostly one of the project, and `equals` and its like run no function but the one they name.
            owner !in LibraryTypes.ROOTS && (owner == null || !FUNCTION_TYPE.matches(owner))
    }

    private fun KaSession.valueOf(receiver: KaReceiverValue, seenAs: String?, line: Int): KirHandedValue? =
        when (val expression = (receiver as? KaExplicitReceiverValue)?.expression) {
            null -> valueOf(receiver.type, seenAs, line)
            is KtSuperExpression -> valueOf(expression.getStrictParentOfType<KtClassOrObject>()?.classSymbol?.defaultType, seenAs, line)
            else -> valueOf(expression, seenAs)?.copy(line = line)
        }

    private fun KaSession.valueOf(value: KtExpression, seenAs: String?): KirHandedValue? {
        val source = originOf(value)
        if (source is KtLambdaExpression || source is KtCallableReferenceExpression || source is KtConstantExpression || source is KtStringTemplateExpression) return null
        val called = (((source as? KtQualifiedExpression)?.selectorExpression ?: source) as? KtCallExpression)?.resolveCall()?.symbol
        // `Runnable { }` is a lambda.
        if (called is KaSamConstructorSymbol) return null
        val creates = source is KtObjectLiteralExpression || called is KaConstructorSymbol
        // An object of a library class has no code of the project.
        if (creates && classOf(source.expressionType)?.let { LibraryTypes.isSource(it.origin) } == false) return null
        val found = valueOf(source.expressionType, seenAs, 0) ?: valueOf(value.expressionType, seenAs, 0) ?: return null
        return found.copy(isExact = creates, line = KirLowering.lineOf(value))
    }

    private fun KaSession.valueOf(type: KaType?, seenAs: String?, line: Int): KirHandedValue? {
        val klass = classOf(type) ?: return null
        val name = KirLowering.nameOf(klass) ?: return null
        if (LibraryTypes.isSource(klass.origin)) return KirHandedValue(name, isExact = false, seenAs, line)
        val isExtended = klass.classKind == KaClassKind.INTERFACE || klass.classKind == KaClassKind.CLASS && klass.modality != KaSymbolModality.FINAL
        return if (isExtended && name !in LibraryTypes.ROOTS) KirHandedValue(name, isExact = false, seenAs ?: name, line) else null
    }

    /** The name of the type a library knows a value by, or null when that says nothing about the value. */
    private fun KaSession.typeName(type: KaType?): String? =
        classOf(type)?.takeUnless { LibraryTypes.isSource(it.origin) }?.classId?.asSingleFqName()?.asString()?.takeIf { it !in LibraryTypes.ROOTS }

    /** The class of a value, and for an array that of its elements. */
    private fun KaSession.classOf(type: KaType?): KaClassSymbol? = when (val expanded = type?.lowerBoundIfFlexible()?.fullyExpandedType) {
        is KaClassType -> if (expanded.classId.asSingleFqName().asString() == "kotlin.Array") classOf(expanded.typeArguments.singleOrNull()?.type) else expanded.symbol as? KaClassSymbol
        is KaTypeParameterType -> expanded.symbol.upperBounds.firstNotNullOfOrNull { classOf(it) }
        is KaIntersectionType -> expanded.conjuncts.firstNotNullOfOrNull { classOf(it) }
        else -> null
    }

    /** The expression a `val` gets its value from, for a name of one, and otherwise the expression itself. */
    private fun KaSession.originOf(value: KtExpression): KtExpression {
        var current = unwrapped(value) ?: value
        repeat(MAX_NAMES) {
            val name = current as? KtNameReferenceExpression ?: return current
            val property = name.mainReference.resolveToSymbol()?.psi as? KtProperty ?: return current
            if (property.isVar || property.getter != null || property.hasModifier(KtTokens.OPEN_KEYWORD) || property.hasModifier(KtTokens.OVERRIDE_KEYWORD)) return current
            current = unwrapped(property.initializer) ?: return current
        }
        return current
    }

    private fun unwrapped(value: KtExpression?): KtExpression? =
        generateSequence(value) { (it as? KtParenthesizedExpression)?.expression ?: (it as? org.jetbrains.kotlin.psi.KtLabeledExpression)?.baseExpression }.lastOrNull()

    private companion object {
        /** How many names in a row lead to the value of a `val`. */
        const val MAX_NAMES = 5
        val FUNCTION_TYPE = Regex("""kotlin\.(?:coroutines\.Suspend|reflect\.K?)?Function[0-9]*|kotlin\.jvm\.functions\..*""")
    }
}

/** The same for Java. The lowering asks for each call and each result where it lowers them. */
internal class JavaHandedValues {

    /** The names that the code of a block assigns something to. */
    private val assignedNames = HashMap<PsiElement, Set<String>>()

    /** The arguments and the receiver of a call of [method]. [self] is the class of `this` for a call without a receiver. */
    fun ofCall(method: PsiMethod, receiver: PsiExpression?, self: PsiClass?, arguments: List<PsiExpression>, line: Int): List<KirHandedValue> {
        if (method !is PsiCompiledElement) return emptyList()
        val declaring = method.containingClass
        val owner = declaring?.qualifiedName
        if (owner in LibraryTypes.ROOTS || (KotlinOrigins.functionName(method) ?: "$owner.${method.name}") in LibraryTypes.PASSING_ON) return emptyList()
        val isInstance = !method.isConstructor && !method.hasModifierProperty("static")
        val target = when {
            !isInstance || declaring == null -> null
            receiver != null && receiver !is PsiSuperExpression -> ofValue(receiver, owner)?.copy(line = line)
            else -> valueOf(generateSequence(self) { it.containingClass ?: outerClass(it) }.firstOrNull { it.isInheritor(declaring, true) }, owner, line)
        }
        val parameters = method.parameterList.parameters
        return listOfNotNull(target?.copy(called = method.name)) + arguments.mapIndexedNotNull { at, argument ->
            ofValue(argument, typeName(parameters.getOrNull(at.coerceAtMost(parameters.size - 1))?.type))
        }
    }

    /** The result of [method] goes to a library when the library can call the method. */
    fun ofResult(method: PsiMethod, value: PsiExpression): KirHandedValue? {
        val seen = LinkedHashSet<PsiMethod>()
        val open = ArrayDeque(listOf(method))
        while (open.isNotEmpty()) for (above in open.removeFirst().findSuperMethods()) if (seen.add(above)) open.add(above)
        val member = seen.firstOrNull { it is PsiCompiledElement } ?: return null
        return ofValue(value, typeName(member.returnType))
    }

    /** `for (T x : values)` */
    fun ofLoop(values: PsiExpression, iterator: PsiMethod?): KirHandedValue? {
        if (iterator is PsiCompiledElement) return ofValue(values, CommonClassNames.JAVA_LANG_ITERABLE)
        return iterator?.returnType?.let { valueOf(classOf(it), typeName(it), KirLowering.lineOf(values)) }
    }

    fun ofValue(value: PsiExpression, seenAs: String?): KirHandedValue? {
        val source = originOf(value)
        if (source is PsiFunctionalExpression) return null
        val line = KirLowering.lineOf(value)
        val created = (source as? PsiNewExpression)?.takeIf { it.type !is PsiArrayType }?.let { it.anonymousClass ?: it.classReference?.resolve() as? PsiClass }
        // An object of a library class has no code of the project.
        if (created is PsiCompiledElement) return null
        return (valueOf(created ?: classOf(source.type), seenAs, line) ?: valueOf(classOf(value.type), seenAs, line))?.copy(isExact = created != null)
    }

    private fun valueOf(klass: PsiClass?, seenAs: String?, line: Int): KirHandedValue? {
        val name = klass?.let { JavaKirLowering.classFqn(it) } ?: return null
        if (klass !is PsiCompiledElement) return KirHandedValue(name, isExact = false, seenAs, line)
        return if (klass.hasModifierProperty("final") || name in LibraryTypes.ROOTS) null else KirHandedValue(name, isExact = false, seenAs ?: name, line)
    }

    private fun typeName(type: PsiType?): String? =
        classOf(type)?.takeIf { it is PsiCompiledElement }?.qualifiedName?.takeIf { it !in LibraryTypes.ROOTS }

    private fun classOf(type: PsiType?): PsiClass? = when (type) {
        is PsiArrayType -> classOf(type.componentType)
        is PsiWildcardType -> classOf(type.extendsBound)
        is PsiIntersectionType -> type.conjuncts.firstNotNullOfOrNull { classOf(it) }
        is PsiClassType -> type.resolve().let { klass -> if (klass is PsiTypeParameter) klass.extendsListTypes.firstNotNullOfOrNull { classOf(it) } else klass }
        else -> null
    }

    private fun outerClass(klass: PsiClass): PsiClass? = generateSequence(klass.parent) { it.parent }.firstNotNullOfOrNull { it as? PsiClass }

    /** The expression that gives a variable which nothing else assigns its value, and otherwise the expression itself. */
    private fun originOf(value: PsiExpression): PsiExpression {
        val name = generateSequence(value) { (it as? PsiParenthesizedExpression)?.expression }.last()
        val variable = (name as? PsiReferenceExpression)?.resolve() as? PsiVariable ?: return name
        val isFixed = variable.hasModifierProperty("final") || variable is PsiLocalVariable && variable.name !in assignedAround(variable)
        return variable.initializer?.takeIf { isFixed } ?: name
    }

    private fun assignedAround(variable: PsiLocalVariable): Set<String> {
        val block = generateSequence<PsiElement>(variable) { it.parent }.firstOrNull { it is PsiCodeBlock } ?: return setOf(variable.name)
        return assignedNames.getOrPut(block) {
            PsiTreeUtil.findChildrenOfType(block, PsiAssignmentExpression::class.java).mapNotNullTo(HashSet()) { (it.lExpression as? PsiReferenceExpression)?.referenceName }
        }
    }
}
