package io.cdxgen.kosi.front

import io.cdxgen.kosi.graph.Classification
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.resolution.KaCallResolutionAttempt
import org.jetbrains.kotlin.analysis.api.resolution.KaCallResolutionError
import org.jetbrains.kotlin.analysis.api.resolution.KaCallResolutionSuccess
import org.jetbrains.kotlin.analysis.api.resolution.KaCompoundAccessCall
import org.jetbrains.kotlin.analysis.api.resolution.KaCompoundArrayAccessCall
import org.jetbrains.kotlin.analysis.api.resolution.KaFunctionCall
import org.jetbrains.kotlin.analysis.api.resolution.KaMultiCallResolutionAttempt
import org.jetbrains.kotlin.analysis.api.resolution.KaSingleCallResolutionAttempt
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaFunctionSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedFunctionSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolOrigin
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.analysis.api.types.KaErrorType
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.name.Name
import org.jetbrains.kotlin.psi.KtArrayAccessExpression
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallElement
import org.jetbrains.kotlin.psi.KtDestructuringDeclaration
import org.jetbrains.kotlin.psi.KtDestructuringDeclarationEntry
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExperimentalApi
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtForExpression
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtUnaryExpression
import org.jetbrains.kotlin.psi.KtWhenConditionInRange
import org.jetbrains.kotlin.psi.KtWhenConditionWithExpression
import org.jetbrains.kotlin.psi.KtWhenExpression
import org.jetbrains.kotlin.resolution.KtResolvableCall

/** Which of its calls an operator, a loop or a `when` branch makes. */
internal enum class OperatorRole { OPERATION, GET, SET, ITERATOR, HAS_NEXT, NEXT }

/**
 * Resolves the functions behind syntax that names none: operators, index
 * access, `for` loops, destructuring and the conditions of a `when`.
 */
@OptIn(KaExperimentalApi::class, KtExperimentalApi::class)
internal class OperatorCalls(
    private val descriptorOf: (KaCallableSymbol) -> String?,
    private val recordOwner: (KaCallableSymbol) -> Unit,
) {

    /** The function of each call [psi] makes. A role is missing when its function is not known. */
    fun KaSession.of(psi: KtElement): Map<OperatorRole, KirLowering.CallInfo> = try {
        val symbols = symbolsOf(psi).filterValues { it != null }
        val guessed = symbols.values.any { it != null && isStandard(it) } && hasUnknownReceiver(psi)
        symbols.filterValues { it != null && !(guessed && isStandard(it)) }.mapValues { (_, symbol) -> infoOf(symbol!!) }
    } catch (_: Exception) {
        emptyMap()
    }

    private fun isStandard(symbol: KaCallableSymbol): Boolean =
        Classification.isStdlib(symbol.callableId?.asSingleFqName()?.asString().orEmpty())

    private fun KaSession.symbolsOf(psi: KtElement): Map<OperatorRole, KaCallableSymbol?> = when (psi) {
        is KtForExpression -> psi.tryResolveCall()?.let {
            mapOf(
                OperatorRole.ITERATOR to namedBy(it.iteratorCallAttempt),
                OperatorRole.HAS_NEXT to namedBy(it.hasNextCallAttempt),
                OperatorRole.NEXT to namedBy(it.nextCallAttempt),
            )
        }.orEmpty()

        is KtWhenConditionWithExpression -> {
            val subject = generateSequence(psi.parent) { it.parent }.firstOrNull { it is KtWhenExpression } as? KtWhenExpression
            mapOf(OperatorRole.OPERATION to subject?.subjectExpression?.let { equalsOf(it) })
        }

        is KtResolvableCall -> when (val attempt: KaCallResolutionAttempt? = psi.tryResolveCall()) {
            is KaSingleCallResolutionAttempt -> mapOf(OperatorRole.OPERATION to namedBy(attempt))
            is KaMultiCallResolutionAttempt -> {
                val call = attempt.call
                mapOf(
                    OperatorRole.OPERATION to (call as? KaCompoundAccessCall)?.operationCall?.signature?.symbol?.let { declared(it) },
                    OperatorRole.GET to (call as? KaCompoundArrayAccessCall)?.getterCall?.signature?.symbol?.let { declared(it) },
                    OperatorRole.SET to (call as? KaCompoundArrayAccessCall)?.setterCall?.signature?.symbol?.let { declared(it) },
                )
            }

            else -> emptyMap()
        }

        else -> emptyMap()
    }

    /**
     * The value whose type decides which function an operator calls. When that
     * type is not known, the compiler still names a function of the standard
     * library that would accept any type, such as `String?.plus`.
     */
    private fun KaSession.hasUnknownReceiver(psi: KtElement): Boolean {
        val receiver = when (psi) {
            is KtForExpression -> psi.loopRange
            is KtWhenConditionInRange -> psi.rangeExpression
            is KtArrayAccessExpression -> psi.arrayExpression
            is KtUnaryExpression -> psi.baseExpression
            is KtBinaryExpression -> {
                val contains = psi.operationToken == KtTokens.IN_KEYWORD || psi.operationToken == KtTokens.NOT_IN
                val operand = if (contains) psi.right else psi.left
                // `x[i] += y` has no type of its own on the left.
                (operand as? KtArrayAccessExpression)?.takeIf { psi.operationToken in KtTokens.ALL_ASSIGNMENTS }?.arrayExpression ?: operand
            }
            is KtDestructuringDeclarationEntry -> {
                val declaration = psi.parent as? KtDestructuringDeclaration
                val parameter = declaration?.parent as? KtParameter
                if (parameter != null) return parameter.symbol.returnType is KaErrorType
                declaration?.initializer
            }
            else -> null
        }
        return receiver != null && receiver.expressionType.let { it == null || it is KaErrorType }
    }

    /**
     * The function a call names. A call that does not fit in every type still
     * names it when all candidates agree, as for a library whose own
     * dependency is not on the classpath.
     */
    fun KaSession.namedBy(attempt: KaSingleCallResolutionAttempt?): KaCallableSymbol? {
        val calls = when (attempt) {
            is KaCallResolutionSuccess -> listOf(attempt.call)
            is KaCallResolutionError -> attempt.candidateCalls
            else -> emptyList()
        }
        return calls.map { it.signature.symbol }.takeIf { symbols -> symbols.distinctBy { it.callableId }.size == 1 }?.first()
            ?.let { declared(it) }
    }

    /** A `when` branch compares its value with the `equals` of the subject. */
    private fun KaSession.equalsOf(subject: KtExpression): KaCallableSymbol? {
        val type = subject.expressionType?.fullyExpandedType as? KaClassType
        val klass = type?.symbol as? KaClassSymbol ?: return null
        return klass.memberScope.callables(Name.identifier("equals")).filterIsInstance<KaNamedFunctionSymbol>().firstOrNull {
            val parameter = it.valueParameters.singleOrNull()?.returnType?.fullyExpandedType as? KaClassType
            parameter?.classId?.asSingleFqName()?.asString() == "kotlin.Any"
        }
    }

    private fun infoOf(symbol: KaCallableSymbol): KirLowering.CallInfo {
        recordOwner(symbol)
        return KirLowering.CallInfo(
            symbol = symbol,
            descriptor = descriptorOf(symbol),
            isSuspend = (symbol as? KaNamedFunctionSymbol)?.isSuspend == true,
            isOperator = true,
            isStatic = false,
            constructedClass = null,
        )
    }
}

/**
 * The function or property as its own class declares it. A class of the
 * project that extends `Repository<Order>` has a `save(Order)` for the
 * compiler, which no source holds.
 */
internal fun KaSession.declared(symbol: KaCallableSymbol): KaCallableSymbol {
    val original = symbol.fakeOverrideOriginal
    if (original == symbol) return symbol
    val origin = symbol.callableId?.classId?.let { findClass(it) }?.origin
    return if (origin == KaSymbolOrigin.SOURCE || origin == KaSymbolOrigin.JAVA_SOURCE) original else symbol
}

/**
 * The call that [psi] makes although the compiler reports an error. Several
 * source sets in one module make a call ambiguous between an `expect`
 * function and its `actual` ones, which all have the same name and
 * descriptor. A call with an argument of a type that is not on the class path
 * still names its function when that is a member of a known type or has an
 * import of its own.
 */
@OptIn(KaExperimentalApi::class, KtExperimentalApi::class)
internal fun KaSession.agreedCall(psi: KtCallElement, descriptorOf: (KaCallableSymbol) -> String?): KaFunctionCall<*>? {
    val calls = (psi.tryResolveCall() as? KaCallResolutionError)?.candidateCalls?.filterIsInstance<KaFunctionCall<*>>().orEmpty()
    val names = calls.mapTo(HashSet()) { it.signature.symbol.callableId }
    val name = names.singleOrNull()?.asSingleFqName() ?: return null
    if (calls.mapTo(HashSet()) { descriptorOf(it.signature.symbol) }.size != 1) return null
    val receiver = (psi.parent as? KtQualifiedExpression)?.takeIf { it.selectorExpression == psi }?.receiverExpression
    val takesArguments = (calls.first().signature.symbol as? KaFunctionSymbol)?.valueParameters?.size == psi.valueArguments.size
    val isMember = names.single()?.classId != null && takesArguments &&
        (receiver == null || receiver.expressionType.let { it != null && it !is KaErrorType })
    val isImported = (psi.containingFile as? KtFile)?.importDirectives.orEmpty().any { !it.isAllUnder && it.importedFqName == name }
    return if (calls.size > 1 || isMember || isImported) calls.first() else null
}

/** The number of functions with different parameters that have the name of [symbol] where it is declared. */
internal fun KaSession.overloadsOf(symbol: KaFunctionSymbol): Int {
    val id = symbol.callableId ?: return 0
    val named = id.classId?.let { findClass(it) }?.let { it.memberScope.callables(id.callableName) + it.staticMemberScope.callables(id.callableName) }
        ?: findTopLevelCallables(id.packageName, id.callableName)
    return named.filterIsInstance<KaFunctionSymbol>().map { function -> function.valueParameters.map { it.returnType.toString() } }.distinct().count()
}
