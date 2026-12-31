package io.cdxgen.kosi.front

import io.cdxgen.kosi.graph.Classification
import io.cdxgen.kosi.schema.LibraryUsage
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.resolution.KaSingleCallResolutionAttempt
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassLikeSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaEnumEntrySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaFunctionSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSyntheticJavaPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaTypeAliasSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaVariableSymbol
import org.jetbrains.kotlin.idea.references.mainReference
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtCallElement
import org.jetbrains.kotlin.psi.KtCallableReferenceExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExperimentalApi
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtSimpleNameExpression
import org.jetbrains.kotlin.psi.KtUserType

/** What the compiler says a usage refers to. */
data class UsageTarget(
    /** The full name of the function, class or property. */
    val fqn: String,
    /** The JVM class that holds a function or property declared outside a class. */
    val owner: String? = null,
) {
    /** `javax` is also the package of libraries. */
    val isStandard: Boolean get() = Classification.isStdlib(fqn) && !fqn.startsWith("javax.")
}

/** Finds out what the names, operators and annotations of a Kotlin file refer to. Null means that it is not known. */
internal interface UsageTargets {
    fun ofCall(call: KtCallElement): UsageTarget?
    fun ofReference(reference: KtCallableReferenceExpression): UsageTarget?
    fun ofOperator(element: KtElement): Map<OperatorRole, UsageTarget>
    fun ofAnnotation(annotation: KtAnnotationEntry): UsageTarget?
    fun ofType(type: KtUserType): UsageTarget?

    /** A name in an expression: its usage kind, `type`, `object` or `property`, with what it refers to. */
    fun ofName(name: KtSimpleNameExpression): Pair<String, UsageTarget>?
}

/** [UsageTargets] with the answers of the compiler. */
@OptIn(KaExperimentalApi::class, KtExperimentalApi::class)
internal class ResolvedUsageTargets(private val session: KaSession) : UsageTargets {

    private val operators = OperatorCalls(descriptorOf = { null }, recordOwner = {})

    private fun <T> ask(question: KaSession.() -> T): T? = try {
        session.question()
    } catch (_: Exception) {
        null
    }

    override fun ofCall(call: KtCallElement): UsageTarget? = ask { with(operators) { namedBy(call.tryResolveCall() as? KaSingleCallResolutionAttempt) }?.let { targetOf(it) } }

    override fun ofReference(reference: KtCallableReferenceExpression): UsageTarget? =
        ask { (reference.callableReference.mainReference.resolveToSymbol() as? KaCallableSymbol)?.let { targetOf(it) } }

    override fun ofOperator(element: KtElement): Map<OperatorRole, UsageTarget> = ask {
        with(operators) { of(element) }.mapNotNull { (role, info) -> targetOf(info.symbol)?.let { role to it } }.toMap()
    }.orEmpty()

    override fun ofAnnotation(annotation: KtAnnotationEntry): UsageTarget? =
        (annotation.typeReference?.typeElement as? KtUserType)?.let { ofType(it) }

    /** A class of a library that is not on the classpath still has the name an import gives it. */
    override fun ofType(type: KtUserType): UsageTarget? {
        val symbol = ask { type.referenceExpression?.mainReference?.resolveToSymbol() }
        return if (symbol == null) importedClassName(type)?.let { UsageTarget(it) } else ask { classOf(symbol) }
    }

    override fun ofName(name: KtSimpleNameExpression): Pair<String, UsageTarget>? = ask {
        when (val symbol = name.mainReference.resolveToSymbol()) {
            is KaClassLikeSymbol, is KaConstructorSymbol -> {
                val instance = (name as? KtNameReferenceExpression)?.let { with(ObjectValues) { objectOf(it) } }
                // The alias is a name of the project, and the object behind it can be one of a library.
                val target = classOf(if (instance != null && symbol is KaTypeAliasSymbol) instance else symbol)
                target?.let { (if (instance != null) LibraryUsage.KIND_OBJECT else LibraryUsage.KIND_TYPE) to it }
            }
            is KaPropertySymbol, is KaVariableSymbol -> targetOf(symbol as KaCallableSymbol)?.let { LibraryUsage.KIND_PROPERTY to it }
            else -> null
        }
    }

    private fun classOf(symbol: KaSymbol): UsageTarget? {
        val id = when (symbol) {
            is KaClassLikeSymbol -> symbol.classId
            is KaConstructorSymbol -> symbol.containingClassId
            else -> null
        }
        return id?.let { UsageTarget(it.asSingleFqName().asString()) }
    }

    private fun KaSession.targetOf(symbol: KaCallableSymbol): UsageTarget? = when (symbol) {
        is KaConstructorSymbol -> classOf(symbol)
        is KaSyntheticJavaPropertySymbol -> targetOf(symbol.javaGetterSymbol)
        is KaFunctionSymbol, is KaPropertySymbol, is KaVariableSymbol, is KaEnumEntrySymbol -> declared(symbol).callableId?.let { id ->
            UsageTarget(id.asSingleFqName().asString(), if (id.classId == null) symbol.containingJvmClassName else null)
        }
        else -> null
    }
}

/** The full name that an import gives the class [type] names. An import of one name comes before everything else a file can see. */
internal fun importedClassName(type: KtUserType): String? {
    val names = generateSequence(type) { it.qualifier }.mapNotNull { it.referencedName }.toList().asReversed()
    val import = (type.containingFile as? KtFile)?.importDirectives.orEmpty()
        .singleOrNull { !it.isAllUnder && it.importedName?.asString() == names.firstOrNull() }?.importedFqName ?: return null
    return (listOf(import.asString()) + names.drop(1)).joinToString(".")
}
