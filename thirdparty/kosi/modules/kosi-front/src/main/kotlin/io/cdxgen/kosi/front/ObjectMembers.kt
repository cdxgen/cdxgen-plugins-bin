package io.cdxgen.kosi.front

import io.cdxgen.kosi.graph.Classification
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirImplicitCall
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassKind
import org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedFunctionSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolOrigin
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.name.Name

/**
 * The function behind `equals`, `hashCode` or `toString` of a value. The
 * compiler calls these three without a written call, and also writes them for
 * a data class and a value class.
 */
@OptIn(KaExperimentalApi::class)
internal class ObjectMembers(private val descriptorOf: (KaCallableSymbol) -> String?) {

    /**
     * The call of [name] on a value of [type]. Null when the standard library
     * holds the function: the type says nothing then, unless it is a type of
     * the project that others extend. With [onlyWorkspace] also null when a
     * library holds it, or when only the type is known.
     */
    fun KaSession.call(type: KaType?, name: String, line: Int, onlyWorkspace: Boolean = false): KirImplicitCall? {
        val klass = classOf(type) ?: return null
        val owner = klass.classId?.asSingleFqName()?.asString() ?: return null
        val member = declared(klass, name)
        val holder = member?.callableId?.classId?.asSingleFqName()?.asString()
        if (onlyWorkspace && member?.origin !in SOURCES) return null
        return when {
            isGenerated(klass, member, holder == owner) -> KirImplicitCall("$owner.$name", null, CallKind.VIRTUAL, line)
            holder != null && !Classification.isStdlib(holder) ->
                KirImplicitCall("$holder.$name", member.let(descriptorOf), CallKind.VIRTUAL, line)
            isExtended(klass) -> KirImplicitCall("$ANY.$name", null, CallKind.VIRTUAL, line, receiverType = owner)
            else -> null
        }
    }

    /** True when the compiler writes [name] for [klass]. */
    fun KaSession.isGenerated(klass: KaClassSymbol, name: String): Boolean {
        val member = declared(klass, name)
        return isGenerated(klass, member, member?.callableId?.classId == klass.classId)
    }

    /** A function in the class itself, and a final one it inherits, take the place of the one the compiler would write. */
    private fun isGenerated(klass: KaClassSymbol, member: KaNamedFunctionSymbol?, isOwn: Boolean): Boolean {
        val isRecord = klass.superTypes.any { (it as? KaClassType)?.classId?.asSingleFqName()?.asString() == "java.lang.Record" }
        val writes = isRecord || (klass as? KaNamedClassSymbol)?.let { (it.isData || it.isInline) && it.classKind == KaClassKind.CLASS } == true
        return writes && (member == null || member.origin == KaSymbolOrigin.SOURCE_MEMBER_GENERATED || (!isOwn && member.modality != KaSymbolModality.FINAL))
    }

    private fun KaSession.classOf(type: KaType?): KaClassSymbol? =
        (type?.lowerBoundIfFlexible()?.fullyExpandedType as? KaClassType)?.symbol as? KaClassSymbol

    private fun KaSession.declared(klass: KaClassSymbol, name: String): KaNamedFunctionSymbol? =
        klass.memberScope.callables(Name.identifier(name)).filterIsInstance<KaNamedFunctionSymbol>().firstOrNull {
            if (name != "equals") return@firstOrNull it.valueParameters.isEmpty()
            val parameter = it.valueParameters.singleOrNull()?.returnType?.lowerBoundIfFlexible() as? KaClassType
            parameter?.classId?.asSingleFqName()?.asString() in ANY_NAMES
        }?.let { it.fakeOverrideOriginal as? KaNamedFunctionSymbol ?: it }

    private fun isExtended(klass: KaClassSymbol): Boolean =
        klass.origin in SOURCES &&
            (klass.classKind == KaClassKind.INTERFACE || (klass.classKind == KaClassKind.CLASS && klass.modality != KaSymbolModality.FINAL))

    companion object {
        private val SOURCES = setOf(KaSymbolOrigin.SOURCE, KaSymbolOrigin.JAVA_SOURCE, KaSymbolOrigin.SOURCE_MEMBER_GENERATED)

        /** `"a" + b`, and the same for a text that may be null. */
        val TEXT_PLUS = setOf("kotlin.String.plus", "kotlin.plus")
        const val ANY = "kotlin.Any"
        val ANY_NAMES = setOf(ANY, "java.lang.Object")
        val NAMES = listOf("equals", "hashCode", "toString")
    }
}
