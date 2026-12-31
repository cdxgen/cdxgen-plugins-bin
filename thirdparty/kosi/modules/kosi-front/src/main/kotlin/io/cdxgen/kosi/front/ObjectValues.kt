package io.cdxgen.kosi.front

import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.symbols.KaClassKind
import org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaEnumEntrySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaKotlinPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaTypeAliasSymbol
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.idea.references.mainReference
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassLiteralExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtQualifiedExpression

/** Tells the names that stand for the instance of an object from those that only mention a class. */
internal object ObjectValues {

    /**
     * The object or companion object whose instance [name] stands for, which
     * runs its initializer. Null for another name, for the object of a class
     * literal, for one that only leads to a class or a constant inside it, and
     * when what is used of it is not known.
     */
    fun KaSession.objectOf(name: KtNameReferenceExpression): KaClassSymbol? {
        val named = when (val symbol = name.mainReference.resolveToSymbol()) {
            is KaTypeAliasSymbol -> (symbol.expandedType as? KaClassType)?.symbol
            else -> symbol
        } as? KaClassSymbol ?: return null
        val instance = if (named.classKind.isSingleton()) named else named.companion() ?: return null
        return instance.takeIf { isValue(name) }
    }

    fun KaClassKind.isSingleton(): Boolean = this == KaClassKind.OBJECT || this == KaClassKind.COMPANION_OBJECT

    private fun KaClassSymbol.companion(): KaClassSymbol? = (this as? org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol)?.companionObject

    private fun KaSession.isValue(name: KtNameReferenceExpression): Boolean {
        var place: KtExpression = name
        while ((place.parent as? KtQualifiedExpression)?.selectorExpression == place) place = place.parent as KtExpression
        val parent = place.parent
        if (parent is KtClassLiteralExpression) return false
        val selector = (parent as? KtQualifiedExpression)?.selectorExpression ?: return true
        val used = (selector as? KtCallExpression)?.calleeExpression ?: selector
        return when (val member = (used as? KtNameReferenceExpression)?.mainReference?.resolveToSymbol()) {
            null, is KaClassSymbol, is KaTypeAliasSymbol, is KaConstructorSymbol, is KaEnumEntrySymbol -> false
            is KaKotlinPropertySymbol -> !member.isConst
            else -> true
        }
    }
}
