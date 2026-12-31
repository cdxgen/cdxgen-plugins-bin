package io.cdxgen.kosi.front

import com.intellij.psi.JavaPsiFacade
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiEllipsisType
import com.intellij.psi.PsiField
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiType
import com.intellij.psi.augment.PsiAugmentProvider
import com.intellij.psi.impl.RecordAugmentProvider
import com.intellij.psi.impl.light.LightRecordCanonicalConstructor
import com.intellij.psi.impl.light.LightRecordMethod
import com.intellij.psi.impl.source.PsiExtensibleClass
import com.intellij.psi.util.JavaPsiRecordUtil

/**
 * Gives Java records the accessors, the constructor and the fields that the
 * compiler writes, so that `order.items().stream()` resolves. The provider of
 * the platform does the same, but it edits the constructor after it has
 * parsed it, and that needs services only an editor has.
 */
internal class RecordMembers : PsiAugmentProvider() {

    override fun <Psi : PsiElement> getAugments(element: PsiElement, type: Class<Psi>, nameHint: String?): List<Psi> {
        val record = element as? PsiExtensibleClass
        if (record == null || !record.isRecord) return emptyList()
        return when (type) {
            PsiMethod::class.java -> methodsOf(record).map { type.cast(it) }
            PsiField::class.java -> RecordAugmentProvider.getFieldAugments(record)
            else -> emptyList()
        }
    }

    private fun methodsOf(record: PsiExtensibleClass): List<PsiMethod> {
        val name = record.name ?: return emptyList()
        val written = record.ownMethods
        val factory = JavaPsiFacade.getElementFactory(record.project)
        val accessors = record.recordComponents
            .filter { component -> written.none { it.name == component.name && it.parameterList.isEmpty } }
            .map { component ->
                val method = factory.createMethodFromText("public ${textOf(component.type)} ${component.name}() { return ${component.name}; }", record)
                LightRecordMethod(record.manager, method, record, component)
            }
        if (written.any { JavaPsiRecordUtil.isCompactConstructor(it) || JavaPsiRecordUtil.isExplicitCanonicalConstructor(it) }) return accessors
        val visibility = listOf("public", "protected", "private").firstOrNull { record.hasModifierProperty(it) }.orEmpty()
        val stores = record.recordComponents.joinToString(" ") { "this.${it.name} = ${it.name};" }
        val constructor = factory.createMethodFromText("$visibility $name${record.recordHeader?.text ?: "()"} { $stores }".trim(), record)
        return accessors + LightRecordCanonicalConstructor(constructor, record)
    }

    /** The type as the source writes it. The accessor of `String... names` returns an array. */
    private fun textOf(type: PsiType): String = (if (type is PsiEllipsisType) type.toArrayType() else type).canonicalText
}
