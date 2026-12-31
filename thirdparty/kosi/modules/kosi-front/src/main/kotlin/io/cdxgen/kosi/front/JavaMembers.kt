package io.cdxgen.kosi.front

import com.intellij.psi.PsiClass
import com.intellij.psi.PsiClassType
import com.intellij.psi.PsiCompiledElement
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiType
import com.intellij.psi.SyntheticElement
import com.intellij.psi.util.JavaPsiRecordUtil

/** Finds the methods that Java code calls without writing the call. */
internal object JavaMembers {

    /** The method [name] without parameters, or the `equals` for any object, that a call on a value of [type] names. */
    fun find(type: PsiType?, name: String): PsiMethod? = try {
        val candidates = (type as? PsiClassType)?.resolve()?.findMethodsByName(name, true).orEmpty()
            .filter { if (name == "equals") it.parameterList.parameters.singleOrNull()?.type?.equalsToText("java.lang.Object") == true else it.parameterList.isEmpty }
            .filter { !it.hasModifierProperty("static") }
        // The method of a class hides those it overrides in the supertypes.
        candidates.firstOrNull { method ->
            candidates.none { it !== method && it.containingClass?.isInheritor(method.containingClass ?: return@none false, true) == true }
        }
    } catch (_: Exception) {
        null
    }

    /** The methods [name] in the source of [klass], without those that the compiler adds to a record. */
    fun written(klass: PsiClass, name: String): List<PsiMethod> = klass.findMethodsByName(name, false).filter { it !is SyntheticElement }

    /** The constructor of a record that has all components as its parameters, when the source writes one. */
    fun canonicalConstructor(record: PsiClass): PsiMethod? {
        val types = record.recordComponents.map { it.type.canonicalText }
        return record.constructors.firstOrNull { constructor ->
            constructor !is SyntheticElement &&
                (JavaPsiRecordUtil.isCompactConstructor(constructor) || constructor.parameterList.parameters.map { it.type.canonicalText } == types)
        }
    }

    /** True when the compiler writes [name] for [klass], which is so for a record that does not write it itself. */
    fun isGenerated(klass: PsiClass, name: String): Boolean =
        klass.isRecord && written(klass, name).none { it.parameterList.parametersCount == (if (name == "equals") 1 else 0) }

    /** True for a class of the project that others may extend. */
    fun isExtended(klass: PsiClass): Boolean = klass !is PsiCompiledElement && !klass.hasModifierProperty("final")
}
