package io.cdxgen.kosi.front

import com.intellij.psi.PsiAnnotation
import com.intellij.psi.PsiAnnotationMemberValue
import com.intellij.psi.PsiArrayInitializerMemberValue
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiEnumConstant
import com.intellij.psi.PsiExpression
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiModifierListOwner
import com.intellij.psi.PsiReferenceExpression
import com.intellij.psi.impl.JavaConstantExpressionEvaluator
import io.cdxgen.kosi.schema.AnnotationEvidence
import io.cdxgen.kosi.schema.Position

/** The annotations of Java declarations, as the Kotlin half of the analysis has them. */
internal object JavaAnnotations {

    /** The full names of the annotations of [element]. One that is not on the classpath has the name an import gives it. */
    fun namesOf(element: PsiModifierListOwner): List<String> = try {
        element.annotations.mapNotNull { nameOf(it) }
    } catch (_: Exception) {
        emptyList()
    }

    private fun nameOf(annotation: PsiAnnotation): String? {
        val reference = annotation.nameReferenceElement ?: return null
        val resolved = reference.resolve()
        if (resolved != null) return (resolved as? com.intellij.psi.PsiClass)?.qualifiedName
        return (annotation.containingFile as? PsiJavaFile)?.importList?.importStatements.orEmpty()
            .singleOrNull { !it.isOnDemand && it.qualifiedName?.substringAfterLast('.') == reference.referenceName }?.qualifiedName
    }

    /** The full names the class path confirms, by short name. */
    fun resolvedNamesOf(elements: List<PsiModifierListOwner>): Map<String, Set<String>> = try {
        elements.flatMap { it.annotations.toList() }
            .mapNotNull { (it.nameReferenceElement?.resolve() as? com.intellij.psi.PsiClass)?.qualifiedName }
            .groupBy { it.substringAfterLast('.') }.mapValues { (_, names) -> names.toSet() }
    } catch (_: Exception) {
        emptyMap()
    }

    /**
     * The annotations on the annotation classes [names] of libraries and on
     * their arguments, by the name of the class or `<class>.<argument>`, and
     * those of the annotations found on them. Spring and other frameworks act
     * on an annotation that carries one of theirs.
     */
    fun ofLibraryAnnotations(names: Collection<String>, scope: com.intellij.psi.PsiElement): Map<String, List<AnnotationEvidence>> {
        val found = LinkedHashMap<String, List<AnnotationEvidence>>()
        val open = ArrayDeque(names.sorted())
        val seen = open.toHashSet()
        val nowhere = Position("", 0, 0)
        while (open.isNotEmpty()) {
            val name = open.removeFirst()
            val klass = try {
                com.intellij.psi.JavaPsiFacade.getInstance(scope.project).findClass(name, com.intellij.psi.search.GlobalSearchScope.allScope(scope.project))
            } catch (_: Exception) {
                null
            }
            if (klass !is com.intellij.psi.PsiCompiledElement || !klass.isAnnotationType) continue
            val carried = evidenceOf(klass) { nowhere }.filter { it.fqn != null && !io.cdxgen.kosi.graph.Classification.isStdlib(it.fqn!!) }
            if (carried.isEmpty()) continue
            found[name] = carried
            for (argument in klass.methods) evidenceOf(argument) { nowhere }.takeIf { it.isNotEmpty() }?.let { found["$name.${argument.name}"] = it }
            for (annotation in carried) if (seen.add(annotation.fqn!!)) open.add(annotation.fqn!!)
        }
        return found
    }

    fun evidenceOf(element: PsiModifierListOwner, positionOf: (PsiElement) -> Position): List<AnnotationEvidence> = try {
        element.annotations.mapNotNull { annotation ->
            val name = annotation.nameReferenceElement?.referenceName ?: return@mapNotNull null
            val references = mutableSetOf<String>()
            val values = annotation.parameterList.attributes.associate { attribute ->
                (attribute.name ?: "value") to valuesOf(attribute.value, references)
            }.filterValues { it.isNotEmpty() }
            AnnotationEvidence(
                name = name,
                value = values.values.firstOrNull()?.firstOrNull(),
                position = positionOf(annotation),
                namedValues = values,
                references = references,
                fqn = (annotation.nameReferenceElement?.resolve() as? com.intellij.psi.PsiClass)?.qualifiedName,
                classes = annotation.parameterList.attributes.mapNotNull { attribute ->
                    val named = (attribute.value as? com.intellij.psi.PsiClassObjectAccessExpression)?.operand?.type?.canonicalText
                    named?.let { (attribute.name ?: "value") to it }
                }.toMap(),
            )
        }
    } catch (_: Exception) {
        emptyList()
    }

    fun parametersOf(method: PsiMethod, positionOf: (PsiElement) -> Position): Map<String, List<AnnotationEvidence>> =
        method.parameterList.parameters.associate { it.name to evidenceOf(it, positionOf) }.filterValues { it.isNotEmpty() }

    /** The constants of an argument. What is no constant here is kept as written and added to [references]. */
    private fun valuesOf(value: PsiAnnotationMemberValue?, references: MutableSet<String>): List<String> = when (value) {
        null -> emptyList()
        is PsiArrayInitializerMemberValue -> value.initializers.flatMap { valuesOf(it, references) }
        is PsiReferenceExpression -> when (val target = value.resolve()) {
            is PsiEnumConstant -> listOf(target.name)
            else -> listOf(constantOf(value) ?: value.text.also { references.add(it) })
        }
        is PsiExpression -> listOfNotNull(constantOf(value) ?: value.text.takeIf { '+' in it }?.also { references.add(it) })
        else -> emptyList()
    }

    private fun constantOf(expression: PsiExpression): String? = try {
        JavaConstantExpressionEvaluator.computeConstantExpression(expression, false)?.toString()
    } catch (_: Exception) {
        null
    }
}
