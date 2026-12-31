package io.cdxgen.kosi.front

import com.intellij.psi.PsiClass
import com.intellij.psi.PsiClassType
import com.intellij.psi.PsiCompiledElement
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiField
import com.intellij.psi.PsiMember
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiMethodCallExpression
import com.intellij.psi.PsiReferenceExpression
import io.cdxgen.kosi.kir.Accessors
import org.jetbrains.kotlin.asJava.elements.KtLightElement
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtDeclaration
import org.jetbrains.kotlin.psi.KtEnumEntry
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtSecondaryConstructor

/**
 * The Kotlin declarations behind the methods and fields that Java code sees.
 * Java calls `UtilKt.clean(x)` what Kotlin declares as `demo.clean`, and
 * `@JvmName`, `@JvmStatic`, `@JvmOverloads`, properties and `internal` give a
 * declaration other names, too.
 */
internal object KotlinOrigins {

    fun of(member: PsiElement?): KtDeclaration? = (member as? KtLightElement<*, *>)?.kotlinOrigin as? KtDeclaration

    /**
     * The name [method] is lowered under when the workspace declares it in
     * Kotlin. Null for other methods, and for the accessor of a property that
     * only reads or writes the stored value.
     */
    fun functionName(method: PsiMethod): String? = when (val origin = of(method)) {
        is KtNamedFunction -> KirLowering.nameOfFunction(origin)
        is KtPropertyAccessor -> accessorName(origin.property, origin.isSetter, origin)
        is KtProperty -> {
            val isSetter = method.parameterList.parametersCount > (if (origin.receiverTypeReference != null) 1 else 0)
            accessorName(origin, isSetter, if (isSetter) origin.setter else origin.getter)
        }
        else -> null
    }

    /**
     * The method [call] runs. Kotlin adds the name of the module to that of an
     * `internal` member, as in `reset$app_main`, and the build decides which
     * name that is, so the class is searched for the member without it.
     */
    fun called(call: PsiMethodCallExpression): PsiMethod? = try {
        call.resolveMethod() ?: called(call.methodExpression, call.argumentList.expressionCount)
    } catch (_: Exception) {
        null
    }

    private fun called(name: PsiReferenceExpression, arguments: Int): PsiMethod? {
        val written = name.referenceName?.takeIf { it.indexOf('$') > 0 } ?: return null
        val qualifier = name.qualifierExpression
        val owner = (qualifier?.type as? PsiClassType)?.resolve() ?: (qualifier as? PsiReferenceExpression)?.resolve() as? PsiClass ?: return null
        return owner.allMethods.filter { it.name.substringBefore('$') == written.substringBefore('$') && it.name != it.name.substringBefore('$') }
            .firstOrNull { it.parameterList.parametersCount == arguments && of(it) != null }
    }

    private fun accessorName(property: KtProperty, isSetter: Boolean, accessor: KtPropertyAccessor?): String? {
        if (property.hasDelegate()) return KirLowering.qualifiedName(property)
        val owner = property.parent?.parent as? KtClassOrObject
        val mayBeOverridden = owner != null && (OPEN.any { property.hasModifier(it) } || (owner as? KtClass)?.isInterface() == true)
        if (accessor?.hasBody() != true && !mayBeOverridden) return null
        return KirLowering.qualify(property, KirLowering.containerChain(property), Accessors.nameOf(if (isSetter) "set" else "get", property.name ?: return null))
    }

    private val OPEN = listOf(KtTokens.ABSTRACT_KEYWORD, KtTokens.OPEN_KEYWORD, KtTokens.OVERRIDE_KEYWORD)

    /** True for an extension outside a class, whose receiver is the first argument in Java. */
    fun isTopLevelExtension(method: PsiMethod): Boolean = when (val origin = of(method)) {
        is KtNamedFunction -> origin.isTopLevel && origin.receiverTypeReference != null
        is KtPropertyAccessor -> origin.property.isTopLevel && origin.property.receiverTypeReference != null
        is KtProperty -> origin.isTopLevel && origin.receiverTypeReference != null
        else -> false
    }

    /** True when Java calls a secondary constructor without the arguments that have a default value. */
    fun isShortened(constructor: PsiMethod): Boolean =
        (of(constructor) as? KtSecondaryConstructor)?.let { it.valueParameters.size != constructor.parameterList.parametersCount } == true

    /**
     * The initialization that the use of a static member starts: that of the
     * object, file or enum around a Kotlin declaration, of the object an
     * `INSTANCE` or companion field holds, and the entries of an enum behind
     * `values()` and `valueOf(x)`. Null when there is none, also for a member
     * of a Java class, whose own code names it.
     */
    fun initialization(member: PsiMember): String? {
        val owner = member.containingClass ?: return null
        val origin = of(member)
        return when {
            member is PsiMethod && owner.isEnum && member.name.removePrefix("get").replaceFirstChar { it.lowercaseChar() } in ImplicitCalls.ENUM_MEMBERS && owner !is PsiCompiledElement &&
                (origin == null || origin is KtClassOrObject) -> owner.qualifiedName?.let { "$it.<clinit>" }
            origin is KtEnumEntry -> Initialization.running(origin)
            origin is KtObjectDeclaration -> Initialization.of(origin)
            origin is KtProperty || origin is KtNamedFunction -> Initialization.ofOwner(origin)
            origin is KtPropertyAccessor -> Initialization.ofOwner(origin.property)
            member is PsiField -> libraryObject(member)
            else -> null
        }
    }

    /** The full name of the Kotlin object of a library that [field] holds: `INSTANCE` in the object itself, or its companion. */
    fun libraryObject(field: PsiField): String? {
        val owner = field.containingClass?.takeIf { it is PsiCompiledElement && it.hasAnnotation("kotlin.Metadata") } ?: return null
        if (!field.hasModifierProperty("static") || !field.hasModifierProperty("final")) return null
        val type = (field.type as? PsiClassType)?.resolve() ?: return null
        val isInstance = field.name == "INSTANCE" && type == owner
        val isCompanion = type.name == field.name && type.containingClass == owner && type.fields.none { it.name == "INSTANCE" }
        return if (isInstance || isCompanion) type.qualifiedName else null
    }
}
