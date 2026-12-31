package io.cdxgen.kosi.front

import com.intellij.psi.PsiAnnotation
import com.intellij.psi.PsiArrayType
import com.intellij.psi.PsiClass
import com.intellij.psi.PsiClassInitializer
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiField
import com.intellij.psi.PsiForeachStatement
import com.intellij.psi.PsiImportList
import com.intellij.psi.PsiImportStaticStatement
import com.intellij.psi.PsiJavaCodeReferenceElement
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiLambdaExpression
import com.intellij.psi.PsiMember
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiMethodCallExpression
import com.intellij.psi.PsiMethodReferenceExpression
import com.intellij.psi.PsiNewExpression
import com.intellij.psi.PsiPackageStatement
import com.intellij.psi.PsiReferenceExpression
import com.intellij.psi.PsiResourceExpression
import com.intellij.psi.PsiResourceVariable
import com.intellij.psi.PsiType
import io.cdxgen.kosi.schema.ImportUsage
import io.cdxgen.kosi.schema.LibraryUsage
import io.cdxgen.kosi.schema.Position

/** The imports and usages of a Java file, in the shape [SyntaxAnalyzer] gives those of a Kotlin file. */
internal class JavaUsages(private val positionOf: (PsiElement) -> Position) {

    private val usages = mutableListOf<SyntaxAnalyzer.RawUsage>()

    fun usagesOf(file: PsiJavaFile): List<SyntaxAnalyzer.RawUsage> {
        usages.clear()
        walk(file)
        return usages.toList()
    }

    fun importsOf(file: PsiJavaFile): List<ImportUsage> = file.importList?.allImportStatements.orEmpty().mapNotNull { statement ->
        val reference = statement.importReference ?: return@mapNotNull null
        // The reference of `import static a.B.member` ends with the member.
        val name = (statement as? PsiImportStaticStatement)?.takeIf { it.isOnDemand }?.resolveTargetClass()?.qualifiedName
            ?: reference.qualifiedName ?: return@mapNotNull null
        val position = positionOf(statement)
        ImportUsage(name = name, alias = null, star = statement.isOnDemand, purl = null, filePath = position.filename, position = position)
    }

    private fun walk(element: PsiElement) {
        if (element is PsiImportList || element is PsiPackageStatement) return
        try {
            read(element)
        } catch (_: Exception) {
            // A name the PSI cannot resolve is no usage of a library that could be named.
        }
        for (child in element.children) walk(child)
    }

    private fun read(element: PsiElement) {
        when (element) {
            is PsiAnnotation -> {
                val name = element.nameReferenceElement ?: return
                add(name.text, LibraryUsage.KIND_ANNOTATION, element, classTarget(name))
            }
            is PsiMethodCallExpression -> {
                val method = element.methodExpression
                val name = method.referenceName ?: return
                val target = KotlinOrigins.called(element)
                // `this(...)` and `super(...)` are calls of a constructor.
                if (name == "this" || name == "super") {
                    target?.containingClass?.name?.let { add(it, LibraryUsage.KIND_CALL, method, targetOf(target)) }
                } else {
                    add(textOf(method), LibraryUsage.KIND_CALL, method.referenceNameElement ?: method, target?.let { targetOf(it) })
                }
            }
            is PsiNewExpression -> {
                val name = element.classOrAnonymousClassReference ?: return
                if (element.isArrayCreation) return
                add(name.qualifiedNameText(), LibraryUsage.KIND_CALL, name, (name.resolve() as? PsiClass)?.let { targetOf(it) })
            }
            is PsiMethodReferenceExpression -> {
                val receiver = element.qualifier?.text?.let { SyntaxAnalyzer.nameSuffix(SyntaxAnalyzer.normalizeName(it)) }.orEmpty()
                val name = element.referenceName ?: return
                add(
                    if (receiver.isEmpty()) name else "$receiver::$name",
                    LibraryUsage.KIND_REFERENCE, element, (element.resolve() as? PsiMember)?.let { targetOf(it) },
                )
            }
            is PsiReferenceExpression -> name(element)
            is PsiJavaCodeReferenceElement -> {
                val parent = element.parent
                // The name of an annotation or of a constructed class has its usage already, and `Outer` in `Outer.Inner` needs none.
                if (parent is PsiAnnotation || parent is PsiNewExpression || parent is PsiJavaCodeReferenceElement) return
                if (parent is com.intellij.psi.PsiAnonymousClass && parent.baseClassReference == element) return
                add(element.qualifiedNameText(), LibraryUsage.KIND_TYPE, element, classTarget(element))
            }
            is PsiForeachStatement -> {
                val type = element.iteratedValue?.type?.takeUnless { it is PsiArrayType } ?: return
                val iterator = JavaMembers.find(type, "iterator") ?: return
                unnamed(iterator, element)
                for (step in listOf("hasNext", "next")) JavaMembers.find(iterator.returnType, step)?.let { unnamed(it, element) }
            }
            is PsiResourceVariable -> close(element.type, element)
            is PsiResourceExpression -> close(element.expression.type, element)
        }
    }

    private fun close(type: PsiType?, resource: PsiElement) {
        JavaMembers.find(type, "close")?.let { unnamed(it, resource.parent.parent) }
    }

    /** A field, or a class whose static member is used without its name. */
    private fun name(expression: PsiReferenceExpression) {
        val parent = expression.parent
        if (parent is PsiMethodCallExpression) return
        when (val target = expression.resolve()) {
            is PsiField -> {
                val instance = KotlinOrigins.libraryObject(target)
                if (instance != null) add(textOf(expression), LibraryUsage.KIND_OBJECT, expression, UsageTarget(instance))
                else add(textOf(expression), LibraryUsage.KIND_PROPERTY, expression.referenceNameElement ?: expression, targetOf(target))
            }
            is PsiClass -> {
                val member = (parent as? PsiReferenceExpression)?.takeIf { it.qualifierExpression == expression }
                if (member is PsiMethodReferenceExpression) return
                val holder = (member?.resolve() as? PsiMember)?.containingClass
                if (holder != target) add(textOf(expression), LibraryUsage.KIND_TYPE, expression, targetOf(target))
            }
        }
    }

    private fun unnamed(method: PsiMethod, place: PsiElement) {
        val target = targetOf(method)?.takeUnless { it.isStandard } ?: return
        add(method.name, LibraryUsage.KIND_OPERATOR, place, target)
    }

    private fun add(name: String, kind: String, place: PsiElement, target: UsageTarget?) {
        usages.add(SyntaxAnalyzer.RawUsage(name, kind, positionOf(place), enclosingFunctions(place), target))
    }

    private fun targetOf(member: PsiElement): UsageTarget? = when (member) {
        is PsiClass -> member.qualifiedName
        is PsiMethod -> KotlinOrigins.functionName(member) ?: member.containingClass?.qualifiedName?.let { if (member.isConstructor) it else "$it.${member.name}" }
        is PsiField -> member.containingClass?.qualifiedName?.let { "$it.${member.name}" }
        else -> null
    }?.let { UsageTarget(it) }

    /** A class of a library that is not on the classpath still has the name an import gives it. */
    private fun classTarget(reference: PsiJavaCodeReferenceElement): UsageTarget? {
        val resolved = reference.resolve()
        if (resolved != null) return (resolved as? PsiClass)?.let { targetOf(it) }
        val names = reference.qualifiedNameText().split('.')
        val import = (reference.containingFile as? PsiJavaFile)?.importList?.importStatements.orEmpty()
            .singleOrNull { !it.isOnDemand && it.qualifiedName?.substringAfterLast('.') == names.first() }?.qualifiedName ?: return null
        return UsageTarget((listOf(import) + names.drop(1)).joinToString("."))
    }

    private fun PsiJavaCodeReferenceElement.qualifiedNameText(): String {
        val names = generateSequence(this) { it.qualifier as? PsiJavaCodeReferenceElement }.mapNotNull { it.referenceName }.toList()
        return names.asReversed().joinToString(".")
    }

    /** `a.b(x).c` is `a.b.c`, and the part before something that is no name is left out. */
    private fun textOf(expression: PsiReferenceExpression): String {
        val names = mutableListOf<String>()
        var current: PsiElement? = expression
        while (current != null) {
            val reference = if (current is PsiMethodCallExpression) current.methodExpression else current as? PsiReferenceExpression
            if (reference == null) {
                if (current is com.intellij.psi.PsiThisExpression) names.add("this")
                if (current is com.intellij.psi.PsiSuperExpression) names.add("super")
                break
            }
            names.add(reference.referenceName ?: break)
            current = reference.qualifierExpression
        }
        return names.asReversed().joinToString(".")
    }

    private fun enclosingFunctions(element: PsiElement): List<SyntaxAnalyzer.EnclosingFunction> =
        generateSequence(element.parent) { it.parent }
            .filter { it is PsiMethod || it is PsiLambdaExpression || it is PsiClassInitializer || (it is PsiField && it.initializer != null) }
            .map { SyntaxAnalyzer.EnclosingFunction(positionOf(it), it is PsiLambdaExpression) }
            .toList()
}
