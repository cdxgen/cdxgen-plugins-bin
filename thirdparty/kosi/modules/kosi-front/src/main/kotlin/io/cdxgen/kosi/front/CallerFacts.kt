package io.cdxgen.kosi.front

import com.intellij.psi.PsiAnnotation
import com.intellij.psi.PsiClass
import com.intellij.psi.PsiClassObjectAccessExpression
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiField
import com.intellij.psi.PsiImportList
import com.intellij.psi.PsiJavaCodeReferenceElement
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiLiteralExpression
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiMethodCallExpression
import com.intellij.psi.PsiNewExpression
import com.intellij.psi.PsiPackageStatement
import com.intellij.psi.PsiReferenceExpression
import com.intellij.psi.PsiReferenceList
import com.intellij.psi.PsiReferenceParameterList
import com.intellij.psi.SyntheticElement
import io.cdxgen.kosi.graph.CallerEvidence.ClassFacts
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassLikeSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSyntheticJavaPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaTypeAliasSymbol
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.idea.references.mainReference
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCallableDeclaration
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassLiteralExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtConstructorCalleeExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.KtImportList
import org.jetbrains.kotlin.psi.KtModifierListOwner
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedDeclaration
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtOperationReferenceExpression
import org.jetbrains.kotlin.psi.KtPackageDirective
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtSimpleNameExpression
import org.jetbrains.kotlin.psi.KtStringTemplateExpression
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.KtTypeArgumentList
import org.jetbrains.kotlin.psi.KtTypeReference
import org.jetbrains.kotlin.psi.KtUserType

/** What a source file says about callers that the call graph cannot show: [io.cdxgen.kosi.graph.CallerEvidence] for one file. */
class CallerFacts {
    val classes = LinkedHashMap<String, ClassFacts>()
    val annotated = HashSet<String>()
    val unresolvedNames = HashSet<String>()

    /** The words in the strings of the file. */
    val words = HashSet<String>()
    val mentionedClasses = HashSet<String>()
    val reflectedClasses = HashSet<String>()
    var looksUpUnknownNames = false
    val topLevel = HashMap<String, Boolean>()

    companion object {
        private val WORD = Regex("""[\p{L}_$][\p{L}\p{N}_$]*""")

        internal fun wordsOf(text: String): Sequence<String> = WORD.findAll(text).map { it.value }

        /** The types that a library or framework does not act on by finding a class that extends them. */
        internal fun isPlainType(fqn: String): Boolean =
            fqn.startsWith("kotlin.") || fqn.startsWith("java.lang.") || fqn.startsWith("java.util.function.") || fqn == "java.io.Closeable"

        internal fun isPlainAnnotation(fqn: String?): Boolean = fqn != null && (fqn.startsWith("kotlin.") || fqn.startsWith("java.lang."))

        /** Functions that find a class or function by a name in one of their arguments. */
        private val LOOKUPS_BY_NAME = setOf(
            "java.lang.Class.forName", "java.lang.ClassLoader.loadClass", "java.lang.Class.getMethod", "java.lang.Class.getDeclaredMethod",
            "java.lang.invoke.MethodHandles.Lookup.findVirtual", "java.lang.invoke.MethodHandles.Lookup.findStatic",
            "java.lang.invoke.MethodHandles.Lookup.findSpecial", "java.lang.invoke.MethodHandles.Lookup.findClass",
        )

        /** Functions that lead to any function, or run code that is not in the source. */
        private val LOOKUPS_OF_ANY = setOf(
            "java.lang.Class.getMethods", "java.lang.Class.getDeclaredMethods", "java.lang.System.load", "java.lang.System.loadLibrary",
            "java.lang.Runtime.load", "java.lang.Runtime.loadLibrary", "javax.script.ScriptEngine.eval", "kotlin.reflect.KClass.members",
        ) + listOf(
            "functions", "memberFunctions", "declaredFunctions", "declaredMemberFunctions", "staticFunctions", "declaredMembers",
            "memberExtensionFunctions", "declaredMemberExtensionFunctions",
        ).map { "kotlin.reflect.full.$it" }

        /** [hasConstantName] tells whether an argument of the call is a string without a computed part. */
        internal fun isUnknownLookup(fqn: String?, hasConstantName: Boolean): Boolean =
            fqn in LOOKUPS_OF_ANY || (fqn in LOOKUPS_BY_NAME && !hasConstantName)
    }
}

/** Reads the [CallerFacts] of a Kotlin file. */
internal class KotlinCallerFacts(private val session: KaSession, private val facts: CallerFacts) : KtTreeVisitorVoid() {

    fun read(file: KtFile) {
        for (declaration in file.declarations) if (declaration is KtNamedFunction || declaration is KtProperty) {
            declaration.name?.let { name -> facts.topLevel[name] = facts.topLevel[name] == true || isVisible(declaration as KtNamedDeclaration) }
        }
        file.accept(this)
    }

    private fun <T> ask(question: KaSession.() -> T): T? = try {
        session.question()
    } catch (_: Exception) {
        null
    }

    override fun visitImportList(importList: KtImportList) = Unit
    override fun visitPackageDirective(directive: KtPackageDirective) = Unit

    override fun visitClassOrObject(classOrObject: KtClassOrObject) {
        super.visitClassOrObject(classOrObject)
        if (classOrObject is KtObjectDeclaration && classOrObject.isObjectLiteral()) return
        val supertypes = classOrObject.superTypeListEntries.map { entry -> entry.typeReference?.let { classOf(it) } }
        val isKind = { keyword: org.jetbrains.kotlin.lexer.KtModifierKeywordToken -> classOrObject.hasModifier(keyword) }
        add(
            KirLowering.classNameOf(classOrObject),
            ClassFacts(
                isConstructed = classOrObject is KtClass && !classOrObject.isInterface() && !isKind(KtTokens.ENUM_KEYWORD) && !isKind(KtTokens.ANNOTATION_KEYWORD) &&
                    classOrObject !is org.jetbrains.kotlin.psi.KtEnumEntry,
                isVisible = generateSequence<PsiElement>(classOrObject) { it.parent }.filterIsInstance<KtClassOrObject>().all { isVisible(it) },
                isAnnotated = false,
                extendsLibrary = supertypes.any { it == null || !isWorkspace(it) && !CallerFacts.isPlainType(it) },
                supertypes = supertypes.filterNotNull().toSet(),
            ),
        )
    }

    /** Two source sets can declare a class of the same name, and what is true of one of them has to count. */
    private fun add(name: String, found: ClassFacts) = facts.classes.merge(name, found, ::merged)

    override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
        super.visitAnnotationEntry(annotationEntry)
        if (CallerFacts.isPlainAnnotation(annotationEntry.typeReference?.let { classOf(it) })) return
        val parents = generateSequence(annotationEntry.parent) { it.parent }
        parents.filterIsInstance<KtClassOrObject>().firstOrNull()?.let { facts.annotated.add(KirLowering.classNameOf(it)) }
        val declaration = parents.filterIsInstance<KtCallableDeclaration>().firstOrNull { it !is KtParameter } ?: return
        declaration.name?.let { facts.annotated.add(KirLowering.qualify(declaration, KirLowering.containerChain(declaration), it)) }
    }

    override fun visitStringTemplateExpression(expression: KtStringTemplateExpression) {
        super.visitStringTemplateExpression(expression)
        for (entry in expression.entries) if (entry.expression == null) facts.words.addAll(CallerFacts.wordsOf(entry.text))
    }

    override fun visitClassLiteralExpression(expression: KtClassLiteralExpression) {
        super.visitClassLiteralExpression(expression)
        val name = generateSequence(expression.receiverExpression) { (it as? org.jetbrains.kotlin.psi.KtQualifiedExpression)?.selectorExpression }.last()
        val named = (name as? KtSimpleNameExpression)?.let { reference -> ask { classNameOf(reference.mainReference.resolveToSymbol()) } } ?: return
        facts.reflectedClasses.add(named)
        facts.mentionedClasses.add(named)
    }

    override fun visitTypeReference(typeReference: KtTypeReference) {
        super.visitTypeReference(typeReference)
        if (typeReference.parent is KtConstructorCalleeExpression) return
        val isArgument = generateSequence(typeReference.parent) { it.parent }.takeWhile { it !is KtCallExpression && it !is KtFile }
            .any { it is KtTypeArgumentList && it.parent is KtCallExpression }
        typeReference.accept(object : KtTreeVisitorVoid() {
            override fun visitUserType(type: KtUserType) {
                super.visitUserType(type)
                if (type.parent is KtUserType) return
                val named = type.referenceExpression?.let { reference -> ask { classNameOf(reference.mainReference.resolveToSymbol()) } } ?: return
                if (isArgument) facts.reflectedClasses.add(named)
                // The code of an instance runs only when there is one.
                val around = generateSequence<PsiElement>(typeReference) { it.parent }.filterIsInstance<KtClassOrObject>().firstOrNull()
                if (around == null || KirLowering.classNameOf(around) != named) facts.mentionedClasses.add(named)
            }
        })
    }

    override fun visitNamedFunction(function: KtNamedFunction) {
        super.visitNamedFunction(function)
        if (function.hasModifier(KtTokens.EXTERNAL_KEYWORD)) facts.looksUpUnknownNames = true
    }

    override fun visitSimpleNameExpression(expression: KtSimpleNameExpression) {
        super.visitSimpleNameExpression(expression)
        // The calls of other operators that did not resolve are known from the lowering.
        val isName = expression is KtNameReferenceExpression ||
            (expression is KtOperationReferenceExpression && expression.getReferencedNameElementType() == KtTokens.IDENTIFIER)
        if (!isName) return
        val symbols = ask { expression.mainReference.resolveToSymbols().toList() }.orEmpty()
        // Constructors and their class have one name.
        if (symbols.isEmpty() || (symbols.size > 1 && symbols.none { it is KaClassLikeSymbol || it is KaConstructorSymbol })) {
            facts.unresolvedNames.add(expression.getReferencedName())
        }
        val called = symbols.firstOrNull() as? KaCallableSymbol ?: return
        val function = if (called is KaSyntheticJavaPropertySymbol) called.javaGetterSymbol else called
        val arguments = (expression.parent as? KtCallExpression)?.valueArguments.orEmpty().map { it.getArgumentExpression() }
        val hasConstantName = arguments.any { it is KtStringTemplateExpression && !it.hasInterpolation() }
        if (CallerFacts.isUnknownLookup(ask { function.callableId?.asSingleFqName()?.asString() }, hasConstantName)) facts.looksUpUnknownNames = true
    }

    private fun classOf(type: KtTypeReference): String? =
        (type.typeElement as? KtUserType)?.referenceExpression?.let { reference -> ask { classNameOf(reference.mainReference.resolveToSymbol()) } }

    private fun classNameOf(symbol: KaSymbol?): String? = when (symbol) {
        is KaTypeAliasSymbol -> (symbol.expandedType as? KaClassType)?.classId
        is KaClassLikeSymbol -> symbol.classId
        is KaConstructorSymbol -> symbol.containingClassId
        else -> null
    }?.asSingleFqName()?.asString()

    private fun isWorkspace(fqn: String): Boolean = ask {
        findClass(org.jetbrains.kotlin.name.ClassId.topLevel(org.jetbrains.kotlin.name.FqName(fqn)))?.psi
    }.let { it is KtElement || (it is PsiClass && it !is com.intellij.psi.PsiCompiledElement) }

    private fun isVisible(declaration: KtModifierListOwner): Boolean =
        !declaration.hasModifier(KtTokens.PRIVATE_KEYWORD) && !declaration.hasModifier(KtTokens.INTERNAL_KEYWORD)
}

/** Reads the [CallerFacts] of a Java file. */
internal object JavaCallerFacts {

    fun read(element: PsiElement, facts: CallerFacts) {
        if (element is PsiImportList || element is PsiPackageStatement) return
        try {
            readOne(element, facts)
        } catch (_: Exception) {
            (element as? PsiJavaCodeReferenceElement)?.referenceName?.let { facts.unresolvedNames.add(it) }
        }
        for (child in element.children) read(child, facts)
    }

    private fun readOne(element: PsiElement, facts: CallerFacts) {
        when (element) {
            is PsiClass -> readClass(element, facts)
            is PsiMethod -> if (element.hasModifierProperty("native")) facts.looksUpUnknownNames = true
            is PsiLiteralExpression -> (element.value as? String)?.let { facts.words.addAll(CallerFacts.wordsOf(it)) }
            is PsiMethodCallExpression -> {
                val method = element.resolveMethod()
                if (method == null) element.methodExpression.referenceName?.let { facts.unresolvedNames.add(it) }
                val hasConstantName = element.argumentList.expressions.any { (it as? PsiLiteralExpression)?.value is String }
                if (CallerFacts.isUnknownLookup(method?.let { "${it.containingClass?.qualifiedName}.${it.name}" }, hasConstantName)) facts.looksUpUnknownNames = true
            }
            is PsiJavaCodeReferenceElement -> {
                if (element.parent is PsiMethodCallExpression) return
                val target = element.resolve()
                if (target == null) element.referenceName?.let { facts.unresolvedNames.add(it) }
                val named = (target as? PsiClass)?.qualifiedName ?: return
                if (element is PsiReferenceExpression || element.parent is PsiNewExpression || element.parent is PsiReferenceList) return
                facts.mentionedClasses.add(named)
                val parents = generateSequence(element.parent) { it.parent }.takeWhile { it !is PsiMethodCallExpression && it !is PsiJavaFile }
                if (parents.any { it is PsiClassObjectAccessExpression || (it is PsiReferenceParameterList && it.parent is PsiReferenceExpression) }) {
                    facts.reflectedClasses.add(named)
                }
            }
        }
    }

    private fun readClass(klass: PsiClass, facts: CallerFacts) {
        val name = klass.qualifiedName ?: return
        val supertypes = (klass.extendsListTypes + klass.implementsListTypes).map { it.resolve() }
        val isAnnotated = { owner: com.intellij.psi.PsiModifierListOwner -> owner.annotations.any { !CallerFacts.isPlainAnnotation(it.resolvedName()) } }
        val members = (klass.methods.asList<com.intellij.psi.PsiMember>() + klass.fields).filter { it !is SyntheticElement }
            .filter { member -> isAnnotated(member) || (member is PsiMethod && member.parameterList.parameters.any { isAnnotated(it) }) }
        for (member in members) if (member is PsiMethod || member is PsiField) facts.annotated.add("$name.${member.name}")
        if (members.isNotEmpty() || isAnnotated(klass)) facts.annotated.add(name)
        val found = ClassFacts(
            isConstructed = !klass.isInterface && !klass.isEnum && !klass.isAnnotationType,
            isVisible = generateSequence(klass) { it.containingClass }.all { it.hasModifierProperty("public") || it.hasModifierProperty("protected") || it.containingClass?.isInterface == true },
            isAnnotated = false,
            extendsLibrary = supertypes.any { it?.qualifiedName == null || it is com.intellij.psi.PsiCompiledElement && !CallerFacts.isPlainType(it.qualifiedName!!) },
            supertypes = supertypes.mapNotNull { it?.qualifiedName }.toSet(),
        )
        facts.classes.merge(name, found, ::merged)
    }

    private fun PsiAnnotation.resolvedName(): String? = (nameReferenceElement?.resolve() as? PsiClass)?.qualifiedName
}

/** What is true of either of two declarations with one name. */
internal fun merged(a: ClassFacts, b: ClassFacts) = ClassFacts(
    a.isConstructed && b.isConstructed, a.isVisible || b.isVisible, a.isAnnotated || b.isAnnotated, a.extendsLibrary || b.extendsLibrary, a.supertypes + b.supertypes,
)
