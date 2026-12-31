package io.cdxgen.kosi.front

import com.intellij.psi.JavaPsiFacade
import com.intellij.psi.PsiAnnotation
import com.intellij.psi.PsiAnonymousClass
import com.intellij.psi.PsiArrayType
import com.intellij.psi.PsiClass
import com.intellij.psi.PsiClassObjectAccessExpression
import com.intellij.psi.PsiClassType
import com.intellij.psi.PsiCompiledElement
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiExpression
import com.intellij.psi.PsiField
import com.intellij.psi.PsiImportList
import com.intellij.psi.PsiJavaCodeReferenceElement
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiLiteralExpression
import com.intellij.psi.PsiMethod
import com.intellij.psi.PsiMethodCallExpression
import com.intellij.psi.PsiMethodReferenceExpression
import com.intellij.psi.PsiNewExpression
import com.intellij.psi.PsiPackageStatement
import com.intellij.psi.PsiReferenceExpression
import com.intellij.psi.PsiReferenceList
import com.intellij.psi.PsiReferenceParameterList
import com.intellij.psi.PsiType
import com.intellij.psi.PsiWildcardType
import com.intellij.psi.SyntheticElement
import io.cdxgen.kosi.graph.CallerEvidence.ClassFacts
import io.cdxgen.kosi.graph.Classification
import io.cdxgen.kosi.kir.Accessors
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.base.KaConstantValue
import org.jetbrains.kotlin.analysis.api.symbols.KaCallableSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassLikeSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaClassifierSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaConstructorSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaFunctionSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolOrigin
import org.jetbrains.kotlin.analysis.api.symbols.KaSyntheticJavaPropertySymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaTypeAliasSymbol
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.analysis.api.types.KaErrorType
import org.jetbrains.kotlin.analysis.api.types.KaFlexibleType
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.descriptors.annotations.AnnotationUseSiteTarget
import org.jetbrains.kotlin.idea.references.mainReference
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCallableDeclaration
import org.jetbrains.kotlin.psi.KtCallableReferenceExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassLiteralExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtConstructorCalleeExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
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
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtQualifiedExpression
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

    /** The objects, companion objects and enums among [classes]. */
    val objects = HashSet<String>()

    /** The library types that the classes extend, with all types above each ([LibraryTypes.above]). */
    val librarySupertypes = HashMap<String, Set<String>>()

    /** The supertypes of the anonymous classes, and of the local ones in Java, by the name the lowering gives them. */
    val anonymousClasses = HashMap<String, Set<String>>()
    val unresolvedNames = HashSet<String>()

    /** The words in the strings of the file. */
    val words = HashSet<String>()
    val mentionedClasses = HashSet<String>()

    /** Classes a library may look into: written as a class literal, or given to a function that did not resolve. */
    val reflectedClasses = HashSet<String>()

    /** The classes that `provides ... with ...` names in a module declaration. */
    val providers = HashSet<String>()

    var looksUpUnknownNames = false
    val topLevel = HashMap<String, Boolean>()

    /** The names that `@JvmName` gives functions, accessors and files, by the full name the lowering gives them. */
    val jvmNames = HashMap<String, MutableSet<String>>()

    companion object {
        private val WORD = Regex("""[\p{L}_$][\p{L}\p{N}_$]*""")

        /** The names in [text]. `demo.App$Plug` and `run$main` have two each. */
        internal fun wordsOf(text: String): Sequence<String> =
            WORD.findAll(text).map { it.value }.flatMap { if ('$' in it) it.split('$').filter(String::isNotEmpty) + it else listOf(it) }

        /** The types that a library or framework does not act on by finding a class that extends them. */
        internal fun isPlainType(fqn: String): Boolean = fqn.startsWith("kotlin.") || fqn.startsWith("java.lang.") || fqn == "java.io.Closeable"

        internal fun isPlainAnnotation(fqn: String?): Boolean = fqn != null && Classification.isPlainAnnotation(fqn)
    }
}

/** Reads the [CallerFacts] of a Kotlin file. */
internal class KotlinCallerFacts(private val session: KaSession, private val facts: CallerFacts) : KtTreeVisitorVoid() {

    fun read(file: KtFile) {
        for (declaration in file.declarations) if (declaration is KtNamedFunction || declaration is KtProperty) {
            declaration.name?.let { name -> facts.topLevel[name] = facts.topLevel[name] == true || isVisible(declaration as KtNamedDeclaration) }
        }
        for (entry in file.annotationEntries) if (entry.shortName?.asString() == "JvmName") addJvmName(Initialization.nameOf(file), entry)
        file.accept(this)
        for (directive in file.importDirectives) {
            if (directive.aliasName in facts.unresolvedNames) directive.importedFqName?.let { facts.unresolvedNames.add(it.shortName().asString()) }
        }
    }

    private fun addJvmName(name: String, entry: KtAnnotationEntry) {
        val given = entry.valueArguments.singleOrNull()?.getArgumentExpression()?.let { constantOf(it) } ?: return
        facts.jvmNames.getOrPut(name) { sortedSetOf() }.add(given)
    }

    /** The text an expression has at compile time. */
    private fun constantOf(expression: KtExpression): String? = ask { (expression.evaluate() as? KaConstantValue.StringValue)?.value }

    private fun <T> ask(question: KaSession.() -> T): T? = try {
        session.question()
    } catch (_: Exception) {
        null
    }

    override fun visitImportList(importList: KtImportList) = Unit
    override fun visitPackageDirective(directive: KtPackageDirective) = Unit

    override fun visitClassOrObject(classOrObject: KtClassOrObject) {
        super.visitClassOrObject(classOrObject)
        val supertypes = classOrObject.superTypeListEntries.map { entry -> entry.typeReference?.let { classOf(it) } }
        for (entry in classOrObject.superTypeListEntries) ask {
            val type = (entry.typeReference?.type?.fullyExpandedType as? KaClassType)?.symbol as? KaClassSymbol
            if (type != null && !LibraryTypes.isSource(type.origin)) facts.librarySupertypes.getOrPut(type.classId!!.asSingleFqName().asString()) { LibraryTypes.above(type) }
        }
        if (classOrObject is KtObjectDeclaration && classOrObject.isObjectLiteral()) {
            facts.anonymousClasses[KirLowering.classNameOf(classOrObject)] = supertypes.filterNotNull().toSet()
            return
        }
        val isKind = { keyword: org.jetbrains.kotlin.lexer.KtModifierKeywordToken -> classOrObject.hasModifier(keyword) }
        if (classOrObject is KtObjectDeclaration || isKind(KtTokens.ENUM_KEYWORD)) facts.objects.add(KirLowering.classNameOf(classOrObject))
        add(
            KirLowering.classNameOf(classOrObject),
            ClassFacts(
                isConstructed = classOrObject is KtClass && !classOrObject.isInterface() && !isKind(KtTokens.ENUM_KEYWORD) && !isKind(KtTokens.ANNOTATION_KEYWORD) &&
                    classOrObject !is org.jetbrains.kotlin.psi.KtEnumEntry,
                isVisible = generateSequence<PsiElement>(classOrObject) { it.parent }.filterIsInstance<KtClassOrObject>().all { !it.isLocal && isVisible(it) },
                extendsLibrary = supertypes.any { it == null || !isWorkspace(it) && !CallerFacts.isPlainType(it) },
                supertypes = supertypes.filterNotNull().toSet(),
            ),
        )
    }

    /** Two source sets can declare a class of the same name, and what is true of one of them has to count. */
    private fun add(name: String, found: ClassFacts) = facts.classes.merge(name, found, ::merged)

    override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
        super.visitAnnotationEntry(annotationEntry)
        if (annotationEntry.shortName?.asString() == "JvmName") readJvmName(annotationEntry)
        if (CallerFacts.isPlainAnnotation(annotationEntry.typeReference?.let { classOf(it) })) return
        val parents = generateSequence(annotationEntry.parent) { it.parent }
        parents.filterIsInstance<KtClassOrObject>().firstOrNull()?.let { facts.annotated.add(KirLowering.classNameOf(it)) }
        val declaration = parents.filterIsInstance<KtCallableDeclaration>().firstOrNull { it !is KtParameter } ?: return
        declaration.name?.let { facts.annotated.add(KirLowering.qualify(declaration, KirLowering.containerChain(declaration), it)) }
    }

    private fun readJvmName(entry: KtAnnotationEntry) {
        val declaration = generateSequence(entry.parent) { it.parent }.firstOrNull { it is KtCallableDeclaration || it is KtPropertyAccessor || it is KtFile } ?: return
        val property = declaration as? KtProperty ?: (declaration as? KtPropertyAccessor)?.property
        val prefix = when {
            declaration is KtPropertyAccessor -> if (declaration.isGetter) "get" else "set"
            entry.useSiteTarget?.getAnnotationUseSiteTarget() == AnnotationUseSiteTarget.PROPERTY_SETTER -> "set"
            else -> "get"
        }
        val name = when {
            property != null -> KirLowering.qualify(property, KirLowering.containerChain(property), Accessors.nameOf(prefix, property.name ?: return))
            declaration is KtNamedFunction -> KirLowering.nameOfFunction(declaration)
            else -> return
        }
        addJvmName(name, entry)
    }

    override fun visitStringTemplateExpression(expression: KtStringTemplateExpression) {
        super.visitStringTemplateExpression(expression)
        for (entry in expression.entries) if (entry.expression == null) facts.words.addAll(CallerFacts.wordsOf(entry.text))
    }

    override fun visitClassLiteralExpression(expression: KtClassLiteralExpression) {
        super.visitClassLiteralExpression(expression)
        val name = generateSequence(expression.receiverExpression) { (it as? KtQualifiedExpression)?.selectorExpression }.last()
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
        val called = symbols.firstOrNull() as? KaCallableSymbol
        val call = expression.parent as? KtCallExpression
        val place = (call ?: expression).let { place -> (place.parent as? KtQualifiedExpression)?.takeIf { it.selectorExpression == place } }
        val isReference = (expression.parent as? KtCallableReferenceExpression)?.callableReference == expression
        val arguments = if (isReference) emptyList() else call?.valueArguments.orEmpty().mapNotNull { it.getArgumentExpression() }
        // The compiler picks one of several functions for an argument whose type it does not know.
        if (arguments.any { argument -> ask { argument.expressionType }.let { it == null || it is KaErrorType } }) facts.unresolvedNames.add(expression.getReferencedName())
        if (!isLookup(called, listOfNotNull(place?.receiverExpression) + arguments)) return
        // An object that a library reads is given as `Any`, and its text is no name.
        val parameters = (called as? KaFunctionSymbol)?.valueParameters.orEmpty().map { parameter -> ask { parameter.returnType.isAnyType || (parameter.returnType as? KaFlexibleType)?.lowerBound?.isAnyType == true } }
        val words = arguments.filterIndexed { at, argument -> parameters.getOrNull(at) != true && ask { argument.expressionType?.let { type -> type.isStringType || (type as? KaFlexibleType)?.lowerBound?.isStringType == true || type is KaErrorType } } != false }.map { constantOf(it) }
        words.filterNotNull().forEach { facts.words.addAll(CallerFacts.wordsOf(it)) }
        if (called == null) for (argument in arguments) facts.reflectedClasses.addAll(ask { argument.expressionType?.let { classesIn(it) } }.orEmpty())
        val receiver = place?.receiverExpression
        val use = Lookups.Use(
            function = called?.let { nameOf(it) },
            name = expression.getReferencedName(),
            returns = called?.let { ask { classesIn(it.returnType) } }.orEmpty(),
            isNamed = words.isNotEmpty() && words.all { it != null },
            hasText = words.isNotEmpty(),
            values = (listOfNotNull(receiver) + arguments).flatMapTo(HashSet()) { value -> ask { value.expressionType?.let { classesIn(it) } }.orEmpty() },
            hasOpenClass = (listOfNotNull(receiver) + arguments).any { value -> ask { value.expressionType?.let { type -> classesIn(type) } }.orEmpty().any { it in Lookups.CLASSES } && !isClassLiteral(value) },
        )
        if (Lookups.isUnknown(use)) facts.looksUpUnknownNames = true
    }

    /** Leaves out the calls that cannot be a lookup without asking for the types of the values given to them. */
    private fun isLookup(called: KaCallableSymbol?, values: List<KtExpression>): Boolean {
        if (called == null) return values.isNotEmpty()
        if (called.origin == KaSymbolOrigin.SOURCE || called.origin == KaSymbolOrigin.JAVA_SOURCE) return false
        return Lookups.mayFind(nameOf(called) ?: return false, ask { classesIn(called.returnType) }.orEmpty())
    }

    private fun nameOf(called: KaCallableSymbol): String? = if (called is KaConstructorSymbol) {
        called.containingClassId?.let { "${it.asSingleFqName().asString()}.<init>" }
    } else {
        ask { (if (called is KaSyntheticJavaPropertySymbol) called.javaGetterSymbol else called).callableId?.asSingleFqName()?.asString() }
    }

    /** The classes a type has in it: `Method` in `Array<Method>`. */
    private fun classesIn(type: KaType): Set<String> = when (type) {
        is KaFlexibleType -> classesIn(type.lowerBound)
        is KaClassType -> type.typeArguments.mapNotNull { it.type }.flatMapTo(hashSetOf(type.classId.asSingleFqName().asString())) { classesIn(it) }
        else -> emptySet()
    }

    /** `Plug::class` and `Plug::class.java`, but not `value::class`. */
    private fun isClassLiteral(value: KtExpression): Boolean = when (value) {
        is KtClassLiteralExpression -> (generateSequence(value.receiverExpression) { (it as? KtQualifiedExpression)?.selectorExpression }.last() as? KtSimpleNameExpression)
            ?.let { name -> ask { name.mainReference.resolveToSymbol() is KaClassifierSymbol } } == true
        is KtQualifiedExpression -> value.selectorExpression?.text in setOf("java", "javaObjectType", "kotlin") && isClassLiteral(value.receiverExpression)
        else -> false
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
    }.let { it is KtElement || (it is PsiClass && it !is PsiCompiledElement) }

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

    /** The facts of a `module-info.java`, whose names the resolver cannot read. */
    fun ofModule(file: PsiJavaFile): CallerFacts = CallerFacts().apply {
        val imported = file.importList?.importStatements.orEmpty().mapNotNull { it.qualifiedName }.associateBy { it.substringAfterLast('.') }
        for (statement in file.moduleDeclaration?.provides?.toList().orEmpty()) for (provider in statement.implementationList?.referenceElements.orEmpty()) {
            val name = provider.text.filterNot { it.isWhitespace() }
            providers.add(imported[name] ?: name)
        }
    }

    private fun readOne(element: PsiElement, facts: CallerFacts) {
        when (element) {
            is PsiClass -> readClass(element, facts)
            is PsiMethod -> if (element.hasModifierProperty("native")) facts.looksUpUnknownNames = true
            is PsiLiteralExpression -> (element.value as? String)?.let { facts.words.addAll(CallerFacts.wordsOf(it)) }
            is PsiMethodCallExpression -> {
                val method = KotlinOrigins.called(element)
                val name = element.methodExpression.referenceName ?: return
                val arguments = element.argumentList.expressions.toList()
                if (method == null || arguments.any { (it.type as? PsiClassType)?.let { type -> type.resolve() == null } == true }) facts.unresolvedNames.add(name)
                readLookup(method, name, arguments, element.methodExpression.qualifierExpression, facts)
            }
            is PsiNewExpression -> element.resolveConstructor()?.let { readLookup(it, it.name, element.argumentList?.expressions?.toList().orEmpty(), null, facts) }
            is PsiMethodReferenceExpression -> {
                val target = element.resolve()
                if (target == null) element.referenceName?.let { facts.unresolvedNames.add(it) }
                if (target is PsiMethod && !target.isConstructor) readLookup(target, target.name, emptyList(), null, facts)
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

    private fun readLookup(method: PsiMethod?, name: String, arguments: List<PsiExpression>, receiver: PsiExpression?, facts: CallerFacts) {
        if (method != null && method !is PsiCompiledElement) return
        val function = method?.let { "${it.containingClass?.qualifiedName}.${it.name}" }
        val returns = classesIn(method?.returnType)
        if (function != null && !Lookups.mayFind(function, returns)) return
        // An object that a library reads is given as `Object`, and its text is no name.
        val parameters = method?.parameterList?.parameters.orEmpty().map { it.type.equalsToText("java.lang.Object") }
        val texts = arguments.filterIndexed { at, argument -> parameters.getOrNull(at) != true && argument.type.let { it == null || it.equalsToText("java.lang.String") } }
            .map { JavaPsiFacade.getInstance(it.project).constantEvaluationHelper.computeConstantExpression(it) as? String }
        texts.filterNotNull().forEach { facts.words.addAll(CallerFacts.wordsOf(it)) }
        if (function == null) for (argument in arguments) facts.reflectedClasses.addAll(classesIn(argument.type))
        val values = listOfNotNull(receiver) + arguments
        val use = Lookups.Use(
            function, name, returns,
            isNamed = texts.isNotEmpty() && null !in texts,
            hasText = texts.isNotEmpty(),
            values = values.flatMapTo(HashSet()) { classesIn(it.type) },
            hasOpenClass = values.any { value -> value !is PsiClassObjectAccessExpression && classesIn(value.type).any { it in Lookups.CLASSES } },
        )
        if (Lookups.isUnknown(use)) facts.looksUpUnknownNames = true
    }

    private fun classesIn(type: PsiType?): Set<String> = when (type) {
        is PsiArrayType -> classesIn(type.componentType) + "kotlin.Array"
        is PsiClassType -> type.parameters.flatMapTo(listOfNotNull(type.resolve()?.qualifiedName ?: type.rawType().canonicalText).toHashSet()) { classesIn(it) }
        is PsiWildcardType -> classesIn(type.bound)
        else -> emptySet()
    }

    private fun readClass(klass: PsiClass, facts: CallerFacts) {
        val supertypes = (if (klass is PsiAnonymousClass) arrayOf(klass.baseClassType) else klass.extendsListTypes + klass.implementsListTypes).map { it.resolve() }
        for (type in supertypes) if (type is PsiCompiledElement) type.qualifiedName?.let { facts.librarySupertypes.getOrPut(it) { LibraryTypes.above(type) } }
        val name = klass.qualifiedName
        if (name == null) {
            facts.anonymousClasses[JavaKirLowering.classFqn(klass) ?: return] = supertypes.mapNotNullTo(HashSet()) { parent -> parent?.let { JavaKirLowering.classFqn(it) } }
            return
        }
        val isAnnotated = { owner: com.intellij.psi.PsiModifierListOwner -> owner.annotations.any { !CallerFacts.isPlainAnnotation(it.resolvedName()) } }
        val members = (klass.methods.asList<com.intellij.psi.PsiMember>() + klass.fields).filter { it !is SyntheticElement }
            .filter { member -> isAnnotated(member) || (member is PsiMethod && member.parameterList.parameters.any { isAnnotated(it) }) }
        for (member in members) if (member is PsiMethod || member is PsiField) facts.annotated.add("$name.${member.name}")
        if (members.isNotEmpty() || isAnnotated(klass)) facts.annotated.add(name)
        val found = ClassFacts(
            isConstructed = !klass.isInterface && !klass.isEnum && !klass.isAnnotationType,
            isVisible = generateSequence(klass) { it.containingClass }.all { it.hasModifierProperty("public") || it.hasModifierProperty("protected") || it.containingClass?.isInterface == true },
            extendsLibrary = supertypes.any { it?.qualifiedName == null || it is PsiCompiledElement && !CallerFacts.isPlainType(it.qualifiedName!!) },
            supertypes = supertypes.mapNotNull { it?.qualifiedName }.toSet(),
        )
        facts.classes.merge(name, found, ::merged)
        if (klass.isEnum) facts.objects.add(name)
    }

    private fun PsiAnnotation.resolvedName(): String? = (nameReferenceElement?.resolve() as? PsiClass)?.qualifiedName
}

/** What is true of either of two declarations with one name. */
internal fun merged(a: ClassFacts, b: ClassFacts) = ClassFacts(
    a.isConstructed && b.isConstructed, a.isVisible || b.isVisible, a.extendsLibrary || b.extendsLibrary, a.supertypes + b.supertypes,
)
