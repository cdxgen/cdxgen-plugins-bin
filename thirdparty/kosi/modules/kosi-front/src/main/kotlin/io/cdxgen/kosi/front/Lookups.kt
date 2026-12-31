package io.cdxgen.kosi.front

/**
 * Recognizes the library functions that lead to functions and classes of the
 * project at run time. What such a call finds is known when its text arguments
 * are constants, because then the source has the name.
 */
internal object Lookups {

    /** One use of a function that is not declared in the workspace. */
    class Use(
        /** Its full name, or null when it did not resolve. */
        val function: String?,
        val name: String,
        /** The classes in the type of the result. */
        val returns: Set<String>,
        /** Every text among the arguments is a constant, and there is one. */
        val isNamed: Boolean,
        val hasText: Boolean,
        /** The classes in the types of the receiver and of the arguments. */
        val values: Set<String>,
        /** The receiver or an argument is a class that is not written as a class literal. */
        val hasOpenClass: Boolean,
    )

    val CLASSES = setOf("java.lang.Class", "kotlin.reflect.KClass")

    private val CONSTRUCTORS = setOf("java.lang.reflect.Constructor")

    /** What a function can be called through. */
    private val FUNCTIONS = CONSTRUCTORS + setOf(
        "java.lang.reflect.Method", "java.lang.reflect.Executable", "java.lang.reflect.RecordComponent",
        "java.lang.invoke.MethodHandle", "java.lang.invoke.CallSite",
        "kotlin.reflect.KCallable", "kotlin.reflect.KFunction", "kotlin.reflect.KProperty", "kotlin.reflect.KProperty0", "kotlin.reflect.KProperty1",
        "kotlin.reflect.KProperty2", "kotlin.reflect.KMutableProperty", "kotlin.reflect.KMutableProperty0", "kotlin.reflect.KMutableProperty1", "kotlin.reflect.KMutableProperty2",
    )

    /** Functions that find a class by a name in one of their arguments. */
    private val BY_NAME = setOf("java.lang.Class.forName", "java.lang.ClassLoader.loadClass", "java.lang.invoke.MethodHandles.Lookup.findClass")

    /** Functions that create an instance of the class they are called on. */
    private val CREATE = setOf(
        "java.lang.Class.newInstance", "kotlin.reflect.full.createInstance", "kotlin.reflect.KClass.objectInstance", "kotlin.reflect.full.companionObjectInstance",
    )

    /** Functions that run code which is not in the source. */
    private val RUN_ANYTHING = setOf(
        "java.lang.System.load", "java.lang.System.loadLibrary", "java.lang.Runtime.load", "java.lang.Runtime.loadLibrary", "java.beans.XMLDecoder.readObject",
    )

    /** Classes above a class do not lead to code that the class itself does not lead to. */
    private val UPWARD = Regex("[sS]uper|[iI]nterfaces|ParameterTypes|ExceptionTypes")

    /** Libraries that read and call members by name. */
    private val BY_NAME_LIBRARIES = listOf("javassist.", "net.bytebuddy.", "org.joor.")

    /** Libraries that run a script, an expression or a template, or create the classes that a document names. */
    private val SCRIPT_LIBRARIES = listOf(
        "javax.script.", "groovy.lang.", "groovy.text.", "groovy.util.GroovyScriptEngine.", "ognl.", "org.mvel2.", "org.springframework.expression.",
        "javax.el.", "jakarta.el.", "org.apache.commons.jexl", "org.apache.commons.jxpath.", "bsh.", "org.mozilla.javascript.", "org.graalvm.polyglot.",
        "org.codehaus.janino.", "org.python.", "org.jruby.", "org.luaj.", "kotlin.script.", "org.apache.velocity.", "freemarker.", "org.thymeleaf.", "org.stringtemplate.",
        "com.github.jknack.handlebars.", "com.github.mustachejava.", "com.samskivert.mustache.", "io.pebbletemplates.", "com.hubspot.jinjava.", "org.beetl.",
        "com.thoughtworks.xstream.", "org.yaml.snakeyaml.", "com.esotericsoftware.kryo.",
    )
    /** `getLogger` and `logFor`, but not `openCatalog`. */
    private val LOGS = Regex("^log(?![a-z])|Log(?![a-z])|[lL]ogger")
    private val BY_NAME_PACKAGES = setOf("reflect", "reflection", "reflections", "beanutils")
    private val BEANS = listOf("java.beans.Introspector.", "java.beans.Beans.", "java.beans.Statement.", "java.beans.Expression.", "java.beans.EventHandler.", "java.beans.XMLDecoder.")

    /** False for a function that is no lookup, whatever its arguments are. */
    fun mayFind(function: String, returns: Set<String>): Boolean =
        returns.any { it in FUNCTIONS || it in CLASSES } || function in CREATE || function in RUN_ANYTHING || function in BY_NAME || runsScripts(function) || usesNames(function)

    fun isUnknown(use: Use): Boolean {
        // Without the library, a class that is given to it may be searched. A logger only reads its name.
        val function = use.function ?: return use.hasOpenClass && !LOGS.containsMatchIn(use.name)
        return when {
            function in RUN_ANYTHING -> true
            function in CREATE -> use.hasOpenClass || use.values.none { it in CLASSES }
            use.returns.any { it in FUNCTIONS } -> when {
                // A handle or property that is given another form was found before.
                use.values.any { it in FUNCTIONS } -> false
                // The class is named in the source, and any constructor of it may run.
                use.returns.any { it in CONSTRUCTORS } && !use.hasOpenClass && use.values.any { it in CLASSES } -> false
                else -> !use.isNamed
            }
            function in BY_NAME -> !use.isNamed
            // The words of a constant text are known, and an object made without one runs nothing yet.
            runsScripts(function) -> !use.isNamed && !function.endsWith(".<init>")
            usesNames(function) -> !use.isNamed && (use.hasText || use.hasOpenClass)
            // `nestedClasses` and the like.
            else -> isCollection(use.returns) && use.returns.any { it in CLASSES } && use.values.any { it in CLASSES } && !UPWARD.containsMatchIn(use.name)
        }
    }

    private fun runsScripts(function: String): Boolean = SCRIPT_LIBRARIES.any { function.startsWith(it) }

    private fun isCollection(classes: Set<String>): Boolean = classes.any { it.startsWith("kotlin.Array") || it.startsWith("kotlin.collections.") || it.startsWith("java.util.") }

    private fun usesNames(function: String): Boolean =
        BEANS.any { function.startsWith(it) } || BY_NAME_LIBRARIES.any { function.startsWith(it) } ||
            (!function.startsWith("java.lang.reflect.") && !function.startsWith("kotlin.reflect.") &&
                function.split('.').dropLast(1).any { it in BY_NAME_PACKAGES || it.contains("Reflect") || it == "BeanUtils" })
}
