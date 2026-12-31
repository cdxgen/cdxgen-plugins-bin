package io.cdxgen.kosi.project

import java.nio.file.Path
import java.util.zip.ZipFile

/**
 * Which jar of the resolved classpath holds a symbol, read from the class
 * files each jar really contains. Every lookup answers with the purl of the
 * one library that holds the symbol, without a version when several versions
 * of it do. It answers with an empty string when a jar holds the symbol but
 * which library that is, is not certain, and with null when no jar does.
 */
class LibraryIndex private constructor(
    /** Class name in source notation (`a.b.Outer.Inner`) -> purls of the jars holding it. */
    private val classes: Map<String, Set<String>>,
    /** Package -> purls of the jars with a class in it. */
    private val packages: Map<String, Set<String>>,
    /** The same for Kotlin jars, the only ones that declare functions and properties outside a class. */
    private val kotlinPackages: Map<String, Set<String>>,
) {

    /** The library that a wildcard import of a package or class names. */
    fun ofWildcard(name: String): String? = decide(classHolders(name) ?: packages[name])

    /**
     * The library that holds a class, a member of one, or a function or
     * property outside any class. The first two are found by their class. For
     * the third, [ownerClasses] are the JVM classes the compiler says hold it;
     * without them only a package that a single jar has decides.
     */
    fun ofSymbol(name: String, ownerClasses: Set<String> = emptySet()): String? {
        val holders = classHolders(name).orEmpty() + ownerClasses.flatMap { classes[it].orEmpty() }
        return decide(holders.ifEmpty { kotlinPackages[name.substringBeforeLast('.', "")] })
    }

    private fun classHolders(name: String): Set<String>? {
        var prefix = name
        while (prefix.isNotEmpty()) {
            classes[prefix]?.let { return it }
            prefix = prefix.substringBeforeLast('.', "")
        }
        return null
    }

    private fun decide(purls: Set<String>?): String? = when (purls?.size) {
        null -> null
        1 -> purls.single()
        else -> purls.mapTo(HashSet()) { it.substringBefore('@') }.singleOrNull().orEmpty()
    }

    companion object {
        /**
         * Reads the entries of every jar. The JVM loads the packages that
         * [isPlatformPackage] accepts from the JDK even when a jar carries a
         * copy, so no jar is ever the answer for them.
         */
        fun of(jars: List<ClasspathResolver.ResolvedJar>, isPlatformPackage: (String) -> Boolean = { false }): LibraryIndex {
            val classes = HashMap<String, MutableSet<String>>()
            val packages = HashMap<String, MutableSet<String>>()
            val kotlinPackages = HashMap<String, MutableSet<String>>()
            for (jar in jars) {
                val names = entryNames(jar.jar)
                val isKotlin = names.any { it.startsWith("META-INF/") && it.endsWith(".kotlin_module") }
                for (name in names) {
                    // META-INF holds other releases of the same classes, and
                    // a class outside every package cannot be imported.
                    if (!name.endsWith(".class") || name.startsWith("META-INF/") || '/' !in name) continue
                    val pkg = name.substringBeforeLast('/').replace('/', '.')
                    if (isPlatformPackage(pkg)) continue
                    val className = name.removeSuffix(".class").replace('/', '.').replace('$', '.')
                    classes.getOrPut(className) { HashSet(2) }.add(jar.purl)
                    packages.getOrPut(pkg) { HashSet(2) }.add(jar.purl)
                    if (isKotlin) kotlinPackages.getOrPut(pkg) { HashSet(2) }.add(jar.purl)
                }
            }
            return LibraryIndex(classes, packages, kotlinPackages)
        }

        private fun entryNames(jar: Path): List<String> =
            try {
                ZipFile(jar.toFile()).use { zip -> zip.entries().asSequence().map { it.name }.toList() }
            } catch (_: Exception) {
                emptyList()
            }
    }
}
