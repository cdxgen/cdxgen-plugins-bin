package io.cdxgen.kosi.kir

/** The names of property accessors: those the lowering gives them, and those the Kotlin compiler gives them on the JVM. */
object Accessors {

    /** The name the lowering gives the `get` or `set` accessor of [property]. */
    fun nameOf(prefix: String, property: String): String = prefix + property.replaceFirstChar { it.uppercaseChar() }

    /** The function called [name], and the accessors of the property called so, by full name. */
    fun functionsNamed(name: String): List<String> {
        val property = name.substringAfterLast('.')
        val owner = name.removeSuffix(property)
        return listOf(name, owner + nameOf("get", property), owner + nameOf("set", property))
    }

    /** True when [name] can be that of an accessor. */
    fun isAccessor(name: String): Boolean = propertiesOf(name).isNotEmpty()

    /** The properties whose accessor may be called [name], which has no package or class. Those of `isOpen` are `isOpen` and `setOpen`. */
    fun propertiesOf(name: String): Set<String> {
        val prefix = PREFIXES.firstOrNull { name.length > it.length && name.startsWith(it) && !name[it.length].isLowerCase() } ?: return emptySet()
        if (prefix == "is") return setOf(name)
        val rest = name.removePrefix(prefix)
        return setOfNotNull(rest.replaceFirstChar { it.lowercaseChar() }, rest, "is$rest".takeIf { prefix == "set" })
    }

    /** [name] with the properties it may be an accessor of, and the names their accessors have on the JVM. */
    fun allNames(name: String): Set<String> = propertiesOf(name).flatMapTo(sortedSetOf(name)) { property ->
        val opened = property.removePrefix("is").takeIf { property.startsWith("is") && it.isNotEmpty() && !it[0].isLowerCase() }
        listOf(property) + if (opened != null && name.startsWith("set")) listOf("set$opened") else emptyList()
    }

    private val PREFIXES = listOf("get", "set", "is")
}
