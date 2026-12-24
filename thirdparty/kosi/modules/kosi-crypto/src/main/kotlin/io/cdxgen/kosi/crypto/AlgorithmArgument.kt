package io.cdxgen.kosi.crypto

/**
 * How the argument that chooses an algorithm was written: `literal`,
 * `constant`, `configuration`, `parameter` or `conditional`. [key] is the name
 * of the variable or property read, and only `configuration` carries one.
 */
data class AlgorithmArgument(val kind: String, val key: String? = null)

/**
 * One call in source, by the file, line and called name the KIR also has. A
 * site is in the table only when every such call on that line agrees.
 */
data class AlgorithmCallSite(val file: String, val line: Int, val name: String)
