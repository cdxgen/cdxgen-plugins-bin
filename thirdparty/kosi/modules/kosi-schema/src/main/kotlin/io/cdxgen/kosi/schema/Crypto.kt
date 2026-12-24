package io.cdxgen.kosi.schema

/**
 * Crypto/CBOM evidence (CycloneDX-1.7-shaped fields, 02-ARCHITECTURE.md §8).
 * Material records carry the name only, never the value.
 */
data class CryptoAsset(
    val name: String,
    val algorithmFamily: String?,
    val primitive: String?,
    val mode: String?,
    val padding: String?,
    val keySizeBits: Int?,
    val curve: String?,
    val position: Position?,
    /**
     * How the transform/name was resolved — `literal`, `folded`,
     * `config`, `env`, or `unresolved` when only part of the string could
     * be proven. An unresolved asset carries no invented mode or padding.
     */
    val resolution: String? = null,
    /** The crypto operation kind that produced this asset (`Cipher`, `MessageDigest`, ...). */
    val operation: String? = null,
    /**
     * The syntactic FORM the transform was read in — `literal`, `const`,
     * `template`, `config`, `env` or `unresolved`. The gate counts
     * mode/padding extraction per form, each with its own denominator;
     * `resolution` folds const and template into `folded`, this does not.
     */
    val form: String? = null,
    /**
     * How the argument that chooses the algorithm was written at this use:
     * `literal`, `constant`, `configuration`, `parameter` or `conditional`.
     * Null, and left out of the report, when that cannot be shown.
     */
    val algorithmArgumentKind: String? = null,
    /** The environment variable or property read, for `configuration` only. */
    val algorithmArgumentKey: String? = null,
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.str("algorithm", name)
        w.algorithmArgument(algorithmArgumentKind, algorithmArgumentKey)
        if (algorithmFamily != null) w.str("algorithmFamily", algorithmFamily) else w.nul("algorithmFamily")
        if (curve != null) w.str("curve", curve) else w.nul("curve")
        w.str("form", form)
        if (keySizeBits != null) w.num("keySizeBits", keySizeBits) else w.nul("keySizeBits")
        if (mode != null) w.str("mode", mode) else w.nul("mode")
        w.str("operation", operation)
        w.str("padding", padding)
        position?.writeJson(w, "position")
        if (primitive != null) w.str("primitive", primitive) else w.nul("primitive")
        w.str("resolution", resolution)
        w.endObject()
    }
}

data class CryptoOperation(
    val kind: String,
    val asset: String,
    val function: String,
    val modulePath: String,
    val filePath: String,
    val position: Position,
    /** The key size a generator was given here, or null when the code states none. */
    val keySizeBits: Int? = null,
    /** The curve a generator was given here. */
    val curve: String? = null,
    /** As [CryptoAsset.algorithmArgumentKind]. */
    val algorithmArgumentKind: String? = null,
    val algorithmArgumentKey: String? = null,
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.algorithmArgument(algorithmArgumentKind, algorithmArgumentKey)
        w.str("asset", asset)
        if (curve != null) w.str("curve", curve)
        w.str("filePath", filePath)
        w.str("function", function)
        if (keySizeBits != null) w.num("keySizeBits", keySizeBits)
        w.str("kind", kind)
        w.str("modulePath", modulePath)
        position.writeJson(w, "position")
        w.endObject()
    }
}

data class CryptoMaterial(
    val name: String,
    val kind: String,
    val filePath: String,
    val position: Position,
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.str("filePath", filePath)
        w.str("kind", kind)
        w.str("name", name)
        position.writeJson(w, "position")
        w.endObject()
    }
}

data class CryptoFinding(
    val code: String,
    val severity: String,
    val message: String,
    val asset: String?,
    val filePath: String,
    val position: Position,
    /** As [CryptoAsset.algorithmArgumentKind], for a finding about an algorithm. */
    val algorithmArgumentKind: String? = null,
    val algorithmArgumentKey: String? = null,
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.algorithmArgument(algorithmArgumentKind, algorithmArgumentKey)
        w.str("asset", asset)
        w.str("code", code)
        w.str("filePath", filePath)
        w.str("message", message)
        position.writeJson(w, "position")
        w.str("severity", severity)
        w.endObject()
    }
}

private fun JsonWriter.algorithmArgument(kind: String?, key: String?) {
    if (key != null) str("algorithmArgumentKey", key)
    if (kind != null) str("algorithmArgumentKind", kind)
}

data class CryptoEvidence(
    val libraries: List<String>,
    val assets: List<CryptoAsset>,
    val operations: List<CryptoOperation>,
    val materials: List<CryptoMaterial>,
    val protocols: List<String>,
    val findings: List<CryptoFinding>,
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.beginArray("assets")
        for (a in assets.sortedWith(compareBy({ it.name }, { it.position?.filename ?: "" }, { it.position?.line ?: 0 }))) a.writeJson(w)
        w.endArray()
        w.beginArray("findings")
        for (f in findings.sortedWith(compareBy({ it.code }, { it.filePath }, { it.position.line }))) f.writeJson(w)
        w.endArray()
        w.beginArray("libraries")
        for (l in libraries.sorted()) w.str(l)
        w.endArray()
        w.beginArray("materials")
        for (m in materials.sortedWith(compareBy({ it.name }, { it.filePath }, { it.position.line }))) m.writeJson(w)
        w.endArray()
        w.beginArray("operations")
        for (o in operations.sortedWith(compareBy({ it.function }, { it.filePath }, { it.position.line }))) o.writeJson(w)
        w.endArray()
        w.beginArray("protocols")
        for (p in protocols.sorted()) w.str(p)
        w.endArray()
        w.endObject()
    }
}
