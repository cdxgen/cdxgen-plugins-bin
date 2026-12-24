package io.cdxgen.kosi.front

import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.CryptoEvidence
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * `algorithmArgumentKind` and `algorithmArgumentKey` from source to report.
 * Each function makes one call, and the expectation names what the report
 * says about it: a kind, a kind and key, or `-` for neither.
 */
class AlgorithmArgumentTest {

    private fun crypto(vararg files: Pair<String, String>): CryptoEvidence {
        val root: Path = Files.createTempDirectory("kosi-argument-test")
        try {
            for ((path, text) in files) {
                val file = root.resolve(path)
                Files.createDirectories(file.parent)
                Files.writeString(file, text.trimIndent())
            }
            return Analyzer.analyze(root, AnalyzeOptions(backend = Backend.RESOLVED), commit = "test").crypto
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    private fun said(kind: String?, key: String?): String = listOfNotNull(kind, key).joinToString(" ").ifEmpty { "-" }

    private fun byFunction(evidence: CryptoEvidence): Map<String, String> =
        evidence.operations.associate {
            it.function.removePrefix("demo.") to said(it.algorithmArgumentKind, it.algorithmArgumentKey)
        }

    private fun check(expected: Map<String, String>, vararg files: Pair<String, String>) {
        val found = byFunction(crypto(*files))
        assertEquals(expected.toSortedMap().toList(), found.toSortedMap().toList())
    }

    private fun kotlin(body: String, name: String = "Demo") = "src/main/kotlin/demo/$name.kt" to
        "package demo\n\nimport java.security.MessageDigest\n" + body.trimIndent()

    private fun digest(argument: String) = "MessageDigest.getInstance($argument)"

    @Test
    fun literalsAndNamedConstants() {
        val d = "\$"
        check(
            mapOf(
                "literal" to "literal",
                "parenthesised" to "literal",
                "constVal" to "constant",
                "topLevelVal" to "constant",
                "Holder.companion" to "constant",
                "objectVal" to "constant",
                "local" to "constant",
                "localChain" to "constant",
                "template" to "constant",
                "javaStatic" to "constant",
                "otherFile" to "constant",
            ),
            kotlin(
                """
                const val SHA = "SHA-256"
                val TOP = "SHA-384"
                const val PREFIX = "SHA"
                object Names { val WEAK = "MD5" }
                class Holder {
                    fun companion() = ${digest("ALG")}
                    companion object { private val ALG = "SHA-1" }
                }
                fun literal() = ${digest("\"MD5\"")}
                fun parenthesised() = ${digest("(\"MD5\")")}
                fun constVal() = ${digest("SHA")}
                fun topLevelVal() = ${digest("TOP")}
                fun objectVal() = ${digest("Names.WEAK")}
                fun local() { val alg = "SHA-512"; ${digest("alg")} }
                fun localChain() { val a = "SHA-512"; val b = a; ${digest("b")} }
                fun template() = ${digest("\"$d{PREFIX}-$d{\"256\"}\"")}
                fun javaStatic() = ${digest("Legacy.ALG")}
                fun otherFile() = ${digest("ELSEWHERE")}
                """,
            ),
            kotlin("val ELSEWHERE = \"SHA-224\"", "Other"),
            "src/main/java/demo/Legacy.java" to
                "package demo;\npublic class Legacy { public static final String ALG = \"SHA-1\"; }",
        )
    }

    @Test
    fun configurationReadsCarryTheNameReadAndNoValue() {
        val evidence = crypto(
            kotlin(
                """
                const val KEY = "digest.name"
                fun env() = ${digest("System.getenv(\"ALG\")")}
                fun elvis() = ${digest("System.getenv(\"ALG\") ?: \"SHA-256\"")}
                fun notNull() = ${digest("System.getenv(\"ALG\")!!")}
                fun chain() = ${digest("System.getenv(\"A\") ?: System.getenv(\"B\") ?: \"SHA-1\"")}
                fun property() = ${digest("System.getProperty(\"alg\", \"SHA-256\")")}
                fun constantKey() = ${digest("System.getProperty(KEY)")}
                fun unknownKey(key: String) = ${digest("System.getProperty(key)")}
                fun environmentMap() = ${digest("System.getenv()[\"ALG_MAP\"]")}
                fun properties(p: java.util.Properties) = ${digest("p.getProperty(\"store.alg\")")}
                fun local() { val alg = System.getenv("LOCAL") ?: error("unset"); ${digest("alg")} }
                fun parameterFallback(name: String) = ${digest("System.getenv(\"ALG\") ?: name")}
                fun changed() = ${digest("System.getenv(\"ALG\").uppercase()")}
                fun composed() = ${digest("\"SHA-\" + System.getenv(\"BITS\")")}
                """,
            ),
        )
        assertEquals(
            sortedMapOf(
                "chain" to "configuration A",
                "changed" to "-",
                "composed" to "-",
                "constantKey" to "configuration digest.name",
                "elvis" to "configuration ALG",
                "env" to "configuration ALG",
                "environmentMap" to "configuration ALG_MAP",
                "local" to "configuration LOCAL",
                "notNull" to "configuration ALG",
                "parameterFallback" to "-",
                "properties" to "configuration store.alg",
                "property" to "configuration alg",
                "unknownKey" to "configuration",
            ).toList(),
            byFunction(evidence).toSortedMap().toList(),
        )
    }

    @Test
    fun parametersIncludingConstructorProperties() {
        check(
            mapOf(
                "direct" to "parameter",
                "defaulted" to "parameter",
                "localCopy" to "parameter",
                "inLambda" to "parameter",
                "Service.property" to "parameter",
                "Service.explicitThis" to "parameter",
                "Service.copied" to "parameter",
                "Service.mutable" to "-",
                "Service.other" to "-",
                "Service.otherReceiver" to "-",
                "Base.open" to "-",
                "lambdaParameter\$lambda0" to "-",
                "lambdaIt" to "-",
                "shadowed" to "constant",
                "receiver" to "-",
            ),
            kotlin(
                """
                class Service(private val alg: String, var changing: String, plain: String) {
                    private val kept = plain
                    fun property() = ${digest("alg")}
                    fun explicitThis() = ${digest("this.alg")}
                    fun copied() = ${digest("kept")}
                    fun mutable() = ${digest("changing")}
                    fun other(peer: Service) = ${digest("peer.alg")}
                    fun otherReceiver(peer: Service) = with(peer) { ${digest("alg")} }
                }
                open class Base(open val name: String) { fun open() = ${digest("name")} }
                fun direct(alg: String) = ${digest("alg")}
                fun defaulted(alg: String = "MD5") = ${digest("alg")}
                fun localCopy(alg: String) { val a = alg; ${digest("a")} }
                fun inLambda(alg: String) = run { ${digest("alg")} }
                fun lambdaParameter() = listOf("MD5").map { name -> ${digest("name")} }
                fun lambdaIt(alg: String) = "MD5".let { ${digest("it")} }
                fun shadowed(alg: String) { run { val alg = "SHA-1"; ${digest("alg")} } }
                fun String.receiver() = ${digest("this")}
                """,
            ),
        )
    }

    @Test
    fun oneOfSeveralKnownConstantsIsConditional() {
        check(
            mapOf(
                "branch" to "conditional",
                "sameBranch" to "constant",
                "choose" to "conditional",
                "throwing" to "conditional",
                "parameterArm" to "-",
                "listed" to "conditional",
                "mapped" to "conditional",
                "mappedOr" to "conditional",
                "fixedIndex" to "-",
                "mutableMap" to "-",
                "enumParameter" to "conditional",
                "enumName" to "conditional",
                "enumEntry" to "constant",
                "Kind.inside" to "conditional",
            ),
            kotlin(
                """
                val ALGS = mapOf("a" to "SHA-1", "b" to "SHA-256")
                val MORE = mutableMapOf("a" to "SHA-1")
                enum class Kind(val jca: String) {
                    OLD("SHA-1"), NEW(jca = "SHA-256");
                    fun inside() = ${digest("jca")}
                }
                fun branch(x: Boolean) = ${digest("if (x) \"SHA-1\" else \"SHA-256\"")}
                fun sameBranch(x: Boolean) = ${digest("if (x) \"SHA-1\" else \"SHA-1\"")}
                fun choose(x: Int) = ${digest("when (x) { 1 -> \"SHA-1\"; else -> \"SHA-256\" }")}
                fun throwing(x: Int) = ${digest("when (x) { 1 -> \"SHA-1\"; 2 -> \"MD5\"; else -> error(\"no\") }")}
                fun parameterArm(x: Int, a: String) = ${digest("when (x) { 1 -> \"SHA-1\"; else -> a }")}
                fun listed(i: Int) { val names = listOf("SHA-1", "SHA-256"); ${digest("names[i]")} }
                fun mapped(k: String) = ${digest("ALGS[k]!!")}
                fun mappedOr(k: String) = ${digest("ALGS.getOrDefault(k, \"MD5\")")}
                fun fixedIndex() = ${digest("ALGS[\"a\"]!!")}
                fun mutableMap(k: String) = ${digest("MORE[k]!!")}
                fun enumParameter(k: Kind) = ${digest("k.jca")}
                fun enumName(k: Kind) = ${digest("k.name")}
                fun enumEntry() = ${digest("Kind.OLD.jca")}
                """,
            ),
        )
    }

    @Test
    fun variablesGettersAndDelegatesAreReadOnlyWhenEveryValueIsKnown() {
        check(
            mapOf(
                "single" to "constant",
                "branches" to "conditional",
                "deferred" to "conditional",
                "replaced" to "-",
                "later" to "-",
                "unknownWrite" to "-",
                "appended" to "-",
                "Props.getter" to "-",
                "Props.delegated" to "-",
                "Props.late" to "-",
                "Props.field" to "-",
                "call" to "-",
            ),
            kotlin(
                """
                class Props {
                    val computed: String get() = "MD5"
                    val lazily by lazy { "MD5" }
                    lateinit var later: String
                    var stored = "MD5"
                    fun getter() = ${digest("computed")}
                    fun delegated() = ${digest("lazily")}
                    fun late() = ${digest("later")}
                    fun field() = ${digest("stored")}
                }
                fun name() = "MD5"
                fun call() = ${digest("name()")}
                fun single() { var a = "SHA-1"; ${digest("a")} }
                fun branches(x: Boolean) { var a = "SHA-1"; if (x) a = "SHA-256"; ${digest("a")} }
                fun deferred(x: Boolean) { var a: String; if (x) a = "SHA-1" else a = "SHA-256"; ${digest("a")} }
                fun replaced() { var a = "SHA-1"; a = "SHA-256"; ${digest("a")} }
                fun later(x: Boolean) { var a = "SHA-1"; ${digest("a")}; if (x) a = "SHA-256" }
                fun unknownWrite(x: Boolean, p: String) { var a = "SHA-1"; if (x) a = p; ${digest("a")} }
                fun appended(x: Boolean) { var a = "SHA-"; if (x) a += "1"; ${digest("a")} }
                """,
            ),
        )
    }

    @Test
    fun springValuesNeedTheContainerToBeTheOnlyWriter() {
        check(
            mapOf(
                "Bean.field" to "configuration crypto.field",
                "Bean.constructed" to "configuration crypto.ctor",
                "Bean.fromEnvironment" to "configuration crypto.env",
                "Written.field" to "-",
                "Plain.constructed" to "parameter",
            ),
            kotlin(
                """
                import org.springframework.beans.factory.annotation.Value
                import org.springframework.core.env.Environment
                import org.springframework.stereotype.Service

                @Service
                class Bean(@Value("\${'$'}{crypto.ctor:SHA-1}") private val ctor: String, private val env: Environment) {
                    @Value("\${'$'}{crypto.field}")
                    private lateinit var alg: String
                    fun field() = ${digest("alg")}
                    fun constructed() = ${digest("ctor")}
                    fun fromEnvironment() = ${digest("env.getProperty(\"crypto.env\")")}
                }
                class Written {
                    @Value("\${'$'}{crypto.field}")
                    private lateinit var alg: String
                    fun reset() { alg = "MD5" }
                    fun field() = ${digest("alg")}
                }
                class Plain(@Value("\${'$'}{crypto.ctor}") private val ctor: String) {
                    fun constructed() = ${digest("ctor")}
                }
                """,
            ),
            "src/main/kotlin/stubs/Value.kt" to
                "package org.springframework.beans.factory.annotation\nannotation class Value(val value: String)",
            "src/main/kotlin/stubs/Service.kt" to
                "package org.springframework.stereotype\nannotation class Service",
            "src/main/kotlin/stubs/Environment.kt" to
                "package org.springframework.core.env\ninterface Environment { fun getProperty(key: String): String? }",
        )
    }

    @Test
    fun everyRecordOfOneUseSaysTheSame() {
        val evidence = crypto(
            kotlin(
                """
                import java.security.KeyPairGenerator
                import java.security.spec.ECGenParameterSpec
                import java.security.spec.NamedParameterSpec
                import javax.crypto.Cipher

                const val CURVE = "secp256r1"
                const val KEX = "XDH"
                fun weak() = Cipher.getInstance("DES/ECB/PKCS5Padding")
                fun rsa(bits: Int) { val g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024) }
                fun attached(name: String) {
                    val g = KeyPairGenerator.getInstance(name)
                    g.initialize(2048)
                }
                fun xdh() {
                    val g = KeyPairGenerator.getInstance(KEX)
                    g.initialize(NamedParameterSpec("X25519"))
                }
                fun curve() = ECGenParameterSpec(CURVE)
                fun broken() = Cipher
                    .getInstance(System.getenv("CIPHER"))
                fun twice(a: String) { MessageDigest.getInstance(a); MessageDigest.getInstance("MD5") }
                """,
            ),
        )
        val assets = evidence.assets.map { "${it.name} ${said(it.algorithmArgumentKind, it.algorithmArgumentKey)}" }.sorted()
        assertEquals(
            listOf(
                "Cipher configuration CIPHER",
                "DES/ECB/PKCS5Padding literal",
                "EC constant",
                // Two calls on one line that disagree say nothing.
                "MD5 -",
                "MessageDigest -",
                // `getInstance(name)` with a size: the name is the caller's.
                "KeyPairGenerator parameter",
                "RSA literal",
                "X25519 literal",
            ).sorted(),
            assets,
        )
        assertEquals(
            listOf("ecb-mode literal", "weak-cipher literal", "weak-digest -", "weak-key literal"),
            evidence.findings.map { "${it.code} ${said(it.algorithmArgumentKind, it.algorithmArgumentKey)}" }.distinct().sorted(),
        )
    }

    @Test
    fun aStaticParameterSetIsReadWhereItIsGivenToTheGenerator() {
        val evidence = crypto(
            kotlin(
                """
                import java.security.KeyPairGenerator
                import java.security.spec.NamedParameterSpec

                fun direct() {
                    val g = KeyPairGenerator.getInstance("XDH")
                    g.initialize(NamedParameterSpec.X25519)
                }
                fun held() {
                    val spec = NamedParameterSpec.ED448
                    val g = KeyPairGenerator.getInstance("EdDSA")
                    g.initialize(spec)
                }
                """,
            ),
        )
        assertEquals(
            listOf("Ed448 constant", "X25519 literal"),
            evidence.assets.map { "${it.name} ${said(it.algorithmArgumentKind, it.algorithmArgumentKey)}" }.sorted(),
        )
    }

    @Test
    fun aJavaStringLiteralIsReadAndNothingElse() {
        val evidence = crypto(
            "src/main/java/demo/Digests.java" to
                """
                package demo;
                import java.security.MessageDigest;
                public class Digests {
                    public void literal() throws Exception { MessageDigest.getInstance("MD5"); }
                    public void parameter(String a) throws Exception { MessageDigest.getInstance(a); }
                }
                """,
        )
        assertEquals(
            mapOf("Digests.literal" to "literal", "Digests.parameter" to "-"),
            byFunction(evidence),
        )
    }
}
