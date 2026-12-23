package io.cdxgen.kosi.front

import io.cdxgen.kosi.schema.AnalyzeOptions
import io.cdxgen.kosi.schema.Backend
import io.cdxgen.kosi.schema.CryptoEvidence
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Key generation and key agreement from source to report: which size, curve
 * or parameter set each generator gets, and which calls earn a weak-key
 * finding.
 */
class KeyGenerationEvidenceTest {

    private fun crypto(vararg files: Pair<String, String>): CryptoEvidence {
        val root: Path = Files.createTempDirectory("kosi-keygen-test")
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

    private fun operations(evidence: CryptoEvidence): List<String> =
        evidence.operations.map { "${it.kind} ${it.asset}" }.sorted()

    private fun sizes(evidence: CryptoEvidence): List<String> =
        evidence.assets.map { "${it.name} ${it.keySizeBits ?: "-"} ${it.curve ?: "-"}" }.sorted()

    private fun weak(evidence: CryptoEvidence): List<String> =
        evidence.findings.map { "${it.code} ${it.asset}" }.sorted()

    private fun kotlin(body: String) = "src/main/kotlin/demo/Demo.kt" to
        """
        package demo

        import java.security.KeyPairGenerator
        import java.security.SecureRandom
        import java.security.spec.ECGenParameterSpec
        import java.security.spec.NamedParameterSpec
        import java.security.spec.RSAKeyGenParameterSpec
        import javax.crypto.KEM
        import javax.crypto.KeyAgreement
        import javax.crypto.KeyGenerator
        """.trimIndent() + "\n" + body.trimIndent()

    @Test
    fun theReportedProgramIsReportedCallByCall() {
        val evidence = crypto(
            kotlin(
                """
                fun rsa() { val g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024) }
                fun xdh() = KeyAgreement.getInstance("X25519")
                fun ecdh() = KeyAgreement.getInstance("ECDH")
                fun mlkemGen() = KeyPairGenerator.getInstance("ML-KEM-768")
                fun mlkem() = KEM.getInstance("ML-KEM")
                """,
            ),
        )
        assertEquals(
            listOf(
                "KEM ML-KEM",
                "KeyAgreement ECDH",
                "KeyAgreement X25519",
                "KeyPairGenerator ML-KEM-768",
                "KeyPairGenerator RSA",
            ),
            operations(evidence),
        )
        assertEquals(listOf("ECDH - -", "ML-KEM - -", "ML-KEM-768 - -", "RSA 1024 -", "X25519 - -"), sizes(evidence))
        assertEquals(listOf("weak-key RSA"), weak(evidence))
    }

    @Test
    fun aSpecGoesToTheGeneratorItInitialisesAndToNoOther() {
        val evidence = crypto(
            kotlin(
                """
                fun two() {
                    val rsa = KeyPairGenerator.getInstance("RSA")
                    val ec = KeyPairGenerator.getInstance("EC")
                    val spec = ECGenParameterSpec("secp256r1")
                    rsa.initialize(RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4))
                    ec.initialize(spec, SecureRandom())
                }
                """,
            ),
        )
        // One EC asset: the curve spec does not add a second one.
        assertEquals(listOf("EC 256 secp256r1", "RSA 1024 -"), sizes(evidence))
        assertEquals(listOf("weak-key RSA"), weak(evidence))
    }

    @Test
    fun aSizeThatIsNotConstantIsNotGuessed() {
        val evidence = crypto(
            kotlin(
                """
                fun parameter(bits: Int) { KeyPairGenerator.getInstance("RSA").initialize(bits) }
                fun choice(flag: Boolean) { KeyPairGenerator.getInstance("DSA").initialize(if (flag) 1024 else 4096) }
                fun randomOnly() { KeyGenerator.getInstance("AES").init(SecureRandom()) }
                fun either(flag: Boolean) {
                    val g = if (flag) KeyPairGenerator.getInstance("RSA") else KeyPairGenerator.getInstance("EC")
                    g.initialize(256)
                }
                """,
            ),
        )
        assertEquals(listOf("AES - -", "DSA - -", "EC - -", "RSA - -", "RSA - -"), sizes(evidence))
        assertEquals(emptyList(), weak(evidence))
    }

    @Test
    fun twoSizesOnTwoBranchesAreBothReported() {
        val evidence = crypto(
            kotlin(
                """
                fun branches(flag: Boolean) {
                    val g = KeyPairGenerator.getInstance("RSA")
                    if (flag) g.initialize(1024) else g.initialize(4096)
                }
                """,
            ),
        )
        assertEquals(listOf("RSA 1024 -", "RSA 4096 -"), sizes(evidence))
        assertEquals(listOf("weak-key RSA"), weak(evidence))
    }

    @Test
    fun anOperationStatesWhatItsGeneratorWasGiven() {
        val evidence = crypto(
            kotlin(
                """
                fun small() { KeyPairGenerator.getInstance("RSA").initialize(1024) }
                fun large() { KeyPairGenerator.getInstance("RSA").initialize(4096) }
                fun curve() { KeyPairGenerator.getInstance("EC").initialize(ECGenParameterSpec("secp384r1")) }
                fun cipher() { javax.crypto.Cipher.getInstance("AES/GCM/NoPadding") }
                """,
            ),
        )
        assertEquals(
            listOf(
                "cipher AES/GCM/NoPadding null null",
                "curve EC 384 secp384r1",
                "large RSA 4096 null",
                "small RSA 1024 null",
            ),
            evidence.operations
                .map { "${it.function.substringAfterLast('.')} ${it.asset} ${it.keySizeBits} ${it.curve}" }
                .sorted(),
        )
    }

    @Test
    fun aGeneratorHeldInAFieldIsConfiguredFromAnotherFunction() {
        val evidence = crypto(
            kotlin(
                """
                const val BITS = 1024
                class Holder {
                    private val generator = KeyPairGenerator.getInstance("RSA")
                    fun configure() { generator.initialize(BITS) }
                }
                private val top = KeyPairGenerator.getInstance("DH").apply { initialize(3072) }
                """,
            ),
        )
        assertEquals(listOf("DH 3072 -", "RSA 1024 -"), sizes(evidence))
        assertEquals(listOf("weak-key RSA"), weak(evidence))
    }

    @Test
    fun javaSourcesAreReadTheSameWay() {
        val evidence = crypto(
            "src/main/java/demo/Demo.java" to
                """
                package demo;

                import java.security.KeyPairGenerator;
                import java.security.Security;
                import java.security.spec.NamedParameterSpec;
                import javax.crypto.KDF;
                import javax.crypto.KEM;
                import javax.crypto.KeyAgreement;

                public class Demo {
                    static final String RSA = "RSA";
                    static final int BITS = 1024;
                    private KeyPairGenerator field;

                    void run() throws Exception {
                        field = KeyPairGenerator.getInstance(RSA, "SunRsaSign");
                        field.initialize(BITS);
                        KeyPairGenerator x = KeyPairGenerator.getInstance("XDH");
                        x.initialize(NamedParameterSpec.X25519);
                        KeyAgreement.getInstance("DiffieHellman", Security.getProvider("SunJCE"));
                        KEM.getInstance("ML-KEM");
                        KDF.getInstance("HKDF-SHA256");
                    }
                }
                """,
        )
        assertEquals(
            listOf("DH - -", "HKDF-SHA256 - -", "ML-KEM - -", "RSA 1024 -", "X25519 - -"),
            sizes(evidence),
        )
        assertEquals(listOf("weak-key RSA"), weak(evidence))
    }

    @Test
    fun aWorkspaceGetInstanceAWrapperAndACommentAreNotEvidenceOfAnAlgorithm() {
        val evidence = crypto(
            kotlin(
                """
                object Registry {
                    fun getInstance(name: String): String = name
                }
                fun wrapper(algorithm: String) = KeyPairGenerator.getInstance(algorithm)
                fun caller() {
                    // KeyPairGenerator.getInstance("RSA")
                    Registry.getInstance("RSA")
                    wrapper("RSA").initialize(1024)
                }
                """,
            ),
        )
        // The wrapper's call is real, its algorithm is not provable.
        assertEquals(listOf("KeyPairGenerator"), evidence.assets.map { it.name })
        assertEquals(listOf("unresolved"), evidence.assets.map { it.resolution })
        assertEquals(emptyList(), weak(evidence))
    }

    @Test
    fun weakCiphersAreFoundThroughEverySpelling() {
        val evidence = crypto(
            kotlin(
                """
                fun ciphers() {
                    javax.crypto.Cipher.getInstance("des/cbc/pkcs5padding")
                    javax.crypto.Cipher.getInstance("RC4")
                    KeyGenerator.getInstance("arcfour")
                    KeyGenerator.getInstance("Blowfish")
                    javax.crypto.SecretKeyFactory.getInstance("DES")
                }
                """,
            ),
        )
        assertEquals(
            listOf(
                "weak-cipher Blowfish",
                "weak-cipher DES",
                "weak-cipher DES/CBC/PKCS5Padding",
                "weak-cipher RC4",
                "weak-cipher RC4",
            ),
            weak(evidence),
        )
    }
}
