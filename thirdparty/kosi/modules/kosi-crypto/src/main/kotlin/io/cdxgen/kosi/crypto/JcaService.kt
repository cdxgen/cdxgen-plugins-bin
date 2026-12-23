package io.cdxgen.kosi.crypto

/**
 * The JCA/JCE `getInstance` entry points the collector reads. These are the
 * Java platform's fixed API surface (collector logic, not project model
 * data); the mapping table decides what each algorithm means. The algorithm
 * name is the first argument of every overload, with or without a provider.
 *
 * The collector's `when` over this enum has no `else` branch, so a service
 * added here does not compile until it says what it reports.
 */
internal enum class JcaService(val op: String, val className: String) {
    CIPHER("Cipher", "javax.crypto.Cipher"),
    MESSAGE_DIGEST("MessageDigest", "java.security.MessageDigest"),
    MAC("Mac", "javax.crypto.Mac"),
    SIGNATURE("Signature", "java.security.Signature"),
    SECRET_KEY_FACTORY("SecretKeyFactory", "javax.crypto.SecretKeyFactory"),
    KEY_FACTORY("KeyFactory", "java.security.KeyFactory"),
    SSL_CONTEXT("SSLContext", "javax.net.ssl.SSLContext"),
    KEY_STORE("KeyStore", "java.security.KeyStore"),
    KEY_GENERATOR("KeyGenerator", "javax.crypto.KeyGenerator"),
    KEY_PAIR_GENERATOR("KeyPairGenerator", "java.security.KeyPairGenerator"),
    ALGORITHM_PARAMETER_GENERATOR("AlgorithmParameterGenerator", "java.security.AlgorithmParameterGenerator"),
    KEY_AGREEMENT("KeyAgreement", "javax.crypto.KeyAgreement"),
    KEM("KEM", "javax.crypto.KEM"),
    KDF("KDF", "javax.crypto.KDF"),
    ;

    val getInstance: String get() = "$className.getInstance"

    /** The method that sets the key size or parameters, for the services that generate. */
    val configure: String?
        get() = when (this) {
            KEY_PAIR_GENERATOR -> "$className.initialize"
            KEY_GENERATOR, ALGORITHM_PARAMETER_GENERATOR -> "$className.init"
            else -> null
        }

    companion object {
        private val BY_GET_INSTANCE = entries.associateBy { it.getInstance }
        private val BY_CONFIGURE = entries.mapNotNull { s -> s.configure?.let { it to s } }.toMap()

        fun ofGetInstance(fqn: String): JcaService? = BY_GET_INSTANCE[fqn]

        fun ofConfigure(fqn: String): JcaService? = BY_CONFIGURE[fqn]
    }
}
