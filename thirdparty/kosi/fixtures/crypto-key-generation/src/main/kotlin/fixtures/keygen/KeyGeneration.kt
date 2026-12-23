// Key generation and key agreement through the JCA's generator services.
// Sizes, curves and parameter sets belong to the generator they are given
// to; names are case insensitive and have aliases. NEGATIVES: a class of
// the workspace with its own `getInstance`, a wrapper that takes the name as
// a parameter, and names in comments and strings.
//
// kosi:want crypto name=RSA count=2 mode=resolved
// kosi:want crypto name=RSASSA-PSS mode=resolved
// kosi:want crypto name=DSA mode=resolved
// kosi:want crypto name=DH mode=resolved
// kosi:want crypto name=EC count=2 mode=resolved
// kosi:want crypto name=XDH mode=resolved
// kosi:want crypto name=X25519 count=2 mode=resolved
// kosi:want crypto name=X448 mode=resolved
// kosi:want crypto name=ECDH mode=resolved
// kosi:want crypto name=EdDSA mode=resolved
// kosi:want crypto name=Ed25519 mode=resolved
// kosi:want crypto name=Ed448 mode=resolved
// kosi:want crypto name=ML-KEM count=2 mode=resolved
// kosi:want crypto name=ML-KEM-768 mode=resolved
// kosi:want crypto name=ML-DSA-65 mode=resolved
// kosi:want crypto name=AES mode=resolved
// kosi:want crypto name=DES mode=resolved
// kosi:want crypto name=DESede mode=resolved
// kosi:want crypto name=RC2 mode=resolved
// kosi:want crypto name=RC4 mode=resolved
// kosi:want crypto name=Blowfish mode=resolved
// kosi:want crypto name=HmacSHA256 mode=resolved
// kosi:want crypto name=HKDF-SHA256 mode=resolved
// kosi:want crypto name=KeyPairGenerator mode=resolved
// kosi:want-not crypto name=ECDSA-never-named mode=resolved
// kosi:want-not crypto name=ML-KEM-512-in-a-comment mode=resolved
package fixtures.keygen

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.security.spec.NamedParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import javax.crypto.KDF
import javax.crypto.KEM
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator

fun rsaWeak() {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(1024)
}

fun rsaSpecAndCurve() {
    val rsa = KeyPairGenerator.getInstance("rsa")
    val ec = KeyPairGenerator.getInstance("EC")
    rsa.initialize(RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4))
    ec.initialize(ECGenParameterSpec("secp384r1"))
}

fun otherPairs() {
    KeyPairGenerator.getInstance("RSA-PSS").initialize(2048)
    KeyPairGenerator.getInstance("DSA").initialize(1024)
    KeyPairGenerator.getInstance("DiffieHellman").initialize(2048)
    KeyPairGenerator.getInstance("EllipticCurve").initialize(256)
}

fun montgomeryAndEdwards(factory: String) {
    KeyPairGenerator.getInstance("XDH")
    KeyPairGenerator.getInstance("XDH").initialize(NamedParameterSpec.X25519)
    KeyPairGenerator.getInstance("XDH").initialize(NamedParameterSpec("X448"))
    KeyAgreement.getInstance("X25519")
    KeyAgreement.getInstance("ECDH", "SunEC")
    KeyFactory.getInstance("EdDSA")
    KeyPairGenerator.getInstance("EdDSA").initialize(NamedParameterSpec.ED25519)
    KeyPairGenerator.getInstance("EdDSA").initialize(NamedParameterSpec.ED448)
}

fun postQuantum() {
    KeyPairGenerator.getInstance("ML-KEM")
    KeyPairGenerator.getInstance("ML-KEM-768")
    KeyPairGenerator.getInstance("ML-DSA-65")
    KEM.getInstance("ML-KEM")
}

fun symmetric(bits: Int) {
    KeyGenerator.getInstance("AES").init(bits)
    KeyGenerator.getInstance("DES").init(56)
    KeyGenerator.getInstance("TripleDES")
    KeyGenerator.getInstance("RC2")
    KeyGenerator.getInstance("ARCFOUR")
    KeyGenerator.getInstance("Blowfish")
    KeyGenerator.getInstance("hmacsha256").init(256)
}

fun derivation() {
    KDF.getInstance("HKDF-SHA256")
}

fun wrapper(algorithm: String) = KeyPairGenerator.getInstance(algorithm)

object Registry {
    fun getInstance(name: String): String = name
}

fun unrelated(): String {
    // KeyPairGenerator.getInstance("ML-KEM-512") is only mentioned here.
    val label = "KeyAgreement.getInstance(\"DH\")"
    return Registry.getInstance("RSA") + label
}
