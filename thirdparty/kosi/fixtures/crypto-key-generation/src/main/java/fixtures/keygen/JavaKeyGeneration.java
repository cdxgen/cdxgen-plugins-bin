// The Java side of the same services, and the mapping rows Kotlin leaves out.
//
// kosi:want crypto name=ECDSA mode=resolved
// kosi:want crypto name=ML-KEM-512 mode=resolved
// kosi:want crypto name=ML-KEM-1024 mode=resolved
// kosi:want crypto name=ML-DSA mode=resolved
// kosi:want crypto name=ML-DSA-44 mode=resolved
// kosi:want crypto name=ML-DSA-87 mode=resolved
// kosi:want crypto name=AESWrap mode=resolved
// kosi:want crypto name=AESWrapPad mode=resolved
// kosi:want crypto name=ChaCha20 mode=resolved
// kosi:want crypto name=ChaCha20-Poly1305 mode=resolved
// kosi:want crypto name=HmacMD5 mode=resolved
// kosi:want crypto name=HmacSHA1 mode=resolved
// kosi:want crypto name=HmacSHA224 mode=resolved
// kosi:want crypto name=HmacSHA384 mode=resolved
// kosi:want crypto name=HmacSHA512 mode=resolved
// kosi:want crypto name=HKDF-SHA384 mode=resolved
// kosi:want crypto name=HKDF-SHA512 mode=resolved
package fixtures.keygen;

import java.security.AlgorithmParameterGenerator;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;

public class JavaKeyGeneration {
    private static final int BITS = 1024;
    private final KeyPairGenerator signer = KeyPairGenerator.getInstance("RSA");

    public JavaKeyGeneration() throws Exception {
        signer.initialize(BITS, new SecureRandom());
    }

    void pairs() throws Exception {
        KeyPairGenerator first = KeyPairGenerator.getInstance("ECDSA");
        first.initialize(new ECGenParameterSpec("NIST P-224"));
        KeyPairGenerator second = KeyPairGenerator.getInstance("EC");
        second.initialize(new ECGenParameterSpec("secp521r1"), new SecureRandom());
        KeyPairGenerator third = KeyPairGenerator.getInstance("EC", "SunEC");
        third.initialize(new ECGenParameterSpec("secp256k1"));
        KeyPairGenerator.getInstance("ML-KEM-512");
        KeyPairGenerator.getInstance("ML-KEM-1024");
        KeyPairGenerator.getInstance("ML-DSA");
        KeyPairGenerator.getInstance("ML-DSA-44");
        KeyPairGenerator.getInstance("ML-DSA-87");
        AlgorithmParameterGenerator parameters = AlgorithmParameterGenerator.getInstance("DH");
        parameters.init(1024);
    }

    void symmetric() throws Exception {
        Cipher.getInstance("AESWrap");
        Cipher.getInstance("AESWrapPad");
        Cipher.getInstance("ChaCha20-Poly1305");
        KeyGenerator.getInstance("ChaCha20");
        Mac.getInstance("HmacMD5");
        Mac.getInstance("HmacSHA1");
        Mac.getInstance("HmacSHA224");
        Mac.getInstance("HmacSHA384");
        KeyGenerator.getInstance("HmacSHA512");
        KDF.getInstance("HKDF-SHA384");
        KDF.getInstance("HKDF-SHA512");
    }
}
