// Package main calls every crypto/hpke and crypto/mldsa entry golem
// inventories. A line that ends in "// want:" lists the algorithms golem must
// report there; "// none" lines report no algorithm.
package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
)

func kems() {
	_ = hpke.DHKEM(ecdh.X25519()) // want: curveX25519
	_ = hpke.DHKEM(ecdh.P256())   // want: ECDH-P256
	_ = hpke.MLKEM768()           // want: ML-KEM-768
	_ = hpke.MLKEM1024()          // want: ML-KEM-1024
	_ = hpke.MLKEM768X25519()     // want: MLKEM768-X25519
	_ = hpke.MLKEM768P256()       // want: MLKEM768-P256
	_ = hpke.MLKEM1024P384()      // want: MLKEM1024-P384
	_, _ = hpke.NewKEM(0x0020)    // none
}

func suites() {
	_ = hpke.HKDFSHA256()       // want: HKDF-SHA256
	_ = hpke.HKDFSHA384()       // want: HKDF-SHA384
	_ = hpke.HKDFSHA512()       // want: HKDF-SHA512
	_ = hpke.SHAKE128()         // want: SHAKE128
	_ = hpke.SHAKE256()         // want: SHAKE256
	_ = hpke.AES128GCM()        // want: AES-128-GCM
	_ = hpke.AES256GCM()        // want: AES-256-GCM
	_ = hpke.ChaCha20Poly1305() // want: ChaCha20-Poly1305
	_ = hpke.ExportOnly()       // none
	_, _ = hpke.NewKDF(0x0001)  // none
	_, _ = hpke.NewAEAD(0x0001) // none
}

func messages(public hpke.PublicKey, private hpke.PrivateKey, kdf hpke.KDF, aead hpke.AEAD) {
	enc, sender, _ := hpke.NewSender(public, kdf, aead, nil)        // want: HPKE
	_, _ = sender.Seal(nil, nil)                                    // want: HPKE
	_, _ = sender.Export("", 32)                                    // none
	recipient, _ := hpke.NewRecipient(enc, private, kdf, aead, nil) // want: HPKE
	_, _ = recipient.Open(nil, nil)                                 // want: HPKE
	_, _ = hpke.Seal(public, kdf, aead, nil, nil)                   // want: HPKE
	_, _ = hpke.Open(private, kdf, aead, nil, nil)                  // want: HPKE
}

func keys(kem hpke.KEM) {
	_, _ = kem.GenerateKey()             // want: HPKE
	_, _ = kem.DeriveKeyPair(nil)        // want: HPKE
	private, _ := kem.NewPrivateKey(nil) // want: HPKE
	_, _ = kem.NewPublicKey(nil)         // want: HPKE
	_, _ = private.Bytes()               // none
}

func signatures() {
	key, _ := mldsa.GenerateKey(mldsa.MLDSA44())          // want: ML-DSA-44
	_, _ = mldsa.NewPrivateKey(mldsa.MLDSA65(), nil)      // want: ML-DSA-65
	public, _ := mldsa.NewPublicKey(mldsa.MLDSA87(), nil) // want: ML-DSA-87
	_ = mldsa.Verify(public, nil, nil, nil)               // want: ML-DSA
	_, _ = key.Sign(nil, nil, nil)                        // want: ML-DSA
	_, _ = key.SignDeterministic(nil, nil)                // want: ML-DSA
	_ = key.PublicKey().Parameters().SignatureSize()      // none
	_ = key.Bytes()                                       // none
}

func main() {
	kems()
	suites()
	messages(nil, nil, nil, nil)
	keys(nil)
	signatures()
}
