// Package main uses the functions of one crypto family beside the ones that
// only name something. A line that ends in "//=" states the operations golem
// reports there; every other line reports none.
package main

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
	"io"
	"math/big"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/ssh"
)

func hashes(data []byte) {
	_ = sha512.New()        //= hash sha-512
	_ = sha512.Sum384(data) //= hash sha-384
	_ = sha512.New512_256() //= hash sha-512/256
	_ = sha256.Sum224(data) //= hash sha-224
	_ = sha3.New512()       //= hash sha3-512
	_ = sha3.NewSHAKE256()  //= hash SHAKE256
}

func rsaKeys(public *rsa.PublicKey, private *rsa.PrivateKey, data []byte) {
	key, _ := rsa.GenerateKey(rand.Reader, 3072)              //= key-generation RSA-3072
	_, _ = rsa.SignPKCS1v15(rand.Reader, key, 0, data)        //= sign RSA-3072
	_, _ = key.Sign(rand.Reader, data, nil)                   //= sign RSA-3072
	_, _ = rsa.DecryptOAEP(sha256.New(), nil, key, data, nil) //= hash sha-256 / decrypt RSA-3072
	_, _ = rsa.SignPSS(rand.Reader, private, 0, data, nil)    //= sign rsa
	_ = rsa.VerifyPSS(public, 0, data, data, nil)             //= verify rsa
	_, _ = rsa.EncryptPKCS1v15(rand.Reader, public, data)     //= encrypt rsa
	_ = public.Size() + private.Size()
	_ = private.Validate()
}

func ecKeys(data []byte, public *ecdsa.PublicKey) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) //= key-generation ECDSA-P384
	_, _, _ = ecdsa.Sign(rand.Reader, key, data)              //= sign ECDSA-P384
	_, _ = key.Sign(rand.Reader, data, nil)                   //= sign ECDSA-P384
	_, _ = ecdsa.ParseRawPrivateKey(elliptic.P256(), data)    //= parse ECDSA-P256
	_ = ecdsa.VerifyASN1(public, data, data)                  //= verify ecdsa
	_ = elliptic.P256().Params().BitSize
	_ = ecdh.P256() //= parameter-set ECDH-P256
}

func edKeys(public ed25519.PublicKey, data []byte) {
	_, key, _ := ed25519.GenerateKey(nil)  //= key-generation Ed25519
	_ = ed25519.Verify(public, data, data) //= verify Ed25519
	_ = ed25519.NewKeyFromSeed(key.Seed()) //= parse Ed25519
}

func legacy(key []byte, private *dsa.PrivateKey) {
	block, _ := des.NewTripleDESCipher(key) //= encrypt/decrypt 3des
	_ = cipher.NewCBCEncrypter(block, key)
	_, _, _ = dsa.Sign(rand.Reader, private, key) //= sign dsa
}

func encapsulation(seed []byte) {
	private, _ := mlkem.NewDecapsulationKey768(seed) //= parse ML-KEM-768
	public, _ := mlkem.NewEncapsulationKey1024(seed) //= parse ML-KEM-1024
	_, text := public.Encapsulate()                  //= encapsulate ML-KEM-1024
	_, _ = private.Decapsulate(text)                 //= decapsulate ML-KEM-768
	_ = private.EncapsulationKey().Bytes()
}

func randomness(data []byte, other io.Reader) {
	_, _ = rand.Int(rand.Reader, big.NewInt(9)) //= random CSPRNG
	_ = rand.Text()                             //= random CSPRNG
	_, _ = io.ReadFull(rand.Reader, data)       //= random CSPRNG
	_, _ = rand.Reader.Read(data)               //= random CSPRNG
	_, _ = io.ReadFull(other, data)
	_ = rand.Reader
}

func passwords(password, salt []byte) {
	_, _ = scrypt.Key(password, salt, 32768, 8, 1, 32)                     //= key-derivation scrypt
	_ = argon2.IDKey(password, salt, 1, 65536, 4, 32)                      //= key-derivation Argon2id
	digest, _ := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost) //= hash bcrypt
	_ = bcrypt.CompareHashAndPassword(digest, password)                    //= verify bcrypt
	_, _ = bcrypt.Cost(digest)
	_, _ = ssh.ParsePrivateKey(password)
}

// The names below compute nothing.
func namesOnly(h hash.Hash, key *rsa.PrivateKey, private *ecdh.PrivateKey) int {
	var sum [sha1.Size]byte
	_ = key.Public() == nil || private.Curve() == nil
	return len(sum) + md5.Size + sha256.BlockSize + sha512.Size384 + des.BlockSize + h.Size() + ed25519.PublicKeySize
}

func main() {}
