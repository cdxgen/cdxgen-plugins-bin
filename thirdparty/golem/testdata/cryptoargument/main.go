// Package main exercises how the algorithm of a use is chosen. The comment
// that ends a line states the algorithmArgumentKind, and for configuration the
// key, of every record on that line; "-" states that there is none.
package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"hash"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/viper"
)

const rsaBits = 4096

const bitsName = "RSA_BITS"

const pinned = crypto.SHA256

var (
	packageHash    = crypto.SHA256
	reassigned     = 2048
	throughPointer = 2048
	packageBits    = 3072
	flagBits       = flag.Int("rsa-bits", 2048, "")
	writtenFlag    = flag.Int("other-bits", 2048, "")
	sizes          = map[string]int{"small": 2048, "large": 4096}
	mutated        = map[string]int{"small": 2048, "large": 4096}
	curves         = map[string]elliptic.Curve{"a": elliptic.P256(), "b": elliptic.P384()}
)

func use(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= parameter
}

func fixed(data, key []byte) {
	_ = sha256.New()                            //= literal
	_ = md5.Sum(data)                           //= literal
	_ = ecdh.X25519()                           //= literal
	_, _ = ecdh.P384().GenerateKey(rand.Reader) //= literal
	_, _, _ = ed25519.GenerateKey(rand.Reader)  //= literal
	_ = ed25519.Sign(nil, data)                 //= literal
}

func written() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)              //= literal
	_, _ = rsa.GenerateKey(rand.Reader, int(2048))         //= literal
	_, _ = rsa.GenerateKey(rand.Reader, rsaBits)           //= constant
	_, _ = rsa.GenerateKey(rand.Reader, rsaBits/2)         //= constant
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) //= literal
	_, _ = rsa.GenerateKey(rand.Reader, 0)                 //= -
}

func variables() {
	bits := 3072
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= constant
	curve := elliptic.P521()
	_, _ = ecdsa.GenerateKey(curve, rand.Reader)     //= constant
	agreement := ecdh.P256()                         //= literal
	_, _ = agreement.GenerateKey(rand.Reader)        //= constant
	_, _ = rsa.GenerateKey(rand.Reader, packageBits) //= constant
}

func shadowed(rsaBits int) {
	_, _ = rsa.GenerateKey(rand.Reader, rsaBits) //= parameter
}

func overwritten(bits int) {
	bits = 4096
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= constant
}

func maybeOverwritten(bits int) {
	if bits == 0 {
		bits = 2048
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= -
}

func computed(bits int) {
	_, _ = rsa.GenerateKey(rand.Reader, bits*2) //= -
}

func pointed(bits int) {
	p := &bits
	*p = 1024
	// The write through the pointer certainly replaces the parameter.
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= constant
}

func addressed(bits int) {
	change(&bits)
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= -
}

func change(p *int) { *p = 1024 }

func captured(bits int) {
	func() {
		_, _ = rsa.GenerateKey(rand.Reader, bits) //= parameter
	}()
}

func capturedAndWritten(bits int) {
	set := func() { bits = 1024 }
	set()
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= -
}

func closureParameter() {
	bits := 2048
	set := func(v int) { bits = v }
	set(len(os.Args))
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= -
}

func deferred() {
	bits := 2048
	defer func() {
		_, _ = rsa.GenerateKey(rand.Reader, bits) //= conditional
	}()
	bits = 4096
}

type options struct{ bits int }

func localField() {
	o := options{bits: 2048}
	_, _ = rsa.GenerateKey(rand.Reader, o.bits) //= constant
}

func parameterField(o options) {
	_, _ = rsa.GenerateKey(rand.Reader, o.bits) //= -
}

func (o *options) receiverField() {
	_, _ = rsa.GenerateKey(rand.Reader, o.bits) //= -
}

func generic[T ~int](bits T) {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)      //= literal
	_, _ = rsa.GenerateKey(rand.Reader, int(bits)) //= parameter
}

func modulus() int { return 7680 }

func called() {
	_, _ = rsa.GenerateKey(rand.Reader, modulus()) //= -
}

func methodValue() {
	generate := rsa.GenerateKey //= -
	_, _ = generate(rand.Reader, 2048)
}

func environment() {
	bits, _ := strconv.Atoi(os.Getenv(bitsName))
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= configuration RSA_BITS
}

func environmentWithDefault() {
	bits := 2048
	if value, ok := os.LookupEnv("KEY_BITS"); ok {
		bits, _ = strconv.Atoi(value)
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= configuration KEY_BITS
}

func environmentOrParameter(bits int) {
	if value := os.Getenv("KEY_BITS"); value != "" {
		bits, _ = strconv.Atoi(value)
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= -
}

func twoNames() {
	value := os.Getenv("NEW_BITS")
	if value == "" {
		value = os.Getenv("OLD_BITS")
	}
	bits, _ := strconv.Atoi(strings.TrimSpace(value))
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= configuration
}

func unnamed(name string) {
	bits, _ := strconv.Atoi(os.Getenv(name))
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= configuration
}

func configured() {
	_, _ = rsa.GenerateKey(rand.Reader, viper.GetInt("tls.rsa.bits"))             //= configuration tls.rsa.bits
	_, _ = rsa.GenerateKey(rand.Reader, viper.New().GetInt("rsa.bits"))           //= configuration rsa.bits
	_, _ = rsa.GenerateKey(rand.Reader, viper.New().Sub("tls").GetInt("rsabits")) //= configuration
	_, _ = rsa.GenerateKey(rand.Reader, *flagBits)                                //= configuration rsa-bits
	local := flag.Int("local-bits", 4096, "")
	_, _ = rsa.GenerateKey(rand.Reader, *local) //= configuration local-bits
	*writtenFlag = 1024
	_, _ = rsa.GenerateKey(rand.Reader, *writtenFlag) //= -
}

func branched() {
	bits := 2048
	if len(os.Args) > 1 {
		bits = 4096
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= conditional
	var curve elliptic.Curve
	switch os.Args[0] {
	case "a":
		curve = elliptic.P256()
	default:
		curve = elliptic.P384()
	}
	_, _ = ecdsa.GenerateKey(curve, rand.Reader) //= conditional
}

func noDefault() {
	var bits int
	switch os.Args[0] {
	case "a":
		bits = 2048
	case "b":
		bits = 4096
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= -
}

func oneUnknownBranch() {
	bits := 2048
	if len(os.Args) > 1 {
		bits = len(os.Args)
	}
	_, _ = rsa.GenerateKey(rand.Reader, bits) //= -
}

func mapped() {
	_, _ = rsa.GenerateKey(rand.Reader, sizes[os.Args[0]])    //= conditional
	_, _ = ecdsa.GenerateKey(curves[os.Args[0]], rand.Reader) //= conditional
	local := map[string]int{"a": 2048, "b": 3072}
	if bits, ok := local[os.Args[0]]; ok {
		_, _ = rsa.GenerateKey(rand.Reader, bits) //= conditional
	}
	mutated["huge"] = len(os.Args)
	_, _ = rsa.GenerateKey(rand.Reader, mutated[os.Args[0]]) //= -
}

func packageState() {
	_, _ = rsa.GenerateKey(rand.Reader, reassigned)     //= -
	_, _ = rsa.GenerateKey(rand.Reader, throughPointer) //= -
	p := &throughPointer
	*p = len(os.Args)
}

func setup() { reassigned = len(os.Args) }

func macs(key []byte, newHash func() hash.Hash, id crypto.Hash) {
	_ = hmac.New(sha256.New, key)        //= literal
	_ = hmac.New(crypto.SHA256.New, key) //= literal
	_ = hmac.New(pinned.New, key)        //= constant
	h := sha512.New                      //= literal
	_ = hmac.New(h, key)                 //= constant
	const local = crypto.SHA512
	_ = hmac.New(local.New, key) //= constant
	chosen := crypto.SHA384
	_ = hmac.New(chosen.New, key)      //= constant
	_ = hmac.New(packageHash.New, key) //= constant
	_ = hmac.New(newHash, key)         //= parameter
	_ = hmac.New(id.New, key)          //= parameter
	either := sha256.New               //= literal
	if len(key) > 32 {
		either = sha512.New //= literal
	}
	_ = hmac.New(either, key) //= conditional
	same := sha256.New        //= literal
	if len(key) > 32 {
		same = crypto.SHA256.New
	}
	_ = hmac.New(same, key)                                     //= constant
	_ = hmac.New(func() hash.Hash { return sha256.New() }, key) //= -; literal
}

func keys(key *ecdsa.PrivateKey, pq *mldsa.PrivateKey, digest []byte) {
	_, _ = ecdsa.SignASN1(rand.Reader, key, digest)           //= parameter
	own, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) //= literal
	_, _ = ecdsa.SignASN1(rand.Reader, own, digest)           //= constant
	configuredSize, _ := strconv.Atoi(os.Getenv("SIGNER_BITS"))
	signer, _ := rsa.GenerateKey(rand.Reader, configuredSize)      //= configuration SIGNER_BITS
	_, _ = x509.CreateCertificateRequest(rand.Reader, nil, signer) //= configuration SIGNER_BITS
	_, _ = x509.CreateCertificateRequest(rand.Reader, nil, key)    //= parameter
	made, _ := mldsa.GenerateKey(mldsa.MLDSA65())                  //= literal
	_ = mldsa.Verify(made.PublicKey(), digest, digest, nil)        //= constant
	_, _ = pq.SignDeterministic(digest, nil)                       //= parameter
	mine, _ := ecdh.X25519().GenerateKey(rand.Reader)              //= literal
	_, _ = mine.ECDH(mine.PublicKey())                             //= constant
	loaded, _ := x509.ParseECPrivateKey(digest)
	_, _ = ecdsa.SignASN1(rand.Reader, loaded, digest) //= -
}

func settings(groups []tls.CurveID) {
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} //= literal
	_ = &tls.Config{CurvePreferences: []tls.CurveID{preferred}}                      //= constant
	_ = &tls.Config{CurvePreferences: []tls.CurveID{preferred, tls.X25519}}          //= -
	_ = &tls.Config{CurvePreferences: groups}                                        //= -
	_ = &tls.Config{MinVersion: tls.VersionTLS12}                                    //= -
	cfg := &tls.Config{}
	cfg.CipherSuites = []uint16{tls.TLS_AES_128_GCM_SHA256} //= literal
	_ = cfg
}

const preferred = tls.CurveP256

func main() {
	setup()
	use(2048)
}

// selfCopy writes a map's own entries back into it.
func selfCopy() {
	local := map[string]int{"a": 2048, "b": 3072}
	local["c"] = local[os.Args[0]]
	local["d"] = local[os.Args[0]] + 0
	_, _ = rsa.GenerateKey(rand.Reader, local[os.Args[0]]) //= -
	copied := map[string]int{"a": 2048, "b": 3072}
	copied["c"] = copied[os.Args[0]]
	_, _ = rsa.GenerateKey(rand.Reader, copied[os.Args[0]]) //= conditional
}
