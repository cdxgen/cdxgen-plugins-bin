//go:build ignore

// gen-pqc-keys.go writes the post-quantum OpenPGP fixtures of this directory:
// public-key keyrings whose primary keys are ML-DSA-65+Ed25519 or
// SLH-DSA-SHAKE-128s, each with the matching ML-KEM-768+X25519 encryption
// subkey. The local gpg could not create such keys (2.5.24 refuses
// ml-dsa65ed25519 with "Unknown elliptic curve"), so the fixtures are made
// with the same ProtonMail/go-crypto version the module itself vendors:
//
//	go run testdata/openpgp/gen-pqc-keys.go out
//
// The entities are serialized with Entity.Serialize, which writes the public
// packets only; the private keys live (briefly) in the generator's memory and
// are never written out.
package main

import (
	"fmt"
	"os"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: go run testdata/openpgp/gen-pqc-keys.go <output-dir>\n")
		os.Exit(2)
	}
	out := os.Args[1]
	fixtures := []struct {
		file  string
		name  string
		email string
		algo  packet.PublicKeyAlgorithm
	}{
		{"mldsa65-pub.gpg", "ML-DSA-65 Fixture", "mldsa-fixture@example.test", packet.PubKeyAlgoMldsa65Ed25519},
		{"slhdsa128s-pub.gpg", "SLH-DSA Fixture", "slhdsa-fixture@example.test", packet.PubKeyAlgoSlhdsaShake128s},
	}
	for _, fixture := range fixtures {
		entity, err := openpgp.NewEntity(fixture.name, "", fixture.email, &packet.Config{
			Algorithm: fixture.algo,
			V6Keys:    true,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "NewEntity %s: %v\n", fixture.file, err)
			os.Exit(1)
		}
		file, err := os.Create(out + "/" + fixture.file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create %s: %v\n", fixture.file, err)
			os.Exit(1)
		}
		if err := entity.Serialize(file); err != nil {
			fmt.Fprintf(os.Stderr, "serialize %s: %v\n", fixture.file, err)
			os.Exit(1)
		}
		if err := file.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "close %s: %v\n", fixture.file, err)
			os.Exit(1)
		}
	}
}
