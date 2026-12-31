// Package ssh has the signatures of golang.org/x/crypto/ssh that golem knows.
package ssh

type Signer interface{ PublicKey() []byte }

func ParsePrivateKey(pemBytes []byte) (Signer, error) { return nil, nil }
