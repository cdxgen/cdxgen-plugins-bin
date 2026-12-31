// Package argon2 has the signatures of golang.org/x/crypto/argon2 that golem knows.
package argon2

func Key(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte { return nil }
func IDKey(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	return nil
}
