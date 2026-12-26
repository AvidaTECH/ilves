package main

import (
	"crypto/mldsa"
	"fmt"
	"log"
)

// Replaces RSA, ECDSA and Ed25519 signatures. Needs Go 1.27 or newer.
// Before: rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, digest, nil)
func main() {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		log.Fatal(err)
	}
	data := []byte("hello")

	// ML-DSA signs the message itself, not a hash of it.
	signature, err := key.Sign(nil, data, nil)
	if err != nil {
		log.Fatal(err)
	}

	if err := mldsa.Verify(key.PublicKey(), data, signature, nil); err != nil {
		log.Fatal(err)
	}
	fmt.Println("ok sign")
}
