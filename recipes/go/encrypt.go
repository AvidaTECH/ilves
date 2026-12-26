package main

import (
	"bytes"
	"crypto/hpke"
	"fmt"
	"log"
)

// Replaces RSA encryption of data. Needs Go 1.26 or newer.
// Before: rsa.EncryptOAEP(sha256.New(), rand.Reader, publicKey, data, nil)
func main() {
	// ML-KEM-768 together with X25519, so the data is safe as long as one of them is.
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	recipient, err := kem.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	data := []byte("hello")
	// Both sides must use the same text. It binds the message to its purpose.
	info := []byte("example.com order v1")

	// Sender: needs only the recipient's public key.
	message, err := hpke.Seal(recipient.PublicKey(), kdf, aead, info, data)
	if err != nil {
		log.Fatal(err)
	}

	// Recipient: needs the private key.
	decrypted, err := hpke.Open(recipient, kdf, aead, info, message)
	if err != nil {
		log.Fatal(err)
	}
	if !bytes.Equal(data, decrypted) {
		log.Fatal("the decrypted data is different")
	}
	fmt.Println("ok encrypt")
}
