package shop

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func other(key, data []byte) {
	aes.NewCipher(key)          // lists: AES
	hmac.New(sha256.New, key)   // lists: HMAC // lists: SHA-2
	md5.Sum(data)               // lists: MD5
	mlkem.GenerateKey768()      // lists: ML-KEM
	rsa.GenerateKey(rand.Reader, 2048)
}
