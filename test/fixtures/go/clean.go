package shop

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
)

type fakeCrypto struct{}

func (fakeCrypto) GenerateKey(io.Reader, int) string { return "" }
func (fakeCrypto) Sign(...any) string                { return "" }

// These names are not the packages.
func shadowed(rsa fakeCrypto) string {
	ecdsa := fakeCrypto{}
	return rsa.GenerateKey(nil, 2048) + ecdsa.Sign(nil)
}

func symmetric(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if _, err := cipher.NewGCM(block); err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil), nil
}

func postQuantum(template *x509.Certificate, data []byte) error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	key.Sign(nil, data, nil)
	_, err = x509.CreateCertificate(nil, template, template, key.Public(), key)
	return err
}

func hybrid() tls.CurveID { return tls.X25519MLKEM768 }

// A type or a comparison is not a use.
func size(key *rsa.PublicKey, algorithm x509.SignatureAlgorithm) int {
	if algorithm == x509.SHA256WithRSA {
		return 0
	}
	switch algorithm {
	case x509.ECDSAWithSHA256:
		return 1
	}
	return key.Size()
}
