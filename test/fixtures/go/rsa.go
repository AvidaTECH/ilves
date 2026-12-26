package shop

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	ed "crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	r "crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"

	"example.com/shop/keys"
)

var defaultCurve = elliptic.P384() // expect: EC unknown

func rsaKeys(data []byte) ([]byte, error) {
	key, err := r.GenerateKey(rand.Reader, 3072) // expect: RSA unknown
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if _, err := key.Sign(rand.Reader, sum[:], crypto.SHA256); err != nil { // expect: RSA signature
		return nil, err
	}
	secret, err := r.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, data, nil) // expect: RSA encryption
	if err != nil {
		return nil, err
	}
	return key.Decrypt(rand.Reader, secret, &r.OAEPOptions{Hash: crypto.SHA256}) // expect: RSA encryption
}

func publicKey(n *big.Int) *r.PublicKey {
	return &r.PublicKey{N: n, E: 65537} // expect: RSA unknown
}

func curves(peer *ecdh.PublicKey, digest []byte) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: ECDSA signature
	if err != nil {
		return err
	}
	other, err := key.ECDH() // expect: ECDH key-exchange
	if err != nil {
		return err
	}
	if _, err := other.ECDH(peer); err != nil { // expect: ECDH key-exchange
		return err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader) // expect: XDH key-exchange
	if err != nil {
		return err
	}
	_, err = x.ECDH(peer)                        // expect: XDH key-exchange
	_, private, _ := ed.GenerateKey(rand.Reader) // expect: EdDSA signature
	private.Sign(nil, digest, crypto.Hash(0))    // expect: EdDSA signature
	return err
}

// The same name has another type in each case.
func switchKeys(key any, digest []byte) ([]byte, error) {
	switch k := key.(type) {
	case *r.PrivateKey:
		return k.Sign(rand.Reader, digest, crypto.SHA256) // expect: RSA signature
	case *ecdsa.PrivateKey:
		return k.Sign(rand.Reader, digest, crypto.SHA256) // expect: ECDSA signature
	}
	if k, ok := key.(ed.PrivateKey); ok {
		return k.Sign(nil, digest, crypto.Hash(0)) // expect: EdDSA signature
	}
	return nil, errors.New("unknown key")
}

func certificates(template *x509.Certificate, data []byte) error {
	key, err := ecdsa.GenerateKey(defaultCurve, rand.Reader) // expect: ECDSA signature
	if err != nil {
		return err
	}
	template.SignatureAlgorithm = x509.ECDSAWithSHA256                                  // expect: ECDSA signature
	_, err = x509.CreateCertificate(rand.Reader, template, template, key.Public(), key) // expect: ECDSA signature
	loaded, _ := keys.Load(data)
	x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, loaded) // expect: RSA signature
	signer := keys.New(loaded)
	x509.CreateRevocationList(rand.Reader, &x509.RevocationList{}, template, signer.Key()) // expect: RSA signature
	return err
}

func embedded(data []byte) {
	key, _ := x509.ParseECPrivateKey(data) // expect: EC unknown
	wrapped := keys.Embedded{PrivateKey: key}
	wrapped.Sign(rand.Reader, data, crypto.SHA256) // expect: ECDSA signature
}

// Only passed on, not called here.
var verify = r.VerifyPSS // expect: RSA signature

func server() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{
			tls.CurveP256, // expect: ECDH key-exchange
			tls.CurveP384,
			tls.X25519, // expect: XDH key-exchange
		},
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}, // expect: RSA encryption
	}
}

// The key can be ML-DSA here, so these are listed as not checked.
func unknownKeys(key crypto.Signer, template *x509.Certificate, data []byte) {
	x509.ParsePKCS8PrivateKey(data)
	key.Sign(rand.Reader, data, crypto.SHA256)
	x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
}
