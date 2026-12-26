// Package keys has helpers that other packages use.
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// Signer holds a key.
type Signer struct {
	key  *rsa.PrivateKey
	Hash crypto.Hash
}

// Embedded has the methods of its key.
type Embedded struct {
	*ecdsa.PrivateKey
	Name string
}

// Load reads a key from a PEM file.
func Load(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes) // expect: RSA unknown
}

// New makes a signer.
func New(key *rsa.PrivateKey) *Signer {
	return &Signer{key: key, Hash: crypto.SHA256}
}

// Sign signs a digest.
func (s *Signer) Sign(digest []byte) ([]byte, error) {
	return s.key.Sign(nil, digest, s.Hash) // expect: RSA signature
}

// Key returns the key.
func (s *Signer) Key() *rsa.PrivateKey {
	return s.key
}
