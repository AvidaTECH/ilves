package logins

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"

	"example.com/tools/jose"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/oauth2/google"
)

const (
	AlgRS256  = "RS256"
	AlgRS384  = "RS384"
	AlgES256  = "ES256"
	AlgHS256  = "HS256"
	AlgRSA15  = "RSA1_5"
	AlgECDHES = "ECDH-ES"
	AlgMLDSA  = "ML-DSA-65"
	AlgUnused = "ES512" // expect: ECDSA signature
)

type settings struct {
	SigningAlg  string
	SigningAlgs []string
}

// A list is reported once for each family.
func signingAlgs() []string {
	return []string{
		AlgHS256,
		AlgRS256, // expect: RSA signature
		AlgRS384,
		AlgES256, // expect: ECDSA signature
		AlgMLDSA,
	}
}

func encryptionAlgs(extra ...string) (algs []string) {
	algs = []string{
		AlgRSA15,  // expect: RSA encryption
		AlgECDHES, // expect: ECDH key-exchange
	}
	return append(algs, extra...)
}

// Only the first of these settings chooses an algorithm. The others copy it.
func copies(from settings) settings {
	from.SigningAlg = AlgRS256 // expect: RSA signature
	alg := from.SigningAlg
	next := settings{SigningAlg: alg, SigningAlgs: signingAlgs()}
	next.SigningAlgs = append(next.SigningAlgs, from.SigningAlg)
	return next
}

func passkeys(config *webauthn.Config) {
	webauthn.New(config) // expect: Classical signature
	use([]protocol.CredentialParameter{
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA65},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256}, // expect: ECDSA signature
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256}, // expect: RSA signature
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgPS512},
	})
	use(webauthncose.AlgESP384) // expect: ECDSA signature
	use(webauthncose.AlgRS1)    // expect: RSA signature
}

func signers(key any, given gojose.SigningKey) {
	known := gojose.SigningKey{Algorithm: gojose.RS256, Key: key} // expect: RSA signature
	gojose.NewSigner(known, nil)
	gojose.NewSigner(given, nil)
	// A copy of go-jose under another address.
	use(jose.ES256) // expect: ECDSA signature
}

func others(data []byte, issuer *x509.Certificate, conn *tls.Conn, key crypto.Signer) {
	google.JWTConfigFromJSON(data) // expect: RSA signature
	ocsp.ParseResponse(data, issuer)
	for _, cert := range conn.ConnectionState().PeerCertificates {
		cert.Verify(x509.VerifyOptions{})
	}
}

func use(any) {}
