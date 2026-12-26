package modules

import (
	"crypto/rsa"
	"errors"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v3/jwa"
	old "gopkg.in/square/go-jose.v2"
)

const signingName = "ES384"

type config struct {
	Method            string
	IDTokenSigningAlg string
}

var methods = map[string]jwt.SigningMethod{
	"HS256": jwt.SigningMethodHS256,
	"RS256": jwt.SigningMethodRS256, // expect: RSA signature
	"RS384": jwt.SigningMethodRS384,
	"ES256": jwt.SigningMethodES256, // expect: ECDSA signature
}

func token(claims jwt.MapClaims, pem []byte) (string, error) {
	key, err := jwt.ParseRSAPrivateKeyFromPEM(pem) // expect: RSA signature
	if err != nil {
		return "", err
	}
	return jwt.NewWithClaims(jwt.SigningMethodPS256, claims).SignedString(key) // expect: RSA signature
}

func hmacToken(claims jwt.MapClaims, key []byte) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}

func named(claims jwt.MapClaims) {
	jwt.NewWithClaims(jwt.GetSigningMethod(signingName), claims) // expect: ECDSA signature
	jwt.GetSigningMethod("HS512")
	settings := config{
		Method:            "EdDSA",
		IDTokenSigningAlg: "RS256", // expect: RSA signature
	}
	jwt.GetSigningMethod(settings.Method) // expect: EdDSA signature
}

func parse(text string, public *rsa.PublicKey) error {
	_, err := jwt.Parse(text, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok { // expect: RSA signature
			return nil, errors.New("wrong algorithm")
		}
		return public, nil
	}, jwt.WithValidMethods([]string{"RS256", "HS256"})) // expect: RSA signature
	return err
}

func objects(key any) {
	jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)                        // expect: ECDSA signature
	jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: key}, nil) // expect: RSA encryption
	old.NewEncrypter(old.A256GCM, old.Recipient{Algorithm: old.ECDH_ES, Key: key}, nil)          // expect: ECDH key-exchange
	jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: key}, nil)
	use(jwa.EdDSA())                     // expect: EdDSA signature
	use(jwa.SignatureAlgorithm("RS512")) // expect: RSA signature
	use(jose.MLDSA65)
}

func use(any) {}
