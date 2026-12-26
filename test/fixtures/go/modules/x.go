package modules

import (
	"crypto/rand"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/openpgp"
	"golang.org/x/crypto/ssh"
)

func more(secret, point, data []byte) {
	curve25519.X25519(secret, point)                        // expect: XDH key-exchange
	box.GenerateKey(rand.Reader)                            // expect: XDH key-exchange
	openpgp.NewEntity("a", "b", "c", nil)                   // expect: Classical unknown
	manager := autocert.Manager{Prompt: autocert.AcceptTOS} // expect: Classical signature
	use(&manager)
	secretbox.Seal(nil, data, nil, nil)
	bcrypt.GenerateFromPassword(data, 12)
	ssh.ParsePrivateKey(data)
	use(ssh.ClientConfig{HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}}) // expect: EdDSA signature
	use(ssh.HMACSHA256)
	key, _ := secp256k1.GeneratePrivateKey() // expect: EC unknown
	signature := ecdsa.Sign(key, data)       // expect: ECDSA signature
	signature.Verify(data, key.PubKey())     // expect: ECDSA signature
	crypto.Sign(data, nil)                   // expect: ECDSA signature
	crypto.Keccak256(data)
}
