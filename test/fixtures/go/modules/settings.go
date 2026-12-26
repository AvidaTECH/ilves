package modules

import (
	"crypto/hpke"
	"crypto/rand"
	. "crypto/rsa"

	"github.com/cloudflare/circl/kem/hybrid"
	kems "github.com/cloudflare/circl/kem/schemes"
	signs "github.com/cloudflare/circl/sign/schemes"
	"github.com/tink-crypto/tink-go/v2/aead"
	tink "github.com/tink-crypto/tink-go/v2/hybrid"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/signature"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapss"
	"golang.org/x/crypto/ssh"
)

const oldExchange = "diffie-hellman-group14-sha256"

func settings(id uint16) {
	GenerateKey(rand.Reader, 3072) // expect: RSA unknown
	use(ssh.Config{
		KeyExchanges: []string{oldExchange, "mlkem768x25519-sha256"}, // expect: DH key-exchange
		Ciphers:      []string{"aes256-gcm@openssh.com"},
		MACs:         []string{"hmac-sha2-256"},
	})
	server := &ssh.ServerConfig{}
	server.PublicKeyAuthAlgorithms = []string{"rsa-sha2-512", "ssh-ed25519"}       // expect: RSA signature // expect: EdDSA signature
	client := ssh.ClientConfig{HostKeyAlgorithms: []string{"ecdsa-sha2-nistp256"}} // expect: ECDSA signature
	client.KeyExchanges = []string{"curve25519-sha256"}                            // expect: XDH key-exchange
	use(ssh.Config{KeyExchanges: []string{"mlkem768x25519-sha256"}})

	keyset.NewHandle(signature.ECDSAP256KeyTemplate())                                     // expect: ECDSA signature
	keyset.NewHandle(signature.RSA_SSA_PSS_3072_SHA256_32_F4_Key_Template())               // expect: RSA signature
	keyset.NewHandle(tink.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_Key_Template()) // expect: XDH key-exchange
	keyset.NewHandle(tink.ECIESHKDFAES128GCMKeyTemplate())                                 // expect: ECDH key-exchange
	keyset.NewHandle(jwt.RawES256Template())                                               // expect: ECDSA signature
	keyset.NewHandle(jwt.HS256Template())
	keyset.NewHandle(aead.AES256GCMKeyTemplate())
	rsassapss.NewParameters(rsassapss.ParametersValues{}, rsassapss.VariantTink) // expect: RSA signature
	mldsa.NewParameters(mldsa.MLDSA65, mldsa.VariantTink)

	kems.ByName("HPKE_KEM_X25519_HKDF_SHA256") // expect: XDH key-exchange
	kems.ByName("ML-KEM-768")
	signs.ByName("Ed448") // expect: EdDSA signature
	signs.ByName("Ed25519-Dilithium2")
	hybrid.X25519MLKEM768()
	hpke.NewKEM(id)
}
