package modules

import (
	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go/aws"
	aws1 "github.com/aws/aws-sdk-go/service/kms"
)

func cloud(client *kms.KeyManagementClient) {
	use(types.KeySpecRsa2048)                         // expect: RSA unknown
	use(types.SigningAlgorithmSpecEcdsaSha256)        // expect: ECDSA signature
	use(types.EncryptionAlgorithmSpecRsaesOaepSha256) // expect: RSA encryption
	use(types.KeySpec("ECC_NIST_P256"))               // expect: EC unknown
	use(types.KeySpecSymmetricDefault)
	use(types.KeySpecMlDsa65)
	use(aws1.CreateKeyInput{
		CustomerMasterKeySpec: aws.String(aws1.CustomerMasterKeySpecEccNistP384), // expect: EC unknown
		KeySpec:               aws.String("RSA_4096"),                            // expect: RSA unknown
	})
	use(kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256)        // expect: ECDSA signature
	use(kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA1) // expect: RSA encryption
	use(kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION)
	use(kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65)
	use(azkeys.CreateKeyParameters{Kty: to.Ptr(azkeys.KeyTypeRSA)}) // expect: RSA unknown
	use(azkeys.SignatureAlgorithmES256)                             // expect: ECDSA signature
	use(azkeys.KeyTypeOct)
}
