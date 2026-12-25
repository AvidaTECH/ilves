using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;

namespace App;

public class AwsKms
{
    public async Task Run(IAmazonKeyManagementService kms)
    {
        await kms.CreateKeyAsync(new CreateKeyRequest { KeySpec = KeySpec.ECC_SECG_P256K1, KeyUsage = KeyUsageType.SIGN_VERIFY }); // expect: EC unknown
        await kms.SignAsync(new SignRequest { SigningAlgorithm = SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256 }); // expect: RSA signature
        await kms.EncryptAsync(new EncryptRequest { EncryptionAlgorithm = EncryptionAlgorithmSpec.RSAES_OAEP_SHA_1 }); // expect: RSA encryption
        await kms.CreateKeyAsync(new CreateKeyRequest { KeySpec = KeySpec.ML_DSA_87 });
        await kms.EncryptAsync(new EncryptRequest { EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT });
    }
}
