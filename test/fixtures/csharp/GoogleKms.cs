using Google.Cloud.Kms.V1;
using static Google.Cloud.Kms.V1.CryptoKeyVersion.Types;

namespace App;

public class GoogleKms
{
    public CryptoKey Signing() => new CryptoKey
    {
        Purpose = CryptoKey.Types.CryptoKeyPurpose.AsymmetricSign,
        VersionTemplate = new CryptoKeyVersionTemplate { Algorithm = CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.RsaSignPkcs12048Sha256 }, // expect: RSA signature
    };

    public void Others(CryptoKeyVersionTemplate template, ImportJob job)
    {
        template.Algorithm = CryptoKeyVersionAlgorithm.EcSignP256Sha256; // expect: ECDSA signature
        template.Algorithm = CryptoKeyVersionAlgorithm.EcSignEd25519; // expect: EdDSA signature
        template.Algorithm = CryptoKeyVersionAlgorithm.RsaDecryptOaep2048Sha256; // expect: RSA encryption
        job.ImportMethod = ImportJob.Types.ImportMethod.RsaOaep4096Sha256; // expect: RSA encryption
        template.Algorithm = CryptoKeyVersionAlgorithm.PqSignMlDsa65;
        template.Algorithm = CryptoKeyVersionAlgorithm.MlKem768;
        template.Algorithm = CryptoKeyVersionAlgorithm.GoogleSymmetricEncryption;
        if (template.Algorithm == CryptoKeyVersionAlgorithm.EcSignP384Sha384) return;
    }
}
