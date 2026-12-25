using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace App;

public static class Certificates
{
    public static byte[] Sign(X509Certificate2 certificate, byte[] data)
    {
        using var key = certificate.GetRSAPrivateKey()!; // expect: RSA unknown
        return key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss); // expect: RSA signature
    }

    public static ECDsa? Read(X509Certificate2 certificate) => certificate.GetECDsaPublicKey(); // expect: ECDSA signature

    public static MLDsa? PostQuantum(X509Certificate2 certificate) => certificate.GetMLDsaPublicKey();
}
