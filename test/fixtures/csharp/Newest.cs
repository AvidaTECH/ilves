using System.Security.Cryptography;

namespace App;

public static class Newest
{
    extension(byte[] data)
    {
        public byte[] Sign()
        {
            using var rsa = RSA.Create(3072); // expect: RSA unknown
            return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); // expect: RSA signature
        }
    }



    public static ECDsa After() => ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect: ECDSA signature
}
