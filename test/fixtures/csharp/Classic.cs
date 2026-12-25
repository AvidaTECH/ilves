using System.Security.Cryptography;

namespace App
{
    public class Classic
    {
        public void Run(byte[] data)
        {
        var rsa = RSA.Create(2048); // expect: RSA unknown
        var enc = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256); // expect: RSA encryption


        var sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss); // expect: RSA signature



        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect: ECDSA signature



        var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384); // expect: ECDH key-exchange



        var dsa = DSA.Create(); // expect: DSA signature



        var old = new RSACryptoServiceProvider(2048); // expect: RSA unknown
        }
    }
}
