using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Security;

namespace App;

/// <summary>MD5.Create() in a comment is not listed.</summary>
public class All
{
    public void Run(byte[] data, byte[] key, RSA rsa, string password)
    {
        using var aes = Aes.Create(); // lists: AES
        using var gcm = new AesGcm(key, 16); // lists: AES
        using var des = TripleDES.Create(); // lists: 3DES
        using var md5 = MD5.Create(); // lists: MD5
        SHA1.HashData(data); // lists: SHA-1
        SHA256.HashData(data); // lists: SHA-2
        using var mac = new HMACSHA256(key); // lists: HMAC // lists: SHA-2
        Rfc2898DeriveBytes.Pbkdf2(password, key, 600000, HashAlgorithmName.SHA512, 32); // lists: PBKDF2 // lists: SHA-2
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // lists: ML-KEM
        DigestUtilities.GetDigest("SHA3-256"); // lists: SHA-3
        new RipeMD160Digest(); // lists: RIPEMD
        Console.WriteLine("SHA1 and DES are not allowed");
    }
}
