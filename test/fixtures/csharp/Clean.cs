using System.Security.Cryptography;

namespace App;

/// <summary>Replaces RSA.Create(2048) and ECDsa.Create().</summary>
public class Clean
{
    public void Run()
    {
        // old: new RSACryptoServiceProvider(2048)
        Console.WriteLine("RSA and ECDsa are no longer supported");
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        using var dsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using var aes = Aes.Create();
    }
}
