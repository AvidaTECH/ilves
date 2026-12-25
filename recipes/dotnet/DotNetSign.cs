using System.Security.Cryptography;

/// <summary>Replaces RSA and ECDSA signatures. Needs .NET 10 and a platform where MLDsa.IsSupported is true.</summary>
/// <remarks>Before: rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)</remarks>
public static class DotNetSign
{
    public static bool Run(byte[] data)
    {
        if (!MLDsa.IsSupported) return false;
        using MLDsa signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        byte[] signature = signer.SignData(data);

        using MLDsa verifier = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, signer.ExportMLDsaPublicKey());
        return verifier.VerifyData(data, signature) ? true : throw new CryptographicException();
    }
}
