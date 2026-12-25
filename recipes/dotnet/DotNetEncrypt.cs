using System.Security.Cryptography;

/// <summary>Replaces RSA encryption of data. Needs .NET 10 and a platform where MLKem.IsSupported is true.</summary>
/// <remarks>Before: rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256)</remarks>
public static class DotNetEncrypt
{
    public static bool Run(byte[] data)
    {
        if (!MLKem.IsSupported) return false;
        using MLKem recipient = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

        // Sender: needs only the recipient's encapsulation (public) key.
        using MLKem sender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, recipient.ExportEncapsulationKey());
        sender.Encapsulate(out byte[] encapsulation, out byte[] senderKey);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[data.Length];
        byte[] tag = new byte[16];
        using (var aes = new AesGcm(senderKey, tag.Length)) aes.Encrypt(nonce, data, ciphertext, tag);

        // Recipient: needs the private key and all four parts of the message.
        byte[] key = recipient.Decapsulate(encapsulation);
        byte[] plaintext = new byte[ciphertext.Length];
        using (var aes = new AesGcm(key, tag.Length)) aes.Decrypt(nonce, ciphertext, tag, plaintext);
        CryptographicOperations.ZeroMemory(senderKey);
        CryptographicOperations.ZeroMemory(key);
        return plaintext.AsSpan().SequenceEqual(data) ? true : throw new CryptographicException();
    }
}
