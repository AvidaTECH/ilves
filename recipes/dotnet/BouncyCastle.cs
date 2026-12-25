using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

/// <summary>The same replacements with Bouncy Castle, for older .NET versions and platforms without built-in support.</summary>
public static class BouncyCastle
{
    public static bool Encrypt(byte[] data)
    {
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(new SecureRandom(), MLKemParameters.ml_kem_768));
        var recipient = generator.GenerateKeyPair();

        // Sender: needs only the recipient's public key.
        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        encapsulator.Init(recipient.Public);
        byte[] encapsulation = new byte[encapsulator.EncapsulationLength];
        byte[] senderKey = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(encapsulation, 0, encapsulation.Length, senderKey, 0, senderKey.Length);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[data.Length];
        byte[] tag = new byte[16];
        using (var aes = new AesGcm(senderKey, tag.Length)) aes.Encrypt(nonce, data, ciphertext, tag);

        // Recipient: needs the private key and all four parts of the message.
        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        decapsulator.Init(recipient.Private);
        byte[] key = new byte[decapsulator.SecretLength];
        decapsulator.Decapsulate(encapsulation, 0, encapsulation.Length, key, 0, key.Length);
        byte[] plaintext = new byte[ciphertext.Length];
        using (var aes = new AesGcm(key, tag.Length)) aes.Decrypt(nonce, ciphertext, tag, plaintext);
        return plaintext.AsSpan().SequenceEqual(data) ? true : throw new CryptographicException();
    }

    public static bool Sign(byte[] data)
    {
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MLDsaParameters.ml_dsa_65));
        var keys = generator.GenerateKeyPair();

        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(forSigning: true, keys.Private);
        signer.BlockUpdate(data, 0, data.Length);
        byte[] signature = signer.GenerateSignature();

        var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        verifier.Init(forSigning: false, keys.Public);
        verifier.BlockUpdate(data, 0, data.Length);
        return verifier.VerifySignature(signature) ? true : throw new CryptographicException();
    }
}
