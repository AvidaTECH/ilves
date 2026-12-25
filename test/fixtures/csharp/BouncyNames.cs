using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Security;

namespace App;

public static class BouncyNames
{
    private const string Signing = "SHA-256withECDSA";

    public static void Run(Org.BouncyCastle.Crypto.AsymmetricKeyParameter key)
    {
        var signer = SignerUtilities.GetSigner(Signing); // expect: ECDSA signature
        var generator = GeneratorUtilities.GetKeyPairGenerator("RSA"); // expect: RSA unknown
        var cipher = CipherUtilities.GetCipher("RSA/NONE/OAEPWITHSHA256ANDMGF1PADDING"); // expect: RSA encryption
        var agreement = AgreementUtilities.GetBasicAgreement("ECDH"); // expect: ECDH key-exchange
        var factory = new Asn1SignatureFactory("SHA256WITHRSA", key); // expect: RSA signature
        var aes = CipherUtilities.GetCipher("AES/GCM/NoPadding");
        var postQuantum = SignerUtilities.GetSigner("ML-DSA-65");
    }
}
