using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace App;

public class AzureKeyVault
{
    public async Task Keys(KeyClient client)
    {
        await client.CreateRsaKeyAsync(new CreateRsaKeyOptions("orders") { KeySize = 4096 }); // expect: RSA unknown
        var options = new CreateEcKeyOptions("tokens", hardwareProtected: true); // expect: EC unknown
        options.CurveName = KeyCurveName.P256;
        await client.CreateEcKeyAsync(options);
        await client.CreateKeyAsync("backup", KeyType.RsaHsm); // expect: RSA unknown
        await client.CreateKeyAsync("text", new KeyType("EC")); // expect: EC unknown
        await client.CreateOctKeyAsync(new CreateOctKeyOptions("aes") { KeySize = 256 });
        await client.CreateKeyAsync("aes", KeyType.OctHsm);
    }

    public async Task Use(CryptographyClient crypto, KeyVaultKey key, byte[] data, byte[] iv, SignatureAlgorithm chosen)
    {
        await crypto.SignDataAsync(SignatureAlgorithm.RS256, data); // expect: RSA signature
        await crypto.SignDataAsync(SignatureAlgorithm.ES384, data); // expect: ECDSA signature
        await crypto.EncryptAsync(EncryptionAlgorithm.RsaOaep256, data); // expect: RSA encryption
        await crypto.EncryptAsync(EncryptParameters.RsaOaepParameters(data)); // expect: RSA encryption
        await crypto.WrapKeyAsync(KeyWrapAlgorithm.Rsa15, data); // expect: RSA encryption
        using var rsa = await crypto.CreateRSAAsync(); // expect: RSA unknown
        using var local = key.Key.ToECDsa(); // expect: ECDSA signature
        await crypto.EncryptAsync(EncryptParameters.A256GcmParameters(data, iv));
        await crypto.WrapKeyAsync(KeyWrapAlgorithm.A256KW, data);
        if (chosen == SignatureAlgorithm.PS256) Console.WriteLine("RSA-HSM");
    }
}
