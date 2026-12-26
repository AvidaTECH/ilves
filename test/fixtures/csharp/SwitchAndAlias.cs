using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using Alg = Microsoft.IdentityModel.Tokens.SecurityAlgorithms;
using Cng = System.Security.Cryptography.RSACng;
using Rsa = System.Security.Cryptography.RSA;

namespace App;

public class SwitchAndAlias
{
    public string Pick(string hash) => hash switch
    {
        "SHA256" => SecurityAlgorithms.RsaSha256, // expect: RSA signature
        "SHA384" when hash.Length > 0 => Alg.EcdsaSha384, // expect: ECDSA signature
        SecurityAlgorithms.RsaSha512 => SecurityAlgorithms.HmacSha256,
        Alg.EcdsaSha512 => "none",
        _ => throw new CryptographicException(hash),
    };

    public int Size(string algorithm) => algorithm switch
    {
        SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.RsaSha384 => 2048,
        _ => 0,
    };

    public void Create()
    {
        using var a = Rsa.Create(2048); // expect: RSA unknown
        using var b = new Cng(2048); // expect: RSA unknown
    }
}
