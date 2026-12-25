using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Signers;

namespace App;

public class Libraries
{
    public SigningCredentials Jwt(SecurityKey key) => new(key, SecurityAlgorithms.RsaSha256); // expect: RSA signature



    public void Bouncy()
    {
        var engine = new RsaEngine(); // expect: RSA unknown



        var agreement = new X25519Agreement(); // expect: XDH key-exchange



        var signer = new ECDsaSigner(); // expect: ECDSA signature
    }
}
