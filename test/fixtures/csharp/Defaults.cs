using Org.BouncyCastle.Security;

namespace App;

public class Defaults
{
    public void Run(IConfiguration config)
    {
        var name = Environment.GetEnvironmentVariable("ALG") ?? "SHA256withRSA";
        SignerUtilities.GetSigner(name); // expect: RSA signature
        SignerUtilities.GetSigner(config.GetValue("signer", "SHA256withECDSA")); // expect: ECDSA signature
        SignerUtilities.GetSigner(config.GetValue("SHA256withRSA", "ML-DSA-65"));
    }
}
