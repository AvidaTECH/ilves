using System.Security.Cryptography;

namespace App;

public static class Conditional
{
#if NET
    public static RSA New() => RSA.Create(3072); // expect: RSA unknown
#else



    public static RSA New() => new RSACng(3072); // expect: RSA unknown
#endif
}
