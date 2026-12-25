using Jose;

namespace App;

public static class JoseJwt
{
    public static string Sign(object payload, object key) => JWT.Encode(payload, key, JwsAlgorithm.RS256); // expect: RSA signature

    public static string SignEc(object payload, object key) => JWT.Encode(payload, key, JwsAlgorithm.ES256); // expect: ECDSA signature

    public static string Mac(object payload, byte[] key) => JWT.Encode(payload, key, JwsAlgorithm.HS256);

    public static string Encrypt(object payload, object key) =>
        JWT.Encode(payload, key, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM); // expect: RSA encryption

    public static string Agree(object payload, object key) =>
        JWT.Encode(payload, key, JweAlgorithm.ECDH_ES, JweEncryption.A256GCM); // expect: ECDH key-exchange
}
