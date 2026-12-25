package demo;

import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.*;

public class Nimbus {
    void run(RSAKey rsa, ECKey ec, OctetKeyPair okp, byte[] secret) throws Exception {
        new RSAKeyGenerator(2048).generate(); // expect: RSA unknown
        new ECKeyGenerator(Curve.P_256).keyID("1").generate(); // expect: EC unknown
        new OctetKeyPairGenerator(Curve.Ed25519).generate(); // expect: EdDSA signature
        new OctetKeyPairGenerator(Curve.X25519).generate(); // expect: XDH key-exchange
        new RSASSASigner(rsa); // expect: RSA signature
        new RSASSAVerifier(rsa); // expect: RSA signature
        new ECDSASigner(ec); // expect: ECDSA signature
        new ECDSAVerifier(ec); // expect: ECDSA signature
        new Ed25519Signer(okp); // expect: EdDSA signature
        new RSAEncrypter(rsa); // expect: RSA encryption
        new RSADecrypter(rsa); // expect: RSA encryption
        new ECDHEncrypter(ec); // expect: ECDH key-exchange
        new X25519Decrypter(okp); // expect: XDH key-exchange
        new MACSigner(secret);
        new DirectEncrypter(secret);
        new AESEncrypter(secret);
        new OctetSequenceKeyGenerator(256).generate();
    }
}
