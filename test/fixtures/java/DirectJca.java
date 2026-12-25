package demo;

import java.security.*;
import javax.crypto.*;

public class DirectJca {
    private static final String KEY_ALG = "RSA";

    void run(PublicKey pub, PrivateKey priv, byte[] data) throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); // expect: RSA unknown
        rsa.initialize(2048);

        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // expect: EC unknown

        KeyPairGenerator dh = KeyPairGenerator.getInstance("DH"); // expect: DH key-exchange

        KeyPairGenerator dsa = KeyPairGenerator.getInstance("DSA"); // expect: DSA signature

        KeyPairGenerator ed = KeyPairGenerator.getInstance("Ed25519"); // expect: EdDSA signature

        KeyAgreement xdh = KeyAgreement.getInstance("X25519"); // expect: XDH key-exchange

        KeyAgreement ecdh = KeyAgreement.getInstance("ECDH"); // expect: ECDH key-exchange

        Cipher enc = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // expect: RSA encryption
        enc.init(Cipher.ENCRYPT_MODE, pub);

        Signature s1 = Signature.getInstance("SHA256withRSA"); // expect: RSA signature
        s1.initSign(priv);

        Signature s2 = Signature.getInstance("SHA256withECDSA"); // expect: ECDSA signature
        s2.initSign(priv);
    }

    void constant() throws Exception {
        KeyPairGenerator viaField = KeyPairGenerator.getInstance(KEY_ALG); // expect: RSA unknown
        String local = "EC";
        KeyFactory viaLocal = KeyFactory.getInstance(local); // expect: EC unknown
    }
}
