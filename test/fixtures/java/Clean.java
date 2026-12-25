package demo;

import java.security.*;
import javax.crypto.*;

/** Migrated away from RSA. KeyPairGenerator.getInstance("RSA") was here. */
public class Clean {
    void run(PublicKey pub) throws Exception {
        // Signature.getInstance("SHA256withRSA") is gone
        System.out.println("RSA and ECDSA are no longer supported");
        KeyPairGenerator kem = KeyPairGenerator.getInstance("ML-KEM");
        KEM k = KEM.getInstance("ML-KEM");
        Signature s = Signature.getInstance("ML-DSA");
        String country = "EC";
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
    }
}
