package demo.payments;

import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

/** Invented code for the sample report. */
class CardVault {
    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    byte[] protect(java.security.PublicKey key, byte[] cardKey) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.WRAP_MODE, key);
        return cipher.doFinal(cardKey);
    }

    java.security.KeyPair newKeys() throws Exception {
        return KeyPairGenerator.getInstance("RSA").generateKeyPair();
    }
}
