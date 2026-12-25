package shop;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import javax.crypto.Cipher;

/** Example code for trying Ilves. Do not copy it. */
public class Orders {
    byte[] encryptCard(PublicKey key, byte[] card) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(card);
    }

    byte[] sign(PrivateKey key, byte[] order) throws GeneralSecurityException {
        Signature signature = signer(Names.ORDER_SIGNATURE);
        signature.initSign(key);
        signature.update(order);
        return signature.sign();
    }

    private static Signature signer(String algorithm) throws GeneralSecurityException {
        return Signature.getInstance(algorithm);
    }
}
