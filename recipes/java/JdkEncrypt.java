import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Replaces RSA encryption of data. Needs JDK 24 or newer.
 * Before: Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").doFinal(data)
 */
public class JdkEncrypt {
    record Message(byte[] encapsulation, byte[] nonce, byte[] ciphertext) {}

    public static void main(String[] args) throws Exception {
        KeyPair recipient = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        byte[] data = "hello".getBytes();

        // Sender: needs only the recipient's public key.
        KEM.Encapsulated kem = KEM.getInstance("ML-KEM").newEncapsulator(recipient.getPublic()).encapsulate(0, 32, "AES");
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        Cipher encrypt = Cipher.getInstance("AES/GCM/NoPadding");
        encrypt.init(Cipher.ENCRYPT_MODE, kem.key(), new GCMParameterSpec(128, nonce));
        Message message = new Message(kem.encapsulation(), nonce, encrypt.doFinal(data));

        // Recipient: needs the private key and all three parts of the message.
        SecretKey key = KEM.getInstance("ML-KEM").newDecapsulator(recipient.getPrivate()).decapsulate(message.encapsulation(), 0, 32, "AES");
        Cipher decrypt = Cipher.getInstance("AES/GCM/NoPadding");
        decrypt.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, message.nonce()));
        if (!Arrays.equals(data, decrypt.doFinal(message.ciphertext()))) throw new AssertionError();
        System.out.println("ok JdkEncrypt");
    }
}
