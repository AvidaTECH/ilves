import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Replaces RSA encryption of data on JDKs without ML-KEM.
 * Before: Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").doFinal(data)
 */
public class BouncyCastleEncrypt {
    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPair recipient = KeyPairGenerator.getInstance("ML-KEM-768", "BC").generateKeyPair();
        byte[] data = "hello".getBytes();

        // Sender: needs only the recipient's public key.
        KeyGenerator sender = KeyGenerator.getInstance("ML-KEM", "BC");
        sender.init(new KEMGenerateSpec(recipient.getPublic(), "AES", 256));
        SecretKeyWithEncapsulation kem = (SecretKeyWithEncapsulation) sender.generateKey();
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        Cipher encrypt = Cipher.getInstance("AES/GCM/NoPadding", "BC");
        encrypt.init(Cipher.ENCRYPT_MODE, kem, new GCMParameterSpec(128, nonce));
        byte[] ciphertext = encrypt.doFinal(data);

        // Recipient: needs the private key, the encapsulation, the nonce and the ciphertext.
        KeyGenerator receiver = KeyGenerator.getInstance("ML-KEM", "BC");
        receiver.init(new KEMExtractSpec(recipient.getPrivate(), kem.getEncapsulation(), "AES", 256));
        Cipher decrypt = Cipher.getInstance("AES/GCM/NoPadding", "BC");
        decrypt.init(Cipher.DECRYPT_MODE, receiver.generateKey(), new GCMParameterSpec(128, nonce));
        if (!Arrays.equals(data, decrypt.doFinal(ciphertext))) throw new AssertionError();
        System.out.println("ok BouncyCastleEncrypt");
    }
}
