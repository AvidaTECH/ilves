import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

/**
 * Replaces RSA, ECDSA and EdDSA signatures. Needs JDK 24 or newer.
 * Before: Signature.getInstance("SHA256withRSA") with KeyPairGenerator.getInstance("RSA")
 */
public class JdkSign {
    public static void main(String[] args) throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        byte[] data = "hello".getBytes();

        Signature signer = Signature.getInstance("ML-DSA");
        signer.initSign(keys.getPrivate());
        signer.update(data);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(keys.getPublic());
        verifier.update(data);
        if (!verifier.verify(signature)) throw new AssertionError();
        System.out.println("ok JdkSign");
    }
}
