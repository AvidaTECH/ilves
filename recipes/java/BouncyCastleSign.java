import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Replaces RSA, ECDSA and EdDSA signatures on JDKs without ML-DSA. SLH-DSA is the conservative choice.
 * Before: Signature.getInstance("SHA256withRSA") with KeyPairGenerator.getInstance("RSA")
 */
public class BouncyCastleSign {
    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        for (String algorithm : new String[] {"ML-DSA-65", "SLH-DSA-SHA2-128S"}) {
            KeyPair keys = KeyPairGenerator.getInstance(algorithm, "BC").generateKeyPair();
            byte[] data = "hello".getBytes();

            Signature signer = Signature.getInstance(algorithm, "BC");
            signer.initSign(keys.getPrivate());
            signer.update(data);
            byte[] signature = signer.sign();

            Signature verifier = Signature.getInstance(algorithm, "BC");
            verifier.initVerify(keys.getPublic());
            verifier.update(data);
            if (!verifier.verify(signature)) throw new AssertionError();
            System.out.println("ok BouncyCastleSign " + algorithm + ", signature bytes: " + signature.length);
        }
    }
}
