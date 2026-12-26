package demo;

import com.azure.security.keyvault.keys.KeyClient;
import com.azure.security.keyvault.keys.cryptography.CryptographyClient;
import com.azure.security.keyvault.keys.cryptography.models.*;
import com.azure.security.keyvault.keys.models.*;
import java.security.KeyPair;

/** KeyType.RSA in a comment is not a finding. */
public class AzureKeyVault {
    private static final String SIGNING = "ES256";

    void keys(KeyClient client, KeyPair pair) {
        client.createRsaKey(new CreateRsaKeyOptions("orders").setKeySize(3072)); // expect: RSA unknown
        client.createEcKey(new CreateEcKeyOptions("tokens") // expect: EC unknown
            .setCurveName(KeyCurveName.P_384));
        client.createKey("backup", KeyType.RSA_HSM); // expect: RSA unknown
        client.createKey(new CreateKeyOptions("other", KeyType.EC)); // expect: EC unknown
        client.createKey("text", KeyType.fromString("EC-HSM")); // expect: EC unknown
        client.importKey("own", JsonWebKey.fromRsa(pair)); // expect: RSA unknown
        client.createOctKey(new CreateOctKeyOptions("aes").setKeySize(256));
        client.createKey("aes", KeyType.OCT_HSM);
    }

    void use(CryptographyClient crypto, byte[] data, byte[] iv, SignatureAlgorithm chosen) {
        crypto.signData(SignatureAlgorithm.PS256, data); // expect: RSA signature
        crypto.signData(SignatureAlgorithm.ES256K, data); // expect: ECDSA signature
        crypto.signData(SignatureAlgorithm.fromString(SIGNING), data); // expect: ECDSA signature
        crypto.encrypt(EncryptionAlgorithm.RSA_OAEP_256, data); // expect: RSA encryption
        crypto.encrypt(EncryptParameters.createRsa15Parameters(data), null); // expect: RSA encryption
        crypto.wrapKey(KeyWrapAlgorithm.RSA1_5, data); // expect: RSA encryption
        crypto.signData(SignatureAlgorithm.HS256, data);
        crypto.encrypt(EncryptParameters.createA256GcmParameters(data, iv), null);
        crypto.wrapKey(KeyWrapAlgorithm.A256KW, data);
        if (chosen == SignatureAlgorithm.RS256) System.out.println("RSA-HSM");
    }
}
