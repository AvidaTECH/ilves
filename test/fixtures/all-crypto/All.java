package demo;

import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWSAlgorithm;
import io.jsonwebtoken.Jwts;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import org.apache.commons.codec.digest.DigestUtils;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.macs.HMac;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

/** MessageDigest.getInstance("MD5") in a comment is not listed. */
public class All {
    private static final String BULK = "DESede/CBC/PKCS5Padding";

    void jca(byte[] key) throws Exception {
        MessageDigest.getInstance("MD5"); // lists: MD5
        MessageDigest.getInstance("SHA-1"); // lists: SHA-1
        MessageDigest.getInstance("SHA3-256"); // lists: SHA-3
        MessageDigest.getInstance("SHA-384"); // lists: SHA-2
        Mac.getInstance("HmacSHA256"); // lists: HMAC // lists: SHA-2
        Cipher.getInstance("AES/GCM/NoPadding"); // lists: AES
        Cipher.getInstance(BULK); // lists: 3DES
        Cipher.getInstance("DES/CBC/PKCS5Padding"); // lists: DES
        new SecretKeySpec(key, "AES"); // lists: AES
        new SecretKeySpec(key, 0, 16, "AES"); // lists: AES
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); // lists: PBKDF2 // lists: HMAC // lists: SHA-1
        Signature.getInstance("SHA256withRSA"); // lists: SHA-2
        KeyPairGenerator.getInstance("ML-KEM-768"); // lists: ML-KEM
        Signature.getInstance("ML-DSA-65"); // lists: ML-DSA
        Cipher.getInstance("RSA/ECB/PKCS1Padding");
        new SecretKeySpec(key, "RAW");
    }

    MessageDigest open(String name) throws Exception {
        return MessageDigest.getInstance(name);
    }

    void libraries(byte[] data, String secret) throws Exception {
        open("SHA-512"); // lists: SHA-2
        DigestUtils.md5Hex(data); // lists: MD5
        new HMac(new SHA1Digest()); // lists: HMAC // lists: SHA-1
        AESEngine.newInstance(); // lists: AES
        new RC4Engine(); // lists: RC4
        new BCryptPasswordEncoder(); // lists: bcrypt
        Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); // lists: Argon2
        Algorithm.HMAC256(secret); // lists: HMAC // lists: SHA-2
        use(Jwts.SIG.HS256); // lists: HMAC // lists: SHA-2
        use(JWSAlgorithm.ES256); // lists: SHA-2
        use(EncryptionMethod.A256GCM); // lists: AES
        System.out.println("MD5 and DES are not allowed");
        open(System.getenv("DIGEST"));
    }
}
