package demo;

import java.security.*;
import java.util.*;
import javax.crypto.*;

public class Records {
    record KeySpec(String algorithm, int bits) {}

    record Labelled(String algorithm, String label) {}

    static class Settings {
        private final String signature;

        Settings(String signature) {
            this.signature = signature;
        }

        String getSignature() {
            return signature;
        }
    }

    void records() throws Exception {
        KeySpec spec = new KeySpec("EC", 256); // expect: EC unknown
        KeyPairGenerator.getInstance(spec.algorithm()).initialize(spec.bits());
        var safe = new KeySpec("ML-KEM", 768);
        KeyPairGenerator.getInstance(safe.algorithm());
        var labelled = new Labelled("AES/GCM/NoPadding", "RSA");
        Cipher.getInstance(labelled.algorithm());
        var settings = new Settings("SHA256withRSA"); // expect: RSA signature
        Signature.getInstance(settings.getSignature());
    }

    void defaults(Map<String, String> config, Properties properties) throws Exception {
        String fromEnvironment = Optional.ofNullable(System.getenv("ALG")).orElse("SHA256withECDSA");
        Signature.getInstance(fromEnvironment); // expect: ECDSA signature
        Cipher.getInstance(System.getProperty("cipher", "RSA")); // expect: RSA encryption
        KeyAgreement.getInstance(config.getOrDefault("agreement", "X25519")); // expect: XDH key-exchange
        KeyPairGenerator.getInstance(Objects.requireNonNullElse(properties.getProperty("RSA"), "ML-DSA"));
        Cipher.getInstance(properties.getProperty("RSA"));
    }
}
