package demo;

import java.security.Signature;
import javax.crypto.Cipher;

public class Enums {
    enum Alg {
        SHA256_WITH_RSA("SHA256withRSA", 1),
        PLAIN("ML-DSA", 2),
        SPECIAL("ML-DSA", 3) {
            @Override String id() { return "SHA384withECDSA"; }
        };

        final String jca;
        private final int number;

        Alg(String jca, int number) {
            this.jca = jca;
            this.number = number;
        }

        String id() { return jca; }
    }

    enum Raw { SHA256withRSA, SHA512withECDSA }

    enum Mode {
        OLD("RSA/ECB/PKCS1Padding"), // expect: RSA encryption
        @Deprecated
        OLDER("RSA/ECB/NoPadding"), // expect: RSA encryption
        NEW("AES/GCM/NoPadding");

        private final String transformation;
        Mode(String transformation) { this.transformation = transformation; }
        String transformation() { return transformation; }
    }

    /** Looks like an enum constant, but is a plain object. */
    static class NotAnEnum {
        static final NotAnEnum SHA256withRSA = new NotAnEnum();
        String name() { return "ML-DSA"; }
    }

    void direct() throws Exception {
        Signature.getInstance(Alg.SHA256_WITH_RSA.id()); // expect: RSA signature
        Signature.getInstance(Alg.SHA256_WITH_RSA.jca); // expect: RSA signature
        Signature.getInstance(Enums.Alg.SPECIAL.id()); // expect: ECDSA signature
        Signature.getInstance(Raw.SHA256withRSA.name()); // expect: RSA signature
        Signature.getInstance(Raw.SHA512withECDSA.toString()); // expect: ECDSA signature
        Signature.getInstance(Alg.PLAIN.id());
        Signature.getInstance(Alg.SPECIAL.jca);
        Signature.getInstance(NotAnEnum.SHA256withRSA.name());
    }

    void variable(Mode mode, Raw raw) throws Exception {
        Cipher.getInstance(mode.transformation());
        // The list has only ciphers, so none of them is a signature.
        Signature.getInstance(mode.transformation());
        Signature.getInstance(raw.name()); // expect: RSA signature // expect: ECDSA signature
    }
}
