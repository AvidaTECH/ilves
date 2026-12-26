package demo;

import java.security.KeyPairGenerator;
import java.security.Signature;

public class RecordPatterns {
    sealed interface Identity {
        record Known(Object id) implements Identity {}
        record Pair<T>(T left, Identity right) implements Identity {}
    }

    enum Alg {
        RSA("SHA256withRSA"), EC("SHA256withECDSA");
        final String jca;
        Alg(String jca) { this.jca = jca; }
    }

    void patterns(Object value) throws Exception {
        switch (value) {
            case Identity.Known(var id) when id != null -> KeyPairGenerator.getInstance("RSA"); // expect: RSA unknown
            case Identity.Pair<?>(Identity.Known(String text), demo.RecordPatterns.Identity.Known(
                var other)) -> KeyPairGenerator.getInstance("EC"); // expect: EC unknown
            default -> KeyPairGenerator.getInstance("DSA"); // expect: DSA signature
        }
        if (value instanceof RecordPatterns.Identity.Known(var id) && Alg.valueOf(id.toString()) == Alg.RSA) {
            Signature.getInstance(Alg.EC.jca); // expect: ECDSA signature
        }
    }

    int ordinary(Alg alg, int size) throws Exception {
        switch (size) {
            case Limits.SMALL: return Integer.parseInt("1");
            case (Limits.LARGE): return Math.max(1, 2);
            default: return Limits.of(Integer.valueOf(size));
        }
    }

    static class Limits {
        static final int SMALL = 1;
        static final int LARGE = 2;
        static int of(int size) { return size; }
    }
}
