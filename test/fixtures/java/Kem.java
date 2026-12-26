package demo;

import java.security.PublicKey;
import javax.crypto.KEM;

public class Kem {
    static final String NAME = "DHKEM";

    void agree(PublicKey key) throws Exception {
        KEM.getInstance("DHKEM").newEncapsulator(key); // expect: ECDH key-exchange
        KEM.getInstance(NAME, "SunJCE"); // expect: ECDH key-exchange
        open("DHKEM"); // expect: ECDH key-exchange
    }

    KEM open(String name) throws Exception {
        return KEM.getInstance(name);
    }
}

class SafeKem {
    void agree() throws Exception {
        KEM.getInstance("ML-KEM-768");
        KEM.getInstance("ML-KEM");
    }
}
