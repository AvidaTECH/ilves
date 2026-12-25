package demo;

import java.security.*;

public class Wrapped {
    static KeyPairGenerator generator(String name) throws Exception {
        return KeyPairGenerator.getInstance(name);
    }




    KeyPair caller() throws Exception {
        return generator("RSA").generateKeyPair(); // expect: RSA unknown
    }
}
