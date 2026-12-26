package demo;

import module java.base;
import module java.sql;

public class NewSyntax {
    void helper(String algorithm, Object @Nullable... rest) throws Exception {
        KeyPairGenerator.getInstance(algorithm);
    }

    void sized(@Size(max = 3) String algorithm, Object @org.demo.Size(max = 3) ... rest) throws Exception {
        Cipher.getInstance(algorithm);
    }

    void use() throws Exception {
        helper("RSA", 1, 2); // expect: RSA unknown
        sized("RSA/ECB/PKCS1Padding"); // expect: RSA encryption
    }
}
