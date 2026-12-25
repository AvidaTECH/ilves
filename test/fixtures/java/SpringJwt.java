package demo;

import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;

public class SpringJwt {
    JwsHeader rsa() {
        return JwsHeader.with(SignatureAlgorithm.PS256).build(); // expect: RSA signature
    }

    JwsHeader ec() {
        return JwsHeader.with(SignatureAlgorithm.ES384).build(); // expect: ECDSA signature
    }

    JwsHeader hmac() {
        return JwsHeader.with(MacAlgorithm.HS256).build();
    }

    boolean isRsa(SignatureAlgorithm algorithm) {
        return algorithm == SignatureAlgorithm.RS256;
    }
}
