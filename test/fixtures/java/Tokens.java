package demo;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import io.jsonwebtoken.Jwts;
import java.security.interfaces.*;

public class Tokens {
    String jjwt(java.security.PrivateKey key) {
        return Jwts.builder().subject("a").signWith(key, Jwts.SIG.RS256).compact(); // expect: RSA signature
    }



    String auth0(RSAPublicKey pub, RSAPrivateKey priv) {
        return JWT.create().sign(Algorithm.RSA256(pub, priv)); // expect: RSA signature
    }



    JWSHeader nimbus() {
        return new JWSHeader(JWSAlgorithm.ES256); // expect: ECDSA signature
    }
}
