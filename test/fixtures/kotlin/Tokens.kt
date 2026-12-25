package demo

import com.auth0.jwt.algorithms.Algorithm
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWSAlgorithm
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm.RS256
import io.jsonwebtoken.SignatureAlgorithm.HS256

fun tokens(key: java.security.interfaces.RSAPrivateKey, received: JWSAlgorithm) {
    val auth0 = Algorithm.RSA256(null, key) // expect: RSA signature
    val signed = Jwts.builder().signWith(RS256, key) // expect: RSA signature
    val mac = Jwts.builder().signWith(HS256, "x")
    val modern = Jwts.SIG.ES256.keyPair().build() // expect: ECDSA signature
    val header = JWSAlgorithm.PS256 // expect: RSA signature
    val wrap = JWEAlgorithm.ECDH_ES_A256KW // expect: ECDH key-exchange
    if (received == JWSAlgorithm.RS256) println("only compared")
    when (received) {
        JWSAlgorithm.ES256 -> println("only compared")
        else -> println(Algorithm.HMAC256("secret"))
    }
}
