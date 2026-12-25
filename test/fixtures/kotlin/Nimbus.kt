package demo

import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator

fun nimbus(ec: ECKey, rsa: RSAKey, secret: ByteArray) {
    val key by lazy { ECKeyGenerator(Curve.P_256).generate() } // expect: EC unknown
    val signer = ECDSASigner(ec) // expect: ECDSA signature
    val verifier = RSASSAVerifier(rsa) // expect: RSA signature
    val okp = OctetKeyPairGenerator(Curve.Ed25519).generate() // expect: EdDSA signature
    val mac = MACSigner(secret)
}
