package demo

import java.security.KeyPairGenerator
import java.security.Signature
import javax.crypto.Cipher

data class Spec(val algorithm: String)

fun defaults(config: Map<String, String>) {
    Signature.getInstance(System.getenv("ALG") ?: "SHA256withRSA") // expect: RSA signature
    Cipher.getInstance(System.getProperty("cipher", "RSA")) // expect: RSA encryption
    KeyPairGenerator.getInstance(config.getOrDefault("RSA", "ML-KEM"))
    val spec = Spec("EC") // expect: EC unknown
    KeyPairGenerator.getInstance(spec.algorithm)
}
