package demo

import java.security.Signature

enum class Jca(val id: String, val bits: Int = 256) {
    RSA("SHA256withRSA"),
    SAFE(bits = 65, id = "ML-DSA"),
}

enum class Raw { SHA256withRSA, SHA256withECDSA }

fun enums() {
    Signature.getInstance(Jca.RSA.id) // expect: RSA signature
    Signature.getInstance(Raw.SHA256withECDSA.name) // expect: ECDSA signature
    Signature.getInstance(Jca.SAFE.id)
}
