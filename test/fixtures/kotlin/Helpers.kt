package demo

import java.security.KeyFactory
import java.security.Signature
import javax.crypto.Cipher

fun openSignature(provider: String = "", name: String) = Signature.getInstance(name)

fun keysOrDefault(name: String = "RSA"): KeyFactory = KeyFactory.getInstance(name) // expect: RSA unknown

enum class Scheme(val jcaName: String) {
    STRONG("SHA512withRSA"), // expect: RSA signature
    QUANTUM_SAFE("ML-DSA-65");

    fun open(): Signature = Signature.getInstance(jcaName)
}

open class Sealer(name: String) {
    private val cipher = Cipher.getInstance(name)

    constructor() : this("RSA") // expect: RSA encryption
}

class ChildSealer : Sealer("RSA/ECB/PKCS1Padding") // expect: RSA encryption

class SafeSealer : Sealer("AES/GCM/NoPadding")

interface Keys {
    fun factory(name: String): KeyFactory
}

private fun Boolean.digestName(): String = when (this) {
    true -> "SHA256"
    false -> "SHA512"
}

fun signedBy(scheme: Scheme) = Signature.getInstance(scheme.jcaName)

fun ByteArray.signWith(name: String) = Signature.getInstance(name)

class Unrelated {
    fun signWith(name: String) = name
}

fun use(keys: Keys) {
    openSignature(name = "SHA256withECDSA", provider = "RSA") // expect: ECDSA signature
    openSignature("RSA", "SHA256withRSA") // expect: RSA signature
    openSignature(name = "ML-DSA")
    keysOrDefault("EC") // expect: EC unknown
    keysOrDefault()
    "text".toByteArray().signWith("SHA256withRSA") // expect: RSA signature
    signWith()
    Signature.getInstance("${true.digestName()}withECDSA") // expect: ECDSA signature
    val local = keys.factory("DSA") // expect: DSA signature
}
