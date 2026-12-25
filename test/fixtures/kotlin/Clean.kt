package demo

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KEM

/** Signature.getInstance("SHA256withRSA") in a comment is not a finding. */
class Clean {
    private class RSAEngine

    fun safe(name: String) {
        Cipher.getInstance("AES/GCM/NoPadding")
        MessageDigest.getInstance("SHA-256")
        KeyPairGenerator.getInstance("ML-KEM")
        KEM.getInstance("ML-KEM")
        Signature.getInstance("ML-DSA-65")
        println("Signature.getInstance(\"SHA256withRSA\")")
        if (name == "RSA" || name.equals("EC")) println(name)
    }
}
