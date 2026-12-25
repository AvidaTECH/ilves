package demo

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator

private const val DIGEST = "SHA-256"

fun String.hashed(name: String = "MD5") = MessageDigest.getInstance(name).digest(toByteArray()) // lists: MD5

fun all() {
    MessageDigest.getInstance(DIGEST) // lists: SHA-2
    Cipher.getInstance("ChaCha20-Poly1305") // lists: ChaCha20
    KeyGenerator.getInstance("AES") // lists: AES
    println("MessageDigest.getInstance(\"MD5\")")
}
