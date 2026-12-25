package demo

import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator as Generator
import java.security.Signature
import javax.crypto.*
import org.bouncycastle.crypto.engines.RSAEngine

private const val CURVE_KEYS = "EC"
private const val DIGEST = "SHA256"

object Names {
    const val SIGNING = "SHA256withRSA"
}

class Direct(private val fromConstructor: String = "DSA") {
    companion object {
        private const val KEYS = "RSA"
    }

    private val lazyKeys by lazy { KeyFactory.getInstance(KEYS) } // expect: RSA unknown

    private val exchange: String get() = "X25519"

    fun direct(strong: Boolean, name: String?) {
        Generator.getInstance(CURVE_KEYS).apply { initialize(256) } // expect: EC unknown
        Signature.getInstance(Names.SIGNING) // expect: RSA signature
        Signature.getInstance("${DIGEST}withECDSA") // expect: ECDSA signature
        Cipher.getInstance("RSA/ECB/OAEPPadding") // expect: RSA encryption
        java.security.KeyPairGenerator.getInstance("DH") // expect: DH key-exchange
        KeyAgreement.getInstance(exchange) // expect: XDH key-exchange
        KeyFactory.getInstance(fromConstructor) // expect: DSA signature
        Generator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore") // expect: RSA unknown
        Cipher.getInstance(KeyProperties.KEY_ALGORITHM_AES + "/" + KeyProperties.BLOCK_MODE_GCM + "/NoPadding")
        RSAEngine() // expect: RSA unknown
        val chosen = if (strong) "Ed25519" else "SHA256withRSA"
        Signature.getInstance(chosen) // expect: EdDSA signature // expect: RSA signature
        Signature.getInstance(name ?: "SHA384withECDSA") // expect: ECDSA signature
        val picked = when (name) {
            "RSA" -> "ML-DSA"
            else -> { "SHA512withRSA" }
        }
        Signature.getInstance(picked) // expect: RSA signature
    }
}
