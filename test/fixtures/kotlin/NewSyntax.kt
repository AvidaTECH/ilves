package demo

import java.security.KeyPairGenerator
import java.security.Signature
import javax.crypto.Cipher

interface Named { val name: String }

annotation class Uses(val names: Array<String> = [])

class NewSyntax {
    private companion object { const val SIGN = "SHA256withRSA" }

    val lazyKey: suspend () -> Any = suspend {
        KeyPairGenerator.getInstance("RSA") // expect: RSA unknown
    }

    val price = $$"costs $5 { and $${SIGN}"
    val json = $$"""{"$ref": "x"}"""

    fun oneLine() = object : Named { override val name = Signature.getInstance(SIGN).algorithm } // expect: RSA signature

    fun run(block: suspend (NewSyntax.() -> Unit)) {
        KeyPairGenerator.getInstance("EC") // expect: EC unknown
    }

    fun guard(value: Any, big: Boolean): Any = when (value) {
        is String if big -> KeyPairGenerator.getInstance("DSA") // expect: DSA signature
        is Int if value > 3 && Signature.getInstance("SHA256withECDSA") != null -> value // expect: ECDSA signature
        else if big -> KeyPairGenerator.getInstance("Ed25519") // expect: EdDSA signature
        else -> value
    }

    fun names(internal: Signature, external: Named?) {
        internal.update(1)
        external?.let { override -> println(override.name) }
        open(internal.algorithm)
        Cipher.getInstance("RSA/ECB/PKCS1Padding") // expect: RSA encryption
    }

    fun open(name: String) = println(name)

    fun twoCatches() {
        try { println() }
        catch (e: IllegalStateException) { throw e }
        catch (_: Exception) { KeyPairGenerator.getInstance("DH") } // expect: DH key-exchange
        finally { println() }
        Signature.getInstance("SHA1withRSA") // expect: RSA signature
    }
}
