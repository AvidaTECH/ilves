package demo

import java.security.Signature

class Logger

context(logger: Logger, convert: (String) -> String)
private fun sign() = Signature.getInstance("SHA256withRSA") // expect: RSA signature

interface Signing {
    context(_: Logger)
    fun open(): Signature
}

fun use(logger: Logger) {
    context(logger) {
        Signature.getInstance("SHA256withECDSA") // expect: ECDSA signature
    }
}
