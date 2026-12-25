package demo

import com.amazonaws.services.kms.AWSKMS
import com.amazonaws.services.kms.model.*

fun keys(kms: AWSKMS) {
    kms.createKey(CreateKeyRequest().withKeySpec(KeySpec.RSA_3072)) // expect: RSA unknown
    kms.sign(SignRequest().withSigningAlgorithm("ECDSA_SHA_256")) // expect: ECDSA signature
    kms.createKey(CreateKeyRequest().withKeySpec(KeySpec.SYMMETRIC_DEFAULT))
}
