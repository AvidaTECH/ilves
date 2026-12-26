package demo

import com.google.api.services.cloudkms.v1.model.CryptoKeyVersionTemplate
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_SECP256K1_SHA256
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm
import com.google.cloud.kms.v1.cryptoKeyVersionTemplate

const val SIGNING = "RSA_SIGN_PKCS1_4096_SHA512"

fun templates() {
    cryptoKeyVersionTemplate { algorithm = CryptoKeyVersionAlgorithm.RSA_SIGN_RAW_PKCS1_2048 } // expect: RSA signature
    cryptoKeyVersionTemplate { algorithm = EC_SIGN_SECP256K1_SHA256 } // expect: ECDSA signature
    CryptoKeyVersionTemplate().setAlgorithm(SIGNING) // expect: RSA signature
    CryptoKeyVersionTemplate().setAlgorithm("PQ_SIGN_SLH_DSA_SHA2_128S")
}
