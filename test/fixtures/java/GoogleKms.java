package demo;

import com.google.cloud.kms.v1.CryptoKey;
import com.google.cloud.kms.v1.CryptoKey.CryptoKeyPurpose;
import com.google.cloud.kms.v1.CryptoKeyVersion;
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm;
import com.google.cloud.kms.v1.CryptoKeyVersionTemplate;
import com.google.cloud.kms.v1.ImportJob;

/** RSA_SIGN_PSS_2048_SHA256 in a comment is not a finding. */
public class GoogleKms {
    CryptoKey signing() {
        return CryptoKey.newBuilder()
            .setPurpose(CryptoKeyPurpose.ASYMMETRIC_SIGN)
            .setVersionTemplate(CryptoKeyVersionTemplate.newBuilder()
                .setAlgorithm(CryptoKeyVersionAlgorithm.RSA_SIGN_PSS_3072_SHA256)) // expect: RSA signature
            .build();
    }

    void others(CryptoKeyVersionTemplate.Builder template, CryptoKeyVersion version, ImportJob.Builder job) {
        template.setAlgorithm(CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256); // expect: ECDSA signature
        template.setAlgorithm(CryptoKeyVersionAlgorithm.EC_SIGN_ED25519); // expect: EdDSA signature
        template.setAlgorithm(CryptoKeyVersionAlgorithm.RSA_DECRYPT_OAEP_4096_SHA512); // expect: RSA encryption
        template.setAlgorithm(CryptoKeyVersionAlgorithm.valueOf("EC_SIGN_P384_SHA384")); // expect: ECDSA signature
        job.setImportMethod(ImportJob.ImportMethod.RSA_OAEP_3072_SHA256_AES_256); // expect: RSA encryption
        job.setImportMethod(ImportJob.ImportMethod.HPKE_KEM_ML_KEM_768_HKDF_SHA256_AES_256_GCM);
        template.setAlgorithm(CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65);
        template.setAlgorithm(CryptoKeyVersionAlgorithm.KEM_XWING);
        template.setAlgorithm(CryptoKeyVersionAlgorithm.GOOGLE_SYMMETRIC_ENCRYPTION);
        template.setAlgorithm(CryptoKeyVersionAlgorithm.HMAC_SHA256);
        template.setAlgorithm(version.getAlgorithm());
        if (version.getAlgorithm() == CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256) System.out.println("EC_SIGN_P256_SHA256");
    }
}
