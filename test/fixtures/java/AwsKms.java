package demo;

import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.*;

/** KeySpec.RSA_2048 in a comment is not a finding. */
public class AwsKms {
    void keys(KmsClient kms, String chosen) {
        kms.createKey(r -> r.keySpec(KeySpec.RSA_2048).keyUsage(KeyUsageType.ENCRYPT_DECRYPT)); // expect: RSA unknown
        kms.createKey(CreateKeyRequest.builder().keySpec("ECC_NIST_P256").build()); // expect: EC unknown
        kms.createKey(CreateKeyRequest.builder().customerMasterKeySpec(CustomerMasterKeySpec.RSA_4096).build()); // expect: RSA unknown
        kms.generateDataKeyPair(r -> r.keyPairSpec(DataKeyPairSpec.ECC_NIST_EDWARDS25519)); // expect: EdDSA signature
        kms.createKey(r -> r.keySpec(KeySpec.ML_DSA_65).keyUsage(KeyUsageType.SIGN_VERIFY));
        kms.createKey(r -> r.keySpec(KeySpec.ML_KEM_768));
        kms.createKey(r -> r.keySpec(KeySpec.SYMMETRIC_DEFAULT));
        kms.createKey(r -> r.keySpec(chosen));
    }

    void use(KmsClient kms, SdkBytes data, SigningAlgorithmSpec algorithm) {
        kms.sign(r -> r.message(data).signingAlgorithm(SigningAlgorithmSpec.RSASSA_PSS_SHA_256)); // expect: RSA signature
        kms.verify(r -> r.message(data).signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_384)); // expect: ECDSA signature
        kms.encrypt(r -> r.plaintext(data).encryptionAlgorithm(EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256)); // expect: RSA encryption
        kms.deriveSharedSecret(r -> r.keyAgreementAlgorithm(KeyAgreementAlgorithmSpec.ECDH)); // expect: ECDH key-exchange
        kms.sign(r -> r.signingAlgorithm(SigningAlgorithmSpec.ML_DSA_SHAKE_256));
        if (algorithm == SigningAlgorithmSpec.ECDSA_SHA_256) System.out.println("RSA_2048");
    }
}
