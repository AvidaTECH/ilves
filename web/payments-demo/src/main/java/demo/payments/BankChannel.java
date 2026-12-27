package demo.payments;

import java.security.Signature;
import javax.crypto.KeyAgreement;

/** Invented code for the sample report. */
class BankChannel {
    KeyAgreement agreement() throws Exception {
        return KeyAgreement.getInstance("ECDH");
    }

    Signature orderSignature() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }

    Signature partnerSignature(PartnerSettings partner) throws Exception {
        return Signature.getInstance(partner.signatureName());
    }
}
