package demo;

import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;

public class BouncyLight {
    void run() {
        RSAEngine engine = new RSAEngine(); // expect: RSA unknown
        engine.getInputBlockSize();


        ECDSASigner ecdsa = new ECDSASigner(); // expect: ECDSA signature
        ecdsa.getOrder();


        Ed25519Signer ed = new Ed25519Signer(); // expect: EdDSA signature
        ed.reset();


        X25519Agreement xa = new X25519Agreement(); // expect: XDH key-exchange
        xa.getAgreementSize();
    }
}
