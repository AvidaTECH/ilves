// Ways of writing that are common in JavaScript.
define(['jose', '/components/tweetnacl/nacl-fast.min.js'], function (jose) {
  const Nacl = window.nacl;
  const webCrypto = window.crypto && window.crypto.subtle;
  jose.generateKeyPair('PS256'); // expect: RSA signature
  Nacl.sign.keyPair(); // expect: EdDSA signature
  Nacl.box.keyPair(); // expect: XDH key-exchange
  Nacl.secretbox.open();

  function encrypt(key, data, params) {
    const algorithm = Object.assign({}, params, { name: 'RSA-OAEP' });
    return webCrypto.encrypt(algorithm, key, data); // expect: RSA encryption
  }

  const passkey = { pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }, { type: 'public-key', alg: -49 }] }; // expect: ECDSA signature // expect: RSA signature
  return { encrypt, passkey };
});
