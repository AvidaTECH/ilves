const { constants, sign, createSign } = require('crypto');
const webpush = require('web-push');

const hashOf = (name) => names.get(name);
sign(hashOf('x'), data, { key, padding: constants.RSA_PKCS1_PSS_PADDING }); // expect: RSA signature
sign(hashOf('x'), data, key);
webpush.setVapidDetails('mailto:someone@example.com', publicKey, privateKey); // expect: ECDSA signature

function local() {
  const createSign = 1;
  return createSign;
}
