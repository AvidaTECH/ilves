const crypto = require('crypto');
const { promisify } = require('node:util');
const { createSign, generateKeyPairSync: makeKeys } = require('node:crypto');

const generateKeyPair = promisify(crypto.generateKeyPair);
const KEY_TYPE = 'rsa';

async function keys() {
  await generateKeyPair(KEY_TYPE, { modulusLength: 2048 }); // expect: RSA unknown
  makeKeys('ec', { namedCurve: 'P-256' }); // expect: EC unknown
  makeKeys('ed25519'); // expect: EdDSA signature
  makeKeys('ml-dsa-65');
  makeKeys('ml-kem-768');
}

function use(data, key, peer, runtimeType) {
  createSign('sha256').update(data).sign(key); // expect: Classical signature
  crypto.createVerify('RSA-SHA256'); // expect: RSA signature
  crypto.publicEncrypt(key, data); // expect: RSA encryption
  crypto.createECDH('prime256v1'); // expect: ECDH key-exchange
  crypto.getDiffieHellman('modp14'); // expect: DH key-exchange
  crypto.diffieHellman({ privateKey: key, publicKey: peer }); // expect: Classical key-exchange
  crypto.sign(null, data, key);
  crypto.createHash('sha256');
  crypto.createHmac('md5', key);
  return makeKeys(process.env.KEY_TYPE);
}

// The caller chooses the type.
function makeAny(type) {
  return crypto.generateKeyPairSync(type, {});
}

['x25519', 'aes'].forEach((type) => makeAny(type)); // expect: XDH key-exchange

module.exports = { keys, use, makeAny };
