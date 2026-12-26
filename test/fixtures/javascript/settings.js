const https = require('https');
const { P12Signer } = require('@signpdf/signer-p12');
const { Fido2Lib } = require('fido2-lib');
const forge = require('node-forge');
const httpSignature = require('http-signature');

const suites = ['ECDHE-RSA-AES128-GCM-SHA256', 'DHE-RSA-AES128-GCM-SHA256', '!MD5'];

function start(app, file, request, store, coseKey) {
  https.createServer({ ciphers: 'RSA+AES:!aNULL:!MD5' }, app); // expect: RSA encryption
  https.createServer({ ciphers: suites.join(':') }, app); // expect: ECDH key-exchange // expect: DH key-exchange
  https.createServer({ ciphers: 'TLS_AES_256_GCM_SHA384:!RSA:!ECDHE' }, app);
  https.createServer({ ecdhCurve: 'P-256' }, app); // expect: ECDH key-exchange
  https.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' }, app);
  new P12Signer(file); // expect: RSA signature
  new Fido2Lib({ timeout: 60 }); // expect: Classical signature
  httpSignature.sign(request, { key: file, keyId: 'a' }); // expect: Classical signature
  httpSignature.sign(request, { key: file, keyId: 'a', algorithm: 'hmac-sha256' });
  const root = forge.pki.certificateFromPem(file);
  root.sign(store.key); // expect: RSA signature
  coseKey.set(3, -7); // expect: ECDSA signature
  coseKey.set(3, -48);
}

module.exports = { start };
