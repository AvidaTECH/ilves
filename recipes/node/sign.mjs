import { generateKeyPairSync, sign, verify } from 'node:crypto';

/**
 * Replaces RSA, ECDSA and EdDSA signatures. Needs Node.js 24.6 or newer.
 * Before: crypto.sign('sha256', data, privateKey) with generateKeyPairSync('rsa', ...)
 */
const keys = generateKeyPairSync('ml-dsa-65');
const data = Buffer.from('hello');

// The first argument is null because ML-DSA does not take a separate hash name.
const signature = sign(null, data, keys.privateKey);

if (!verify(null, data, keys.publicKey, signature)) throw new Error('the signature is not valid');
console.log('ok sign');
