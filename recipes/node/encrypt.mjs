import { createCipheriv, createDecipheriv, decapsulate, encapsulate, generateKeyPairSync, randomBytes } from 'node:crypto';

/**
 * Replaces RSA encryption of data. Needs Node.js 24.7 or newer.
 * Before: crypto.publicEncrypt(publicKey, data)
 */
const recipient = generateKeyPairSync('ml-kem-768');
const data = Buffer.from('hello');

// Sender: needs only the recipient's public key.
const { sharedKey, ciphertext: encapsulation } = encapsulate(recipient.publicKey);
const nonce = randomBytes(12);
const encrypt = createCipheriv('aes-256-gcm', sharedKey, nonce);
const ciphertext = Buffer.concat([encrypt.update(data), encrypt.final()]);
const message = { encapsulation, nonce, ciphertext, tag: encrypt.getAuthTag() };

// Recipient: needs the private key and all four parts of the message.
const key = decapsulate(recipient.privateKey, message.encapsulation);
const decrypt = createDecipheriv('aes-256-gcm', key, message.nonce, { authTagLength: 16 });
decrypt.setAuthTag(message.tag);
const decrypted = Buffer.concat([decrypt.update(message.ciphertext), decrypt.final()]);
if (!data.equals(decrypted)) throw new Error('the decrypted data is different');
console.log('ok encrypt');
