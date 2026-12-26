const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };
const { subtle } = globalThis.crypto;

export async function encrypt(key: CryptoKey, data: BufferSource) {
  await window.crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']); // expect: ECDSA signature
  await subtle.importKey('spki', data, 'x25519', false, []); // expect: XDH key-exchange
  await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  return crypto.subtle.encrypt(RSA, key, data); // expect: RSA encryption
}

export const Page = () => <p title="rsa">We used to talk about RSA here.</p>;
