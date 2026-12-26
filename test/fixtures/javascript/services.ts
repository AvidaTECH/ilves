import forge from 'node-forge';
import nodemailer from 'nodemailer';
import jwksClient from 'jwks-rsa';
import { JWT, OAuth2Client } from 'google-auth-library';
import { createAppAuth } from '@octokit/auth-app';
import { ClientCertificateCredential } from '@azure/identity';
import { generateRegistrationOptions } from '@simplewebauthn/server';
import { X509CertificateGenerator } from '@peculiar/x509';
import { DhkemX25519HkdfSha256 } from '@hpke/dhkem-x25519';
import { createSigner } from 'http-message-signatures';
import * as saml from '@boxyhq/saml20';
import * as xmlenc from 'xml-encryption';
import jwkToPem from 'jwk-to-pem';
import { pem2jwk } from 'pem-jwk';
import JSEncrypt from 'jsencrypt';

declare const key: string;
declare const load: (name: string) => Promise<unknown>;

const cert = forge.pki.createCertificate();
cert.sign(forge.pki.privateKeyFromPem(key), forge.md.sha256.create()); // expect: RSA unknown // expect: RSA signature
nodemailer.createTransport({
  host: 'localhost',
  dkim: { domainName: 'example.com', keySelector: 'a', privateKey: key }, // expect: Classical signature
});
jwksClient({ jwksUri: 'https://example.com/keys' }); // expect: Classical signature
new JWT({ email: 'a@example.com', key }); // expect: RSA signature
new OAuth2Client().verifyIdToken({ idToken: key }); // expect: RSA signature
createAppAuth({ appId: 1, privateKey: key }); // expect: RSA signature
new ClientCertificateCredential('tenant', 'client', 'cert.pem'); // expect: RSA signature
generateRegistrationOptions({ rpName: 'a', rpID: 'example.com', userName: 'b' }); // expect: Classical signature
generateRegistrationOptions({ rpName: 'a', rpID: 'example.com', userName: 'b', supportedAlgorithmIDs: [-49] });
X509CertificateGenerator.createSelfSigned({ name: 'CN=a', signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' } }); // expect: ECDSA signature
new DhkemX25519HkdfSha256(); // expect: XDH key-exchange
createSigner(key, 'rsa-pss-sha512', 'id'); // expect: RSA signature
createSigner(key, 'hmac-sha256', 'id');
saml.request({ issuer: 'a', signingKey: key }); // expect: Classical signature
saml.request({ issuer: 'a', signingKey: '' });
xmlenc.encrypt('text', { rsa_pub: key, pem: key }, () => {}); // expect: RSA encryption
jwkToPem({ kty: 'RSA', n: 'a', e: 'b' }); // expect: Classical unknown
pem2jwk(key); // expect: RSA unknown
const box = new JSEncrypt(); // expect: RSA unknown

// Other objects have methods with the same names.
declare const document: { sign(name: string): void; verify(): void };
document.sign('RSA');
document.verify();
box.toString();

// A module that a helper loads, with its type.
export async function readKey(pem: string): Promise<unknown> {
  const jose = (await load('jose')) as typeof import('jose');
  return jose.importPKCS8(pem, 'ES256'); // expect: ECDSA signature
}

// A crypto service of the project, behind an interface. Its settings are objects of a class.
class SigningSettings {
  algorithm = 'RSA-PSS';
}
class CipherSettings {
  algorithm = 'AES-GCM';
}
interface Service {
  sign(secret: string, data: string, settings: SigningSettings): Promise<string>;
  encrypt(secret: string, data: string, settings: CipherSettings): Promise<string>;
}
declare function getService(): Service;
export class Document {
  settings = new SigningSettings();
  sign(data: string): Promise<string> {
    return getService().sign(key, data, this.settings); // expect: RSA signature
  }
  close(data: string): Promise<string> {
    return getService().encrypt(key, data, new CipherSettings());
  }
}

export const metadata = {
  token_signing_alg_values: [
    'HS256',
    'RS256', // expect: RSA signature
    'RS384',
    'ES256', // expect: ECDSA signature
  ],
};
export class Passkey {
  algorithm = -7; // expect: ECDSA signature
  version = -7;
}
