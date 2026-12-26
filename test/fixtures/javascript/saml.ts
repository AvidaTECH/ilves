import saml from '@boxyhq/saml20';
import { SAML } from '@node-saml/node-saml';
import { SignedXml } from 'xml-crypto';

export const idp = new SAML({ idpCert: process.env.CERT ?? '', signatureAlgorithm: 'sha256' }); // expect: Classical signature

export async function check(xml: string, key: string, cert: string) {
  const jose = (await dynamicImport('jose')) as typeof import('jose');
  await jose.importSPKI(cert, 'ES384'); // expect: ECDSA signature
  saml.validateSignature(xml, cert, null); // expect: Classical signature
  const signer = new SignedXml({ privateKey: key });
  signer.signatureAlgorithm = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'; // expect: RSA signature
  return saml.sign(xml, key, cert, '/'); // expect: Classical signature
}
