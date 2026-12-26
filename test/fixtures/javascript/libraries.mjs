import forge from 'node-forge';
import NodeRSA from 'node-rsa';
import { ec as EC } from 'elliptic';
import nacl from 'tweetnacl';
import { p256 } from '@noble/curves/nist.js';
import { x25519 } from '@noble/curves/ed25519';
import { sign } from './own.mjs';
import { KMSClient, CreateKeyCommand, KeySpec } from '@aws-sdk/client-kms';

forge.pki.rsa.generateKeyPair({ bits: 2048 }); // expect: RSA unknown
new NodeRSA({ b: 2048 }); // expect: RSA unknown
new EC('secp256k1'); // expect: EC unknown
nacl.sign.detached(new Uint8Array(), new Uint8Array()); // expect: EdDSA signature
nacl.secretbox(new Uint8Array(), new Uint8Array(), new Uint8Array());
p256.sign(new Uint8Array(), new Uint8Array()); // expect: ECDSA signature
x25519.getSharedSecret(new Uint8Array(), new Uint8Array()); // expect: XDH key-exchange
new KMSClient({}).send(new CreateKeyCommand({ KeySpec: 'RSA_2048', KeyUsage: 'SIGN_VERIFY' })); // expect: RSA unknown
export const request = { KeySpec: KeySpec.ECC_NIST_P256 }; // expect: EC unknown
export const safe = { KeySpec: 'ML_DSA_65' };
sign('RS256');
