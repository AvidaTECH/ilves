import type { Family, Purpose, Service } from './algorithms.ts';
import type { Detection } from './engine.ts';
import { recipesFor } from './recipes.ts';

export type Severity = 'high' | 'medium' | 'low';
export const SEVERITIES: Severity[] = ['high', 'medium', 'low'];

export interface Finding extends Detection {
  ruleId: string;
  severity: Severity;
  explanation: string;
  fix: string;
  /** Names of code examples for 'ilves recipe'. */
  recipes: string[];
  inTests: boolean;
}

const FAMILY_NAMES: Record<Family, string> = {
  RSA: 'RSA',
  DSA: 'DSA',
  DH: 'Diffie-Hellman',
  ECDH: 'ECDH',
  ECDSA: 'ECDSA',
  EC: 'Elliptic-curve',
  EdDSA: 'EdDSA (Ed25519/Ed448)',
  XDH: 'X25519/X448',
  ElGamal: 'ElGamal',
  Classical: 'RSA or elliptic-curve',
};

const EXPLANATIONS: Record<Purpose, string> = {
  encryption: 'encryption can be broken by a large quantum computer. Data recorded today could be decrypted later.',
  'key-exchange': 'key exchange can be broken by a large quantum computer. Traffic recorded today could be decrypted later.',
  signature: 'signatures could be forged once a large quantum computer exists. Past signatures are only at risk if they must stay trusted until then.',
  unknown: 'keys can be broken by a large quantum computer. The code here does not show if the key encrypts, exchanges keys or signs.',
};

const FIXES: Record<Purpose, string> = {
  encryption:
    'No drop-in replacement. ML-KEM (FIPS 203) agrees on a shared secret and cannot encrypt data itself. Use ML-KEM to get a shared secret, derive an AES-256 key from it, and encrypt with AES-GCM.',
  'key-exchange':
    'No drop-in replacement. Move to ML-KEM (FIPS 203), combined with X25519 where the protocol allows it. ML-KEM sends a ciphertext back instead of a second public key, so the message flow changes.',
  signature:
    'Move to ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) as a conservative choice. Keys and signatures are much larger, and everyone who verifies them must support the new algorithm.',
  unknown: 'Find out what the key is for. For encryption or key exchange, plan for ML-KEM (FIPS 203). For signatures, plan for ML-DSA (FIPS 204).',
};

/** Advice for keys in AWS KMS. Every option is named in the AWS KMS Developer Guide, "Post-quantum keys in AWS KMS" and "Key spec reference". */
const KMS_KEM = 'create a key with key spec ML_KEM_768 or ML_KEM_1024 and usage ENCAPSULATE_DECAPSULATE to agree on a shared secret, and encrypt the data with AES-256.';
const KMS_DSA = 'create a key with key spec ML_DSA_44, ML_DSA_65 or ML_DSA_87 and sign with ML_DSA_SHAKE_256. Everyone who verifies must support ML-DSA.';
const KMS_NEW_KEY = ' The key spec of an existing KMS key cannot be changed, so this needs a new key.';
const KMS_FIXES: Record<Purpose, string> = {
  encryption: 'If only callers of AWS KMS decrypt the data, use a symmetric key (SYMMETRIC_DEFAULT). If others send you secrets, ' + KMS_KEM + KMS_NEW_KEY,
  'key-exchange': 'No drop-in replacement. In AWS KMS, ' + KMS_KEM + KMS_NEW_KEY,
  signature: 'In AWS KMS, ' + KMS_DSA + KMS_NEW_KEY,
  unknown: 'Find out what the key is for. For signatures in AWS KMS, ' + KMS_DSA + ' For key exchange, ' + KMS_KEM + KMS_NEW_KEY,
};

/** The severity of a rule. A single finding can be lower, when it may be half of a hybrid. */
export const usualSeverity = (purpose: Purpose): Severity => (purpose === 'encryption' || purpose === 'key-exchange' ? 'high' : 'medium');

/** Advice for keys in Azure Key Vault. The Microsoft pages "Key types, algorithms, and operations" for Key Vault and Managed HSM, read on 26 December 2026, name no ML-KEM or ML-DSA keys. */
const AZURE_NONE = 'Microsoft documents no ML-KEM or ML-DSA keys for Azure Key Vault or Managed HSM (checked December 2026). ';
const AZURE_AES = 'If only your own services encrypt and decrypt, use a 256-bit AES key (oct-HSM), which needs Key Vault Premium or Managed HSM. ';
const AZURE_FIXES: Record<Purpose, string> = {
  encryption: AZURE_NONE + AZURE_AES + 'If others send you secrets, plan for ML-KEM (FIPS 203) and keep the key easy to replace.',
  'key-exchange': AZURE_NONE + 'Plan for ML-KEM (FIPS 203) and keep the key easy to replace.',
  signature: AZURE_NONE + 'Plan for ML-DSA (FIPS 204), and keep the key type and the algorithm easy to change.',
  unknown: AZURE_NONE + 'Find out what the key is for. ' + AZURE_AES + 'For signatures, plan for ML-DSA (FIPS 204).',
};

/** Advice for keys in Google Cloud KMS. Every option is named on the Google pages "Key purposes and algorithms" and "Cloud KMS release notes", read on 26 December 2026. */
const GOOGLE_DSA = 'add a key version with PQ_SIGN_ML_DSA_65, or PQ_SIGN_SLH_DSA_SHA2_128S as a conservative choice. The purpose of the key stays the same. Everyone who verifies must support the new algorithm.';
const GOOGLE_KEM = 'create a key with the purpose KEY_ENCAPSULATION and ML_KEM_768, ML_KEM_1024 or KEM_XWING to agree on a shared secret, and encrypt the data with AES-256. Google announced these as a preview, so check their status first.';
const GOOGLE_FIXES: Record<Purpose, string> = {
  encryption: 'If only callers of Google Cloud KMS decrypt the data, use a symmetric key (ENCRYPT_DECRYPT). If others send you secrets, ' + GOOGLE_KEM + ' To import keys, use a method that starts with HPKE_KEM_ML_KEM, also a preview.',
  'key-exchange': 'No drop-in replacement. In Google Cloud KMS, ' + GOOGLE_KEM,
  signature: 'In Google Cloud KMS, ' + GOOGLE_DSA,
  unknown: 'Find out what the key is for. For signatures in Google Cloud KMS, ' + GOOGLE_DSA + ' For key exchange, ' + GOOGLE_KEM,
};

const SERVICE_FIXES: Record<Service, Record<Purpose, string>> = { 'AWS KMS': KMS_FIXES, 'Azure Key Vault': AZURE_FIXES, 'Google Cloud KMS': GOOGLE_FIXES };

function severityOf({ purpose, nearPostQuantum }: Detection): Severity {
  return purpose === 'key-exchange' && nearPostQuantum ? 'low' : usualSeverity(purpose);
}

export function toFinding(detection: Detection & { inTests: boolean }): Finding {
  const { family, purpose, service } = detection;
  const severity = severityOf(detection);
  const hybridNote = severity === 'low' ? ' This file also uses a post-quantum key exchange, so this may be one half of a hybrid, which is fine. Please check.' : '';
  return {
    ...detection,
    ruleId: 'ILVES-' + (service ? service.toUpperCase().replaceAll(' ', '') + '-' : '') + family.toUpperCase() + '-' + (purpose === 'unknown' ? 'KEY' : purpose.toUpperCase()),
    severity,
    explanation: (service ? service + ': ' : '') + FAMILY_NAMES[family] + ' ' + EXPLANATIONS[purpose] + hybridNote,
    fix: service ? SERVICE_FIXES[service][purpose] : FIXES[purpose],
    // The code examples make their own keys, which does not help with a key inside a cloud service.
    recipes: service ? [] : recipesFor(detection.file, purpose),
  };
}
