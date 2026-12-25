import type { Family, Purpose } from './algorithms.ts';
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

function severityOf(detection: Detection): Severity {
  if (detection.purpose === 'key-exchange' && detection.nearPostQuantum) return 'low';
  return detection.purpose === 'encryption' || detection.purpose === 'key-exchange' ? 'high' : 'medium';
}

export function toFinding(detection: Detection & { inTests: boolean }): Finding {
  const { family, purpose } = detection;
  const severity = severityOf(detection);
  const hybridNote = severity === 'low' ? ' This file also uses a post-quantum algorithm, so this may be one half of a hybrid, which is fine. Please check.' : '';
  return {
    ...detection,
    ruleId: 'ILVES-' + family.toUpperCase() + '-' + (purpose === 'unknown' ? 'KEY' : purpose.toUpperCase()),
    severity,
    explanation: FAMILY_NAMES[family] + ' ' + EXPLANATIONS[purpose] + hybridNote,
    fix: FIXES[purpose],
    recipes: recipesFor(detection.file, purpose),
  };
}
