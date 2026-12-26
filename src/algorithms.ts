import { POST_QUANTUM_NAME } from './model.ts';

export type Family = 'RSA' | 'DSA' | 'DH' | 'ECDH' | 'ECDSA' | 'EC' | 'EdDSA' | 'XDH' | 'ElGamal';
export type Purpose = 'encryption' | 'key-exchange' | 'signature' | 'unknown';

export interface Algorithm {
  family: Family;
  purpose: Purpose;
  /** The name as written in the code. */
  name: string;
}

/** What a string-based API does with the algorithm name it receives. */
export type NameKind = 'key' | 'cipher' | 'signature' | 'agreement' | 'hash' | 'mac' | 'secret' | 'kem';

const KEY_NAMES: [RegExp, Family, Purpose][] = [
  [/^(RSA|1\.2\.840\.113549\.1\.1\.1)$/i, 'RSA', 'unknown'],
  [/^(RSASSA-?PSS|RSAPSS)$/i, 'RSA', 'signature'],
  [/^(EC|1\.2\.840\.10045\.2\.1)$/i, 'EC', 'unknown'],
  [/^ECDSA$/i, 'ECDSA', 'signature'],
  [/^(ECDH|ECDHC|ECMQV|ECIES)$/i, 'ECDH', 'key-exchange'],
  [/^(DH|DIFFIE-?HELLMAN)$/i, 'DH', 'key-exchange'],
  [/^DSA$/i, 'DSA', 'signature'],
  [/^(EdDSA|Ed25519|Ed448)$/i, 'EdDSA', 'signature'],
  [/^(XDH|X25519|X448)$/i, 'XDH', 'key-exchange'],
  [/^ELGAMAL$/i, 'ElGamal', 'encryption'],
];

/** Returns the quantum-vulnerable algorithm behind a name, or null when there is none. */
export function classifyName(name: string, kind: NameKind): Algorithm | null {
  if (POST_QUANTUM_NAME.test(name)) return null;
  const found = (family: Family, purpose: Purpose): Algorithm => ({ family, purpose, name });
  switch (kind) {
    case 'cipher': {
      const base = name.split('/')[0] ?? '';
      if (/^RSA$/i.test(base)) return found('RSA', 'encryption');
      if (/^ECIES/i.test(base)) return found('ECDH', 'encryption');
      if (/^ELGAMAL$/i.test(base)) return found('ElGamal', 'encryption');
      return null;
    }
    case 'signature': {
      if (/^(EdDSA|Ed25519|Ed448)/i.test(name)) return found('EdDSA', 'signature');
      if (/ECDSA|ECNR/i.test(name)) return found('ECDSA', 'signature');
      if (/RSA/i.test(name)) return found('RSA', 'signature');
      if (/DSA$/i.test(name)) return found('DSA', 'signature');
      return null;
    }
    case 'agreement': {
      if (/^(X25519|X448|XDH)/i.test(name)) return found('XDH', 'key-exchange');
      if (/^EC(DH|CDH|MQV)/i.test(name)) return found('ECDH', 'key-exchange');
      if (/^(DH|DIFFIE-?HELLMAN)/i.test(name)) return found('DH', 'key-exchange');
      return null;
    }
    case 'key': {
      const match = KEY_NAMES.find(([pattern]) => pattern.test(name));
      return match ? found(match[1], match[2]) : null;
    }
    default:
      return null;
  }
}
