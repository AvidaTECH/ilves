import { POST_QUANTUM_NAME } from './model.ts';

/** 'Classical' is used when the key decides between RSA, DSA and elliptic curves, but it can only be one of them. */
export type Family = 'RSA' | 'DSA' | 'DH' | 'ECDH' | 'ECDSA' | 'EC' | 'EdDSA' | 'XDH' | 'ElGamal' | 'Classical';
export type Purpose = 'encryption' | 'key-exchange' | 'signature' | 'unknown';

export interface Algorithm {
  family: Family;
  purpose: Purpose;
  /** The name as written in the code. */
  name: string;
  service?: Service;
}

/** A cloud service that holds the key. It needs other fix advice than crypto in the code itself. */
export type Service = 'AWS KMS' | 'Azure Key Vault' | 'Google Cloud KMS';

/** What a string-based API does with the algorithm name it receives. */
export type NameKind = 'key' | 'cipher' | 'signature' | 'agreement' | 'hash' | 'mac' | 'secret' | 'kem' | 'kms' | 'azure' | 'google' | 'webcrypto' | 'cose' | 'ssh' | 'tls';

const KEY_NAMES: [RegExp, Family, Purpose][] = [
  [/^(RSA|1\.2\.840\.113549\.1\.1\.1)$/i, 'RSA', 'unknown'],
  [/^(RSASSA-?PSS|RSA-?PSS)$/i, 'RSA', 'signature'],
  [/^(EC|1\.2\.840\.10045\.2\.1)$/i, 'EC', 'unknown'],
  [/^ECDSA$/i, 'ECDSA', 'signature'],
  [/^(ECDH|ECDHC|ECMQV|ECIES)$/i, 'ECDH', 'key-exchange'],
  [/^(DH|DIFFIE-?HELLMAN)$/i, 'DH', 'key-exchange'],
  [/^DSA$/i, 'DSA', 'signature'],
  [/^(EdDSA|Ed25519|Ed448)$/i, 'EdDSA', 'signature'],
  [/^(XDH|X25519|X448)$/i, 'XDH', 'key-exchange'],
  [/^ELGAMAL$/i, 'ElGamal', 'encryption'],
];

/** Key specs and algorithms of AWS KMS, checked against the AWS SDK for Java 2.61.7 and for .NET 4.1.101. SM2 is an elliptic-curve algorithm. */
const KMS_NAMES: [RegExp, Family, Purpose][] = [
  [/^RSA_\d{4}$/, 'RSA', 'unknown'],
  [/^RSASSA_/, 'RSA', 'signature'],
  [/^(RSAES_|RSA_AES_KEY_WRAP)/, 'RSA', 'encryption'],
  [/^(ECC_NIST_EDWARDS25519$|ED25519_)/, 'EdDSA', 'signature'],
  [/^(ECC_|SM2$)/, 'EC', 'unknown'],
  [/^(ECDSA_|SM2_?DSA$)/, 'ECDSA', 'signature'],
  [/^SM2_?PKE$/, 'EC', 'encryption'],
  [/^ECDH$/, 'ECDH', 'key-exchange'],
];

/** Key types and algorithms of Azure Key Vault, in upper case without - and _. Checked against azure-security-keyvault-keys 4.13.2 for Java and Azure.Security.KeyVault.Keys 4.11.0 for .NET. */
const AZURE_NAMES: [RegExp, Family, Purpose][] = [
  [/^RSA(HSM)?$/, 'RSA', 'unknown'],
  [/^EC(HSM)?$/, 'EC', 'unknown'],
  [/^[RP]S(256|384|512)$/, 'RSA', 'signature'],
  [/^ES(256K?|384|512)$/, 'ECDSA', 'signature'],
  [/^RSA(15|OAEP(256)?)$/, 'RSA', 'encryption'],
  [/^(CKM)?RSAAESKEYWRAP(256|384)?$/, 'RSA', 'encryption'],
];

/** Key algorithms and import methods of Google Cloud KMS, in upper case without _. Checked against google/cloud/kms/v1/resources.proto on 26 December 2026. */
const GOOGLE_NAMES: [RegExp, Family, Purpose][] = [
  [/^RSASIGN/, 'RSA', 'signature'],
  [/^RSA(DECRYPT)?OAEP/, 'RSA', 'encryption'],
  [/^ECSIGNED25519$/, 'EdDSA', 'signature'],
  [/^ECSIGN/, 'ECDSA', 'signature'],
];

/** Algorithm names of the Web Crypto API, from the W3C document and its Secure Curves addition. */
const WEBCRYPTO_NAMES: [RegExp, Family, Purpose][] = [
  [/^(RSASSA-PKCS1-V1_5|RSA-PSS)$/i, 'RSA', 'signature'],
  [/^(RSA-OAEP|RSAES-PKCS1-V1_5)$/i, 'RSA', 'encryption'],
  [/^ECDSA$/i, 'ECDSA', 'signature'],
  [/^ECDH$/i, 'ECDH', 'key-exchange'],
  [/^(NODE-)?(EDDSA|ED25519|ED448)$/i, 'EdDSA', 'signature'],
  [/^(X25519|X448)$/i, 'XDH', 'key-exchange'],
];

/** Algorithm numbers of passkeys and security keys, from the IANA list 'COSE Algorithms'. ML-DSA is -48 to -50. */
const COSE_NUMBERS: [RegExp, Family, Purpose][] = [
  [/^-(7|9|35|36|47|51|52)$/, 'ECDSA', 'signature'],
  [/^-(8|19|53)$/, 'EdDSA', 'signature'],
  [/^-(37|38|39|257|258|259|65535)$/, 'RSA', 'signature'],
];

/** Names in the SSH protocol, from RFC 4253, 5656, 8332, 8709 and 8731. */
const SSH_NAMES: [RegExp, Family, Purpose][] = [
  [/^diffie-hellman-group/, 'DH', 'key-exchange'],
  [/^ecdh-sha2-/, 'ECDH', 'key-exchange'],
  [/^curve(25519|448)-/, 'XDH', 'key-exchange'],
  [/^(ssh-rsa|rsa-sha2-)/, 'RSA', 'signature'],
  [/^(sk-)?ecdsa-sha2-/, 'ECDSA', 'signature'],
  [/^(sk-)?ssh-ed(25519|448)/, 'EdDSA', 'signature'],
  [/^ssh-dss/, 'DSA', 'signature'],
];

/** Cipher suites and curves in the settings of OpenSSL and Node.js. Without ECDHE or DHE in the name, a cipher suite sends the key with RSA. '!' leaves a cipher suite out. */
const TLS_NAMES: [RegExp, Family, Purpose][] = [
  [/(^|\+)k?(ECDHE|EECDH|ECDH)\b|^TLS_ECDHE?_|^(P-?(256|384|521)|prime256v1|secp(256|384|521)r1)$/i, 'ECDH', 'key-exchange'],
  [/^\+?k?(DHE|EDH|DH)\b|^TLS_DHE?_/i, 'DH', 'key-exchange'],
  [/^X(25519|448)$/i, 'XDH', 'key-exchange'],
  [/^\+?k?RSA(\+|$)|^TLS_RSA_WITH_|^(AES|CAMELLIA)\d+-\w*-?SHA\d*$|^DES-CBC3-SHA$/i, 'RSA', 'encryption'],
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
      // A cipher such as RSA/ECB/PKCS1Padding, from a list that also has signature names.
      if (/^RSA\/[^/]+\//i.test(name)) return null;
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
    case 'kem':
      if (/^HPKE_KEM_X/i.test(name)) return found('XDH', 'key-exchange');
      return /^(DHKEM|HPKE_KEM_P)/i.test(name) ? found('ECDH', 'key-exchange') : null;
    case 'tls': {
      const match = TLS_NAMES.find(([pattern]) => pattern.test(name));
      return match ? found(match[1], match[2]) : null;
    }
    case 'ssh': {
      const match = SSH_NAMES.find(([pattern]) => pattern.test(name));
      return match ? found(match[1], match[2]) : null;
    }
    case 'key': {
      const match = KEY_NAMES.find(([pattern]) => pattern.test(name));
      return match ? found(match[1], match[2]) : null;
    }
    case 'kms': {
      const match = KMS_NAMES.find(([pattern]) => pattern.test(name));
      return match ? { ...found(match[1], match[2]), service: 'AWS KMS' } : null;
    }
    case 'webcrypto': {
      const match = WEBCRYPTO_NAMES.find(([pattern]) => pattern.test(name));
      return match ? found(match[1], match[2]) : null;
    }
    case 'cose': {
      const match = COSE_NUMBERS.find(([pattern]) => pattern.test(name));
      return match ? found(match[1], match[2]) : null;
    }
    case 'azure': {
      const plain = name.toUpperCase().replace(/[-_]/g, '');
      const match = AZURE_NAMES.find(([pattern]) => pattern.test(plain));
      return match ? { ...found(match[1], match[2]), service: 'Azure Key Vault' } : null;
    }
    case 'google': {
      const plain = name.toUpperCase().replaceAll('_', '');
      const match = GOOGLE_NAMES.find(([pattern]) => pattern.test(plain));
      return match ? { ...found(match[1], match[2]), service: 'Google Cloud KMS' } : null;
    }
    default:
      return null;
  }
}
