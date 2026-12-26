import type { Family, NameKind, Purpose, Service } from './algorithms.ts';

/** Crypto APIs of JavaScript and TypeScript. The patterns match a full name, such as 'crypto.createSign' or 'node-forge.pki.rsa.generateKeyPair'. */

/** Copies of the crypto module of Node.js for browsers and React Native. */
export const NODE_CRYPTO = /^(crypto-browserify|react-native-quick-crypto|react-native-crypto)$/;

/** Calls that always mean one algorithm. */
export const SCRIPT_FIXED: [RegExp, Family, Purpose][] = [
  [/^crypto\.(publicEncrypt|privateDecrypt)$/, 'RSA', 'encryption'],
  [/^crypto\.(privateEncrypt|publicDecrypt)$/, 'RSA', 'signature'],
  [/^crypto\.(createDiffieHellman(Group)?|getDiffieHellman|DiffieHellman(Group)?)$/, 'DH', 'key-exchange'],
  [/^crypto\.(createECDH|ECDH(\.convertKey)?)$/, 'ECDH', 'key-exchange'],
  [/^crypto\.diffieHellman$/, 'Classical', 'key-exchange'],

  [/^node-rsa$/, 'RSA', 'unknown'],
  [/^node-forge\.(pki\.)?rsa\.(generateKeyPair|createKeyPairGenerationState|setPublicKey|setPrivateKey)$/, 'RSA', 'unknown'],
  [/^node-forge\.pki\.(privateKeyFromPem|publicKeyFromPem|decryptRsaPrivateKey|privateKeyFromAsn1|publicKeyFromAsn1)$/, 'RSA', 'unknown'],
  [/^node-forge\.(pki\.)?ed25519\.(generateKeyPair|publicKeyFromPrivateKey|sign|verify)$/, 'EdDSA', 'signature'],

  [/^elliptic\.ec$/, 'EC', 'unknown'],
  [/^elliptic\.eddsa$/, 'EdDSA', 'signature'],
  [/^secp256k1\.(ecdsaSign|ecdsaVerify|ecdsaRecover|sign|verify|recover)$/, 'ECDSA', 'signature'],
  [/^secp256k1\.ecdh$/, 'ECDH', 'key-exchange'],
  [/^secp256k1\.publicKeyCreate$/, 'EC', 'unknown'],
  [/^eccrypto\.(sign|verify)$/, 'ECDSA', 'signature'],
  [/^eccrypto\.(encrypt|decrypt|derive)$/, 'ECDH', 'encryption'],

  [/^@noble\/(curves\/[^.]+\.(ed25519|ed25519ctx|ed25519ph|ed448|ed448ph)|ed25519|ed448)\.(sign|signAsync|verify|verifyAsync|keygen|keygenAsync|getPublicKey|getPublicKeyAsync|utils\.\w+)$/, 'EdDSA', 'signature'],
  [/^@noble\/curves\/[^.]+\.(x25519|x448)\.\w+(\.\w+)*$/, 'XDH', 'key-exchange'],
  [/^@noble\/(curves\/[^.]+\.(secp256k1|schnorr|p256|p384|p521|secp256r1|secp384r1|secp521r1|nistp256)|secp256k1(\.schnorr)?)\.(sign|signAsync|verify|verifyAsync|recoverPublicKey)$/, 'ECDSA', 'signature'],
  [/^@noble\/(curves\/[^.]+\.(secp256k1|p256|p384|p521|secp256r1|secp384r1|secp521r1|nistp256)|secp256k1)\.getSharedSecret$/, 'ECDH', 'key-exchange'],
  [/^@noble\/(curves\/[^.]+\.(secp256k1|schnorr|p256|p384|p521|secp256r1|secp384r1|secp521r1|nistp256)|secp256k1)\.(keygen|getPublicKey|utils\.\w*[Kk]ey\w*)$/, 'EC', 'unknown'],
  [/^openpgp\.(generateKey|readKeys?|readPrivateKeys?)$/, 'Classical', 'unknown'],
  [/^openpgp\.(sign|verify)$/, 'Classical', 'signature'],
  // Web push servers sign with ECDSA on P-256, and nothing else is allowed (RFC 8292).
  [/^web-push\.(generateVAPIDKeys|setVapidDetails|getVapidHeaders|sendNotification|generateRequestDetails)$/, 'ECDSA', 'signature'],
  // SAML logins are signed with the key in a certificate.
  [/^(@node-saml\/(node-saml|passport-saml)|passport-saml)\.(SAML|Strategy|MultiSamlStrategy)$/, 'Classical', 'signature'],
  [/^@boxyhq\/saml20\.(sign|validate|validateSignature|createSAMLResponse)$/, 'Classical', 'signature'],
  [/^@aws-sdk\/cloudfront-signer\.getSigned(Url|Cookies)$/, 'Classical', 'signature'],
  [/^openpgp\.(reformatKey|revokeKey)$/, 'Classical', 'signature'],
  [/^(@[\w-]+\/)?http-signature\.verifySignature$/, 'Classical', 'signature'],

  [/^tweetnacl\.sign(\.(open|detached|detached\.verify|keyPair|keyPair\.fromSecretKey|keyPair\.fromSeed))?$/, 'EdDSA', 'signature'],
  [/^tweetnacl\.(box(\.(open|before|after|open\.after|keyPair|keyPair\.fromSecretKey))?|scalarMult(\.base)?)$/, 'XDH', 'key-exchange'],
  [/^(libsodium[^.]*|sodium-native)\.crypto_sign_ed25519_(pk|sk)_to_curve25519$/, 'XDH', 'key-exchange'],
  [/^(libsodium[^.]*|sodium-native)\.crypto_sign(_(open|detached|verify_detached|keypair|seed_keypair|init|update|final_create|final_verify))?$/, 'EdDSA', 'signature'],
  [/^(libsodium[^.]*|sodium-native)\.crypto_(box_(easy|open_easy|detached|open_detached|seal|seal_open|keypair|seed_keypair|beforenm|easy_afternm|open_easy_afternm)|kx_\w+|scalarmult(_base)?)$/, 'XDH', 'key-exchange'],
];

/** Signing with a key that was made elsewhere. These calls name a hash, and the key decides the algorithm. None of them can use ML-DSA with a hash name. */
export const SCRIPT_SIGNERS = /^crypto\.(createSign|createVerify|Sign|Verify|sign|verify)$/;

/** The key or the message decides whether these use public-key crypto. */
export const SCRIPT_UNKNOWN = /^(openpgp\.(encrypt|decrypt)|xml-crypto\.SignedXml|crypto\.(createPrivateKey|createPublicKey)|@simplewebauthn\/server\.verify(Registration|Authentication)Response)$/;

/** Signature names of the W3C, as in 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'. */
export const XML_SIGNATURE = /^http:\/\/www\.w3\.org\/\d{4}\/.*#(rsa|ecdsa)-/;
/** Names that mean signing with a public-key algorithm wherever they are written. */
export const SIGNING_NAME = /^([RP]S(256|384|512)|ES(256K?|384|512)|EdDSA|RSA-SHA(1|256|384|512)|http:\/\/www\.w3\.org\/\d{4}\/.*#(rsa|ecdsa)-\S+)$/;

export interface ScriptName {
  api: RegExp;
  arg: number;
  /** The property that has the name, when the argument is an object. */
  prop?: string;
  kind: NameKind | 'jwt';
  /** Without a name, the call does not use a quantum-vulnerable algorithm. */
  optional?: boolean;
}

/** Calls that receive the algorithm as text. */
export const SCRIPT_NAMED: ScriptName[] = [
  { api: /^crypto\.generateKeyPair(Sync)?$/, arg: 0, kind: 'key' },

  { api: /^jsonwebtoken\.sign$/, arg: 2, prop: 'algorithm', kind: 'jwt', optional: true },
  { api: /^jsonwebtoken\.verify$/, arg: 2, prop: 'algorithms', kind: 'jwt' },
  { api: /^jose\.(generateKeyPair)$/, arg: 0, kind: 'jwt' },
  { api: /^jose\.(importPKCS8|importSPKI|importX509)$/, arg: 1, kind: 'jwt' },
  { api: /^jose\.importJWK$/, arg: 1, kind: 'jwt' },
  { api: /^jose\.(jwtVerify|compactVerify|flattenedVerify|generalVerify)$/, arg: 2, prop: 'algorithms', kind: 'jwt' },
  { api: /^jose\.(jwtDecrypt|compactDecrypt|flattenedDecrypt|generalDecrypt)$/, arg: 2, prop: 'keyManagementAlgorithms', kind: 'jwt', optional: true },
  { api: /^jose\.JWK\.generate(Sync)?$/, arg: 0, kind: 'key' },
  { api: /^jws\.(sign|createSign)$/, arg: 0, prop: 'header.alg', kind: 'jwt' },
  { api: /^jws\.verify$/, arg: 1, kind: 'jwt' },
  { api: /^jwa$/, arg: 0, kind: 'jwt' },
  { api: /^jwt-simple\.encode$/, arg: 2, kind: 'jwt', optional: true },
  { api: /^jwt-simple\.decode$/, arg: 3, kind: 'jwt', optional: true },
  { api: /^express-jwt(\.expressjwt)?$/, arg: 0, prop: 'algorithms', kind: 'jwt' },
  { api: /^passport-jwt\.Strategy$/, arg: 0, prop: 'algorithms', kind: 'jwt', optional: true },
  { api: /^fast-jwt\.createSigner$/, arg: 0, prop: 'algorithm', kind: 'jwt', optional: true },
  { api: /^fast-jwt\.createVerifier$/, arg: 0, prop: 'algorithms', kind: 'jwt', optional: true },

  { api: /^jsrsasign\.KEYUTIL\.generateKeypair$/, arg: 0, kind: 'key' },
  { api: /^jsrsasign\.(KJUR\.)?crypto\.Signature$/, arg: 0, prop: 'alg', kind: 'signature' },
  { api: /^jsrsasign\.(KJUR\.)?jws\.JWS\.verify$/, arg: 2, kind: 'jwt', optional: true },
  { api: /^ssh2\.utils\.generateKeyPair(Sync)?$/, arg: 0, kind: 'key' },
  { api: /^sshpk\.generatePrivateKey$/, arg: 0, kind: 'key' },
  { api: /^jsrsasign\.(KJUR\.)?jws\.JWS\.sign$/, arg: 0, kind: 'jwt', optional: true },
];

/** Web Crypto methods and the arguments that name an algorithm, as text or as { name }. */
export const WEB_CRYPTO: Record<string, number[]> = {
  generateKey: [0], importKey: [2], sign: [0], verify: [0], encrypt: [0], decrypt: [0], deriveKey: [0], deriveBits: [0], wrapKey: [3], unwrapKey: [3, 4], digest: [0],
};

const JWT_LIBRARIES = ['jsonwebtoken', 'jose', 'jws', 'express-jwt', 'koa-jwt', 'passport-jwt', 'fast-jwt', '@nestjs/jwt', '@nestjs/passport', '@fastify/jwt', 'jwks-rsa', 'openid-client', 'oidc-provider', 'node-jose', 'jsrsasign', '@auth/core', 'next-auth', 'hono/jwt'];
const AWS_KMS = ['@aws-sdk/client-kms', 'aws-sdk', 'aws-cdk-lib'];
const AZURE_KEYS = ['@azure/keyvault-keys'];

export interface ScriptMember {
  /** The file must import one of these, because the object that has the method is not known. Null when the value is clear enough without. */
  packages: string[] | null;
  member: RegExp;
  kind: NameKind | 'jwt';
  api: string;
}

/** Methods whose first argument has the name, or an object with 'alg' or 'algorithm'. */
export const SCRIPT_MEMBERS: ScriptMember[] = [
  { packages: ['jose'], member: /^(setProtectedHeader|setUnprotectedHeader)$/, kind: 'jwt', api: 'jose' },
  { packages: AZURE_KEYS, member: /^(sign|signData|verify|verifyData|encrypt|decrypt|wrapKey|unwrapKey)$/, kind: 'azure', api: 'Azure Key Vault' },
];

/** Azure methods with the key type in the name, and createKey(name, keyType). */
export const AZURE_CREATE: Record<string, [Family, Purpose]> = { createRsaKey: ['RSA', 'unknown'], createEcKey: ['EC', 'unknown'] };
export const AZURE_PACKAGES = AZURE_KEYS;

/** Properties such as { algorithm: 'RS256' }, in a file that uses one of these packages. */
export const SCRIPT_PROPERTIES: ScriptMember[] = [
  { packages: JWT_LIBRARIES, member: /^(alg|algorithms?|keyManagementAlgorithms|\w+_signed_response_alg)$/, kind: 'jwt', api: 'JWT' },
  { packages: AWS_KMS, member: /^(KeySpec|keySpec|CustomerMasterKeySpec|KeyPairSpec|SigningAlgorithm|(Source|Destination)?EncryptionAlgorithm|KeyAgreementAlgorithm|WrappingAlgorithm|WrappingKeySpec)$/, kind: 'kms', api: 'AWS KMS' },
  { packages: ['@google-cloud/kms'], member: /^(algorithm|importMethod)$/, kind: 'google', api: 'Google Cloud KMS' },
  // Passkeys: { type: 'public-key', alg: -7 }.
  { packages: null, member: /^(alg|supportedAlgorithmIDs|publicKeyAlgorithm)$/, kind: 'cose', api: 'WebAuthn' },
];

/** Packages whose constants, such as KeySpec.RSA_2048, name a key type or an algorithm. */
export const SCRIPT_CLOUD: Partial<Record<Service, string[]>> = { 'AWS KMS': AWS_KMS, 'Azure Key Vault': AZURE_KEYS, 'Google Cloud KMS': ['@google-cloud/kms'] };
