import type { Family, NameKind, Purpose, Service } from './algorithms.ts';

/** Crypto APIs of JavaScript and TypeScript. The patterns match a full name, such as 'crypto.createSign' or 'node-forge.pki.rsa.generateKeyPair'. */

/** Copies of the crypto module of Node.js for browsers and React Native. */
export const NODE_CRYPTO = /^(crypto-browserify|react-native-quick-crypto|react-native-crypto)$/;

/** Calls that always mean one algorithm. */
/** The last item is a setting that names the algorithm itself, so the rule does not apply when it is there. */
export const SCRIPT_FIXED: [RegExp, Family, Purpose, string?][] = [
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
  // The message is also encrypted with a key from ECDH, see RFC 8291.
  [/^web-push\.(sendNotification|generateRequestDetails|encrypt)$/, 'ECDH', 'encryption'],
  // SAML logins are signed with the key in a certificate.
  [/^(@node-saml\/(node-saml|passport-saml)|passport-saml)\.(SAML|Strategy|MultiSamlStrategy)$/, 'Classical', 'signature'],
  [/^@boxyhq\/saml20\.(sign|request|validate|validateSignature|createSAMLResponse)$/, 'Classical', 'signature'],
  [/^@aws-sdk\/cloudfront-signer\.getSigned(Url|Cookies)$/, 'Classical', 'signature'],
  [/^openpgp\.(reformatKey|revokeKey)$/, 'Classical', 'signature'],
  [/^(@[\w-]+\/)?http-signature\.verifySignature$/, 'Classical', 'signature'],
  [/^(@[\w-]+\/)?http-signature\.(sign|signRequest)$/, 'Classical', 'signature', 'algorithm'],
  // Signatures in PDF files.
  [/^@signpdf\/signer-p12\.P12Signer$/, 'RSA', 'signature'],
  [/^@libpdf\/core\.(P12Signer|GoogleKmsSigner)\.create$/, 'Classical', 'signature'],
  // Passkeys with ES256 or RS256, unless the settings have a list of their own.
  [/^fido2-lib\.Fido2Lib$/, 'Classical', 'signature', 'cryptoParams'],

  [/^tweetnacl\.sign(\.(open|detached|detached\.verify|keyPair|keyPair\.fromSecretKey|keyPair\.fromSeed))?$/, 'EdDSA', 'signature'],
  [/^tweetnacl\.(box(\.(open|before|after|open\.after|keyPair|keyPair\.fromSecretKey))?|scalarMult(\.base)?)$/, 'XDH', 'key-exchange'],
  [/^(libsodium[^.]*|sodium-native)\.crypto_sign_ed25519_(pk|sk)_to_curve25519$/, 'XDH', 'key-exchange'],
  [/^(libsodium[^.]*|sodium-native)\.crypto_sign(_(open|detached|verify_detached|keypair|seed_keypair|init|update|final_create|final_verify))?$/, 'EdDSA', 'signature'],
  [/^(libsodium[^.]*|sodium-native)\.crypto_(box_(easy|open_easy|detached|open_detached|seal|seal_open|keypair|seed_keypair|beforenm|easy_afternm|open_easy_afternm)|kx_\w+|scalarmult(_base)?)$/, 'XDH', 'key-exchange'],

  [/^@stablelib\/ed25519\.(generateKeyPair(FromSeed)?|extractPublicKeyFromSecretKey|sign|verify)$/, 'EdDSA', 'signature'],
  [/^(@stablelib\/x25519\.(generateKeyPair(FromSeed)?|scalarMult(Base)?|sharedKey)|@stablelib\/ed25519\.convert\w+|ed2curve\.convert\w+)$/, 'XDH', 'key-exchange'],
  [/^(@hpke\/[\w-]+|hpke-js)\.Dhkem(P256|P384|P521|Secp256k1)\w*$/, 'ECDH', 'key-exchange'],
  [/^(@hpke\/[\w-]+|hpke-js)\.Dhkem(X25519|X448)\w*$/, 'XDH', 'key-exchange'],
  [/^jsencrypt(\.JSEncrypt)?$/, 'RSA', 'unknown'],
  [/^node-forge\.pki\.verifyCertificateChain$/, 'RSA', 'signature'],
  [/^node-forge\.kem\.rsa\.create$/, 'RSA', 'encryption'],
  [/^node-forge\.pkcs12\.(pkcs12FromAsn1|toPkcs12Asn1)$/, 'RSA', 'unknown'],

  // Keys and certificates.
  [/^(rsa-pem-from-mod-exp|pem-jwk\.(pem2jwk|jwk2pem)|rasha\.(generate|import|export)|pem\.(createPrivateKey|createCSR|createCertificate))$/, 'RSA', 'unknown'],
  [/^(eckles\.(generate|import|export)|pem\.createEcparam)$/, 'EC', 'unknown'],
  [/^pem\.createDhparam$/, 'DH', 'key-exchange'],
  [/^(jwk-to-pem|selfsigned\.generate|mkcert\.(createCA|createCert)|sshpk\.(parsePrivateKey|parseKey))$/, 'Classical', 'unknown'],
  [/^sshpk\.create(SelfSigned)?Certificate$/, 'Classical', 'signature'],
  [/^acme-client\.(crypto|forge)\.create(Private|PrivateRsa)Key$/, 'RSA', 'unknown'],
  [/^acme-client\.crypto\.createPrivateEcdsaKey$/, 'EC', 'unknown'],
  [/^acme-client\.(Client|(crypto|forge)\.createCsr)$/, 'Classical', 'signature'],

  // Logins and tokens. Google and GitHub accept only RS256 for these.
  [/^(google-auth-library|googleapis\.google\.auth)\.JWT$/, 'RSA', 'signature'],
  [/^(@octokit\/auth-app\.createAppAuth|universal-github-app-jwt|(octokit|@octokit\/app)\.App)$/, 'RSA', 'signature'],
  [/^@azure\/identity\.ClientCertificateCredential$/, 'RSA', 'signature'],
  [/^apple-signin-auth\.getClientSecret$/, 'ECDSA', 'signature'],
  [/^apple-signin-auth\.verifyIdToken$/, 'RSA', 'signature'],
  [/^jwks-rsa(\.(JwksClient|expressJwtSecret|passportJwtSecret|koaJwtSecret|hapiJwt2Key(Async)?))?$/, 'Classical', 'signature'],
  [/^did-jwt\.ES256K?Signer$/, 'ECDSA', 'signature'],
  [/^did-jwt\.EdDSASigner$/, 'EdDSA', 'signature'],
  [/^paseto\.V1\.(sign|verify)$/, 'RSA', 'signature'],
  [/^paseto\.V[24]\.(sign|verify)$/, 'EdDSA', 'signature'],
  [/^paseto\.V3\.(sign|verify)$/, 'ECDSA', 'signature'],
  // Without a list of its own, this offers ES256, RS256 and others next to ML-DSA.
  [/^@simplewebauthn\/server\.generateRegistrationOptions$/, 'Classical', 'signature', 'supportedAlgorithmIDs'],

  // SAML and XML.
  [/^(samlify|saml2-js)\.(ServiceProvider|IdentityProvider)$/, 'Classical', 'signature'],
  [/^xml-encryption\.(encrypt|decrypt)$/, 'RSA', 'encryption'],

  // Wallets sign with ECDSA on secp256k1.
  [/^(ethers\.(ethers\.)?|@ethersproject\/(wallet|hdnode|signing-key)\.)(Wallet|HDNodeWallet|SigningKey|HDNode)(\.(createRandom|fromPhrase|fromMnemonic|fromSeed|fromEncryptedJson(Sync)?))?$/, 'EC', 'unknown'],
  [/^(ethers\.(ethers\.)?(utils\.)?|@ethersproject\/wallet\.)(verifyMessage|verifyTypedData|recoverAddress|recoverPublicKey)$/, 'ECDSA', 'signature'],
  [/^viem\/accounts\.(privateKeyToAccount|mnemonicToAccount|hdKeyToAccount|generatePrivateKey)$/, 'EC', 'unknown'],
  [/^viem(\/accounts)?\.(sign(Message|Transaction|TypedData|Authorization)?|verify(Message|TypedData|Hash)|recover(Message|TypedData)?(Address|PublicKey))$/, 'ECDSA', 'signature'],
];

/** Methods of objects that these packages make. The object itself is not known, so its name or the method must be clear. */
export const SCRIPT_METHODS: { packages: string[]; member: RegExp; on?: RegExp; family: Family; purpose: Purpose }[] = [
  { packages: ['node-forge'], member: /^(sign|verify)$/, on: /key|cert|csr|^ca$|p7|pkcs7|signed/i, family: 'RSA', purpose: 'signature' },
  { packages: ['node-forge'], member: /^(encrypt|decrypt)$/, on: /key|rsa/i, family: 'RSA', purpose: 'encryption' },
  { packages: ['node-forge'], member: /^addRecipient$/, family: 'RSA', purpose: 'encryption' },
  { packages: ['pkijs'], member: /^(sign|verify)$/, on: /cert|crl|pkcs10|csr|sign|req|resp/i, family: 'Classical', purpose: 'signature' },
  { packages: ['pkijs'], member: /^addRecipientByCertificate$/, family: 'Classical', purpose: 'encryption' },
  { packages: ['jsencrypt'], member: /^(encrypt|decrypt)$/, on: /rsa|crypt|key/i, family: 'RSA', purpose: 'encryption' },
  { packages: ['sshpk'], member: /^create(Sign|Verify)$/, family: 'Classical', purpose: 'signature' },
  { packages: ['openpgp'], member: /^(verifyPrimaryKey|verifyAllUsers|signPrimaryUser|signAllUsers)$/, family: 'Classical', purpose: 'signature' },
  { packages: ['google-auth-library', 'firebase-admin'], member: /^(verifyIdToken|verifySessionCookie|createCustomToken)$/, family: 'RSA', purpose: 'signature' },
];

/** Methods of an object in a variable, by the call that made the object. */
export const SCRIPT_OBJECTS: { made: RegExp; member: RegExp; family: Family; purpose: Purpose }[] = [
  { made: /^node-forge\.pki\.(createCertificat(e|ionRequest)|certificat(e|ionRequest)From(Pem|Asn1))$/, member: /^(sign|verify)$/, family: 'RSA', purpose: 'signature' },
];

/** 'new issuer.Client(settings)' of openid-client checks signed logins. The settings or the login service choose the algorithm. */
export const OPENID_ISSUER = /^openid-client\.Issuer(\.discover)?$/;

/** Settings that turn on signing, whatever their value is. */
export const SCRIPT_PRESENT: { packages: string[]; name: string; family: Family; api: string }[] = [
  { packages: ['nodemailer'], name: 'dkim', family: 'Classical', api: 'nodemailer dkim' },
  { packages: ['@octokit/auth-app'], name: 'authStrategy', family: 'RSA', api: '@octokit/auth-app authStrategy' },
  { packages: ['@azure/msal-node'], name: 'clientCertificate', family: 'RSA', api: '@azure/msal-node clientCertificate' },
];

/** Signing with a key that was made elsewhere. These calls name a hash, and the key decides the algorithm. None of them can use ML-DSA with a hash name. */
export const SCRIPT_SIGNERS = /^crypto\.(createSign|createVerify|Sign|Verify|sign|verify)$/;

/** The key or the message decides whether these use public-key crypto. */
export const SCRIPT_UNKNOWN = /^(openpgp\.(encrypt|decrypt)|xml-crypto\.SignedXml|crypto\.(createPrivateKey|createPublicKey)|@simplewebauthn\/server\.verify(Registration|Authentication)Response|@passwordless-id\/webauthn\.server\.verify(Registration|Authentication)|openid-client\.PrivateKeyJwt|node-jose\.(JWK\.asKey|JWS\.create(Sign|Verify)|JWE\.create(Encrypt|Decrypt)))$/;

/** Signature names of the W3C, as in 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'. */
export const XML_SIGNATURE = /^http:\/\/www\.w3\.org\/\d{4}\/.*#(rsa|ecdsa)-/;
/** Names that mean a public-key algorithm wherever they are written. */
export const SIGNING_NAME = /^([RP]S(256|384|512)|ES(256K?|384|512)|EdDSA|RSA1_5|RSA-OAEP(-(256|384|512))?|ECDH-ES(\+A(128|192|256)KW)?|RSA-SHA(1|256|384|512)|http:\/\/www\.w3\.org\/\d{4}\/.*#(rsa|ecdsa)-\S+)$/;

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
  { api: /^node-jose\.JWK\.createKey$/, arg: 0, kind: 'key' },
  { api: /^(@[\w-]+\/)?http-signature\.(sign|signRequest)$/, arg: 1, prop: 'algorithm', kind: 'signature', optional: true },
  { api: /^http-message-signatures\.create(Signer|Verifier)$/, arg: 1, kind: 'signature' },
  { api: /^@peculiar\/x509\.(X509CertificateGenerator\.create(SelfSigned)?|Pkcs10CertificateRequestGenerator\.create)$/, arg: 0, prop: 'signingAlgorithm.name', kind: 'webcrypto' },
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

/** COSE numbers of classical signatures, as in { alg: -7 }. */
export const COSE_NUMBER = /^-(7|8|35|36|37|38|39|47|257|258|259)$/;

/** Methods of a crypto service that the project wrote itself, and the algorithm names that are clear in their settings. */
export const OWN_CRYPTO = /^(sign|verify|encrypt|decrypt|wrapKey|unwrapKey|deriveKey|deriveBits|generateKey(Pair)?|importKey)$/;
export const CLEAR_NAME = /^(RSA(-OAEP(-256)?|-PSS|SSA-PKCS1-v1_5)?|ECDSA|ECDH|Ed25519|Ed448|X25519|X448)$/i;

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
