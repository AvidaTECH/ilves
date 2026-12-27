import { classifyName, type Family, type NameKind, type Purpose } from './algorithms.ts';
import { POST_QUANTUM_NAME } from './model.ts';
import { classifyJwtConstant, type FixedApi } from './rules.ts';

/**
 * Crypto APIs of Go, by import path without the version, so 'jwt/v5' and 'jwt/v4' share their rules. A name such as 'PrivateKey.Sign' is a method.
 * The standard library was checked with 'go doc' of Go 1.27.4 and the other modules on pkg.go.dev, on 26 December 2026.
 */
type Known = Pick<FixedApi, 'family' | 'purpose' | 'service'>;
type Row = [RegExp, Family, Purpose];

const ED25519: Row[] = [[/^(GenerateKey|NewKeyFromSeed|Sign|SignPh|SignWithCtx|Verify\w*|PrivateKey\.Sign)$/, 'EdDSA', 'signature']];
const OPENPGP: Row[] = [
  [/^(NewEntity|ReadEntity|ReadKeyRing|ReadArmoredKeyRing)$/, 'Classical', 'unknown'],
  [/^(Sign|(Armored)?DetachSign(Text)?|Check(Armored)?DetachedSignature(AndHash)?|VerifyDetachedSignature(AndHash)?|Entity\.SignIdentity)$/, 'Classical', 'signature'],
  [/^Encrypt(Text)?(Split)?$/, 'Classical', 'encryption'],
];
const JWT: Row[] = [
  [/^ParseRSA(Private|Public)KeyFromPEM(WithPassword)?$/, 'RSA', 'signature'],
  [/^ParseEC(Private|Public)KeyFromPEM$/, 'ECDSA', 'signature'],
  [/^ParseEd(Private|Public)KeyFromPEM$/, 'EdDSA', 'signature'],
];

/** Google Tink. The functions make a template for new keys, or the parameters of a key. */
const TINK = ['github.com/tink-crypto/tink-go/', 'github.com/google/tink/go/'];
const TINK_KEY = /^New(Parameters|PrivateKey\w*|PublicKey)$/;
const TINK_ROWS: Record<string, Row[]> = {
  signature: [
    [/^ECDSA\w+Template$/, 'ECDSA', 'signature'],
    [/^ED25519\w+Template$/, 'EdDSA', 'signature'],
    [/^RSA_SSA_\w+Template$/, 'RSA', 'signature'],
  ],
  hybrid: [
    [/^(ECIES|DHKEM_P)\w+Template$/, 'ECDH', 'key-exchange'],
    [/^DHKEM_X25519\w+Template$/, 'XDH', 'key-exchange'],
  ],
  jwt: [
    [/^(Raw)?ES\d+Template$/, 'ECDSA', 'signature'],
    [/^(Raw)?[RP]S\d+_\w+Template$/, 'RSA', 'signature'],
  ],
  'signature/ecdsa': [[TINK_KEY, 'ECDSA', 'signature']],
  'signature/ed25519': [[TINK_KEY, 'EdDSA', 'signature']],
  'signature/rsassapkcs1': [[TINK_KEY, 'RSA', 'signature']],
  'signature/rsassapss': [[TINK_KEY, 'RSA', 'signature']],
  'hybrid/ecies': [[TINK_KEY, 'ECDH', 'key-exchange']],
};

/** Functions and methods that always mean one algorithm. */
const FIXED: Record<string, Row[]> = {
  ...Object.fromEntries(TINK.flatMap((tink) => Object.entries(TINK_ROWS).map(([pkg, rows]) => [tink + pkg, rows]))),
  'crypto/rsa': [
    [/^Generate(MultiPrime)?Key$/, 'RSA', 'unknown'],
    [/^(Encrypt|Decrypt)(OAEP|PKCS1v15)\w*$|^PrivateKey\.Decrypt$/, 'RSA', 'encryption'],
    [/^(Sign|Verify)(PKCS1v15|PSS)$|^PrivateKey\.Sign$/, 'RSA', 'signature'],
  ],
  'crypto/ecdsa': [
    [/^(GenerateKey|Sign(ASN1)?|Verify(ASN1)?|ParseRawPrivateKey|ParseUncompressedPublicKey|PrivateKey\.Sign)$/, 'ECDSA', 'signature'],
    [/^(PrivateKey|PublicKey)\.ECDH$/, 'ECDH', 'key-exchange'],
  ],
  'crypto/ecdh': [
    [/^X25519$|^X25519\.(GenerateKey|NewPrivateKey|NewPublicKey)$|^X25519Key\.ECDH$/, 'XDH', 'key-exchange'],
    [/^P(256|384|521)$|^PrivateKey\.ECDH$|^Curve\.(GenerateKey|NewPrivateKey|NewPublicKey)$/, 'ECDH', 'key-exchange'],
  ],
  'crypto/ed25519': ED25519,
  'crypto/dsa': [[/^(GenerateKey|GenerateParameters|Sign|Verify)$/, 'DSA', 'signature']],
  'crypto/elliptic': [[/^(P224|P256|P384|P521|GenerateKey)$/, 'EC', 'unknown']],
  'crypto/x509': [
    [/^(Parse|Marshal)PKCS1(Private|Public)Key$/, 'RSA', 'unknown'],
    [/^(Parse|Marshal)ECPrivateKey$/, 'EC', 'unknown'],
  ],
  'crypto/hpke': [[/^(DHKEM|NewDHKEMPrivateKey|NewDHKEMPublicKey)$/, 'ECDH', 'key-exchange']],

  'golang.org/x/crypto/ed25519': ED25519,
  'golang.org/x/crypto/curve25519': [[/^(X25519|ScalarMult|ScalarBaseMult)$/, 'XDH', 'key-exchange']],
  'golang.org/x/crypto/nacl/box': [[/^(GenerateKey|Seal|Open|SealAnonymous|OpenAnonymous|Precompute)$/, 'XDH', 'key-exchange']],
  'golang.org/x/crypto/nacl/sign': [[/^(GenerateKey|Sign|Open)$/, 'EdDSA', 'signature']],
  'golang.org/x/crypto/ssh': [[/^ParseDSAPrivateKey$/, 'DSA', 'signature']],
  'golang.org/x/crypto/openpgp': OPENPGP,
  // Keys of Google service accounts and of the Oracle cloud are RSA keys.
  'golang.org/x/oauth2/google': [[/^(JWTConfigFromJSON|JWTAccessTokenSourceFromJSON|JWTAccessTokenSourceWithScope)$/, 'RSA', 'signature']],
  'github.com/oracle/oci-go-sdk/common': [[/^PrivateKeyFromBytes(WithPassword)?$/, 'RSA', 'signature']],
  // Passkeys. Without a list of its own, the library asks for ES256 and RS256 too.
  'github.com/go-webauthn/webauthn/webauthn': [[/^New$/, 'Classical', 'signature']],
  'github.com/golang-jwt/jwt': JWT,
  'github.com/dgrijalva/jwt-go': JWT,

  'github.com/decred/dcrd/dcrec/secp256k1': [
    [/^(GeneratePrivateKey(FromRand)?|NewPrivateKey|PrivKeyFromBytes|NewPublicKey|ParsePubKey)$/, 'EC', 'unknown'],
    [/^GenerateSharedSecret$/, 'ECDH', 'key-exchange'],
  ],
  'github.com/decred/dcrd/dcrec/secp256k1/ecdsa': [[/^(Sign|SignCompact|RecoverCompact|Signature\.Verify)$/, 'ECDSA', 'signature']],
  'github.com/btcsuite/btcd/btcec': [
    [/^(NewPrivateKey|PrivKeyFromBytes|PrivKeyFromScalar|NewPublicKey|ParsePubKey)$/, 'EC', 'unknown'],
    [/^GenerateSharedSecret$/, 'ECDH', 'key-exchange'],
  ],
  'github.com/btcsuite/btcd/btcec/ecdsa': [[/^(Sign|SignCompact|RecoverCompact|Signature\.Verify)$/, 'ECDSA', 'signature']],
  // Schnorr signatures on secp256k1 have the same weakness as ECDSA.
  'github.com/btcsuite/btcd/btcec/schnorr': [[/^(Sign|Signature\.Verify)$/, 'EC', 'signature']],
  'github.com/ethereum/go-ethereum/crypto': [
    [/^(GenerateKey|HexToECDSA|ToECDSA(Unsafe)?|LoadECDSA|UnmarshalPubkey|DecompressPubkey)$/, 'EC', 'unknown'],
    [/^(Sign|Ecrecover|SigToPub|VerifySignature)$/, 'ECDSA', 'signature'],
  ],
  'github.com/cloudflare/circl/dh/x25519': [[/^(KeyGen|Shared)$/, 'XDH', 'key-exchange']],
  'github.com/cloudflare/circl/dh/x448': [[/^(KeyGen|Shared)$/, 'XDH', 'key-exchange']],
  'github.com/cloudflare/circl/sign/ed25519': ED25519,
  'github.com/cloudflare/circl/sign/ed448': ED25519,
};

/** Types whose values are made by hand, as in 'rsa.PublicKey{N: n, E: e}'. */
const CREATED: Record<string, Row[]> = {
  'crypto/rsa': [[/^(PrivateKey|PublicKey)$/, 'RSA', 'unknown']],
  'crypto/ecdsa': [[/^(PrivateKey|PublicKey)$/, 'ECDSA', 'signature']],
  'crypto/dsa': [[/^(PrivateKey|PublicKey)$/, 'DSA', 'signature']],
  'golang.org/x/oauth2/jwt': [[/^Config$/, 'RSA', 'signature']],
  // Account keys and certificates of ACME servers such as Let's Encrypt.
  'golang.org/x/crypto/acme': [[/^Client$/, 'Classical', 'signature']],
  'golang.org/x/crypto/acme/autocert': [[/^Manager$/, 'Classical', 'signature']],
};

const KMS: Row[] = [
  [/^(CustomerMaster|DataKeyPair|Wrapping)?(Key)?SpecRsa\d+$/, 'RSA', 'unknown'],
  [/^(CustomerMaster|DataKeyPair|Wrapping)?(Key)?SpecEccNistEdwards25519$/, 'EdDSA', 'signature'],
  [/^(CustomerMaster|DataKeyPair|Wrapping)?(Key)?Spec(Ecc\w+|Sm2)$/, 'EC', 'unknown'],
  [/^SigningAlgorithmSpecRsassa\w+$/, 'RSA', 'signature'],
  [/^SigningAlgorithmSpec(Ecdsa\w+|Sm2dsa)$/, 'ECDSA', 'signature'],
  [/^SigningAlgorithmSpecEd25519\w+$/, 'EdDSA', 'signature'],
  [/^(Encryption)?AlgorithmSpecRsa(es|AesKeyWrap)\w+$/, 'RSA', 'encryption'],
  [/^(Encryption)?AlgorithmSpecSm2pke$/, 'EC', 'encryption'],
  [/^KeyAgreementAlgorithmSpecEcdh$/, 'ECDH', 'key-exchange'],
];
const JWT_METHODS: Row[] = [
  [/^SigningMethod(RSA(PSS)?|[RP]S(256|384|512))$/, 'RSA', 'signature'],
  [/^SigningMethod(ECDSA|ES(256|384|512))$/, 'ECDSA', 'signature'],
  [/^SigningMethodEd(DSA|25519)$/, 'EdDSA', 'signature'],
];
const KMS_1 = 'github.com/aws/aws-sdk-go/service/kms';
const KMS_2 = 'github.com/aws/aws-sdk-go-v2/service/kms/types';

/** Constants that name an algorithm. */
const CONSTANTS: Record<string, Row[]> = {
  'crypto/x509': [
    [/^(MD2|MD5|SHA\d+)WithRSA(PSS)?$/, 'RSA', 'signature'],
    [/^DSAWithSHA\d+$/, 'DSA', 'signature'],
    [/^ECDSAWithSHA\d+$/, 'ECDSA', 'signature'],
    [/^PureEd25519$/, 'EdDSA', 'signature'],
  ],
  'crypto/tls': [
    [/^CurveP(256|384|521)$|^TLS_ECDHE_\w+$/, 'ECDH', 'key-exchange'],
    [/^X25519$/, 'XDH', 'key-exchange'],
    [/^TLS_RSA_WITH_\w+$/, 'RSA', 'encryption'],
    [/^(PKCS1|PSS)WithSHA\d+$/, 'RSA', 'signature'],
    [/^ECDSAWith\w+$/, 'ECDSA', 'signature'],
    [/^Ed25519$/, 'EdDSA', 'signature'],
  ],
  'golang.org/x/crypto/ssh': [
    [/^(KeyAlgo|CertAlgo|SigAlgo|CertSigAlgo)RSA\w*$/, 'RSA', 'signature'],
    [/^(Insecure)?(KeyAlgo|CertAlgo)DSA\w*$/, 'DSA', 'signature'],
    [/^(KeyAlgo|CertAlgo)(SK)?ECDSA\w*$/, 'ECDSA', 'signature'],
    [/^(KeyAlgo|CertAlgo)(SK)?ED25519\w*$/, 'EdDSA', 'signature'],
    [/^(Insecure)?KeyExchangeDH\w+$/, 'DH', 'key-exchange'],
    [/^KeyExchangeECDH\w+$/, 'ECDH', 'key-exchange'],
    [/^KeyExchangeCurve25519$/, 'XDH', 'key-exchange'],
  ],
  'github.com/golang-jwt/jwt': JWT_METHODS,
  'github.com/dgrijalva/jwt-go': JWT_METHODS,
  'github.com/tink-crypto/tink-go/hybrid/hpke': [
    [/^DHKEM_P(256|384|521)_\w+$/, 'ECDH', 'key-exchange'],
    [/^DHKEM_X25519_\w+$/, 'XDH', 'key-exchange'],
  ],
  'github.com/cloudflare/circl/hpke': [
    [/^KEM_P(256|384|521)_HKDF_SHA\d+$/, 'ECDH', 'key-exchange'],
    [/^KEM_X(25519|448)_HKDF_SHA\d+$/, 'XDH', 'key-exchange'],
  ],
};

/** go-jose, and copies of it that call themselves 'jose'. */
const JOSE = /\/(go-)?jose$/;
const WEBAUTHN = 'github.com/go-webauthn/webauthn/protocol/webauthncose';
const JWA = 'github.com/lestrrat-go/jwx/jwa';
const KMSPB = ['cloud.google.com/go/kms/apiv1/kmspb', 'google.golang.org/genproto/googleapis/cloud/kms/v1'];
const AZKEYS = 'github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys';
const CLOUDKMS = 'google.golang.org/api/cloudkms/v1';

/** The import path without its major version, and the name after it. */
export function splitApi(api: string): { pkg: string; name: string } {
  const slash = api.lastIndexOf('/');
  const version = /^\.v\d+(?=\.)/.exec(api.slice(api.indexOf('.', slash + 1)))?.[0].length ?? 0;
  const dot = api.indexOf('.', slash + 1) + version;
  const known = api.slice(0, dot);
  // Here the version is a part of the name.
  const pkg = known === CLOUDKMS || known === KMSPB[1] ? known : known.replace(/\/v\d+(?=\/|$)/, '').replace(/\.v\d+$/, '');
  return { pkg, name: api.slice(dot + 1) };
}

const row = (rows: Row[] | undefined, name: string): Known | null => {
  const found = rows?.find(([pattern]) => pattern.test(name));
  return found ? { family: found[1], purpose: found[2] } : null;
};
const rowsOf = (table: Record<string, Row[]>, pkg: string): Row[] | undefined => (Object.hasOwn(table, pkg) ? table[pkg] : undefined);

export function goFixed(api: string): Known | null {
  const { pkg, name } = splitApi(api);
  return row(rowsOf(FIXED, pkg), name);
}

export function goCreated(type: string): Known | null {
  const { pkg, name } = splitApi(type);
  return row(rowsOf(CREATED, pkg), name);
}

export function goConstant(api: string): Known | null {
  const { pkg, name } = splitApi(api);
  if (POST_QUANTUM_NAME.test(name)) return null;
  if (pkg === WEBAUTHN) return /^Alg/.test(name) ? classifyJwtConstant(name.replace(/^Alg(ESP(?=\d)|RS1$)?/, (_, start: string | undefined) => (start === 'ESP' ? 'ES' : start === 'RS1' ? 'RSA_SHA1' : ''))) : null;
  if (JOSE.test(pkg) || pkg === JWA) return /^X(25519|448)$/.test(name) ? { family: 'XDH', purpose: 'key-exchange' } : classifyJwtConstant(name.replace(/^EdDSAEd/, 'Ed'));
  if (pkg === KMS_1 || pkg === KMS_2) {
    const found = row(KMS, name);
    return found && { ...found, service: 'AWS KMS' };
  }
  if (KMSPB.includes(pkg)) return classifyName(name.replace(/^(CryptoKeyVersion|ImportJob)_/, ''), 'google');
  const azure = pkg === AZKEYS ? /^(KeyType|SignatureAlgorithm|EncryptionAlgorithm|JSONWebKeyWrapAlgorithm|KeyEncryptionAlgorithm)(\w+)$/.exec(name)?.[2] : undefined;
  return azure ? classifyName(azure, 'azure') : row(rowsOf(CONSTANTS, pkg), name);
}

/** True for a constant that these rules can read, also when it is not quantum-vulnerable, such as HS256. */
export const isGoCryptoConstant = (api: string): boolean => {
  const { pkg } = splitApi(api);
  return JOSE.test(pkg) || pkg === WEBAUTHN || pkg === JWA || pkg === KMS_1 || pkg === KMS_2 || pkg === AZKEYS || KMSPB.includes(pkg) || /(golang-jwt\/jwt|jwt-go)$/.test(pkg);
};

export interface GoName {
  api: RegExp;
  arg: number;
  kind: NameKind | 'jwt';
}

/** Calls that receive the algorithm as text. */
export const GO_NAMED: GoName[] = [
  { api: /^github\.com\/cloudflare\/circl\/kem\/schemes\.ByName$/, arg: 0, kind: 'kem' },
  { api: /^github\.com\/cloudflare\/circl\/sign\/schemes\.ByName$/, arg: 0, kind: 'signature' },
  { api: /\/(golang-jwt\/jwt|jwt-go)\.(GetSigningMethod|WithValidMethods)$/, arg: 0, kind: 'jwt' },
  { api: /\/(go-)?jose\.(SignatureAlgorithm|KeyAlgorithm)$/, arg: 0, kind: 'jwt' },
  { api: /\/jwx\/jwa\.(SignatureAlgorithm|KeyEncryptionAlgorithm|LookupSignatureAlgorithm|LookupKeyEncryptionAlgorithm|KeyAlgorithmFrom)$/, arg: 0, kind: 'jwt' },
  { api: /^github\.com\/aws\/aws-sdk-go-v2\/service\/kms\/types\.(KeySpec|CustomerMasterKeySpec|DataKeyPairSpec|WrappingKeySpec|SigningAlgorithmSpec|EncryptionAlgorithmSpec|AlgorithmSpec|KeyAgreementAlgorithmSpec)$/, arg: 0, kind: 'kms' },
];

/** Calls that receive the algorithm as a constant or inside a key. A constant is reported where it is written, so only an unknown one is listed. */
export const GO_SIGNERS: { api: RegExp; prop?: string }[] = [
  { api: /\/(go-)?jose\.NewSigner$/, prop: 'Algorithm' },
  { api: /\/(golang-jwt\/jwt|jwt-go)\.(New|NewWithClaims)$/ },
];

/** Fields that take a name as text, in the request types of cloud services and in the settings of SSH. */
export const GO_SETTINGS: { type: RegExp; name: RegExp; kind: NameKind; api: string }[] = [
  { type: /^github\.com\/aws\/aws-sdk-go(-v2)?\/service\/kms\./, name: /^(KeySpec|CustomerMasterKeySpec|KeyPairSpec|SigningAlgorithm|EncryptionAlgorithm|(Source|Destination)EncryptionAlgorithm|KeyAgreementAlgorithm|WrappingAlgorithm|WrappingKeySpec)$/, kind: 'kms', api: 'AWS KMS' },
  { type: /^golang\.org\/x\/crypto\/ssh\.(Client|Server)?Config$/, name: /^(KeyExchanges|HostKeyAlgorithms|PublicKeyAuthAlgorithms|Ciphers|MACs)$/, kind: 'ssh', api: 'ssh.Config' },
  { type: /^google\.golang\.org\/api\/cloudkms\/v1\./, name: /^(Algorithm|ImportMethod)$/, kind: 'google', api: 'Google Cloud KMS' },
];

/** Types of keys. Null means that the key is not quantum-vulnerable. */
const KEYS: Record<string, Family | null> = {
  'crypto/rsa': 'RSA', 'crypto/ecdsa': 'ECDSA', 'crypto/ed25519': 'EdDSA', 'golang.org/x/crypto/ed25519': 'EdDSA', 'crypto/dsa': 'DSA', 'crypto/ecdh': 'ECDH', 'crypto/mldsa': null,
};

/** The family of a key type such as 'crypto/rsa.PrivateKey'. Undefined when the type is not a key. */
export function goKey(type: string): Family | null | undefined {
  if (type === 'crypto/ecdh.X25519Key') return 'XDH';
  const { pkg, name } = splitApi(type);
  return /^(Private|Public)Key$/.test(name) && Object.hasOwn(KEYS, pkg) ? KEYS[pkg] : undefined;
}

/** Calls where the type of the key decides. With 'quiet', an unknown key is not listed, because the call that made the key is. */
export const GO_KEY_ARGUMENTS: { api: RegExp; arg: number; purpose: Purpose; quiet?: boolean }[] = [
  { api: /^crypto\/x509\.CreateCertificate$/, arg: 4, purpose: 'signature' },
  { api: /^crypto\/x509\.CreateCertificateRequest$/, arg: 2, purpose: 'signature' },
  { api: /^crypto\/x509\.CreateRevocationList$/, arg: 3, purpose: 'signature' },
  { api: /^crypto\/x509\.Certificate\.CreateCRL$/, arg: 1, purpose: 'signature' },
  { api: /^crypto\/x509\.(MarshalPKCS8PrivateKey|MarshalPKIXPublicKey)$/, arg: 0, purpose: 'unknown', quiet: true },
  { api: /^golang\.org\/x\/crypto\/ocsp\.CreateResponse$/, arg: 3, purpose: 'signature' },
  { api: /^crypto\.SignMessage$/, arg: 0, purpose: 'signature' },
  { api: /^golang\.org\/x\/crypto\/ssh\.NewSignerFromKey$/, arg: 0, purpose: 'signature' },
  { api: /^golang\.org\/x\/crypto\/ssh\.NewPublicKey$/, arg: 0, purpose: 'unknown', quiet: true },
];

/** The key or the data decides. All of these can also be ML-DSA in current versions, or no public-key crypto at all. */
export const GO_UNKNOWN = /^(crypto\/hpke\.NewKEM|github\.com\/(tink-crypto\/tink-go|google\/tink\/go)\/((signature|jwt)\.New(Signer|Verifier)|hybrid\.NewHybrid(En|De)crypt)(WithConfig)?|crypto\.(Signer|MessageSigner)\.(Sign|SignMessage)|crypto\.Decrypter\.Decrypt|crypto\/x509\.(Parse(PKCS8PrivateKey|PKIXPublicKey|Certificates?|CertificateRequest|RevocationList)|Certificate\.(Verify|CheckSignature|CheckSignatureFrom)|(CertificateRequest|RevocationList)\.CheckSignature(From)?)|golang\.org\/x\/crypto\/ocsp\.ParseResponse(ForCert)?|golang\.org\/x\/crypto\/ssh\.(Parse(Raw)?PrivateKey(WithPassphrase)?|ParseAuthorizedKey|ParsePublicKey|ParseKnownHosts)|(golang\.org\/x\/crypto|github\.com\/ProtonMail\/go-crypto)\/openpgp\.ReadMessage|github\.com\/ProtonMail\/go-crypto\/openpgp\.(NewEntity|Read(Entity|KeyRing|ArmoredKeyRing)|Sign|(Armored)?DetachSign(Text)?|(Check(Armored)?|Verify)DetachedSignature(AndHash)?|Encrypt(Text)?(Split)?))$/;

const list = (types: Record<string, string>, prefix = ''): [string, string][] => Object.entries(types).map(([name, type]) => [prefix + name, type]);
const ED = (pkg: string): [string, string][] => list({ GenerateKey: pkg + '.PublicKey,' + pkg + '.PrivateKey', NewKeyFromSeed: pkg + '.PrivateKey', 'PrivateKey.Public': pkg + '.PublicKey' }, pkg + '.');
const PGP = (pkg: string): [string, string][] => list({ NewEntity: pkg + '.Entity', ReadEntity: pkg + '.Entity' }, pkg + '.');

/** The types of results and fields that these packages have, by function, method or field. Several results are separated by commas. */
export const GO_TYPES = new Map<string, string>([
  ...list({ GenerateKey: 'crypto/rsa.PrivateKey', GenerateMultiPrimeKey: 'crypto/rsa.PrivateKey', 'PrivateKey.Public': 'crypto/rsa.PublicKey', 'PrivateKey.PublicKey': 'crypto/rsa.PublicKey' }, 'crypto/rsa.'),
  ...list({ GenerateKey: 'crypto/ecdsa.PrivateKey', ParseRawPrivateKey: 'crypto/ecdsa.PrivateKey', ParseUncompressedPublicKey: 'crypto/ecdsa.PublicKey', 'PrivateKey.Public': 'crypto/ecdsa.PublicKey', 'PrivateKey.PublicKey': 'crypto/ecdsa.PublicKey', 'PrivateKey.ECDH': 'crypto/ecdh.PrivateKey', 'PublicKey.ECDH': 'crypto/ecdh.PublicKey' }, 'crypto/ecdsa.'),
  ...list({ P256: 'crypto/ecdh.Curve', P384: 'crypto/ecdh.Curve', P521: 'crypto/ecdh.Curve', X25519: 'crypto/ecdh.X25519', 'PrivateKey.PublicKey': 'crypto/ecdh.PublicKey', 'PrivateKey.Public': 'crypto/ecdh.PublicKey', 'Curve.GenerateKey': 'crypto/ecdh.PrivateKey', 'Curve.NewPrivateKey': 'crypto/ecdh.PrivateKey', 'Curve.NewPublicKey': 'crypto/ecdh.PublicKey', 'X25519.GenerateKey': 'crypto/ecdh.X25519Key', 'X25519.NewPrivateKey': 'crypto/ecdh.X25519Key', 'X25519.NewPublicKey': 'crypto/ecdh.PublicKey', 'X25519Key.PublicKey': 'crypto/ecdh.PublicKey' }, 'crypto/ecdh.'),
  ...list({ GenerateKey: 'crypto/mldsa.PrivateKey', NewPrivateKey: 'crypto/mldsa.PrivateKey', NewPublicKey: 'crypto/mldsa.PublicKey', 'PrivateKey.Public': 'crypto/mldsa.PublicKey', 'PrivateKey.PublicKey': 'crypto/mldsa.PublicKey' }, 'crypto/mldsa.'),
  ...ED('crypto/ed25519'), ...ED('golang.org/x/crypto/ed25519'), ...ED('github.com/cloudflare/circl/sign/ed25519'), ...ED('github.com/cloudflare/circl/sign/ed448'),
  ...list({ ParsePKCS1PrivateKey: 'crypto/rsa.PrivateKey', ParsePKCS1PublicKey: 'crypto/rsa.PublicKey', ParseECPrivateKey: 'crypto/ecdsa.PrivateKey', ParseCertificate: 'crypto/x509.Certificate', ParseCertificates: 'crypto/x509.Certificate', ParseCertificateRequest: 'crypto/x509.CertificateRequest', ParseRevocationList: 'crypto/x509.RevocationList' }, 'crypto/x509.'),
  ...list({ Dial: 'crypto/tls.Conn', DialWithDialer: 'crypto/tls.Conn', 'Conn.ConnectionState': 'crypto/tls.ConnectionState', 'ConnectionState.PeerCertificates': 'crypto/x509.Certificate' }, 'crypto/tls.'),
  ['net/http.Request.TLS', 'crypto/tls.ConnectionState'],
  ...['github.com/golang-jwt/jwt', 'github.com/dgrijalva/jwt-go'].flatMap((pkg) => list({ ParseRSAPrivateKeyFromPEM: 'crypto/rsa.PrivateKey', ParseRSAPublicKeyFromPEM: 'crypto/rsa.PublicKey', ParseECPrivateKeyFromPEM: 'crypto/ecdsa.PrivateKey', ParseECPublicKeyFromPEM: 'crypto/ecdsa.PublicKey' }, pkg + '.')),
  ...PGP('golang.org/x/crypto/openpgp'), ...PGP('github.com/ProtonMail/go-crypto/openpgp'),
  ...['github.com/decred/dcrd/dcrec/secp256k1/ecdsa', 'github.com/btcsuite/btcd/btcec/ecdsa', 'github.com/btcsuite/btcd/btcec/schnorr'].flatMap((pkg) => list({ Sign: pkg + '.Signature', ParseSignature: pkg + '.Signature', ParseDERSignature: pkg + '.Signature', NewSignature: pkg + '.Signature' }, pkg + '.')),
  ...list({ GenerateKey: 'crypto/ecdsa.PrivateKey', HexToECDSA: 'crypto/ecdsa.PrivateKey', ToECDSA: 'crypto/ecdsa.PrivateKey', LoadECDSA: 'crypto/ecdsa.PrivateKey', UnmarshalPubkey: 'crypto/ecdsa.PublicKey', DecompressPubkey: 'crypto/ecdsa.PublicKey', SigToPub: 'crypto/ecdsa.PublicKey' }, 'github.com/ethereum/go-ethereum/crypto.'),
]);
