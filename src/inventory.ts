import type { NameKind } from './algorithms.ts';
import type { Platform } from './model.ts';
import { JWT_CONSTANTS, type ConstantRule, type NamedApi } from './rules.ts';

/** Crypto that Shor's algorithm does not break. It is only listed with --all-crypto and never changes the findings or the grade. */
export type Primitive = 'hash' | 'mac' | 'block-cipher' | 'stream-cipher' | 'kdf' | 'kem' | 'signature';

export interface OtherAlgorithm {
  family: string;
  primitive: Primitive;
  /** Not safe today, even without a quantum computer. */
  weak: boolean;
}

/** Name kinds that never hold a quantum-vulnerable algorithm. */
export const OTHER_KINDS = new Set<NameKind>(['hash', 'mac', 'secret']);

// The order matters: a matched part of a name is not matched again, so DESede is not also DES.
const PATTERNS: [RegExp, string, Primitive, 'weak'?][] = [
  [/ML[-_]?KEM|KYBER/i, 'ML-KEM', 'kem'],
  [/ML[-_]?DSA|DILITHIUM/i, 'ML-DSA', 'signature'],
  [/SLH[-_]?DSA|SPHINCS/i, 'SLH-DSA', 'signature'],
  [/PBKDF2/i, 'PBKDF2', 'kdf'],
  [/BCRYPT/i, 'bcrypt', 'kdf'],
  [/SCRYPT/i, 'scrypt', 'kdf'],
  [/ARGON2/i, 'Argon2', 'kdf'],
  [/HKDF/i, 'HKDF', 'kdf'],
  [/HMAC/i, 'HMAC', 'mac'],
  [/CMAC/i, 'CMAC', 'mac'],
  [/GMAC/i, 'GMAC', 'mac'],
  [/CHACHA(20)?([-_]?POLY1305)?/i, 'ChaCha20', 'stream-cipher'],
  [/POLY1305/i, 'Poly1305', 'mac'],
  [/DES[-_]?EDE|TRIPLE[-_]?DES|3DES/i, '3DES', 'block-cipher', 'weak'],
  [/DES/i, 'DES', 'block-cipher', 'weak'],
  [/AES|RIJNDAEL/i, 'AES', 'block-cipher'],
  [/RC4|ARCFOUR/i, 'RC4', 'stream-cipher', 'weak'],
  [/RC2/i, 'RC2', 'block-cipher', 'weak'],
  [/BLOWFISH/i, 'Blowfish', 'block-cipher', 'weak'],
  [/TWOFISH/i, 'Twofish', 'block-cipher'],
  [/CAMELLIA/i, 'Camellia', 'block-cipher'],
  [/SALSA20/i, 'Salsa20', 'stream-cipher'],
  [/SM4/i, 'SM4', 'block-cipher'],
  [/SM3/i, 'SM3', 'hash'],
  [/MD5/i, 'MD5', 'hash', 'weak'],
  [/MD4/i, 'MD4', 'hash', 'weak'],
  [/MD2/i, 'MD2', 'hash', 'weak'],
  [/RIPEMD[-_]?(128|160|256|320)?/i, 'RIPEMD', 'hash'],
  [/WHIRLPOOL/i, 'Whirlpool', 'hash'],
  [/BLAKE[23]/i, 'BLAKE', 'hash'],
  [/SHA[-_]?3(?!84)|SHAKE|KECCAK/i, 'SHA-3', 'hash'],
  [/SHA[-_]?(224|256|384|512)|SHA[-_]?2(?!\d)/i, 'SHA-2', 'hash'],
  [/SHA[-_]?1(?!\d)|^SHA$|SHA(?=with)/i, 'SHA-1', 'hash', 'weak'],
];

/** Every algorithm in a name: 'PBKDF2WithHmacSHA256' has three. */
export function classifyOther(name: string): OtherAlgorithm[] {
  const found: OtherAlgorithm[] = [];
  let rest = name;
  for (const [pattern, family, primitive, weak] of PATTERNS) {
    const next = rest.replace(pattern, '|');
    if (next !== rest) found.push({ family, primitive, weak: weak === 'weak' });
    rest = next;
  }
  return found;
}

/** Reads names such as HS256, A256GCM, RS256 and HmacSha256. */
export function classifyOtherConstant(name: string): OtherAlgorithm[] {
  const jose = /^(HS|RS|PS|ES)(256|384|512)K?$/.exec(name);
  if (jose) return classifyOther(jose[1] === 'HS' ? 'HmacSHA256' : 'SHA256');
  if (/^A(128|192|256)(GCM|KW|CBC)/i.test(name)) return classifyOther(/HS\d/.test(name) ? 'AES HmacSHA256' : 'AES');
  // The default key of AWS KMS is an AES-256 key, and so is the one of Google Cloud KMS. Azure calls its AES keys 'oct'.
  if (/^(SYMMETRIC_DEFAULT|GOOGLE_?SYMMETRIC_?ENCRYPTION|OCT(_?HSM)?)$/i.test(name)) return classifyOther('AES');
  return classifyOther(name);
}

const JCA = ['java.security', 'javax.crypto'];
const BC_NET = ['Org.BouncyCastle'];
const NET = ['System.Security.Cryptography'];

/** For 'arg', -1 is the last argument. */
export const OTHER_NAMED_APIS: Record<Platform, NamedApi[]> = {
  jvm: [
    { type: 'MessageDigest', member: 'getInstance', packages: JCA, arg: 0, kind: 'hash' },
    { type: 'Mac', member: 'getInstance', packages: JCA, arg: 0, kind: 'mac' },
    { type: 'KeyGenerator', member: 'getInstance', packages: JCA, arg: 0, kind: 'secret' },
    { type: 'SecretKeyFactory', member: 'getInstance', packages: JCA, arg: 0, kind: 'secret' },
    { type: 'SecretKeySpec', member: 'new', packages: JCA, arg: -1, kind: 'secret' },
  ],
  dotnet: [
    { type: 'HashAlgorithm', member: 'Create', packages: NET, arg: 0, kind: 'hash' },
    { type: 'HMAC', member: 'Create', packages: NET, arg: 0, kind: 'mac' },
    { type: 'SymmetricAlgorithm', member: 'Create', packages: NET, arg: 0, kind: 'secret' },
    { type: 'DigestUtilities', member: 'GetDigest', packages: BC_NET, arg: 0, kind: 'hash' },
    { type: 'DigestUtilities', member: 'CalculateDigest', packages: BC_NET, arg: 0, kind: 'hash' },
    { type: 'MacUtilities', member: 'GetMac', packages: BC_NET, arg: 0, kind: 'mac' },
    { type: 'GeneratorUtilities', member: 'GetKeyGenerator', packages: BC_NET, arg: 0, kind: 'secret' },
    { type: 'ParameterUtilities', member: 'CreateKeyParameter', packages: BC_NET, arg: 0, kind: 'secret' },
  ],
  node: [
    { type: 'crypto', member: 'createHash', packages: ['crypto'], arg: 0, kind: 'hash' },
    { type: 'crypto', member: 'hash', packages: ['crypto'], arg: 0, kind: 'hash' },
    { type: 'crypto', member: 'createHmac', packages: ['crypto'], arg: 0, kind: 'mac' },
    { type: 'crypto', member: 'createCipheriv', packages: ['crypto'], arg: 0, kind: 'secret' },
    { type: 'crypto', member: 'createDecipheriv', packages: ['crypto'], arg: 0, kind: 'secret' },
  ],
  go: [],
};

/** A helper that returns one of the types below must be in a file that uses these packages: 'Mac' can also be a network address. */
export const OTHER_PACKAGES: Record<Platform, string[]> = { jvm: JCA, dotnet: [...NET, ...BC_NET], node: ['crypto'], go: [] };

export const OTHER_RETURNED_KIND: Record<Platform, Record<string, NameKind>> = {
  jvm: { MessageDigest: 'hash', Mac: 'mac', KeyGenerator: 'secret', SecretKeyFactory: 'secret' },
  dotnet: { HashAlgorithm: 'hash', IDigest: 'hash', IMac: 'mac', SymmetricAlgorithm: 'secret' },
  node: {},
  go: {},
};

/** A type whose name, or whose 'means' text, says which algorithm it is. */
interface OtherType {
  packages: string[];
  means: string;
}

const types = (packages: string[], entries: [string, string][]): [string, OtherType][] => entries.flatMap(([names, means]) => names.split(' ').map((name): [string, OtherType] => [name, { packages, means }]));

const BOUNCY_CASTLE: [string, string][] = [
  ['md2digest', 'MD2'],
  ['md4digest', 'MD4'],
  ['md5digest', 'MD5'],
  ['sha1digest', 'SHA-1'],
  ['sha224digest sha256digest sha384digest sha512digest sha512tdigest', 'SHA-256'],
  ['sha3digest shakedigest keccakdigest', 'SHA3'],
  ['ripemd128digest ripemd160digest ripemd256digest ripemd320digest', 'RIPEMD'],
  ['whirlpooldigest', 'WHIRLPOOL'],
  ['sm3digest', 'SM3'],
  ['blake2bdigest blake2sdigest blake3digest', 'BLAKE2'],
  ['aesengine aesfastengine aeslightengine', 'AES'],
  ['desengine', 'DES'],
  ['desedeengine', '3DES'],
  ['rc2engine', 'RC2'],
  ['rc4engine', 'RC4'],
  ['blowfishengine', 'BLOWFISH'],
  ['twofishengine', 'TWOFISH'],
  ['camelliaengine', 'CAMELLIA'],
  ['sm4engine', 'SM4'],
  ['salsa20engine xsalsa20engine', 'SALSA20'],
  ['chachaengine chacha7539engine chacha20poly1305', 'CHACHA20'],
  ['hmac', 'HMAC'],
  ['cmac', 'CMAC'],
  ['gmac', 'GMAC'],
  ['poly1305', 'POLY1305'],
  ['pkcs5s2parametersgenerator', 'PBKDF2'],
  ['hkdfbytesgenerator', 'HKDF'],
  ['argon2bytesgenerator', 'ARGON2'],
  ['mlkemkeypairgenerator mlkemgenerator mlkemextractor mlkemencapsulator mlkemdecapsulator', 'ML-KEM'],
  ['mldsakeypairgenerator mldsasigner hashmldsasigner', 'ML-DSA'],
  ['slhdsakeypairgenerator slhdsasigner hashslhdsasigner', 'SLH-DSA'],
];

/** Constructors, keyed by lower-case type name. */
export const OTHER_CONSTRUCTORS: Record<Platform, Map<string, OtherType>> = {
  jvm: new Map([
    ...types(['org.bouncycastle'], BOUNCY_CASTLE),
    ...types(['org.springframework.security'], [
      ['bcryptpasswordencoder', 'BCRYPT'],
      ['pbkdf2passwordencoder', 'PBKDF2'],
      ['scryptpasswordencoder', 'SCRYPT'],
      ['argon2passwordencoder', 'ARGON2'],
    ]),
    ...types(['com.nimbusds.jose'], [
      ['macsigner macverifier', 'HMAC'],
      ['aesencrypter aesdecrypter', 'AES'],
    ]),
    ...types(['com.azure.security.keyvault.keys'], [['createoctkeyoptions', 'AES']]),
  ]),
  dotnet: new Map([
    ...types(BC_NET, BOUNCY_CASTLE),
    ...types(NET, [
      ['aesmanaged aescng aescryptoserviceprovider aesgcm aesccm rijndaelmanaged', 'AES'],
      ['tripledescryptoserviceprovider tripledescng', '3DES'],
      ['descryptoserviceprovider', 'DES'],
      ['rc2cryptoserviceprovider', 'RC2'],
      ['chacha20poly1305', 'CHACHA20'],
      ['md5cryptoserviceprovider md5cng', 'MD5'],
      ['sha1managed sha1cryptoserviceprovider sha1cng', 'SHA-1'],
      ['sha256managed sha256cryptoserviceprovider sha256cng sha384managed sha384cryptoserviceprovider sha384cng sha512managed sha512cryptoserviceprovider sha512cng', 'SHA-256'],
      ['hmacmd5', 'HMAC MD5'],
      ['hmacsha1', 'HMAC SHA-1'],
      ['hmacsha256 hmacsha384 hmacsha512', 'HMAC SHA-256'],
      ['hmacsha3_256 hmacsha3_384 hmacsha3_512', 'HMAC SHA3'],
      ['rfc2898derivebytes', 'PBKDF2'],
    ]),
    ...types(['Azure.Security.KeyVault.Keys'], [['createoctkeyoptions', 'AES']]),
  ]),
  node: new Map(),
  go: new Map(),
};

/** Static calls, keyed by type. An empty member list means any member. */
export const OTHER_STATIC: Record<Platform, Map<string, OtherType & { members: string[] }>> = {
  jvm: statics([
    ['org.springframework.security', 'BCryptPasswordEncoder PasswordEncoderFactories', 'BCRYPT', 'createDelegatingPasswordEncoder'],
    ['org.springframework.security', 'Pbkdf2PasswordEncoder', 'PBKDF2', 'defaultsForSpringSecurity_v5_5 defaultsForSpringSecurity_v5_8'],
    ['org.springframework.security', 'SCryptPasswordEncoder', 'SCRYPT', 'defaultsForSpringSecurity_v4_1 defaultsForSpringSecurity_v5_8'],
    ['org.springframework.security', 'Argon2PasswordEncoder', 'ARGON2', 'defaultsForSpringSecurity_v5_2 defaultsForSpringSecurity_v5_8'],
    ['org.springframework.security', 'Encryptors', 'AES', 'stronger standard delux text queryableText'],
    ['org.springframework.security org.mindrot.jbcrypt org.bouncycastle', 'BCrypt', 'BCRYPT', 'hashpw checkpw generate'],
    ['org.bouncycastle', 'SCrypt', 'SCRYPT', 'generate'],
  ]),
  dotnet: statics([
    ['System.Security.Cryptography', 'Aes', 'AES', 'Create'],
    ['System.Security.Cryptography', 'Rijndael', 'AES', 'Create'],
    ['System.Security.Cryptography', 'TripleDES', '3DES', 'Create'],
    ['System.Security.Cryptography', 'DES', 'DES', 'Create'],
    ['System.Security.Cryptography', 'RC2', 'RC2', 'Create'],
    ['System.Security.Cryptography', 'MD5', 'MD5', ''],
    ['System.Security.Cryptography', 'SHA1', 'SHA-1', ''],
    ['System.Security.Cryptography', 'SHA256 SHA384 SHA512', 'SHA-256', ''],
    ['System.Security.Cryptography', 'SHA3_256 SHA3_384 SHA3_512 Shake128 Shake256', 'SHA3', ''],
    ['System.Security.Cryptography', 'HMACMD5', 'HMAC MD5', ''],
    ['System.Security.Cryptography', 'HMACSHA1', 'HMAC SHA-1', ''],
    ['System.Security.Cryptography', 'HMACSHA256 HMACSHA384 HMACSHA512', 'HMAC SHA-256', ''],
    ['System.Security.Cryptography', 'Rfc2898DeriveBytes', 'PBKDF2', 'Pbkdf2'],
    ['System.Security.Cryptography', 'HKDF', 'HKDF', ''],
    ['System.Security.Cryptography', 'MLKem', 'ML-KEM', ''],
    ['System.Security.Cryptography', 'MLDsa', 'ML-DSA', ''],
    ['System.Security.Cryptography', 'SlhDsa', 'SLH-DSA', ''],
    ['Microsoft.AspNetCore.Cryptography', 'KeyDerivation', 'PBKDF2', 'Pbkdf2'],
    ['BCrypt.Net', 'BCrypt', 'BCRYPT', 'HashPassword Verify EnhancedHashPassword EnhancedVerify'],
  ]),
  node: statics([
    ['crypto', 'crypto', 'PBKDF2', 'pbkdf2 pbkdf2Sync'],
    ['bcrypt', 'bcrypt', 'BCRYPT', 'hash hashSync compare compareSync'],
    ['bcryptjs', 'bcryptjs', 'BCRYPT', 'hash hashSync compare compareSync'],
    ['argon2', 'argon2', 'ARGON2', 'hash verify'],
    ['crypto-js', 'AES', 'AES', 'encrypt decrypt'],
    ['crypto-js', 'TripleDES', '3DES', 'encrypt decrypt'],
    ['crypto-js', 'DES', 'DES', 'encrypt decrypt'],
    ['crypto-js', 'RC4', 'RC4', 'encrypt decrypt'],
  ]),
  go: new Map(),
};

function statics(entries: [string, string, string, string][]): Map<string, OtherType & { members: string[] }> {
  return new Map(entries.flatMap(([packages, names, means, members]) => names.split(' ').map((name): [string, OtherType & { members: string[] }] => [name, { packages: packages.split(' '), means, members: members.split(' ').filter(Boolean) }])));
}

/** Libraries where the method name says the algorithm, such as DigestUtils.md5Hex and Algorithm.HMAC256. */
export const NAMED_BY_MEMBER: Record<Platform, { type: string; packages: string[] }[]> = {
  jvm: [
    { type: 'DigestUtils', packages: ['org.apache.commons.codec'] },
    { type: 'Hashing', packages: ['com.google.common.hash'] },
    { type: 'Algorithm', packages: ['com.auth0.jwt'] },
  ],
  dotnet: [],
  node: [{ type: 'crypto-js', packages: ['crypto-js'] }],
  go: [],
};

export const OTHER_CONSTANTS: Record<Platform, ConstantRule[]> = {
  jvm: [
    ...JWT_CONSTANTS.jvm,
    { holder: 'ENC', packages: ['io.jsonwebtoken'] },
    { holder: 'MacAlgorithm', packages: ['org.springframework.security.oauth2.jose'] },
    { holder: 'EncryptionMethod', packages: ['com.nimbusds.jose'] },
    { holder: 'ContentEncryptionAlgorithmIdentifiers', packages: ['org.jose4j'] },
    { holder: 'HmacAlgorithms', packages: ['org.apache.commons.codec'] },
    { holder: 'SecretKeyFactoryAlgorithm', packages: ['org.springframework.security'] },
  ],
  dotnet: [...JWT_CONSTANTS.dotnet, { holder: 'JweEncryption', packages: ['Jose'] }, { holder: 'HashAlgorithmName', packages: NET }],
  node: [],
  go: [],
};

const X = 'golang.org/x/crypto/';

const CIRCL = 'github.com/cloudflare/circl/';
const TINK = 'github.com/tink-crypto/tink-go/';

/** Go functions and constants by import path, and what they mean. An empty text means that the name says it. Checked with 'go doc' of Go 1.27.4 and on pkg.go.dev. */
const GO_OTHER: Record<string, [RegExp, string][]> = {
  crypto: [[/^(MD[45]|SHA|RIPEMD|BLAKE)/, '']],
  'crypto/tls': [[/^TLS_/, '']],
  'crypto/aes': [[/^NewCipher$/, 'AES']],
  'crypto/des': [[/^NewCipher$/, 'DES'], [/^NewTripleDESCipher$/, '3DES']],
  'crypto/rc4': [[/^NewCipher$/, 'RC4']],
  'crypto/md5': [[/^(New|Sum)$/, 'MD5']],
  'crypto/sha1': [[/^(New|Sum)$/, 'SHA1']],
  'crypto/sha256': [[/^(New|Sum)/, 'SHA256']],
  'crypto/sha512': [[/^(New|Sum)/, 'SHA512']],
  'crypto/sha3': [[/^(New|Sum)/, 'SHA3']],
  'crypto/hmac': [[/^New$/, 'HMAC']],
  'crypto/hkdf': [[/^(Key|Extract|Expand)$/, 'HKDF']],
  'crypto/pbkdf2': [[/^Key$/, 'PBKDF2']],
  'crypto/mlkem': [[/^(Generate|New)/, 'ML-KEM']],
  'crypto/mldsa': [[/^(GenerateKey|New|Verify)/, 'ML-DSA']],
  'crypto/hpke': [[/^MLKEM/, 'ML-KEM'], [/^AES/, 'AES'], [/^ChaCha/, 'CHACHA20']],
  [X + 'bcrypt']: [[/^(GenerateFromPassword|CompareHashAndPassword)$/, 'BCRYPT']],
  [X + 'scrypt']: [[/^Key$/, 'SCRYPT']],
  [X + 'argon2']: [[/^(ID)?Key$/, 'ARGON2']],
  [X + 'chacha20poly1305']: [[/^New/, 'CHACHA20']],
  [X + 'hkdf']: [[/^(New|Extract|Expand)$/, 'HKDF']],
  [X + 'pbkdf2']: [[/^Key$/, 'PBKDF2']],
  [X + 'sha3']: [[/^(New|Sum)/, 'SHA3']],
  [X + 'blake2b']: [[/^(New|Sum)/, 'BLAKE2']],
  [X + 'blake2s']: [[/^(New|Sum)/, 'BLAKE2']],
  [X + 'md4']: [[/^New$/, 'MD4']],
  [X + 'ripemd160']: [[/^New$/, 'RIPEMD160']],
  [X + 'blowfish']: [[/^New/, 'BLOWFISH']],
  [X + 'twofish']: [[/^NewCipher$/, 'TWOFISH']],
  [X + 'ssh']: [[/^((Insecure)?(Cipher|HMAC)|(Insecure)?KeyExchange|(KeyAlgo|CertAlgo)MLDSA|FingerprintLegacyMD5$)/, '']],
  ...Object.fromEntries([512, 768, 1024].map((size): [string, [RegExp, string][]] => [CIRCL + 'kem/mlkem/mlkem' + size, [[/^(GenerateKeyPair|NewKeyFromSeed|Scheme)$/, 'ML-KEM']]])),
  ...Object.fromEntries([44, 65, 87].map((size): [string, [RegExp, string][]] => [CIRCL + 'sign/mldsa/mldsa' + size, [[/^(GenerateKey|NewKeyFromSeed|SignTo|Verify|Scheme)$/, 'ML-DSA']]])),
  [CIRCL + 'kem/hybrid']: [[/KYBER|MLKEM/i, 'ML-KEM']],
  [CIRCL + 'hpke']: [[/^KEM_X25519_KYBER|^KEM_XWING$/, 'ML-KEM'], [/^AEAD_/, '']],
  ...Object.fromEntries(['aead', 'daead', 'mac', 'prf', 'streamingaead'].map((pkg): [string, [RegExp, string][]] => [TINK + pkg, [[/KeyTemplate$/, '']]])),
  [TINK + 'hybrid']: [[/Template$/, '']],
  [TINK + 'signature/mldsa']: [[/^New(Parameters|PrivateKey|PublicKey)/, 'ML-DSA']],
  [TINK + 'hybrid/hpke']: [[/^ML_KEM|^X_WING$/, 'ML-KEM']],
};

export function classifyGoCall(pkg: string, name: string): OtherAlgorithm[] {
  const means = Object.hasOwn(GO_OTHER, pkg) ? GO_OTHER[pkg]?.find(([pattern]) => pattern.test(name))?.[1] : undefined;
  return means === undefined ? [] : classifyOther(means || name);
}
