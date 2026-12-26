import type { Family, NameKind, Purpose, Service } from './algorithms.ts';
import type { Platform } from './model.ts';

/** An API that receives the algorithm as text, such as Signature.getInstance("SHA256withRSA"). */
export interface NamedApi {
  type: string;
  member: string;
  packages: string[];
  arg: number;
  kind: NameKind;
}

/** A type, member or constant that always means one algorithm. */
export interface FixedApi {
  packages: string[];
  family: Family;
  purpose: Purpose;
  /** Set when a cloud service holds the key. */
  service?: Service;
}

const JCA = ['java.security', 'javax.crypto'];
const BC_JAVA = ['org.bouncycastle'];
const NIMBUS = ['com.nimbusds.jose'];
const BC_NET = ['Org.BouncyCastle'];
const NET = ['System.Security.Cryptography'];
const AZURE_JAVA = ['com.azure.security.keyvault.keys'];
const AZURE_NET = ['Azure.Security.KeyVault.Keys'];
/** Google Cloud KMS for Java and .NET. The second package of each is the older REST library, which takes names as text. */
export const GOOGLE_PACKAGES = ['com.google.cloud.kms.v1', 'com.google.api.services.cloudkms', 'Google.Cloud.Kms.V1', 'Google.Apis.CloudKMS'];
/** Azure types that hold constants and can also be made from text. */
const AZURE_TYPES = ['KeyType', 'SignatureAlgorithm', 'EncryptionAlgorithm', 'KeyWrapAlgorithm', 'SecureKeyWrapAlgorithm', 'KeyExportEncryptionAlgorithm'];

export const NAMED_APIS: Record<Platform, NamedApi[]> = {
  jvm: [
    { type: 'KeyPairGenerator', member: 'getInstance', packages: JCA, arg: 0, kind: 'key' },
    { type: 'KeyFactory', member: 'getInstance', packages: JCA, arg: 0, kind: 'key' },
    { type: 'Signature', member: 'getInstance', packages: JCA, arg: 0, kind: 'signature' },
    { type: 'Cipher', member: 'getInstance', packages: JCA, arg: 0, kind: 'cipher' },
    { type: 'KeyAgreement', member: 'getInstance', packages: JCA, arg: 0, kind: 'agreement' },
    { type: 'KEM', member: 'getInstance', packages: JCA, arg: 0, kind: 'kem' },
    { type: 'JcaContentSignerBuilder', member: 'new', packages: BC_JAVA, arg: 0, kind: 'signature' },
    ...AZURE_TYPES.map((type): NamedApi => ({ type, member: 'fromString', packages: AZURE_JAVA, arg: 0, kind: 'azure' })),
    { type: 'CryptoKeyVersionAlgorithm', member: 'valueOf', packages: GOOGLE_PACKAGES, arg: 0, kind: 'google' },
    { type: 'ImportMethod', member: 'valueOf', packages: GOOGLE_PACKAGES, arg: 0, kind: 'google' },
  ],
  dotnet: [
    { type: 'AsymmetricAlgorithm', member: 'Create', packages: NET, arg: 0, kind: 'key' },
    { type: 'SignerUtilities', member: 'GetSigner', packages: BC_NET, arg: 0, kind: 'signature' },
    { type: 'SignerUtilities', member: 'InitSigner', packages: BC_NET, arg: 0, kind: 'signature' },
    { type: 'GeneratorUtilities', member: 'GetKeyPairGenerator', packages: BC_NET, arg: 0, kind: 'key' },
    { type: 'CipherUtilities', member: 'GetCipher', packages: BC_NET, arg: 0, kind: 'cipher' },
    { type: 'AgreementUtilities', member: 'GetBasicAgreement', packages: BC_NET, arg: 0, kind: 'agreement' },
    { type: 'Asn1SignatureFactory', member: 'new', packages: BC_NET, arg: 0, kind: 'signature' },
    ...AZURE_TYPES.map((type): NamedApi => ({ type, member: 'new', packages: AZURE_NET, arg: 0, kind: 'azure' })),
  ],
  node: [],
  go: [],
};

/** Types that hand out crypto objects. A helper that returns one of these and takes a name is treated as a wrapper. */
export const RETURNED_KIND: Record<Platform, Record<string, NameKind>> = {
  jvm: { KeyPairGenerator: 'key', KeyFactory: 'key', Signature: 'signature', Cipher: 'cipher', KeyAgreement: 'agreement' },
  dotnet: { ISigner: 'signature', IBasicAgreement: 'agreement', IAsymmetricCipherKeyPairGenerator: 'key' },
  node: {},
  go: {},
};

/** Android constants that stand for algorithm names, as documented for android.security.keystore.KeyProperties. */
export const KNOWN_CONSTANTS = new Map([
  ['KeyProperties.KEY_ALGORITHM_RSA', 'RSA'],
  ['KeyProperties.KEY_ALGORITHM_EC', 'EC'],
  ['KeyProperties.KEY_ALGORITHM_AES', 'AES'],
  ['KeyProperties.BLOCK_MODE_CBC', 'CBC'],
  ['KeyProperties.BLOCK_MODE_ECB', 'ECB'],
  ['KeyProperties.BLOCK_MODE_GCM', 'GCM'],
  ['KeyProperties.ENCRYPTION_PADDING_NONE', 'NoPadding'],
  ['KeyProperties.ENCRYPTION_PADDING_PKCS7', 'PKCS7Padding'],
  ['KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1', 'PKCS1Padding'],
  ['KeyProperties.ENCRYPTION_PADDING_RSA_OAEP', 'OAEPPadding'],
]);

const table = (packages: string[], entries: [string, Family, Purpose][], service?: Service): Map<string, FixedApi> =>
  new Map(entries.flatMap(([names, family, purpose]) => names.split(' ').map((name): [string, FixedApi] => [name, { packages, family, purpose, ...(service ? { service } : {}) }])));

// The curve of an EC key is set on the same options object, so it is not a second finding.
const AZURE_KEYS: [string, Family, Purpose][] = [
  ['creatersakeyoptions', 'RSA', 'unknown'],
  ['createeckeyoptions', 'EC', 'unknown'],
];

// Class names are the same in Bouncy Castle for Java and .NET except for upper and lower case.
const BOUNCY_CASTLE: [string, Family, Purpose][] = [
  ['rsaengine rsablindedengine rsacoreengine', 'RSA', 'unknown'],
  ['rsakeypairgenerator', 'RSA', 'unknown'],
  ['rsadigestsigner', 'RSA', 'signature'],
  ['eckeypairgenerator', 'EC', 'unknown'],
  ['ecdsasigner', 'ECDSA', 'signature'],
  ['ecdhbasicagreement ecdhcbasicagreement ecdhcunifiedagreement ecmqvbasicagreement', 'ECDH', 'key-exchange'],
  ['dhbasicagreement dhagreement dhkeypairgenerator dhbasickeypairgenerator', 'DH', 'key-exchange'],
  ['dsasigner dsakeypairgenerator', 'DSA', 'signature'],
  ['ed25519signer ed25519ctxsigner ed25519phsigner ed448signer ed448phsigner ed25519keypairgenerator ed448keypairgenerator', 'EdDSA', 'signature'],
  ['x25519agreement x448agreement x25519keypairgenerator x448keypairgenerator', 'XDH', 'key-exchange'],
  ['elgamalengine elgamalkeypairgenerator', 'ElGamal', 'encryption'],
];

/** Constructors, keyed by lower-case type name. */
export const CONSTRUCTORS: Record<Platform, Map<string, FixedApi>> = {
  jvm: new Map([
    ...table(BC_JAVA, BOUNCY_CASTLE),
    // Checked against the Nimbus JOSE + JWT 10.10 documentation.
    ...table(NIMBUS, [
      ['rsakeygenerator', 'RSA', 'unknown'],
      ['rsassasigner rsassaverifier', 'RSA', 'signature'],
      ['rsaencrypter rsadecrypter', 'RSA', 'encryption'],
      ['eckeygenerator', 'EC', 'unknown'],
      ['ecdsaverifier', 'ECDSA', 'signature'],
      ['ed25519verifier', 'EdDSA', 'signature'],
      ['ecdhencrypter ecdhdecrypter ecdh1puencrypter ecdh1pudecrypter', 'ECDH', 'key-exchange'],
      ['x25519encrypter x25519decrypter ecdh1pux25519encrypter ecdh1pux25519decrypter', 'XDH', 'key-exchange'],
    ]),
    // Both libraries have classes with these names.
    ...table([...BC_JAVA, ...NIMBUS], [
      ['ecdsasigner', 'ECDSA', 'signature'],
      ['ed25519signer', 'EdDSA', 'signature'],
    ]),
    ...table(AZURE_JAVA, AZURE_KEYS, 'Azure Key Vault'),
  ]),
  dotnet: new Map([
    ...table(BC_NET, BOUNCY_CASTLE),
    ...table(NET, [
      ['rsacryptoserviceprovider rsacng rsaopenssl', 'RSA', 'unknown'],
      ['rsapkcs1keyexchangeformatter rsaoaepkeyexchangeformatter', 'RSA', 'encryption'],
      ['ecdsacng ecdsaopenssl', 'ECDSA', 'signature'],
      ['ecdiffiehellmancng ecdiffiehellmanopenssl', 'ECDH', 'key-exchange'],
      ['dsacryptoserviceprovider dsacng dsaopenssl', 'DSA', 'signature'],
    ]),
    ...table(AZURE_NET, AZURE_KEYS, 'Azure Key Vault'),
  ]),
  node: new Map(),
  go: new Map(),
};

/** The Nimbus OctetKeyPairGenerator makes signing or key exchange keys, depending on the curve it is given. */
export const CURVE_KEYS = table(NIMBUS, [
  ['Ed25519 Ed448', 'EdDSA', 'signature'],
  ['X25519 X448', 'XDH', 'key-exchange'],
]);

/** Static calls, keyed by 'Type.Member'. */
export const STATIC_CALLS: Record<Platform, Map<string, FixedApi>> = {
  jvm: new Map([
    ...table(BC_JAVA, [
      ['Ed25519.sign Ed25519.verify Ed25519.generatePublicKey', 'EdDSA', 'signature'],
      ['X25519.scalarMult X25519.calculateAgreement', 'XDH', 'key-exchange'],
    ]),
    ...table(['com.auth0.jwt'], [
      ['Algorithm.RSA256 Algorithm.RSA384 Algorithm.RSA512', 'RSA', 'signature'],
      ['Algorithm.ECDSA256 Algorithm.ECDSA384 Algorithm.ECDSA512', 'ECDSA', 'signature'],
    ]),
    ...table(
      AZURE_JAVA,
      [
        ['JsonWebKey.fromRsa', 'RSA', 'unknown'],
        ['JsonWebKey.fromEc', 'EC', 'unknown'],
        ['EncryptParameters.createRsa15Parameters EncryptParameters.createRsaOaepParameters EncryptParameters.createRsaOaep256Parameters', 'RSA', 'encryption'],
        ['DecryptParameters.createRsa15Parameters DecryptParameters.createRsaOaepParameters DecryptParameters.createRsaOaep256Parameters', 'RSA', 'encryption'],
      ],
      'Azure Key Vault',
    ),
  ]),
  dotnet: new Map([
    ...table(NET, [
      ['RSA.Create', 'RSA', 'unknown'],
      ['ECDsa.Create', 'ECDSA', 'signature'],
      ['ECDiffieHellman.Create', 'ECDH', 'key-exchange'],
      ['DSA.Create', 'DSA', 'signature'],
    ]),
    ...table(BC_NET, [
      ['Ed25519.Sign Ed25519.Verify Ed25519.GeneratePublicKey', 'EdDSA', 'signature'],
      ['X25519.ScalarMult X25519.CalculateAgreement', 'XDH', 'key-exchange'],
    ]),
    ...table(
      AZURE_NET,
      [
        ['EncryptParameters.Rsa15Parameters EncryptParameters.RsaOaepParameters EncryptParameters.RsaOaep256Parameters', 'RSA', 'encryption'],
        ['DecryptParameters.Rsa15Parameters DecryptParameters.RsaOaepParameters DecryptParameters.RsaOaep256Parameters', 'RSA', 'encryption'],
      ],
      'Azure Key Vault',
    ),
  ]),
  node: new Map(),
  go: new Map(),
};

/** .NET methods that return a key from a certificate or from Azure Key Vault, keyed by method name. */
export const KEY_METHODS = new Map([
  ...table(NET, [
    ['GetRSAPrivateKey GetRSAPublicKey', 'RSA', 'unknown'],
    ['GetECDsaPrivateKey GetECDsaPublicKey', 'ECDSA', 'signature'],
    ['GetECDiffieHellmanPrivateKey GetECDiffieHellmanPublicKey', 'ECDH', 'key-exchange'],
    ['GetDSAPrivateKey GetDSAPublicKey', 'DSA', 'signature'],
  ]),
  ...table(AZURE_NET, [
    ['CreateRSA CreateRSAAsync ToRSA', 'RSA', 'unknown'],
    ['ToECDsa', 'ECDSA', 'signature'],
  ], 'Azure Key Vault'),
]);

/** .NET calls whose padding argument shows what an RSA key is used for. */
export const PADDING_ARGUMENTS: Record<string, FixedApi> = {
  RSAEncryptionPadding: { packages: NET, family: 'RSA', purpose: 'encryption' },
  RSASignaturePadding: { packages: NET, family: 'RSA', purpose: 'signature' },
};

export interface ConstantRule {
  /** The type that holds the constants, or its last nested type. */
  holder: string;
  packages: string[];
}

export const JWT_CONSTANTS: Record<Platform, ConstantRule[]> = {
  jvm: [
    { holder: 'SIG', packages: ['io.jsonwebtoken'] },
    { holder: 'KEY', packages: ['io.jsonwebtoken'] },
    { holder: 'SignatureAlgorithm', packages: ['io.jsonwebtoken', 'org.springframework.security.oauth2.jose'] },
    { holder: 'JWSAlgorithm', packages: ['com.nimbusds.jose'] },
    { holder: 'JWEAlgorithm', packages: ['com.nimbusds.jose'] },
    { holder: 'AlgorithmIdentifiers', packages: ['org.jose4j'] },
    { holder: 'KeyManagementAlgorithmIdentifiers', packages: ['org.jose4j'] },
  ],
  dotnet: [
    { holder: 'SecurityAlgorithms', packages: ['Microsoft.IdentityModel', 'System.IdentityModel'] },
    { holder: 'JwsAlgorithm', packages: ['Jose'] },
    { holder: 'JweAlgorithm', packages: ['Jose'] },
  ],
  node: [],
  go: [],
};

/** AWS KMS for Java (version 2 and 1) and .NET. */
export const KMS_PACKAGES = ['software.amazon.awssdk.services.kms', 'com.amazonaws.services.kms', 'Amazon.KeyManagementService'];
/** Cloud services, and their types whose constants name a key type or an algorithm. */
export const CLOUD_CONSTANTS: { service: Service; kind: NameKind; packages: string[]; holders: string[] }[] = [
  { service: 'AWS KMS', kind: 'kms', packages: KMS_PACKAGES, holders: ['KeySpec', 'CustomerMasterKeySpec', 'DataKeyPairSpec', 'SigningAlgorithmSpec', 'EncryptionAlgorithmSpec', 'KeyAgreementAlgorithmSpec', 'WrappingKeySpec', 'AlgorithmSpec'] },
  { service: 'Azure Key Vault', kind: 'azure', packages: [...AZURE_JAVA, ...AZURE_NET], holders: AZURE_TYPES },
  { service: 'Google Cloud KMS', kind: 'google', packages: GOOGLE_PACKAGES, holders: ['CryptoKeyVersionAlgorithm', 'ImportMethod'] },
];
export const GOOGLE_SETTER = /^set(Algorithm|ImportMethod)$/;
/** Request methods that also take the name as text, such as keySpec("RSA_2048"). */
export const KMS_SETTER = /^(with|set)?(KeySpec|CustomerMasterKeySpec|KeyPairSpec|SigningAlgorithm|EncryptionAlgorithm|KeyAgreementAlgorithm|WrappingKeySpec|WrappingAlgorithm)$/i;

/** Reads names such as RS256, RsaSha256, RSA_USING_SHA256, RSA_OAEP_256 and ECDH_ES. */
export function classifyJwtConstant(name: string): { family: Family; purpose: Purpose } | null {
  if (/^(ECDH|EcdhEs)/i.test(name)) return { family: 'ECDH', purpose: 'key-exchange' };
  if (/^RSA_?(OAEP|1_5|PKCS1)/i.test(name)) return { family: 'RSA', purpose: 'encryption' };
  if (/^(RS|PS)(256|384|512)$/.test(name) || /^RSA_?(SHA|SSA|USING|PSS)/i.test(name)) return { family: 'RSA', purpose: 'signature' };
  if (/^ES(256K?|384|512)$/.test(name) || /^ECDSA/i.test(name)) return { family: 'ECDSA', purpose: 'signature' };
  if (/^(EdDSA|Ed25519|Ed448)$/i.test(name)) return { family: 'EdDSA', purpose: 'signature' };
  return null;
}
