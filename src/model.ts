/** Language-neutral view of a source file. Every language adapter produces this. */
export type Expr =
  | { k: 'str'; v: string; line: number }
  | { k: 'ref'; path: string[]; line: number }
  | { k: 'concat'; parts: Expr[] }
  | { k: 'alt'; options: Expr[] }
  /** 'created' marks a new object, as in 'new KeyParams()'. */
  | { k: 'call'; path: string[]; created?: boolean }
  /** A value such as { algorithm: 'RS256' }. The name '...' stands for all the properties of another object. */
  | { k: 'object'; props: { name: string; value: Expr }[]; line: number; type?: string }
  /** One property of an object. The name '*' stands for any of them. */
  | { k: 'prop'; of: Expr; name: string }
  | { k: 'unknown' };

export interface Value {
  expr: Expr;
  /** The method or constructor in which the value is assigned. */
  method: Method | null;
}

export interface Variable {
  type: string;
  values: Value[];
}

export interface Param {
  name: string;
  type: string;
  /** The default value, in languages that have them. */
  fallback?: Expr;
  /** Takes any number of values, as in 'String... names'. */
  variadic?: boolean;
}

export interface Method {
  cls: string;
  name: string;
  params: Param[];
  returns: string;
  /** True for a function that can be called on a value of another type, as in Kotlin. */
  extension?: boolean;
  /** The function around this one, whose variables can be used here, as in JavaScript. */
  outer?: Method;
  locals: Map<string, Variable>;
  results: Expr[];
}

export interface Call {
  kind: 'call' | 'new';
  /** Receiver and name, such as ['Signature', 'getInstance']. '?' stands for a receiver that is not a plain name. */
  path: string[];
  args: Expr[];
  /** Names of named arguments, by position. */
  argNames?: (string | undefined)[];
  line: number;
  cls: string;
  method: Method | null;
  /** The line of the call around this one, for a property of an object that is passed to a call. */
  within?: number;
}

export interface EnumConstant {
  /** The hidden constructor call, as in RSA("SHA256withRSA"). */
  call: Call;
  /** Methods that only this constant has. */
  methods: Method[];
}

export interface Ref {
  path: string[];
  line: number;
  /** True when the name is only compared or matched, not used. */
  compared: boolean;
  /** The line of the call around this name. */
  within?: number;
  /** Names in the same list or table have the same number. */
  list?: number;
}

export type LanguageId = 'java' | 'kotlin' | 'csharp' | 'javascript' | 'typescript' | 'go';

/** Languages on the same platform use the same crypto libraries, so they share their rules. */
export type Platform = 'jvm' | 'dotnet' | 'node' | 'go';

const PLATFORMS: Record<LanguageId, Platform> = { java: 'jvm', kotlin: 'jvm', csharp: 'dotnet', javascript: 'node', typescript: 'node', go: 'go' };

export interface SourceFile {
  path: string;
  language: LanguageId;
  platform: Platform;
  namespace: string;
  /** The class that holds functions and constants written outside any class, as in Kotlin. */
  topLevel?: string;
  /** The function or class that a JavaScript file exports by default. */
  defaultName?: string;
  /** Imported names. A trailing '.*' marks a whole package or namespace. */
  imports: string[];
  /** Packages that a JavaScript file keeps in a property, as in 'obj.crypto = require("crypto")', by the name of the property. */
  kept?: [name: string, path: string[]][];
  calls: Call[];
  refs: Ref[];
  methods: Method[];
  /** Fields and constants, by class and then by name. */
  fields: Map<string, Map<string, Variable>>;
  /** Enum constants, by enum and then by name. */
  enums: Map<string, Map<string, EnumConstant>>;
  /** Enclosing class and base types, by class name. */
  parents: Map<string, string[]>;
  /** Signatures such as ML-DSA do not count, because they cannot be half of a hybrid key exchange. */
  mentionsPostQuantumKem: boolean;
  hasSyntaxErrors: boolean;
}

export function emptyFile(path: string, language: LanguageId): SourceFile {
  return {
    path,
    language,
    platform: PLATFORMS[language],
    namespace: '',
    imports: [],
    calls: [],
    refs: [],
    methods: [],
    fields: new Map(),
    enums: new Map(),
    parents: new Map(),
    mentionsPostQuantumKem: false,
    hasSyntaxErrors: false,
  };
}

export function addValue(map: Map<string, Variable>, name: string, type: string, expr: Expr | null, method: Method | null): void {
  const value = expr ? { expr, method } : null;
  const existing = map.get(name);
  if (existing) {
    if (value) existing.values.push(value);
  } else {
    map.set(name, { type, values: value ? [value] : [] });
  }
}

/** Remembers an enum constant. 'readBody' reads the methods in its own body. */
export function addEnumConstant(file: SourceFile, name: string, call: Call, readBody: () => void): void {
  const start = file.methods.length;
  readBody();
  const constants = file.enums.get(call.cls) ?? new Map<string, EnumConstant>();
  file.enums.set(call.cls, constants);
  constants.set(name, { call, methods: file.methods.slice(start) });
}

/** Joins parts of a text. A long 'a + b + c' becomes one flat list instead of a deep tree. */
export function concatExpr(left: Expr, right: Expr): Expr {
  if (left.k !== 'concat') return { k: 'concat', parts: [left, right] };
  left.parts.push(right);
  return left;
}

/** Removes the quotes around a text. A regular expression would be slow on a text made of quotes. */
export function withoutQuotes(text: string): string {
  let start = 0;
  let end = text.length;
  while (text[start] === '"') start++;
  while (end > start && text[end - 1] === '"') end--;
  return text.slice(start, end);
}

/** Calls whose last argument is used when a value is missing, with their number of arguments. */
const DEFAULT_CALLS = new Map([
  ['orElse', 1],
  ...['getOrDefault', 'getProperty', 'getString', 'requireNonNullElse', 'firstNonNull', 'defaultIfNull', 'defaultIfEmpty', 'defaultIfBlank', 'defaultString', 'GetValueOrDefault', 'GetValue'].map((name): [string, number] => [name, 2]),
]);

/** A call used as a value. For 'System.getProperty("alg", "RSA")' the default is a possible value too. */
export function callExpr(path: string[], args: () => Expr[]): Expr {
  const call: Expr = { k: 'call', path };
  const count = DEFAULT_CALLS.get(path.at(-1) ?? '');
  if (count === undefined) return call;
  const given = args();
  const fallback = given.at(-1);
  return fallback && given.length === count ? { k: 'alt', options: [call, fallback] } : call;
}

export const POST_QUANTUM_NAME = /ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|KYBER|DILITHIUM|SPHINCS|SNTRUP|NTRU|FRODO|FALCON|\bHQC\b|\bLMS\b|\bXMSS/i;
/** The names above that agree on a key. */
export const POST_QUANTUM_KEM = /ML[-_]?KEM|KYBER|SNTRUP|NTRU|FRODO|\bHQC\b/i;
