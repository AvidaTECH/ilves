/** Language-neutral view of a source file. Every language adapter produces this. */
export type Expr =
  | { k: 'str'; v: string; line: number }
  | { k: 'ref'; path: string[]; line: number }
  | { k: 'concat'; parts: Expr[] }
  | { k: 'alt'; options: Expr[] }
  | { k: 'call'; path: string[] }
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

export interface Method {
  cls: string;
  name: string;
  params: { name: string; type: string }[];
  returns: string;
  locals: Map<string, Variable>;
  results: Expr[];
}

export interface Call {
  kind: 'call' | 'new';
  /** Receiver and name, such as ['Signature', 'getInstance']. '?' stands for a receiver that is not a plain name. */
  path: string[];
  args: Expr[];
  line: number;
  cls: string;
  method: Method | null;
}

export interface Ref {
  path: string[];
  line: number;
  /** True when the name is only compared or matched, not used. */
  compared: boolean;
}

export type LanguageId = 'java' | 'csharp';

export interface SourceFile {
  path: string;
  language: LanguageId;
  namespace: string;
  /** Imported names. A trailing '.*' marks a whole package or namespace. */
  imports: string[];
  calls: Call[];
  refs: Ref[];
  methods: Method[];
  /** Fields and constants, by class and then by name. */
  fields: Map<string, Map<string, Variable>>;
  /** Enclosing class and base types, by class name. */
  parents: Map<string, string[]>;
  mentionsPostQuantum: boolean;
  hasSyntaxErrors: boolean;
}

export function emptyFile(path: string, language: LanguageId): SourceFile {
  return {
    path,
    language,
    namespace: '',
    imports: [],
    calls: [],
    refs: [],
    methods: [],
    fields: new Map(),
    parents: new Map(),
    mentionsPostQuantum: false,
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

export const POST_QUANTUM_NAME = /ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|KYBER|DILITHIUM|SPHINCS|SNTRUP|NTRU|FRODO|FALCON|\bHQC\b|\bLMS\b|\bXMSS/i;
