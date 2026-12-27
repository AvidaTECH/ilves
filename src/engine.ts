import { classifyName, type Family, type NameKind, type Purpose, type Service } from './algorithms.ts';
import { GO_KEY_ARGUMENTS, GO_NAMED, GO_SETTINGS, GO_SIGNERS, GO_TYPES, GO_UNKNOWN, goConstant, goCreated, goFixed, goKey, isGoCryptoConstant, splitApi } from './go-rules.ts';
import { isTestPath } from './files.ts';
import { classifyGoCall, classifyOther, classifyOtherConstant, NAMED_BY_MEMBER, OTHER_CONSTANTS, OTHER_CONSTRUCTORS, OTHER_KINDS, OTHER_NAMED_APIS, OTHER_PACKAGES, OTHER_RETURNED_KIND, OTHER_STATIC, type OtherAlgorithm } from './inventory.ts';
import { POST_QUANTUM_NAME, type Call, type EnumConstant, type Expr, type Method, type Param, type Ref, type SourceFile, type Variable } from './model.ts';
import { classifyJwtConstant, CLOUD_CONSTANTS, CONSTRUCTORS, CURVE_KEYS, GOOGLE_PACKAGES, GOOGLE_SETTER, JWT_CONSTANTS, KEY_METHODS, KMS_PACKAGES, KMS_SETTER, KNOWN_CONSTANTS, NAMED_APIS, PADDING_ARGUMENTS, RETURNED_KIND, STATIC_CALLS, type FixedApi } from './rules.ts';
import { AZURE_CREATE, AZURE_PACKAGES, CLEAR_NAME, COSE_NUMBER, NODE_CRYPTO, OPENID_ISSUER, OWN_CRYPTO, SCRIPT_CLOUD, SCRIPT_FIXED, SCRIPT_MEMBERS, SCRIPT_METHODS, SCRIPT_NAMED, SCRIPT_OBJECTS, SCRIPT_PRESENT, SCRIPT_PROPERTIES, SCRIPT_SIGNERS, SCRIPT_UNKNOWN, SIGNING_NAME, WEB_CRYPTO, XML_SIGNATURE } from './script-rules.ts';

export type Confidence = 'high' | 'medium';

export interface Location {
  file: string;
  line: number;
}

export interface Detection extends Location {
  family: Family;
  purpose: Purpose;
  /** The algorithm name as written in the code. */
  algorithm: string;
  api: string;
  confidence: Confidence;
  /** Where the algorithm name comes from, when that is another line. */
  source: Location | null;
  /** The file also uses a post-quantum key exchange, so this may be half of a hybrid. */
  nearPostQuantum: boolean;
  /** Set when a cloud service holds the key. */
  service?: Service;
}

/** A crypto call whose algorithm is only known at run time. */
export interface Unresolved extends Location {
  api: string;
}

/** Crypto that is not quantum-vulnerable, listed only on request. */
export interface OtherUse extends Location, OtherAlgorithm {
  algorithm: string;
  api: string;
  source: Location | null;
}

export interface Detected {
  detections: Detection[];
  unresolved: Unresolved[];
  /** Null unless all crypto was asked for. */
  other: { uses: OtherUse[]; unresolved: Unresolved[] } | null;
  /** Files that could not be analysed completely. */
  failed: string[];
}

interface Resolved {
  /** The value comes from an object that may be created where Ilves cannot see it. */
  open?: boolean;
  values: { text: string; at: Location }[];
  /** With 'prop', the name is in this property of the parameter. */
  params: { method: Method; index: number; prop?: string }[];
  /** An object was found, and it does not have the property. */
  absent?: boolean;
  /** A constant of a crypto library names the algorithm. It is reported where it is written. */
  constant?: boolean;
}

interface Wrapper {
  cls: string;
  name: string;
  params: Param[];
  param: number;
  prop: string | undefined;
  kind: NameKind | 'jwt';
  api: string;
  extension: boolean | undefined;
  /** True when only the signature of the helper suggests that it opens an algorithm by name. */
  guessed: boolean;
  /** A call of this helper had a name, or is listed as not checked. */
  reached?: boolean;
  /** The same, but only in test code. That says nothing about the product. */
  reachedInTests?: boolean;
  /** A JavaScript call of this helper gives a name that is only known at run time. */
  open?: boolean;
  /** Helpers around this one that pass the name on. */
  outer?: Wrapper[];
}

/** One line of a setting. 'seen' has what the lines before it already reported, so RS256 and RS384 are one finding. */
interface ListItem extends Call {
  seen?: Set<string>;
}

interface Context {
  file: SourceFile;
  cls: string;
  method: Method | null;
}

/** An object or a text that a name stands for, and the place where it is written. */
interface Expanded {
  items: { expr: Expr; context: Context }[];
  params: Resolved['params'];
  absent?: boolean;
}

/** Import names that can stand for a folder of the same project. The listed companies publish crypto and cloud libraries. */
const PROJECT_PACKAGE = /^(?!@(noble|stablelib|hpke|peculiar|aws-sdk|azure|google-cloud|nestjs|simplewebauthn|passwordless-id|auth|octokit|fastify|node-saml|types)\/)([@~#][^/]*\/|src\/)/;

/** Methods with such a name do crypto, also when the object that has them is not known. */
const CRYPTO_METHOD = /sign|verif|crypt|key|jwt|token|deriv|wrap/i;

const MAX_DEPTH = 8;
const MAX_COMBINATIONS = 32;
/** Limits for one lookup. Code that needs more was made to be slow. */
const MAX_VALUES = 64;
const MAX_STEPS = 5000;

/** Names in the scanned code can be 'constructor' or 'toString', which every plain object has. */
const own = <T>(record: Record<string, T>, key: string): T | undefined => (Object.hasOwn(record, key) ? record[key] : undefined);

/** Names Kotlin gives to the single instance behind 'object' and 'companion object'. */
const SINGLETON = new Set(['INSTANCE', 'Companion']);

export function detect(files: SourceFile[], allCrypto = false): Detected {
  const project = new Project(files, allCrypto);
  return project.run();
}

class Project {
  private readonly files: SourceFile[];
  private readonly fieldsByClass = new Map<string, { file: SourceFile; fields: Map<string, Variable> }[]>();
  private readonly enumsByName = new Map<string, { file: SourceFile; constants: Map<string, EnumConstant> }[]>();
  private readonly parents = new Map<string, Set<string>>();
  private readonly methods = new Map<string, { file: SourceFile; method: Method }[]>();
  private readonly callsByName = new Map<string, { file: SourceFile; call: Call }[]>();
  private readonly topLevelFiles = new Map<string, (SourceFile & { topLevel: string })[]>();
  private readonly globalImports: string[];
  private readonly detections = new Map<string, Detection>();
  private readonly unresolved = new Map<string, Unresolved>();
  private readonly allCrypto: boolean;
  private readonly failed = new Set<string>();
  private steps = 0;
  /** Types of Go variables that are already known. */
  private readonly goVariables = new Map<Variable, string[]>();
  private readonly otherUses = new Map<string, OtherUse>();
  private readonly otherUnresolved = new Map<string, Unresolved>();
  private readonly wrappers = new Map<string, Wrapper>();
  private readonly queue: Wrapper[] = [];
  /** JavaScript calls whose algorithm comes from a parameter. */
  private readonly passedIn: { place: Unresolved; wrapper: Wrapper }[] = [];
  /** Lines whose algorithm is already reported where it is used. */
  private readonly sources = new Set<string>();
  /** JavaScript names outside any class, and the files that have them. */
  private readonly projectNames = new Map<string, Set<string>>();
  /** Properties that hold a package, such as 'crypto' in 'obj.crypto'. Null when the project uses the name for two packages. */
  private readonly keptPackages = new Map<string, string[] | null>();

  constructor(files: SourceFile[], allCrypto: boolean) {
    this.files = files;
    this.allCrypto = allCrypto;
    this.globalImports = files.flatMap((file) => file.imports.filter((name) => name.startsWith('global ')).map((name) => name.slice(7)));
    for (const file of files) {
      if (hasTopLevel(file)) push(this.topLevelFiles, file.namespace, file);
      for (const [cls, fields] of file.fields) push(this.fieldsByClass, cls, { file, fields });
      for (const [cls, constants] of file.enums) push(this.enumsByName, cls, { file, constants });
      for (const [cls, bases] of file.parents) {
        const known = this.parents.get(cls) ?? new Set<string>();
        for (const base of bases) known.add(base);
        this.parents.set(cls, known);
      }
      for (const method of file.methods) push(this.methods, method.cls + '.' + method.name, { file, method });
    }
    for (const file of files) {
      if (!hasTopLevel(file) || file.platform !== 'node') continue;
      const names = [...(file.fields.get(file.topLevel)?.keys() ?? []), ...file.methods.filter((method) => method.cls === file.topLevel).map((method) => method.name)];
      for (const name of names) this.projectNames.set(name, (this.projectNames.get(name) ?? new Set()).add(file.topLevel));
    }
    this.findKeptPackages();
    for (const file of files) {
      if (this.keptPackages.size > 0 && file.platform === 'node') for (const call of file.calls) call.path = this.withPackage(file, call.path);
      for (const call of file.calls) call.path = this.withDefaultName(call.path);
      for (const call of file.calls) push(this.callsByName, call.kind === 'new' ? '<init>' : (call.path.at(-1) ?? ''), { file, call });
    }
  }

  private findKeptPackages(): void {
    const all = this.files.flatMap((file) => (file.kept ?? []).map(([name, path]) => ({ file, name, path })));
    // The second round reads 'obj.pki = obj.forge.pki', which needs the first.
    for (const round of [1, 2]) {
      const found = all.flatMap(({ file, name, path }) => {
        // 'user.push = user.push.length' says nothing about the package that another object keeps as 'push'.
        if (path.slice(0, -1).includes(name) && !isImported(file, path[0] ?? '')) return [];
        const target = isImported(file, path[0] ?? '') ? path : round === 2 ? this.withPackage(file, path) : path;
        const known = target !== path || isImported(file, path[0] ?? '');
        return known && !target[0]?.startsWith('./') ? [{ name, target }] : [];
      });
      for (const { name, target } of found) {
        const before = this.keptPackages.get(name);
        this.keptPackages.set(name, before === undefined || before?.join('.') === target.join('.') ? target : null);
      }
    }
  }

  /** Turns 'parent.crypto.createSign' into 'crypto.createSign', when the project keeps the package in a property with this name. */
  private withPackage(file: SourceFile, path: string[]): string[] {
    if (path.length < 2 || path[0] === '{}' || isImported(file, path[0] ?? '')) return path;
    for (let index = path.length - 1; index > 0; index--) {
      const target = this.keptPackages.get(path[index] ?? '');
      if (!target) continue;
      if (target[0] && !file.imports.includes(target[0])) file.imports.push(target[0]);
      return [...target, ...path.slice(index + 1)];
    }
    return path;
  }

  run(): Detected {
    for (const file of this.files) {
      for (const method of file.methods) this.guard(file, () => this.addFactoryMethod(file, method));
      for (const call of file.calls) this.guard(file, () => this.checkCall(file, call));
      this.guard(file, () => this.checkConstants(file));
    }
    for (let wrapper = this.queue.shift(); wrapper; wrapper = this.queue.shift()) this.checkWrapperCalls(wrapper);
    for (const { place, wrapper } of this.passedIn) if (isOpen(wrapper) || !isReached(wrapper, isTestPath(place.file))) this.unresolved.set(place.file + ':' + place.line, place);
    // Settings come last, because a call that receives them may already be reported.
    for (const file of this.files) if (file.platform === 'node') for (const call of file.calls) if (call.path[0] === '{}') for (const item of linesOf(call)) this.guard(file, () => this.checkProperty(file, item));
    const checkSettings = (inDefinitions: boolean): void => {
      for (const file of this.files) if (file.platform === 'node' || file.platform === 'go') for (const call of file.calls) if (call.path[0] === '{}' && isGoDefinition(file, call) === inDefinitions) for (const item of linesOf(call)) this.guard(file, () => this.checkSetting(file, item));
    };
    checkSettings(false);
    // A constant that is used somewhere is reported there.
    checkSettings(true);
    const byPlace = (a: Location, b: Location): number => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line);
    return {
      detections: [...this.detections.values()].sort(byPlace),
      unresolved: [...this.unresolved.values()].sort(byPlace),
      other: this.allCrypto ? { uses: [...this.otherUses.values()].sort(byPlace), unresolved: [...this.otherUnresolved.values()].sort(byPlace) } : null,
      failed: [...this.failed].sort(),
    };
  }

  /** One strange piece of code must not stop the whole scan. */
  private guard(file: SourceFile, check: () => void): void {
    try {
      check();
    } catch {
      this.failed.add(file.path);
    }
  }

  /** Helpers such as 'KeyFactory getKeyFactory(String algorithm)' hide the real call behind an interface. */
  private addFactoryMethod(file: SourceFile, method: Method): void {
    const kind = own(RETURNED_KIND[file.platform], method.returns) ?? (this.allCrypto && this.isFrom(file, [], OTHER_PACKAGES[file.platform]) ? own(OTHER_RETURNED_KIND[file.platform], method.returns) : undefined);
    const param = method.params.findIndex((p) => /^string$/i.test(p.type));
    if (!kind || param < 0) return;
    this.addWrapper({ cls: method.cls, name: method.name, params: method.params, param, prop: undefined, kind, api: method.cls + '.' + method.name, extension: method.extension, guessed: true });
  }

  private addWrapper(wrapper: Wrapper): Wrapper {
    const key = [wrapper.cls, wrapper.name, wrapper.params.length, wrapper.param, wrapper.prop, wrapper.kind].join('|');
    const same = this.wrappers.get(key);
    if (same) return same;
    this.wrappers.set(key, wrapper);
    this.queue.push(wrapper);
    // A call through an interface or base class reaches this method too.
    for (const cls of this.lineage(wrapper.cls)) {
      const declared = this.methods.get(cls + '.' + wrapper.name)?.some(({ method }) => method.params.length === wrapper.params.length);
      if (cls !== wrapper.cls && wrapper.name !== '<init>' && declared) wrapper.outer = [...(wrapper.outer ?? []), this.addWrapper({ ...wrapper, outer: [], cls })];
    }
    return wrapper;
  }

  private checkCall(file: SourceFile, call: Call): void {
    if (file.platform === 'node') {
      this.checkScriptCall(file, call);
      return;
    }
    if (file.platform === 'go') {
      this.checkGoCall(file, call);
      return;
    }
    const type = call.kind === 'new' ? (call.path.at(-1) ?? '') : (call.path.at(-2) ?? '');
    const member = call.kind === 'new' ? 'new' : (call.path.at(-1) ?? '');
    const api = call.kind === 'new' ? 'new ' + type : type + '.' + member;

    if (this.allCrypto && this.checkOtherCall(file, call, type, member, api)) return;
    const namedApi = NAMED_APIS[file.platform].find((rule) => rule.type === type && rule.member === member);
    if (namedApi && this.isFrom(file, call.path, namedApi.packages)) {
      const arg = call.args[namedApi.arg];
      if (arg) this.checkName(file, call, arg, namedApi.kind, api, 'high');
      return;
    }
    const fixed = call.kind === 'new' ? CONSTRUCTORS[file.platform].get(type.toLowerCase()) : STATIC_CALLS[file.platform].get(api);
    if (fixed && this.isFrom(file, call.path, fixed.packages)) {
      this.report(file, call.line, fixed, fixed.family, api, 'high', null);
      return;
    }
    const setting = call.args[0];
    if (call.kind === 'call' && setting && KMS_SETTER.test(member) && this.isFrom(file, [], KMS_PACKAGES)) {
      // The argument is often a constant, which checkConstants reads, so an unknown value is not listed here.
      this.checkName(file, call, setting, 'kms', 'AWS KMS ' + member, 'high', true);
      return;
    }
    if (call.kind === 'call' && setting && GOOGLE_SETTER.test(member) && this.isFrom(file, [], GOOGLE_PACKAGES)) {
      this.checkName(file, call, setting, 'google', 'Google Cloud KMS ' + member, 'high', true);
      return;
    }
    if (api === 'new OctetKeyPairGenerator') {
      const arg = call.args[0];
      const curve = arg?.k === 'ref' ? CURVE_KEYS.get(arg.path.at(-1) ?? '') : undefined;
      if (curve && this.isFrom(file, call.path, curve.packages)) this.report(file, call.line, curve, curve.family, api, 'high', null);
      return;
    }
    if (file.platform !== 'dotnet') return;
    const returned = call.kind === 'call' ? KEY_METHODS.get(member) : undefined;
    if (returned && this.isFrom(file, [], returned.packages)) this.report(file, call.line, returned, returned.family, member, 'high', null);
    for (const arg of call.args) {
      const padding = arg.k === 'ref' ? own(PADDING_ARGUMENTS, arg.path.at(-2) ?? '') : undefined;
      if (padding && this.isFrom(file, [], padding.packages)) this.report(file, call.line, padding, 'RSA', member, 'high', null);
    }
  }

  /** JavaScript names are written in full, such as ['crypto', 'createSign'], because the adapter follows the imports. */
  private checkScriptCall(file: SourceFile, call: Call): void {
    if (call.path[0] === '{}') return;
    // Code often passes TweetNaCl around under the name 'nacl', without an import in the same file.
    const nacl = call.path.findIndex((part, index) => /^nacl$/i.test(part) && /^(sign|box|scalarMult)$/.test(call.path[index + 1] ?? ''));
    const [head = '', ...rest] = nacl < 0 ? call.path : ['tweetnacl', ...call.path.slice(nacl + 1)];
    const path = [NODE_CRYPTO.test(head) ? 'crypto' : head, ...(rest[0] === 'default' ? rest.slice(1) : rest)];
    const api = path.join('.');
    const member = path.at(-1) ?? '';
    const imported = nacl >= 0 || isImported(file, head);

    const positions = path.at(-2) === 'subtle' ? own(WEB_CRYPTO, member) : undefined;
    if (positions) {
      for (const position of positions) {
        const arg = call.args[position];
        if (arg) this.checkName(file, call, { k: 'alt', options: [arg, { k: 'prop', of: arg, name: 'name' }] }, member === 'digest' ? 'hash' : 'webcrypto', 'crypto.subtle.' + member, 'high');
      }
      return;
    }
    if (imported) {
      if (this.allCrypto && this.checkOtherCall(file, call, path.at(-2) ?? '', member, api)) return;
      if (SCRIPT_SIGNERS.test(api)) {
        this.checkSigner(file, call, api);
        return;
      }
      const fixed = SCRIPT_FIXED.filter(([pattern, , , unless]) => pattern.test(api) && !(unless && call.args.some((arg) => arg.k === 'object' && arg.props.some((prop) => prop.name === unless))));
      // SAML requests are not signed when the key is empty.
      const unsigned = call.args[0]?.k === 'object' && call.args[0].props.some((prop) => prop.name === 'signingKey' && prop.value.k === 'str' && prop.value.v === '');
      if (fixed.length > 0) {
        for (const [, family, purpose] of unsigned ? [] : fixed) this.report(file, call.line, { family, purpose }, family === 'Classical' ? member : family, api, 'high', null);
        return;
      }
      if (SCRIPT_UNKNOWN.test(api)) this.unresolved.set(file.path + ':' + call.line, { file: file.path, line: call.line, api });
      const rule = SCRIPT_NAMED.find((known) => known.api.test(api));
      if (rule) {
        const arg = call.args[rule.arg];
        const name = arg && propertyOf(arg, rule.prop);
        if (name) this.checkName(file, call, name, rule.kind, api, 'high', false, rule.optional);
        else if (!rule.optional) this.unresolved.set(file.path + ':' + call.line, { file: file.path, line: call.line, api });
        return;
      }
    }
    const method = imported ? undefined : SCRIPT_METHODS.find((known) => known.member.test(member) && (!known.on || known.on.test(path.at(-2) ?? '')) && this.isFrom(file, [], known.packages));
    if (method && path.length > 1) {
      this.report(file, call.line, method, method.family === 'Classical' ? member : method.family, member, 'high', null);
      return;
    }
    // Key parameter 3 of a COSE key is its algorithm, as in 'key.set(3, -7)'.
    if (member === 'set' && call.args.length === 2 && call.args[0]?.k === 'str' && call.args[0].v === '3' && call.args[1]) this.checkName(file, call, call.args[1], 'cose', 'COSE key', 'high', true);
    const object = !imported && path.length === 2 ? this.madeBy(file, call, head) : null;
    const known = object && SCRIPT_OBJECTS.find((rule) => rule.made.test(object) && rule.member.test(member));
    if (known) {
      this.report(file, call.line, known, known.family, object + ' ' + member, 'high', null);
      return;
    }
    if (object && member === 'Client' && OPENID_ISSUER.test(object)) {
      const [settings] = call.args;
      const named = settings?.k === 'object' && settings.props.some((prop) => prop.name === 'id_token_signed_response_alg');
      if (!named) this.unresolved.set(file.path + ':' + call.line, { file: file.path, line: call.line, api: 'openid-client Client' });
      return;
    }
    const uses = SCRIPT_MEMBERS.find((known) => known.member.test(member) && this.isFrom(file, [], known.packages ?? []));
    const arg = call.args[0];
    if (uses && arg) {
      const name: Expr = { k: 'alt', options: [arg, { k: 'prop', of: arg, name: 'alg' }, { k: 'prop', of: arg, name: 'algorithm' }] };
      this.checkName(file, call, name, uses.kind, uses.api + ' ' + member, 'high', uses.kind !== 'jwt');
    }
    if (!imported && !uses && OWN_CRYPTO.test(member)) this.checkOwnCrypto(file, call, member);
    if (!this.isFrom(file, [], AZURE_PACKAGES)) return;
    const created = own(AZURE_CREATE, member);
    if (created) this.report(file, call.line, { family: created[0], purpose: created[1], service: 'Azure Key Vault' }, created[0], 'Azure Key Vault ' + member, 'high', null);
    if (member === 'createKey' && call.args[1]) this.checkName(file, call, call.args[1], 'azure', 'Azure Key Vault createKey', 'high', true);
  }

  /** The call that made the object in a variable, as in 'const cert = forge.pki.createCertificate()'. */
  private madeBy(file: SourceFile, call: Call, name: string): string | null {
    const found = this.findVariable({ file, cls: call.cls, method: call.method }, name);
    for (const { expr } of found?.variable.values ?? []) {
      const path = expr.k === 'call' ? this.withPackage(file, expr.path) : [];
      if (path.length > 1 && isImported(file, path[0] ?? '')) return path.join('.');
    }
    return null;
  }

  /** A crypto service of the project that receives its settings, as in 'provider.sign(key, data, { algorithm: "RSA-PSS" })'. */
  private checkOwnCrypto(file: SourceFile, call: Call, member: string): void {
    for (const arg of call.args) {
      if (arg.k !== 'object' && arg.k !== 'ref' && arg.k !== 'call') continue;
      this.steps = 0;
      const context = { file, cls: call.cls, method: call.method };
      for (const { text, at } of ['algorithm', 'alg'].flatMap((name) => this.resolve({ k: 'prop', of: arg, name }, context, 0).values)) {
        const found = CLEAR_NAME.test(text) ? (classifyName(text, 'webcrypto') ?? classifyName(text, 'key')) : null;
        if (found) this.report(file, call.line, found, text, member, 'medium', at.file !== file.path || at.line !== call.line ? at : null);
      }
    }
  }

  /** crypto.createSign('sha256') names a hash. The key can be RSA, DSA or elliptic-curve, and all of them are quantum-vulnerable. */
  private checkSigner(file: SourceFile, call: Call, api: string): void {
    const arg = call.args[0];
    if (!arg) return;
    this.steps = 0;
    const { values } = this.resolve(arg, { file, cls: call.cls, method: call.method }, 0);
    // Padding is a setting for RSA keys only.
    const key = call.args[2];
    const padding = key?.k === 'object' && key.props.some((prop) => prop.name === 'padding');
    if (padding) {
      this.report(file, call.line, { family: 'RSA', purpose: 'signature' }, 'RSA', api, 'high', null);
      return;
    }
    // With null instead of a hash, sign() and verify() can also use ML-DSA. Only the key shows it.
    if (values.length === 0 && /\.(sign|verify)$/.test(api)) {
      this.unresolved.set(file.path + ':' + call.line, { file: file.path, line: call.line, api });
      return;
    }
    for (const { text, at } of values.length > 0 ? values : [{ text: '', at: { file: file.path, line: call.line } }]) {
      const source = at.file !== file.path || at.line !== call.line ? at : null;
      if (this.allCrypto) this.listOther(file, call.line, classifyOther(text), text, api, source);
      this.report(file, call.line, classifyName(text, 'signature') ?? { family: 'Classical', purpose: 'signature' }, text || api, api, 'high', source);
    }
  }

  /** A name such as 'jwsAlg' with a value such as 'RS256' is clear without a crypto library, for example in a settings file. */
  private checkSetting(file: SourceFile, call: ListItem): void {
    this.steps = 0;
    const given = call.args[0];
    if (!given || !/alg/i.test(call.path[1] ?? '')) return;
    const arg = file.platform === 'go' ? this.withoutCopies(given, { file, cls: call.cls, method: call.method }) : given;
    if (!arg) return;
    const isAlgorithm = /^alg(orithm)?$/i.test(call.path[1] ?? '');
    for (const { text, at } of this.resolve(arg, { file, cls: call.cls, method: call.method }, 0).values) {
      const found = isAlgorithm && COSE_NUMBER.test(text) ? classifyName(text, 'cose') : SIGNING_NAME.test(text) ? classifyJwtConstant(text.replaceAll('-', '_')) ?? { family: XML_SIGNATURE.exec(text)?.[1] === 'ecdsa' ? 'ECDSA' as const : 'RSA' as const, purpose: 'signature' as const } : null;
      if (!found || this.sources.has(file.path + ':' + call.line)) continue;
      if (isSeen(call, found)) {
        this.sources.add(at.file + ':' + at.line);
        continue;
      }
      if (call.within !== undefined && this.detections.has([file.path, call.within, found.family, found.purpose].join('|'))) continue;
      this.report(file, call.line, found, text, 'setting ' + call.path[1], 'medium', at.file !== file.path || at.line !== call.line ? at : null);
    }
  }

  /** Leaves out names that only come from another setting, as in '{ Alg: config.Alg }'. The other setting is reported itself. */
  private withoutCopies(expr: Expr, context: Context): Expr | null {
    if (expr.k !== 'alt') return this.isGoCopy(expr, context, 0) ? null : expr;
    const options = expr.options.filter((option) => !this.isGoCopy(option, context, 0));
    return options.length > 0 ? { ...expr, options } : null;
  }

  private isGoCopy(expr: Expr, context: Context, depth: number): boolean {
    if (depth > MAX_DEPTH || ++this.steps > MAX_STEPS) return false;
    if (expr.k === 'prop') return this.isGoCopy(expr.of, context, depth + 1);
    if (expr.k === 'alt') return expr.options.length > 0 && expr.options.every((option) => this.isGoCopy(option, context, depth + 1));
    if (expr.k === 'call') return !expr.created && /alg/i.test(expr.path.at(-1) ?? '') && this.goApis(expr.path, context, depth + 1).some((api) => this.methods.has(api));
    if (expr.k !== 'ref') return false;
    const [head = '', member = ''] = expr.path;
    const name = expr.path.at(-1) ?? '';
    if (expr.path.length === 2 && isGoPackage(head, context.file)) {
      const values = this.goFields(head, member, context.file).flatMap(({ variable }) => variable.values);
      // A constant is a name for one algorithm. A list is a setting.
      return /alg/i.test(name) && values.length > 0 && values.every(({ expr: value }) => value.k !== 'str');
    }
    if (/alg/i.test(name)) return true;
    const local = expr.path.length === 1 ? this.findVariable(context, name)?.variable.values : undefined;
    return local !== undefined && local.length > 0 && local.every((value) => this.isGoCopy(value.expr, context, depth + 1));
  }

  /** A setting such as { algorithm: 'RS256' } in a file that uses a JWT library or a cloud service. */
  private checkProperty(file: SourceFile, call: ListItem): void {
    const name = call.path[1] ?? '';
    const arg = call.args[0];
    if (!arg) return;
    if (/^(ciphers|ecdhCurve)$/.test(name)) this.checkTls(file, call, arg);
    const present = SCRIPT_PRESENT.find((rule) => rule.name === name && this.isFrom(file, [], rule.packages));
    if (present) this.report(file, call.line, { family: present.family, purpose: 'signature' }, name, present.api, 'high', null);
    for (const rule of SCRIPT_PROPERTIES) if (rule.member.test(name) && (!rule.packages || this.isFrom(file, [], rule.packages))) this.checkName(file, call, arg, rule.kind, rule.api + ' ' + name, 'high', true);
  }

  /** The TLS settings of Node.js, as in { ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:!MD5' }. A family counts once for each setting. */
  private checkTls(file: SourceFile, call: ListItem, arg: Expr): void {
    this.steps = 0;
    const joined = arg.k === 'call' && arg.path.length > 1 && arg.path.at(-1) === 'join';
    const list: Expr = joined ? { k: 'ref', path: arg.path.slice(0, -1), line: call.line } : arg;
    const found = new Map<Family, { purpose: Purpose; text: string; at: Location }>();
    for (const { text, at } of this.resolve(list, { file, cls: call.cls, method: call.method }, 0).values) {
      if (POST_QUANTUM_NAME.test(text)) return;
      for (const part of text.split(/[\s:,]+/)) {
        const known = classifyName(part, 'tls');
        if (known && !found.has(known.family)) found.set(known.family, { purpose: known.purpose, text: part, at });
      }
    }
    for (const [family, { purpose, text, at }] of found) this.report(file, call.line, { family, purpose }, text, 'TLS ' + call.path[1], 'high', at.file !== file.path || at.line !== call.line ? at : null);
  }

  /** Calls that mean crypto Shor's algorithm does not break. Returns true when the call is one of them. */
  private checkOtherCall(file: SourceFile, call: Call, type: string, member: string, api: string): boolean {
    const named = OTHER_NAMED_APIS[file.platform].find((rule) => rule.type === type && rule.member === member);
    if (named && this.isFrom(file, call.path, named.packages)) {
      const arg = call.args.at(named.arg);
      if (arg) this.checkName(file, call, arg, named.kind, api, 'high');
      return true;
    }
    // Newer Bouncy Castle versions use AESEngine.newInstance() instead of a constructor.
    const constructed = call.kind === 'new' || /^newInstance$/i.test(member) ? OTHER_CONSTRUCTORS[file.platform].get(type.toLowerCase()) : undefined;
    const called = call.kind === 'call' ? OTHER_STATIC[file.platform].get(type) : undefined;
    const fixed = constructed ?? (called && (called.members.length === 0 || called.members.includes(member)) ? called : undefined);
    if (fixed && this.isFrom(file, call.path, fixed.packages)) {
      this.listOther(file, call.line, classifyOther(fixed.means), type, api, null);
      return true;
    }
    const byMember = call.kind === 'call' && NAMED_BY_MEMBER[file.platform].find((rule) => rule.type === type);
    if (byMember && this.isFrom(file, call.path, byMember.packages)) this.listOther(file, call.line, classifyOther(member.replace(/^HMAC(?=\d)/, 'HmacSHA')), member, api, null);
    return false;
  }

  private listOther(file: SourceFile, line: number, found: OtherAlgorithm[], algorithm: string, api: string, source: Location | null): void {
    for (const other of found) {
      const key = [file.path, line, other.family].join('|');
      if (!this.otherUses.has(key)) this.otherUses.set(key, { file: file.path, line, ...other, algorithm, api, source });
    }
  }

  private checkConstants(file: SourceFile): void {
    if (file.platform === 'go') {
      this.checkGoNames(file);
      return;
    }
    for (const ref of file.refs) {
      if (ref.compared || ref.path.length < 2) continue;
      const holder = ref.path.at(-2) ?? '';
      const cloud = CLOUD_CONSTANTS.find((rule) => {
        const packages = file.platform === 'node' ? (SCRIPT_CLOUD[rule.service] ?? []) : rule.packages;
        return rule.holders.includes(holder) && this.isFrom(file, ref.path, packages) && !this.importedElsewhere(file, holder, packages);
      });
      if (cloud) {
        const constant = ref.path.at(-1) ?? '';
        const key = classifyName(constant, cloud.kind);
        if (key) this.report(file, ref.line, key, constant, cloud.service + ' ' + holder, 'high', null);
        if (this.allCrypto) this.listOther(file, ref.line, classifyOtherConstant(constant), constant, cloud.service + ' ' + holder, null);
        continue;
      }
      const other = this.allCrypto ? OTHER_CONSTANTS[file.platform].find((r) => r.holder === ref.path.at(-2)) : undefined;
      if (other && this.isFrom(file, ref.path, other.packages)) this.listOther(file, ref.line, classifyOtherConstant(ref.path.at(-1) ?? ''), ref.path.at(-1) ?? '', ref.path.slice(-2).join('.'), null);
      const rule = JWT_CONSTANTS[file.platform].find((r) => r.holder === ref.path.at(-2));
      if (!rule || !this.isFrom(file, ref.path, rule.packages)) continue;
      const name = ref.path.at(-1) ?? '';
      const found = classifyJwtConstant(name);
      if (found) this.report(file, ref.line, found, name, ref.path.slice(-2).join('.'), 'high', null);
    }
  }

  private checkWrapperCalls(wrapper: Wrapper): void {
    for (const { file, call } of this.callsByName.get(wrapper.name) ?? []) {
      if (!accepts(wrapper.params, call)) continue;
      const certain = this.targets(file, call, wrapper);
      if (!certain && !this.mayTarget(file, call, wrapper)) continue;
      const arg = argumentOf(call, wrapper.params, wrapper.param);
      const name = arg && propertyOf(arg, wrapper.prop);
      if (name) this.guard(file, () => this.checkName(file, call, name, wrapper.kind, wrapper.api, 'medium', wrapper.guessed || !certain, false, wrapper, certain));
    }
  }

  private targets(file: SourceFile, call: Call, wrapper: Wrapper): boolean {
    if (file.platform === 'go') return this.goApis(call.path, { file, cls: call.cls, method: call.method }).includes(wrapper.cls + '.' + wrapper.name);
    if (call.kind === 'new') return call.path.at(-1) === wrapper.cls;
    const receiver = call.path.slice(0, -1).filter((part) => !SINGLETON.has(part));
    if (receiver.length === 0 || (receiver.length === 1 && receiver[0] === 'this') || wrapper.extension) {
      return this.lineage(call.cls).includes(wrapper.cls) || this.topLevelOwners(file, wrapper.name).some((owner) => owner.topLevel === wrapper.cls) || file.imports.some((name) => name.endsWith('.' + wrapper.cls + '.' + wrapper.name) || name.endsWith('.' + wrapper.cls + '.*'));
    }
    const last = receiver.at(-1) ?? '';
    if (last === wrapper.cls || (last.startsWith('./') && this.lineage(last).includes(wrapper.cls))) return true;
    const type = this.findVariable({ file, cls: call.cls, method: call.method }, last)?.variable.type;
    // In TypeScript the type is often an interface that the class of the helper implements.
    return type !== undefined && type !== '' && (this.lineage(type).includes(wrapper.cls) || (file.platform === 'node' && this.lineage(wrapper.cls).includes(type)));
  }

  /** True for 'getProvider().sign(...)', where the object is not known but the project has one crypto method with this name. */
  private mayTarget(file: SourceFile, call: Call, wrapper: Wrapper): boolean {
    if (file.platform !== 'node' || call.kind === 'new' || call.path.length < 2 || !CRYPTO_METHOD.test(wrapper.name) || wrapper.cls.startsWith('./')) return false;
    const [head = ''] = call.path;
    if (head.startsWith('./') || isImported(file, head)) return false;
    const receiver = call.path.at(-2) ?? '';
    return receiver === '?' || !this.findVariable({ file, cls: call.cls, method: call.method }, receiver)?.variable.type;
  }

  private checkName(file: SourceFile, call: ListItem, arg: Expr, kind: NameKind | 'jwt', api: string, confidence: Confidence, guessed = false, optional = false, through?: Wrapper, passOn = true): void {
    this.steps = 0;
    const resolved = this.resolve(arg, { file, cls: call.cls, method: call.method }, 0);
    const fallbacks: Resolved[] = [];
    for (const { method, index, prop } of passOn ? resolved.params : []) {
      const wrapper = this.addWrapper({ cls: method.cls, name: method.name, params: method.params, param: index, prop, kind, api, extension: method.extension, guessed: guessed || optional });
      if (through) through.outer = [...(through.outer ?? []), wrapper];
      else if ((file.platform === 'node' || file.platform === 'go') && !guessed && !optional && (kind === 'jwt' || !OTHER_KINDS.has(kind))) this.passedIn.push({ place: { file: file.path, line: call.line, api }, wrapper });
      const fallback = method.params[index]?.fallback;
      const owner = fallback && this.methods.get(method.cls + '.' + method.name)?.find((known) => known.method === method);
      if (owner && !prop) fallbacks.push(this.resolve(fallback, { file: owner.file, cls: method.cls, method: null }, 0));
    }
    const names = [...resolved.values, ...merge(fallbacks).values];
    const reached = isTestPath(file.path) ? 'reachedInTests' : 'reached';
    if (through && names.length > 0) through[reached] = true;
    for (const { text, at } of names) {
      const source = at.file !== file.path || at.line !== call.line ? at : null;
      if (this.allCrypto) this.listOther(file, call.line, classifyOther(text), text, api, source);
      const algorithm = kind === 'jwt' ? classifyJwtConstant(text.replaceAll('-', '_')) : classifyName(text, kind);
      // A setting inside a call that is already reported is not a second finding.
      if (algorithm && call.path[0] === '{}' && this.sources.has(file.path + ':' + call.line)) continue;
      if (algorithm && call.within !== undefined && this.detections.has([file.path, call.within, algorithm.family, algorithm.purpose].join('|'))) continue;
      if (algorithm && !isSeen(call, algorithm)) this.report(file, call.line, algorithm, text, api, confidence, source);
    }
    if (resolved.values.length === 0 && (resolved.params.length === 0 || resolved.open) && !guessed && !(optional && resolved.absent)) {
      const list = kind !== 'jwt' && OTHER_KINDS.has(kind) ? this.otherUnresolved : this.unresolved;
      // A JavaScript helper can have many callers, far from any crypto. The crypto call inside it is listed once instead.
      if (through && file.platform === 'node' && list === this.unresolved) through.open ||= !isTestPath(file.path);
      else list.set(file.path + ':' + call.line, { file: file.path, line: call.line, api });
      if (through) through[reached] = true;
    }
  }

  private report(file: SourceFile, line: number, found: Pick<FixedApi, 'family' | 'purpose'> & { service?: Service }, algorithm: string, api: string, confidence: Confidence, source: Location | null): void {
    const key = [file.path, line, found.family, found.purpose].join('|');
    if (this.detections.has(key)) return;
    if (source) this.sources.add(source.file + ':' + source.line);
    this.detections.set(key, { file: file.path, line, family: found.family, purpose: found.purpose, algorithm, api, confidence, source, nearPostQuantum: file.mentionsPostQuantumKem, ...(found.service ? { service: found.service } : {}) });
  }

  /** Checks that a short name really comes from the expected library. */
  private isFrom(file: SourceFile, path: string[], packages: string[]): boolean {
    const qualified = path.join('.');
    const imports = file.platform === 'dotnet' ? [...file.imports.map((name) => name.replace(/^global /, '')), ...this.globalImports] : file.imports;
    const inside = (name: string, pkg: string): boolean => name === pkg || name.startsWith(pkg + '.') || (file.platform === 'node' && name.startsWith(pkg + '/'));
    return packages.some((pkg) => inside(qualified, pkg) || inside(file.namespace, pkg) || imports.some((name) => inside(name, pkg)));
  }

  /** Libraries share names such as SignatureAlgorithm, so an import of exactly this type decides. */
  private importedElsewhere(file: SourceFile, type: string, packages: string[]): boolean {
    const exact = file.imports.filter((name) => name.endsWith('.' + type));
    return exact.length > 0 && !exact.some((name) => packages.some((pkg) => name.startsWith(pkg + '.')));
  }

  private lineage(cls: string): string[] {
    const seen = new Set([cls]);
    for (const name of seen) for (const parent of this.parents.get(name) ?? []) if (seen.size < 50) seen.add(parent);
    return [...seen];
  }

  private findVariable(context: Context, name: string): { variable: Variable; context: Context } | null {
    const method = holderOf(context.method, name);
    const local = method?.locals.get(name);
    if (local) return { variable: local, context: { ...context, method } };
    const param = method?.params.find((p) => p.name === name);
    if (param) return { variable: { type: param.type, values: [] }, context };
    for (const cls of this.lineage(context.cls)) {
      const field = this.findField(cls, name, context.file);
      if (field) return field;
    }
    for (const owner of this.topLevelOwners(context.file, name)) {
      const variable = owner.fields.get(owner.topLevel)?.get(name);
      if (variable) return { variable, context: { file: owner, cls: owner.topLevel, method: null } };
    }
    return null;
  }

  /** Files whose functions and constants outside any class can be used here by their plain name. */
  private topLevelOwners(from: SourceFile, name: string): (SourceFile & { topLevel: string })[] {
    if (!from.topLevel) return [];
    const imported = from.imports.filter((i) => i.endsWith('.' + name) || i.endsWith('.*')).map((i) => i.slice(0, i.lastIndexOf('.')));
    return [...new Set([from.namespace, ...imported])].flatMap((namespace) => (namespace.startsWith('./') ? this.lineage(namespace) : [namespace])).flatMap((namespace) => this.topLevelFiles.get(namespace) ?? []);
  }

  private findField(cls: string, name: string, from: SourceFile): { variable: Variable; context: Context } | null {
    const owner = this.nearest((this.fieldsByClass.get(cls) ?? []).filter((known) => known.fields.has(name)), cls, from);
    const variable = owner?.fields.get(name);
    return owner && variable ? { variable, context: { file: owner.file, cls, method: null } } : null;
  }

  /** Several files can have a class with the same name. This picks the one that 'from' means, or none. */
  private nearest<T extends { file: SourceFile }>(owners: T[], cls: string, from: SourceFile): T | undefined {
    const imported = (file: SourceFile): boolean => from.imports.some((i) => i === file.namespace + '.' + cls || i === file.namespace + '.*') || file.namespace === from.namespace;
    return owners.find((o) => o.file === from) ?? owners.find((o) => o.file.path === from.path) ?? owners.find((o) => imported(o.file)) ?? (new Set(owners.map((o) => o.file.path)).size === 1 ? owners[0] : undefined);
  }

  /** Reads 'Alg.RSA.id()', 'Alg.RSA.id' and 'Alg.RSA.name()'. Returns null when the path does not name an enum constant. */
  private resolveEnum(path: string[], context: Context, depth: number): Resolved | null {
    const member = path.at(-1) ?? '';
    const name = path.at(-2) ?? '';
    const isName = member === 'name' || member === 'toString';
    const variable = path.length === 2 ? this.findVariable(context, name)?.variable : undefined;
    const imported = path.length === 2 && !variable ? context.file.imports.find((i) => i.endsWith('.' + name))?.split('.').at(-2) : undefined;
    const cls = path.at(-3) ?? imported ?? this.typeOf(variable);
    const owner = this.nearest(this.enumsByName.get(cls) ?? [], cls, context.file);
    if (!owner) return null;
    const declared = (this.methods.get(cls + '.' + member) ?? []).filter(({ file }) => file === owner.file);
    const field = owner.file.fields.get(cls)?.get(member);
    const nameOf = (constant: string, { call }: EnumConstant): Resolved['values'][number] => ({ text: constant, at: { file: owner.file.path, line: call.line } });
    if (variable) return isName && declared.length === 0 && !field ? { values: [...owner.constants].map(([key, constant]) => nameOf(key, constant)), params: [] } : null;
    const constant = owner.constants.get(name);
    if (!constant) return null;

    const inside = { file: owner.file, cls, method: null };
    const special = constant.methods.filter((method) => method.name === member);
    const shared = declared.map(({ method }) => method).filter((method) => ![...owner.constants.values()].some((other) => other.methods.includes(method)));
    const results = (special.length > 0 ? special : shared).flatMap((method) => method.results.map((result) => this.resolve(result, { ...inside, method }, depth + 1)));
    if (declared.length === 0 && field) results.push(this.resolveVariable({ variable: field, context: inside }, depth));
    if (declared.length === 0 && !field && isName) return { values: [nameOf(name, constant)], params: [] };
    // A constructor parameter has the value that this constant gives it.
    const { values, params } = merge(results);
    const given = params
      .filter(({ method }) => method.name === '<init>' && accepts(method.params, constant.call))
      .flatMap(({ method, index }) => argumentOf(constant.call, method.params, index) ?? method.params[index]?.fallback ?? [])
      .map((arg) => this.resolve(arg, inside, depth + 1));
    return merge([{ values, params: [] }, ...given]);
  }

  private resolve(expr: Expr, context: Context, depth: number): Resolved {
    const none: Resolved = { values: [], params: [] };
    if (depth > MAX_DEPTH || ++this.steps > MAX_STEPS) return none;
    switch (expr.k) {
      case 'str':
        return { values: [{ text: expr.v, at: { file: context.file.path, line: expr.line } }], params: [] };
      case 'alt':
        return merge(expr.options.map((option) => this.resolve(option, context, depth + 1)));
      case 'concat': {
        const parts = expr.parts.map((part) => this.resolve(part, context, depth + 1).values);
        if (parts.reduce((count, values) => count * values.length, 1) > MAX_COMBINATIONS) return none;
        const joined = parts.reduce((starts, ends) => starts.flatMap((start) => ends.map((end) => ({ text: start.text + end.text, at: start.at }))));
        return { values: joined, params: [] };
      }
      case 'ref': {
        const path = this.withDefaultName(expr.path).filter((part) => part !== 'this' && !SINGLETON.has(part));
        const name = path.at(-1) ?? '';
        if (path.length === 1) {
          const method = holderOf(context.method, name);
          const isLocal = method?.locals.has(name) ?? false;
          const param = method?.params.findIndex((p) => p.name === name) ?? -1;
          if (!isLocal && param >= 0 && expr.path.length === 1 && method) return { values: [], params: [{ method, index: param }] };
          const found = this.findVariable(context, name) ?? this.findStaticImport(context.file, name);
          return found ? this.resolveVariable(found, depth) : none;
        }
        if (context.file.platform === 'go') return this.resolveGoField(expr, path, context, depth);
        const constant = this.resolveEnum(path, context, depth);
        if (constant) return constant;
        const owner = path.at(-2) ?? '';
        const known = KNOWN_CONSTANTS.get(owner + '.' + name);
        if (known) return { values: [{ text: known, at: { file: context.file.path, line: expr.line } }], params: [] };
        // 'scheme.name' is a field of the class that 'scheme' has.
        const type = path.length === 2 ? this.typeOf(this.findVariable(context, owner)?.variable) : '';
        for (const cls of this.lineage(type || owner)) {
          const found = this.findField(cls, name, context.file);
          if (found) return this.resolveVariable(found, depth);
        }
        return context.file.platform === 'node' ? this.resolveProperty(expr, context, depth) : none;
      }
      case 'prop':
        return this.resolveProperty(expr, context, depth);
      case 'call': {
        if (expr.created) return none;
        if (context.file.platform === 'go') return this.resolveGoCall(expr.path, context, depth);
        const path = this.withDefaultName(expr.path.length > 1 && expr.path[0] === 'this' ? expr.path.slice(1) : expr.path);
        const constant = path.length > 1 ? this.resolveEnum(path, context, depth) : null;
        if (constant) return constant;
        if (path.length > 2) return none;
        const onValue = path.length === 2 && !/^[A-Z.]/.test(path[0] ?? '');
        const owner = path.length === 2 ? (path[0] ?? '') : context.cls;
        const name = path.at(-1) ?? '';
        // 'spec.algorithm()' is a method of the class that 'spec' has.
        const type = onValue ? this.typeOf(this.findVariable(context, owner)?.variable) : '';
        const outside = path.length === 1 || onValue ? this.topLevelOwners(context.file, name).map((file) => file.topLevel) : [];
        const own = onValue ? (type ? this.lineage(type) : []) : this.lineage(owner);
        for (const cls of new Set([...own, ...outside])) {
          const found = this.methods.get(cls + '.' + name)?.filter(({ method }) => !onValue || method.extension || own.includes(cls));
          if (!found?.length) continue;
          const results = found.flatMap(({ file, method }) => method.results.map((result) => this.resolve(result, { file, cls, method }, depth + 1)));
          // A parameter of the helper is not a parameter of its caller. A constructor parameter is known where the object is created.
          const { values, params } = merge(results);
          const created = params.filter(({ method }) => method.name === '<init>');
          return { values, params: created, open: created.length > 0 };
        }
        return none;
      }
      default:
        return none;
    }
  }

  private resolveProperty(expr: Expr, context: Context, depth: number): Resolved {
    const { items, params, absent } = this.expand(expr, context, depth);
    const values = items.map((item) => this.resolve(item.expr, item.context, depth + 1));
    return { ...merge([{ values: [], params }, ...values]), absent: absent ?? false };
  }

  /** Follows names and properties to the objects and texts behind them. */
  private expand(expr: Expr, context: Context, depth: number): Expanded {
    const none: Expanded = { items: [], params: [] };
    if (depth > MAX_DEPTH || ++this.steps > MAX_STEPS) return none;
    const join = (parts: Expanded[]): Expanded => ({ items: parts.flatMap((part) => part.items).slice(0, MAX_VALUES), params: parts.flatMap((part) => part.params).slice(0, MAX_VALUES), absent: parts.length > 0 && parts.every((part) => part.absent) });
    const ofVariable = (found: { variable: Variable; context: Context }): Expanded => join(found.variable.values.map((value) => this.expand(value.expr, { ...found.context, method: value.method ?? found.context.method }, depth + 1)));
    switch (expr.k) {
      case 'alt':
        return join(expr.options.map((option) => this.expand(option, context, depth + 1)));
      case 'ref': {
        if (this.isGoConstant(expr.path, context)) return { items: [{ expr, context }], params: [] };
        const path = expr.path.length === 1 && expr.path[0]?.startsWith('./') ? [...expr.path, 'default'] : this.withDefaultName(expr.path).filter((part) => part !== 'this');
        const name = path.at(-1) ?? '';
        if (path.length < 2) {
          const method = expr.path.length === 1 ? holderOf(context.method, name) : null;
          const index = method && !method.locals.has(name) ? method.params.findIndex((param) => param.name === name) : -1;
          if (method && index >= 0) return { items: [], params: [{ method, index }] };
          const found = this.findVariable(context, name);
          return found ? ofVariable(found) : none;
        }
        const owner = path.at(-2) ?? '';
        const type = path.length === 2 ? this.typeOf(this.findVariable(context, owner)?.variable) : '';
        for (const cls of path.length === 2 ? this.lineage(type || owner) : []) {
          const found = this.findField(cls, name, context.file);
          if (found) return ofVariable(found);
        }
        return this.expand({ k: 'prop', of: { k: 'ref', path: expr.path[0] === 'this' ? expr.path.slice(0, -1) : path.slice(0, -1), line: expr.line }, name }, context, depth + 1);
      }
      case 'prop': {
        const { items, params } = this.expand(expr.of, context, depth + 1);
        const parts = items.map(({ expr: item, context: at }): Expanded => {
          if (item.k === 'call' && item.created) {
            // A property of 'new KeyParams()' has the value that the class gives it.
            const found = this.lineage(item.path.at(-1) ?? '').map((cls) => this.findField(cls, expr.name, at.file)).find((variable) => variable !== null);
            return found ? ofVariable(found) : none;
          }
          if (item.k !== 'object') return expr.name === '*' ? { items: [{ expr: item, context: at }], params: [] } : none;
          const given = item.props.filter((prop) => prop.name === expr.name || (expr.name === '*' && prop.name !== '...'));
          if (given.length > 0) return join(given.map((prop) => this.expand(prop.value, at, depth + 1)));
          const spread = item.props.filter((prop) => prop.name === '...');
          return spread.length > 0 ? join(spread.map((prop) => this.expand({ k: 'prop', of: prop.value, name: expr.name }, at, depth + 1))) : { ...none, absent: true };
        });
        return join([...(params.length > 0 ? [{ items: [], params: params.map((param) => ({ ...param, prop: param.prop ? param.prop + '.' + expr.name : expr.name })) }] : []), ...parts]);
      }
      case 'call': {
        if (expr.created || this.isGoName(expr.path, context, depth)) return { items: [{ expr, context }], params: [] };
        // A function of this file or class that returns the options.
        const path = this.withDefaultName(expr.path.filter((part) => part !== 'this'));
        const name = path.at(-1) ?? '';
        const owners = path.length > 1 ? this.lineage(path.at(-2) ?? '') : [...this.lineage(context.cls), ...this.topLevelOwners(context.file, name).map((file) => file.topLevel)];
        const found = owners.map((cls) => this.methods.get(cls + '.' + name)).find((methods) => methods?.length);
        // A parameter of that function is not a parameter here.
        return { ...join((found ?? []).flatMap(({ file, method }) => method.results.map((result) => this.expand(result, { file, cls: method.cls, method }, depth + 1)))), params: [] };
      }
      default:
        return { items: [{ expr, context }], params: [] };
    }
  }

  /** Gives the default export of a file the name that it has in that file, and follows '@company/keys' or '@/keys' to the file in this project. */
  private withDefaultName(path: string[]): string[] {
    const [head = '', first = ''] = path;
    if (path.length > 1 && PROJECT_PACKAGE.test(head) && !isLibraryName(path.join('.'))) {
      // Without the settings of the project, only a name that one file has is clear.
      const owners = this.projectNames.get(first);
      if (owners?.size === 1) return [...owners, ...path.slice(1)];
      return this.fieldsByClass.get(first)?.length === 1 ? path.slice(1) : path;
    }
    if (path.length !== 2 || path[1] !== 'default' || !path[0]?.startsWith('./')) return path;
    const name = this.lineage(path[0]).flatMap((module) => this.topLevelFiles.get(module) ?? []).find((file) => file.defaultName)?.defaultName;
    return name ? [path[0], name] : path;
  }

  /** The class of a variable. For 'var spec = new KeySpec()' it comes from the value. */
  private typeOf(variable: Variable | undefined): string {
    if (!variable) return '';
    if (variable.type && variable.type !== 'var') return variable.type;
    const value = variable.values[0]?.expr;
    const created = value?.k === 'call' ? (value.path.at(-1) ?? '') : '';
    return this.parents.has(created) ? created : '';
  }

  private resolveVariable(found: { variable: Variable; context: Context }, depth: number): Resolved {
    const { file, cls, method } = found.context;
    return merge(found.variable.values.map((value) => this.resolve(value.expr, { file, cls, method: value.method ?? method }, depth + 1)));
  }

  /** Go paths start with the import path of a package, with the name of a variable, or with '=' and a type. '()' stands for a call. */
  private checkGoCall(file: SourceFile, call: Call): void {
    const [head = '', member = '', type = ''] = call.path;
    if (head === '{}') {
      const setting = GO_SETTINGS.find((rule) => rule.type.test(type) && rule.name.test(member));
      if (setting && call.args[0]) this.checkName(file, call, call.args[0], setting.kind, setting.api + ' ' + member, 'high', true);
      return;
    }
    if (call.kind === 'new') {
      const created = call.args.length > 0 ? goCreated(head) : null;
      if (created) this.report(file, call.line, created, created.family, head, 'high', null);
      return;
    }
    this.steps = 0;
    const context = { file, cls: call.cls, method: call.method };
    const apis = this.goApis(call.path, context).map((api) => ({ api, ...splitApi(api) }));
    let known = false;
    // The functions of a package are found by checkGoNames, also when they are only passed on.
    for (const { api, name } of apis) {
      const fixed = name.includes('.') ? goFixed(api) : null;
      if (fixed) this.report(file, call.line, fixed, fixed.family, api, 'high', null);
      // The type is known, so the call does something else, or uses a key such as ML-DSA.
      if (fixed || goKey(api.slice(0, api.lastIndexOf('.'))) !== undefined) known = true;
    }
    if (known) return;
    for (const { api, pkg, name } of apis) {
      const plain = pkg + '.' + name;
      const place = { file: file.path, line: call.line, api: plain };
      const byKey = GO_KEY_ARGUMENTS.find((rule) => rule.api.test(plain));
      const key = byKey && call.args[byKey.arg];
      if (byKey && key) {
        const families = [...new Set(this.goExprTypes(key, context, 0).map(goKey))].filter((family) => family !== undefined);
        for (const family of families) {
          if (!family) continue;
          const purpose = byKey.purpose === 'unknown' && family !== 'RSA' ? (family === 'ECDH' || family === 'XDH' ? 'key-exchange' : 'signature') : byKey.purpose;
          this.report(file, call.line, { family, purpose }, family, api, 'high', null);
        }
        if (families.length === 0 && !byKey.quiet) this.unresolved.set(file.path + ':' + call.line, place);
        return;
      }
      const rule = GO_NAMED.find((item) => item.api.test(plain));
      const arg = rule && call.args[rule.arg];
      if (rule && arg) {
        this.checkName(file, call, arg, rule.kind, api, 'high');
        return;
      }
      const signer = GO_SIGNERS.find((item) => item.api.test(plain));
      const chosen = signer && call.args[0];
      if (chosen) {
        const { values, constant } = this.resolve(propertyOf(chosen, signer.prop), context, 0);
        if (values.length === 0 && !constant) this.unresolved.set(file.path + ':' + call.line, place);
        return;
      }
      if (GO_UNKNOWN.test(plain)) this.unresolved.set(file.path + ':' + call.line, place);
    }
  }

  /** Functions and constants of packages, such as rsa.GenerateKey and jwt.SigningMethodRS256. */
  private checkGoNames(file: SourceFile): void {
    const seen = new Set<string>();
    const isRepeated = ({ list }: Ref, { family, purpose }: Pick<FixedApi, 'family' | 'purpose'>): boolean => {
      const key = [list, family, purpose].join('|');
      const repeated = list !== undefined && seen.has(key);
      seen.add(key);
      return repeated;
    };
    for (const ref of file.refs) {
      const [head = '', name = ''] = ref.path;
      if (ref.compared || !file.imports.includes(head)) continue;
      const api = head + '.' + name;
      const found = goFixed(api) ?? goConstant(api);
      if (this.allCrypto) this.listOther(file, ref.line, isGoCryptoConstant(api) ? classifyOtherConstant(name.replace(/^SigningMethod|^\w+Algorithm(?=[A-Z]{2})/, '')) : classifyGoCall(splitApi(api).pkg, name), name, api, null);
      if (!found || isRepeated(ref, found)) continue;
      // 'ecdsa.GenerateKey(elliptic.P256(), rand.Reader)' is one finding.
      if (head === 'crypto/elliptic' && ['ECDSA|signature', 'EC|unknown', 'ECDH|key-exchange'].some((key) => this.detections.has([file.path, ref.within ?? ref.line, key].join('|')))) continue;
      this.report(file, ref.line, found, goFixed(api) ? found.family : name, api, 'high', null);
    }
  }

  /** What a call can mean: 'crypto/rsa.GenerateKey', or 'crypto/rsa.PrivateKey.Sign' for a method of a key. */
  private goApis(path: string[], context: Context, depth = 0): string[] {
    const [head = '', ...rest] = path;
    const member = rest.at(-1);
    if (member === undefined) return [];
    if (rest.length === 1 && isGoPackage(head, context.file)) return [head + '.' + member];
    return [...new Set(this.goTypes(path.slice(0, -1), context, depth).flatMap((type) => this.lineage(type)).map((type) => type + '.' + member))];
  }

  /** The possible types of a value, such as 'crypto/rsa.PrivateKey'. Pointers and lists have the type of what they hold. */
  private goTypes(path: string[], context: Context, depth: number): string[] {
    if (depth > MAX_DEPTH || ++this.steps > MAX_STEPS) return [];
    const [head = '', first = ''] = path;
    const inPackage = isGoPackage(head, context.file);
    let types: string[];
    let next = 1;
    if (head.startsWith('=')) types = [head.slice(1)];
    else if (inPackage) {
      const called = path[2] === '()';
      types = called ? this.goResults(head + '.' + first, 0, depth) : this.goFieldTypes(head, first, depth, context.file);
      next = called ? 3 : 2;
    } else {
      const found = this.findVariable(context, head);
      types = found ? this.goVariableTypes(found, depth) : [];
    }
    for (; next < path.length; next++) {
      const name = path[next] ?? '';
      const called = path[next + 1] === '()';
      types = [...new Set(types.flatMap((type) => this.lineage(type)).flatMap((type) => (called ? this.goResults(type + '.' + name, 0, depth) : this.goFieldTypes(type, name, depth, context.file))))];
      if (called) next++;
    }
    return types;
  }

  private goVariableTypes({ variable, context }: { variable: Variable; context: Context }, depth: number): string[] {
    const { type } = variable;
    const cached = this.goVariables.get(variable);
    if (cached) return cached;
    const declared = type ? [type] : [];
    if (this.isGoType(type)) return declared;
    // A variable can get its value from itself, as in 'key = key.next()'.
    this.goVariables.set(variable, declared);
    const types = [...new Set([...declared, ...variable.values.slice(0, MAX_VALUES).flatMap((value) => this.goExprTypes(value.expr, { ...context, method: value.method ?? context.method }, depth + 1))])];
    // Far from the start, the limits may have cut something off.
    if (depth <= MAX_DEPTH / 2 && this.steps <= MAX_STEPS) this.goVariables.set(variable, types);
    else this.goVariables.delete(variable);
    return types;
  }

  /** False for an interface, where the values say more. */
  private isGoType(type: string): boolean {
    return goKey(type) !== undefined || this.parents.has(type) || (this.fieldsByClass.has(type) && this.isProjectType(type));
  }

  /** Fields of a type from another module, such as x509.Certificate, say nothing about other values of that type. */
  private isProjectType(cls: string): boolean {
    return this.topLevelFiles.has(cls) || this.topLevelFiles.has(cls.slice(0, cls.lastIndexOf('.')));
  }

  private goFieldTypes(cls: string, name: string, depth: number, from: SourceFile): string[] {
    const { pkg, name: type } = splitApi(cls + '.');
    const known = GO_TYPES.get(pkg + '.' + type + name);
    return known ? [known] : this.goFields(cls, name, from).flatMap((found) => this.goVariableTypes(found, depth));
  }

  /** The type of one result of a function or method. A conversion such as ed25519.PrivateKey(data) looks like a call too. */
  private goResults(api: string, index: number, depth: number): string[] {
    const { pkg, name } = splitApi(api);
    const known = GO_TYPES.get(pkg + '.' + name)?.split(',')[index];
    if (known) return [known];
    if (this.isGoType(api)) return index === 0 ? [api] : [];
    return (this.methods.get(api) ?? []).flatMap(({ file, method }) => {
      const type = method.returns.split(',')[index] ?? '';
      const results = index === 0 && !this.isGoType(type) ? method.results.flatMap((result) => this.goExprTypes(result, { file, cls: method.cls, method }, depth + 1)) : [];
      return [...(type ? [type] : []), ...results];
    });
  }

  private goExprTypes(expr: Expr, context: Context, depth: number): string[] {
    if (depth > MAX_DEPTH || ++this.steps > MAX_STEPS) return [];
    switch (expr.k) {
      case 'ref':
        return this.goTypes(expr.path, context, depth + 1);
      case 'call':
        return expr.created ? [expr.path.join('.')] : this.goTypes([...expr.path, '()'], context, depth + 1);
      case 'object':
        return expr.type ? [expr.type] : [];
      case 'alt':
        return expr.options.flatMap((option) => this.goExprTypes(option, context, depth + 1));
      case 'prop': {
        const index = /^#(\d+)$/.exec(expr.name)?.[1];
        if (index === undefined) return this.goExprTypes(expr.of, context, depth + 1);
        return expr.of.k === 'call' && !expr.of.created ? this.goApis(expr.of.path, context, depth + 1).flatMap((api) => this.goResults(api, Number(index), depth + 1)) : [];
      }
      default:
        return [];
    }
  }

  /** Values of a field can be set in several files. The class is a full import path, so there is only one with this name. Values from tests count in tests only. */
  private goFields(cls: string, name: string, from: SourceFile): { variable: Variable; context: Context }[] {
    if (!this.isProjectType(cls)) return [];
    return (this.fieldsByClass.get(cls) ?? []).flatMap(({ file, fields }) => {
      if (isTestPath(file.path) && !isTestPath(from.path)) return [];
      const variable = fields.get(name);
      return variable ? [{ variable, context: { file, cls, method: null } }] : [];
    });
  }

  private resolveGoField(expr: Expr, path: string[], context: Context, depth: number): Resolved {
    const [head = ''] = path;
    if (this.isGoConstant(path, context)) return { values: [], params: [], constant: true };
    const owners = path.length === 2 && isGoPackage(head, context.file) ? [head] : this.goTypes(path.slice(0, -1), context, depth + 1).flatMap((type) => this.lineage(type));
    const found = merge([...new Set(owners)].flatMap((cls) => this.goFields(cls, path.at(-1) ?? '', context.file)).map((field) => this.resolveVariable(field, depth)));
    return found.constant || found.values.length + found.params.length > 0 ? found : this.resolveProperty(expr, context, depth);
  }

  /** True for a constant such as jose.RS256. */
  private isGoConstant(path: string[], { file }: Context): boolean {
    return file.platform === 'go' && path.length === 2 && file.imports.includes(path[0] ?? '') && isGoCryptoConstant(path.join('.'));
  }

  /** True for a call such as jose.SignatureAlgorithm(name), which is checked itself. */
  private isGoName(path: string[], context: Context, depth: number): boolean {
    return context.file.platform === 'go' && this.goApis(path, context, depth + 1).map(splitApi).some(({ pkg, name }) => GO_NAMED.some((rule) => rule.api.test(pkg + '.' + name)));
  }

  private resolveGoCall(path: string[], context: Context, depth: number): Resolved {
    if (this.isGoName(path, context, depth)) return { values: [], params: [], constant: true };
    const results = this.goApis(path, context, depth + 1).flatMap((api) => this.methods.get(api) ?? []).flatMap(({ file, method }) => method.results.map((result) => this.resolve(result, { file, cls: method.cls, method }, depth + 1)));
    // A parameter of the helper is not a parameter of its caller.
    const { values, constant } = merge(results);
    return { values, params: [], ...(constant ? { constant } : {}) };
  }

  private findStaticImport(file: SourceFile, name: string): { variable: Variable; context: Context } | null {
    for (const imported of file.imports) {
      const parts = imported.split('.');
      const cls = parts.at(-2) ?? '';
      if ((parts.at(-1) === name || parts.at(-1) === '*') && /^[A-Z]/.test(cls)) {
        const found = this.findField(cls, name, file);
        if (found) return found;
      }
    }
    return null;
  }
}

const isImported = (file: SourceFile, head: string): boolean => file.imports.includes(head) || file.imports.some((name) => name.startsWith(head + '.'));
const isGoPackage = (name: string, file: SourceFile): boolean => name === file.namespace || file.imports.includes(name);

/** This helper and all helpers around it that pass the name on. */
function chainOf(start: Wrapper): Wrapper[] {
  const seen = new Set([start]);
  for (const wrapper of seen) for (const outer of wrapper.outer ?? []) seen.add(outer);
  return [...seen];
}

const isOpen = (start: Wrapper): boolean => chainOf(start).some((wrapper) => wrapper.open);
/** True when the name is known in a call of this helper, or of a helper around it. */
const isReached = (start: Wrapper, inTests: boolean): boolean => chainOf(start).some((wrapper) => wrapper.reached || (inTests && wrapper.reachedInTests));

/** True for a call that a rule knows, whatever the project has under the same name. */
const isLibraryName = (api: string): boolean => SCRIPT_UNKNOWN.test(api) || SCRIPT_FIXED.some(([pattern]) => pattern.test(api)) || SCRIPT_NAMED.some((rule) => rule.api.test(api));

/** True for 'const SigningAlgRS256 = "RS256"', which only gives a name to an algorithm. */
const isGoDefinition = (file: SourceFile, call: Call): boolean => file.platform === 'go' && !call.method && call.path.length === 2 && call.args[0]?.k === 'str';

/** A setting such as 'algorithms: [' with one name on each line becomes one setting for each line. */
function linesOf(call: Call): ListItem[] {
  const [arg] = call.args;
  if (arg?.k !== 'alt' || !arg.options.some((item) => 'line' in item && item.line !== call.line)) return [call];
  const seen = new Set<string>();
  return arg.options.map((item) => ({ ...call, seen, args: [item], line: 'line' in item ? item.line : call.line }));
}

function isSeen({ seen }: ListItem, { family, purpose }: Pick<FixedApi, 'family' | 'purpose'>): boolean {
  if (!seen) return false;
  const known = seen.has(family + '|' + purpose);
  seen.add(family + '|' + purpose);
  return known;
}

/** The value at 'header.alg' inside an object. */
const propertyOf = (value: Expr, path = ''): Expr => path.split('.').filter(Boolean).reduce<Expr>((of, name) => ({ k: 'prop', of, name }), value);

/** The function that has a variable or a parameter with this name: this one, or one around it. */
function holderOf(method: Method | null, name: string): Method | null {
  let holder = method;
  while (holder?.outer && !holder.locals.has(name) && !holder.params.some((param) => param.name === name)) holder = holder.outer;
  return holder;
}

const hasTopLevel = (file: SourceFile): file is SourceFile & { topLevel: string } => file.topLevel !== undefined;

/** Parameters with a default value may be left out. */
function accepts(params: Param[], call: Call): boolean {
  const most = params.at(-1)?.variadic ? Number.POSITIVE_INFINITY : params.length;
  return call.args.length <= most && call.args.length >= params.filter((param) => !param.fallback && !param.variadic).length;
}

/** The argument for a parameter, by its name or its position. */
function argumentOf(call: Call, params: Param[], index: number): Expr | undefined {
  const named = call.argNames?.indexOf(params[index]?.name) ?? -1;
  return named >= 0 ? call.args[named] : call.argNames?.[index] ? undefined : call.args[index];
}

function push<T>(map: Map<string, T[]>, key: string, value: T): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

function merge(results: Resolved[]): Resolved {
  const values = new Map(results.flatMap((r) => r.values).map((value) => [value.text + '|' + value.at.file + ':' + value.at.line, value]));
  const params: Resolved['params'] = [];
  for (const param of results.flatMap((r) => r.params)) {
    if (params.length < MAX_VALUES && !params.some(({ method, index, prop }) => method === param.method && index === param.index && prop === param.prop)) params.push(param);
  }
  return { values: [...values.values()].slice(0, MAX_VALUES), params, open: results.some((r) => r.open), constant: results.some((r) => r.constant) };
}
