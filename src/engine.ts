import { classifyName, type Family, type NameKind, type Purpose, type Service } from './algorithms.ts';
import { classifyOther, classifyOtherConstant, NAMED_BY_MEMBER, OTHER_CONSTANTS, OTHER_CONSTRUCTORS, OTHER_KINDS, OTHER_NAMED_APIS, OTHER_PACKAGES, OTHER_RETURNED_KIND, OTHER_STATIC, type OtherAlgorithm } from './inventory.ts';
import type { Call, EnumConstant, Expr, Method, Param, SourceFile, Variable } from './model.ts';
import { classifyJwtConstant, CLOUD_CONSTANTS, CONSTRUCTORS, CURVE_KEYS, GOOGLE_PACKAGES, GOOGLE_SETTER, JWT_CONSTANTS, KEY_METHODS, KMS_PACKAGES, KMS_SETTER, KNOWN_CONSTANTS, NAMED_APIS, PADDING_ARGUMENTS, RETURNED_KIND, STATIC_CALLS, type FixedApi } from './rules.ts';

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
  params: { method: Method; index: number }[];
}

interface Wrapper {
  cls: string;
  name: string;
  params: Param[];
  param: number;
  kind: NameKind;
  api: string;
  extension: boolean | undefined;
  /** True when only the signature of the helper suggests that it opens an algorithm by name. */
  guessed: boolean;
}

interface Context {
  file: SourceFile;
  cls: string;
  method: Method | null;
}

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
  private readonly otherUses = new Map<string, OtherUse>();
  private readonly otherUnresolved = new Map<string, Unresolved>();
  private readonly wrappers = new Map<string, Wrapper>();
  private readonly queue: Wrapper[] = [];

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
      for (const call of file.calls) push(this.callsByName, call.kind === 'new' ? '<init>' : (call.path.at(-1) ?? ''), { file, call });
    }
  }

  run(): Detected {
    for (const file of this.files) {
      for (const method of file.methods) this.guard(file, () => this.addFactoryMethod(file, method));
      for (const call of file.calls) this.guard(file, () => this.checkCall(file, call));
      this.guard(file, () => this.checkConstants(file));
    }
    for (let wrapper = this.queue.shift(); wrapper; wrapper = this.queue.shift()) this.checkWrapperCalls(wrapper);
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
    this.addWrapper({ cls: method.cls, name: method.name, params: method.params, param, kind, api: method.cls + '.' + method.name, extension: method.extension, guessed: true });
  }

  private addWrapper(wrapper: Wrapper): void {
    const key = [wrapper.cls, wrapper.name, wrapper.params.length, wrapper.param, wrapper.kind].join('|');
    if (this.wrappers.has(key)) return;
    this.wrappers.set(key, wrapper);
    this.queue.push(wrapper);
    // A call through an interface or base class reaches this method too.
    for (const cls of this.lineage(wrapper.cls)) {
      const declared = this.methods.get(cls + '.' + wrapper.name)?.some(({ method }) => method.params.length === wrapper.params.length);
      if (cls !== wrapper.cls && wrapper.name !== '<init>' && declared) this.addWrapper({ ...wrapper, cls });
    }
  }

  private checkCall(file: SourceFile, call: Call): void {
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
    for (const ref of file.refs) {
      if (ref.compared || ref.path.length < 2) continue;
      const holder = ref.path.at(-2) ?? '';
      const cloud = CLOUD_CONSTANTS.find((rule) => rule.holders.includes(holder) && this.isFrom(file, ref.path, rule.packages) && !this.importedElsewhere(file, holder, rule.packages));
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
      if (!accepts(wrapper.params, call) || !this.targets(file, call, wrapper)) continue;
      const arg = argumentOf(call, wrapper.params, wrapper.param);
      if (arg) this.guard(file, () => this.checkName(file, call, arg, wrapper.kind, wrapper.api, 'medium', wrapper.guessed));
    }
  }

  private targets(file: SourceFile, call: Call, wrapper: Wrapper): boolean {
    if (call.kind === 'new') return call.path.at(-1) === wrapper.cls;
    const receiver = call.path.slice(0, -1).filter((part) => !SINGLETON.has(part));
    if (receiver.length === 0 || (receiver.length === 1 && receiver[0] === 'this') || wrapper.extension) {
      return this.lineage(call.cls).includes(wrapper.cls) || this.topLevelOwners(file, wrapper.name).some((owner) => owner.topLevel === wrapper.cls) || file.imports.some((name) => name.endsWith('.' + wrapper.cls + '.' + wrapper.name) || name.endsWith('.' + wrapper.cls + '.*'));
    }
    const last = receiver.at(-1) ?? '';
    if (last === wrapper.cls) return true;
    const type = this.findVariable({ file, cls: call.cls, method: call.method }, last)?.variable.type;
    return type !== undefined && type !== '' && this.lineage(type).includes(wrapper.cls);
  }

  private checkName(file: SourceFile, call: Call, arg: Expr, kind: NameKind, api: string, confidence: Confidence, guessed = false): void {
    this.steps = 0;
    const resolved = this.resolve(arg, { file, cls: call.cls, method: call.method }, 0);
    const fallbacks: Resolved[] = [];
    for (const { method, index } of resolved.params) {
      this.addWrapper({ cls: method.cls, name: method.name, params: method.params, param: index, kind, api, extension: method.extension, guessed });
      const fallback = method.params[index]?.fallback;
      const owner = fallback && this.methods.get(method.cls + '.' + method.name)?.find((known) => known.method === method);
      if (owner) fallbacks.push(this.resolve(fallback, { file: owner.file, cls: method.cls, method: null }, 0));
    }
    for (const { text, at } of [...resolved.values, ...merge(fallbacks).values]) {
      const source = at.file !== file.path || at.line !== call.line ? at : null;
      if (this.allCrypto) this.listOther(file, call.line, classifyOther(text), text, api, source);
      const algorithm = classifyName(text, kind);
      if (algorithm) this.report(file, call.line, algorithm, text, api, confidence, source);
    }
    if (resolved.values.length === 0 && (resolved.params.length === 0 || resolved.open) && !guessed) {
      const list = OTHER_KINDS.has(kind) ? this.otherUnresolved : this.unresolved;
      list.set(file.path + ':' + call.line, { file: file.path, line: call.line, api });
    }
  }

  private report(file: SourceFile, line: number, found: Pick<FixedApi, 'family' | 'purpose'> & { service?: Service }, algorithm: string, api: string, confidence: Confidence, source: Location | null): void {
    const key = [file.path, line, found.family, found.purpose].join('|');
    if (this.detections.has(key)) return;
    this.detections.set(key, { file: file.path, line, family: found.family, purpose: found.purpose, algorithm, api, confidence, source, nearPostQuantum: file.mentionsPostQuantumKem, ...(found.service ? { service: found.service } : {}) });
  }

  /** Checks that a short name really comes from the expected library. */
  private isFrom(file: SourceFile, path: string[], packages: string[]): boolean {
    const qualified = path.join('.');
    const imports = file.platform === 'dotnet' ? [...file.imports.map((name) => name.replace(/^global /, '')), ...this.globalImports] : file.imports;
    const inside = (name: string, pkg: string): boolean => name === pkg || name.startsWith(pkg + '.');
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
    const local = context.method?.locals.get(name);
    if (local) return { variable: local, context };
    const param = context.method?.params.find((p) => p.name === name);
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
    return [...new Set([from.namespace, ...imported])].flatMap((namespace) => this.topLevelFiles.get(namespace) ?? []);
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
        const path = expr.path.filter((part) => part !== 'this' && !SINGLETON.has(part));
        const name = path.at(-1) ?? '';
        if (path.length === 1) {
          const isLocal = context.method?.locals.has(name) ?? false;
          const param = context.method?.params.findIndex((p) => p.name === name) ?? -1;
          if (!isLocal && param >= 0 && expr.path.length === 1 && context.method) return { values: [], params: [{ method: context.method, index: param }] };
          const found = this.findVariable(context, name) ?? this.findStaticImport(context.file, name);
          return found ? this.resolveVariable(found, depth) : none;
        }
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
        return none;
      }
      case 'call': {
        const path = expr.path.length > 1 && expr.path[0] === 'this' ? expr.path.slice(1) : expr.path;
        const constant = path.length > 1 ? this.resolveEnum(path, context, depth) : null;
        if (constant) return constant;
        if (path.length > 2) return none;
        const onValue = path.length === 2 && !/^[A-Z]/.test(path[0] ?? '');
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
    if (params.length < MAX_VALUES && !params.some(({ method, index }) => method === param.method && index === param.index)) params.push(param);
  }
  return { values: [...values.values()].slice(0, MAX_VALUES), params, open: results.some((r) => r.open) };
}
