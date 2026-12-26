import type { Node } from 'web-tree-sitter';
import { addValue, type Call, callExpr, concatExpr, emptyFile, type Expr, type LanguageId, type Method, type Param, POST_QUANTUM_KEM, type SourceFile, type Variable } from '../model.ts';

interface Scope {
  cls: string;
  method: Method | null;
  /** The line of the call that receives the code. */
  within?: number;
}

const FUNCTIONS = new Set(['arrow_function', 'function_expression', 'function_declaration', 'generator_function', 'generator_function_declaration', 'method_definition']);
/** Syntax around a value that does not change it. */
const WRAPPERS = new Set(['parenthesized_expression', 'as_expression', 'satisfies_expression', 'non_null_expression', 'await_expression']);
/** Calls that hand each item of a list to a function. */
const EACH = /^(forEach|map|flatMap|filter|each|some|every|find)$/;

const named = (node: Node): Node[] => node.namedChildren.filter((child): child is Node => child !== null && !child.isExtra);
const field = (node: Node | null | undefined, name: string): Node | null => node?.childForFieldName(name) ?? null;
const lineOf = (node: Node): number => node.startPosition.row + 1;
const textOf = (node: Node | null | undefined): string => (node?.type === 'string' ? named(node).map((part) => part.text).join('') : (node?.text ?? ''));
const simpleType = (node: Node | null): string => (node?.text ?? '').replace(/^\s*:\s*/, '').replace(/<.*$/s, '').replace(/[\s[\]?]/g, '').split('.').pop() ?? '';

/** The value inside parentheses, 'as', 'await' and '!'. */
function unwrap(node: Node | null | undefined): Node | null {
  let inner = node ?? null;
  while (inner && WRAPPERS.has(inner.type)) inner = named(inner)[0] ?? null;
  return inner;
}

/** Types are not read, so an error inside one hides nothing. */
const TYPES = new Set(['type_annotation', 'type_arguments', 'type_parameters', 'interface_declaration', 'type_alias_declaration', 'ambient_declaration', 'function_signature', 'implements_clause']);

/** True when the parser could not read some code. For 'sql<Row>`select`' it only adds a '!' of its own, which hides nothing. */
function losesCode(node: Node): boolean {
  if (node.isMissing) return node.type !== '!';
  // The grammar stops at a plain '&' in the text or the links of a page.
  if (node.type === 'ERROR') return !/^&[^\n{<]*$/.test(node.text);
  return node.hasError && !TYPES.has(node.type) && node.children.some((child) => child !== null && losesCode(child));
}

/** A file of the project gets a name that starts with './', so that it cannot be mistaken for a package. */
export function moduleName(path: string): string {
  const plain = path.replace(/\.[cm]?[jt]sx?$/i, '').replace(/(^|\/)index$/, '');
  return './' + plain;
}

/** Names that crypto libraries give themselves in a browser, as in window.forge. */
const BROWSER_NAMES: Record<string, string[]> = { nacl: ['tweetnacl'], forge: ['node-forge'], sodium: ['libsodium-wrappers'], openpgp: ['openpgp'], KJUR: ['jsrsasign', 'KJUR'], KEYUTIL: ['jsrsasign', 'KEYUTIL'] };
const BROWSER = new Set(['window', 'globalThis', 'self', 'global']);

/** What an import means: a file of the project, or a package. 'node:crypto' and 'crypto' are the same. */
function importedModule(from: string, source: string): string {
  if (/(^|\/)(tweetnacl(\/.*)?|nacl(-fast)?(\.min)?(\.js)?)$/.test(source)) return 'tweetnacl';
  if (!source.startsWith('.')) return source.replace(/^node:/, '').replace(/\.[cm]?js$/, '');
  const parts = from.split('/').slice(0, -1);
  for (const part of source.split('/')) {
    if (part === '..') parts.pop();
    else if (part !== '.' && part !== '') parts.push(part);
  }
  return moduleName(parts.join('/'));
}

/** Packed libraries are not always named '.min.js'. Code that people write has short lines. */
export const isMinified = (text: string): boolean => text.length > 20_000 && text.length / text.split('\n').length > 500;

/**
 * The grammar does not know 'export type * from' and 'load<typeof import('./keys')>()', which only pass on types. The
 * text keeps its length, so positions stay right.
 */
export const rewriteScript = (text: string): string =>
  text.replace(/^(\s*export )type(?= +\*)/gm, '$1    ').replace(/(<\s*typeof )(import\((?:'[^'\n]*'|"[^"\n]*")\))/g, (_, before: string, type: string) => before + 'x'.padEnd(type.length));

export function readScript(root: Node, path: string, language: LanguageId): SourceFile {
  const file = emptyFile(path, language);
  file.hasSyntaxErrors = losesCode(root);
  const self = moduleName(path);
  file.namespace = self;
  file.topLevel = self;
  const top = new Map<string, Variable>();
  file.fields.set(self, top);

  /** Imported names and what they stand for: createSign is ['crypto', 'createSign'] and keys is ['./src/keys']. */
  const shortNames = new Map<string, string[]>();

  const pathOf = (outer: Node | null | undefined): string[] => {
    const node = unwrap(outer);
    switch (node?.type) {
      case undefined:
        return [];
      case 'identifier':
        return shortNames.get(node.text) ?? [node.text];
      case 'this':
      case 'super':
        return ['this'];
      case 'member_expression': {
        const object = field(node, 'object');
        const name = field(node, 'property')?.text ?? '?';
        const known = object && BROWSER.has(object.text) && Object.hasOwn(BROWSER_NAMES, name) ? BROWSER_NAMES[name] : undefined;
        if (known?.[0] && !file.imports.includes(known[0])) file.imports.push(known[0]);
        return known ?? [...pathOf(object), name];
      }
      case 'subscript_expression': {
        const index = field(node, 'index');
        return [...pathOf(field(node, 'object')), index?.type === 'string' ? textOf(index) : '?'];
      }
      case 'call_expression': {
        const source = requiredModule(node);
        // As in require('crypto').createSign('sha256').
        if (source && !file.imports.includes(source)) file.imports.push(source);
        return source ? [source] : ['?'];
      }
      default:
        return ['?'];
    }
  };

  /** The module in require('x') and import('x'). */
  const requiredModule = (node: Node): string | null => {
    const callee = field(node, 'function');
    const source = named(field(node, 'arguments') ?? node)[0];
    return (callee?.type === 'import' || /^(require|dynamicImport)$/.test(callee?.text ?? '')) && source?.type === 'string' ? importedModule(path, textOf(source)) : null;
  };

  const importName = (module: string, name: string, local: string): void => {
    file.imports.push(module + '.' + name);
    if (name === 'default') shortNames.set(local, [module]);
    else if (!module.startsWith('./')) shortNames.set(local, [module, name]);
    else if (local !== name) shortNames.set(local, [name]);
  };

  const importModule = (module: string, local?: string): void => {
    // Everything in the module can be reached through its name.
    file.imports.push(module, module + '.*');
    if (local) shortNames.set(local, [module]);
  };

  /** Finds imports first, because a function can use a name that is imported further down. */
  const readImports = (): void => {
    for (const node of root.descendantsOfType(['import_statement', 'variable_declarator', 'export_statement', 'call_expression'])) {
      if (!node) continue;
      const source = field(node, 'source');
      if (node.type === 'call_expression') {
        // define(['jose'], function (jose) { ... }), as used by RequireJS.
        const list = field(node, 'function')?.text === 'define' ? named(field(node, 'arguments') ?? node) : [];
        const modules = list.find((arg) => arg.type === 'array');
        const receiver = list.find((arg) => FUNCTIONS.has(arg.type));
        const params = named(field(receiver, 'parameters') ?? node);
        for (const [index, item] of (modules ? named(modules) : []).entries()) if (item.type === 'string') importModule(importedModule(path, textOf(item)), receiver ? field(params[index], 'pattern')?.text : undefined);
      } else if (node.type === 'import_statement') {
        const clause = named(node)[0];
        if (clause?.type === 'import_require_clause') importModule(importedModule(path, textOf(field(clause, 'source'))), named(clause)[0]?.text);
        if (!source) continue;
        const module = importedModule(path, textOf(source));
        if (clause?.type !== 'import_clause') importModule(module);
        for (const part of clause?.type === 'import_clause' ? named(clause) : []) {
          if (part.type === 'identifier') importModule(module, part.text);
          if (part.type === 'namespace_import') importModule(module, named(part)[0]?.text);
          if (part.type !== 'named_imports') continue;
          for (const item of named(part)) importName(module, textOf(field(item, 'name')), (field(item, 'alias') ?? field(item, 'name'))?.text ?? '');
        }
      } else if (node.type === 'export_statement') {
        // Names that this file passes on from another file can be imported from here.
        if (source) file.parents.set(self, [...(file.parents.get(self) ?? []), importedModule(path, textOf(source))]);
      } else {
        const value = aliasTarget(field(node, 'value'));
        const target = field(node, 'name');
        if (!value || !target) continue;
        const [module = '', ...rest] = value;
        if (rest.length === 0) importModule(module, target.type === 'identifier' ? target.text : undefined);
        else if (target.type === 'identifier') shortNames.set(target.text, value);
        for (const item of target.type === 'object_pattern' ? named(target) : []) {
          const name = item.type === 'pair_pattern' ? textOf(field(item, 'key')) : item.text;
          const local = item.type === 'pair_pattern' ? (field(item, 'value')?.text ?? '') : item.text;
          if (rest.length === 0) importName(module, name, local);
          else shortNames.set(local, [...value, name]);
        }
      }
    }
  };

  /** The package in 'load("jose") as typeof import("jose")', whatever loads it. */
  const typedImport = (value: Node | null): string | null => {
    const source = value?.type === 'as_expression' ? /^typeof import\(\s*['"]([^'"]+)['"]\s*\)$/.exec(named(value)[1]?.text ?? '')?.[1] : undefined;
    return source ? importedModule(path, source) : null;
  };

  /** The path of an imported name, as in 'const sign = crypto.sign' or 'promisify(crypto.generateKeyPair)'. */
  const aliasTarget = (value: Node | null): string[] | null => {
    const typed = typedImport(value);
    if (typed) return [typed];
    let node = unwrap(value);
    // 'window.crypto && window.crypto.subtle' and 'window.nacl || require("tweetnacl")'.
    while (node?.type === 'binary_expression') {
      const operator = field(node, 'operator')?.text;
      if (operator !== '&&' && operator !== '||' && operator !== '??') return null;
      node = unwrap(field(node, operator === '&&' ? 'right' : 'left'));
    }
    if (node?.type === 'call_expression' && !requiredModule(node) && /(^|\.)promisify$/.test(field(node, 'function')?.text ?? '')) node = unwrap(named(field(node, 'arguments') ?? node)[0]);
    if (!node || !/^(identifier|member_expression|call_expression)$/.test(node.type)) return null;
    const target = pathOf(node);
    if (target.includes('?') || target.length === 0) return null;
    const known = node.type === 'call_expression' || file.imports.includes(target[0] ?? '') || file.imports.some((name) => name.startsWith(target[0] + '.'));
    return (known && !(target[0] ?? '').startsWith('./')) || node.type === 'call_expression' || target.at(-1) === 'subtle' || (target.length > 1 && target.at(-1) === 'crypto') ? target : null;
  };

  const toExpr = (outer: Node | null | undefined): Expr => {
    const node = unwrap(outer);
    switch (node?.type) {
      case 'string':
        return { k: 'str', v: textOf(node), line: lineOf(node) };
      case 'number':
        return { k: 'str', v: node.text, line: lineOf(node) };
      case 'unary_expression': {
        const number = field(node, 'argument');
        return number?.type === 'number' ? { k: 'str', v: field(node, 'operator')?.text + number.text, line: lineOf(node) } : { k: 'unknown' };
      }
      case 'template_string': {
        const parts = named(node).map((part): Expr => (part.type === 'template_substitution' ? toExpr(named(part)[0]) : { k: 'str', v: part.text, line: lineOf(node) }));
        return parts.length === 1 && parts[0] ? parts[0] : parts.length === 0 ? { k: 'str', v: '', line: lineOf(node) } : { k: 'concat', parts };
      }
      case 'identifier':
      case 'shorthand_property_identifier':
        return { k: 'ref', path: shortNames.get(node.text) ?? [node.text], line: lineOf(node) };
      case 'member_expression':
      case 'subscript_expression': {
        const target = pathOf(node);
        // One item of a list or a table, chosen when the program runs: it can be any of them.
        if (target.at(-1) === '?' && !target.slice(0, -1).includes('?')) return { k: 'prop', of: { k: 'ref', path: target.slice(0, -1), line: lineOf(node) }, name: '*' };
        return { k: 'ref', path: target, line: lineOf(node) };
      }
      case 'array':
        return { k: 'alt', options: named(node).map((item) => toExpr(item.type === 'spread_element' ? named(item)[0] : item)) };
      case 'object':
        return { k: 'object', line: lineOf(node), props: named(node).flatMap((item): { name: string; value: Expr }[] => {
          if (item.type === 'pair') return [{ name: textOf(field(item, 'key')), value: toExpr(field(item, 'value')) }];
          if (item.type === 'shorthand_property_identifier') return [{ name: item.text, value: toExpr(item) }];
          return item.type === 'spread_element' ? [{ name: '...', value: toExpr(named(item)[0]) }] : [];
        }) };
      case 'binary_expression': {
        const operator = field(node, 'operator')?.text;
        const right = field(node, 'right');
        if (operator === '+') return concatExpr(toExpr(field(node, 'left')), toExpr(right));
        if (operator === '||' || operator === '??') return { k: 'alt', options: [toExpr(field(node, 'left')), toExpr(right)] };
        return operator === '&&' ? toExpr(right) : { k: 'unknown' };
      }
      case 'ternary_expression':
        return { k: 'alt', options: [toExpr(field(node, 'consequence')), toExpr(field(node, 'alternative'))] };
      case 'call_expression': {
        const callee = pathOf(field(node, 'function'));
        const list = named(field(node, 'arguments') ?? node);
        if (callee.join('.') === 'Object.freeze') return toExpr(list[0]);
        // Later objects replace the properties of earlier ones.
        if (callee.join('.') === 'Object.assign') {
          const parts = list.map(toExpr);
          return { k: 'object', line: lineOf(node), props: parts.flatMap((part) => (part.k === 'object' ? part.props : [{ name: '...', value: part }])) };
        }
        // A setting with a default, as in config.get('jwt.algorithm', 'RS256').
        if (callee.at(-1) === 'get' && list.length === 2) return { k: 'alt', options: [{ k: 'call', path: callee }, toExpr(list[1])] };
        return callExpr(asCallee(callee), () => list.map(toExpr));
      }
      case 'new_expression':
        return { k: 'call', path: pathOf(field(node, 'constructor')), created: true };
      default:
        return { k: 'unknown' };
    }
  };

  /** Calling a whole module means calling what it exports by default. */
  const asCallee = (target: string[]): string[] => (target.length === 1 && target[0]?.startsWith('./') ? [...target, 'default'] : target);

  const addMethod = (cls: string, name: string, outer: Method | null, returns = ''): Method => {
    const method: Method = { cls, name, params: [], returns, locals: new Map(), results: [], ...(outer ? { outer } : {}) };
    file.methods.push(method);
    return method;
  };

  /** Adds the names in '{ alg, hash: h = "sha256" }' as parts of the value. */
  const addPattern = (pattern: Node, value: Expr, target: Map<string, Variable>, method: Method | null): void => {
    for (const item of named(pattern)) {
      if (pattern.type === 'array_pattern') {
        if (item.type === 'identifier') addValue(target, item.text, '', value, method);
        continue;
      }
      const inner = item.type === 'pair_pattern' ? field(item, 'value') : item;
      const hasDefault = inner?.type === 'assignment_pattern' || inner?.type === 'object_assignment_pattern';
      const local = hasDefault ? field(inner, 'left') : inner;
      if (!local || item.type === 'rest_pattern') continue;
      const part: Expr = { k: 'prop', of: value, name: item.type === 'pair_pattern' ? textOf(field(item, 'key')) : local.text };
      const full: Expr = hasDefault ? { k: 'alt', options: [part, toExpr(field(inner, 'right'))] } : part;
      if (local.type.endsWith('_pattern') && local.type !== 'shorthand_property_identifier_pattern') addPattern(local, full, target, method);
      else addValue(target, local.text, '', full, method);
    }
  };

  /** Reads the parameters and the body of a function. A function without a name keeps its parameters to itself. */
  const readFunction = (node: Node, cls: string, name: string, outer: Method | null, items?: Expr): Method => {
    const method = addMethod(cls, name, outer, simpleType(field(node, 'return_type')).replace(/^Promise$/, ''));
    const single = field(node, 'parameter');
    const list = single ? [single] : named(field(node, 'parameters') ?? node).filter((child) => child.type.endsWith('_parameter'));
    list.forEach((param, index) => {
      const pattern = single ?? field(param, 'pattern');
      if (!pattern) return;
      const type = simpleType(field(param, 'type'));
      const value = field(param, 'value');
      if (!name) {
        const known: Expr | null = index === 0 && items ? items : value ? toExpr(value) : null;
        if (pattern.type === 'object_pattern') addPattern(pattern, known ?? { k: 'unknown' }, method.locals, method);
        else addValue(method.locals, pattern.text, type, known, method);
      } else {
        const variadic = pattern.type === 'rest_pattern';
        const plain = pattern.type === 'identifier' ? pattern.text : variadic ? (named(pattern)[0]?.text ?? '') : '{' + index + '}';
        const entry: Param = { name: plain, type, ...(value ? { fallback: toExpr(value) } : param.type === 'optional_parameter' ? { fallback: { k: 'unknown' } } : {}), ...(variadic ? { variadic } : {}) };
        method.params.push(entry);
        if (pattern.type === 'object_pattern') addPattern(pattern, { k: 'ref', path: [plain], line: lineOf(param) }, method.locals, method);
        // 'constructor(private readonly keys: KeyService)' also makes a field.
        const isField = param.children.some((child) => child?.type === 'accessibility_modifier' || child?.type === 'readonly');
        const fields = file.fields.get(cls);
        if (isField && fields) addValue(fields, plain, type, { k: 'ref', path: [plain], line: lineOf(param) }, method);
      }
      if (value) visit(value, { cls, method });
    });
    const body = field(node, 'body');
    if (body && body.type !== 'statement_block') method.results.push(toExpr(body));
    if (body) visit(body, { cls, method });
    return method;
  };

  /** A function that belongs to a name: 'const sign = () => ...', 'exports.sign = function ...' or '{ sign() { ... } }'. */
  const readValue = (value: Node | null, cls: string, name: string, scope: Scope): void => {
    const node = unwrap(value);
    if (!node) return;
    if (FUNCTIONS.has(node.type)) readFunction(node, cls, name, scope.method);
    else if (node.type === 'class') readClass(node, name, scope);
    else if (node.type === 'object') readObject(node, name === 'default' ? cls : name, scope);
    else visit(node, scope);
  };

  const readObject = (node: Node, cls: string, scope: Scope): void => {
    for (const item of named(node)) {
      const key = field(item, 'key') ?? field(item, 'name');
      const value = unwrap(field(item, 'value'));
      if (item.type === 'method_definition') readFunction(item, cls, textOf(key), scope.method);
      else if (item.type === 'pair' && value && FUNCTIONS.has(value.type)) readFunction(value, cls, textOf(key), scope.method);
      else if (item.type === 'pair' && value) {
        // Rules for settings such as { algorithm: 'RS256' } look at these.
        file.calls.push({ kind: 'call', path: ['{}', textOf(key)], args: [toExpr(value)], line: lineOf(item), cls: scope.cls, method: scope.method, ...(scope.within === undefined ? {} : { within: scope.within }) });
        if (POST_QUANTUM_KEM.test(textOf(key))) file.mentionsPostQuantumKem = true;
        visit(value, scope);
      } else visit(item, scope);
    }
  };

  const readClass = (node: Node, given: string, scope: Scope): void => {
    const cls = field(node, 'name')?.text ?? given;
    const fields = file.fields.get(cls) ?? new Map<string, Variable>();
    file.fields.set(cls, fields);
    const heritage = named(node).find((child) => child.type === 'class_heritage');
    const bases = heritage ? named(heritage).flatMap((clause) => (clause.type === 'extends_clause' ? [field(clause, 'value')] : clause.type === 'implements_clause' ? named(clause) : [clause])) : [];
    file.parents.set(cls, [...(file.parents.get(cls) ?? []), ...bases.map((base) => (base?.type.includes('type') ? simpleType(base) : (pathOf(base).at(-1) ?? ''))).filter((base) => base !== '' && base !== cls)]);
    const inside: Scope = { cls, method: null };
    for (const member of named(field(node, 'body') ?? node)) {
      const name = textOf(field(member, 'name') ?? field(member, 'property'));
      if (member.type === 'method_definition') {
        readFunction(member, cls, name === 'constructor' ? '<init>' : name, scope.method);
      } else if (member.type.endsWith('field_definition')) {
        const value = field(member, 'value');
        addValue(fields, name, simpleType(field(member, 'type')) || createdType(value), value ? toExpr(value) : null, null);
        addSetting(name, value, member, inside);
        readValue(value, cls, name, inside);
        for (const decorator of named(member).filter((child) => child.type === 'decorator')) visit(decorator, inside);
      } else if (member.type === 'decorator' || member.type === 'class_static_block') visit(member, inside);
    }
    for (const decorator of named(node).filter((child) => child.type === 'decorator')) visit(decorator, scope);
  };

  const createdType = (value: Node | null): string => {
    const node = unwrap(value);
    return node?.type === 'new_expression' ? (pathOf(field(node, 'constructor')).at(-1) ?? '') : '';
  };

  /** A name such as JWT_ALGORITHM can hold an algorithm. */
  const addSetting = (name: string, value: Node | null, node: Node, scope: Scope): void => {
    if (value && /alg/i.test(name)) file.calls.push({ kind: 'call', path: ['{}', name], args: [toExpr(value)], line: lineOf(node), cls: scope.cls, method: scope.method });
  };

  const declare = (node: Node, scope: Scope): void => {
    const target = field(node, 'name');
    const value = field(node, 'value');
    const place = scope.method?.locals ?? top;
    if (target?.type === 'identifier') {
      addSetting(target.text, value, node, scope);
      // An imported name has its own entry, so 'const crypto = require("crypto")' is not a variable.
      if (!shortNames.has(target.text)) addValue(place, target.text, simpleType(field(node, 'type')) || createdType(value), value ? toExpr(value) : null, scope.method);
      readValue(value, scope.cls, target.text, scope);
      return;
    }
    if (target && value && !(aliasTarget(value) !== null)) addPattern(target, toExpr(value), place, scope.method);
    if (value) visit(value, scope);
  };

  /** What this file exports by default, or as a whole with 'module.exports ='. */
  const exportDefault = (value: Node | null, scope: Scope): void => {
    const node = unwrap(value);
    if (!node) return;
    if (node.type === 'identifier') file.defaultName = node.text;
    const own = field(node, 'name')?.text;
    if (own && (FUNCTIONS.has(node.type) || node.type.includes('class'))) file.defaultName = own;
    const expr = toExpr(node);
    addValue(top, 'default', '', expr, null);
    for (const prop of expr.k === 'object' ? expr.props : []) if (prop.name !== '...' && !(prop.value.k === 'ref' && prop.value.path.join('.') === prop.name)) addValue(top, prop.name, '', prop.value, null);
    if (node.type.endsWith('_declaration')) visit(node, scope);
    else readValue(node, self, own ?? 'default', scope);
  };

  const assign = (node: Node, scope: Scope): void => {
    const left = field(node, 'left');
    const right = field(node, 'right');
    const target = pathOf(left);
    const name = target.at(-1) ?? '';
    const owner = target.slice(0, -1).join('.');
    addSetting(name, right, node, scope);
    const kept = target.length > 1 ? unwrap(right) : null;
    if (kept?.type === 'member_expression' || (kept?.type === 'call_expression' && requiredModule(kept)) || (kept?.type === 'identifier' && shortNames.has(kept.text))) {
      const path = pathOf(kept);
      if (!path.includes('?') && path.length <= 4) file.kept = [...(file.kept ?? []), [name, path]];
    }
    if (target.join('.') === 'module.exports') {
      exportDefault(right, scope);
      return;
    }
    if (owner === 'exports' || owner === 'module.exports') {
      if (name === 'default') {
        exportDefault(right, scope);
        return;
      }
      addValue(top, name, '', toExpr(right), scope.method);
      readValue(right, self, name, scope);
      return;
    }
    if (target.length === 1 && left?.type === 'identifier') {
      for (let method = scope.method; ; method = method.outer ?? null) {
        const place = method?.locals ?? top;
        if (place.has(name)) addValue(place, name, '', toExpr(right), scope.method);
        if (place.has(name) || !method) break;
      }
    } else if (owner === 'this') {
      const fields = file.fields.get(scope.cls);
      if (fields) addValue(fields, name, createdType(right), toExpr(right), scope.method);
      readValue(right, scope.cls, name, scope);
      return;
    } else if (target.length > 1 && !target.includes('?')) {
      // 'Signer.prototype.sign = function' and 'signer.sign = function'.
      const cls = target.slice(0, -1).filter((part) => part !== 'prototype').at(-1) ?? '';
      readValue(right, cls, name, scope);
      return;
    }
    if (left) visit(left, scope);
    if (right) visit(right, scope);
  };

  const addCall = (kind: 'call' | 'new', callee: Node | null, node: Node, scope: Scope): void => {
    const target = asCallee(pathOf(callee));
    const list = field(node, 'arguments');
    const args = list?.type === 'arguments' ? named(list) : [];
    const property = callee?.type === 'member_expression' ? field(callee, 'property') : callee;
    const call: Call = { kind, path: target, args: args.map(toExpr), line: lineOf(property ?? node), cls: scope.cls, method: scope.method };
    file.calls.push(call);
    const items = callee?.type === 'member_expression' && EACH.test(target.at(-1) ?? '') ? toExpr(field(callee, 'object')) : undefined;
    for (const arg of args) {
      const inner = unwrap(arg);
      if (inner && FUNCTIONS.has(inner.type)) readFunction(inner, scope.cls, '', scope.method, items);
      else visit(arg, { ...scope, within: call.line });
    }
    if (list && list.type !== 'arguments') visit(list, scope);
    if (callee?.type === 'member_expression') {
      const object = field(callee, 'object');
      if (object) visit(object, scope);
    } else if (callee && callee.type !== 'identifier') visit(callee, scope);
  };

  const visit = (node: Node, scope: Scope): void => {
    switch (node.type) {
      case 'import_statement':
      case 'interface_declaration':
      case 'type_alias_declaration':
      case 'type_annotation':
      case 'type_arguments':
      case 'ambient_declaration':
        return;
      case 'export_statement': {
        const value = field(node, 'value');
        const declaration = field(node, 'declaration');
        if (value) {
          exportDefault(value, scope);
          return;
        }
        if (declaration && node.children.some((child) => child?.type === 'default')) {
          exportDefault(declaration, scope);
          return;
        }
        break;
      }
      case 'class_declaration':
      case 'abstract_class_declaration':
      case 'class':
        readClass(node, '', scope);
        return;
      case 'function_declaration':
      case 'generator_function_declaration':
        readFunction(node, scope.cls, field(node, 'name')?.text ?? 'default', scope.method);
        return;
      case 'arrow_function':
      case 'function_expression':
      case 'generator_function':
        readFunction(node, scope.cls, '', scope.method);
        return;
      case 'variable_declarator':
        declare(node, scope);
        return;
      case 'assignment_expression':
        assign(node, scope);
        return;
      case 'object':
        readObject(node, '{}', scope);
        return;
      case 'enum_declaration': {
        const values = new Map<string, Variable>();
        file.fields.set(field(node, 'name')?.text ?? '', values);
        for (const item of named(field(node, 'body') ?? node)) if (item.type === 'enum_assignment') addValue(values, textOf(field(item, 'name')), '', toExpr(field(item, 'value')), null);
        return;
      }
      case 'for_in_statement': {
        const left = field(node, 'left');
        const right = field(node, 'right');
        if (left?.type === 'identifier' && right) addValue(scope.method?.locals ?? top, left.text, '', toExpr(right), scope.method);
        break;
      }
      case 'return_statement': {
        const value = named(node)[0];
        if (value) scope.method?.results.push(toExpr(value));
        break;
      }
      case 'call_expression':
        if (requiredModule(node)) return;
        addCall('call', unwrap(field(node, 'function')), node, scope);
        return;
      case 'new_expression':
        addCall('new', unwrap(field(node, 'constructor')), node, scope);
        return;
      case 'binary_expression': {
        // A name that is only compared is not used.
        const compared = /^[!=]==?$/.test(field(node, 'operator')?.text ?? '');
        if (compared) return;
        break;
      }
      case 'member_expression': {
        const target = pathOf(node);
        if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
        if (target.includes('?')) break;
        file.refs.push({ path: target, line: lineOf(field(node, 'property') ?? node), compared: false });
        return;
      }
      case 'identifier':
      case 'string_fragment':
        if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
        return;
    }
    for (const child of named(node)) visit(child, scope);
  };

  readImports();
  visit(root, { cls: self, method: null });
  if (POST_QUANTUM_KEM.test(file.imports.join(' '))) file.mentionsPostQuantumKem = true;
  return file;
}
