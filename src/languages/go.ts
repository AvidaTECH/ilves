import type { Node } from 'web-tree-sitter';
import { goConstant, goFixed } from '../go-rules.ts';
import { classifyGoCall } from '../inventory.ts';
import { addValue, concatExpr, emptyFile, type Expr, type Method, POST_QUANTUM_KEM, type SourceFile, type Variable } from '../model.ts';

/** Names in the current block and the blocks around it. A name that hides another one gets its own entry, as in 'key#2'. */
interface Block {
  names: Map<string, string>;
  outer: Block | null;
}

interface Scope {
  method: Method | null;
  block: Block;
  /** The line of the call that receives the code. */
  within?: number;
  /** The list or table around the code. */
  list?: number;
}

/** Names that Go knows without an import. */
const BUILT_IN = new Set(['any', 'bool', 'byte', 'comparable', 'complex64', 'complex128', 'error', 'float32', 'float64', 'int', 'int8', 'int16', 'int32', 'int64', 'rune', 'string', 'uint', 'uint8', 'uint16', 'uint32', 'uint64', 'uintptr', 'true', 'false', 'iota', 'nil', 'append', 'cap', 'clear', 'close', 'complex', 'copy', 'delete', 'imag', 'len', 'make', 'max', 'min', 'new', 'panic', 'print', 'println', 'real', 'recover']);
/** Calls that only turn a value into a pointer, as in aws.String("RSA_2048"). */
const POINTER_CALL = /^(String|Ptr|ToPtr|StringPtr|Pointer)$/;

const named = (node: Node | null | undefined): Node[] => (node?.namedChildren ?? []).filter((child): child is Node => child !== null && child.type !== 'comment');
const field = (node: Node | null | undefined, name: string): Node | null => node?.childForFieldName(name) ?? null;
const lineOf = (node: Node): number => node.startPosition.row + 1;
const textOf = (node: Node): string => node.text.slice(1, -1);
/** The items of 'a, b'. A single value has no list around it. */
const itemsOf = (node: Node | null): Node[] => (node?.type === 'expression_list' ? named(node) : node ? [node] : []);

/** Code made by a tool starts with this line, see 'go help generate'. It is left out, and an empty file takes its place. */
export function withoutGenerated(text: string): string {
  const start = text.slice(0, 20_000).split(/^package\s/m)[0] ?? '';
  return /^\/\/ Code generated .* DO NOT EDIT\.\r?$/m.test(start) ? '' : text;
}

/** Names a package can have when the import does not give one: 'jwt/v5' is jwt, 'go-jose.v2' is jose, and 'jwt-go' is jwt. */
function packageNames(source: string): string[] {
  const parts = source.split('/');
  const last = parts.length > 1 && /^(api)?v\d+\w*$/.test(parts.at(-1) ?? '') ? (parts.at(-2) ?? '') : (parts.at(-1) ?? '');
  const plain = last.replace(/\.v\d+$/, '');
  return [plain, plain.replace(/^go-|-go$/, '').replaceAll('-', ''), plain.replaceAll('-', '_')];
}

/** Since Go 1.26, 'new("RSA_2048")' gives a pointer to a value. The grammar expects a type there, so these become 'Ptr("RSA_2048")', which keeps the length. */
export const rewriteGo = (text: string): string => withoutGenerated(text).replace(/\bnew(?=\((?:["`'\d-]|(?!struct\b|func\b|interface\b)[A-Za-z_][\w.]*\())/g, 'Ptr');

/** 'folder' is the import path of the package, or a name that starts with 'go:' when there is no go.mod file. */
export function readGo(root: Node, path: string, folder: string): SourceFile {
  const file = emptyFile(path, 'go');
  file.hasSyntaxErrors = root.hasError;
  file.namespace = folder;
  file.topLevel = folder;
  const top = new Map<string, Variable>();
  file.fields.set(folder, top);
  /** Names of imported packages in this file, with their import path. */
  const packages = new Map<string, string>();
  /** Packages whose names are used without the package, as in 'import . "crypto/rsa"'. */
  const open: string[] = [];
  let count = 0;

  const fieldsOf = (type: string): Map<string, Variable> => {
    const fields = file.fields.get(type) ?? new Map<string, Variable>();
    file.fields.set(type, fields);
    return fields;
  };

  const lookup = (name: string, block: Block): string | null => {
    for (let at: Block | null = block; at; at = at.outer) {
      const known = at.names.get(name);
      if (known) return known;
    }
    return null;
  };

  /** A plain name: a variable, an imported package, or something that another file of the package declares. */
  const nameOf = (name: string, block: Block): string[] => {
    const local = lookup(name, block);
    if (local) return [local];
    const imported = packages.get(name);
    if (imported) return [imported];
    if (BUILT_IN.has(name)) return [name];
    return [open.find((source) => goFixed(source + '.' + name) || goConstant(source + '.' + name) || classifyGoCall(source, name).length > 0) ?? folder, name];
  };

  /** The type without '*', '[]' and 'map[...]', because a method is called on one item of a list. */
  const typeOf = (node: Node | null | undefined): string => {
    switch (node?.type) {
      case 'type_identifier':
        return BUILT_IN.has(node.text) ? node.text : folder + '.' + node.text;
      case 'qualified_type': {
        const name = field(node, 'package')?.text ?? '';
        return (packages.get(name) ?? name) + '.' + (field(node, 'name')?.text ?? '');
      }
      case 'slice_type':
      case 'array_type':
      case 'implicit_length_array_type':
        return typeOf(field(node, 'element'));
      case 'map_type':
        return typeOf(field(node, 'value'));
      case 'generic_type':
        return typeOf(field(node, 'type'));
      case 'pointer_type':
      case 'parenthesized_type':
      case 'channel_type':
      case 'type_elem':
        return typeOf(named(node)[0]);
      default:
        return '';
    }
  };

  /** A path where '()' stands for a call, as in ecdh.P256().GenerateKey. A first part such as '=crypto/rsa.PrivateKey' is a value of that type. */
  const pathOf = (node: Node | null | undefined, block: Block): string[] => {
    switch (node?.type) {
      case 'identifier':
        return nameOf(node.text, block);
      case 'selector_expression':
        return [...pathOf(field(node, 'operand'), block), field(node, 'field')?.text ?? '?'];
      case 'call_expression': {
        const callee = field(node, 'function');
        return callee?.text === 'new' ? ['=' + typeOf(named(field(node, 'arguments'))[0])] : [...pathOf(callee, block), '()'];
      }
      case 'parenthesized_expression':
        return pathOf(named(node)[0], block);
      case 'unary_expression':
        return pathOf(field(node, 'operand'), block);
      case 'index_expression':
      case 'slice_expression':
        return pathOf(field(node, 'operand'), block);
      case 'type_assertion_expression':
      case 'composite_literal':
      case 'type_conversion_expression':
        return ['=' + typeOf(field(node, 'type'))];
      default:
        return ['?'];
    }
  };

  const toExpr = (node: Node | null | undefined, block: Block): Expr => {
    switch (node?.type) {
      case 'interpreted_string_literal':
      case 'raw_string_literal':
        return { k: 'str', v: textOf(node), line: lineOf(node) };
      case 'identifier':
        return node.text === 'nil' ? { k: 'unknown' } : { k: 'ref', path: nameOf(node.text, block), line: lineOf(node) };
      case 'selector_expression':
        return { k: 'ref', path: pathOf(node, block), line: lineOf(field(node, 'field') ?? node) };
      case 'literal_element':
      case 'parenthesized_expression':
        return toExpr(named(node)[0], block);
      case 'unary_expression':
      case 'type_conversion_expression':
        return toExpr(field(node, 'operand'), block);
      case 'index_expression':
        return { k: 'prop', of: toExpr(field(node, 'operand'), block), name: '*' };
      case 'slice_expression':
        return toExpr(field(node, 'operand'), block);
      case 'type_assertion_expression':
        return { k: 'call', path: [typeOf(field(node, 'type'))], created: true };
      case 'binary_expression':
        return field(node, 'operator')?.text === '+' ? concatExpr(toExpr(field(node, 'left'), block), toExpr(field(node, 'right'), block)) : { k: 'unknown' };
      case 'composite_literal':
        return literal(field(node, 'type'), field(node, 'body'), block);
      case 'call_expression': {
        const callee = field(node, 'function');
        const args = named(field(node, 'arguments'));
        if (callee?.text === 'new') return { k: 'call', path: [typeOf(args[0])], created: true };
        if (callee?.text === 'string') return toExpr(args[0], block);
        if (callee?.text === 'append') return { k: 'alt', options: args.map((arg) => toExpr(arg, block)) };
        const target = pathOf(callee, block);
        const call: Expr = { k: 'call', path: target };
        // 'types.KeySpec("RSA_2048")' looks like a call and only gives a text a type.
        return args.length === 1 && (POINTER_CALL.test(target.at(-1) ?? '') || args[0]?.type.endsWith('string_literal')) ? { k: 'alt', options: [call, toExpr(args[0], block)] } : call;
      }
      default:
        return { k: 'unknown' };
    }
  };

  const isList = (type: Node | null): boolean => /^(slice|array|implicit_length_array|map)_type$/.test(type?.type ?? '');

  const literal = (type: Node | null, body: Node | null, block: Block): Expr => {
    const items = named(body);
    if (type && isList(type) && type.type !== 'map_type') return { k: 'alt', options: items.map((item) => toExpr(item.type === 'keyed_element' ? field(item, 'value') : item, block)) };
    const props = items.flatMap((item) => {
      const key = named(field(item, 'key'))[0];
      return item.type === 'keyed_element' && key ? [{ name: key.type.endsWith('string_literal') ? textOf(key) : key.text, value: toExpr(field(item, 'value'), block) }] : [];
    });
    return { k: 'object', props, line: body ? lineOf(body) : 0, type: typeOf(type) };
  };

  /** Adds a variable to the current block, or another value when the block has it already. */
  const declare = (name: string, type: string, expr: Expr | null, scope: Scope): void => {
    if (name === '_' || name === '') return;
    if (!scope.method) {
      addValue(top, name, type, expr, null);
      return;
    }
    let unique = scope.block.names.get(name);
    if (!unique) {
      // A variable called 'crypto' is not the package.
      const taken = lookup(name, scope.block) !== null || scope.method.locals.has(name) || file.imports.includes(name) || name === folder;
      unique = taken ? name + '#' + ++count : name;
      scope.block.names.set(name, unique);
    }
    addValue(scope.method.locals, unique, type, expr, scope.method);
  };

  /** The values of 'a, b := ...'. For one call with several results, each name gets its own part. */
  const valuesOf = (total: number, right: Node[], block: Block): (Expr | null)[] => {
    if (right.length === 0) return Array.from({ length: total }, () => null);
    if (right.length === total) return right.map((value) => toExpr(value, block));
    const all = toExpr(right[0], block);
    return Array.from({ length: total }, (_, index) => (index === 0 ? all : { k: 'prop', of: all, name: '#' + index }));
  };

  const inner = (scope: Scope): Scope => ({ ...scope, block: { names: new Map(), outer: scope.block } });

  /** A name such as signingAlg can hold an algorithm. */
  const addSetting = (name: string, value: Expr, line: number, scope: Scope): void => {
    if (/alg/i.test(name)) file.calls.push({ kind: 'call', path: ['{}', name], args: [value], line, cls: folder, method: scope.method, ...(scope.within === undefined ? {} : { within: scope.within }) });
  };

  const paramsOf = (list: Node | null): { name: string; type: string; variadic: boolean }[] =>
    named(list).flatMap((param) => {
      const type = typeOf(field(param, 'type'));
      const names = param.childrenForFieldName('name').filter((name) => name !== null);
      const variadic = param.type === 'variadic_parameter_declaration';
      return names.length > 0 ? names.map((name) => ({ name: name.text, type, variadic })) : [{ name: '_', type, variadic }];
    });

  const readFunction = (node: Node, cls: string, name: string, scope: Scope): void => {
    const result = field(node, 'result');
    const returns = result?.type === 'parameter_list' ? paramsOf(result) : result ? [{ name: '_', type: typeOf(result), variadic: false }] : [];
    const method: Method = { cls, name, params: [], returns: returns.map((item) => item.type).join(','), locals: new Map(), results: [], ...(scope.method ? { outer: scope.method } : {}) };
    file.methods.push(method);
    const inside: Scope = { method, block: { names: new Map(), outer: scope.block } };
    for (const param of paramsOf(field(node, 'receiver'))) declare(param.name, param.type, null, inside);
    for (const { name: param, type, variadic } of paramsOf(field(node, 'parameters'))) {
      const taken = file.imports.includes(param) || param === folder || lookup(param, scope.block) !== null;
      // A function without a name keeps its parameters to itself.
      if (!name || taken) declare(param, type, null, inside);
      else inside.block.names.set(param, param);
      if (name) method.params.push({ name: taken ? param + '#' : param, type, ...(variadic ? { variadic } : {}) });
    }
    for (const item of returns) declare(item.name, item.type, null, inside);
    const body = field(node, 'body');
    if (body) visitAll(body, inside);
  };

  const readType = (node: Node): void => {
    const cls = folder + '.' + (field(node, 'name')?.text ?? '');
    const type = field(node, 'type');
    if (type?.type !== 'struct_type') {
      const base = typeOf(type);
      if (base.includes('.')) file.parents.set(cls, [base]);
      return;
    }
    const fields = fieldsOf(cls);
    for (const item of named(named(type)[0])) {
      if (item.type !== 'field_declaration') continue;
      const names = item.childrenForFieldName('name').filter((name) => name !== null);
      const base = typeOf(field(item, 'type'));
      for (const name of names) addValue(fields, name.text, base, null, null);
      // An embedded type gives its methods to this one.
      if (names.length === 0 && base) {
        addValue(fields, base.split('.').at(-1) ?? '', base, null, null);
        file.parents.set(cls, [...(file.parents.get(cls) ?? []), base]);
      }
    }
  };

  const readLiteral = (typeNode: Node | null, given: string, body: Node | null, scope: Scope): void => {
    const type = typeOf(typeNode) || given;
    const list = typeNode ? isList(typeNode) : false;
    const items = named(body);
    if (typeNode && !list && type && body) file.calls.push({ kind: 'new', path: [type], args: items.map((item) => toExpr(item.type === 'keyed_element' ? field(item, 'value') : item, scope.block)), line: lineOf(typeNode), cls: folder, method: scope.method });
    const inside: Scope = list && body ? { ...scope, list: body.startIndex } : scope;
    for (const item of items) {
      const key = item.type === 'keyed_element' ? named(field(item, 'key'))[0] : undefined;
      const element = item.type === 'keyed_element' ? field(item, 'value') : item;
      const value = element?.type === 'literal_element' ? named(element)[0] : element;
      if (!value) continue;
      if (key?.type === 'identifier' && !list && type) {
        const expr = toExpr(value, scope.block);
        addValue(fieldsOf(type), key.text, '', expr, scope.method);
        file.calls.push({ kind: 'call', path: ['{}', key.text, type], args: [expr], line: lineOf(key), cls: folder, method: scope.method });
        addSetting(key.text, expr, lineOf(key), scope);
      } else if (key) visit(key, inside);
      // In a list of structs, each item leaves out the type.
      if (value.type === 'literal_value') readLiteral(null, list ? type : '', value, inside);
      else visit(value, inside);
    }
  };

  const assign = (left: Node, value: Expr | null, scope: Scope): void => {
    if (!value) return;
    if (left.type === 'identifier') {
      const local = lookup(left.text, scope.block);
      for (let method = scope.method; method && local; method = method.outer ?? null) {
        if (!method.locals.has(local) && !method.params.some((param) => param.name === local)) continue;
        // A parameter keeps its type when it gets another value.
        if (method.locals.has(local)) addValue(method.locals, local, '', value, scope.method);
        break;
      }
      if (!local) addValue(top, left.text, '', value, scope.method);
      addSetting(left.text, value, lineOf(left), scope);
    } else if (left.type === 'selector_expression') {
      const operand = field(left, 'operand');
      const name = operand?.type === 'identifier' ? lookup(operand.text, scope.block) : null;
      for (let method = scope.method; method && name; method = method.outer ?? null) {
        const known = method.locals.get(name);
        const first = known?.values[0]?.expr;
        const type = known?.type || (first?.k === 'object' ? first.type : first?.k === 'call' && first.created ? first.path[0] : '') || method.params.find((param) => param.name === name)?.type;
        const member = field(left, 'field');
        if (type) addValue(fieldsOf(type), member?.text ?? '', '', value, scope.method);
        if (type && member) file.calls.push({ kind: 'call', path: ['{}', member.text, type], args: [value], line: lineOf(member), cls: folder, method: scope.method });
        if (known || type) break;
      }
      const last = field(left, 'field');
      if (last) addSetting(last.text, value, lineOf(last), scope);
    }
  };

  const addRef = (target: string[], line: number, compared: boolean, scope: Scope): void => {
    file.refs.push({ path: target, line, compared, ...(scope.within === undefined ? {} : { within: scope.within }), ...(scope.list === undefined ? {} : { list: scope.list }) });
  };

  /** 'a == b' and 'case b' only compare. 'a != b' is how code insists on one algorithm. */
  const visitCompared = (node: Node, scope: Scope): void => {
    const callee = node.type === 'call_expression' && named(field(node, 'arguments')).length === 0 ? field(node, 'function') : node;
    const target = callee?.type === 'selector_expression' ? pathOf(callee, scope.block) : [];
    if (target.length === 2) addRef(target, lineOf(node), true, scope);
    else visit(node, scope);
  };

  /** A type in 'x.(T)' or 'case T', such as *jwt.SigningMethodRSA. */
  const addTypeRef = (node: Node | null, scope: Scope): void => {
    const type = typeOf(node);
    const dot = type.indexOf('.', type.lastIndexOf('/') + 1);
    if (node && dot > 0) addRef([type.slice(0, dot), type.slice(dot + 1)], lineOf(node), false, scope);
  };

  const visitAll = (node: Node, scope: Scope): void => {
    for (const child of named(node)) visit(child, scope);
  };

  const visit = (node: Node, scope: Scope): void => {
    switch (node.type) {
      case 'package_clause':
      case 'import_declaration':
        return;
      case 'function_declaration':
        readFunction(node, folder, field(node, 'name')?.text ?? '', scope);
        return;
      case 'method_declaration':
        readFunction(node, paramsOf(field(node, 'receiver'))[0]?.type || folder, field(node, 'name')?.text ?? '', scope);
        return;
      case 'func_literal':
        readFunction(node, folder, '', scope);
        return;
      case 'type_spec':
      case 'type_alias':
        readType(node);
        return;
      case 'const_spec':
      case 'var_spec': {
        const names = node.childrenForFieldName('name').filter((name): name is Node => name !== null && name.type === 'identifier');
        const right = itemsOf(field(node, 'value'));
        const values = valuesOf(names.length, right, scope.block);
        for (const value of right) visit(value, scope);
        for (const [index, name] of names.entries()) {
          const value = values[index] ?? null;
          declare(name.text, typeOf(field(node, 'type')), value, scope);
          if (value) addSetting(name.text, value, lineOf(name), scope);
        }
        return;
      }
      case 'short_var_declaration': {
        const left = itemsOf(field(node, 'left'));
        const right = itemsOf(field(node, 'right'));
        const values = valuesOf(left.length, right, scope.block);
        for (const value of right) visit(value, scope);
        for (const [index, name] of left.entries()) {
          const value = values[index] ?? null;
          declare(name.text, '', value, scope);
          if (value) addSetting(name.text, value, lineOf(name), scope);
        }
        return;
      }
      case 'assignment_statement': {
        const left = itemsOf(field(node, 'left'));
        const right = itemsOf(field(node, 'right'));
        const values = valuesOf(left.length, right, scope.block);
        for (const [index, target] of left.entries()) assign(target, values[index] ?? null, scope);
        for (const value of [...left, ...right]) visit(value, scope);
        return;
      }
      case 'range_clause': {
        const right = field(node, 'right');
        if (right) visit(right, scope);
        const [key, value] = itemsOf(field(node, 'left'));
        if (key) declare(key.text, '', { k: 'unknown' }, scope);
        if (value) declare(value.text, '', { k: 'prop', of: toExpr(right, scope.block), name: '*' }, scope);
        return;
      }
      case 'block':
      case 'if_statement':
      case 'for_statement':
      case 'expression_switch_statement':
      case 'select_statement':
      case 'default_case':
      case 'communication_case':
        visitAll(node, inner(scope));
        return;
      case 'expression_case': {
        const inside = inner(scope);
        const compared = field(node, 'value');
        for (const value of itemsOf(compared)) visitCompared(value, inside);
        for (const child of named(node)) if (child.id !== compared?.id) visit(child, inside);
        return;
      }
      case 'type_switch_statement': {
        const inside = inner(scope);
        const alias = named(field(node, 'alias'))[0]?.text;
        const value = field(node, 'value');
        const start = field(node, 'initializer');
        if (start) visit(start, inside);
        if (value) visit(value, inside);
        for (const part of named(node)) {
          if (part.type !== 'type_case' && part.type !== 'default_case') continue;
          const own = inner(inside);
          const types = part.childrenForFieldName('type').filter((type) => type !== null && type.isNamed);
          for (const type of types) addTypeRef(type, own);
          if (alias) declare(alias, types.length === 1 ? typeOf(types[0]) : '', types.length === 1 ? null : toExpr(value, inside.block), own);
          for (const child of named(part)) if (!types.some((type) => type?.id === child.id)) visit(child, own);
        }
        return;
      }
      case 'return_statement': {
        const values = itemsOf(named(node)[0] ?? null);
        const result = values[0] && scope.method ? toExpr(values[0], scope.block) : null;
        if (result && values[0]) {
          scope.method?.results.push(result);
          // A function such as supportedAlgs() chooses the algorithms that it returns.
          addSetting(scope.method?.name ?? '', result, lineOf(values[0]), scope);
        }
        break;
      }
      case 'binary_expression': {
        if (field(node, 'operator')?.text !== '==') break;
        for (const side of [field(node, 'left'), field(node, 'right')]) if (side) visitCompared(side, scope);
        return;
      }
      case 'call_expression': {
        const callee = field(node, 'function');
        const args = named(field(node, 'arguments'));
        if (!callee) break;
        const property = callee.type === 'selector_expression' ? field(callee, 'field') : callee;
        const line = lineOf(property ?? node);
        if (callee.text === 'new' && args[0]) file.calls.push({ kind: 'new', path: [typeOf(args[0])], args: [], line, cls: folder, method: scope.method });
        else file.calls.push({ kind: 'call', path: pathOf(callee, scope.block), args: args.map((arg) => toExpr(arg, scope.block)), line, cls: folder, method: scope.method });
        visit(callee, scope);
        for (const arg of args) visit(arg, { ...scope, within: line });
        return;
      }
      case 'composite_literal':
        readLiteral(field(node, 'type'), '', field(node, 'body'), scope);
        return;
      case 'type_assertion_expression': {
        addTypeRef(field(node, 'type'), scope);
        const operand = field(node, 'operand');
        if (operand) visit(operand, scope);
        return;
      }
      case 'selector_expression': {
        const target = pathOf(node, scope.block);
        const name = field(node, 'field');
        if (name && POST_QUANTUM_KEM.test(name.text)) file.mentionsPostQuantumKem = true;
        if (field(node, 'operand')?.type === 'identifier') {
          if (target.length === 2) addRef(target, lineOf(name ?? node), false, scope);
          return;
        }
        break;
      }
      case 'identifier': {
        const target = open.length > 0 ? nameOf(node.text, scope.block) : [];
        if (target.length === 2 && target[0] !== folder) addRef(target, lineOf(node), false, scope);
        if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
        return;
      }
      case 'interpreted_string_literal':
      case 'raw_string_literal':
        if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
        return;
    }
    visitAll(node, scope);
  };

  const specs = root.descendantsOfType('import_spec').filter((node) => node !== null);
  for (const spec of specs) file.imports.push(textOf(field(spec, 'path') ?? spec));
  for (const spec of specs) if (field(spec, 'name')?.text === '.') open.push(textOf(field(spec, 'path') ?? spec));
  // A name that the import gives, or that is written at the end of the path, goes before a guessed one.
  for (const rank of [0, 1, 2]) {
    for (const spec of specs) {
      const source = textOf(field(spec, 'path') ?? spec);
      const given = field(spec, 'name')?.text;
      const name = given === undefined ? packageNames(source)[rank] : rank === 0 ? given : undefined;
      if (name && name !== '_' && name !== '.' && !packages.has(name)) packages.set(name, source);
    }
  }
  if (POST_QUANTUM_KEM.test(file.imports.join(' '))) file.mentionsPostQuantumKem = true;
  visitAll(root, { method: null, block: { names: new Map(), outer: null } });
  return file;
}
