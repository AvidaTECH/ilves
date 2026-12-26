import type { Node } from 'web-tree-sitter';
import { addEnumConstant, addValue, type Call, callExpr, concatExpr, emptyFile, POST_QUANTUM_KEM, type Expr, type Method, type Param, type SourceFile } from '../model.ts';

interface Scope {
  cls: string;
  method: Method | null;
  /** True directly inside a class, where a property is a field. */
  member: boolean;
  compared: boolean;
}

const named = (node: Node): Node[] => node.namedChildren.filter((child): child is Node => child !== null && !child.isExtra);
const childOf = (node: Node, ...types: string[]): Node | undefined => named(node).find((child) => types.includes(child.type));
const lineOf = (node: Node): number => node.startPosition.row + 1;
const isTypeName = (name: string | undefined): boolean => /^[A-Z]/.test(name ?? '');
/** Kotlin has no 'new'. A capital letter means a constructor, except in calls such as Algorithm.RSA256(key). */
const createsObject = (path: string[]): boolean => isTypeName(path.at(-1)) && !(isTypeName(path.at(-2)) && /^[A-Z0-9_]+$/.test(path.at(-1) ?? ''));
const simpleType = (node: Node | undefined): string => (node ? (node.text.replace(/<.*$/s, '').replace(/[?\s()]/g, '').split('.').pop() ?? '') : '');
const nameOf = (node: Node): string => (node.childForFieldName('name') ?? childOf(node, 'identifier'))?.text ?? '';
const operatorOf = (node: Node): string => node.children.find((child) => child && !child.isNamed)?.text ?? '';

/** The expression after '=', if there is one. */
function valueOf(node: Node): Node | undefined {
  const equals = node.children.findIndex((child) => child?.type === '=');
  return equals < 0 ? undefined : node.children.slice(equals + 1).find((child): child is Node => child !== null && child.isNamed && !child.isExtra);
}

const CONTEXT_PARAMETERS =
  /^[ \t]*context[ \t]*\((?:[^()]|\([^()]*\))*\)(?=\s*(?:@|(?:fun|val|var|public|private|protected|internal|override|suspend|operator|infix|inline|abstract|open|final|tailrec|actual|expect)\b))/gm;

/** Kotlin puts functions outside any class into a class named after the file. */
function topLevelClass(root: Node, path: string): string {
  for (const annotation of named(root).filter((child) => child.type === 'file_annotation')) {
    const custom = /JvmName\s*\(\s*(?:name\s*=\s*)?"(\w+)"/.exec(annotation.text)?.[1];
    if (custom) return custom;
  }
  const base = (path.split('/').pop() ?? '').replace(/\.kts?$/i, '').replace(/\W/g, '_');
  return base.charAt(0).toUpperCase() + base.slice(1) + 'Kt';
}

/**
 * Blanks out context parameters, as in 'context(log: Logger) fun run()'. The grammar does not know them and would lose
 * the code around them. Line numbers stay the same.
 */
export function hideContextParameters(text: string): string {
  return text.replace(CONTEXT_PARAMETERS, (match) => match.replace(/[^\r\n]/g, ' '));
}

export function readKotlin(root: Node, path: string): SourceFile {
  const file = emptyFile(path, 'kotlin');
  file.hasSyntaxErrors = root.hasError;
  const topLevel = topLevelClass(root, path);
  file.topLevel = topLevel;
  file.fields.set(topLevel, new Map());

  /** Imported short names and what they stand for, such as Kpg for KeyPairGenerator or RS256 for SignatureAlgorithm.RS256. */
  const shortNames = new Map<string, string[]>();

  const pathOf = (node: Node | null | undefined): string[] => {
    switch (node?.type) {
      case undefined:
        return [];
      case 'identifier':
        return shortNames.get(node.text) ?? [node.text];
      case 'this_expression':
      case 'super_expression':
        return ['this'];
      case 'navigation_expression': {
        const [object, member] = [node.namedChild(0), named(node).at(-1)];
        return [...pathOf(object), member?.type === 'identifier' && named(node).length > 1 ? member.text : '?'];
      }
      case 'parenthesized_expression':
        return pathOf(node.namedChild(0));
      case 'unary_expression':
        return node.text.endsWith('!!') ? pathOf(node.namedChild(0)) : ['?'];
      default:
        return ['?'];
    }
  };

  const typePath = (node: Node | undefined): string[] => {
    const [head = '', ...rest] = (node?.text ?? '').replace(/<.*$/s, '').replace(/\s/g, '').split('.');
    return [...(shortNames.get(head) ?? [head]), ...rest];
  };

  /** A branch gives the value of its last expression. */
  const branch = (node: Node | undefined): Expr => toExpr(node?.type === 'block' ? named(node).at(-1) : node);

  const toExpr = (node: Node | null | undefined): Expr => {
    switch (node?.type) {
      case 'string_literal':
      case 'multiline_string_literal': {
        const parts = named(node).map((part): Expr => (part.type === 'interpolation' ? toExpr(part.namedChild(0)) : { k: 'str', v: part.text, line: lineOf(node) }));
        return parts.length === 1 && parts[0] ? parts[0] : parts.length === 0 ? { k: 'str', v: '', line: lineOf(node) } : { k: 'concat', parts };
      }
      case 'identifier':
      case 'navigation_expression':
        return { k: 'ref', path: pathOf(node), line: lineOf(node) };
      case 'parenthesized_expression':
      case 'as_expression':
        return toExpr(node.namedChild(0));
      case 'unary_expression':
        return node.text.endsWith('!!') ? toExpr(node.namedChild(0)) : { k: 'unknown' };
      case 'binary_expression': {
        const left = toExpr(node.childForFieldName('left'));
        const right = toExpr(node.childForFieldName('right'));
        const operator = operatorOf(node);
        return operator === '+' ? concatExpr(left, right) : operator === '?:' ? { k: 'alt', options: [left, right] } : { k: 'unknown' };
      }
      case 'if_expression': {
        const condition = node.childForFieldName('condition');
        return { k: 'alt', options: named(node).filter((child) => child.id !== condition?.id).map(branch) };
      }
      case 'when_expression':
        return { k: 'alt', options: named(node).filter((child) => child.type === 'when_entry').map((entry) => branch(named(entry).at(-1))) };
      case 'call_expression':
        return callExpr(pathOf(node.namedChild(0)), () => readArguments(childOf(node, 'value_arguments')).args);
      default:
        return { k: 'unknown' };
    }
  };

  const readArguments = (node: Node | undefined): { args: Expr[]; argNames: (string | undefined)[]; nodes: Node[] } => {
    const values = node ? named(node).filter((child) => child.type === 'value_argument') : [];
    const nodes = values.flatMap((value) => named(value).at(-1) ?? []);
    return { args: nodes.map(toExpr), argNames: values.map((value) => (valueOf(value) ? named(value)[0]?.text : undefined)), nodes };
  };

  const addCall = (kind: 'call' | 'new', target: string[], list: Node | undefined, line: number, scope: Scope, lambdas: Node[] = []): Call => {
    const { args, argNames, nodes } = readArguments(list);
    const call: Call = { kind, path: target, args: [...args, ...lambdas.map((): Expr => ({ k: 'unknown' }))], argNames, line, cls: scope.cls, method: scope.method };
    file.calls.push(call);
    const compared = scope.compared || /^(equals|contains|startsWith)$/.test(target.at(-1) ?? '');
    visitAll(nodes, { ...scope, member: false, compared });
    visitAll(lambdas, { ...scope, member: false });
    return call;
  };

  const readParams = (list: Node | undefined): Param[] => {
    const params: Param[] = [];
    for (const node of list ? named(list) : []) {
      const last = params.at(-1);
      if (node.type === 'parameter' || node.type === 'class_parameter') {
        const fallback = valueOf(node);
        const type = named(node).filter((child) => child.type.endsWith('type'))[0];
        params.push({ name: nameOf(node), type: simpleType(type), ...(fallback ? { fallback: toExpr(fallback) } : {}) });
      } else if (last && !node.type.endsWith('modifiers')) {
        last.fallback = toExpr(node);
      }
    }
    return params;
  };

  const addMethod = (cls: string, name: string, params: Param[], returns = ''): Method => {
    const method: Method = { cls, name, params, returns, locals: new Map(), results: [] };
    file.methods.push(method);
    return method;
  };

  const readClass = (node: Node, scope: Scope): void => {
    const cls = nameOf(node);
    const fields = file.fields.get(cls) ?? new Map();
    file.fields.set(cls, fields);
    const specifiers = childOf(node, 'delegation_specifiers');
    const bases = specifiers ? named(specifiers).map((base) => simpleType(base.descendantsOfType('user_type')[0] ?? undefined)) : [];
    file.parents.set(cls, [...(file.parents.get(cls) ?? []), scope.cls, ...bases]);

    const primary = childOf(node, 'primary_constructor');
    const list = primary && childOf(primary, 'class_parameters');
    const method = addMethod(cls, '<init>', readParams(list));
    for (const param of list ? named(list) : []) {
      const isField = param.children.some((child) => child?.type === 'val' || child?.type === 'var');
      if (isField) addValue(fields, nameOf(param), simpleType(childOf(param, 'user_type', 'nullable_type')), { k: 'ref', path: [nameOf(param)], line: lineOf(param) }, method);
      const fallback = valueOf(param);
      if (fallback) visit(fallback, { cls, method, member: false, compared: false });
    }
    visitAll(
      named(node).filter((child) => child.id !== primary?.id),
      { cls, method, member: true, compared: false },
    );
  };

  const visitAll = (nodes: Node[], scope: Scope): void => {
    for (const node of nodes) visit(node, scope);
  };

  const visit = (node: Node, scope: Scope): void => {
    switch (node.type) {
      case 'package_header':
        file.namespace = node.text.replace(/^package\s+|[;\s]/g, '');
        return;
      case 'import': {
        const [, name = '', alias] = /^import\s+([^\s;]+)(?:\s+as\s+([^\s;]+))?/.exec(node.text) ?? [];
        file.imports.push(name);
        const parts = name.split('.');
        const last = parts.at(-1) ?? '';
        if (last === '*') return;
        if (isTypeName(parts.at(-2))) shortNames.set(alias ?? last, parts.slice(-2));
        else if (alias) shortNames.set(alias, [last]);
        return;
      }
      case 'class_declaration':
      case 'object_declaration':
        readClass(node, scope);
        return;
      case 'companion_object':
      case 'class_body':
      case 'enum_class_body':
        // Members of a companion object are used through the name of the class around it.
        visitAll(named(node), { ...scope, member: true });
        return;
      case 'enum_entry': {
        const call = addCall('new', [scope.cls], childOf(node, 'value_arguments'), lineOf(childOf(node, 'identifier') ?? node), scope);
        addEnumConstant(file, nameOf(node), call, () => visitAll(named(node).filter((child) => child.type === 'class_body'), scope));
        return;
      }
      case 'constructor_invocation':
        addCall('new', typePath(childOf(node, 'user_type')), childOf(node, 'value_arguments'), lineOf(node), scope);
        return;
      case 'function_declaration':
      case 'secondary_constructor': {
        const isConstructor = node.type === 'secondary_constructor';
        const list = childOf(node, 'function_value_parameters');
        const returns = list && named(node).find((child) => child.startIndex >= list.endIndex && child.type.endsWith('type'));
        const method = addMethod(scope.cls, isConstructor ? '<init>' : nameOf(node), readParams(list), isConstructor ? '' : simpleType(returns));
        method.extension = !isConstructor && list !== undefined && named(node).some((child) => child.endIndex <= list.startIndex && child.type.endsWith('type'));
        const inner: Scope = { cls: scope.cls, method, member: false, compared: false };
        if (list) visitAll(named(list).filter((child) => child.type !== 'parameter'), inner);
        const delegation = childOf(node, 'constructor_delegation_call');
        if (delegation) {
          const target = delegation.text.startsWith('super') ? file.parents.get(scope.cls)?.at(-1) : scope.cls;
          if (target) addCall('new', [target], childOf(delegation, 'value_arguments'), lineOf(delegation), inner);
        }
        const body = childOf(node, 'function_body', 'block');
        const expression = body && valueOf(body);
        if (expression) method.results.push(toExpr(expression));
        if (body) visitAll(named(body), inner);
        return;
      }
      case 'property_declaration': {
        const declared = childOf(node, 'variable_declaration');
        const value = valueOf(node);
        const isField = scope.member || !scope.method;
        const target = isField ? file.fields.get(scope.cls) : scope.method?.locals;
        const getter = childOf(node, 'getter');
        const computed = getter && childOf(getter, 'function_body');
        if (target && declared) {
          const created = value?.type === 'call_expression' ? pathOf(value.namedChild(0)) : [];
          const type = simpleType(childOf(declared, 'user_type', 'nullable_type')) || (createsObject(created) ? (created.at(-1) ?? '') : '');
          addValue(target, nameOf(declared), type, value ? toExpr(value) : null, scope.method);
          const result = computed && valueOf(computed);
          if (result) addValue(target, nameOf(declared), type, toExpr(result), null);
        }
        visitAll(named(node).filter((child) => child.id !== declared?.id && child.type !== 'modifiers'), { ...scope, member: false });
        return;
      }
      case 'assignment': {
        const left = pathOf(node.childForFieldName('left')).filter((part) => part !== 'this');
        const right = node.childForFieldName('right');
        const name = left[0];
        if (left.length === 1 && name) {
          const target = scope.method?.locals.has(name) ? scope.method.locals : file.fields.get(scope.cls);
          if (target?.has(name)) addValue(target, name, '', toExpr(right), scope.method);
        }
        if (right) visit(right, scope);
        return;
      }
      case 'return_expression':
        scope.method?.results.push(toExpr(node.namedChild(0)));
        break;
      case 'call_expression': {
        const callee = node.namedChild(0);
        const target = pathOf(callee);
        const lambdas = named(node).filter((child) => child.type === 'annotated_lambda');
        const nameNode = callee?.type === 'navigation_expression' ? named(callee).at(-1) : callee;
        addCall(createsObject(target) ? 'new' : 'call', target, childOf(node, 'value_arguments'), lineOf(nameNode ?? node), scope, lambdas);
        const object = callee?.type === 'navigation_expression' ? callee.namedChild(0) : callee?.type === 'identifier' ? null : callee;
        if (object) visit(object, { ...scope, member: false });
        return;
      }
      case 'navigation_expression':
        if (!pathOf(node).includes('?')) {
          file.refs.push({ path: pathOf(node), line: lineOf(node), compared: scope.compared });
          if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
          return;
        }
        break;
      case 'binary_expression':
        if (/^[!=]==?$/.test(operatorOf(node))) {
          visitAll(named(node), { ...scope, compared: true });
          return;
        }
        break;
      case 'when_entry': {
        const body = named(node).at(-1);
        for (const child of named(node)) visit(child, child.id === body?.id ? scope : { ...scope, compared: true });
        return;
      }
      case 'identifier':
        if (pathOf(node).length > 1) file.refs.push({ path: pathOf(node), line: lineOf(node), compared: scope.compared });
        if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
        return;
      case 'string_content':
        if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
        return;
    }
    visitAll(named(node), scope);
  };

  visitAll(named(root), { cls: topLevel, method: null, member: true, compared: false });
  return file;
}
