import type { Node } from 'web-tree-sitter';
import { addValue, callExpr, concatExpr, emptyFile, POST_QUANTUM_KEM, withoutQuotes, type Expr, type Method, type SourceFile } from '../model.ts';

interface Scope {
  cls: string;
  method: Method | null;
  compared: boolean;
}

const named = (node: Node): Node[] => node.namedChildren.filter((child): child is Node => child !== null && !child.isExtra);
const lineOf = (node: Node): number => node.startPosition.row + 1;
const simpleType = (node: Node | null): string => (node ? node.text.replace(/<.*$/s, '').replace(/[?\[\]\s]/g, '').split('.').pop() ?? '' : '');

const TYPE_DECLARATIONS = new Set(['class_declaration', 'interface_declaration', 'struct_declaration', 'record_declaration', 'enum_declaration']);
const STRING_LITERALS = new Set(['string_literal', 'verbatim_string_literal', 'raw_string_literal']);

function pathOf(node: Node | null): string[] {
  if (!node) return [];
  switch (node.type) {
    case 'identifier':
    case 'predefined_type':
      return [node.text];
    case 'this':
    case 'this_expression':
    case 'base':
    case 'base_expression':
      return ['this'];
    case 'member_access_expression':
      return [...pathOf(node.childForFieldName('expression')), ...pathOf(node.childForFieldName('name'))];
    case 'qualified_name':
    case 'alias_qualified_name':
      return node.text.replace(/\s/g, '').replace('global::', '').split('.');
    case 'generic_name':
      return pathOf(node.namedChild(0));
    case 'parenthesized_expression':
    case 'postfix_unary_expression':
      return pathOf(node.namedChild(0));
    case 'member_binding_expression':
      return ['?', ...pathOf(node.childForFieldName('name'))];
    default:
      return ['?'];
  }
}

/** The value part of an argument, without its optional 'name:' label. */
const argumentValue = (node: Node): Node | null => named(node).at(-1) ?? null;

function toExpr(node: Node | null): Expr {
  if (!node) return { k: 'unknown' };
  if (STRING_LITERALS.has(node.type)) {
    return { k: 'str', v: withoutQuotes(node.text.replace(/^@|u8$/g, '')), line: lineOf(node) };
  }
  switch (node.type) {
    case 'identifier':
    case 'member_access_expression':
      return { k: 'ref', path: pathOf(node), line: lineOf(node) };
    case 'parenthesized_expression':
      return toExpr(node.namedChild(0));
    case 'cast_expression':
      return toExpr(node.childForFieldName('value'));
    case 'binary_expression':
      if (node.childForFieldName('operator')?.text === '??') return { k: 'alt', options: [toExpr(node.childForFieldName('left')), toExpr(node.childForFieldName('right'))] };
      if (node.childForFieldName('operator')?.text !== '+') return { k: 'unknown' };
      return concatExpr(toExpr(node.childForFieldName('left')), toExpr(node.childForFieldName('right')));
    case 'conditional_expression':
      return { k: 'alt', options: [toExpr(node.childForFieldName('consequence')), toExpr(node.childForFieldName('alternative'))] };
    case 'invocation_expression':
      return callExpr(pathOf(node.childForFieldName('function')), () => named(node.childForFieldName('arguments') ?? node).map((arg) => toExpr(argumentValue(arg))));
    case 'object_creation_expression':
      return { k: 'call', path: pathOf(node.childForFieldName('type')) };
    default:
      return { k: 'unknown' };
  }
}

export function readCSharp(root: Node, path: string): SourceFile {
  const file = emptyFile(path, 'csharp');
  file.hasSyntaxErrors = root.hasError;

  const firstBase = new Map<string, string>();
  /** Short names from 'using Alg = Some.Library.SignatureAlgorithm;' and what they stand for. */
  const aliases = new Map<string, string[]>();
  const fullPath = (path: string[]): string[] => [...(aliases.get(path[0] ?? '') ?? path.slice(0, 1)), ...path.slice(1)];

  const visitAll = (nodes: Node[], scope: Scope): void => {
    for (const node of nodes) visit(node, scope);
  };

  const declareVariables = (declaration: Node, scope: Scope, isField: boolean): void => {
    const target = !isField && scope.method ? scope.method.locals : file.fields.get(scope.cls);
    const type = simpleType(declaration.childForFieldName('type'));
    for (const declarator of named(declaration).filter((child) => child.type === 'variable_declarator')) {
      const name = declarator.childForFieldName('name');
      const value = named(declarator).filter((child) => child.id !== name?.id && child.type !== 'bracketed_argument_list').at(-1) ?? null;
      if (target) addValue(target, name?.text ?? '', type, value ? toExpr(value) : null, scope.method);
      if (value?.type === 'implicit_object_creation_expression') recordNew(value, [type], scope);
      else if (value) visit(value, scope);
    }
  };

  const recordNew = (node: Node, path: string[], scope: Scope): void => {
    const list = node.childForFieldName('arguments') ?? named(node).find((child) => child.type === 'argument_list');
    const args = list ? named(list) : [];
    file.calls.push({ kind: 'new', path: fullPath(path), args: args.map((arg) => toExpr(argumentValue(arg))), line: lineOf(node), cls: scope.cls, method: scope.method });
    visitAll(named(node).filter((child) => child.type.endsWith('argument_list') || child.type === 'initializer_expression'), scope);
  };

  const visit = (node: Node, scope: Scope): void => {
    if (TYPE_DECLARATIONS.has(node.type)) {
      const cls = node.childForFieldName('name')?.text ?? '';
      const baseList = named(node).find((child) => child.type === 'base_list');
      const bases = baseList ? named(baseList).map(simpleType) : [];
      if (bases[0]) firstBase.set(cls, bases[0]);
      file.parents.set(cls, [...(file.parents.get(cls) ?? []), ...(scope.cls ? [scope.cls] : []), ...bases]);
      if (!file.fields.has(cls)) file.fields.set(cls, new Map());
      visitAll(named(node), { cls, method: null, compared: false });
      return;
    }
    switch (node.type) {
      case 'using_directive': {
        const target = named(node).at(-1)?.text.replace(/\s/g, '') ?? '';
        const alias = node.childForFieldName('name')?.text;
        if (alias) aliases.set(alias, target.replace(/^global::/, '').replace(/<.*$/, '').split('.'));
        const isExact = alias !== undefined || /\bstatic\b/.test(node.text);
        file.imports.push((/^global\b/.test(node.text) ? 'global ' : '') + (isExact ? target : target + '.*'));
        return;
      }
      case 'namespace_declaration':
      case 'file_scoped_namespace_declaration':
        file.namespace = node.childForFieldName('name')?.text ?? '';
        break;
      case 'method_declaration':
      case 'constructor_declaration':
      case 'local_function_statement': {
        const method: Method = {
          cls: scope.cls,
          name: node.type === 'constructor_declaration' ? '<init>' : (node.childForFieldName('name')?.text ?? ''),
          params: named(node.childForFieldName('parameters') ?? node)
            .filter((p) => p.type === 'parameter')
            .map((p) => ({ name: p.childForFieldName('name')?.text ?? '', type: simpleType(p.childForFieldName('type')) })),
          returns: simpleType(node.childForFieldName('returns') ?? node.childForFieldName('type')),
          locals: new Map(),
          results: [],
        };
        const arrow = named(node).find((child) => child.type === 'arrow_expression_clause');
        if (arrow) method.results.push(toExpr(arrow.namedChild(0)));
        file.methods.push(method);
        const inner = { cls: scope.cls, method, compared: false };
        visitAll(named(node).filter((child) => /^(block|arrow_expression_clause|constructor_initializer)$/.test(child.type)), inner);
        return;
      }
      case 'field_declaration':
      case 'variable_declaration': {
        const isField = node.type === 'field_declaration';
        const declaration = isField ? named(node).find((child) => child.type === 'variable_declaration') : node;
        if (declaration) declareVariables(declaration, scope, isField);
        return;
      }
      case 'property_declaration': {
        const value = node.childForFieldName('value');
        const expr = value?.type === 'arrow_expression_clause' ? value.namedChild(0) : value;
        const target = file.fields.get(scope.cls);
        if (target) addValue(target, node.childForFieldName('name')?.text ?? '', simpleType(node.childForFieldName('type')), expr ? toExpr(expr) : null, null);
        break;
      }
      case 'assignment_expression': {
        const left = pathOf(node.childForFieldName('left')).filter((part) => part !== 'this');
        const right = node.childForFieldName('right');
        const name = left[0];
        if (left.length === 1 && name) {
          const target = scope.method?.locals.has(name) ? scope.method.locals : file.fields.get(scope.cls);
          if (target) addValue(target, name, '', toExpr(right), scope.method);
        }
        if (right) visit(right, scope);
        return;
      }
      case 'return_statement':
        scope.method?.results.push(toExpr(node.namedChild(0)));
        break;
      case 'constructor_initializer': {
        const args = named(named(node).find((child) => child.type === 'argument_list') ?? node);
        const target = /^:?\s*base\b/.test(node.text) ? firstBase.get(scope.cls) : scope.cls;
        if (target) file.calls.push({ kind: 'new', path: [target], args: args.map((arg) => toExpr(argumentValue(arg))), line: lineOf(node), cls: scope.cls, method: scope.method });
        visitAll(args, scope);
        return;
      }
      case 'invocation_expression': {
        const callee = node.childForFieldName('function');
        const path = fullPath(pathOf(callee));
        const args = named(node.childForFieldName('arguments') ?? node);
        const nameNode = callee?.childForFieldName('name') ?? callee ?? node;
        file.calls.push({ kind: 'call', path, args: args.map((arg) => toExpr(argumentValue(arg))), line: lineOf(nameNode), cls: scope.cls, method: scope.method });
        const receiver = callee?.childForFieldName('expression');
        if (receiver) visit(receiver, scope);
        const compared = scope.compared || /^(Equals|Contains|StartsWith|IsSupportedAlgorithm)$/.test(path.at(-1) ?? '');
        visitAll(args, { ...scope, compared });
        return;
      }
      case 'object_creation_expression':
        recordNew(node, pathOf(node.childForFieldName('type')), scope);
        return;
      case 'implicit_object_creation_expression':
        recordNew(node, [scope.method?.returns || '?'], scope);
        return;
      case 'member_access_expression': {
        const path = fullPath(pathOf(node));
        if (!path.includes('?')) {
          file.refs.push({ path, line: lineOf(node), compared: scope.compared });
          if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
          return;
        }
        break;
      }
      case 'binary_expression':
        if (/^[!=]=$/.test(node.childForFieldName('operator')?.text ?? '')) {
          visitAll(named(node), { ...scope, compared: true });
          return;
        }
        break;
      case 'switch_expression_arm': {
        // In 'pattern => value' only the pattern is a comparison.
        const value = named(node).at(-1);
        visitAll(named(node).slice(0, -1), { ...scope, compared: true });
        if (value) visit(value, scope);
        return;
      }
      case 'constant_pattern':
      case 'case_switch_label':
        visitAll(named(node), { ...scope, compared: true });
        return;
      case 'identifier':
      case 'string_literal':
        if (POST_QUANTUM_KEM.test(node.text)) file.mentionsPostQuantumKem = true;
        return;
    }
    visitAll(named(node), scope);
  };

  visit(root, { cls: '', method: null, compared: false });
  return file;
}

/**
 * The grammar drops the text of #else and #elif branches. This returns one copy of the source per branch,
 * with the other branches blanked out, so that no code is missed and line numbers stay the same.
 */
export function splitBranches(text: string): string[] {
  if (!/^[ \t]*#[ \t]*(else|elif)\b/m.test(text)) return [text];
  const lines = text.split('\n');
  const branchOf: { group: number; branch: number }[][] = [];
  const sizes: number[] = [];
  const open: { group: number; branch: number }[] = [];
  const isDirective: boolean[] = [];
  // Real code does not nest this deep, and the work below grows with the depth.
  const MAX_NESTING = 100;
  for (const line of lines) {
    const directive = /^\s*#\s*(if|elif|else|endif)\b/.exec(line)?.[1];
    isDirective.push(directive !== undefined);
    if (open.length > MAX_NESTING) return [text];
    const top = open.at(-1);
    if (directive === 'if') open.push({ group: sizes.push(1) - 1, branch: 0 });
    else if (directive === 'endif') open.pop();
    else if (directive && top) {
      open[open.length - 1] = { group: top.group, branch: top.branch + 1 };
      sizes[top.group] = top.branch + 2;
    }
    branchOf.push([...open]);
  }
  const copies = Math.min(Math.max(...sizes), 4);
  return Array.from({ length: copies }, (_, copy) =>
    lines.map((line, i) => (isDirective[i] || branchOf[i]?.some(({ group, branch }) => branch !== Math.min(copy, (sizes[group] ?? 1) - 1)) ? '' : line)).join('\n'),
  );
}
