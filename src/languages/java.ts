import type { Node } from 'web-tree-sitter';
import { addValue, emptyFile, POST_QUANTUM_NAME, type Expr, type Method, type SourceFile } from '../model.ts';

interface Scope {
  cls: string;
  method: Method | null;
  compared: boolean;
}

const named = (node: Node): Node[] => node.namedChildren.filter((child): child is Node => child !== null && !child.isExtra);
const lineOf = (node: Node): number => node.startPosition.row + 1;
const simpleType = (node: Node | null): string => (node ? node.text.replace(/<.*$/s, '').replace(/[?\[\]\s]/g, '').split('.').pop() ?? '' : '');

const TYPE_DECLARATIONS = new Set(['class_declaration', 'interface_declaration', 'enum_declaration', 'record_declaration', 'annotation_type_declaration']);

function pathOf(node: Node | null): string[] {
  if (!node) return [];
  switch (node.type) {
    case 'identifier':
    case 'type_identifier':
      return [node.text];
    case 'this':
    case 'super':
      return ['this'];
    case 'field_access':
      return [...pathOf(node.childForFieldName('object')), node.childForFieldName('field')?.text ?? '?'];
    case 'scoped_type_identifier':
    case 'scoped_identifier':
      return node.text.replace(/\s/g, '').split('.');
    case 'generic_type':
      return pathOf(node.namedChild(0));
    case 'parenthesized_expression':
      return pathOf(node.namedChild(0));
    default:
      return ['?'];
  }
}

function callPath(node: Node): string[] {
  const object = node.childForFieldName('object');
  return [...pathOf(object), node.childForFieldName('name')?.text ?? '?'];
}

function toExpr(node: Node | null): Expr {
  if (!node) return { k: 'unknown' };
  switch (node.type) {
    case 'string_literal':
      return { k: 'str', v: node.text.replace(/^"+|"+$/g, ''), line: lineOf(node) };
    case 'identifier':
    case 'field_access':
      return { k: 'ref', path: pathOf(node), line: lineOf(node) };
    case 'parenthesized_expression':
      return toExpr(node.namedChild(0));
    case 'cast_expression':
      return toExpr(node.childForFieldName('value'));
    case 'binary_expression':
      if (node.childForFieldName('operator')?.text !== '+') return { k: 'unknown' };
      return { k: 'concat', parts: [toExpr(node.childForFieldName('left')), toExpr(node.childForFieldName('right'))] };
    case 'ternary_expression':
      return { k: 'alt', options: [toExpr(node.childForFieldName('consequence')), toExpr(node.childForFieldName('alternative'))] };
    case 'method_invocation':
      return { k: 'call', path: callPath(node) };
    case 'object_creation_expression':
      return { k: 'call', path: pathOf(node.childForFieldName('type')) };
    default:
      return { k: 'unknown' };
  }
}

export function readJava(root: Node, path: string): SourceFile {
  const file = emptyFile(path, 'java');
  file.hasSyntaxErrors = root.hasError;

  const superclass = new Map<string, string>();

  const visitAll = (nodes: Node[], scope: Scope): void => {
    for (const node of nodes) visit(node, scope);
  };

  const visit = (node: Node, scope: Scope): void => {
    if (TYPE_DECLARATIONS.has(node.type)) {
      const cls = node.childForFieldName('name')?.text ?? '';
      const bases = [node.childForFieldName('superclass'), node.childForFieldName('interfaces')]
        .flatMap((base) => (base ? base.descendantsOfType('type_identifier') : []))
        .flatMap((base) => (base ? [base.text] : []));
      const base = node.childForFieldName('superclass')?.namedChild(0);
      if (base) superclass.set(cls, simpleType(base));
      file.parents.set(cls, scope.cls ? [scope.cls, ...bases] : bases);
      if (!file.fields.has(cls)) file.fields.set(cls, new Map());
      visitAll(named(node), { cls, method: null, compared: false });
      return;
    }
    switch (node.type) {
      case 'package_declaration':
        file.namespace = node.text.replace(/^package\s+|[;\s]/g, '');
        return;
      case 'import_declaration':
        file.imports.push(node.text.replace(/^import\s+(static\s+)?|[;\s]/g, ''));
        return;
      case 'method_declaration':
      case 'constructor_declaration': {
        const method: Method = {
          cls: scope.cls,
          name: node.type === 'constructor_declaration' ? '<init>' : (node.childForFieldName('name')?.text ?? ''),
          params: named(node.childForFieldName('parameters') ?? node)
            .filter((p) => p.type === 'formal_parameter' || p.type === 'spread_parameter')
            .map((p) => ({ name: p.childForFieldName('name')?.text ?? '', type: simpleType(p.childForFieldName('type')) })),
          returns: simpleType(node.childForFieldName('type')),
          locals: new Map(),
          results: [],
        };
        file.methods.push(method);
        const body = node.childForFieldName('body');
        if (body) visit(body, { cls: scope.cls, method, compared: false });
        return;
      }
      case 'field_declaration':
      case 'constant_declaration':
      case 'local_variable_declaration': {
        const target = node.type === 'local_variable_declaration' && scope.method ? scope.method.locals : file.fields.get(scope.cls);
        const type = simpleType(node.childForFieldName('type'));
        for (const declarator of named(node).filter((child) => child.type === 'variable_declarator')) {
          const value = declarator.childForFieldName('value');
          if (target) addValue(target, declarator.childForFieldName('name')?.text ?? '', type, value ? toExpr(value) : null, scope.method);
          if (value) visit(value, scope);
        }
        return;
      }
      case 'assignment_expression': {
        const left = pathOf(node.childForFieldName('left')).filter((part) => part !== 'this');
        const right = node.childForFieldName('right');
        const name = left[0];
        if (left.length === 1 && name) {
          const local = scope.method?.locals.get(name);
          const target = local ? scope.method?.locals : file.fields.get(scope.cls);
          if (target) addValue(target, name, '', toExpr(right), scope.method);
        }
        if (right) visit(right, scope);
        return;
      }
      case 'return_statement':
        scope.method?.results.push(toExpr(node.namedChild(0)));
        break;
      case 'explicit_constructor_invocation': {
        const args = named(node.childForFieldName('arguments') ?? node);
        const target = node.childForFieldName('constructor')?.type === 'super' ? superclass.get(scope.cls) : scope.cls;
        if (target) file.calls.push({ kind: 'new', path: [target], args: args.map(toExpr), line: lineOf(node), cls: scope.cls, method: scope.method });
        visitAll(args, scope);
        return;
      }
      case 'method_invocation':
      case 'object_creation_expression': {
        const isNew = node.type === 'object_creation_expression';
        const path = isNew ? pathOf(node.childForFieldName('type')) : callPath(node);
        const args = named(node.childForFieldName('arguments') ?? node);
        file.calls.push({ kind: isNew ? 'new' : 'call', path, args: args.map(toExpr), line: lineOf(isNew ? node : (node.childForFieldName('name') ?? node)), cls: scope.cls, method: scope.method });
        const object = node.childForFieldName('object');
        if (object) visit(object, scope);
        const compared = scope.compared || /^(equals|equalsIgnoreCase|contains|startsWith)$/.test(path.at(-1) ?? '');
        visitAll(args, { ...scope, compared });
        for (const child of named(node)) if (child.type === 'class_body') visit(child, scope);
        return;
      }
      case 'field_access':
        if (!pathOf(node).includes('?')) {
          file.refs.push({ path: pathOf(node), line: lineOf(node), compared: scope.compared });
          if (POST_QUANTUM_NAME.test(node.text)) file.mentionsPostQuantum = true;
          return;
        }
        break;
      case 'binary_expression':
        if (/^[!=]=$/.test(node.childForFieldName('operator')?.text ?? '')) {
          visitAll(named(node), { ...scope, compared: true });
          return;
        }
        break;
      case 'switch_label':
        visitAll(named(node), { ...scope, compared: true });
        return;
      case 'identifier':
      case 'type_identifier':
      case 'string_literal':
        if (POST_QUANTUM_NAME.test(node.text)) file.mentionsPostQuantum = true;
        return;
    }
    visitAll(named(node), scope);
  };

  visit(root, { cls: '', method: null, compared: false });
  return file;
}
