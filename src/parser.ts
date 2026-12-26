import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { Language, Parser, type Node } from 'web-tree-sitter';
import { readCSharp, splitBranches } from './languages/csharp.ts';
import { readGo, rewriteGo } from './languages/go.ts';
import { readJava, rewriteNewSyntax } from './languages/java.ts';
import { isMinified, readScript, rewriteScript } from './languages/javascript.ts';
import { readKotlin } from './languages/kotlin.ts';
import { rewriteKotlinSyntax } from './languages/kotlin-syntax.ts';
import type { LanguageId, SourceFile } from './model.ts';

interface Adapter {
  grammar: string;
  wasm: string;
  /** 'folder' is the import path of a Go package. */
  read: (root: Node, path: string, folder: string) => SourceFile;
  /** Prepares the text for the grammar. A file with conditional compilation becomes several copies that are parsed one by one. */
  split?: (text: string) => string[];
}

/** To support another language, add its grammar and an adapter here. */
const ADAPTERS: Record<LanguageId, Adapter> = {
  java: { grammar: 'tree-sitter-java', wasm: 'tree-sitter-java.wasm', read: readJava, split: (text) => [rewriteNewSyntax(text)] },
  kotlin: { grammar: '@tree-sitter-grammars/tree-sitter-kotlin', wasm: 'tree-sitter-kotlin.wasm', read: readKotlin, split: (text) => [rewriteKotlinSyntax(text)] },
  csharp: { grammar: 'tree-sitter-c-sharp', wasm: 'tree-sitter-c_sharp.wasm', read: readCSharp, split: splitBranches },
  go: { grammar: 'tree-sitter-go', wasm: 'tree-sitter-go.wasm', read: readGo, split: (text) => [rewriteGo(text)] },
  // The 'tsx' grammar reads JavaScript, JSX and TSX. Plain TypeScript needs its own, because '<T>value' would look like JSX.
  javascript: { grammar: 'tree-sitter-typescript', wasm: 'tree-sitter-tsx.wasm', read: (root, path) => readScript(root, path, 'javascript'), split: (text) => (isMinified(text) ? [] : [rewriteScript(text)]) },
  typescript: { grammar: 'tree-sitter-typescript', wasm: 'tree-sitter-typescript.wasm', read: (root, path) => readScript(root, path, 'typescript'), split: (text) => [rewriteScript(text)] },
};

/** Released builds carry their own grammars. A source checkout uses the ones in node_modules. */
function grammarFile(adapter: Adapter): string {
  const bundled = fileURLToPath(new URL('./grammars/' + adapter.wasm, import.meta.url));
  return existsSync(bundled) ? bundled : createRequire(import.meta.url).resolve(adapter.grammar + '/' + adapter.wasm);
}

export async function createReader(languages: Iterable<LanguageId>): Promise<(text: string, path: string, language: LanguageId, folder?: string) => SourceFile[]> {
  await Parser.init();
  const parsers = new Map<LanguageId, Parser>();
  for (const id of new Set(languages)) {
    const parser = new Parser();
    parser.setLanguage(await Language.load(grammarFile(ADAPTERS[id])));
    parsers.set(id, parser);
  }
  return (text, path, language, folder = '') => {
    const { read, split } = ADAPTERS[language];
    // The parser takes a null character for the end of the file, which would hide the code after it.
    const whole = text.replaceAll('\0', ' ');
    return (split?.(whole) ?? [whole]).flatMap((copy) => {
      const tree = parsers.get(language)?.parse(copy);
      if (!tree) throw new Error('The parser gave no result');
      try {
        return [read(tree.rootNode, path, folder)];
      } finally {
        tree.delete();
      }
    });
  };
}
