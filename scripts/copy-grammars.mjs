// Copies the parsers and their licences into dist, so the published package needs no native build.
import { copyFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const target = fileURLToPath(new URL('../dist/grammars/', import.meta.url));
mkdirSync(target, { recursive: true });
for (const [name, wasm] of [['tree-sitter-java', 'tree-sitter-java.wasm'], ['@tree-sitter-grammars/tree-sitter-kotlin', 'tree-sitter-kotlin.wasm'], ['tree-sitter-c-sharp', 'tree-sitter-c_sharp.wasm'], ['tree-sitter-go', 'tree-sitter-go.wasm'], ['tree-sitter-typescript', 'tree-sitter-tsx.wasm'], ['tree-sitter-typescript', 'tree-sitter-typescript.wasm']]) {
  const folder = dirname(require.resolve(name + '/package.json'));
  copyFileSync(join(folder, wasm), join(target, wasm));
  copyFileSync(join(folder, 'LICENSE'), join(target, basename(name) + '.LICENSE'));
}
