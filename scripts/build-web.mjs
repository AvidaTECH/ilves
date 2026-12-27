// Builds the web page into dist-web. Needs 'npm run build' first. There is no bundler: the browser loads the same modules that Node.js runs.
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const out = join(root, 'dist-web');
const node = (...args) => execFileSync(process.execPath, args, { cwd: root, stdio: ['ignore', 'ignore', 'inherit'] });
rmSync(out, { recursive: true, force: true });
execFileSync(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '-p', 'web'], { cwd: root, stdio: 'inherit' });

// Workers cannot use import maps, so the name of the parser package becomes its address.
for (const file of readdirSync(join(out, 'src'), { recursive: true }).filter((name) => name.endsWith('.js'))) {
  const path = join(out, 'src', file);
  const depth = file.split(/[\\/]/).length;
  const text = readFileSync(path, 'utf8').replaceAll(/from 'web-tree-sitter'/g, "from '" + '../'.repeat(depth) + "lib/web-tree-sitter.js'");
  if (/^(import|export)\b.*from '(?!\.)/m.test(text)) throw new Error('A browser cannot load every import of ' + file);
  writeFileSync(path, text);
}
const parser = dirname(createRequire(import.meta.url).resolve('web-tree-sitter/web-tree-sitter.wasm'));
mkdirSync(join(out, 'lib'));
for (const file of ['web-tree-sitter.js', 'web-tree-sitter.wasm']) cpSync(join(parser, file), join(out, 'lib', file));
cpSync(join(parser, 'LICENSE'), join(out, 'lib', 'web-tree-sitter.LICENSE'));
cpSync(join(root, 'dist/grammars'), join(out, 'grammars'), { recursive: true });
for (const folder of ['java', 'dotnet', 'node', 'go']) {
  cpSync(join(root, 'recipes', folder), join(out, 'recipes', folder), { recursive: true, filter: (path) => !/[\\/](bin|obj|node_modules)$/.test(path) });
}
for (const file of ['index.html', 'page.css']) cpSync(join(root, 'web', file), join(out, file));
cpSync(join(root, 'assets/ilves-icon-black.svg'), join(out, 'icon.svg'));
for (const file of ['LICENSE', 'NOTICE']) cpSync(join(root, file), join(out, file));
const { STYLE } = await import('../dist/html.js');
writeFileSync(join(out, 'report.css'), STYLE + '\n');
writeFileSync(join(out, 'version.json'), JSON.stringify({ version: JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version }) + '\n');
node('dist/cli.js', 'scan', 'web/payments-demo', '--html', 'dist-web/sample.html');
