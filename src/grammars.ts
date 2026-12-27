import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import type { Grammar } from './parser.ts';

/** Released builds carry their own grammars. A source checkout uses the ones in node_modules. */
export function grammarFile({ grammar, wasm }: Grammar): string {
  const bundled = fileURLToPath(new URL('./grammars/' + wasm, import.meta.url));
  return existsSync(bundled) ? bundled : createRequire(import.meta.url).resolve(grammar + '/' + wasm);
}
