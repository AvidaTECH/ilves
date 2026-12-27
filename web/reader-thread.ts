import { readEach } from '../src/batches.ts';
import type { LanguageId } from '../src/model.ts';
import { createReader, type Reader } from '../src/parser.ts';
import type { TextFile } from './project.ts';

/** A thread that parses the files it is given, one batch at a time. */
const languages = new URL(self.location.href).searchParams.getAll('language') as LanguageId[];
const create = (): Promise<Reader> => createReader(languages, ({ wasm }) => new URL('../grammars/' + wasm, import.meta.url).href, new URL('../lib/web-tree-sitter.wasm', import.meta.url).href);
let parsers: Promise<{ current: Reader; create: typeof create }> | null = null;

self.onmessage = async ({ data }: MessageEvent<TextFile[]>): Promise<void> => {
  parsers ??= create().then((current) => ({ current, create }));
  self.postMessage(await readEach(data, await parsers, ({ text }) => text));
};
