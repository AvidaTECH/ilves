import { readEach } from '../src/batches.ts';
import type { LanguageId } from '../src/model.ts';
import { createReader, grammarOf, type Reader } from '../src/parser.ts';
import type { TextFile } from './project.ts';

/** The first message to this thread. */
export interface Setup {
  languages: LanguageId[];
  /** One for each language, in the same order. They come from the page, so our server does not see which languages a project has. */
  grammars: Uint8Array[];
}

let create: () => Promise<Reader> = () => Promise.reject(new Error('No setup'));
let parsers: { current: Reader; create: () => Promise<Reader> } | null = null;

/** Parses the files it is given, one batch at a time. Answers null when that fails. */
self.onmessage = async ({ data }: MessageEvent<Setup | TextFile[]>): Promise<void> => {
  if (!Array.isArray(data)) {
    const { languages, grammars } = data;
    const byFile = new Map(languages.map((language, index) => [grammarOf(language), grammars[index]]));
    create = () => createReader(languages, ({ wasm }) => byFile.get(wasm) ?? new Uint8Array(), new URL('../lib/web-tree-sitter.wasm', import.meta.url).href);
    return;
  }
  try {
    parsers ??= { current: await create(), create };
    self.postMessage(await readEach(data, parsers, ({ text }) => text));
  } catch {
    self.postMessage(null);
  }
};
