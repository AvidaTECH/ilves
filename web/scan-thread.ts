import { readInBatches, threadsFor, TIMEOUTS, type Parsed, type Thread } from '../src/batches.ts';
import { toHtml } from '../src/html.ts';
import { allGrammars, grammarOf } from '../src/parser.ts';
import { recipeFile, recipeNames } from '../src/recipes.ts';
import { reportOf, resultOf } from '../src/result.ts';
import { readFolder, type Folder } from './folder.ts';
import { download, type Repository } from './github.ts';
import { ScanProblem, type Problem, type TextFile } from './project.ts';
import type { Setup } from './reader-thread.ts';

/** What the visitor wants to scan. */
export type Source = { name: string; repository: Repository } | { name: string; folder: Folder };

export type Message = { kind: 'progress'; done: number; total: number } | { kind: 'reading' } | { kind: 'problem'; problem: Problem } | { kind: 'failed' } | { kind: 'done'; html: string };

const send = (message: Message): void => self.postMessage(message);

/** The whole scan runs here, so the page stays usable and can stop it at any time. */
self.onmessage = async ({ data }: MessageEvent<Source>): Promise<void> => {
  try {
    send({ kind: 'done', html: await scan(data) });
  } catch (error) {
    send(error instanceof ScanProblem ? { kind: 'problem', problem: error.problem } : { kind: 'failed' });
  }
};

async function scan(source: Source): Promise<string> {
  let shown = 0;
  const onProgress = (done: number, total: number): void => {
    // Not more than ten messages a second.
    if (done !== 0 && done !== total && Date.now() - shown < 100) return;
    shown = Date.now();
    send({ kind: 'progress', done, total });
  };
  const { files, skipped } = 'folder' in source ? await readFolder(source.folder, onProgress) : await download(source.repository, onProgress);
  send({ kind: 'reading' });
  // Every scan loads all grammars and all examples. Our server would otherwise see the languages and a part of the result.
  const load = async <T>(names: string[], path: (name: string) => string, read: (response: Response) => Promise<T>): Promise<Map<string, T>> => new Map(await Promise.all(names.map(async (name): Promise<[string, T]> => [name, await read(await own(path(name)))])));
  const [grammars, examples] = await Promise.all([
    load(allGrammars(), (name) => 'grammars/' + name, async (response) => new Uint8Array(await response.arrayBuffer())),
    load(recipeNames(), (name) => 'recipes/' + recipeFile(name), (response) => response.text()),
  ]);
  const languages = [...new Set(files.map((file) => file.language))];
  const setup: Setup = { languages, grammars: languages.map((language) => grammars.get(grammarOf(language)) ?? new Uint8Array()) };
  const parsed = await readInBatches(files, threadsFor(files.length, navigator.hardwareConcurrency), TIMEOUTS, () => startReader(setup));
  // One file can be too complex. All of them means that the parsers did not start.
  if (files.length > 0 && parsed.every((result) => result === 'too complex')) throw new Error('Nothing could be read');
  const { version } = (await (await own('version.json')).json()) as { version: string };
  const report = reportOf(resultOf(files, skipped, parsed), version);
  return toHtml(report, source.name, new Date(), (name) => examples.get(name) ?? '');
}

/** A file of this page. */
async function own(path: string): Promise<Response> {
  const response = await fetch(new URL('../' + path, import.meta.url));
  if (!response.ok) throw new Error('Could not load ' + path);
  return response;
}

function startReader(setup: Setup): Thread<TextFile> {
  const worker = new Worker(new URL('./reader-thread.js', import.meta.url), { type: 'module' });
  worker.postMessage(setup);
  const ask = (files: TextFile[], timeout: number): Promise<Parsed[] | null> =>
    new Promise((resolve) => {
      const finish = (result: Parsed[] | null): void => {
        clearTimeout(timer);
        worker.onmessage = worker.onerror = worker.onmessageerror = null;
        resolve(result);
      };
      const timer = setTimeout(() => finish(null), timeout);
      worker.onmessage = ({ data }: MessageEvent<Parsed[] | null>) => finish(data);
      worker.onerror = worker.onmessageerror = () => finish(null);
      worker.postMessage(files);
    });
  return { ask, stop: () => worker.terminate() };
}
