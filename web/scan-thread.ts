import { readInBatches, threadsFor, TIMEOUTS, type Parsed, type Thread } from '../src/batches.ts';
import { toHtml } from '../src/html.ts';
import { recipeFile } from '../src/recipes.ts';
import { reportOf, resultOf } from '../src/result.ts';
import { readFolder, type Folder } from './folder.ts';
import { download, type Repository } from './github.ts';
import { ScanProblem, type Problem, type TextFile } from './project.ts';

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
  const address = new URL('./reader-thread.js', import.meta.url);
  for (const language of new Set(files.map((file) => file.language))) address.searchParams.append('language', language);
  const parsed = await readInBatches(files, threadsFor(files.length, navigator.hardwareConcurrency), TIMEOUTS, () => startReader(address));
  // One file can be too complex. All of them means that the parsers did not start.
  if (files.length > 0 && parsed.every((result) => result === 'too complex')) throw new Error('Nothing could be read');
  const { version } = (await (await own('version.json')).json()) as { version: string };
  const report = reportOf(resultOf(files, skipped, parsed), version);
  const names = new Set(report.findings.filter((finding) => !finding.inTests).flatMap((finding) => finding.recipes));
  const examples = new Map(await Promise.all([...names].map(async (name): Promise<[string, string]> => [name, await (await own('recipes/' + recipeFile(name))).text()])));
  return toHtml(report, source.name, new Date(), (name) => examples.get(name) ?? '');
}

/** A file of this page. */
async function own(path: string): Promise<Response> {
  const response = await fetch(new URL('../' + path, import.meta.url));
  if (!response.ok) throw new Error('Could not load ' + path);
  return response;
}

function startReader(address: URL): Thread<TextFile> {
  const worker = new Worker(address, { type: 'module' });
  const ask = (files: TextFile[], timeout: number): Promise<Parsed[] | null> =>
    new Promise((resolve) => {
      const finish = (result: Parsed[] | null): void => {
        clearTimeout(timer);
        worker.onmessage = worker.onerror = worker.onmessageerror = null;
        resolve(result);
      };
      const timer = setTimeout(() => finish(null), timeout);
      worker.onmessage = ({ data }: MessageEvent<Parsed[]>) => finish(data);
      worker.onerror = worker.onmessageerror = () => finish(null);
      worker.postMessage(files);
    });
  return { ask, stop: () => worker.terminate() };
}
