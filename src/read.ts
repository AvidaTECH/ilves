import { availableParallelism } from 'node:os';
import { Worker } from 'node:worker_threads';
import { readEach, readInBatches, threadsFor, TIMEOUTS, type Parsed } from './batches.ts';
import { readSource } from './files.ts';
import { grammarFile } from './grammars.ts';
import type { LanguageId } from './model.ts';
import { createReader, type Reader } from './parser.ts';
import { MAX_FILE_BYTES, type FoundFile } from './paths.ts';

export interface WorkerInput {
  root: string;
  languages: LanguageId[];
}

const WORKER_LIMITS = { maxOldGenerationSizeMb: 1024, stackSizeMb: 16 };

/** Reads files one after another with one set of parsers. */
export async function fileReader(root: string, languages: LanguageId[]): Promise<(files: FoundFile[]) => Promise<Parsed[]>> {
  const create = (): Promise<Reader> => createReader(languages, grammarFile);
  const parsers = { current: await create(), create };
  const buffer = Buffer.alloc(MAX_FILE_BYTES);
  return (files) => readEach(files, parsers, ({ path }) => readSource(root, path, buffer));
}

/** Reads all files in threads of Node.js. */
export function readFiles(root: string, files: FoundFile[], workers = threadsFor(files.length, availableParallelism()), timeouts = TIMEOUTS): Promise<Parsed[]> {
  const workerData: WorkerInput = { root, languages: [...new Set(files.map((file) => file.language))] };
  // The file extension is .ts when running from source.
  const script = new URL(import.meta.url.endsWith('.ts') ? './worker.ts' : './worker.js', import.meta.url);
  return readInBatches(files, workers, timeouts, () => {
    const worker = new Worker(script, { workerData, resourceLimits: WORKER_LIMITS });
    // A late error of a thread that is being stopped must not end the program.
    worker.on('error', () => undefined);
    return { ask: (batch, timeout) => ask(worker, batch, timeout), stop: () => worker.terminate() };
  });
}

const FAILURES = ['error', 'messageerror', 'exit'];

/** Sends one batch to a thread. Returns null when the thread fails or takes too long. */
function ask(worker: Worker, files: FoundFile[], timeout: number): Promise<Parsed[] | null> {
  return new Promise((resolve) => {
    const fail = (): void => finish(null);
    const finish = (result: Parsed[] | null): void => {
      clearTimeout(timer);
      worker.off('message', finish);
      for (const event of FAILURES) worker.off(event, fail);
      resolve(result);
    };
    const timer = setTimeout(fail, timeout);
    worker.on('message', finish);
    for (const event of FAILURES) worker.on(event, fail);
    worker.postMessage(files);
  });
}
