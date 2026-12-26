import { availableParallelism } from 'node:os';
import { Worker } from 'node:worker_threads';
import { MAX_FILE_BYTES, readSource, type FoundFile } from './files.ts';
import type { LanguageId, SourceFile } from './model.ts';
import { createReader } from './parser.ts';

/** The parsed copies of one file, or null when it could not be read. */
export type Parsed = SourceFile[] | null;

export interface WorkerInput {
  root: string;
  languages: LanguageId[];
}

const BATCH = 40;
/** Starting threads takes time, so small projects are read in one. */
const FILES_PER_WORKER = 150;
/** Each thread needs its own memory. More than four gives little extra speed. */
const MAX_WORKERS = 4;

/** Reads files one after another with one set of parsers. */
export async function fileReader(root: string, languages: LanguageId[]): Promise<(files: FoundFile[]) => Promise<Parsed[]>> {
  const read = await createReader(languages);
  const buffer = Buffer.alloc(MAX_FILE_BYTES);
  return async (files) => {
    const results: Parsed[] = [];
    for (const { path, language } of files) {
      const text = await readSource(root, path, buffer);
      const parsed = text === null ? [] : read(text, path, language);
      results.push(parsed.length > 0 ? parsed : null);
    }
    return results;
  };
}

/** Reads all files and returns the results in the same order, whatever the number of threads. */
export async function readFiles(root: string, files: FoundFile[], workers = Math.min(MAX_WORKERS, availableParallelism(), Math.floor(files.length / FILES_PER_WORKER))): Promise<Parsed[]> {
  const languages = [...new Set(files.map((file) => file.language))];
  if (workers < 2) return (await fileReader(root, languages))(files);

  const batches: FoundFile[][] = [];
  for (let start = 0; start < files.length; start += BATCH) batches.push(files.slice(start, start + BATCH));
  const results: Parsed[][] = [];
  let next = 0;
  // The file extension is .ts when running from source.
  const script = new URL(import.meta.url.endsWith('.ts') ? './worker.ts' : './worker.js', import.meta.url);
  const workerData: WorkerInput = { root, languages };
  const pool: Worker[] = [];
  try {
    await Promise.all(
      Array.from({ length: Math.min(workers, batches.length) }, () => {
        const worker = new Worker(script, { workerData });
        pool.push(worker);
        return new Promise<void>((resolve, reject) => {
          let current = -1;
          const giveWork = (): void => {
            current = next++;
            const batch = batches[current];
            if (batch) worker.postMessage(batch);
            else resolve();
          };
          worker.on('message', (parsed: Parsed[]) => {
            results[current] = parsed;
            giveWork();
          });
          worker.on('error', reject);
          worker.on('exit', () => reject(new Error('A reader thread stopped too early.')));
          giveWork();
        });
      }),
    );
  } finally {
    await Promise.all(pool.map((worker) => worker.terminate()));
  }
  return results.flat();
}
