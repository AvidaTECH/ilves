import { availableParallelism } from 'node:os';
import { Worker } from 'node:worker_threads';
import { MAX_FILE_BYTES, readSource, type FoundFile } from './files.ts';
import type { LanguageId, SourceFile } from './model.ts';
import { createReader } from './parser.ts';

/** The parsed copies of one file, or the reason why there are none. */
export type Parsed = SourceFile[] | 'unreadable' | 'too complex';

export interface WorkerInput {
  root: string;
  languages: LanguageId[];
}

const BATCH = 40;
/** Starting threads takes time, so small projects use one. */
const FILES_PER_WORKER = 150;
/** Each thread needs its own memory. More than four gives little extra speed. */
const MAX_WORKERS = 4;
/** A file made to be slow or huge in memory must not stop the scan. */
const BATCH_TIMEOUT_MS = 60_000;
const FILE_TIMEOUT_MS = 20_000;
const WORKER_LIMITS = { maxOldGenerationSizeMb: 1024, stackSizeMb: 16 };

/** Reads files one after another with one set of parsers. */
export async function fileReader(root: string, languages: LanguageId[]): Promise<(files: FoundFile[]) => Promise<Parsed[]>> {
  let read = await createReader(languages);
  const buffer = Buffer.alloc(MAX_FILE_BYTES);
  return async (files) => {
    const results: Parsed[] = [];
    for (const { path, language, folder } of files) {
      const text = await readSource(root, path, buffer);
      try {
        const parsed = text === null ? [] : read(text, path, language, folder);
        results.push(parsed.length > 0 ? parsed : 'unreadable');
      } catch {
        results.push('too complex');
        // A parser that failed halfway may be in a bad state.
        read = await createReader(languages);
      }
    }
    return results;
  };
}

interface Task {
  start: number;
  files: FoundFile[];
}

/**
 * Reads all files in threads and returns the results in the same order, whatever the number of threads. When a thread
 * crashes or takes too long, its files are tried again one by one, so only the file that caused it is lost.
 */
export async function readFiles(root: string, files: FoundFile[], workers = Math.min(MAX_WORKERS, availableParallelism(), Math.floor(files.length / FILES_PER_WORKER)), timeouts = { batch: BATCH_TIMEOUT_MS, file: FILE_TIMEOUT_MS }): Promise<Parsed[]> {
  const tasks: Task[] = [];
  for (let start = 0; start < files.length; start += BATCH) tasks.push({ start, files: files.slice(start, start + BATCH) });
  const results: Parsed[] = [];
  const workerData: WorkerInput = { root, languages: [...new Set(files.map((file) => file.language))] };
  // The file extension is .ts when running from source.
  const script = new URL(import.meta.url.endsWith('.ts') ? './worker.ts' : './worker.js', import.meta.url);

  const runThread = async (): Promise<void> => {
    let worker: Worker | null = null;
    try {
      for (let task = tasks.shift(); task; task = tasks.shift()) {
        if (!worker) {
          worker = new Worker(script, { workerData, resourceLimits: WORKER_LIMITS });
          // A late error of a thread that is being stopped must not end the program.
          worker.on('error', () => undefined);
        }
        const parsed = await ask(worker, task.files, task.files.length > 1 ? timeouts.batch : timeouts.file);
        if (parsed) {
          for (const [index, result] of parsed.entries()) results[task.start + index] = result;
          continue;
        }
        await worker.terminate();
        worker = null;
        const { start } = task;
        if (task.files.length > 1) tasks.unshift(...task.files.map((file, index) => ({ start: start + index, files: [file] })));
        else results[start] = 'too complex';
      }
    } finally {
      await worker?.terminate();
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(workers, tasks.length)) }, runThread));
  return results;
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
