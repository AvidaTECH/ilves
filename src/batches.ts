import type { SourceFile } from './model.ts';
import type { FoundFile } from './paths.ts';
import type { Reader } from './parser.ts';

/** The parsed copies of one file, or the reason why there are none. A packed JavaScript file is left out and has no copies. */
export type Parsed = SourceFile[] | 'unreadable' | 'too complex';

const BATCH = 40;
/** Starting threads takes time, so small projects use one. */
const FILES_PER_WORKER = 150;
/** Each thread needs its own memory. More than four gives little extra speed. */
const MAX_WORKERS = 4;
/** A file made to be slow or huge in memory must not stop the scan. */
export const TIMEOUTS = { batch: 60_000, file: 20_000 };

export const threadsFor = (files: number, cores: number): number => Math.min(MAX_WORKERS, cores, Math.floor(files / FILES_PER_WORKER));

/** Reads one file after another with one set of parsers. 'textOf' returns null for a file that cannot be read. */
export async function readEach<T extends FoundFile>(files: T[], parsers: { current: Reader; create: () => Promise<Reader> }, textOf: (file: T) => Promise<string | null> | string | null): Promise<Parsed[]> {
  const results: Parsed[] = [];
  for (const file of files) {
    const text = await textOf(file);
    try {
      results.push(text === null ? 'unreadable' : parsers.current(text, file.path, file.language, file.folder));
    } catch {
      results.push('too complex');
      // A parser that failed halfway may be in a bad state.
      parsers.current = await parsers.create();
    }
  }
  return results;
}

/** A thread that reads files. 'ask' gives null when the thread fails or takes too long. */
export interface Thread<T> {
  ask: (files: T[], timeout: number) => Promise<Parsed[] | null>;
  stop: () => unknown;
}

/**
 * Reads all files in threads and returns the results in the same order, whatever the number of threads. When a thread
 * crashes or takes too long, its files are tried again one by one, so only the file that caused it is lost.
 */
export async function readInBatches<T>(files: T[], workers: number, timeouts: typeof TIMEOUTS, start: () => Thread<T>): Promise<Parsed[]> {
  const tasks: { start: number; files: T[] }[] = [];
  for (let at = 0; at < files.length; at += BATCH) tasks.push({ start: at, files: files.slice(at, at + BATCH) });
  const results: Parsed[] = [];
  const runThread = async (): Promise<void> => {
    let thread: Thread<T> | null = null;
    try {
      for (let task = tasks.shift(); task; task = tasks.shift()) {
        thread ??= start();
        const parsed = await thread.ask(task.files, task.files.length > 1 ? timeouts.batch : timeouts.file);
        if (parsed) {
          for (const [index, result] of parsed.entries()) results[task.start + index] = result;
          continue;
        }
        await thread.stop();
        thread = null;
        const first = task.start;
        if (task.files.length > 1) tasks.unshift(...task.files.map((file, index) => ({ start: first + index, files: [file] })));
        else results[first] = 'too complex';
      }
    } finally {
      await thread?.stop();
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(workers, tasks.length)) }, runThread));
  return results;
}
