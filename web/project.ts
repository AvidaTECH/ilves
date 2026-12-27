import { goModuleName, inOrder, isSkippedFolder, MAX_FILE_BYTES, MAX_GO_MOD_BYTES, sourceLanguage, type FoundFile, type SkippedFile } from '../src/paths.ts';

/** A larger project is for the command line. */
export const MAX_FILES = 10_000;
export const MAX_MEGABYTES = 100;

export type Problem = { kind: 'not-found' | 'offline' } | { kind: 'too-large'; files: number | null } | { kind: 'limit'; until: number | null };

/** A reason to stop that the page explains to the visitor. */
export class ScanProblem extends Error {
  readonly problem: Problem;
  constructor(problem: Problem) {
    super(problem.kind);
    this.problem = problem;
  }
}

/** A file of the project, before it is read. */
export interface ListedFile {
  path: string;
  size: number;
}

export type TextFile = FoundFile & { text: string | null };

export interface Project {
  files: TextFile[];
  skipped: SkippedFile[];
}

/** Gets the number of files that are ready and of all files. */
export type Progress = (done: number, total: number) => void;

export function isInSkippedFolder(path: string): boolean {
  const folders = path.split('/').slice(0, -1);
  return folders.some((name, index) => isSkippedFolder(folders.slice(0, index).join('/'), name));
}

/** Reads the same files as a scan on the command line. 'read' returns null for a file that cannot be read, and 'atOnce' is how many are read together. */
export async function readProject<T extends ListedFile>(listed: T[], read: (file: T) => Promise<ArrayBuffer | null>, atOnce: number, onProgress: Progress, unreadable: SkippedFile[] = []): Promise<Project> {
  const files: FoundFile[] = [];
  const skipped = [...unreadable];
  const goMods: T[] = [];
  const byPath = new Map<string, T>();
  let bytes = 0;
  for (const file of listed) {
    if (isInSkippedFolder(file.path)) continue;
    if (/(^|\/)go\.mod$/.test(file.path) && file.size <= MAX_FILE_BYTES) goMods.push(file);
    const language = sourceLanguage(file.path);
    if (!language) continue;
    if (file.size > MAX_FILE_BYTES) skipped.push({ path: file.path, reason: 'too large' });
    else {
      files.push({ path: file.path, language });
      byPath.set(file.path, file);
      bytes += file.size;
    }
  }
  if (files.some((file) => file.language === 'go')) for (const { size } of goMods) bytes += size;
  else goMods.length = 0;
  if (files.length + goMods.length > MAX_FILES || bytes > MAX_MEGABYTES * 1024 * 1024) throw new ScanProblem({ kind: 'too-large', files: files.length });

  // The command line keeps the mark at the start of some files too, so the parser sees the same text.
  const textOf = (data: ArrayBuffer | null): string | null => (data ? new TextDecoder('utf-8', { ignoreBOM: true }).decode(data) : null);
  const goModules = new Map<string, string>();
  await inParallel(goMods, atOnce, async (file) => {
    const module = goModuleName((textOf(await read(file)) ?? '').slice(0, MAX_GO_MOD_BYTES));
    if (module) goModules.set(file.path.split('/').slice(0, -1).join('/'), module);
  });
  const found = inOrder(files, skipped, goModules);
  const texts: (string | null)[] = [];
  let done = 0;
  onProgress(0, found.files.length);
  await inParallel(found.files, atOnce, async ({ path }, index) => {
    const file = byPath.get(path);
    texts[index] = file ? textOf(await read(file)) : null;
    onProgress(++done, found.files.length);
  });
  return { files: found.files.map((file, index) => ({ ...file, text: texts[index] ?? null })), skipped: found.skipped };
}

async function inParallel<T>(items: T[], atOnce: number, work: (item: T, index: number) => Promise<void>): Promise<void> {
  let next = 0;
  const run = async (): Promise<void> => {
    for (let index = next++; index < items.length; index = next++) await work(items[index] as T, index);
  };
  await Promise.all(Array.from({ length: Math.min(atOnce, items.length) }, run));
}
