import { constants, type Dirent } from 'node:fs';
import { lstat, open, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { LanguageId } from './model.ts';

export const MAX_FILE_BYTES = 2 * 1024 * 1024;

const EXTENSIONS: Record<string, LanguageId> = { '.java': 'java', '.kt': 'kotlin', '.kts': 'kotlin', '.cs': 'csharp', '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.jsx': 'javascript', '.tsx': 'javascript', '.ts': 'typescript', '.mts': 'typescript', '.cts': 'typescript', '.go': 'go' };
/** Bundles made by a tool, and files that only have types. */
const GENERATED = /\.(min|bundle)\.[cm]?js$|\.d\.[cm]?ts$/i;
const SKIPPED_FOLDERS = new Set(['.git', '.gradle', '.idea', '.vs', 'node_modules', 'bower_components', '.next', '.nuxt', '.yarn']);
const OUTPUT_FOLDERS = new Set(['target', 'build', 'bin', 'obj', 'out', 'dist']);

/** Build output is skipped, but 'src/main/java/shop/adapter/out' is a package. .NET puts bin and obj below src, so those need a stricter test. */
function isSkipped(folder: string, name: string): boolean {
  if (SKIPPED_FOLDERS.has(name)) return true;
  if (!OUTPUT_FOLDERS.has(name)) return false;
  const parents = folder.split('/');
  return !parents.some((parent) => parent === 'java' || parent === 'kotlin' || (parent === 'src' && name !== 'bin' && name !== 'obj'));
}

export interface FoundFile {
  /** Path from the scan root, always with forward slashes. */
  path: string;
  language: LanguageId;
  /** The import path of a Go package, or 'go:' and its folder when there is no go.mod file. */
  folder?: string;
}

export interface SkippedFile {
  path: string;
  reason: 'too large' | 'unreadable' | 'too complex';
}

const MAX_GO_MOD_BYTES = 64 * 1024;

/** The import path of the package that a file belongs to. go.mod is only read as text. */
function goPackage(path: string, modules: Map<string, string>): string {
  const folder = path.split('/').slice(0, -1).join('/');
  for (let at = folder; ; at = at.slice(0, Math.max(0, at.lastIndexOf('/')))) {
    const module = modules.get(at);
    if (module !== undefined) return module + (at === '' && folder !== '' ? '/' + folder : folder.slice(at.length));
    if (at === '') return 'go:' + folder;
  }
}

/** Lists source files under root. Symbolic links are never followed, so a scan cannot leave the folder. */
export async function findFiles(root: string): Promise<{ files: FoundFile[]; skipped: SkippedFile[] }> {
  const files: FoundFile[] = [];
  const skipped: SkippedFile[] = [];
  const goModules = new Map<string, string>();
  const pending = [''];
  for (let folder = pending.pop(); folder !== undefined; folder = pending.pop()) {
    let entries: Dirent[];
    try {
      entries = await readdir(join(root, folder), { withFileTypes: true });
    } catch {
      skipped.push({ path: folder || '.', reason: 'unreadable' });
      continue;
    }
    for (const entry of entries) {
      const path = folder ? folder + '/' + entry.name : entry.name;
      if (entry.isDirectory()) {
        if (!isSkipped(folder, entry.name)) pending.push(path);
        continue;
      }
      if (entry.name === 'go.mod' && entry.isFile()) {
        const module = /^\s*module\s+["`]?([^\s"`]+)/m.exec((await readSource(root, path, Buffer.alloc(MAX_GO_MOD_BYTES))) ?? '')?.[1];
        if (module) goModules.set(folder, module);
        continue;
      }
      const language = EXTENSIONS[entry.name.slice(entry.name.lastIndexOf('.')).toLowerCase()];
      if (!entry.isFile() || !language || GENERATED.test(entry.name)) continue;
      // Go keeps copies of other projects here.
      if (language === 'go' && /(^|\/)vendor\//.test(path)) continue;
      const info = await lstat(join(root, path)).catch(() => null);
      if (!info) skipped.push({ path, reason: 'unreadable' });
      else if (info.size > MAX_FILE_BYTES) skipped.push({ path, reason: 'too large' });
      else files.push({ path, language });
    }
  }
  for (const file of files) if (file.language === 'go') file.folder = goPackage(file.path, goModules);
  const byPath = (a: { path: string }, b: { path: string }): number => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return { files: files.sort(byPath), skipped: skipped.sort(byPath) };
}

/** Between listing and reading, a file can be replaced by a link or a pipe. These flags do not follow the one or wait for the other. Windows does not have them. */
const SAFE_READ = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

/** Reads at most MAX_FILE_BYTES, even if the file grew after it was listed. The buffer is reused by the caller, so files must be read one at a time. */
export async function readSource(root: string, path: string, buffer: Buffer): Promise<string | null> {
  try {
    const handle = await open(join(root, path), SAFE_READ);
    try {
      if (!(await handle.stat()).isFile()) return null;
      // One read can return less than the whole file.
      let length = 0;
      for (let count = -1; count !== 0 && length < buffer.length; length += count) {
        count = (await handle.read(buffer, length, buffer.length - length, length)).bytesRead;
      }
      return buffer.toString('utf8', 0, length);
    } finally {
      await handle.close();
    }
  } catch {
    return null;
  }
}

export function isTestPath(path: string): boolean {
  if (/\.[cm]?[jt]sx?$/i.test(path) && /(^|\/)(__tests__|__mocks__|specs?|e2e|cypress)\/|[._-](test|spec|e2e|cy)\.[cm]?[jt]sx?$/i.test(path)) return true;
  if (/\.go$/i.test(path) && /_test\.go$|(^|\/)testdata\//i.test(path)) return true;
  return /(^|\/)(tests?|testing|[^/]*[._-]tests?|[^/]*Tests?|integration-?tests?|test-?fixtures|benchmarks?|[^/]*Benchmarks?)\//i.test(path) || /(Tests?|IT|TestCase)\.(java|kt|cs)$/.test(path);
}
