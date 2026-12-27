import type { LanguageId } from './model.ts';

/** Which files of a project are read. Nothing here needs Node.js, because the web page uses it too. */
export const MAX_FILE_BYTES = 2 * 1024 * 1024;

const EXTENSIONS: Record<string, LanguageId> = { '.java': 'java', '.kt': 'kotlin', '.kts': 'kotlin', '.cs': 'csharp', '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.jsx': 'javascript', '.tsx': 'javascript', '.ts': 'typescript', '.mts': 'typescript', '.cts': 'typescript', '.go': 'go' };
/** Bundles made by a tool, and files that only have types. */
const GENERATED = /\.(min|bundle)\.[cm]?js$|\.d\.[cm]?ts$/i;
const SKIPPED_FOLDERS = new Set(['.git', '.gradle', '.idea', '.vs', 'node_modules', 'bower_components', '.next', '.nuxt', '.yarn']);
const OUTPUT_FOLDERS = new Set(['target', 'build', 'bin', 'obj', 'out', 'dist']);

/** Build output is skipped, but 'src/main/java/shop/adapter/out' is a package. .NET puts bin and obj below src, so those need a stricter test. */
export function isSkippedFolder(folder: string, name: string): boolean {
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

/** The language of a file that Ilves reads. Undefined for all other files, such as bundles and copies of other projects. */
export function sourceLanguage(path: string): LanguageId | undefined {
  const name = path.slice(path.lastIndexOf('/') + 1);
  const language = EXTENSIONS[name.slice(name.lastIndexOf('.')).toLowerCase()];
  if (!language || GENERATED.test(name)) return undefined;
  // Go keeps copies of other projects here.
  return language === 'go' && /(^|\/)vendor\//.test(path) ? undefined : language;
}

export const MAX_GO_MOD_BYTES = 64 * 1024;

/** The name in a go.mod file. The file is only read as text. The pattern stays on one line, because many empty lines would make it very slow. */
export const goModuleName = (text: string): string | undefined => /^[^\S\r\n]*module[^\S\r\n]+["`]?([^\s"`]+)/m.exec(text)?.[1];

/** The import path of the package that a file belongs to. */
function goPackage(path: string, modules: Map<string, string>): string {
  const folder = path.split('/').slice(0, -1).join('/');
  for (let at = folder; ; at = at.slice(0, Math.max(0, at.lastIndexOf('/')))) {
    const module = modules.get(at);
    if (module !== undefined) return module + (at === '' && folder !== '' ? '/' + folder : folder.slice(at.length));
    if (at === '') return 'go:' + folder;
  }
}

/** Adds the packages of Go files and sorts, so every way to list files gives the same result. */
export function inOrder(files: FoundFile[], skipped: SkippedFile[], goModules: Map<string, string>): { files: FoundFile[]; skipped: SkippedFile[] } {
  for (const file of files) if (file.language === 'go') file.folder = goPackage(file.path, goModules);
  const byPath = (a: { path: string }, b: { path: string }): number => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return { files: files.sort(byPath), skipped: skipped.sort(byPath) };
}

export function isTestPath(path: string): boolean {
  if (/\.[cm]?[jt]sx?$/i.test(path) && /(^|\/)(__tests__|__mocks__|specs?|e2e|cypress)\/|[._-](test|spec|e2e|cy)\.[cm]?[jt]sx?$/i.test(path)) return true;
  if (/\.go$/i.test(path) && /_test\.go$|(^|\/)testdata\//i.test(path)) return true;
  return /(^|\/)(tests?|testing|[^/]*[._-]tests?|[^/]*Tests?|integration-?tests?|test-?fixtures|benchmarks?|[^/]*Benchmarks?)\//i.test(path) || /(Tests?|IT|TestCase)\.(java|kt|cs)$/.test(path);
}
