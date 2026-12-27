import { readProject, ScanProblem, type ListedFile, type Progress, type Project } from './project.ts';

const DOWNLOADS = 48;

export interface Repository {
  owner: string;
  name: string;
}

/** Reads 'https://github.com/owner/name'. Null for anything else, also for a link to one branch, because only the main branch is scanned. */
export function parseLink(text: string): Repository | null {
  const [, owner, name = '', rest = ''] = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([a-z\d][a-z\d-]{0,38})\/([\w.-]{1,100})(\/[^?#]*)?(?:[?#].*)?$/i.exec(text.trim()) ?? [];
  const short = name.replace(/\.git$/, '');
  if (!owner || /^\.*$/.test(short) || /^\/(tree|blob|commit|pull)\//.test(rest)) return null;
  return { owner, name: short };
}

/** An item of the file list of GitHub. */
export interface TreeItem extends Partial<ListedFile> {
  path: string;
  type: string;
  mode: string;
}

/** Only these two addresses are used. No cookies or logins are sent. GitHub sees which website asked, because browsers always say so. */
const OPTIONS: RequestInit = { credentials: 'omit', referrerPolicy: 'no-referrer' };

/** Waits before the next tries. A short break in the network must not end the scan. */
const RETRY_MS = [1000, 4000, 10_000];
const REQUEST_TIMEOUT_MS = 30_000;

/** The whole answer is read here, because a connection can also break in the middle of a file. */
async function request(url: string, fetcher: typeof fetch): Promise<Response> {
  for (const wait of [...RETRY_MS, null]) {
    try {
      const response = await fetcher(url, { ...OPTIONS, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
      const body = await response.arrayBuffer();
      if (response.status < 500 || wait === null) return checked(new Response(response.status === 204 || response.status === 304 ? null : body, { status: response.status, headers: response.headers }));
    } catch (error) {
      if (error instanceof ScanProblem) throw error;
      if (wait === null) break;
    }
    await new Promise((resolve) => setTimeout(resolve, wait ?? 0));
  }
  throw new ScanProblem({ kind: 'offline' });
}

function checked(response: Response): Response {
  if (response.status === 429 || (response.status === 403 && response.headers.get('x-ratelimit-remaining') === '0')) {
    const wait = Number(response.headers.get('retry-after'));
    const reset = Number(response.headers.get('x-ratelimit-reset'));
    throw new ScanProblem({ kind: 'limit', until: wait > 0 ? Date.now() + wait * 1000 : reset > 0 ? reset * 1000 : null });
  }
  return response;
}

/** Downloads the code files of the main branch. */
export async function download({ owner, name }: Repository, onProgress: Progress, fetcher: typeof fetch = fetch): Promise<Project> {
  const response = await request('https://api.github.com/repos/' + owner + '/' + name + '/git/trees/HEAD?recursive=1', fetcher);
  // An empty repository has no files yet.
  if (response.status === 409) return { files: [], skipped: [] };
  if (response.status === 404 || response.status === 451 || response.status === 403) throw new ScanProblem({ kind: 'not-found' });
  if (!response.ok) throw new ScanProblem({ kind: 'offline' });
  const { tree, truncated } = (await response.json()) as { tree: TreeItem[]; truncated: boolean };
  if (truncated) throw new ScanProblem({ kind: 'too-large', files: null });
  // Mode 120000 is a link to another file. Submodules have the type 'commit'. A path with '..' would lead to another repository.
  const listed = tree.filter(({ path, type, mode }) => type === 'blob' && mode !== '120000' && !/(^|\/)\.{1,2}(\/|$)/.test(path)).map(({ path, size = 0 }) => ({ path, size }));
  const read = async ({ path }: ListedFile): Promise<ArrayBuffer | null> => {
    const file = await request('https://raw.githubusercontent.com/' + owner + '/' + name + '/HEAD/' + path.split('/').map(encodeURIComponent).join('/'), fetcher);
    return file.ok ? file.arrayBuffer() : null;
  };
  return readProject(listed, read, DOWNLOADS, onProgress);
}
