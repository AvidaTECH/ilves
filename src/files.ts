import { constants, type Dirent } from 'node:fs';
import { lstat, open, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { goModuleName, inOrder, isSkippedFolder, MAX_FILE_BYTES, MAX_GO_MOD_BYTES, sourceLanguage, type FoundFile, type SkippedFile } from './paths.ts';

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
        if (!isSkippedFolder(folder, entry.name)) pending.push(path);
        continue;
      }
      if (entry.name === 'go.mod' && entry.isFile()) {
        const module = goModuleName((await readSource(root, path, Buffer.alloc(MAX_GO_MOD_BYTES))) ?? '');
        if (module) goModules.set(folder, module);
        continue;
      }
      const language = sourceLanguage(path);
      if (!entry.isFile() || !language) continue;
      const info = await lstat(join(root, path)).catch(() => null);
      if (!info) skipped.push({ path, reason: 'unreadable' });
      else if (info.size > MAX_FILE_BYTES) skipped.push({ path, reason: 'too large' });
      else files.push({ path, language });
    }
  }
  return inOrder(files, skipped, goModules);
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
