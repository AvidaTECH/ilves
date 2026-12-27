import { isSkippedFolder, sourceLanguage, type SkippedFile } from '../src/paths.ts';
import { isInSkippedFolder, readProject, type ListedFile, type Progress, type Project } from './project.ts';

type Listed = ListedFile & { file: File };

/** A folder on the visitor's computer. Some browsers give the folder itself, others a list of all files in it. */
export type Folder = FileSystemDirectoryHandle | Listed[];

/** Must run in the page: Safari loses the path of a file when the file is sent to a worker. The first part of each path is the name of the chosen folder. */
export function listOf(files: File[]): Listed[] {
  return files.map((file) => ({ path: file.webkitRelativePath.split('/').slice(1).join('/'), size: file.size, file })).filter(({ path }) => (sourceLanguage(path) || /(^|\/)go\.mod$/.test(path)) && !isInSkippedFolder(path));
}

export async function readFolder(folder: Folder, onProgress: Progress): Promise<Project> {
  const skipped: SkippedFile[] = [];
  const listed = Array.isArray(folder) ? folder : await listFiles(folder, skipped);
  const read = ({ file }: Listed): Promise<ArrayBuffer | null> => file.arrayBuffer().catch(() => null);
  return readProject(listed, read, 16, onProgress, skipped);
}

async function listFiles(root: FileSystemDirectoryHandle, skipped: SkippedFile[]): Promise<Listed[]> {
  const listed: Listed[] = [];
  const pending = [{ path: '', handle: root }];
  for (let folder = pending.pop(); folder; folder = pending.pop()) {
    try {
      for await (const entry of folder.handle.values()) {
        const path = folder.path ? folder.path + '/' + entry.name : entry.name;
        if (entry.kind === 'directory') {
          if (!isSkippedFolder(folder.path, entry.name)) pending.push({ path, handle: entry as FileSystemDirectoryHandle });
        } else if (sourceLanguage(path) || entry.name === 'go.mod') {
          const file = await (entry as FileSystemFileHandle).getFile().catch(() => null);
          if (file) listed.push({ path, size: file.size, file });
          else if (entry.name !== 'go.mod') skipped.push({ path, reason: 'unreadable' });
        }
      }
    } catch {
      skipped.push({ path: folder.path || '.', reason: 'unreadable' });
    }
  }
  return listed;
}
