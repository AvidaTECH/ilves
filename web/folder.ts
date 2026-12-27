import { isSkippedFolder, sourceLanguage, type SkippedFile } from '../src/paths.ts';
import { readProject, type ListedFile, type Progress, type Project } from './project.ts';

/** A folder on the visitor's computer. Some browsers give the folder itself, others a list of all files in it. */
export type Folder = FileSystemDirectoryHandle | File[];

type Listed = ListedFile & { file: File };

export async function readFolder(folder: Folder, onProgress: Progress): Promise<Project> {
  const skipped: SkippedFile[] = [];
  // The first part of each path is the name of the chosen folder.
  const listed = Array.isArray(folder) ? folder.map((file) => ({ path: file.webkitRelativePath.split('/').slice(1).join('/'), size: file.size, file })) : await listFiles(folder, skipped);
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
