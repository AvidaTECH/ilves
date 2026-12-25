import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const isRepositoryUrl = (target: string): boolean => /^https:\/\//i.test(target);

/** Clones the latest commit into a temporary folder. Hooks, submodules, LFS downloads and symbolic links are turned off. */
export async function clone(url: string): Promise<{ folder: string; remove: () => Promise<void> }> {
  const folder = await mkdtemp(join(tmpdir(), 'ilves-'));
  const remove = (): Promise<void> => rm(folder, { recursive: true, force: true });
  const safe = ['core.hooksPath=/dev/null', 'core.symlinks=false', 'protocol.allow=never', 'protocol.https.allow=always'].flatMap((setting) => ['-c', setting]);
  const args = [...safe, 'clone', '--quiet', '--depth', '1', '--no-recurse-submodules', '--', url, folder];
  try {
    await new Promise<void>((resolve, reject) => {
      const git = spawn('git', args, { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' } });
      let message = '';
      git.stderr.on('data', (data: Buffer) => (message += data.toString()));
      git.on('error', () => reject(new Error('git is needed to scan a repository URL, but it could not be started.')));
      git.on('close', (code) => (code === 0 ? resolve() : reject(new Error('Could not clone the repository. ' + message.trim()))));
    });
  } catch (error) {
    await remove();
    throw error;
  }
  return { folder, remove };
}
