import { spawn, type ChildProcess } from 'node:child_process';
import { rmSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const isRepositoryUrl = (target: string): boolean => /^https:\/\//i.test(target);

/** Exit codes of a program that was stopped by a signal. */
const SIGNALS = { SIGHUP: 129, SIGINT: 130, SIGTERM: 143 };

/** Clones the latest commit into a temporary folder. Hooks, submodules, LFS downloads and symbolic links are turned off. */
export async function clone(url: string): Promise<{ folder: string; remove: () => Promise<void> }> {
  const folder = await mkdtemp(join(tmpdir(), 'ilves-'));
  let git: ChildProcess | undefined;
  // Without this, Ctrl+C would leave a copy of the source code behind.
  const handlers = Object.entries(SIGNALS).map(([signal, code]) => {
    const stop = (): void => {
      git?.kill('SIGKILL');
      rmSync(folder, { recursive: true, force: true, maxRetries: 3 });
      process.exit(code);
    };
    process.once(signal, stop);
    return { signal, stop };
  });
  const remove = async (): Promise<void> => {
    await rm(folder, { recursive: true, force: true });
    for (const { signal, stop } of handlers) process.removeListener(signal, stop);
  };
  const safe = ['core.hooksPath=/dev/null', 'core.symlinks=false', 'protocol.allow=never', 'protocol.https.allow=always'].flatMap((setting) => ['-c', setting]);
  const args = [...safe, 'clone', '--quiet', '--depth', '1', '--no-recurse-submodules', '--', url, folder];
  try {
    await new Promise<void>((resolve, reject) => {
      const child = spawn('git', args, { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' } });
      git = child;
      let message = '';
      child.stderr.on('data', (data: Buffer) => {
        if (message.length < 2000) message += data.toString();
      });
      child.on('error', () => reject(new Error('git is needed to scan a repository URL, but it could not be started.')));
      child.on('close', (code) => (code === 0 ? resolve() : reject(new Error('Could not clone the repository. ' + message.trim()))));
    });
  } catch (error) {
    await remove();
    throw error;
  } finally {
    git = undefined;
  }
  return { folder, remove };
}
