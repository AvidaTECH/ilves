import { findFiles } from './files.ts';
import { readFiles } from './read.ts';
import { resultOf, type ScanResult } from './result.ts';

export async function scan(root: string, allCrypto = false): Promise<ScanResult> {
  const { files, skipped } = await findFiles(root);
  return resultOf(files, skipped, await readFiles(root, files), allCrypto);
}
