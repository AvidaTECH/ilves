import { randomBytes } from 'node:crypto';
import { rename, rm, writeFile } from 'node:fs/promises';

/**
 * Writes a report next to its final place and then renames it. The scanned project may contain a link with the name of
 * the report. Renaming replaces the link, while writing to it would change the file behind it.
 */
export async function writeReport(path: string, text: string): Promise<void> {
  // Places such as /dev/stdout cannot be replaced.
  if (path.startsWith('/dev/')) return writeFile(path, text);
  const temporary = path + '.' + randomBytes(6).toString('hex') + '.tmp';
  try {
    await writeFile(temporary, text, { flag: 'wx' });
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
}
