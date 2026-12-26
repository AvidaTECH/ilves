import { detect, type Detection, type OtherUse, type Unresolved } from './engine.ts';
import { findFiles, isTestPath, type SkippedFile } from './files.ts';
import type { SourceFile } from './model.ts';
import { readFiles } from './read.ts';

export interface ScanResult {
  filesScanned: number;
  /** JavaScript, TypeScript and Go files outside test code. Support for them is early, so they limit the grade. */
  earlySupportFiles: number;
  filesWithSyntaxErrors: string[];
  skipped: SkippedFile[];
  detections: (Detection & { inTests: boolean })[];
  unresolved: Unresolved[];
  /** All other crypto, only when it was asked for. */
  otherCrypto?: { uses: (OtherUse & { inTests: boolean })[]; unresolved: Unresolved[] };
}

export async function scan(root: string, allCrypto = false): Promise<ScanResult> {
  const { files, skipped } = await findFiles(root);
  const sources: SourceFile[] = [];
  for (const [index, parsed] of (await readFiles(root, files)).entries()) {
    const file = files[index];
    if (typeof parsed !== 'string') sources.push(...parsed);
    else if (file) skipped.push({ path: file.path, reason: parsed });
  }
  const { detections, unresolved, other, failed } = detect(sources, allCrypto);
  for (const path of failed) skipped.push({ path, reason: 'too complex' });
  const outsideTests = (items: Unresolved[]): Unresolved[] => items.filter((item) => !isTestPath(item.file));
  return {
    filesScanned: new Set(sources.map((source) => source.path)).size,
    earlySupportFiles: new Set(sources.filter((source) => (source.platform === 'node' || source.platform === 'go') && !isTestPath(source.path)).map((source) => source.path)).size,
    filesWithSyntaxErrors: [...new Set(sources.filter((source) => source.hasSyntaxErrors).map((source) => source.path))],
    skipped,
    detections: detections.map((detection) => ({ ...detection, inTests: isTestPath(detection.file) })),
    unresolved: outsideTests(unresolved),
    ...(other ? { otherCrypto: { uses: other.uses.map((use) => ({ ...use, inTests: isTestPath(use.file) })), unresolved: outsideTests(other.unresolved) } } : {}),
  };
}
