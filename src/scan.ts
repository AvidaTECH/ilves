import { detect, type Detection, type OtherUse, type Unresolved } from './engine.ts';
import { findFiles, isTestPath, readSource, type SkippedFile } from './files.ts';
import type { SourceFile } from './model.ts';
import { createReader } from './parser.ts';

export interface ScanResult {
  filesScanned: number;
  filesWithSyntaxErrors: string[];
  skipped: SkippedFile[];
  detections: (Detection & { inTests: boolean })[];
  unresolved: Unresolved[];
  /** All other crypto, only when it was asked for. */
  otherCrypto?: { uses: (OtherUse & { inTests: boolean })[]; unresolved: Unresolved[] };
}

export async function scan(root: string, allCrypto = false): Promise<ScanResult> {
  const { files, skipped } = await findFiles(root);
  const read = await createReader(files.map((file) => file.language));
  const sources: SourceFile[] = [];
  for (const { path, language } of files) {
    const text = await readSource(root, path);
    const parsed = text === null ? [] : read(text, path, language);
    if (parsed.length > 0) sources.push(...parsed);
    else skipped.push({ path, reason: 'unreadable' });
  }
  const { detections, unresolved, other } = detect(sources, allCrypto);
  const outsideTests = (items: Unresolved[]): Unresolved[] => items.filter((item) => !isTestPath(item.file));
  return {
    filesScanned: new Set(sources.map((source) => source.path)).size,
    filesWithSyntaxErrors: [...new Set(sources.filter((source) => source.hasSyntaxErrors).map((source) => source.path))],
    skipped,
    detections: detections.map((detection) => ({ ...detection, inTests: isTestPath(detection.file) })),
    unresolved: outsideTests(unresolved),
    ...(other ? { otherCrypto: { uses: other.uses.map((use) => ({ ...use, inTests: isTestPath(use.file) })), unresolved: outsideTests(other.unresolved) } } : {}),
  };
}
