import type { Parsed } from './batches.ts';
import { detect, type Detection, type OtherUse, type Unresolved } from './engine.ts';
import { toFinding } from './findings.ts';
import { gradeOf, notFullyRead } from './grade.ts';
import type { SourceFile } from './model.ts';
import { isTestPath, type FoundFile, type SkippedFile } from './paths.ts';
import type { Report } from './report.ts';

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

/** Finds the crypto in files that were read. 'parsedFiles' has one result for each file, in the same order. */
export function resultOf(files: FoundFile[], skipped: SkippedFile[], parsedFiles: Parsed[], allCrypto = false): ScanResult {
  const sources: SourceFile[] = [];
  for (const [index, parsed] of parsedFiles.entries()) {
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

export function reportOf(result: ScanResult, version: string): Report {
  const { detections, ...rest } = result;
  const findings = detections.map(toFinding);
  return { version, grade: gradeOf(findings, rest.unresolved.length + notFullyRead(rest) + rest.earlySupportFiles, rest.filesScanned), ...rest, findings };
}
