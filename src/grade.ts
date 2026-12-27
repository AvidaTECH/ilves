import { isTestPath } from './paths.ts';
import type { Finding } from './findings.ts';
import type { ScanResult } from './result.ts';

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export const GRADE_NOTE = 'The grade covers only what Ilves found in source code. It is not a security certification.';

/** How many files or folders outside test code were skipped or only partly read. */
export function notFullyRead({ skipped, filesWithSyntaxErrors }: Pick<ScanResult, 'skipped' | 'filesWithSyntaxErrors'>): number {
  return new Set([...skipped.map((file) => file.path), ...filesWithSyntaxErrors].filter((path) => !isTestPath(path))).size;
}

/** See docs/grading.md. Test code does not count. 'notChecked' is the number of calls and files that Ilves could not check, or not well enough. Returns null when there was nothing to scan. */
export function gradeOf(findings: Finding[], notChecked: number, filesScanned: number): Grade | null {
  if (filesScanned === 0) return null;
  const counted = findings.filter((finding) => !finding.inTests);
  const high = counted.filter((finding) => finding.severity === 'high').length;
  if (high > 5) return 'F';
  if (high > 0) return 'D';
  if (counted.some((finding) => finding.severity === 'medium')) return 'C';
  return counted.length > 0 || notChecked > 0 ? 'B' : 'A';
}
