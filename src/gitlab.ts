import { createHash } from 'node:crypto';
import type { Severity } from './findings.ts';
import type { Report } from './report.ts';

const LEVEL: Record<Severity, string> = { high: 'critical', medium: 'major', low: 'minor' };

/**
 * A GitLab Code Quality report, which every GitLab plan can show in a merge request. Test code is left out.
 * Format: https://docs.gitlab.com/ci/testing/code_quality/#code-quality-report-format
 */
export function toCodeQuality(report: Report): string {
  const seen = new Map<string, number>();
  const issues = report.findings.filter((finding) => !finding.inTests).map((finding) => {
    // The line is not part of the fingerprint. Otherwise, a new line at the top of a file would make all its findings new.
    const place = [finding.ruleId, finding.file, finding.algorithm].join('|');
    const count = (seen.get(place) ?? 0) + 1;
    seen.set(place, count);
    return {
      description: finding.explanation + ' Found: ' + finding.algorithm + '.',
      check_name: finding.ruleId,
      fingerprint: createHash('sha256').update(place + '|' + count).digest('hex'),
      severity: LEVEL[finding.severity],
      location: { path: finding.file, lines: { begin: finding.line } },
    };
  });
  return JSON.stringify(issues, null, 2) + '\n';
}
