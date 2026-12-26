import { SEVERITIES } from './findings.ts';
import type { Report } from './report.ts';

type Labels = Record<string, string | number>;

const escape = (value: string | number): string => String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');

/** The last part of a folder or URL, so that several projects can share one dashboard. */
export function projectName(target: string): string {
  return target.replace(/[?#].*$/, '').replace(/[\\/]+$/, '').replace(/\.git$/i, '').split(/[\\/]/).pop() || 'project';
}

/** Totals in the Prometheus text format. Test code does not count. There is no timestamp, so equal scans give equal files. */
export function toMetrics(report: Report, project: string): string {
  const lines: string[] = [];
  const metric = (name: string, help: string, samples: [Labels, number][]): void => {
    if (samples.length === 0) return;
    lines.push('# HELP ' + name + ' ' + help, '# TYPE ' + name + ' gauge');
    for (const [labels, value] of samples) {
      const text = Object.entries({ project, ...labels }).map(([key, label]) => key + '="' + escape(label) + '"');
      lines.push(name + '{' + text.join(',') + '} ' + value);
    }
  };
  /** Counts items that have the same labels. */
  const count = <T>(items: T[], labelsOf: (item: T) => Labels): [Labels, number][] => {
    const totals = new Map<string, [Labels, number]>();
    for (const item of items) {
      const labels = labelsOf(item);
      const key = JSON.stringify(labels);
      totals.set(key, [labels, (totals.get(key)?.[1] ?? 0) + 1]);
    }
    return [...totals].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, sample]) => sample);
  };

  const findings = report.findings.filter((finding) => !finding.inTests);
  metric('ilves_findings', 'Quantum-vulnerable findings, by severity. One line of code can have several.', SEVERITIES.map((severity) => [{ severity }, findings.filter((finding) => finding.severity === severity).length]));
  metric('ilves_algorithm_findings', 'Quantum-vulnerable findings, by algorithm.', count(findings, ({ family, purpose, severity }) => ({ algorithm: family, purpose, severity })));
  metric('ilves_not_checked', 'Crypto calls with an algorithm chosen at run time.', [[{}, report.unresolved.length]]);
  metric('ilves_files_scanned', 'Source files read.', [[{}, report.filesScanned]]);
  if (report.grade) metric('ilves_grade', 'Always 1. The grade is in the label. It is not a security certification.', [[{ grade: report.grade }, 1]]);
  if (report.otherCrypto) {
    const uses = report.otherCrypto.uses.filter((use) => !use.inTests);
    metric('ilves_other_crypto', 'Uses of other crypto, listed with --all-crypto.', count(uses, ({ family, weak }) => ({ algorithm: family, weak: String(weak) })));
  }
  metric('ilves_info', 'Always 1. The Ilves version is in the label.', [[{ version: report.version }, 1]]);
  return lines.join('\n') + '\n';
}
