import type { Unresolved } from './engine.ts';
import type { ScanResult } from './result.ts';
import type { SkippedFile } from './paths.ts';
import { SEVERITIES, usualSeverity, type Finding, type Severity } from './findings.ts';
import { GRADE_NOTE, notFullyRead, type Grade } from './grade.ts';

export interface Report {
  version: string;
  grade: Grade | null;
  filesScanned: number;
  earlySupportFiles: number;
  filesWithSyntaxErrors: string[];
  skipped: SkippedFile[];
  findings: Finding[];
  unresolved: Unresolved[];
  otherCrypto?: ScanResult['otherCrypto'];
}

const SHOWN_PER_SEVERITY = 10;

/** Control characters and invisible ones can hide or reorder text. */
export const visible = (text: string): string => text.replace(/[\p{Cc}\p{Cf}]/gu, '?');

/**
 * File names and code come from the scanned project, so control and invisible characters are removed before printing.
 * GitHub Actions reads '::' and '##[' in the output as commands, so these are split.
 */
export const clean = (text: string): string => visible(text).replace(/:(?=:)/g, ': ').replace(/##\[/g, '## [');
export const plural = (count: number, word: string): string => count + ' ' + word + (count === 1 ? '' : 's');
const purposeText = ({ purpose, service }: Finding): string => (purpose === 'unknown' ? 'key with unclear purpose' : purpose.replace('-', ' ')) + (service ? ' in ' + service : '');

export function toText(report: Report, showAll: boolean): string {
  const main = report.findings.filter((finding) => !finding.inTests);
  const inTests = report.findings.length - main.length;
  const lines: string[] = [];
  const skipped = 'Skipped: ' + plural(report.skipped.length, 'path') + ' too large, too complex or unreadable. See the JSON report.';
  if (report.grade === null) return report.skipped.length > 0 ? 'Could not read any code.\n' + skipped + '\n' : 'No Java, Kotlin, C#, JavaScript, TypeScript or Go files found.\n';
  lines.push('Quantum readiness: ' + report.grade, '');
  // One line of code can have several findings.
  const codeLines = new Set(main.map((finding) => finding.file + ':' + finding.line)).size;
  lines.push(plural(main.length, 'quantum-vulnerable finding') + (main.length > 0 ? ' on ' + plural(codeLines, 'line') : '') + '. ' + plural(report.filesScanned, 'file') + ' scanned.');
  for (const severity of SEVERITIES) {
    const group = main.filter((finding) => finding.severity === severity);
    if (group.length === 0) continue;
    lines.push('', severity.toUpperCase() + ' (' + group.length + ')');
    for (const finding of showAll ? group : group.slice(0, SHOWN_PER_SEVERITY)) {
      lines.push('  ' + clean(finding.file) + ':' + finding.line + '  ' + clean(finding.algorithm) + ', ' + purposeText(finding) + '  [' + finding.ruleId + ']');
      if (finding.source) lines.push('    algorithm set at ' + clean(finding.source.file) + ':' + finding.source.line);
    }
    if (!showAll && group.length > SHOWN_PER_SEVERITY) lines.push('  ... ' + (group.length - SHOWN_PER_SEVERITY) + ' more. Use --all to see them.');
    for (const title of new Set(group.map(purposeText))) {
      const same = group.filter((finding) => purposeText(finding) === title);
      lines.push('  Fix for ' + title + ': ' + (same[0]?.fix ?? ''));
      const recipes = [...new Set(same.flatMap((finding) => finding.recipes))];
      if (recipes.length > 0) lines.push('  Code examples: ' + recipes.map((name) => 'ilves recipe ' + name).join(', '));
    }
  }
  if (report.otherCrypto) lines.push('', ...otherCryptoText(report.otherCrypto, showAll));
  lines.push('');
  if (inTests > 0) lines.push('Test code: ' + plural(inTests, 'more finding') + ', not counted.');
  if (report.unresolved.length > 0) lines.push('Not checked: ' + plural(report.unresolved.length, 'crypto call') + ' with an algorithm chosen at run time. See the JSON report.');
  if (report.filesWithSyntaxErrors.length > 0) lines.push('Partly read: ' + plural(report.filesWithSyntaxErrors.length, 'file') + ' with syntax errors.');
  if (report.skipped.length > 0) lines.push(skipped);
  if (report.grade === 'B' && notFullyRead(report) > 0) lines.push('Not all code was read, so the grade cannot be an A.');
  if (report.earlySupportFiles > 0) lines.push('Support for JavaScript, TypeScript and Go is early and misses many uses' + (report.grade === 'B' ? ', so the grade cannot be an A.' : '.'));
  lines.push(GRADE_NOTE);
  return lines.join('\n') + '\n';
}

function otherCryptoText({ uses, unresolved }: NonNullable<Report['otherCrypto']>, showAll: boolean): string[] {
  const main = uses.filter((use) => !use.inTests);
  const lines = ['OTHER CRYPTO (' + main.length + '), not broken by this quantum attack and not part of the grade'];
  for (const family of [...new Set(main.map((use) => use.family))].sort()) {
    const group = main.filter((use) => use.family === family);
    lines.push('  ' + family.padEnd(10) + ' ' + plural(group.length, 'use') + (group[0]?.weak ? '  weak today' : ''));
    if (showAll) lines.push(...group.map((use) => '    ' + clean(use.file) + ':' + use.line + '  ' + clean(use.algorithm)));
  }
  if (!showAll && main.length > 0) lines.push('  Use --all to see each use.');
  if (unresolved.length > 0) lines.push('  Not checked: ' + plural(unresolved.length, 'more call') + ' with an algorithm chosen at run time.');
  return lines;
}

export function toJson(report: Report): string {
  return JSON.stringify({ tool: 'ilves', ...report, note: GRADE_NOTE }, null, 2) + '\n';
}

const SARIF_LEVEL: Record<Severity, string> = { high: 'error', medium: 'warning', low: 'note' };

export function toSarif(report: Report): string {
  const reported = report.findings.filter((finding) => !finding.inTests);
  const rules = new Map(reported.map((finding) => [finding.ruleId, finding]));
  const location = (file: string, line: number): object => ({
    physicalLocation: { artifactLocation: { uri: file.split('/').map(encodeURIComponent).join('/'), uriBaseId: '%SRCROOT%' }, region: { startLine: line } },
  });
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Ilves',
            version: report.version,
            informationUri: 'https://github.com/AvidaTECH/ilves',
            rules: [...rules].sort(([a], [b]) => (a < b ? -1 : 1)).map(([id, sample]) => ({
              id,
              shortDescription: { text: sample.family + ', ' + purposeText(sample) },
              help: { text: sample.fix },
              // SonarQube takes its security severity from here.
              defaultConfiguration: { level: SARIF_LEVEL[usualSeverity(sample.purpose)] },
            })),
          },
        },
        results: reported.map((finding) => ({
          ruleId: finding.ruleId,
          level: SARIF_LEVEL[finding.severity],
          message: { text: finding.explanation + ' ' + finding.fix },
          locations: [location(finding.file, finding.line)],
          ...(finding.source ? { relatedLocations: [{ ...location(finding.source.file, finding.source.line), message: { text: 'Algorithm set here' } }] } : {}),
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2) + '\n';
}
