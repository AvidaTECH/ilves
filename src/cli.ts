#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { stat } from 'node:fs/promises';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { toCbom } from './cbom.ts';
import { clone, isRepositoryUrl } from './clone.ts';
import { SEVERITIES, toFinding, type Severity } from './findings.ts';
import { toCodeQuality } from './gitlab.ts';
import { gradeOf, notFullyRead } from './grade.ts';
import { toHtml } from './html.ts';
import { writeReport } from './output.ts';
import { projectName, toMetrics } from './metrics.ts';
import { readRecipe, recipeNames } from './recipes.ts';
import { clean, toJson, toSarif, toText, type Report } from './report.ts';
import { scan } from './scan.ts';

const HELP = `Usage: ilves scan <folder or https URL> [options]
       ilves recipe <name>

Finds quantum-vulnerable cryptography in Java, Kotlin, C#, JavaScript, TypeScript and Go code.

Options:
  --html <file>          Write one page to read in a browser or save as PDF
  --json <file>          Write a JSON report
  --sarif <file>         Write a SARIF report for code scanning tools
  --code-quality <file>  Write a Code Quality report for GitLab merge requests
  --cbom <file>          Write a CycloneDX 1.6 list of the algorithms found
  --metrics <file>       Write totals for Prometheus and Grafana
  --fail-on <severity>   Exit with code 1 at this severity or higher: high, medium, low
  --strict               Exit with code 2 when code was skipped or only partly read
  --all                  Show every finding in the terminal
  --all-crypto           Also list crypto that is not quantum-vulnerable, such as AES and MD5
  --version              Show the version
  --help                 Show this help

Recipes (code examples): ${recipeNames().join(', ')}

Exit codes: 0 finished, 1 findings at or above --fail-on, 2 could not scan, or not everything with --strict
`;

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      html: { type: 'string' },
      json: { type: 'string' },
      sarif: { type: 'string' },
      'code-quality': { type: 'string' },
      cbom: { type: 'string' },
      metrics: { type: 'string' },
      'fail-on': { type: 'string' },
      strict: { type: 'boolean', default: false },
      all: { type: 'boolean', default: false },
      'all-crypto': { type: 'boolean', default: false },
      version: { type: 'boolean', default: false },
      help: { type: 'boolean', default: false },
    },
  });
  if (values.version) {
    process.stdout.write(version + '\n');
    return 0;
  }
  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  const [command, target] = positionals;
  if (command === 'recipe' && positionals.length <= 2) {
    process.stdout.write(readRecipe(target ?? ''));
    return 0;
  }
  if (command !== 'scan' || !target || positionals.length > 2) throw new Error('Expected: ilves scan <folder or https URL>. Use --help for options.');
  const failOn = values['fail-on'];
  if (failOn !== undefined && !SEVERITIES.includes(failOn as Severity)) throw new Error('--fail-on must be high, medium or low.');

  const report = await scanTarget(target, values['all-crypto']);
  const project = projectName(isRepositoryUrl(target) ? target : resolve(target));
  if (values.html) await writeReport(values.html, toHtml(report, project, new Date(), readRecipe));
  if (values.json) await writeReport(values.json, toJson(report));
  if (values.sarif) await writeReport(values.sarif, toSarif(report));
  if (values['code-quality']) await writeReport(values['code-quality'], toCodeQuality(report));
  if (values.cbom) await writeReport(values.cbom, toCbom(report));
  if (values.metrics) await writeReport(values.metrics, toMetrics(report, project));
  process.stdout.write(toText(report, values.all));
  if (values.html) process.stdout.write('Report saved: ' + clean(values.html) + '\n');

  const limit = SEVERITIES.indexOf(failOn as Severity);
  if (report.findings.some((finding) => !finding.inTests && SEVERITIES.indexOf(finding.severity) <= limit)) return 1;
  const nothingRead = report.filesScanned === 0 && report.skipped.length > 0;
  return nothingRead || (values.strict && notFullyRead(report) > 0) ? 2 : 0;
}

async function scanTarget(target: string, allCrypto: boolean): Promise<Report> {
  if (isRepositoryUrl(target)) {
    const { folder, remove } = await clone(target);
    try {
      return await scanFolder(folder, allCrypto);
    } finally {
      await remove();
    }
  }
  if (!(await stat(target).catch(() => null))?.isDirectory()) throw new Error('Not a folder: ' + target);
  return scanFolder(target, allCrypto);
}

async function scanFolder(folder: string, allCrypto: boolean): Promise<Report> {
  const { detections, ...rest } = await scan(folder, allCrypto);
  const findings = detections.map(toFinding);
  return { version, grade: gradeOf(findings, rest.unresolved.length + notFullyRead(rest) + rest.earlySupportFiles, rest.filesScanned), ...rest, findings };
}

try {
  process.exitCode = await main();
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  // A URL can contain a password or token.
  process.stderr.write('ilves: ' + clean(message.replace(/\/\/[^\s'"]*@/g, '//***@')) + '\n');
  process.exitCode = 2;
}
