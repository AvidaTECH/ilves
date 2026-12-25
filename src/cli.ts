#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { stat, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { clone, isRepositoryUrl } from './clone.ts';
import { SEVERITIES, toFinding, type Severity } from './findings.ts';
import { gradeOf } from './grade.ts';
import { toJson, toSarif, toText, type Report } from './report.ts';
import { scan } from './scan.ts';

const HELP = `Usage: ilves scan <folder or https URL> [options]

Finds quantum-vulnerable cryptography in Java and C# code.

Options:
  --json <file>          Write a JSON report
  --sarif <file>         Write a SARIF report for code scanning tools
  --fail-on <severity>   Exit with code 1 at this severity or higher: high, medium, low
  --all                  Show every finding in the terminal
  --version              Show the version
  --help                 Show this help

Exit codes: 0 finished, 1 findings at or above --fail-on, 2 could not scan
`;

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      json: { type: 'string' },
      sarif: { type: 'string' },
      'fail-on': { type: 'string' },
      all: { type: 'boolean', default: false },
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
  if (command !== 'scan' || !target || positionals.length > 2) throw new Error('Expected: ilves scan <folder or https URL>. Use --help for options.');
  const failOn = values['fail-on'];
  if (failOn !== undefined && !SEVERITIES.includes(failOn as Severity)) throw new Error('--fail-on must be high, medium or low.');

  const report = await scanTarget(target);
  if (values.json) await writeFile(values.json, toJson(report));
  if (values.sarif) await writeFile(values.sarif, toSarif(report));
  process.stdout.write(toText(report, values.all));

  if (failOn === undefined) return 0;
  const limit = SEVERITIES.indexOf(failOn as Severity);
  return report.findings.some((finding) => !finding.inTests && SEVERITIES.indexOf(finding.severity) <= limit) ? 1 : 0;
}

async function scanTarget(target: string): Promise<Report> {
  if (isRepositoryUrl(target)) {
    const { folder, remove } = await clone(target);
    try {
      return await scanFolder(folder);
    } finally {
      await remove();
    }
  }
  if (!(await stat(target).catch(() => null))?.isDirectory()) throw new Error('Not a folder: ' + target);
  return scanFolder(target);
}

async function scanFolder(folder: string): Promise<Report> {
  const { detections, ...rest } = await scan(folder);
  const findings = detections.map(toFinding);
  return { version, grade: gradeOf(findings, rest.filesScanned), ...rest, findings };
}

try {
  process.exitCode = await main();
} catch (error) {
  process.stderr.write('ilves: ' + (error instanceof Error ? error.message : String(error)) + '\n');
  process.exitCode = 2;
}
