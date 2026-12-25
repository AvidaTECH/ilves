import type { Purpose } from './algorithms.ts';
import type { Finding } from './findings.ts';
import type { Report } from './report.ts';

const PRIMITIVE: Record<Purpose, string> = { encryption: 'pke', 'key-exchange': 'key-agree', signature: 'signature', unknown: 'unknown' };

/** A CycloneDX 1.6 list of the algorithms found, outside test code: the quantum-vulnerable ones, and all others when the report has them. It has no timestamp, so equal scans give equal files. */
export function toCbom(report: Report): string {
  const groups = new Map<string, Finding[]>();
  for (const finding of report.findings) {
    if (finding.inTests) continue;
    const ref = 'crypto/' + finding.family + '/' + finding.purpose;
    groups.set(ref, [...(groups.get(ref) ?? []), finding]);
  }
  const components: object[] = [...groups].sort(([a], [b]) => (a < b ? -1 : 1)).flatMap(([ref, findings]) => {
    const [first] = findings;
    if (!first) return [];
    return [
      {
        type: 'cryptographic-asset',
        'bom-ref': ref,
        name: first.family,
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: PRIMITIVE[first.purpose], nistQuantumSecurityLevel: 0 } },
        evidence: { occurrences: findings.map((finding) => ({ location: finding.file, line: finding.line, additionalContext: finding.algorithm })) },
      },
    ];
  });
  const others = new Map<string, NonNullable<Report['otherCrypto']>['uses']>();
  for (const use of report.otherCrypto?.uses ?? []) {
    if (!use.inTests) others.set(use.family, [...(others.get(use.family) ?? []), use]);
  }
  for (const [family, uses] of [...others].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const primitive = uses[0]?.primitive ?? 'unknown';
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'crypto/' + family + '/' + primitive,
      name: family,
      cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive } },
      evidence: { occurrences: uses.map((use) => ({ location: use.file, line: use.line, additionalContext: use.algorithm })) },
    });
  }
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: { tools: { components: [{ type: 'application', name: 'ilves', version: report.version }] } },
    components,
  };
  return JSON.stringify(bom, null, 2) + '\n';
}
