import type { Purpose } from './algorithms.ts';
import type { Finding } from './findings.ts';
import type { Report } from './report.ts';

const PRIMITIVE: Record<Purpose, string> = { encryption: 'pke', 'key-exchange': 'key-agree', signature: 'signature', unknown: 'unknown' };

/** A CycloneDX 1.6 list of the quantum-vulnerable algorithms found, outside test code. It has no timestamp, so equal scans give equal files. */
export function toCbom(report: Report): string {
  const groups = new Map<string, Finding[]>();
  for (const finding of report.findings) {
    if (finding.inTests) continue;
    const ref = 'crypto/' + finding.family + '/' + finding.purpose;
    groups.set(ref, [...(groups.get(ref) ?? []), finding]);
  }
  const components = [...groups].sort(([a], [b]) => (a < b ? -1 : 1)).flatMap(([ref, findings]) => {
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
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: { tools: { components: [{ type: 'application', name: 'ilves', version: report.version }] } },
    components,
  };
  return JSON.stringify(bom, null, 2) + '\n';
}
