import { SEVERITIES, type Finding, type Severity } from './findings.ts';
import type { Purpose } from './algorithms.ts';
import { GRADE_NOTE, type Grade } from './grade.ts';
import { recipeTitle } from './recipes.ts';
import { plural, visible, type Report } from './report.ts';

/** How many files or calls that were not checked are named. The JSON report has them all. */
const NAMED = 20;

const GRADES: [Grade, string][] = [
  ['A', 'Nothing found, all code read'],
  ['B', 'Low findings, or not everything checked'],
  ['C', 'Signatures or unclear keys'],
  ['D', '1 to 5 uses of encryption or key exchange'],
  ['F', 'More than 5 such uses'],
];

const PURPOSES: Record<Purpose, { title: string; short: string; why: string }> = {
  encryption: { title: 'Encryption', short: 'encryption', why: 'Data recorded today could be decrypted later.' },
  'key-exchange': { title: 'Key exchange', short: 'key exchange', why: 'Traffic recorded today could be decrypted later.' },
  signature: { title: 'Signatures', short: 'signatures', why: 'They could be forged once a large quantum computer exists. Past signatures are only at risk if they must stay trusted until then.' },
  unknown: { title: 'Keys with an unclear purpose', short: 'unclear keys', why: 'The code here does not show if the key encrypts, exchanges keys or signs.' },
};
const HYBRID = 'These files also use a post-quantum key exchange, so this may be one half of a hybrid, which is fine. Please check.';

/** File names and code come from the scanned project. They must stay text and never become a part of the page. */
const ENTITIES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escape = (text: string): string => text.replace(/[&<>"']/g, (character) => ENTITIES[character] ?? '');
const safe = (text: string): string => escape(visible(text));
/** Long paths break after a slash. */
const breakable = (path: string): string => safe(path).replaceAll('/', '/<wbr>');
const list = (words: string[]): string => [...new Set(words)].join(' and ');

/** One page that works offline. It has no scripts, so it can be opened where scripts are blocked. 'example' returns the code of a recipe. */
export function toHtml(report: Report, project: string, date: Date, example: (name: string) => string): string {
  const main = report.findings.filter((finding) => !finding.inTests);
  const inTests = report.findings.length - main.length;
  const recipes = [...new Set(main.flatMap((finding) => finding.recipes))];
  const day = date.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
  const [headline, summary] = verdict(report, main);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="robots" content="noindex">
<title>Quantum readiness: ${safe(project)}</title>
<style>
${STYLE}
</style>
</head>
<body>
<main>
<header>${LOGO}<div><span>Quantum readiness report</span><strong>${safe(project)}</strong></div><span class="meta">Scanned on ${day}<br> ${plural(report.filesScanned, 'file')}, Ilves ${safe(report.version)}</span></header>
<div class="verdict"><div class="grade" role="img" aria-label="${report.grade ? 'Grade ' + report.grade : 'No grade'}"><span>Grade</span><b>${report.grade ?? '-'}</b></div><div><h1>${headline}</h1><p>${summary}</p></div></div>
<ol class="scale">${GRADES.map(([grade, meaning]) => (grade === report.grade ? '<li class="on" aria-current="true">' : '<li>') + '<b>' + grade + '</b>' + meaning + '</li>').join('')}</ol>
<p class="limits">${GRADE_NOTE} <a href="#not-checked">See what Ilves could not check</a></p>
${main.length > 0 ? '<h2>What to do</h2>\n<ol class="plan">' + plan(main) + '</ol>' : ''}
<div class="unchecked" id="not-checked"><h2>What Ilves could not check</h2>
<ul class="gaps">${gaps(report)}</ul></div>
${SEVERITIES.map((severity) => findingsOf(severity, main)).join('')}
${inTests > 0 ? '<p class="test">Test code has ' + plural(inTests, main.length > 0 ? 'more finding' : 'finding') + (inTests === 1 ? '. It does' : '. They do') + ' not count for the grade.</p>' : ''}
${report.otherCrypto ? otherCrypto(report.otherCrypto) : ''}
${recipes.length > 0 ? '<h2>Code examples</h2>\n<p class="paper">Printed pages show the code only for examples that were open in the browser.</p>\n' : ''}${recipes.map((name) => '<details><summary>' + recipeTitle(name) + '</summary><pre id="' + name + '" tabindex="0"><code>' + escape(example(name)) + '</code></pre></details>').join('\n')}
<footer><p>This report names files and algorithms in the project. Share it only with people who are allowed to see them.</p><p>Made with <a href="https://github.com/AvidaTECH/ilves">Ilves</a> by Avida TECH.</p></footer>
</main>
</body>
</html>
`;
}

/** The headline and one or two sentences below it, for a reader who does not read code. */
function verdict({ grade, skipped }: Report, main: Finding[]): [string, string] {
  if (grade === null) return skipped.length > 0 ? ['Ilves could not read any code', 'There is no grade, because every file was skipped.'] : ['Ilves found no code that it can read', 'It reads Java, Kotlin, C#, JavaScript, TypeScript and Go.'];
  if (main.length === 0) {
    const unknown = 'Ilves knows common libraries, not all of them, so this does not prove that there is none.';
    return grade === 'A' ? ['Ilves found no quantum-vulnerable cryptography in this code', unknown] : ['Ilves found nothing, but it could not check everything', 'Look at the list below by hand. ' + unknown];
  }
  const found = 'Ilves found ' + plural(main.length, 'use') + ' of cryptography that a large quantum computer could break.';
  const high = main.filter((finding) => finding.severity === 'high').length;
  if (high > 0) {
    const which = high < main.length ? high + (high === 1 ? ' of them protects' : ' of them protect') : high === 1 ? 'It protects' : 'All of them protect';
    return ['Some data in this project could be recorded today and decrypted later', found + ' ' + which + ' secret data and should be planned first.'];
  }
  if (grade === 'C') return ['This project needs a plan for its signatures and keys', found + (main.length === 1 ? ' It is not' : ' None of them is') + ' clearly encryption or key exchange.'];
  return ['This project may already be moving to post-quantum cryptography', found + ' Please check that each one is half of a hybrid.'];
}

const anchor = (severity: Severity, purpose: Purpose): string => severity + '-' + purpose;

function plan(main: Finding[]): string {
  const step = (findings: Finding[], title: string, text: string): string => {
    const [first] = findings;
    if (!first) return '';
    const count = findings.length;
    return `<li><span class="num ${first.severity}">${count}<small>${count === 1 ? 'finding' : 'findings'}</small></span><div><strong>${title}</strong><p>${text}</p><a href="#${anchor(first.severity, first.purpose)}">${count === 1 ? 'See it in the list' : 'See all ' + count + ' in the list'}</a></div></li>`;
  };
  // The link goes to the first group, and groups are in the order of PURPOSES.
  const high = inOrder(main.filter((finding) => finding.severity === 'high'));
  const medium = main.filter((finding) => finding.severity === 'medium');
  return [
    step(high, 'Plan these first: ' + list(high.map((finding) => PURPOSES[finding.purpose].short)), 'Someone can store the data now and read it when a large quantum computer exists. Start with data that must stay secret for many years.'),
    step(medium.filter((finding) => finding.purpose === 'signature'), high.length > 0 ? 'Plan these next: signatures' : 'Plan these: signatures', 'They cannot be forged today. Check which systems must accept the new signatures.'),
    step(medium.filter((finding) => finding.purpose === 'unknown'), 'Find out what these keys are for', 'If a key encrypts data, plan it first.'),
    step(main.filter((finding) => finding.severity === 'low'), 'Check these: key exchange next to a post-quantum one', HYBRID),
  ].join('\n');
}

const ORDER = Object.keys(PURPOSES);
const inOrder = (findings: Finding[]): Finding[] => [...findings].sort((a, b) => ORDER.indexOf(a.purpose) - ORDER.indexOf(b.purpose));

function gaps({ unresolved, filesWithSyntaxErrors, skipped, earlySupportFiles }: Report): string {
  const named = (text: string, places: string[]): string => {
    const more = places.length > NAMED ? '<li>and ' + (places.length - NAMED) + ' more, see the JSON report</li>' : '';
    return '<li>' + text + '<ul>' + places.slice(0, NAMED).map((place) => '<li><code>' + breakable(place) + '</code></li>').join('') + more + '</ul></li>';
  };
  const items: string[] = [];
  if (unresolved.length > 0) items.push(named(plural(unresolved.length, 'crypto call') + (unresolved.length === 1 ? ' chooses its' : ' choose their') + ' algorithm while the program runs, so Ilves cannot tell which one it is:', unresolved.map((call) => call.file + ':' + call.line)));
  if (filesWithSyntaxErrors.length > 0) items.push(named(plural(filesWithSyntaxErrors.length, 'file') + (filesWithSyntaxErrors.length === 1 ? ' was' : ' were') + ' only partly read:', filesWithSyntaxErrors));
  if (skipped.length > 0) items.push(named(plural(skipped.length, 'path') + (skipped.length === 1 ? ' was' : ' were') + ' skipped, because of the size, or because Ilves could not read or finish it:', skipped.map((file) => file.path)));
  if (earlySupportFiles > 0) items.push('<li>' + plural(earlySupportFiles, 'file') + (earlySupportFiles === 1 ? ' is' : ' are') + ' JavaScript, TypeScript or Go. Support for these languages is early and misses many uses.</li>');
  items.push('<li>Servers, certificates and bought software are not part of this scan.</li>');
  return items.join('');
}

const SEVERITY_NAMES: Record<Severity, string> = { high: 'High', medium: 'Medium', low: 'Low' };

/** A browser cannot show a table of any length. */
const ROWS = 1000;

function findingsOf(severity: Severity, main: Finding[]): string {
  const findings = inOrder(main.filter((finding) => finding.severity === severity));
  if (findings.length === 0) return '';
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const key = finding.purpose + ' ' + (finding.service ?? '');
    const group = groups.get(key);
    if (group) group.push(finding);
    else groups.set(key, [finding]);
  }
  const used = new Set<string>();
  const sections = [...groups.values()].map((group) => {
    const [first] = group;
    if (!first) return '';
    const id = anchor(severity, first.purpose);
    // A purpose has one group per cloud service. Only the first one can have the anchor.
    const attribute = used.has(id) ? '' : ' id="' + id + '"';
    used.add(id);
    const { title, why } = PURPOSES[first.purpose];
    const recipes = [...new Set(group.flatMap((finding) => finding.recipes))];
    return `<section class="group"${attribute}><h3>${title}${first.service ? ' in ' + first.service : ''} <span class="count">${plural(group.length, 'finding')}</span></h3><p>${severity === 'low' ? HYBRID : why}</p>
<div class="fix"><h4>How to fix it</h4><p>${escape(first.fix)}</p>${recipes.length > 0 ? '<ul class="links"><li>Code examples:</li>' + recipes.map((name) => '<li><a href="#' + name + '">' + recipeTitle(name) + '</a></li>').join('') + '</ul>' : ''}</div>
<table><thead><tr><th scope="col">File and line</th><th scope="col">Algorithm</th></tr></thead><tbody>
${group.slice(0, ROWS).map(row).join('\n')}
</tbody></table>${group.length > ROWS ? '<p>Not shown here: ' + (group.length - ROWS).toLocaleString('en') + ' more. The JSON report of the command line tool lists all.</p>' : ''}</section>`;
  });
  return `<h2><span class="${severity}">${SEVERITY_NAMES[severity]}:</span> ${list(findings.map((finding) => PURPOSES[finding.purpose].short))}</h2>${sections.join('\n')}\n`;
}

function row({ file, line, algorithm, source }: Finding): string {
  const name = file.lastIndexOf('/') + 1;
  const setIn = source ? '<span class="set">Algorithm set in <code>' + breakable(source.file) + ':' + source.line + '</code></span>' : '';
  return `<tr><td><code><span class="dir">${breakable(file.slice(0, name))}</span><b>${safe(file.slice(name))}:${line}</b></code></td><td><code>${safe(algorithm)}</code>${setIn}</td></tr>`;
}

function otherCrypto({ uses, unresolved }: NonNullable<Report['otherCrypto']>): string {
  const main = uses.filter((use) => !use.inTests);
  const rows = [...new Set(main.map((use) => use.family))].sort().map((family) => {
    const group = main.filter((use) => use.family === family);
    return '<tr><td>' + safe(family) + (group[0]?.weak ? ' <span class="set">Weak today</span>' : '') + '</td><td>' + plural(group.length, 'use') + '</td></tr>';
  });
  return `<h2>Other cryptography</h2>
<p class="limits">This quantum attack does not break these, and they are not part of the grade. The JSON report names each place.${unresolved.length > 0 ? ' Ilves could not tell the algorithm of ' + plural(unresolved.length, 'more call') + '.' : ''}</p>
${rows.length > 0 ? '<table><thead><tr><th scope="col">Algorithm</th><th scope="col">Found</th></tr></thead><tbody>' + rows.join('') + '</tbody></table>' : ''}`;
}

const LOGO = `<svg viewBox="0 0 512 512" aria-hidden="true"><rect width="512" height="512" fill="#000"/><path d="M98 44 L142 122 L206 164 H306 L370 122 L414 44 L404 236 L452 352 L388 350 L372 420 L306 398 L256 424 L206 398 L140 420 L124 350 L60 352 L108 236Z" fill="#fff"/><path d="M146 238 L226 270 L206 298 L164 286Z M366 238 L286 270 L306 298 L348 286Z M222 326 H290 L264 356 V378 H248 V356Z" fill="#000"/></svg>`;

/** Everything is in the page: no fonts, pictures or styles from elsewhere. */
export const STYLE = `:root{--bg:#fff;--soft:#f2f4f5;--ink:#111416;--dim:#566068;--line:#d5dade;--edge:#7b868d;--high:#b3202c;--med:#8a5a00;--link:#0b5c8a;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#121517;--soft:#1c2124;--ink:#eef1f2;--dim:#a0abb2;--line:#343c41;--edge:#7b868d;--high:#ff8086;--med:#e6b04a;--link:#7cc4ee}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;-webkit-text-size-adjust:100%}
main{max-width:960px;margin:0 auto;padding:28px 40px 56px}
h1,h2,h3,h4,p{margin:0}
h1,h2,h3{overflow-wrap:break-word}
a{color:var(--link);text-underline-offset:3px}
a:hover{text-decoration-thickness:2px}
a:focus-visible,summary:focus-visible,pre:focus-visible{outline:2px solid var(--link);outline-offset:3px;border-radius:3px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.845em;overflow-wrap:anywhere}
[id]{scroll-margin-top:20px}
header{display:flex;align-items:center;gap:14px;padding-bottom:20px;border-bottom:1px solid var(--line)}
header svg{border:1px solid var(--line);width:44px;height:44px;border-radius:10px;flex:none}
header div{flex:1;min-width:0;line-height:1.35}
header strong{display:block;font-size:19px;letter-spacing:-.01em;overflow-wrap:anywhere}
header span{color:var(--dim);font-size:14px}
header .meta{flex:none;text-align:right;line-height:1.5}
.verdict{display:grid;grid-template-columns:auto 1fr;gap:8px 40px;align-items:center;padding:36px 0 32px}
.grade{min-width:112px}
.grade span{display:block;font-size:14px;font-weight:600;color:var(--dim)}
.grade b{display:block;font-size:152px;line-height:.86;font-weight:800;letter-spacing:-.05em;margin-left:-.025em}
h1{font-size:34px;line-height:1.18;letter-spacing:-.02em;font-weight:700;text-wrap:balance}
.verdict p{margin-top:12px;font-size:18px;line-height:1.5;color:var(--dim);max-width:58ch}
.scale{display:grid;grid-template-columns:repeat(5,1fr);border:1px solid var(--line);border-radius:8px;overflow:hidden;list-style:none;margin:0;padding:0;font-size:14px;line-height:1.35}
.scale li{padding:10px 12px 12px;color:var(--dim)}.scale li+li{border-left:1px solid var(--line)}
.scale b{display:block;font-size:17px;color:var(--ink)}
.scale .on{background:var(--ink);color:var(--bg)}.scale .on b{color:var(--bg)}
.limits{margin-top:14px;font-size:15px}
h2{font-size:24px;letter-spacing:-.015em;margin:52px 0 14px;line-height:1.25}
.plan{list-style:none;margin:0;padding:0;border-top:1px solid var(--line)}
.plan li{display:grid;grid-template-columns:minmax(var(--num,64px),auto) 1fr;gap:0 20px;padding:18px 0;border-bottom:1px solid var(--line)}
@supports (grid-template-columns:subgrid){.plan{display:grid;column-gap:20px;grid-template-columns:minmax(var(--num,64px),auto) 1fr}.plan li{grid-column:1/-1;grid-template-columns:subgrid}}
.num{font-size:34px;line-height:1;font-weight:700;font-variant-numeric:tabular-nums}
.num small{display:block;margin-top:4px;font-size:13px;line-height:1.3;font-weight:400;color:var(--dim)}
.plan strong{display:block;font-size:17px}.plan p{color:var(--dim);max-width:72ch}.plan a{font-size:15px}
.high{color:var(--high)}.medium{color:var(--med)}
.unchecked{margin-top:44px;padding:22px 26px 24px;border:1px solid var(--edge);border-radius:10px}
.unchecked h2{margin:0 0 12px}
.gaps{margin:0;padding:0;list-style:none}.gaps>li+li{margin-top:12px;padding-top:12px;border-top:1px solid var(--line)}
.gaps ul{margin:4px 0 0;padding:0;list-style:none;color:var(--dim)}
.group{padding:24px 0 28px;border-top:1px solid var(--line)}
.group:last-of-type{padding-bottom:0}.group+h2{margin-top:32px}
.group h3{font-size:19px}.count{color:var(--dim);font-weight:400;font-size:16px;margin-left:6px}
.group>p{color:var(--dim);max-width:72ch}
table{width:100%;border-collapse:collapse;margin:20px 0 0}
th{text-align:left;font-size:13px;font-weight:600;color:var(--dim);padding:0 24px 6px 0}
td{vertical-align:top;padding:9px 24px 9px 0;border-top:1px solid var(--line)}
th:last-child,td:last-child{width:35%;padding-right:0}
.dir{color:var(--dim)}td b{font-weight:600}
.set{display:block;font-size:14px;color:var(--dim)}
.fix{background:var(--soft);border-radius:8px;padding:16px 20px;margin-top:14px}.fix h4{font-size:15px}.fix p{max-width:76ch}
.links{display:flex;flex-wrap:wrap;gap:4px 20px;list-style:none;margin:8px 0 0;padding:0;font-size:15px}
.test{margin-top:28px;font-size:15px;color:var(--dim)}
details{border-top:1px solid var(--line)}details:last-of-type{border-bottom:1px solid var(--line)}
summary{display:flex;align-items:center;gap:12px;cursor:pointer;padding:13px 0;font-weight:600;list-style:none}
summary::-webkit-details-marker{display:none}
summary::before{content:"";flex:none;width:8px;height:8px;margin:0 2px;border:solid var(--dim);border-width:0 2px 2px 0;transform:rotate(-45deg)}
details[open] summary::before{transform:rotate(45deg)}
summary:hover{text-decoration:underline;text-underline-offset:3px}
pre{margin:0 0 18px;padding:16px;background:var(--soft);border-radius:8px;overflow-x:auto;font-size:13px;line-height:1.5;scroll-margin-top:72px}pre code{font-size:inherit;overflow-wrap:normal}
.paper{display:none}
footer{margin-top:44px;padding-top:18px;border-top:1px solid var(--line);font-size:14px;color:var(--dim)}footer p+p{margin-top:6px}
@media screen and (max-width:700px){
main{padding:20px 18px 40px}
header{flex-wrap:wrap;gap:12px;padding-bottom:16px}header .meta{width:100%;text-align:left}
.verdict{grid-template-columns:1fr;gap:18px;padding:22px 0 24px}.grade b{font-size:112px}h1{font-size:27px}.verdict p{font-size:17px;margin-top:10px}
.scale{grid-template-columns:1fr}.scale li{display:grid;grid-template-columns:28px 1fr;align-items:baseline;padding:8px 12px}.scale li+li{border-left:0;border-top:1px solid var(--line)}
h2{margin-top:44px;font-size:23px}
.plan{--num:48px;column-gap:14px}.plan li{gap:0 14px}.num{font-size:28px}
.plan a{display:inline-block;padding:8px 0 2px}
.unchecked{margin-top:36px;padding:18px 18px 20px}
.fix{padding:14px 16px}.links{display:block}.links a{display:inline-block;padding:6px 0}
table,tbody{display:block}thead{display:none}tr{display:block;border-top:1px solid var(--line);padding:11px 0}td,td:last-child{display:block;width:auto;border:0;padding:0}}
@media (forced-colors:active){.scale .on{outline:3px solid;outline-offset:-3px}}
@page{size:auto;margin:14mm 15mm 16mm;@bottom-right{content:"Page " counter(page) " of " counter(pages);font:9pt system-ui,Arial,sans-serif;color:#4a5359}}
@media print{
:root{--bg:#fff;--soft:#f2f4f5;--ink:#111416;--dim:#4a5359;--line:#c8ced2;--edge:#7b868d;--high:#b3202c;--med:#8a5a00;--link:#0b5c8a;color-scheme:light}
body{font-size:10pt;line-height:1.45}main{max-width:none;padding:0}
.scale .on,.fix,pre,header svg{print-color-adjust:exact;-webkit-print-color-adjust:exact}
header{padding-bottom:12px}header svg{width:36px;height:36px}header span,.meta{font-size:9pt}
.verdict{padding:18px 0 16px;gap:0 28px}.grade b{font-size:96pt}h1{font-size:19pt}.verdict p{font-size:11pt;margin-top:8px}
.scale{font-size:8.5pt}.scale li{padding:7px 9px 8px}.limits,.test{font-size:9.5pt}
h2{font-size:15pt;margin:24px 0 8px}.group h3{font-size:12pt}.count{font-size:10pt}.fix h4{font-size:10.5pt}code,.set{font-size:8pt}.set code{font-size:inherit}
.plan li{padding:9px 0}.plan strong{font-size:10.5pt}.num{font-size:20pt}.num small{margin-top:1px;font-size:8.5pt}.plan a,.links,.limits a{display:none}
.unchecked{margin-top:22px;padding:14px 18px}.unchecked h2{margin-bottom:8px}.gaps>li+li{margin-top:7px;padding-top:7px}
.group{padding:14px 0 18px}.group+h2{margin-top:16px}.fix{padding:10px 14px;margin-top:10px}table{margin-top:12px}td{padding-top:5px;padding-bottom:5px}
h2,h3,h4,.group>p{break-after:avoid}tr,.fix,.plan li,.gaps li,.scale,.verdict,.group>p,footer{break-inside:avoid}thead{display:table-header-group}
p{orphans:3;widows:3}
summary{padding:4px 0;font-size:9.5pt}pre{white-space:pre-wrap;overflow:visible;font-size:8pt}pre code{overflow-wrap:anywhere}
.paper{display:block;margin-bottom:10px;color:var(--dim)}footer{margin-top:24px;font-size:9pt}}`;
