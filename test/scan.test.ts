import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { findFiles } from '../src/files.ts';
import { rewriteNewSyntax } from '../src/languages/java.ts';
import { rewriteKotlinSyntax } from '../src/languages/kotlin-syntax.ts';
import { toFinding } from '../src/findings.ts';
import { gradeOf } from '../src/grade.ts';
import { toHtml } from '../src/html.ts';
import { projectName, toMetrics } from '../src/metrics.ts';
import { MAX_FILE_BYTES } from '../src/paths.ts';
import { readFiles } from '../src/read.ts';
import { readRecipe } from '../src/read-recipe.ts';
import { recipeNames, recipesFor } from '../src/recipes.ts';
import { clean } from '../src/report.ts';
import { scan } from '../src/scan.ts';

const fixtures = fileURLToPath(new URL('./fixtures/', import.meta.url));
const cli = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const temporary: string[] = [];
after(() => {
  for (const folder of temporary) rmSync(folder, { recursive: true, force: true });
});

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'ilves-test-'));
  temporary.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const found = async (files: Record<string, string>): Promise<string[]> =>
  (await scan(project(files))).detections.map((d) => d.file + ':' + d.line + ' ' + d.family + ' ' + d.purpose);

// Every vulnerable fixture line carries an 'expect' comment. Any other finding is a false alarm.
for (const language of ['java', 'kotlin', 'csharp']) {
  for (const name of readdirSync(join(fixtures, language))) {
    test('fixture ' + name, async () => {
      const text = readFileSync(join(fixtures, language, name), 'utf8');
      const expected = text.split('\n').flatMap((line, i) => [...line.matchAll(/\/\/ expect: (\S+ \S+)/g)].map((m) => name + ':' + (i + 1) + ' ' + m[1]));
      assert.deepEqual((await found({ [name]: text })).sort(), expected.sort());
    });
  }
}

// With --all-crypto, 'lists' comments mark the other algorithms.
for (const name of readdirSync(join(fixtures, 'all-crypto'))) {
  test('all crypto: ' + name, async () => {
    const text = readFileSync(join(fixtures, 'all-crypto', name), 'utf8');
    const expected = text.split('\n').flatMap((line, i) => [...line.matchAll(/\/\/ lists: (\S+)/g)].map((m) => i + 1 + ' ' + m[1]));
    const { otherCrypto } = await scan(project({ [name]: text }), true);
    assert.deepEqual(otherCrypto?.uses.map((use) => use.line + ' ' + use.family).sort(), expected.sort());
  });
}

test('listing all crypto does not change the normal result', async () => {
  const { otherCrypto, ...rest } = await scan(fixtures, true);
  assert.ok(otherCrypto && otherCrypto.uses.length > 0);
  assert.deepEqual(rest, await scan(fixtures));
});

test('follows a constant and a helper method into other files', async () => {
  const result = await scan(
    project({
      'Names.java': 'package a; class Names { static final String SIG = "SHA256with" + "RSA"; }',
      'Helper.java': 'package a; import java.security.*; class Helper { static Signature open(String name) throws Exception { return Signature.getInstance(name); } }',
      'Use.java': 'package a;\nclass Use { void run() throws Exception { Helper.open(Names.SIG); } }',
    }),
  );
  assert.equal(result.detections.length, 1);
  assert.equal(result.detections[0]?.file, 'Use.java');
  assert.deepEqual(result.detections[0]?.source, { file: 'Names.java', line: 1 });
});

test('follows names and helpers between Kotlin and Java files', async () => {
  const files = {
    'a/names.kt': 'package a\nconst val SIG = "SHA256withRSA"\nobject Keys { const val EC = "EC" }',
    'a/Open.kt': 'package a\nimport java.security.*\nfun open(name: String) = Signature.getInstance(name)\nobject Tool { fun keys(name: String) = KeyFactory.getInstance(name) }',
    'b/Use.kt': 'package b\nimport a.SIG\nimport a.open as start\nfun use() {\n  start(SIG)\n  a.Tool.keys("DSA")\n}',
    'b/Use.java': 'package b;\nimport a.*;\nclass Use { void run() {\n  OpenKt.open(NamesKt.SIG);\n  Tool.INSTANCE.keys(Keys.EC);\n  Old.cipher("AES");\n} }',
    'b/Old.java': 'package b;\nimport javax.crypto.*;\nclass Old { static final String KEY = "RSA"; static Cipher cipher(String name) throws Exception { return Cipher.getInstance(name); } }',
    'c/Other.kt': 'package c\nimport b.Old\nfun other() {\n  Old.cipher(Old.KEY)\n  open("SHA256withRSA")\n}\nfun open(name: String) = name',
  };
  assert.deepEqual(await found(files), ['b/Use.java:4 RSA signature', 'b/Use.java:5 EC unknown', 'b/Use.kt:5 RSA signature', 'b/Use.kt:6 DSA signature', 'c/Other.kt:4 RSA encryption']);
});

test('follows a name passed through a constructor', async () => {
  const base = 'import java.security.*; class Base { private final String name; Base(String name) { this.name = name; } void go() throws Exception { Signature.getInstance(name); } }';
  assert.deepEqual(await found({ 'Base.java': base, 'Child.java': 'class Child extends Base {\n  Child() { super("SHA256withECDSA"); }\n}' }), ['Child.java:2 ECDSA signature']);
});

test('ignores classes that only share a name with a crypto class', async () => {
  assert.deepEqual(await found({ 'A.java': 'class A { void m() { new RSAEngine(); new RSASSASigner(null); new ECKeyGenerator(null); Signature.getInstance("SHA256withRSA"); } }', 'B.cs': 'class B { void M() { var r = RSA.Create(); } }' }), []);
});

test('lists calls with an unknown algorithm instead of guessing', async () => {
  const result = await scan(project({ 'A.java': 'import javax.crypto.*; class A { void m() throws Exception { Cipher.getInstance(System.getenv("ALG")); } }' }));
  assert.equal(result.detections.length, 0);
  assert.equal(result.unresolved.length, 1);
});

test('does not list calls to an unrelated type that is also called Cipher', async () => {
  const result = await scan(project({ 'Vault.kt': 'package a\nclass Cipher\ninterface Source { fun getCipher(id: String): Cipher }\nfun use(source: Source, id: Int) = source.getCipher(id.toString())' }));
  assert.deepEqual([result.detections, result.unresolved], [[], []]);
});

test('marks test code and leaves it out of the grade', async () => {
  const result = await scan(project({ 'src/test/java/ATest.java': 'import javax.crypto.*; class ATest { void m() throws Exception { Cipher.getInstance("RSA"); } }' }));
  const findings = result.detections.map(toFinding);
  assert.equal(findings[0]?.inTests, true);
  assert.equal(gradeOf(findings, 0, result.filesScanned), 'A');
  assert.equal(gradeOf([], 0, 0), null);
});

test('only dotted names in Java record patterns are shortened', () => {
  const same = ['case A.B -> c.d(e.f(1));', 'case A.B: return c.d(1);', 'if (x instanceof A.B b && c.d(e)) {}', 'if (x instanceof A.B) c.d(e);', 'case (A.B) -> c.d();', 'lowercase A.B(c.d());', 'case A(var x) when c.d(x) -> e.f(x);'];
  for (const code of same) assert.equal(rewriteNewSyntax(code), code);
  assert.equal(rewriteNewSyntax('case A.B(C.D(var x), E.F y) when g.h(x) -> i.j(x);'), 'case B(D(var x), E.F y) when g.h(x) -> i.j(x);');
  assert.equal(rewriteNewSyntax('x instanceof a.b.C<D.E>(var y)'), 'x instanceof C<D.E>(var y)');
  const start = Date.now();
  rewriteNewSyntax('case A('.repeat(100_000));
  rewriteNewSyntax('case ' + 'a.'.repeat(200_000));
  rewriteNewSyntax('case ' + ' '.repeat(200_000));
  assert.ok(Date.now() - start < 2000);
});

test('texts, comments and ordinary Kotlin code are not rewritten', () => {
  const same = [
    'internal class A { fun a() = 1\n}',
    'val a = "suspend { is A if b -> }"',
    'val a = """x { val b = 1 }\n suspend { """',
    '/* suspend { /* } */ suspend { */ val a = 1',
    '// suspend { fun a() = 1 }\nval b = 2',
    'val a = "$' + '{b("}")} suspend {"',
    "val a = '\"'; val b = \"suspend {\"",
    'open fun a() = 1\nprivate set\nset(value) { field = value }',
    'val a = b.map { it.c }',
    'when (a) {\n is B -> if (c) d else e\n}',
    'try { a() } catch (e: B) { c() } finally { d() }',
  ];
  for (const code of same) assert.equal(rewriteKotlinSyntax(code), code);
  const lines = 'try { a() }\r\ncatch (e: B) { c() }\n\nval d = [\n]\ncontext(e: F)\nfun g() {}';
  assert.equal(rewriteKotlinSyntax(lines).split('\n').length, lines.split('\n').length);
  const start = Date.now();
  for (const part of ['{', '}', '"', '"${', '/*', '$"', '`', "'", '{ val a = 1 }', 'A if ', 'is A if b ', '@a ', ': @a ', 'suspend ', ', ', ' ', '} ', 'set(a: ', '= [ ']) rewriteKotlinSyntax(part.repeat(100_000));
  assert.ok(Date.now() - start < 10_000);
});

test('a null character does not hide the code after it', async () => {
  const result = await scan(
    project({
      'A.java': '// \0\nimport java.security.*; class A { void m() throws Exception { KeyPairGenerator.getInstance("RSA"); } }',
      'B.kt': '// \0\nimport java.security.*\nfun b() { KeyPairGenerator.getInstance("RSA") }',
      'C.cs': '// \0\nusing System.Security.Cryptography; class C { void M() { RSA.Create(); } }',
    }),
  );
  assert.deepEqual(result.detections.map((found) => found.file + ':' + found.line), ['A.java:2', 'B.kt:3', 'C.cs:2']);
  assert.deepEqual(result.filesWithSyntaxErrors, []);
});

test('the grade is not better than what was checked', async () => {
  const ecdh = 'KeyAgreement.getInstance("ECDH");';
  const graded = async (body: string): Promise<string | null> => {
    const result = await scan(project({ 'A.java': 'import java.security.*; import javax.crypto.*; class A { void m(String chosen) throws Exception { ' + body + ' } }' }));
    return gradeOf(result.detections.map(toFinding), result.unresolved.length, result.filesScanned);
  };
  assert.equal(await graded(ecdh), 'D');
  assert.equal(await graded(ecdh + ' KEM.getInstance("ML-KEM");'), 'B');
  // ML-DSA only signs, so it is not the other half of a key exchange.
  assert.equal(await graded(ecdh + ' Signature.getInstance("ML-DSA");'), 'D');
  assert.equal(await graded('Signature.getInstance(System.getenv("ALG"));'), 'B');
  assert.equal(await graded('Signature.getInstance("ML-DSA");'), 'A');
  assert.equal(await graded('KEM.getInstance("DHKEM");'), 'D');
  assert.equal(await graded('KEM.getInstance("ML-KEM");'), 'A');
  assert.equal(await graded('KEM.getInstance(System.getenv("ALG"));'), 'B');
});

test('skips build output but not packages with the same name', async () => {
  const code = 'import javax.crypto.*; class A { void m() throws Exception { Cipher.getInstance("RSA"); } }';
  const paths = ['out/A.java', 'app/build/A.java', 'app/src/main/java/shop/adapter/out/A.java', 'app/src/shop/build/A.java', 'src/App/obj/A.java', 'app/src/main/java/shop/bin/A.java'];
  const result = await scan(project(Object.fromEntries(paths.map((path) => [path, code]))));
  assert.deepEqual(result.detections.map((d) => d.file).sort(), ['app/src/main/java/shop/adapter/out/A.java', 'app/src/main/java/shop/bin/A.java', 'app/src/shop/build/A.java']);
});

test('several threads give the same result as one', async () => {
  const { files } = await findFiles(fixtures);
  const copies = Array.from({ length: 6 }, () => files).flat();
  assert.deepEqual(await readFiles(fixtures, copies, 3), await readFiles(fixtures, copies, 1));
});

test('does not follow symbolic links or read huge files', async () => {
  const outside = project({ 'Secret.java': 'import javax.crypto.*; class Secret { void m() throws Exception { Cipher.getInstance("RSA"); } }' });
  const root = project({ 'Huge.java': ' '.repeat(MAX_FILE_BYTES + 1) });
  symlinkSync(outside, join(root, 'folder'));
  symlinkSync(join(outside, 'Secret.java'), join(root, 'Link.java'));
  const result = await scan(root);
  assert.equal(result.filesScanned, 0);
  assert.deepEqual(result.skipped, [{ path: 'Huge.java', reason: 'too large' }]);
});

test('code that was not read never gets an A or a silent pass', () => {
  const run = (files: Record<string, string>, ...args: string[]) => spawnSync(process.execPath, [cli, 'scan', project(files), ...args], { encoding: 'utf8' });
  const clean = 'class B {}';
  const huge = ' '.repeat(MAX_FILE_BYTES + 1);
  const broken = 'class A { void f( { %%% ]] ;;; ((( }';
  for (const files of [{ 'B.java': clean, 'A.java': huge }, { 'A.java': broken }, { 'A.kt': broken }, { 'A.cs': broken }] as Record<string, string>[]) {
    const { status, stdout } = run(files);
    assert.equal(status, 0);
    assert.match(stdout, /^Quantum readiness: B\n/);
    assert.match(stdout, /Not all code was read/);
    assert.equal(run(files, '--strict').status, 2);
  }
  const nothing = run({ 'A.java': huge });
  assert.equal(nothing.status, 2);
  assert.match(nothing.stdout, /^Could not read any code\.\nSkipped: 1 path/);
  assert.equal(run({ 'A.txt': clean }).status, 0);
  assert.equal(run({ 'B.java': clean }, '--strict').status, 0);
  const inTests = run({ 'B.java': clean, 'src/test/java/A.java': broken }, '--strict');
  assert.equal(inTests.status, 0);
  assert.match(inTests.stdout, /^Quantum readiness: A\n/);
  const rsa = 'import java.security.*; class C { void m() throws Exception { Signature.getInstance("SHA256withRSA"); } }';
  assert.equal(run({ 'C.java': rsa, 'A.java': broken }, '--strict', '--fail-on', 'medium').status, 1);
});

test('GitLab reports have the fields that GitLab documents', () => {
  const sign = 'Signature.getInstance("SHA256withRSA");';
  const source = (before: string) => before + 'import java.security.*; class A { void m() throws Exception {\n' + sign + '\n' + sign + '\nKeyAgreement.getInstance("ECDH"); } }';
  const reports = (files: Record<string, string>) => {
    const root = project(files);
    spawnSync(process.execPath, [cli, 'scan', '.', '--code-quality', 'quality.json', '--sarif', 'out.sarif'], { cwd: root });
    return { quality: readFileSync(join(root, 'quality.json'), 'utf8'), sarif: JSON.parse(readFileSync(join(root, 'out.sarif'), 'utf8')) };
  };
  const { quality, sarif } = reports({ 'src/my app/A.java': source(''), 'src/test/java/B.java': source('') });
  const issues = JSON.parse(quality) as { description: string; check_name: string; fingerprint: string; severity: string; location: { path: string; lines: { begin: number } } }[];
  // GitLab does not accept a byte order mark, and wants relative paths without './'.
  assert.equal(quality[0], '[');
  assert.deepEqual(issues.map((issue) => [issue.check_name, issue.severity, issue.location.path, issue.location.lines.begin]), [
    ['ILVES-RSA-SIGNATURE', 'major', 'src/my app/A.java', 2],
    ['ILVES-RSA-SIGNATURE', 'major', 'src/my app/A.java', 3],
    ['ILVES-ECDH-KEY-EXCHANGE', 'critical', 'src/my app/A.java', 4],
  ]);
  assert.ok(issues.every((issue) => issue.description.length > 0));
  // GitLab shows findings with the same fingerprint once. Moving code must not change it.
  const fingerprints = issues.map((issue) => issue.fingerprint);
  assert.equal(new Set(fingerprints).size, 3);
  const moved = JSON.parse(reports({ 'src/my app/A.java': source('// new line\n') }).quality) as typeof issues;
  assert.deepEqual(moved.map((issue) => issue.fingerprint), fingerprints);
  assert.equal(reports({ 'A.java': 'class A {}' }).quality, '[]\n');

  const [run] = sarif.runs;
  assert.deepEqual([sarif.version, run.tool.driver.name, typeof run.tool.driver.version, typeof run.tool.driver.informationUri], ['2.1.0', 'Ilves', 'string', 'string']);
  const rules = new Set(run.tool.driver.rules.map((rule: { id: string }) => rule.id));
  for (const result of run.results) {
    const { artifactLocation, region } = result.locations[0].physicalLocation;
    assert.ok(rules.has(result.ruleId) && region.startLine > 0 && result.message.text.length <= 2048);
    assert.equal(artifactLocation.uri, 'src/my%20app/A.java');
  }
});

test('command line: exit codes and reports', () => {
  const root = project({ 'A.java': 'import java.security.*; class A { void m() throws Exception { Signature.getInstance("SHA256withRSA"); } }' });
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const sarif = join(root, 'out.sarif');
  const json = join(root, 'out.json');
  assert.equal(run('scan', root, '--sarif', sarif, '--json', json).status, 0);
  assert.equal(run('scan', root, '--fail-on', 'high').status, 0);
  assert.equal(run('scan', root, '--fail-on', 'medium').status, 1);
  assert.equal(run('scan', root, '--fail-on', 'wrong').status, 2);
  assert.equal(run('scan', join(root, 'missing')).status, 2);
  assert.equal(run('scan', root, '--unknown').status, 2);
  assert.equal(JSON.parse(readFileSync(sarif, 'utf8')).runs[0].results[0].ruleId, 'ILVES-RSA-SIGNATURE');
  assert.equal(JSON.parse(readFileSync(sarif, 'utf8')).runs[0].tool.driver.rules[0].defaultConfiguration.level, 'warning');
  assert.equal(JSON.parse(readFileSync(json, 'utf8')).grade, 'C');
  const cbom = join(root, 'out.cbom.json');
  run('scan', root, '--cbom', cbom);
  const component = JSON.parse(readFileSync(cbom, 'utf8')).components[0];
  assert.equal(component.cryptoProperties.algorithmProperties.primitive, 'signature');
  assert.equal(component.evidence.occurrences[0].line, 1);
  run('scan', root, '--cbom', cbom, '--all-crypto');
  assert.deepEqual(JSON.parse(readFileSync(cbom, 'utf8')).components.map((c: { name: string }) => c.name), ['RSA', 'SHA-2']);
  assert.equal(run('scan', root, '--all-crypto', '--fail-on', 'high').status, 0);
  const text = run('scan', root, '--all-crypto').stdout;
  assert.match(text, /SHA-2 +1 use\n/);
  assert.match(text, /^\d+ quantum-vulnerable findings? on \d+ lines?\. \d+ files? scanned\.$/m);
});

test('a key in AWS KMS gets its own rule and advice', async () => {
  const result = await scan(project({ 'A.java': 'import software.amazon.awssdk.services.kms.model.*; class A { Object a = SigningAlgorithmSpec.ECDSA_SHA_256; }', 'B.java': 'class B { enum KeySpec { RSA_2048 } Object a = KeySpec.RSA_2048; }' }));
  const [finding, ...others] = result.detections.map(toFinding);
  assert.deepEqual(others, []);
  assert.equal(finding?.ruleId, 'ILVES-AWSKMS-ECDSA-SIGNATURE');
  assert.match(finding?.fix ?? '', /ML_DSA_65/);
  assert.deepEqual(finding?.recipes, []);
});

test('a key in Azure Key Vault gets its own rule and honest advice', async () => {
  const sources = {
    'A.java': 'import com.azure.security.keyvault.keys.cryptography.models.*; class A { Object a = SignatureAlgorithm.RS256; Object b = EncryptionAlgorithm.A256GCM; }',
    // The same short name from another library.
    'B.java': 'import com.azure.security.keyvault.keys.KeyClient; import io.jsonwebtoken.SignatureAlgorithm; class B { Object a = SignatureAlgorithm.ES256; }',
    'C.java': 'class C { enum KeyType { RSA } Object a = KeyType.RSA; }',
  };
  const result = await scan(project(sources), true);
  const [azure, jwt, ...others] = result.detections.map(toFinding);
  assert.deepEqual(others, []);
  assert.equal(azure?.ruleId, 'ILVES-AZUREKEYVAULT-RSA-SIGNATURE');
  assert.match(azure?.fix ?? '', /no ML-KEM or ML-DSA keys for Azure/);
  assert.deepEqual(azure?.recipes, []);
  assert.equal(jwt?.ruleId, 'ILVES-ECDSA-SIGNATURE');
  assert.deepEqual(result.otherCrypto?.uses.filter((use) => use.file === 'A.java').map((use) => use.family).sort(), ['AES', 'SHA-2']);
});

test('a key in Google Cloud KMS gets its own rule and advice', async () => {
  const sources = {
    'A.java': 'import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm; class A { Object a = CryptoKeyVersionAlgorithm.EC_SIGN_P384_SHA384; Object b = CryptoKeyVersionAlgorithm.GOOGLE_SYMMETRIC_ENCRYPTION; }',
    'B.java': 'class B { enum ImportMethod { RSA_OAEP_3072_SHA256 } Object a = ImportMethod.RSA_OAEP_3072_SHA256; void m(C c) { c.setAlgorithm("RSA_SIGN_PSS_2048_SHA256"); } }',
  };
  const result = await scan(project(sources), true);
  const [finding, ...others] = result.detections.map(toFinding);
  assert.deepEqual(others, []);
  assert.equal(finding?.ruleId, 'ILVES-GOOGLECLOUDKMS-ECDSA-SIGNATURE');
  assert.match(finding?.fix ?? '', /PQ_SIGN_ML_DSA_65/);
  assert.deepEqual(finding?.recipes, []);
  assert.deepEqual(result.otherCrypto?.uses.map((use) => use.family).sort(), ['AES', 'SHA-2']);
});

test('html: a page without scripts that shows text from the project only as text', async () => {
  const page = (files: Record<string, string>): string => {
    const root = project(files);
    const { stdout } = spawnSync(process.execPath, [cli, 'scan', '.', '--html', 'out.html', '--all-crypto'], { cwd: root, encoding: 'utf8' });
    assert.match(stdout, /Report saved: out\.html\n$/);
    return readFileSync(join(root, 'out.html'), 'utf8');
  };
  const rsa = 'import javax.crypto.*; class A { void m() throws Exception { Cipher.getInstance("RSA"); Cipher.getInstance(System.getenv("X")); Cipher.getInstance("AES"); } }';
  const signature = 'import java.security.*; class B { void m() throws Exception { Signature.getInstance("SHA256withRSA"); } }';
  const html = page({ 'src/A.java': rsa, 'src/B.java': signature, 'src/test/java/T.java': rsa });
  for (const text of ['aria-label="Grade D"', '1 of them protects secret data', '<b>A.java:1</b>', '<b>B.java:1</b>', '1 crypto call chooses its algorithm', 'Test code has 1 more finding. It does', 'It is not a security certification.', 'KeyPairGenerator.getInstance(&quot;ML-KEM-768&quot;)', 'Other cryptography']) assert.ok(html.includes(text), text);
  // Every link inside the page leads somewhere, and no two places have the same name.
  const ids = [...html.matchAll(/ id="([^"]+)"/g)].map((match) => match[1]);
  assert.equal(new Set(ids).size, ids.length);
  for (const [, target] of html.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(target), target);
  assert.match(page({ 'A.java': 'class A {}' }), /Grade A.*found no quantum-vulnerable/s);
  assert.match(page({ 'A.java': signature }), /Grade C.*needs a plan/s);
  assert.match(page({ 'a.txt': '' }), /No grade.*found no code/s);

  const many = page({ 'A.java': 'import javax.crypto.*; class A { void m() throws Exception {\n' + 'Cipher.getInstance("RSA");\n'.repeat(1200) + '} }' });
  assert.ok(many.includes('Not shown here: 200 more.') && many.includes('1200 findings'));

  const evil = '<script>alert(1)</script><img src=x onerror=alert(1)>"\'&' + String.fromCodePoint(0x202e);
  const { detections, ...rest } = await scan(project({ 'A.java': rsa }), true);
  const findings = detections.map(toFinding).map((finding) => ({ ...finding, file: evil + '/' + evil, algorithm: evil, source: { file: evil, line: 1 } }));
  const other = { file: evil, line: 1, api: evil };
  const hostile = toHtml({ version: '1', grade: 'D', ...rest, findings, unresolved: [other], filesWithSyntaxErrors: [evil], skipped: [{ path: evil, reason: 'unreadable' }] }, evil, new Date(), () => 'code');
  assert.doesNotMatch(hostile, /<script|<img|[\p{Cf}]/u);
  assert.ok(hostile.includes('&lt;script&gt;alert(1)&lt;/'));
  assert.deepEqual([...hostile.matchAll(/https?:[^"]+/g)].map((match) => match[0]), ['https://github.com/AvidaTECH/ilves']);
});

test('metrics: totals without file names', async () => {
  const { detections, ...rest } = await scan(project({ 'A.java': 'import java.security.*; class A { void m() throws Exception { Signature.getInstance("SHA256withRSA"); } }' }), true);
  const text = toMetrics({ version: '1', grade: 'C', ...rest, findings: detections.map(toFinding) }, 'a "b"\\c');
  const label = 'project="a \\"b\\"\\\\c"';
  for (const line of ['ilves_findings{' + label + ',severity="high"} 0', 'ilves_findings{' + label + ',severity="medium"} 1', 'ilves_other_crypto{' + label + ',algorithm="SHA-2",weak="false"} 1']) assert.ok(text.includes(line + '\n'), line);
  assert.ok(!text.includes('A.java'));
  assert.deepEqual(['https://user:secret@example.com/team/shop.git/', '/work/shop/', 'C:\\work\\shop'].map(projectName), ['shop', 'shop', 'shop']);
});

test('hostile code does not stop the scan or hide other files', async () => {
  const good = 'import javax.crypto.*; class Good { void m() throws Exception { Cipher.getInstance("RSA"); } }';
  const copies = Array.from({ length: 8 }, (_, i) => ('a' + i + ' = a' + ((i + 1) % 8) + '; ').repeat(20)).join('\n');
  const result = await scan(
    project({
      'Good.java': good,
      'Names.cs': 'class A { constructor F(string x) { G(constructor.x, toString.y); } }',
      'Long.java': 'class Long { String s = "a"' + '+"a"'.repeat(3000) + '; }',
      'Deep.java': 'class Deep { int x = ' + '('.repeat(5000) + '1' + ')'.repeat(5000) + '; }',
      'Copies.java': 'import javax.crypto.*; class Copies { String a0,a1,a2,a3,a4,a5,a6,a7; void m() throws Exception {\n' + copies + '\nCipher.getInstance(a0); } }',
      'Quotes.cs': 'class Q { string x = @"a' + '"'.repeat(200_000) + 'b"; }',
      'Ifs.cs': '#if A\n'.repeat(50_000) + '#else\n',
    }),
  );
  assert.deepEqual(result.detections.map((d) => d.file), ['Good.java']);
});

test('a file that takes too long is skipped, and the others are read', async () => {
  const root = project({ 'A.java': 'class A {}' });
  const files = [{ path: 'A.java', language: 'java' as const }];
  assert.deepEqual(await readFiles(root, files, 1, { batch: 1, file: 0 }), ['too complex']);
  assert.equal((await readFiles(root, [...files, ...files], 1, { batch: 0, file: 20_000 })).filter((parsed) => typeof parsed !== 'string').length, 2);
});

test('a report replaces a link instead of writing through it', { skip: process.platform === 'win32' }, () => {
  const outside = project({ 'keep.txt': 'keep' });
  const root = project({ 'A.java': 'class A {}' });
  symlinkSync(join(outside, 'keep.txt'), join(root, 'ilves.json'));
  assert.equal(spawnSync(process.execPath, [cli, 'scan', root, '--json', join(root, 'ilves.json')]).status, 0);
  assert.equal(readFileSync(join(outside, 'keep.txt'), 'utf8'), 'keep');
  assert.equal(JSON.parse(readFileSync(join(root, 'ilves.json'), 'utf8')).tool, 'ilves');
});

test('output has no passwords from URLs and no GitHub commands', () => {
  const run = (target: string) => spawnSync(process.execPath, [cli, 'scan', target], { encoding: 'utf8' });
  assert.ok(!run('http://user:secret@example.com/a.git').stderr.includes('secret'));
  assert.equal(clean('::error::x ##[group]' + String.fromCharCode(27)), ': :error: :x ## [group]?');
});

// These files import each other, so they are scanned together.
test('JavaScript and TypeScript', async () => {
  const folder = join(fixtures, 'javascript');
  const names = readdirSync(folder);
  const files = Object.fromEntries(names.map((name) => [name, readFileSync(join(folder, name), 'utf8')]));
  const expected = names.flatMap((name) => (files[name] ?? '').split('\n').flatMap((line, i) => [...line.matchAll(/\/\/ expect: (\S+ \S+)/g)].map((m) => name + ':' + (i + 1) + ' ' + m[1])));
  assert.ok(expected.length > 30);
  assert.deepEqual((await found(files)).sort(), expected.sort());
  const { unresolved, filesWithSyntaxErrors } = await scan(project(files));
  assert.deepEqual(unresolved.map((call) => call.file + ':' + call.line), ['jwt.ts:34', 'node-crypto.js:23', 'node-crypto.js:26', 'padding.cjs:6', 'saml.ts:11']);
  assert.deepEqual(filesWithSyntaxErrors, []);
});

test('JavaScript follows names through other files', async () => {
  const files = {
    'src/keys/index.js': "export * from './make.js';\n",
    'src/keys/make.js': "import crypto from 'node:crypto';\nexport const make = (type) => crypto.generateKeyPairSync(type);\nexport default function open(options) { return crypto.generateKeyPairSync(options.type); }\n",
    'src/app.ts': "import { make } from './keys';\nimport openKey from './keys/make';\nmake('rsa');\nopenKey({ type: 'x25519' });\nmake('ml-kem-768');\n",
    'src/other.js': "const make = (type) => type;\nmake('rsa');\n",
  };
  assert.deepEqual(await found(files), ['src/app.ts:3 RSA unknown', 'src/app.ts:4 XDH key-exchange']);
  // Packages of one repository import each other by package name.
  const packages = {
    'packages/core/src/names.ts': "export type * from './types';\nexport const SigningName = { ES384: 'ES384', RS256: 'RS256' } as const;\n",
    'packages/server/src/keys.ts': "import { SigningName } from '@company/core';\nimport { generateKeyPair } from 'jose';\ngenerateKeyPair(SigningName.ES384);\n",
  };
  assert.deepEqual(await found(packages), ['packages/server/src/keys.ts:3 ECDSA signature']);
  assert.deepEqual((await scan(project(packages))).filesWithSyntaxErrors, []);
});

test('a name that only a test gives does not explain the product code', async () => {
  const files = {
    'src/keys.ts': "import { importPKCS8 } from 'jose';\nexport const load = (key: string, alg: string) => importPKCS8(key, alg);\n",
    'src/keys.test.ts': "import { load } from './keys';\nload('key', 'RS256');\n",
  };
  const { unresolved } = await scan(project(files));
  assert.deepEqual(unresolved.map((call) => call.file + ':' + call.line), ['src/keys.ts:2']);
});

test('a property with the same name does not hide a package on a shared object', async () => {
  const files = {
    'server.js': "module.exports = (obj) => { obj.push = require('web-push'); };\n",
    'user.js': "module.exports = (parent, user) => {\n  user.push = user.push.length;\n  parent.push.sendNotification(user.target, 'x');\n};\n",
  };
  assert.deepEqual(await found(files), ['user.js:3 ECDSA signature', 'user.js:3 ECDH encryption']);
});

test('a JavaScript algorithm that no caller names is listed as not checked', async () => {
  const helper = 'import { generateKeyPairSync } from "node:crypto";\nexport const make = (type) => generateKeyPairSync(type, {});\n';
  const alone = await scan(project({ 'src/a.mjs': helper }));
  assert.deepEqual([alone.detections.length, alone.unresolved.map((call) => call.line)], [0, [2]]);
  const called = await scan(project({ 'src/a.mjs': helper, 'src/b.mjs': 'import { make } from "./a.mjs";\nmake("rsa");\n' }));
  assert.deepEqual([called.detections.map((found) => found.file), called.unresolved.length], [['src/b.mjs'], 0]);
});

test('JavaScript calls with an unknown algorithm are listed once, where the crypto is', async () => {
  const helper = 'import * as jose from "jose";\nexport const token = (options, key) => new jose.SignJWT({}).setProtectedHeader({ alg: options.algorithm }).sign(key);\n';
  const callers = 'import { token } from "./token.mjs";\nexport const first = (request) => token({ algorithm: request.auth.algorithm }, 1);\nfirst(read());\nfirst(load());\ntoken({ algorithm: process.env.ALG }, 2);\n';
  const open = await scan(project({ 'src/token.mjs': helper, 'src/use.mjs': callers }));
  assert.deepEqual([open.detections.length, open.unresolved.map((call) => call.file + ':' + call.line)], [0, ['src/token.mjs:2']]);
  // One caller with a known name is a finding. The others still make the call unclear.
  const both = await scan(project({ 'src/token.mjs': helper, 'src/use.mjs': callers + 'token({ algorithm: "RS256" }, 3);\n' }));
  assert.deepEqual([both.detections.map((item) => item.file + ':' + item.line), both.unresolved.map((call) => call.file + ':' + call.line)], [['src/use.mjs:6'], ['src/token.mjs:2']]);
});

test('logins with openid-client and GitHub Apps', async () => {
  const login = 'import { Issuer } from "openid-client";\nexport async function login(url) {\n  const issuer = await Issuer.discover(url);\n  new issuer.Client({ client_id: "a" });\n  new issuer.Client({ client_id: "a", id_token_signed_response_alg: "ES256" });\n  const own = new Issuer({ issuer: url });\n  return new own.Client({ client_id: "b" });\n}\n';
  const app = 'import { createAppAuth } from "@octokit/auth-app";\nimport { Octokit } from "octokit";\nexport const app = (auth) => new Octokit({ authStrategy: createAppAuth, auth });\n';
  const { detections, unresolved } = await scan(project({ 'login.mjs': login, 'app.mjs': app }));
  assert.deepEqual(detections.map((item) => item.file + ':' + item.line + ' ' + item.family), ['app.mjs:3 RSA', 'login.mjs:5 ECDSA']);
  assert.deepEqual(unresolved.map((call) => call.line), [4, 7]);
});

test('a project with JavaScript gets no A yet', () => {
  const run = (files: Record<string, string>): string => spawnSync(process.execPath, [cli, 'scan', project(files), '--strict'], { encoding: 'utf8' }).stdout;
  const java = { 'src/A.java': 'class A {}' };
  assert.match(run(java), /readiness: A/);
  assert.match(run({ ...java, 'src/a.ts': 'export const a = 1;' }), /readiness: B.*early.*cannot be an A/s);
  assert.match(run({ ...java, 'a.go': 'package a\n' }), /readiness: B.*early.*cannot be an A/s);
  assert.match(run({ ...java, 'a_test.go': 'package a\n' }), /readiness: A/);
  assert.match(run({ ...java, 'src/a.test.ts': 'export const a = 1;' }), /readiness: A/);
});

test('JavaScript bundles, type files and packages are not scanned', async () => {
  const code = "require('crypto').publicEncrypt(key, data);\n";
  assert.deepEqual(await found({ 'app.min.js': code, 'types.d.ts': code, 'node_modules/x/index.js': code, 'dist/app.js': code, 'app.js': code }), ['app.js:1 RSA encryption']);
  // A packed library without '.min' in its name, and a long file that people wrote.
  const files = { 'packed.js': code.trim() + 'a();'.repeat(5000), 'long.js': code + 'a();\n'.repeat(5000), 'generated.ts': code + 'a();'.repeat(6000) };
  assert.deepEqual(await found(files), ['generated.ts:1 RSA encryption', 'long.js:1 RSA encryption']);
  const { skipped, filesScanned } = await scan(project(files));
  assert.deepEqual([skipped, filesScanned], [[], 2]);
  const typed = await scan(project({ 'a.ts': "const keys = await load<typeof import('./keys')>();\n" + code }));
  assert.deepEqual([typed.filesWithSyntaxErrors, typed.detections.map((item) => item.line)], [[], [2]]);
  const { detections } = await scan(project({ 'src/app.spec.ts': code, '__tests__/a.js': code, 'src/inspect.js': code }));
  assert.deepEqual(detections.map((d) => d.inTests), [true, true, false]);
});

// The fixtures are one Go module, so they are scanned together.
test('Go', async () => {
  const folder = join(fixtures, 'go');
  const names = readdirSync(folder, { recursive: true, encoding: 'utf8' }).map((name) => name.replaceAll('\\', '/')).filter((name) => /\.(go|mod)$/.test(name)).sort();
  const files = Object.fromEntries(names.map((name) => [name, readFileSync(join(folder, name), 'utf8')]));
  const expected = names.flatMap((name) => (files[name] ?? '').split('\n').flatMap((line, i) => [...line.matchAll(/\/\/ expect: (\S+ \S+)/g)].map((m) => name + ':' + (i + 1) + ' ' + m[1])));
  assert.ok(expected.length > 50);
  assert.deepEqual((await found(files)).sort(), expected.sort());
  const { unresolved, filesWithSyntaxErrors } = await scan(project(files));
  assert.deepEqual(unresolved.map((call) => call.api), ['github.com/go-jose/go-jose.NewSigner', 'golang.org/x/crypto/ocsp.ParseResponse', 'crypto/x509.Certificate.Verify', 'crypto/hpke.NewKEM', 'golang.org/x/crypto/ssh.ParsePrivateKey', 'crypto/x509.ParsePKCS8PrivateKey', 'crypto.Signer.Sign', 'crypto/x509.CreateCertificate']);
  assert.deepEqual(filesWithSyntaxErrors, []);
});

test('Go follows import names, constants and helpers through other files', async () => {
  const jwt = 'import tokens "github.com/golang-jwt/jwt/v5"\n';
  const files = {
    'go.mod': '// The shop.\nmodule example.com/shop // main\n\ngo 1.27\n',
    'names/names.go': 'package names\nconst Signing = "RS" + "256"\n',
    'open/open.go': 'package open\n' + jwt + 'func Method(name string) tokens.SigningMethod { return tokens.GetSigningMethod(name) }\n',
    'main.go': 'package main\nimport (\n"example.com/shop/names"\ntool "example.com/shop/open"\n)\nfunc main() {\n  tool.Method(names.Signing)\n  tool := other{}\n  tool.Method("ES256")\n}\n',
    'other.go': 'package main\ntype other struct{}\nfunc (other) Method(name string) string { return name }\nfunc local() { Method("ES256") }\nfunc Method(name string) {}\n',
  };
  const result = await scan(project(files));
  assert.deepEqual(result.detections.map((d) => [d.file, d.line, d.family, d.source]), [['main.go', 7, 'RSA', { file: 'names/names.go', line: 2 }]]);
  assert.deepEqual(result.unresolved, []);
  // Without a caller, the algorithm is not known.
  assert.equal((await scan(project({ 'open/open.go': files['open/open.go'] }))).unresolved.length, 1);
});

test('Go values from tests, vendor folders and generated files are left out', async () => {
  const code = 'package a\nimport "crypto/rsa"\nfunc a() { rsa.EncryptPKCS1v15(nil, nil, nil) }\n';
  const files = { 'a.go': code, 'a_test.go': code, 'b/testdata/a.go': code, 'vendor/x/a.go': code, 'b/vendor/x/a.go': code, 'made.go': '// Code generated by a tool. DO NOT EDIT.\n\n' + code };
  const result = await scan(project(files));
  assert.deepEqual(result.detections.map((d) => [d.file, d.inTests]), [['a.go', false], ['a_test.go', true], ['b/testdata/a.go', true]]);
  assert.deepEqual(result.skipped, []);
  const jwt = 'package a\nimport "github.com/golang-jwt/jwt/v5"\n';
  const config = { 'c.go': jwt + 'type config struct { Name string }\nfunc use(c config) { jwt.GetSigningMethod(c.Name) }\n', 'c_test.go': jwt + 'var c = config{Name: "RS256"}\n' };
  assert.deepEqual(await found(config), []);
});

test('Go code with a value in new() is read', async () => {
  const result = await scan(project({ 'a.go': 'package a\nimport "github.com/aws/aws-sdk-go/service/kms"\nvar a = kms.CreateKeyInput{\n  KeySpec: new("RSA_2048"),\n}\nvar b, c = new(-1), new(config)\n' }));
  assert.deepEqual(result.filesWithSyntaxErrors, []);
  assert.deepEqual(result.detections.map((d) => [d.line, d.service]), [[4, 'AWS KMS']]);
});

test('Go code made to be slow does not stop the scan', async () => {
  const slow = 'package a\nimport "crypto/rsa"\nfunc f() { a := 1; ' + 'a.b().c().d(a.x(a)); a = a.b(a);'.repeat(4000) + '\n rsa.GenerateKey(nil, 1) }\n';
  const start = Date.now();
  assert.deepEqual(await found({ 'a.go': slow }), ['a.go:4 RSA unknown']);
  assert.ok(Date.now() - start < 10_000);
});

test('every recipe can be shown, and every finding has one', async () => {
  for (const name of recipeNames()) assert.ok(readRecipe(name).length > 0);
  assert.throws(() => readRecipe('constructor'));
  for (const purpose of ['encryption', 'key-exchange', 'signature', 'unknown'] as const) {
    for (const file of ['A.java', 'A.kt', 'A.cs', 'a.go']) assert.ok(recipesFor(file, purpose).length > 0);
  }
});
