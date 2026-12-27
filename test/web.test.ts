import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { findFiles } from '../src/files.ts';
import { goModuleName } from '../src/paths.ts';
import { listOf, readFolder } from '../web/folder.ts';
import { download, parseLink, type TreeItem } from '../web/github.ts';
import { MAX_FILES, ScanProblem } from '../web/project.ts';

const fixtures = fileURLToPath(new URL('./fixtures', import.meta.url));
const repository = { owner: 'demo', name: 'project' };

/** The file list that GitHub would give for the test code. */
const tree: TreeItem[] = readdirSync(fixtures, { recursive: true, encoding: 'utf8' })
  .map((path) => ({ path: path.replaceAll('\\', '/'), info: statSync(fixtures + '/' + path) }))
  .filter(({ info }) => info.isFile())
  .map(({ path, info }) => ({ path, type: 'blob', mode: '100644', size: info.size }));

const respond = (items: TreeItem[], requested: string[] = []): typeof fetch => async (input) => {
  const url = String(input);
  requested.push(url);
  if (url.startsWith('https://api.github.com/')) return Response.json({ tree: items, truncated: false });
  const path = decodeURIComponent(url.replace('https://raw.githubusercontent.com/demo/project/HEAD/', ''));
  return new Response(readFileSync(fixtures + '/' + path));
};
const failsWith = (fetcher: typeof fetch, kind: string): Promise<void> => assert.rejects(download(repository, () => undefined, fetcher), (error) => error instanceof ScanProblem && error.problem.kind === kind);

test('the web page accepts only links to a GitHub repository', () => {
  for (const link of ['https://github.com/jwtk/jjwt', 'github.com/jwtk/jjwt', ' https://www.github.com/jwtk/jjwt.git ', 'https://github.com/jwtk/jjwt/', 'https://github.com/jwtk/jjwt?tab=readme#top', 'https://github.com/jwtk/jjwt/issues']) {
    assert.deepEqual(parseLink(link), { owner: 'jwtk', name: 'jjwt' }, link);
  }
  for (const link of ['', 'jjwt', 'https://github.com/jwtk', 'https://gitlab.com/jwtk/jjwt', 'https://github.com.evil.example/jwtk/jjwt', 'https://evil.example/github.com/jwtk/jjwt', 'https://user:secret@github.com/jwtk/jjwt', 'https://github.com/jwtk/..', 'https://github.com/jwtk/jj%2e', 'https://github.com/jwtk/jjwt/tree/old']) {
    assert.equal(parseLink(link), null, link);
  }
});

test('the web page reads the same files as the command line', async () => {
  const requested: string[] = [];
  const { files, skipped } = await download(repository, () => undefined, respond(tree, requested));
  const local = await findFiles(fixtures);
  assert.ok(files.length > 50);
  assert.deepEqual(files.map(({ text: _text, ...file }) => file), local.files);
  assert.deepEqual(skipped, local.skipped);
  assert.ok(files.every((file) => file.text === readFileSync(fixtures + '/' + file.path, 'utf8')));
  assert.ok(requested.every((url) => /^https:\/\/(api\.github|raw\.githubusercontent)\.com\//.test(url)));
});

test('the web page leaves out links, submodules and build output', async () => {
  const blob = { type: 'blob', mode: '100644', size: 10 };
  const items = [{ ...blob, path: 'src/A.java' }, { ...blob, path: 'link/B.java', mode: '120000' }, { path: 'module.java', type: 'commit', mode: '160000' }, { ...blob, path: 'node_modules/x/index.js' }, { ...blob, path: 'target/C.java' }, { ...blob, path: 'big.go', size: 3 * 1024 * 1024 }, { ...blob, path: '../../other/name/HEAD/D.java' }];
  const { files, skipped } = await download(repository, () => undefined, async (input) => (String(input).includes('/git/trees/') ? Response.json({ tree: items, truncated: false }) : new Response('class A {}')));
  assert.deepEqual(files, [{ path: 'src/A.java', language: 'java', text: 'class A {}' }]);
  assert.deepEqual(skipped, [{ path: 'big.go', reason: 'too large' }]);
});

test('the web page explains why it cannot scan', async () => {
  const many = Array.from({ length: MAX_FILES + 1 }, (_, index) => ({ path: 'A' + index + '.java', type: 'blob', mode: '100644', size: 1 }));
  await failsWith(respond(many), 'too-large');
  await failsWith(async () => Response.json({ tree: [], truncated: true }), 'too-large');
  await failsWith(async () => new Response('', { status: 404 }), 'not-found');
  await failsWith(async () => new Response('', { status: 403, headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1800000000' } }), 'limit');
  assert.deepEqual(await download(repository, () => undefined, async () => new Response('', { status: 409 })), { files: [], skipped: [] });
});

test('the web page tries again when the network breaks', async (context) => {
  context.mock.timers.enable({ apis: ['setTimeout'] });
  const run = async <T>(work: Promise<T>): Promise<T> => {
    let ended = false;
    const end = (): void => {
      ended = true;
    };
    work.then(end, end);
    while (!ended) {
      await new Promise((resolve) => setImmediate(resolve));
      context.mock.timers.tick(10_000);
    }
    return work;
  };
  const tried = new Set<string>();
  const answer = respond(tree.slice(0, 20));
  const { files } = await run(download(repository, () => undefined, async (input, init) => {
    if (tried.has(String(input))) return answer(input, init);
    tried.add(String(input));
    throw new TypeError('no network');
  }));
  assert.ok(files.length > 0 && files.every((file) => file.text !== null));
  await run(failsWith(async () => Promise.reject(new TypeError('no network')), 'offline'));
});

test('the web page reads a folder like the command line, in both ways that browsers have', async () => {
  const asFile = (path: string): File => Object.assign(new File([readFileSync(fixtures + '/' + path)], path.split('/').at(-1) ?? ''), { webkitRelativePath: 'fixtures/' + path });
  const asHandle = (path: string, name: string): unknown => ({
    kind: 'directory',
    name,
    async *values() {
      for (const entry of readdirSync(fixtures + '/' + path, { withFileTypes: true })) {
        const inside = path ? path + '/' + entry.name : entry.name;
        yield entry.isDirectory() ? asHandle(inside, entry.name) : { kind: 'file', name: entry.name, getFile: async () => asFile(inside) };
      }
    },
  });
  const local = await findFiles(fixtures);
  // Safari sends files to a worker without their path.
  const inWorker = listOf(tree.map(({ path }) => asFile(path))).map((item) => ({ ...item, file: new File([item.file], item.file.name) }));
  for (const folder of [inWorker, asHandle('', 'fixtures') as FileSystemDirectoryHandle]) {
    const { files, skipped } = await readFolder(folder, () => undefined);
    assert.deepEqual(files.map(({ text: _text, ...file }) => file), local.files);
    assert.deepEqual(skipped, local.skipped);
    assert.ok(files.every((file) => file.text === readFileSync(fixtures + '/' + file.path, 'utf8')));
  }
});

test('many or slow go.mod files do not hold up a scan', async () => {
  const started = Date.now();
  for (let count = 0; count < 100; count++) assert.equal(goModuleName('\n'.repeat(65_536)), undefined);
  assert.ok(Date.now() - started < 2000);
  assert.equal(goModuleName('// comment\r\n\r\nmodule "example.com/shop"\r\n'), 'example.com/shop');
  const blob = { type: 'blob', mode: '100644', size: 10 };
  await failsWith(respond([{ ...blob, path: 'main.go' }, ...Array.from({ length: MAX_FILES }, (_, index) => ({ ...blob, path: 'm' + index + '/go.mod' }))]), 'too-large');
});
