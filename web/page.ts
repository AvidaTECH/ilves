import { listOf, type Folder } from './folder.ts';
import { parseLink } from './github.ts';
import { MAX_FILES, MAX_MEGABYTES, type Problem } from './project.ts';
import type { Message, Source } from './scan-thread.ts';

const VIEWS = ['start', 'scanning', 'result', 'problem'] as const;
const STEPS = ['step-list', 'step-load', 'step-read'];

function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error('Missing in the page: ' + id);
  return element as T;
}

let scanning: Worker | null = null;
let saved = { html: '', name: '' };

function show(view: (typeof VIEWS)[number]): void {
  for (const id of VIEWS) byId(id).hidden = id !== view;
  window.scrollTo(0, 0);
  // People who use a screen reader hear what changed.
  byId(view).querySelector('h1')?.focus({ preventScroll: true });
}

function setStep(current: number, note = ''): void {
  for (const [index, id] of STEPS.entries()) {
    byId(id).className = index < current ? 'done' : index === current ? 'now' : '';
    if (index >= current) byId(id).children[1]!.textContent = index === current ? note : '';
  }
}

/** 'html' comes from toHtml, which makes text of everything that a project contains. Scripts would not run here either. */
function showReport(html: string, name: string, note: string): void {
  const main = new DOMParser().parseFromString(html.replace(/<style>.*?<\/style>/s, ''), 'text/html').querySelector('main');
  if (!main) throw new Error('No report');
  saved = { html, name };
  const title = main.querySelector('h1');
  if (title) title.tabIndex = -1;
  byId('report').replaceChildren(document.adoptNode(main));
  byId('result-note').textContent = note;
  show('result');
}

function stop(): void {
  scanning?.terminate();
  scanning = null;
}

function start(source: Source): void {
  stop();
  const bar = byId<HTMLProgressElement>('bar');
  bar.removeAttribute('value');
  const name = source.name.split('/').at(-1) ?? '';
  byId('scan-name').textContent = name;
  byId('load-name').textContent = 'folder' in source ? 'Read the code' : 'Download the code';
  setStep(0);
  show('scanning');
  const worker = new Worker(new URL('./scan-thread.js', import.meta.url), { type: 'module' });
  scanning = worker;
  worker.onerror = () => showProblem(null, source);
  worker.onmessage = ({ data }: MessageEvent<Message>) => {
    if (data.kind === 'progress') {
      byId('step-list').children[1]!.textContent = count(data.total);
      setStep(1, data.done.toLocaleString('en') + ' of ' + data.total.toLocaleString('en'));
      bar.max = Math.max(1, data.total);
      bar.value = data.done;
    } else if (data.kind === 'reading') {
      setStep(2);
      bar.removeAttribute('value');
    } else if (data.kind === 'done') {
      stop();
      const incomplete = 'folder' in source && Array.isArray(source.folder);
      showReport(data.html, name, 'Scanned in your browser. The result is not saved anywhere.' + (incomplete ? ' Your browser may leave out files and folders that start with a dot, such as .github.' : ''));
    } else showProblem(data.kind === 'problem' ? data.problem : null, source);
  };
  worker.postMessage(source);
}

const count = (files: number): string => files.toLocaleString('en') + (files === 1 ? ' file' : ' files');

function showProblem(problem: Problem | null, source?: Source): void {
  stop();
  const own = 'Scan it on your own computer instead:';
  const name = source?.name.split('/').at(-1) ?? 'It';
  const link = 'npx ilves scan ' + (source && 'repository' in source ? 'https://github.com/' + source.name : 'my-project');
  const [title, why, help, command] = ((): [string, string, string, string] => {
    switch (problem?.kind) {
      case 'too-large':
        return [name + ' is too large for the browser', (problem.files !== null && problem.files > MAX_FILES ? 'It has ' + count(problem.files) + ' of code. ' : '') + 'This page can scan up to ' + count(MAX_FILES) + ' and ' + MAX_MEGABYTES + ' MB of code.', (source && 'folder' in source ? 'Scan it with the command line instead, from outside the folder.' : 'Scan it on your own computer instead.') + ' Version 0.3.2 of the command line tool reads Java, Kotlin and C#. The other languages come with 0.4.0:', link];
      case 'not-found':
        return ['Ilves cannot open this repository', 'The link may be wrong, or the repository is private.', 'This page never asks for a password or token. For private code, go back and choose the folder on your computer, or run this from outside the folder:', 'npx ilves scan my-project'];
      case 'limit': {
        const time = problem.until === null ? 'later' : 'after ' + new Date(problem.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        return ['GitHub asks you to wait', 'GitHub allows only a few requests an hour without login. People in the same office can share this limit.', 'Try again ' + time + ', or scan on your own computer now:', link];
      }
      case 'offline':
        return ['Ilves cannot reach GitHub', 'Check your internet connection. Some company networks block GitHub.', own, link];
      default:
        return ['The scan did not finish', 'Something went wrong in the browser. An old browser or too little memory can cause this.', own, link];
    }
  })();
  byId('problem-name').textContent = title;
  byId('problem-why').textContent = why;
  byId('problem-help').textContent = help;
  byId('problem-command').textContent = command;
  show('problem');
}

document.querySelector('form')?.addEventListener('submit', (event) => {
  event.preventDefault();
  const repository = parseLink(byId<HTMLInputElement>('repo').value);
  byId('bad-link').hidden = repository !== null;
  if (repository) start({ name: repository.owner + '/' + repository.name, repository });
  else byId('repo').focus();
});
for (const button of document.querySelectorAll('.again')) {
  button.addEventListener('click', () => {
    stop();
    byId('report').replaceChildren();
    show('start');
  });
}
/** Only some browsers can open a folder without calling it an upload. */
const picker = (window as { showDirectoryPicker?: () => Promise<FileSystemDirectoryHandle> }).showDirectoryPicker;
const scanFolder = (name: string, folder: Folder): void => start({ name, folder });
byId('upload-note').hidden = picker !== undefined;
byId('choose').addEventListener('click', () => {
  if (!picker) return byId('folder').click();
  // Closing the window without a choice is not a problem.
  picker.call(window).then((folder) => scanFolder(folder.name, folder), () => undefined);
});
byId<HTMLInputElement>('folder').addEventListener('change', ({ currentTarget }) => {
  const input = currentTarget as HTMLInputElement;
  const files = [...(input.files ?? [])];
  input.value = '';
  if (files.length > 0) scanFolder(files[0]?.webkitRelativePath.split('/')[0] ?? '', listOf(files));
});
byId('sample').addEventListener('click', () => {
  fetch('sample.html')
    .then((response) => (response.ok ? response.text() : Promise.reject(new Error('No sample'))))
    .then((html) => showReport(html, 'sample', 'A sample with invented code.'))
    .catch(() => showProblem(null));
});
byId('save').addEventListener('click', () => {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([saved.html], { type: 'text/html' }));
  link.download = 'ilves-' + saved.name + '.html';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
});
