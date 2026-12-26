/** Rewrites Kotlin code that the grammar does not know. Line numbers stay the same. */

interface Change {
  at: number;
  length: number;
  text: string;
}

const CONTEXT_PARAMETERS =
  /^[ \t]*context[ \t]*\((?:[^()]|\([^()]*\))*\)(?=\s*(?:@|(?:fun|val|var|public|private|protected|internal|override|suspend|operator|infix|inline|abstract|open|final|tailrec|actual|expect)\b))/gm;

/** 'suspend { ... }' as a value, and 'suspend' or an annotation before a function type in brackets. */
const LAMBDA_MODIFIER = /\bsuspend(?=\s*\{)|(?<=[:(<,]\s{0,20})(?:suspend(?=\s*\()|@[\w.]+(?=\s+\())/g;
/** A name that is also a modifier, such as 'internal.sign(data)'. A modifier never stands before these signs. */
const MODIFIER_AS_NAME = /(?<![\w.@`])(?:public|private|protected|internal|override|external)(?=\s*(?:\?\.|\?:|\.|!!|\[|\)|,|->|\}))|(?<![\w.@`])(?:open(?=[(.])|suspend(?=\()|set(?=\((?!\s*\w+\s*(?::[^()]*)?,?\s*\))))/g;
/** A second 'catch' or a 'finally' on its own line. */
const NEXT_CATCH = /(?<=\})[ \t]*\r?\n[ \t]*(?=(?:catch\s*\(|finally\s*\{))/g;
/** A condition after a 'when' branch, as in 'is Rsa if size > 1024 ->'. */
const GUARD = /^[ \t]*(?:(?:!?(?:is|in)[ \t]|[A-Z]\w*|\w+\.)[^\n{}=]{0,200}?[ \t]|else[ \t]+)if\b(?=[^\n{}]{0,500}->)/gm;
const EMPTY_LIST = /(?<==\s{0,20})\[\s*\]/g;
const LAST_COMMA_IN_TYPES = /,(?=\s*>)/g;
const DECLARATION =
  /\s*(?:@[\w.:]+(?:\([^()]*\))?\s+)*(?:(?:public|private|protected|internal|override|open|final|abstract|const|lateinit|suspend|operator|inline|infix)\s+)*(?:val|var|fun|init)\b/y;

/** The code with text and comments covered, so that only real code is changed. Also finds texts such as $$"cost: $5". */
function coverText(text: string): { code: string; changes: Change[] } {
  const code = text.split('');
  const changes: Change[] = [];
  /** A number is the count of open braces in code. An object is an open text. */
  const open: (number | { end: string; dollars: number })[] = [0];
  const cover = (from: number, to: number, sign: string) => {
    for (let i = from; i < to && i < code.length; i++) if (code[i] !== '\n' && code[i] !== '\r') code[i] = sign;
  };
  let i = 0;
  while (i < text.length) {
    const top = open.at(-1) ?? 0;
    const char = text[i];
    if (typeof top === 'object') {
      if (text.startsWith(top.end, i)) {
        // A raw text may end with extra quotes, which belong to the text.
        let to = i + top.end.length;
        while (top.end.length === 3 && text[to] === '"') to++;
        cover(i, to, '"');
        i = to;
        open.pop();
      } else if (top.end === '"' && char === '\n') {
        open.pop();
      } else if (top.end === '"' && char === '\\') {
        cover(i, i + 2, '"');
        i += 2;
      } else if (char === '$') {
        let to = i;
        while (text[to] === '$') to++;
        const inserts = to - i >= top.dollars && /[\w{`]/.test(text[to] ?? '');
        if (top.dollars > 1) changes.push({ at: i, length: to - i, text: inserts ? '_'.repeat(to - i - top.dollars) + '$' : '_'.repeat(to - i) });
        cover(i, to, '"');
        i = to;
        if (inserts && text[i] === '{') {
          open.push(1);
          i++;
        }
      } else {
        cover(i, i + 1, '"');
        i++;
      }
      continue;
    }
    if (text.startsWith('//', i)) {
      const end = text.indexOf('\n', i);
      const to = end < 0 ? text.length : end;
      cover(i, to, ' ');
      i = to;
    } else if (text.startsWith('/*', i)) {
      // Kotlin comments can contain comments.
      let to = i + 2;
      for (let depth = 1; depth > 0 && to < text.length; ) {
        const pair = text.slice(to, to + 2);
        depth += pair === '/*' ? 1 : pair === '*/' ? -1 : 0;
        to += pair === '/*' || pair === '*/' ? 2 : 1;
      }
      cover(i, to, ' ');
      i = to;
    } else if (char === '"' || (char === '$' && /^\$+"/.test(text.slice(i, i + 10)))) {
      let quote = i;
      while (text[quote] === '$') quote++;
      if (quote > i) changes.push({ at: i, length: quote - i, text: '' });
      const end = text.startsWith('"""', quote) ? '"""' : '"';
      open.push({ end, dollars: Math.max(1, quote - i) });
      cover(i, quote + end.length, '"');
      i = quote + end.length;
    } else if (char === "'" || char === '`') {
      const length = (char === "'" ? /^'(?:\\.|[^\\'\n])[^'\n]{0,5}'/ : /^`[^`\n]+`/).exec(text.slice(i, i + 200))?.[0].length ?? 1;
      if (char === "'") cover(i, i + length, '"');
      else cover(i + 1, i + length - 1, '_');
      i += length;
    } else {
      if (char === '{') open[open.length - 1] = top + 1;
      if (char === '}') {
        // The brace that closes '${...}' leads back to the text.
        if (top === 1 && open.length > 1) open.pop();
        else open[open.length - 1] = Math.max(0, top - 1);
      }
      i++;
    }
  }
  return { code: code.join(''), changes };
}

/** The grammar needs a line break or ';' after the last member, as in 'object : Clock { override fun now() = time }'. */
function endMembers(code: string): Change[] {
  const changes: Change[] = [];
  const braces: number[] = [];
  for (let i = 0; i < code.length; i++) {
    if (code[i] === '{') braces.push(i);
    if (code[i] !== '}') continue;
    const start = braces.pop();
    if (start === undefined) continue;
    let last = i - 1;
    while (code[last] === ' ' || code[last] === '\t') last--;
    DECLARATION.lastIndex = start + 1;
    if (!/[\r\n{;]/.test(code[last] ?? '') && DECLARATION.test(code)) changes.push({ at: i, length: 0, text: ';' });
  }
  return changes;
}

export function rewriteKotlinSyntax(source: string): string {
  const text = source.replace(CONTEXT_PARAMETERS, (match) => match.replace(/[^\r\n]/g, ' '));
  const { code, changes } = coverText(text);
  const replace = (pattern: RegExp, next: (match: string) => string) => {
    for (const match of code.matchAll(pattern)) changes.push({ at: match.index, length: match[0].length, text: next(text.slice(match.index, match.index + match[0].length)) });
  };
  const blank = (match: string) => match.replace(/[^\r\n]/g, ' ');
  replace(LAMBDA_MODIFIER, blank);
  replace(MODIFIER_AS_NAME, (match) => '`' + match + '`');
  // 'is Rsa, size > 1024 ->' keeps the calls in the condition.
  replace(GUARD, (match) => (/^\s*else\s/.test(match) ? blank(match) : match.replace(/[ \t]+if$/, ', ')));
  // The line break moves into a comment, because the grammar would end the 'try' there.
  replace(NEXT_CATCH, (match) => '/*' + match + '*/');
  replace(EMPTY_LIST, (match) => '0' + blank(match.slice(1)));
  replace(LAST_COMMA_IN_TYPES, blank);
  changes.push(...endMembers(code));
  let result = '';
  let done = 0;
  for (const change of changes.sort((a, b) => a.at - b.at || a.length - b.length)) {
    if (change.at < done) continue;
    result += text.slice(done, change.at) + change.text;
    done = change.at + change.length;
  }
  return result + text.slice(done);
}
