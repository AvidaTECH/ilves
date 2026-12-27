# Ilves

Command line scanner that finds quantum-vulnerable cryptography in Java, Kotlin, C#, JavaScript, TypeScript and Go source code. TypeScript, Node.js 22.18 or newer.

## Commands

- `npm ci --ignore-scripts`: install
- `npm run lint`, `npm run typecheck`, `npm test`, `npm run build`: run all four before you say the work is done
- `node src/cli.ts scan <folder>`: run from source
- `bash recipes/check-java.sh`: compile and run the Java fix examples. `bash recipes/check-node.sh` runs the Node.js ones and `bash recipes/check-go.sh` the Go ones. For .NET, see `.github/workflows/recipes.yml`

## Architecture

- `src/files.ts` lists the source files and `src/parser.ts` parses them with tree-sitter.
- `src/languages/` has one adapter per language. Each turns a syntax tree into the shared model in `src/model.ts`.
- `src/engine.ts` resolves names, constants and helper methods across files and finds the calls. It works on the shared model, not on syntax trees.
- `src/rules.ts` holds the crypto APIs as data. `src/algorithms.ts` reads algorithm names.
- `src/script-rules.ts` has the crypto APIs of JavaScript and TypeScript, which are matched by their full name. `src/go-rules.ts` has the ones of Go.
- `src/read.ts` reads files in threads (`src/worker.ts`) and survives files that crash or hang.
- `src/inventory.ts` holds the rules for `--all-crypto`. They must never change findings or the grade.
- `src/findings.ts`, `src/grade.ts`, `src/report.ts`, `src/html.ts`, `src/gitlab.ts` and `src/cbom.ts` make the results and reports.
- `web/` is the web page. It runs the same engine in the browser, so the files it imports from `src/` must not use Node.js. `src/paths.ts`, `src/batches.ts` and `src/result.ts` are shared with the command line. `npm run build && npm run build:web` writes it to `dist-web/`.
- `recipes/` has the fix examples. `test/fixtures/` has the test code. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule.

## Rules

- Never build or run scanned code. Keep the promises in [SECURITY.md](SECURITY.md) true.
- Never describe a feature that is not built as working.
- Never invent benchmark numbers.
- Never commit secrets, client information or commercial plans. This repository is public.
- Compile and run every fix example you add or change.
- Do not reformat code you are not changing.
- Write short, simple English. No emoji and no marketing words.
- No Claude attribution and no `Co-Authored-By` lines in commits.
- Commit and push only when the owner asks.
