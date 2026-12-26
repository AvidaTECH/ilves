# Contributing

## Build and test

You need Node.js 22.18 or newer.

```sh
npm ci --ignore-scripts
npm run lint
npm run typecheck
npm test
npm run build
node dist/cli.js scan test/fixtures
```

The linter only looks for mistakes. It does not format code, so keep the style of the file you change.

## Add a rule

1. Add the API to the right table in [`src/rules.ts`](src/rules.ts). Check the class and package names in the library's documentation. Rules for JavaScript and TypeScript are in [`src/script-rules.ts`](src/script-rules.ts) and match the full name of a call, such as `crypto.createSign`. Methods of objects, such as `cert.sign()`, are in `SCRIPT_METHODS`. Rules for Go are in [`src/go-rules.ts`](src/go-rules.ts), by import path. Methods are written with their type, such as `PrivateKey.Sign`, and `GO_TYPES` has the types that library functions return. New algorithm names go in [`src/algorithms.ts`](src/algorithms.ts).
2. Add code that uses it to a file in `test/fixtures/java`, `test/fixtures/kotlin`, `test/fixtures/csharp`, `test/fixtures/javascript` or `test/fixtures/go`. The tests pick up new files by themselves.
3. End every vulnerable line with a comment that names the family and the purpose:

   ```java
   Signature s = Signature.getInstance("SHA256withRSA"); // expect: RSA signature
   ```

   The purpose is `encryption`, `key-exchange`, `signature` or `unknown`.
4. Add similar code that must not match, without a comment. A finding on a line without `expect` fails the test.

Write fixtures yourself, or use code whose licence allows it and name the source and licence in the file.

## Fix examples

Every program in `recipes` must compile and run. `bash recipes/check-java.sh` checks the Java ones, `bash recipes/check-node.sh` the Node.js ones (24.7 or newer) and `bash recipes/check-go.sh` the Go ones (1.27 or newer). The .NET command is in [`recipes.yml`](.github/workflows/recipes.yml).

## Pull requests

- One issue, one pull request, one commit on `main`.
- Do not use code from an employer or client without their permission.
- Results in [`docs/benchmark.md`](docs/benchmark.md) must come from real runs. Include the versions, the commits and what was missed.
- Report security problems as described in [SECURITY.md](SECURITY.md).

Contributions are under the [Apache-2.0](LICENSE) licence.
