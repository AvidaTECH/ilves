<p align="center"><img src="assets/ilves-icon-black.svg" alt="Ilves icon" width="120"></p>

# Ilves

Find quantum-vulnerable cryptography in Java and C# code, and see how to replace it.

> **Early development.** Not published yet. Expect missing findings and changes.

## Try it

You need Node.js 22.18 or newer.

```sh
git clone https://github.com/AvidaTECH/ilves && cd ilves
npm ci --ignore-scripts && npm run build
node dist/cli.js scan path/to/project
```

| Option | What it does |
|---|---|
| `--json <file>` | Write a JSON report |
| `--sarif <file>` | Write a SARIF report for code scanning tools |
| `--fail-on <severity>` | Exit with code 1 at `high`, `medium` or `low` and above |
| `--all` | Show every finding |

Exit codes: 0 finished, 1 findings at or above `--fail-on`, 2 could not scan.

Your code stays on your machine. There is no telemetry. The network is used only when you pass a repository URL to clone. Scanned code is never built or run.

## What it finds

RSA, DSA, Diffie-Hellman, ECDH, ECDSA, EdDSA, X25519/X448 and ElGamal in:

- **Java:** JCA/JCE, Bouncy Castle, and JWT libraries (jjwt, Auth0, Nimbus, jose4j, Spring Security)
- **C#:** System.Security.Cryptography, Bouncy Castle, Microsoft.IdentityModel and jose-jwt

It follows constants, helper methods and constructors across files. The [grade](docs/grading.md) is a summary, not a security certification.

## Limits

- Source code only: no dependencies, configuration, certificates or TLS settings.
- Algorithms chosen at run time are listed as not checked.
- Fix advice is text for now. Tested code examples are planned.

## Planned

Tested before/after code, a GitHub Action, a CycloneDX CBOM and Kotlin support.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
