<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ilves-icon-white.svg">
    <img src="assets/ilves-icon-black.svg" alt="Ilves lynx icon" width="128">
  </picture>
  <h1>Ilves</h1>
  <p><strong>Find quantum-vulnerable cryptography in Java, Kotlin, C#, JavaScript, TypeScript and Go code, and get tested code to replace it.</strong></p>
  <p>
    <a href="#quick-start">Quick start</a> ·
    <a href="#fix-examples">Fix examples</a> ·
    <a href="docs/ci.md">CI/CD</a> ·
    <a href="docs/benchmark.md">Benchmark</a> ·
    <a href="CONTRIBUTING.md">Contributing</a> · <a href="SECURITY.md">Security</a> ·
    <a href="#limits">Limits</a>
  </p>
</div>

<p align="center"><img src="assets/demo.gif" alt="Ilves scans a small Java shop, gives it grade D for two RSA findings, and prints tested ML-DSA code that replaces the RSA signature" width="800"></p>

> [!NOTE]
> **Early version.** Expect missing findings and changes. Your feedback is welcome: [open an issue](https://github.com/AvidaTECH/ilves/issues) and tell us what Ilves missed or got wrong.

Ilves is a post-quantum cryptography (PQC) scanner for source code. RSA, Diffie-Hellman and elliptic-curve crypto can be broken by a large enough quantum computer. Data recorded today could be decrypted later. Ilves shows where your code depends on these algorithms and what to use instead. The name is Estonian for lynx.

- **Gives you tested replacement code.** Complete Java, .NET, Node.js and Go programs for ML-KEM and ML-DSA. Each one is run on every pull request.
- **Follows your code.** Finds algorithms passed through constants, helper methods and constructors in other files.
- **Stays private.** No account and no telemetry. Your code stays on your machine and is never built or run.
- **Fits your pipeline.** One command, clear exit codes, and SARIF, CycloneDX and JSON reports.

> **Not in the npm version yet:** JavaScript, TypeScript, Go and Google Cloud KMS. They come with version 0.4.0. Version 0.3.2 reads Java, Kotlin and C#.

## Quick start

To try it without installing anything, open [ilves.avidatech.eu](https://ilves.avidatech.eu) and choose a folder on your computer or paste the link of a public GitHub repository. The scan runs in your browser, for up to 10,000 code files.

On your own computer, you need [Node.js](https://nodejs.org) 22.18 or newer.

```sh
npx ilves scan .
```

`npx` runs a copy of `ilves` from the project itself if there is one. To scan code you do not trust, install Ilves first with `npm install --global ilves` and run `ilves scan .`

Result for the small project in [`examples/shop`](examples/shop), with the long fix texts shortened:

```text
Quantum readiness: D

2 quantum-vulnerable findings on 2 lines. 2 files scanned.

HIGH (1)
  src/main/java/shop/Orders.java:12  RSA/ECB/OAEPWithSHA-256AndMGF1Padding, encryption  [ILVES-RSA-ENCRYPTION]
  Fix for encryption: No drop-in replacement. ML-KEM (FIPS 203) agrees on a shared secret and ...
  Code examples: ilves recipe java-encrypt, ilves recipe java-encrypt-bouncycastle

MEDIUM (1)
  src/main/java/shop/Orders.java:18  SHA256withRSA, signature  [ILVES-RSA-SIGNATURE]
    algorithm set at src/main/java/shop/Names.java:4
  Fix for signature: Move to ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) as a conservative choice. ...
  Code examples: ilves recipe java-sign, ilves recipe java-sign-bouncycastle
```

Instead of `.` you can use another folder or an `https` repository URL. The scan uses the network only to clone a URL you pass in.

## Options

| Option | What it does |
|---|---|
| `--fail-on <severity>` | Exit with code 1 at `high`, `medium` or `low` and above |
| `--html <file>` | One page for managers and auditors, to read in a browser or save as PDF, new in 0.4.0 |
| `--sarif <file>` | Report for code scanning tools |
| `--code-quality <file>` | Report for [GitLab merge requests](docs/ci.md#gitlab), new in 0.4.0 |
| `--cbom <file>` | CycloneDX 1.6 list of the algorithms found |
| `--json <file>` | Full report |
| `--metrics <file>` | Totals for [Prometheus and Grafana](docs/ci.md#prometheus-and-grafana) |
| `--strict` | Exit with code 2 when code was skipped or only partly read |
| `--all` | Show every finding in the terminal |
| `--all-crypto` | Also list crypto that is not quantum-vulnerable, in the terminal, JSON and CycloneDX reports |

Exit codes: 0 finished, 1 findings at or above `--fail-on`, 2 could not scan or could not read any code. See [Ilves in CI/CD](docs/ci.md).

## What it finds

RSA, DSA, Diffie-Hellman, ECDH (also as DHKEM), ECDSA, EdDSA, X25519/X448 and ElGamal.

| Language | Libraries |
|---|---|
| Java, Kotlin | JCA/JCE, Bouncy Castle, jjwt, Auth0 JWT, Nimbus JOSE, jose4j, Spring Security, AWS KMS, Azure Key Vault, Google Cloud KMS |
| C# | System.Security.Cryptography, Bouncy Castle, Microsoft.IdentityModel, jose-jwt, AWS KMS, Azure Key Vault, Google Cloud KMS |
| JavaScript, TypeScript | Node.js crypto, Web Crypto, jsonwebtoken, jose, jws, express-jwt, passport-jwt, openid-client, fast-jwt, @nestjs/jwt, node-forge, node-rsa, elliptic, noble, TweetNaCl, libsodium, OpenPGP.js, node-saml, samlify, jsrsasign, ssh2, sshpk, web-push, jwks-rsa, google-auth-library, Firebase Admin, GitHub App logins, SimpleWebAuthn, @peculiar/x509, PKI.js, nodemailer DKIM, http-signature, fido2-lib, PDF signing (signpdf, LibPDF), TLS cipher settings, acme-client, ethers, viem, AWS KMS, Azure Key Vault, Google Cloud KMS |
| Go | Standard library (`crypto/...`), golang.org/x/crypto, golang-jwt, go-jose, jwx, decred secp256k1, btcec, go-ethereum crypto, CIRCL (Ed25519, Ed448, X25519, X448, HPKE), Google Tink, AWS KMS, Azure Key Vault, Google Cloud KMS, go-webauthn, keys of Google service accounts |

For AWS KMS, Azure Key Vault and Google Cloud KMS, Ilves reads the key types and algorithms named in your code. It does not connect to your cloud account. For Azure it knows the current libraries (`com.azure` and `Azure.Security.KeyVault.Keys`), not the retired ones.

Test code is counted separately. AES, SHA-2, MD5 and others are not findings, because this kind of quantum attack does not break them. To list them too, for a full crypto inventory, use `--all-crypto`. It marks the ones that are weak today, such as MD5 and DES. It never changes the grade, `--fail-on` or the SARIF report.

## Fix examples

```sh
npx ilves recipe java-encrypt
```

| Replace | Java (JDK 24+) | Java with Bouncy Castle | .NET 10+ | .NET with Bouncy Castle | Node.js 24.7+ | Go 1.27+ |
|---|---|---|---|---|---|---|
| RSA encryption, with ML-KEM | `java-encrypt` | `java-encrypt-bouncycastle` | `dotnet-encrypt` | `dotnet-bouncycastle` | `node-encrypt` | `go-encrypt` |
| Signatures, with ML-DSA | `java-sign` | `java-sign-bouncycastle` | `dotnet-sign` | `dotnet-bouncycastle` | `node-sign` | `go-sign` |

Every example is run on each pull request. The built-in .NET algorithms need a supported system, such as Linux with OpenSSL 3.5 or newer. The Node.js examples are for servers, not browsers. The Go encryption example uses ML-KEM together with X25519 (HPKE with X-Wing, still a draft standard).

Kotlin code can use the Java examples. They show the new crypto. They do not migrate existing keys, stored data or protocols.

## Grade

| A | B | C | D | F |
|---|---|---|---|---|
| Nothing found, all checked | Possible hybrids, unchecked calls, unread files, or JavaScript or Go only | Signatures or unclear keys | 1 to 5 encryption or key exchange findings | More than 5 |

The grade is a summary of what Ilves found in code, not a security certification. See [how it works](docs/grading.md).

## Limits

- Reads source code only: no dependencies, configuration, certificates or TLS settings.
- Lists algorithms chosen at run time as not checked.
- Reports a syntax error for a few new Java forms, such as code before `super(...)`, and for some rare Kotlin forms. It still reads the rest of the file, but can miss findings near the error.
- Support for JavaScript and TypeScript is early. In our last two tests on unseen code, Ilves found 17 of 111 and 16 of 19 places in product code. A project with these languages gets a B at best for now.
- In JavaScript, the key often decides the algorithm, as in `createSign('sha256')`. Ilves then reports "RSA or elliptic-curve". It does not read code inside `.vue`, `.svelte` or HTML files, minified files, or import shortcuts such as `@/keys`.
- Support for Go is early. It found 14 of 20 places in the first run of an independent test, and 45 of 126 in two real projects that it had not seen. So a Go project also gets a B at best. When only the key decides the algorithm, as in `x509.ParsePKCS8PrivateKey` or `crypto.Signer`, and Ilves cannot see its type, the call is listed as not checked. Ilves needs the `go.mod` file to follow names into other packages of the project. It does not know which types implement an interface.
- Does not know when ML-DSA is combined with RSA or an elliptic curve in one signature. The older part can be reported as if it stood alone.
- Misses real uses. See the [benchmark](docs/benchmark.md) for results on unseen code.

## Licence

[Apache-2.0](LICENSE). Copyright 2026 Avida TECH OÜ. See [NOTICE](NOTICE) for third-party parsers.
