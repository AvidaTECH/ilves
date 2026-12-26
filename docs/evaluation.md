# Phase 0: evaluation of existing scanners

Tests run on 26 December 2026 on an Apple silicon Mac with 24 GB RAM. This page was written before Ilves was built and is not updated. For results of Ilves, see the [benchmark](benchmark.md).

## Short answer

1. **No tested tool does all of this well**, but most of the original idea already exists somewhere. A grade, a README badge, SARIF, a CBOM and easy setup are not new.
2. **Recommendation: write our own detection on tree-sitter.** Do not build on CBOMkit. Its findings were accurate, but it is heavy, slow on one repo, and missed JWT code and C# Bouncy Castle.
3. **The clearest gap is fix guidance.** No tested tool showed Java or C# replacement code. All gave one generic line or nothing.
4. **Tracing crypto through a project's own wrapper methods is the main detection gap.** It caused most of the misses in the Java repos.
5. **1,000 stars is a stretch for a scanner alone.** The closest active rival, qScan, had 24 stars when checked.

## What was tested

| Tool | Version | Licence | Activity when checked |
|---|---|---|---|
| CBOMkit CLI | 3.0.0-beta.3 | Apache-2.0, with LGPL-3.0 and EPL-2.0 parts | 90 commits in 3 months, 209 stars |
| PQSwitch | 1.0.10 | MIT | Last commit August 2025, 2 stars |
| Quantum Scan (Hard Keel) | 0.7.0 | Apache-2.0 | GitHub repo gone, npm package deprecated |
| qScan (quantakrypto) | 0.12.0 | Apache-2.0 | 1 commit in 3 months, 24 stars |
| Shorline (Java only) | 0.2.0 | Apache-2.0 | 52 commits in 3 months, 1 contributor, 1 star |

Notes:

- `cbomkit-lib` is archived, so the new CBOMkit CLI was tested instead.
- Quantum Scan 0.8.0 moved to the PolyForm Shield licence, which restricts competing products. Only 0.7.0 was used. Do not copy code from later versions.
- **pqcheck was not run.** Several projects share the name. The closest source scanner (Rafael-Ryu/pqcheck) covers Python and Go, not Java or C#.
- qScan and Shorline were added because they are closer rivals than some tools on the original list.

| Repo | Version | Commit | Code files |
|---|---|---|---|
| apache/mina-sshd (Java) | sshd-2.21.0 | `b8de1e4` | 1,431 |
| jwtk/jjwt (Java) | 0.13.0 | `a757add` | 408 |
| sshnet/SSH.NET (C#) | 2026.0.1 | `eaa52db` | 836 |
| openiddict/openiddict-core (C#) | 7.10.1 | `101aeb4` | 545 |

## Method

- The answer key was written and hashed before any scanner ran. It has 304 entries outside test code:
  - **Calls (137):** code that creates or uses a Shor-vulnerable key, signature, cipher or key exchange.
  - **Definitions (159):** constants and enums that select such an algorithm.
  - **Hybrids (8):** post-quantum hybrids, which should not be called plainly vulnerable.
- A finding matches if it is within 3 lines of an entry and the algorithm fits. This is generous to the tools.
- Default settings, 3 runs each, network blocked, scanned code never built or run.
- MD5, SHA-1, AES and similar findings were left out of the scores.
- A small control project, written for this test, covers plain application-style code: 20 vulnerable Java lines, 22 vulnerable C# lines and 14 lines that must not be flagged.

## Results on the real repos

Calls found, out of the answer key:

| Tool | mina-sshd | jjwt | SSH.NET | openiddict | Total |
|---|---|---|---|---|---|
| CBOMkit | 0/54 | 0/15 | 9/25 | 12/43 | 21/137 |
| PQSwitch (with rules added) | 0/54 | 0/15 | 3/25 | 3/43 | 6/137 |
| Quantum Scan | 0/54 | 0/15 | 9/25 | 8/43 | 17/137 |
| qScan | 0/54 | 0/15 | 15/25 | 37/43 | 52/137 |
| Shorline | 0/54 | 0/15 | n/a | n/a | 0/69 |

Definitions found: CBOMkit 0/159, PQSwitch 0/159, Quantum Scan 28/159, qScan 16/159, Shorline 13/117. No tool reported a hybrid entry as plainly vulnerable.

**Why the Java call scores are zero:** both Java projects call JCA through their own helper classes, for example `SecurityUtils.getKeyFactory(KeyUtils.RSA_ALGORITHM)`. These are hard cases and not typical of business apps. The control project below is fairer for ordinary code.

### Noise

Findings about public-key crypto, or not clearly excluded, outside test code:

| Tool | Findings | Matched the key | Not matched |
|---|---|---|---|
| CBOMkit | 22 | 22 | 0 |
| PQSwitch | 7 | 6 | 1 |
| Quantum Scan | 72 | 46 | 26 |
| qScan | 233 | 101 | 132 |
| Shorline | 62 | 13 | 49 |

"Not matched" does **not** mean wrong. All of these were read by hand:

- **PQSwitch:** its one unmatched finding is a real false positive, a match inside a comment.
- **Quantum Scan:** mostly other categories (secrets, ECB mode) and embedded test certificates. Four constants such as `BackchannelAccessTokenPrincipal` were wrongly called hardcoded secrets.
- **qScan:** mostly real but repeated mentions, such as every comparison with an algorithm name. In openiddict, 149 of 170 findings had the algorithm "unknown". It also reported 463 findings in non-source files such as test keys and build files.
- **Shorline:** mostly honest "unknown" results where the algorithm is a parameter.

## Results on the control project

| Tool | Java found | C# found | Wrongly flagged |
|---|---|---|---|
| CBOMkit | 13/20, or 17/20 with the Bouncy Castle jar present | 16/22 | 0/14 |
| PQSwitch (with rules added) | 0/20 | 2/22 | 1/14 (a comment) |
| Quantum Scan | 15/20 | 13/22 | 0/14 |
| qScan | 15/20 | 18/22 | 1/14 (ML-DSA reported as DSA) |
| Shorline | 16/20 | n/a | 0/14 |

- All tools except PQSwitch found 10/10 direct JCA calls.
- CBOMkit and Quantum Scan followed a simple wrapper within one class. qScan and Shorline did not.
- CBOMkit found no JWT algorithms and no C# Bouncy Castle code. It needs jars to resolve Java Bouncy Castle types, and a fresh clone usually has none.
- CBOMkit handled the modern C# samples well. The worry about its older C# grammar was mostly wrong. It logged parse errors in 12 SSH.NET files and 3 openiddict files.

## Speed and setup

Median of 3 runs:

| Tool | mina-sshd | jjwt | SSH.NET | openiddict | Peak memory |
|---|---|---|---|---|---|
| CBOMkit | 22.4 s | 3.6 s | 13.5 s | **69.0 s** (58 to 77) | 1.2 to 2.3 GB |
| PQSwitch | 7.2 s | 1.7 s | 3.7 s | 8.0 s | under 50 MB |
| Quantum Scan | 1.6 s | 0.4 s | 0.5 s | 3.2 s | 120 to 277 MB |
| qScan | 0.7 s | 0.3 s | 0.7 s | 0.9 s | 92 to 192 MB |
| Shorline | 0.1 s | 0.02 s | n/a | n/a | 20 MB |

- **CBOMkit:** 125 MB download, includes Java. The installer needs `jq`.
- **PQSwitch:** the release binary failed on every repo with `failed to load default rules`. It ran only from inside its source folder, which has the rules. The scores above use that workaround.
- **Quantum Scan and qScan:** one `npx` command. Quantum Scan 0.7.0 sends an anonymised summary by default. `--offline` turns it off and was used here.
- **Shorline:** one 3 MB binary.

## Fix advice

| Tool | Advice | Java or C# code |
|---|---|---|
| CBOMkit | None, it writes an inventory | No |
| PQSwitch | None in the findings checked | No |
| Quantum Scan | One generic line per finding | No |
| qScan | One generic line per finding | No |
| Shorline | None | No |

For `RSA.Create()`, qScan suggests "ML-KEM-768 for encryption/KEM; ML-DSA-65 for signatures". It does not say that ML-KEM cannot directly replace an RSA encryption call.

Grades exist but disagree: Quantum Scan gave jjwt a B (76/100), qScan gave it 28/100.

## Recommendation

### Engine: our own, on tree-sitter

The default was to build on CBOMkit if its results were good. The accuracy is good, but the fit is not:

- 69 s on a 545-file C# repo breaks the one-minute goal, and it used up to 2.3 GB of memory.
- It missed JWT code and C# Bouncy Castle, both required for the MVP.
- Its library is not on Maven Central (all likely coordinates returned 404). Its docs point to GitHub Packages, which needs a login.
- It would add a Java runtime and LGPL/EPL notices to every release.

The trade-off: we must write and test every rule, and we lose CBOMkit's type resolution. CBOMkit stays useful as a cross-check during development.

### C#: tree-sitter

| Parser | SSH.NET files with errors | openiddict files with errors | Time |
|---|---|---|---|
| tree-sitter-c-sharp 0.25.1 | 0 of 836 | 0 of 545 | 0.6 s, 0.9 s |
| Roslyn (SDK 9.0.311), default syntax | 8 | 1 | 0.3 s, 0.4 s |
| Roslyn, preview syntax | 0 | 0 | 0.3 s, 0.4 s |

Roslyn is also excellent, but it needs .NET. Both parsers miss some code behind `#if`: Roslyn skips inactive branches (69 and 83 files here had some), and this tree-sitter grammar silently drops `#else` branches without reporting an error. Ilves has to parse each branch separately. tree-sitter gives one engine for both languages: it also parsed all 1,839 Java files without errors, in under 0.7 s.

tree-sitter gives syntax, not types. Ilves will have to resolve imports, constants and wrappers itself. **This is the main technical risk.**

### Language and packaging: TypeScript on Node

- `npx` gives one-command use, and the grammars ship as WebAssembly, so nothing is compiled on install. The parser test above ran this way.
- Downside: some Java and .NET developers do not have Node. A GitHub Action covers CI, and a standalone binary can come later.
- The npm name `ilves` was free on 26 December 2026.

### Angle

Lead with the fix, not the scan: **"Post-quantum migration for Java and .NET, with code that compiles."**

1. Tested before/after recipes for JDK, Bouncy Castle and .NET, useful even without the scanner.
2. Clear "no drop-in replacement" answers.
3. Wrapper tracing: show where the algorithm is chosen, not only where JCA is called.
4. Grade and badge as extras, not the headline.

The planned "How quantum-ready is open source?" post needs a narrower focus. Hard Keel published a [similar study of 100 projects](https://hardkeel.com/learn/open-source-encryption-study/) on 20 November 2026. A Java and .NET migration study would be more distinct.

## P-256: a Phase 1 decision

- [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) will stop trusting P-256 **CA keys** from 15 March 2027. It does not say P-256 is broken.
- A [joint US statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) of 2 December 2026 says new discoveries affect some cryptography in use, with no immediate and widespread threat. It names no algorithm.
- An NSA advisory reportedly prefers P-384 or P-521 as the classical fallback. The original returned an error (403), so this comes from [secondary reporting](https://www.bitsight.com/blog/is-nist-p-256-elliptic-curve-broken).

Suggestion: report the curve in every finding and add a separate note for P-256. Do not claim it is broken.

## Limits of this evaluation

- Four repos are a small sample. Three are security libraries, so results may differ for ordinary apps.
- The control project was written by the same person who scored it, after the real-repo results were seen.
- The answer key is not complete. A second look at a random 10% found no errors in 31 key entries and 3 debatable labels in 40 findings: one match that was too generous, and two constants missing from the key.
- The first scoring pass had a bug that dropped names like `SHA256withRSA`. It was fixed and all scores were recalculated.
- Findings in test code were not scored.
- Only Quantum Scan was confirmed to give identical output on every run. The other output files differ between runs, at least in timestamps or IDs, and were not compared further. Scores use the first run.

## How to repeat it

Clone the repos at the versions above, then run each tool with the network blocked:

```sh
cbomkit scan code REPO -o out.json
pqswitch scan REPO --offline --output json --output-file out.json   # from its source folder
quantum-scan REPO --offline --format json --output out.json
qscan REPO --format json -o out.json
shorline scan REPO --cbom out.json --sarif out.sarif
```

The answer key, control project and raw outputs are not in this repo.
