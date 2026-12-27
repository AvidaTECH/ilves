# Benchmark on unseen code

| Test | First run, the fair result | Now |
|---|---|---|
| [Independent Java test](#independent-java-test), quantum-vulnerable crypto | **17/20** | 19/20 |
| [Independent Java test](#independent-java-test), all crypto | **17/79** | 69/79 |
| [Java and C#](#java-and-c) | **76/86** | 86/86 |
| [Kotlin](#kotlin), algorithm written in the code | **60/67** | 64/67 |
| [Nimbus JOSE classes](#nimbus-jose-classes), outside test code | **29/37** | 37/37 |
| [Independent Go test](#independent-go-test), quantum-vulnerable crypto | **14/20** | 16/20 |
| [Independent Go test](#independent-go-test), all crypto | **44/70** | 63/70 |
| [JavaScript and TypeScript](#javascript-and-typescript), third round | **17/111** | 61/111 |
| [Go on real projects](#go-javascript-and-typescript-on-real-projects) | **45/126** | 61/126 |
| [JavaScript and TypeScript on real projects](#go-javascript-and-typescript-on-real-projects) | **16/19** | 16/19 |

- **First run:** Ilves had never seen this code or its answers. Use these numbers to judge how it will do on your code.
- **Now:** a new run on 26 December 2026 with commit `918019c`, which is newer than version 0.3.2. We had seen the answers when we made the changes, so these numbers only show what was fixed.
- The JavaScript and Go numbers come from later runs on the same day, with the fixes described below.
- The last two rows are from 27 December 2026.
- The independent tests had no false alarms in any run.

Details of each test:

- [Independent Java test](#independent-java-test), written by someone else, with 13 other scanners
- [Independent Go test](#independent-go-test), from the same author, with 10 other scanners
- [Java and C#](#java-and-c), with five other tools
- [Kotlin](#kotlin), Ilves only
- [Nimbus JOSE classes](#nimbus-jose-classes), Ilves only
- [JavaScript and TypeScript](#javascript-and-typescript), with three other tools
- [Go, JavaScript and TypeScript on real projects](#go-javascript-and-typescript-on-real-projects), with the same three tools

## Independent Java test

[groundtruth-pqc](https://github.com/staraysiv/groundtruth-pqc) is a public benchmark with its own answer list and scoring code. We had no part in it. Run on 26 December 2026 with Ilves 0.1.0 from npm, on the 79 Java cases at commit `ad9c756`. The other scores are the results stored in that repo; we did not run those tools again. This is the first run, before any change to Ilves.

The benchmark counts all crypto. Ilves reports only what a quantum computer can break with Shor's algorithm, so the table shows both views:

| Scanner | Quantum-vulnerable crypto, found | False alarms | All crypto, found | F1 for all crypto |
|---|---|---|---|---|
| **Ilves 0.1.0** | **17/20** | 0 | 17/79 | 35% |
| Torvon | 12/20 | 0 | 37/79 | 64% |
| CBOMkit | 11/20 | 0 | 40/79 | 67% |
| Open Quantum Secure | 9/20 | 0 | 23/79 | 45% |
| cryptosweep | 7/20 | 0 | 10/79 | 22% |
| CodeQL | 5/20 | 0 | 26/79 | 49% |
| CryptoScan | 5/20 | 1 | 31/79 | 52% |
| pqc-cbom-scan | 5/20 | 1 | 19/79 | 36% |
| Regex baseline | 5/20 | 3 | 16/79 | 32% |
| cipherscope | 4/20 | 1 | 18/79 | 37% |
| PQBlocks | 4/20 | 1 | 27/79 | 46% |
| qcbom-scanner | 3/20 | 0 | 5/79 | 12% |
| PQSwitch | 1/20 | 0 | 2/79 | 5% |
| Semgrep | 1/20 | 0 | 5/79 | 12% |

- **Ilves is first for quantum-vulnerable crypto and ninth for all crypto.** If you need a list of every algorithm, including MD5, AES and password hashing, use a tool that covers those.
- **The first view is our own cut.** We kept the RSA, EC, DH, DSA, EdDSA and X25519 entries and used the benchmark's scoring code unchanged for every tool. It is not a ranking published by its author.
- **It is small.** 20 entries in short Java programs, not real projects. C# and Kotlin are not covered.

**After adding `--all-crypto`:** 62 of 79 for all crypto, with no false alarms, F1 88%. The quantum-vulnerable result is the same, 17 of 20. We had seen the test and its answers when we wrote these rules, so this shows coverage, not a result on unseen code. The other tools were not rerun. Still missed: Google Tink, names chosen through reflection, enums and builders, and settings files.

**After following Java records and default values:** 19 of 20 for quantum-vulnerable crypto and 67 of 79 for all crypto (now 69), still with no false alarms. This was also written after seeing the answers. On 16 real projects from the tests below, the change lost no finding and added none, so these patterns are rare there.

In the first run Ilves missed an algorithm name kept in a Java record, a default used when an environment variable is not set, and a JWT algorithm set in a `.properties` file.

## Independent Go test

The Go part of the same benchmark, [groundtruth-pqc](https://github.com/staraysiv/groundtruth-pqc) at commit `ad9c756`: 66 short Go programs. Run on 26 December 2026. The Go support of Ilves was written without looking at these programs, and this is its first run on them. The other scores are the results stored in that repo; we did not run those tools again.

| Scanner | Quantum-vulnerable crypto, found | False alarms | All crypto, found | F1 for all crypto |
|---|---|---|---|---|
| **Ilves, first run** | **14/20** | 0 | 44/70 | 77% |
| cryptosweep | 10/20 | 0 | 15/70 | 35% |
| Open Quantum Secure | 9/20 | 0 | 22/70 | 48% |
| PQBlocks | 9/20 | 1 | 34/70 | 60% |
| CryptoScan | 9/20 | 5 | 38/70 | 66% |
| cipherscope | 8/20 | 0 | 27/70 | 56% |
| Regex baseline | 6/20 | 4 | 19/70 | 39% |
| qcbom-scanner | 4/20 | 0 | 4/70 | 11% |
| pqc-cbom-scan | 3/20 | 0 | 24/70 | 48% |
| PQSwitch | 2/20 | 0 | 10/70 | 25% |
| Semgrep | 1/20 | 0 | 6/70 | 16% |

- **The first view is our own cut**, as in the Java test. All crypto was counted with `--all-crypto`.
- **It is small.** Short programs are easier to read than real projects. A test on [real projects](#go-javascript-and-typescript-on-real-projects) came later.

**After the first run** we added SSH settings written as text, Google Tink, more of CIRCL, and imports without a package name. The result is now 16 of 20 and 63 of 70, still with no false alarms. We had seen the answers, so this only shows what was fixed. On three real projects (dex, certificates and sops) the change added no finding and lost none.

**Still missed:** three of the other four are X25519 inside a hybrid with ML-KEM. Ilves leaves these out on purpose, because the ML-KEM half protects the data. The last one is a TLS setting that is chosen when the program runs.

## Java and C#

Run on 26 December 2026 with the first version of the scanner. It was finished before these repos were chosen, and its detection code is the same as in commit [`2e1286e`](https://github.com/AvidaTECH/ilves/commit/2e1286e8a084a1d92bb661e082e8816825e3047d). For the earlier tests on other repos, see [evaluation.md](evaluation.md).

### Result

Calls that use quantum-vulnerable crypto, outside test code:

| Tool | milo (Java) | wiremock (Java) | bitwarden (C#) | NuGet.Client (C#) | Total |
|---|---|---|---|---|---|
| **Ilves** | 67/67 | 1/1 | 8/16 | 0/2 | **76/86** |
| qScan 0.12.0 | 56/67 | 0/1 | 4/16 | 0/2 | 60/86 |
| Quantum Scan 0.7.0 | 45/67 | 0/1 | 2/16 | 0/2 | 47/86 |
| PQSwitch 1.0.10 | 1/67 | 0/1 | 0/16 | 0/2 | 1/86 |
| Shorline 0.2.0 (Java only) | 56/67 | 0/1 | n/a | n/a | 56/68 |
| CBOMkit 3.0.0-beta.3 | not finished | 1/1 | not finished | not finished | n/a |

Time for one run:

| Tool | milo | wiremock | bitwarden | NuGet.Client |
|---|---|---|---|---|
| Ilves | 4.6 s | 0.7 s | 16.6 s | 7.1 s |
| qScan | 1.7 s | 0.4 s | 4.0 s | 2.4 s |
| Quantum Scan | 8.1 s | 1.1 s | 19.7 s | 4.4 s |
| PQSwitch | 25.4 s | 3.1 s | 40.6 s | 17.6 s |
| Shorline | 0.9 s | 0.1 s | n/a | n/a |

CBOMkit took 26 s on wiremock. On the other three it was stopped after at least 9 minutes without a result. It ran offline in a sandbox, and the bitwarden and NuGet.Client runs shared the machine, so other setups may give a different result.

These are the times of that first version. Ilves now reads files on up to four threads:

| | milo | wiremock | bitwarden | NuGet.Client |
|---|---|---|---|---|
| Time before | 4.8 s | 0.6 s | 16.2 s | 6.9 s |
| Time now | 1.5 s | 0.3 s | 5.3 s | 2.1 s |
| Memory before | 0.6 GB | 0.2 GB | 1.4 GB | 0.7 GB |
| Memory now | 1.2 GB | 0.3 GB | 2.0 GB | 1.3 GB |

Middle of 3 runs on an Apple M5. The reports are identical. The other tools were not measured again.

### Read this before quoting the numbers

- **One repo dominates.** milo has 67 of the 86 calls. In the other three, Ilves found 9 of 19.
- **The answer list is incomplete.** Ilves reported 12 more findings. All 12 were read by hand and use real vulnerable crypto, so they are not counted as false alarms. Other tools' extra findings were not all checked.
- **The same person wrote Ilves and the answer list.** The list was frozen before any scanner ran on these repos, but an independent check is still needed.
- **Four repos are a small sample.** Do not turn this into a general accuracy claim.

### What Ilves missed

All 10 misses were C# code that reads a key from a certificate, such as `GetRSAPrivateKey()`. A rule for this was added after the test. Ilves now finds 86 of 86 on these repos, but that is no longer a fair test.

### Repos

| Repo | Version | Commit |
|---|---|---|
| eclipse-milo/milo | v1.2.0 | `fa12ba5` |
| wiremock/wiremock | 3.13.3 | `0a2ab79` |
| bitwarden/server | v2026.11.4 | `36b4762` |
| NuGet/NuGet.Client | default branch | `b9583fa` |

A finding matches when it is on the line of the call or one line away, and the algorithm fits.

## Kotlin

Run on 26 December 2026. The repos were chosen and the answer list was frozen before Ilves ran on them. No other tool was tested on Kotlin.

| Use of quantum-vulnerable crypto, outside test code | Found |
|---|---|
| The algorithm is written in the code | **60/67** |
| Key and signer classes of Nimbus JOSE | 3/25 |
| The algorithm is only known at run time | 1/11 |

- **One repo dominates.** 89 of the 103 uses are in waltid-identity. Element X has none, and Ilves reported none there.
- **The answer list had mistakes.** Two entries were inside comments and were removed after the run. Ilves also reported 9 findings that were not on the list. All 9 were read by hand and are real.
- **The same person wrote Ilves and the answer list**, as above.

After the test, Ilves learned Android's `KeyProperties` constants and how to follow values through properties and extension functions. It now finds 64 of the 67, but that is no longer a fair test. Rules for the Nimbus classes were added later and tested on other repos, see below.

| Repo | Commit | Kotlin files | Time |
|---|---|---|---|
| walt-id/waltid-identity | `2b664ca` | 4,828 | 7.2 s |
| bitwarden/android | `5065b15` | 2,697 | 3.5 s |
| corda/corda | `d9b24bf` | 1,811 | 3.1 s |
| element-hq/element-x-android | `1ebe724` | 4,504 | 4.4 s |

Across all 14,390 files scanned in these repos, 209 could not be fully parsed. Ilves still scans the rest of such a file and lists it in the JSON report.

## Nimbus JOSE classes

Run on 26 December 2026, after adding rules for classes such as `ECKeyGenerator` and `RSASSASigner`. The repos were chosen and every place that creates one of these classes was listed before Ilves ran. This test covers only these classes, not other crypto in the repos.

| Repo | Commit | Outside test code | In test code |
|---|---|---|---|
| pac4j/pac4j (Java) | `5673228` | 20/20 | 56/56 |
| mitreid-connect/OpenID-Connect-Java-Spring-Server (Java) | `d074573` | 8/8 | none |
| eu-digital-identity-wallet/eudi-srv-pid-issuer (Kotlin) | `bb1e7ca` | 1/9 | 36/46 |
| spring-projects/spring-security (Java, Kotlin) | `c09e55a` | none | 17/17 |
| **Total** | | **29/37** | **109/119** |

All 18 misses were in one repo, and none was about Nimbus:

- Ilves skipped source folders named `out`, because build output often has that name. It read only 61 of 138 files there and gave no warning.
- The parser does not know Kotlin's context parameters and lost the code around them.

Both are fixed. Ilves now finds all 156, but that is no longer a fair test. The other repos on this page were scanned again after the folder fix, and their results did not change.

## Go, JavaScript and TypeScript on real projects

**On code it had not seen, Ilves found 45 of 126 places in Go and 16 of 19 in JavaScript and TypeScript.** It misses more than half in Go. The JavaScript part is small.

Run on 27 December 2026 with commit `736ee41`. A separate AI agent read the code and made the answer list. It was told not to look at Ilves or any other scanner. The list and the scoring rule were frozen before any scanner ran. We chose the projects. A place counts when a tool reports the same lines and a fitting algorithm. The other tools ran with their default settings.

| Scanner | Go | JavaScript, TypeScript |
|---|---|---|
| **Ilves, first run** | **45/126** | **16/19** |
| qScan 0.12.0 | 32/126 | 12/19 |
| Quantum Scan 0.7.0 | 27/126 | 12/19 |
| PQSwitch 1.0.10 | 3/126 | 0/19 |

| Repo | Commit | First run | After fixes |
|---|---|---|---|
| authelia/authelia (Go) | `f55c051` | 25/92 | 39/92 |
| go-acme/lego (Go) | `3ab0acc` | 20/34 | 22/34 |
| TryGhost/Ghost (JavaScript, TypeScript) | `edc75e0` | 14/16 | 14/16 |
| ether/etherpad (TypeScript) | `2665de6` | 2/3 | 2/3 |

- **What was counted:** operations such as signing or making a key, and settings that name an algorithm, outside test code.
- **Reading a key or certificate** is counted apart. In Go, qScan reported 29 of 37 of these places and Ilves 8. Ilves listed 22 more as not checked. In JavaScript, Ilves reported 4 of 8 and qScan 2.
- **Not checked:** in Go, the first run listed 8 of the 81 missed places. It said nothing about the other 73.
- **What it missed:** algorithm lists made of named constants, passkey settings, and signing libraries where the algorithm is only known when the program runs.
- **Too many lines:** the first run reported 57 lines that are not on the list. Most of them repeat one setting that is copied through the code, or are in a folder that the list left out. A few are wrong, such as a table of curves that is only used to compare.
- **After the fixes**, Ilves lists 14 more places in Go as not checked. We had seen the answers, so the second column is not a fair result.
- **A list counts once for each family.** For a list with RS256, RS384 and RS512, Ilves reports one line, but the answer list has three. So some of the places that are still missed are on purpose.

## JavaScript and TypeScript

**On code it had not seen, Ilves found between 12% and 27% of the places in product code.** Support for these languages is early.

Run on 26 December 2026 in three rounds. Each time, a separate AI agent chose the repos and froze the answer list. It had no access to the rules, only to a short description of the project. The lists count every place that uses or names a quantum-vulnerable algorithm, also when only the key decides which one.

**Other scanners on the same lists**, run by us later on the same day with their default settings. A place counts when a tool reports the same file and line, whatever algorithm it names.

| Scanner | First round | Second round | Third round | Total |
|---|---|---|---|---|
| **Ilves, first run of each round** | 14/113 | **26/97** | 17/111 | **57/321** |
| qScan 0.12.0 | 18/113 | 12/97 | **27/111** | **57/321** |
| Quantum Scan 0.7.0 | **19/113** | 9/97 | 8/111 | 36/321 |
| PQSwitch 1.0.10 | 0/113 | 0/97 | 0/111 | 0/321 |

Ilves and qScan share the first place. In code files outside tests, qScan also reported 80 lines that are not on the lists, and Ilves 5. We read our 5 and they are real, but we did not read those of qScan. We made these lists for our own test, so they say less than an independent one.

### Third round

Run after new rules for about 30 more libraries, on new repos.

| Repo | Commit | First run, outside test code | After fixes, outside test code |
|---|---|---|---|
| Ylianst/MeshCentral (JavaScript) | `9c62588` | 12/83 | 54/83 |
| Chocobozzz/PeerTube (TypeScript) | `0f75cdc` | 4/16 | 4/16 |
| documenso/documenso (TypeScript) | `1af8027` | 1/12 | 3/12 |
| **Total** | | **17/111** | **61/111** |

- **The first run is the fair result, and it is weak.** It also listed 4 more places as not checked.
- **One repo dominates.** MeshCentral has 83 of the 111 places. It keeps its packages on shared objects, as in `obj.crypto = require('crypto')`, and Ilves did not follow that. It does now, which is most of the difference in the second column.
- **31 of the 111 places are calls to a helper of the project itself**, such as every call of a function that makes an RSA key. Ilves reports the crypto inside the helper, but not each of these calls.
- **What else it missed:** TLS cipher settings, which are covered now, packages it does not know, and algorithms written as object identifiers.
- **No false alarms.** Five findings of the first run were not on the list, and six after the fixes. All were read by hand and are real.
- The agent saw the project instructions of Ilves, which describe its structure but not its rules.
- The list has 150 more places marked as optional, which are not in the table. Ilves finds 8 of them after the fixes.
- With all fixes so far, Ilves finds 63 of 97 in the second round and 93 of 113 in the first. These are not fair results.
- **Without the calls to helpers of the project itself**, the three rounds have 276 places. With all fixes, Ilves reports 208, lists 28 as not checked, and says nothing about 40.

### Second round

Run after the fixes from the first round, on new repos.

| Repo | Commit | First run, outside test code | After fixes, outside test code |
|---|---|---|---|
| medplum/medplum (TypeScript) | `55f889b` | 5/37 | 21/37 |
| mailvelope/mailvelope (JavaScript) | `f6e849c` | 19/40 | 22/40 |
| boxyhq/jackson (TypeScript) | `e13ed65` | 2/20 | 10/20 |
| **Total** | | **26/97** | **53/97** |

- **The first run is the fair result.** It also listed 13 more places as not checked. In test code it found 73 of 81.
- **The fixes** cover SAML libraries, settings such as `jwsAlg: 'RS256'`, and constants shared between packages of one repository. They were written after seeing the answers. After them, Ilves lists 12 more places as not checked, and finds 75 of 81 in test code.
- **No false alarms.** The first run had one finding that was not on the list, and the run after the fixes had four. All were read by hand and are real.
- **When only the key decided the algorithm**, any algorithm counted as right. This is so for about half of the list.
- The list has 48 more places marked as optional, which are not in the table. Ilves finds 4 of them after the fixes.

### First round

| Repo | Commit | First run, outside test code | After fixes, outside test code |
|---|---|---|---|
| padloc/padloc (TypeScript) | `779d1a6` | 7/37 | 23/37 |
| cryptpad/cryptpad (JavaScript) | `6d98ed6` | 0/42 | 42/42 |
| zone-eu/wildduck (JavaScript) | `1602e63` | 4/17 | 6/17 |
| misskey-dev/misskey (TypeScript) | `47f2f63` | 3/17 | 6/17 |
| **Total** | | **14/113** | **77/113** |

- **The first run was weak.** Ilves did not know common ways to load TweetNaCl, `window.crypto && window.crypto.subtle`, `Object.assign` for options, or the numbers that passkeys use for algorithms.
- **The second result is not a fair test.** The fixes were written after seeing the answers. The second round above shows how they did on new repos.
- **No false alarms.** One finding was not on the list. It was read by hand and is real.
- **What it still misses:** calls through an interface of the project itself, packages it does not know, and a key type that is only in the key. It lists 10 of the 36 missed places as not checked.
- In test code it found 21 of 55 in the first run and 35 of 55 after the fixes.
- The list has 39 more places marked as optional, such as hand-written maths and `openssl` commands. They are not in the table. Ilves finds 1 of them.
