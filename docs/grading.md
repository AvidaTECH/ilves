# How the grade works

The grade is a quick summary of what Ilves found in source code. **It is not a security certification.**

| Grade | Meaning |
|---|---|
| A | No quantum-vulnerable public-key crypto found, and no crypto call left unchecked |
| B | Only low-severity findings, such as a possible hybrid, or calls that Ilves could not check |
| C | Medium findings, such as signatures, but nothing high |
| D | 1 to 5 high findings (encryption or key exchange) |
| F | More than 5 high findings |

- The same code and the same Ilves version always give the same grade.
- Test code does not count.
- There is no grade when no supported source files were found.
- Large projects have more places to find something, so do not compare projects by grade alone.
- Ilves reads source code only. It does not see dependencies, configuration or TLS settings. An A does not mean a system is quantum-safe.
- Crypto listed with `--all-crypto`, such as AES and MD5, does not change the grade.
- Calls whose algorithm is chosen at run time are listed as not checked. They turn an A into a B, because they could be anything. They do not change a lower grade.

## Severity

| Severity | Used for | Why |
|---|---|---|
| High | Encryption, key exchange | Data recorded today could be decrypted later |
| Medium | Signatures, and keys with an unclear purpose | Forgery needs a working quantum computer first |
| Low | Key exchange in a file that also uses a post-quantum key exchange, such as ML-KEM | It may be half of a hybrid |

A post-quantum signature, such as ML-DSA, does not lower the severity. Ilves only sees that both are in the same file, not that they are combined, so check every low finding.
