# How the grade works

The grade is a quick summary of what Ilves found in source code. **It is not a security certification.**

| Grade | Meaning |
|---|---|
| A | No quantum-vulnerable public-key crypto found |
| B | Only low-severity findings, such as a possible hybrid |
| C | Medium findings, such as signatures, but nothing high |
| D | 1 to 5 high findings (encryption or key exchange) |
| F | More than 5 high findings |

- The same code and the same Ilves version always give the same grade.
- Test code does not count.
- There is no grade when no supported source files were found.
- Large projects have more places to find something, so do not compare projects by grade alone.
- Ilves reads source code only. It does not see dependencies, configuration or TLS settings. An A does not mean a system is quantum-safe.
- Crypto listed with `--all-crypto`, such as AES and MD5, does not change the grade.
- Calls whose algorithm is chosen at run time are listed separately and do not change the grade.

## Severity

| Severity | Used for | Why |
|---|---|---|
| High | Encryption, key exchange | Data recorded today could be decrypted later |
| Medium | Signatures, and keys with an unclear purpose | Forgery needs a working quantum computer first |
| Low | Key exchange in a file that also uses a post-quantum algorithm | It may be half of a hybrid |
