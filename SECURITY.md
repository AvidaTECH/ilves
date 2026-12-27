# Security

## Report a problem

Report security problems privately. Do not open a public issue.

1. Open the **Security** tab of this repository on GitHub.
2. Choose **Report a vulnerability**.
3. Describe the problem, the Ilves version and the steps to repeat it.

Do not include real keys, passwords or private code. A small made-up example is best.

A missed finding or a false alarm is not a security problem. Open a normal issue for it.

## Supported versions

Only the newest release gets security fixes.

## What Ilves does with your code

- Scanned code is never built or run. Ilves reads it as text.
- Symbolic links inside the scanned folder are not followed.
- Source files over 2 MB are not read. They are listed as skipped.
- The scan uses the network only to clone an `https` URL that you pass in. The clone runs `git` with hooks, submodules and symbolic links turned off, and the copy is deleted after the scan.

- The HTML report has no scripts and loads nothing from the network. Text from the scanned project is shown as text and cannot change the page.
- One bad file does not stop the scan. Files that take too long or need too much memory are listed as skipped.

Known limits:

- `npx ilves` runs a copy of `ilves` from the current project if there is one. For code you do not trust, use `npm install --global ilves`.
- A project made only to be slow, with thousands of classes that share a helper name, can still take a long time. Set a time limit for the job in CI.

If one of these is not true, please report it as a security problem.
