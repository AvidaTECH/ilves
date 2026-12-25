# Use Ilves in CI/CD

Ilves reads source code only, so it can run before the build. Installing it needs Node.js 22.18 or newer and access to npm. The scan itself does not use the network.

## GitHub Actions

Add one step after the checkout:

```yaml
- uses: actions/checkout@v7
- uses: AvidaTECH/ilves@main
  with:
    fail-on: high
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Folder to scan |
| `fail-on` | empty | Fail the job at `high`, `medium` or `low` and above. Empty means never. |
| `sarif` | `ilves.sarif` | SARIF report |
| `cbom` | `ilves.cbom.json` | CycloneDX report |

There is no release yet. `@main` follows every change, so use a full commit ID instead if you need a fixed version.

To show results under Security, upload the SARIF file with `github/codeql-action/upload-sarif`.

## Other CI systems

GitLab CI, Jenkins, Azure DevOps and AWS CodeBuild can run the same commands. We have not run them on these services yet.

```sh
git clone --depth 1 https://github.com/AvidaTECH/ilves ../ilves
npm --prefix ../ilves ci --ignore-scripts
npm --prefix ../ilves run build
node ../ilves/dist/cli.js scan . --sarif ilves.sarif --cbom ilves.cbom.json --fail-on high
```

| Exit code | Meaning |
|---|---|
| 0 | Finished |
| 1 | Findings at or above `--fail-on` |
| 2 | Could not scan |

The reports are written before the build fails, so you can still save them.

## SonarQube

SonarQube can import SARIF files with `sonar.sarifReportPaths=ilves.sarif`. We have not tested this yet.
