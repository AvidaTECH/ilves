# Use Ilves in CI/CD

Ilves needs Node.js 22.18 or newer. A scan does not use the network, so it also works on build servers without internet access once Ilves is installed.

> Ilves is not published yet. The examples below show how it will be used and have not been run on these services.

## GitHub Actions

```yaml
- uses: actions/checkout@v7
- uses: AvidaTECH/ilves@main
  with:
    fail-on: high
```

This writes `ilves.sarif` and `ilves.cbom.json`. To show results under Security, upload the SARIF file with `github/codeql-action/upload-sarif`.

## Any other CI system

Use the same command in GitLab CI, Jenkins, Azure DevOps or AWS CodeBuild:

```sh
node path/to/ilves/dist/cli.js scan . --sarif ilves.sarif --cbom ilves.cbom.json --fail-on high
```

The build fails when the exit code is not 0.

| Exit code | Meaning |
|---|---|
| 0 | Finished |
| 1 | Findings at or above `--fail-on` |
| 2 | Could not scan |

## SonarQube

SonarQube can import SARIF files with `sonar.sarifReportPaths=ilves.sarif`. We have not tested this yet.
