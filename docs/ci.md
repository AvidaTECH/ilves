# Use Ilves in CI/CD

Ilves reads source code only, so it can run before the build. Installing it needs Node.js 22.18 or newer and access to npm. The scan itself does not use the network.

## GitHub Actions

Add one step after the checkout:

```yaml
- uses: actions/checkout@v7
- uses: AvidaTECH/ilves@<commit ID>
  with:
    fail-on: high
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Folder to scan |
| `fail-on` | empty | Fail the job at `high`, `medium` or `low` and above. Empty means never. |
| `sarif` | `ilves.sarif` | SARIF report |
| `cbom` | `ilves.cbom.json` | CycloneDX report |

Replace `<commit ID>` with the full commit ID of a [release](https://github.com/AvidaTECH/ilves/releases). `@main` works too, but then every change to Ilves runs in your pipeline without a check.

To show results under Security, upload the SARIF file with `github/codeql-action/upload-sarif`.

## Other CI systems

GitLab CI, Jenkins, Azure DevOps and AWS CodeBuild can run the same commands. We have not run them on these services yet.

```sh
npm install --global ilves@0.2.0
ilves scan . --sarif ilves.sarif --cbom ilves.cbom.json --fail-on high
```

Use the global install, not `npx`. `npx` runs a copy of `ilves` from the project if there is one, so a pull request could replace the scanner.

| Exit code | Meaning |
|---|---|
| 0 | Finished |
| 1 | Findings at or above `--fail-on` |
| 2 | Could not scan |

The reports are written before the build fails, so you can still save them.

## Prometheus and Grafana

`--metrics ilves.prom` writes the totals in the Prometheus text format. Ilves only writes the file and sends nothing. Bring it to Prometheus in the way you already use for build jobs, for example with a [Pushgateway](https://github.com/prometheus/pushgateway):

```sh
ilves scan . --metrics ilves.prom
curl --fail --data-binary @ilves.prom https://pushgateway.example.com/metrics/job/ilves/repo/my-service
```

The metrics contain the project name, which is the name of the scanned folder, and algorithm names. They contain no code and no file names.

| Metric | Labels besides `project` |
|---|---|
| `ilves_findings` | `severity` |
| `ilves_algorithm_findings` | `algorithm`, `purpose`, `severity` |
| `ilves_not_checked`, `ilves_files_scanned` | |
| `ilves_grade` | `grade` |
| `ilves_other_crypto`, with `--all-crypto` | `algorithm`, `weak` |
| `ilves_info` | `version` |

[`examples/grafana/ilves-dashboard.json`](../examples/grafana/ilves-dashboard.json) is an example dashboard to import. We have not opened it in a running Grafana yet.

## SonarQube

SonarQube can import SARIF files with `sonar.sarifReportPaths=ilves.sarif`. We have not tested this yet.
