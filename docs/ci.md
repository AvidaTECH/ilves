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
| `strict` | `false` | Fail the job when code was skipped or only partly read |
| `sarif` | `ilves.sarif` | SARIF report |
| `cbom` | `ilves.cbom.json` | CycloneDX report |

Replace `<commit ID>` with the full commit ID of a [release](https://github.com/AvidaTECH/ilves/releases). `@main` works too, but then every change to Ilves runs in your pipeline without a check.

To show results under Security, upload the SARIF file with `github/codeql-action/upload-sarif`.

## GitLab

This job needs Ilves 0.4.0 or newer, which is not on npm yet.

```yaml
ilves:
  stage: test
  image: node:24-alpine
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - npm install --global --ignore-scripts ilves@0.4.0
    - ilves scan . --code-quality gl-code-quality.json --cbom ilves.cbom.json
  artifacts:
    when: always
    paths:
      - gl-code-quality.json
      - ilves.cbom.json
    reports:
      codequality: gl-code-quality.json
```

- **Every GitLab plan** shows the findings in the merge request. GitLab compares them with the default branch, so the job has to run there too. The pipeline page shows them from the Premium plan.
- To stop a merge request, add `--fail-on high` or `--strict`.
- Run Ilves from the top folder of the repository, so that the file paths match.

### Security reports (Ultimate plan)

GitLab can also read the SARIF report into its security pages. The GitLab documentation asks for the Ultimate plan and GitLab 19.2, or 18.11 with a feature flag. Add these lines:

```yaml
  script:
    - npm install --global --ignore-scripts ilves@0.4.0
    - ilves scan . --sarif ilves.sarif
  artifacts:
    reports:
      sarif: ilves.sarif
```

GitLab reads this report only when the job succeeds, also with `allow_failure`. So do not use `--fail-on` in this job. Use a second job for that.

### Without internet access

With an npm mirror, such as Nexus or Artifactory, set its address as a variable of the job. An `.npmrc` file of the scanned project is not used for a global install.

```yaml
  variables:
    NPM_CONFIG_REGISTRY: https://npm.example.com/
```

Without a mirror, build an image once, push it to your own registry and use it as the `image` of the job. Then leave out the `npm install` line. The scan itself needs no network.

```dockerfile
FROM node:24-alpine
RUN npm install --global --ignore-scripts ilves@0.4.0
```

**What we tested on 26 December 2026:** both jobs on GitLab.com with a free account, with Ilves built from its source because 0.4.0 is not on npm yet. A merge request that added one vulnerable call showed one new finding, at the right line, and did not repeat the older one. In a container we also tested an install through an npm mirror and a scan in an own image with the network turned off. We have not tested the security pages of the Ultimate plan.

## Other CI systems

Jenkins, Azure DevOps and AWS CodeBuild can run the same commands. We have not run them on these services yet.

```sh
npm install --global ilves@0.3.2
ilves scan . --sarif ilves.sarif --cbom ilves.cbom.json --fail-on high
```

Use the global install, not `npx`. `npx` runs a copy of `ilves` from the project if there is one, so a pull request could replace the scanner.

| Exit code | Meaning |
|---|---|
| 0 | Finished |
| 1 | Findings at or above `--fail-on` |
| 2 | Could not scan, or could not read any code. With `--strict` also when code was skipped or only partly read. |

Use `--strict` when a pull request must not be able to hide code, for example in a file that is too large to read. The JSON report names these files. Minified JavaScript and folders such as `node_modules` and `dist` are left out without a warning, so review changes there yourself.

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

[`examples/grafana/ilves-dashboard.json`](../examples/grafana/ilves-dashboard.json) is an example dashboard. In Grafana, choose Dashboards, New, Import, and upload the file. It uses your default Prometheus data source, and you can choose another one at the top.

Tested on 26 December 2026 with Grafana 12.1.0 and Prometheus 3.5.0. With four projects, every panel showed the same totals as the Ilves reports. Prometheus read the files from a web server in this test. We have not tested the Pushgateway command above.

## SonarQube

Run Ilves before the SonarQube scanner, then give the scanner the report:

```sh
ilves scan . --sarif ilves.sarif
sonar-scanner -Dsonar.sarifReportPaths=ilves.sarif
```

Run both from the same folder, so that the file paths match. The findings appear as security issues from the tool "Ilves".

Tested on 26 December 2026 with SonarQube Community Build 26.12 and its command line scanner. All 31 findings of a small Java, Kotlin and C# project arrived with the right file, line and text.

- Use Ilves 0.3.0 or newer. With older versions, SonarQube shows every finding as medium.
- SonarQube takes the security severity from the rule. A possible hybrid, which Ilves reports as low, is shown as high.
- We have not tested the SonarQube scanners for Maven, Gradle and .NET.
