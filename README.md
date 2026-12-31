# Keycloak War Arena

GitHub Actions runs pytest on each branch push and on pull requests from forks. Open **Actions → Keycloak War Arena → run → Artifacts** and download **arena-RUN_ID-attempt-N**. Extract the ZIP and open **html/index.html**. In **Suites**, select the variant and CVE to inspect each test. The run summary and the artifact's **summary.md** also list each verdict and its reason. The artifact includes JUnit XML, raw Allure results, test records, and the requested and resolved configurations. Retention is 30 days.

## Configure a run

Edit **arena.yaml** on the Arena branch. Select all CVEs with `cves: all`, a single ID with `cves: CVE-2026-18963`, or a list. Each suite runs once per variant. Use any public registry image. Source evidence requires a matching GitHub repository and ref. For runtime tests against your fork, replace the image with `build: true` and supply its repository and ref. Example:

```yaml
cves: [CVE-2026-18963, CVE-2026-54291]
variants:
  candidate:
    repository: demonccc/keycloak
    ref: your-backport-branch
    build: true
```

The workflow records the resolved source commit. Pytest starts the Compose project only for tests that request the runtime fixture. Image-only and source-only configurations are also supported. A missing type of evidence yields INCONCLUSIVE. Once the workflow is on the default branch, **Run workflow** also allows a CVE selection override.

## Tests and verdicts

Place pytest tests and their evidence files under **cves/CVE-ID/**. Declare `execution` in each **cve.yaml**, alongside `expected_final`. Pytest validates the mode during collection. The test's fixture provides the declared environment.

| execution | Fixture | Evidence |
|---|---|---|
| `source` | `checkout` | Files in the selected source checkout |
| `image` | `candidate_image` | Files packaged in the selected container image |
| `runtime` | `runtime` | Responses or state from a running Keycloak instance |

A runtime suite can declare `compose: compose.yaml` to load the overlay in its CVE directory. Image inspections can use a short-lived container with its entrypoint overridden. Add pytest plugins in **requirements.txt** as needed.

- CVE-2026-18963 is pending a functional regression check. It is reported as INCONCLUSIVE until coverage exists.
- CVE-2026-54291 inventories the upstream pgJDBC JAR packaged in the image and checks the affected dependency range. Unrecognized builds require review.

All checks passing yields PASS. An assertion finding yields FAIL. A skipped check yields INCONCLUSIVE unless another check failed. Infrastructure errors and unfinished tests take priority. Findings remain visible in a completed run. Infrastructure and reporting failures mark the job failed and the upload step preserves available diagnostics.
