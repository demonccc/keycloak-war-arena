# Keycloak War Arena

GitHub Actions runs pytest on each branch push and on pull requests from forks. Open **Actions → Keycloak War Arena → run → Artifacts** and download **arena-RUN_ID-attempt-N**. Extract the ZIP and open **html/index.html**. In **Suites**, select the variant and CVE to inspect each test. The run summary and the artifact's **summary.md** also list each verdict and its reason. The artifact includes JUnit XML, raw Allure results, test records, and the requested and resolved configurations. Retention is 30 days.

## Configure a run

In **Run workflow**, supply an image reference or a GitHub repository and ref (branch, tag, or SHA). Supplying any target input replaces the configured variants for that run. With all target fields empty the workflow uses **arena.yaml**. Set **tests** to `all`, one manifest filename, or a comma-separated list such as `CVE-2026-18963.yaml, CVE-2026-54291.yaml`. The `.yaml` extension is optional. Each selected file runs its entire suite.

| Input | Execution |
|---|---|
| Image | Run selected image inspections and runtime tests. List selected source checks as SKIPPED with the missing-source reason, including selections containing only source checks. |
| Repository, optional ref | Run source tests first. When selected tests need an image, compile and build the checkout, then run image inspections and runtime tests against that build. |
| Both | Use the repository. Record the ignored image in the report. |

An empty ref resolves to the repository’s default branch. The summary identifies default or requested ref and the exact commit. A failed compilation or image build skips all dependent checks and preserves earlier source results.

Repository builds use the root Dockerfile when present, with the checkout as build context and the Keycloak distribution compiled first. Otherwise the Arena Dockerfile compiles and packages the distribution in its build stage. Each variant shares its candidate image across the image and runtime suites. Requested and resolved inputs are included in the report artifact.

## Tests and verdicts

Place each suite in its own directory under **cves/**. Give its YAML manifest a unique filename, for example `CVE-2026-18963.yaml` or `CUSTOM-SESSION-COOKIE-001.yaml`. The filename supplies the suite ID for selection and reports. Declare `execution` and `expected_final` in that file. Reserve `compose.yaml` for the optional runtime overlay. Pytest validates the mode during collection. The test's fixture provides the declared environment.

| execution | Fixture | Evidence |
|---|---|---|
| `source` | `checkout` | Files in the selected source checkout |
| `image` | `candidate_image` | Files packaged in the selected container image |
| `runtime` | `runtime` | Responses or state from a running Keycloak instance |

A runtime suite can declare `compose: compose.yaml` to load the overlay in its CVE directory. Image inspections can use a short-lived container with its entrypoint overridden. Add pytest plugins in **requirements.txt** as needed.

- CVE-2026-18963 is pending a functional regression check. It is reported as INCONCLUSIVE until coverage exists.
- CVE-2026-54291 inventories the upstream pgJDBC JAR packaged in the image and checks the affected dependency range. Unrecognized builds require review.

All checks passing yields PASS. An assertion finding yields FAIL. A skipped check yields INCONCLUSIVE unless another check failed. Test failures, test setup errors, and failed image builds are reported as results and allow the job to finish successfully. Incomplete collection, runner failures, and failures producing or uploading evidence can still fail the job.
