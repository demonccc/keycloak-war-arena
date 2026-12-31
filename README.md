# Keycloak War Arena

Start the Arena manually with **Actions → Keycloak War Arena → Run workflow**. Open **Actions → Keycloak War Arena → run → Artifacts** and download **arena-RUN_ID-attempt-N**. Extract the ZIP and open **html/index.html**. In **Suites**, select the CVE to inspect each test. The run summary and the artifact's **summary.md** also list each verdict and its reason. The artifact includes JUnit XML, raw Allure results, test records, and the requested and resolved configurations. Retention is 30 days.

## Configure a run

In **Run workflow**, supply an image reference or a GitHub repository and ref (branch, tag, or SHA). Supply the target for each run. Set **tests** to `all`, one manifest filename, or a comma-separated list such as `CVE-2026-18963.yaml, CVE-2026-54291.yaml`. The `.yaml` extension is optional. Each selected file runs its entire suite.

| Input | Execution |
|---|---|
| Image | Run selected image inspections and runtime tests. List selected source checks as SKIPPED with the missing-source reason, including selections containing only source checks. |
| Repository, optional ref | Run source tests first. When selected tests need an image, compile and build the checkout, then run image inspections and runtime tests against that build. |
| Both | Use the repository. Record the ignored image in the report. |

An empty ref resolves to the repository’s default branch. The summary identifies default or requested ref and the exact commit. A failed compilation or image build skips all dependent checks and preserves earlier source results.

Repository builds use the root Dockerfile when present, with the checkout as build context and the Keycloak distribution compiled first. Otherwise the Arena Dockerfile compiles and packages the distribution in its build stage. Each variant shares its candidate image across the image and runtime suites. Requested and resolved inputs are included in the report artifact.

## Catalog coverage

Trivy is a supplemental observation. Set `trivy: true` to include it; omit the field when it does not apply. Its column distinguishes a match, a completed scan without a match, an unavailable scan, and a non-applicable check. Scanner findings never determine the primary CVE verdict. Source and runtime suites must collect their declared Python tests with the checkout or live runtime fixture and report their own final observations. A manifest with `coverage: pending` explicitly records a gap; it cannot declare a completed control.

Java image checks compare the SHA-256 of packaged JAR bytes against the corresponding release downloaded from Maven Central. For configured Maven coordinates, the shared test checks verified releases against OSV and attaches the reference and observed hashes. A digest mismatch, missing artifact or lack of independent advisory evidence leaves applicability undetermined. The pgJDBC-specific check also evaluates its established version range after binary verification. This covers the inspected artifacts, not arbitrary additions elsewhere in the image.

## Tests and verdicts

The Arena owns the regression tests used for CVE verdicts. Keep each scenario’s pytest code next to its manifest under `cves/<suite>/`, with reusable checks and fixtures versioned in this repository. Use the same Arena revision to compare different Keycloak releases. Each manifest names the Arena checks in `expected_final`. Upstream tests can inform the expected behavior; the run remains independent of upstream JUnit class names, methods and Maven test modules. The Arena invokes Maven to build the candidate distribution. A Maven build result alone cannot satisfy a regression check.

Place each suite in its own directory under **cves/**. Give its YAML manifest a unique filename, for example `CVE-2026-18963.yaml` or `CUSTOM-SESSION-COOKIE-001.yaml`. The filename supplies the suite ID for selection and reports. Declare `execution` and `expected_final` in that file. Runtime manifests also declare a shared setup name. Pytest validates the mode during collection. The test's fixture provides the declared environment.

| execution | Fixture | Evidence |
|---|---|---|
| `source` | `checkout` | Files in the selected source checkout |
| `image` | `candidate_image` | Files packaged in the selected container image |
| `runtime` | `runtime` | Responses or state from a running Keycloak instance |

Runtime suites select a setup in their manifest:

```yaml
execution: runtime
setup: password-recovery
```

Store the Compose overlay and seed data under `setups/<name>/`. The overlay is merged with the base Compose file at the repository root; relative volume paths start at that root. Within each candidate image, pytest groups the selected runtime tests by setup, starts Compose once for the group and waits for Keycloak readiness. Switching setups removes the previous project's containers and volumes. The report records the participating suites, services, readiness and cleanup. Tests in the same group share state: use independent test accounts or restore any shared data changed by a test. Choose a different setup when initial data or topology must be isolated.

Source and image inspections do not request a runtime setup. Image inspections can use a short-lived container with its entrypoint overridden. Add pytest plugins in **requirements.txt** as needed.

- CVE-2026-18963 is pending a functional regression check. It is reported as INCONCLUSIVE until coverage exists.
- CVE-2026-54291 inventories the upstream pgJDBC JAR packaged in the image and checks the affected dependency range. Unrecognized builds require review.

All checks passing yields PASS. An assertion finding yields FAIL. A skipped check yields INCONCLUSIVE unless another check failed. Test failures, test setup errors, and failed image builds are reported as results and allow the job to finish successfully. Incomplete collection, runner failures, and failures producing or uploading evidence can still fail the job.

The Admin API runtime suite checks the built-in administrative client and its authorized read. Its manifest declares partial coverage because this confirms the normal client contract only.

### Severity

For CVE manifests, the report looks up Red Hat's general CVE severity in batches after pytest finishes. For custom manifests, set `severity: important` in the YAML. Accepted levels are low, moderate, important and critical (medium and high are accepted as aliases). The summary shows missing ratings and lookup failures explicitly. The artifact includes the severity source and value in `severity.json`.

The report columns are **Control**, **Description**, **Severity**, **Component**, **Test Type**, **Result**, **Trivy**, and **Notes**. Set `description` in the suite YAML to describe the control in English. CVEs without a local description use the Red Hat advisory summary when available.
