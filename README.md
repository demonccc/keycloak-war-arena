# Keycloak War Arena

Select CVEs in YAML, execute their evidence checks with pytest, and open one Allure report with a verdict per variant/CVE and a result per test. Reports describe the configured checks. Passing source-identity evidence alone does not certify exploit resistance or the safety of a deployment.

## Run

Requires Python 3.10+, Bash, and Docker Compose v2 for image checks. From the root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
git clone --depth 1 --branch 26.6.4 https://github.com/keycloak/keycloak .arena-source
./run.sh arena.yaml
```

The local launcher prints a fresh report directory, runs pytest and summarizes the results. It preserves a failing exit on test assertions for local development. To render local HTML, use Allure CLI 2.34.1: `allure generate --single-file <run-dir>/allure-results -o <run-dir>/html`.

## Selection and comparison

```yaml
cves: [CVE-2026-18963, CVE-2026-54291]  # or all, or one CVE string
variants:
  base:
    source: .arena-source
    image: quay.io/keycloak/keycloak:26.6.4
  candidate:
    source: ../my-keycloak
    build: true
```

Each selected CVE runs against each named variant. Paths are relative to the YAML. A source-only variant needs just a checkout; an image-only variant needs just a Docker reference. If both are supplied, match their revisions yourself. Missing evidence is inconclusive. An explicitly configured missing checkout is a setup error. For reproducibility, pin source commits and image digests. Only the runtime fixture starts Compose. It uses a private PostgreSQL volume and random loopback port per project; source builds use the existing multi-stage JDK 21 Dockerfile.

## Cases

- **CVE-2026-18963**: two source-identity checks for the 26.6.4 reset backport. Each compares a complete production file with the unchanged Community version and the reference adaptation of [the upstream correction](https://github.com/keycloak/keycloak/commit/dc2d4e524b4dae85aedc87ca28b9e4fa567d56c1). Unknown hashes are inconclusive, including equivalent implementations. Scope is fingerprint evidence, not a functional regression.
- **CVE-2026-54291**: checks packaged pgJDBC JAR filenames in the running upstream distribution against the [pgJDBC advisory](https://jdbc.postgresql.org/security/). Upstream versions 42.7.4–42.7.11 fail; other 42.7.x releases pass. Unrecognized packaging requires review. This checks component inventory, not connection behavior.

Add a folder under `cves/<CVE-ID>/` with one or more pytest tests. Use `checkout` for local source or `runtime` for a running image. Give each assertion a diagnostic containing expected and observed evidence. Use `pytest.skip(reason)` when evidence cannot be evaluated. Use assertion failures only for findings; setup/tooling failures should raise ordinary exceptions. Add pytest plugins to requirements when a particular suite needs them. The original generic HTTP checks remain under `cases/` as examples, outside CVE scoring.

## Reports and CI

The workflow runs on PRs, pushes to main and manual dispatch. By default it checks out the published Community 26.6.4 source alongside its image. Dispatch can select CVEs, a different image, or a public source repo/ref to build. The artifact contains the effective YAML, JUnit XML, raw Allure results, per-test records, Markdown summary and standalone HTML. Open `reports/html/index.html` (or `html/index.html` inside the reports directory) and select **Suites → variant → CVE and verdict → test**. Attachments and assertion messages explain the evidence.

A CVE passes only if all its checks pass. Any execution error or unexecuted item takes precedence; otherwise an assertion failure yields FAIL and any skipped evidence yields INCONCLUSIVE. The Actions run can succeed with findings. Missing results, collection/setup/cleanup errors and report publication failures fail the job. Always-upload steps preserve available evidence.
