# Keycloak War Arena

Run documented black-box security checks against a disposable Keycloak Community instance. Each run starts its own Compose project with PostgreSQL, publishes Keycloak on a random loopback port, writes a JSON report and removes the stack and its database volumes.

## Quick start

Requires Docker with Compose v2, Bash, Python 3.9+ and PyYAML. Run from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
./run.sh arena.yaml
```

Edit the top-level `tests` field in the YAML. Use `all`, a single case ID such as `admin-auth`, or a list such as `[pkce-metadata, jwks-public]`. Lists run in the specified order. Unknown or duplicate IDs stop the run before Docker starts.

## Choose the build

**Registry image.** Set `keycloak.mode: image` and `keycloak.image` to a full image reference. The default is the upstream Community image on Quay. Docker Hub (`docker.io/owner/image:tag`), other registries and local Docker images also work. Pin a registry digest for repeatable comparisons. Use an image compatible with the Keycloak 26.x entrypoint and environment.

**Source checkout.** Use this alternate YAML to compile the checked-out revision of the source repository, including local edits:

```yaml
keycloak:
  mode: source
  source: ../keycloak
tests: all
```

The source path is relative to the YAML file. Use a checkout containing only source intended for the Docker build context. The multi-stage Dockerfile targets Keycloak Community 26.6.x. It runs the checkout's Maven wrapper with JDK 21, builds the Quarkus distribution and packages it into a runtime image. First builds require network access to Maven and the base-image registries. The per-run local image tag is removed after the run.

## Cases

| ID | Check | Passing evidence |
| --- | --- | --- |
| admin-auth | Anonymous GET of the master realm Admin REST resource | HTTP 401 |
| jwks-public | Inspect the published realm JWKS | At least one signing key, no private JWK fields |
| pkce-metadata | Read OIDC discovery metadata | S256 appears among advertised methods |

These checks cover the listed contracts. A passing metadata or access check alone does not certify remediation of a CVE.

To add a case, create `cases/<id>/case.yaml` with a `title` and case-specific parameters, and `cases/<id>/run.sh`. Put implementation files alongside them. The runner invokes Bash in that directory, so the script can compile and run its own code. It provides `ARENA_URL`, `CASE_CONFIG` and `ARENA_PYTHON`. Use exit 0 for pass and a nonzero exit for failure. Print a short diagnostic without credentials or key material. Each case has a 120-second deadline.

## Results

Reports in `reports/arena-<id>.json` record UTC start time, selected cases, requested image, actual Docker image ID, available registry digests, and per-case status and output. Local builds can have an empty registry digest list. Setup errors and cleanup failures are recorded separately and return a nonzero process exit. Cases share the run's disposable database; isolate any fixtures your case creates.

## GitHub Actions

The arena runs on pull requests and pushes to main using `arena.yaml`. In the Actions tab select **Keycloak War Arena → Run workflow** for a manual run. Optional inputs override the image, select cases, or build a public Keycloak fork at a chosen ref. A full commit SHA or registry digest makes a run easier to reproduce.

Each attempt publishes a case table in the job summary and a downloadable artifact retained for 30 days. The artifact contains the run JSON, JUnit XML (one testcase per selected case), a Markdown summary and the effective YAML when available. Setup and cleanup errors appear as infrastructure errors; cases that never started are skipped.
