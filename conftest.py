"""Collect CVE suites and provide a lazy runtime per candidate variant."""
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory

import allure
import pytest
import yaml

import time
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent


def wait_ready(base):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            with urlopen(base + "/realms/master/.well-known/openid-configuration", timeout=3) as response:
                if json.load(response).get("issuer") == base + "/realms/master":
                    return
        except (URLError, OSError, ValueError):
            pass
        time.sleep(2)
    raise RuntimeError("Keycloak discovery did not become ready within 180 seconds")


def pytest_addoption(parser):
    parser.addoption("--arena-config", default=str(ROOT / "arena.yaml"))


def pytest_configure(config):
    path = Path(config.getoption("--arena-config")).resolve()
    cfg = yaml.safe_load(path.read_text())
    catalog = {}
    suites = ROOT / "cves"
    for directory in sorted(suites.iterdir()):
        if not directory.is_dir() or directory.name.startswith((".", "_")):
            continue
        manifests = [p for p in directory.glob("*.yaml") if p.name != "compose.yaml"]
        if len(manifests) != 1:
            raise pytest.UsageError(f"{directory}: expected one test manifest alongside optional compose.yaml")
        manifest = manifests[0]
        if manifest.stem in catalog:
            raise pytest.UsageError(f"Duplicate test filename: {manifest.name}")
        catalog[manifest.stem] = manifest
    selection = cfg.get("tests", cfg.get("cves", "all"))
    if selection == "all":
        selected = list(catalog)
    else:
        tokens = selection.split(",") if isinstance(selection, str) else selection
        if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
            raise pytest.UsageError("tests expects all or a list of manifest filenames")
        selected = list(dict.fromkeys(t.strip().removesuffix(".yaml") for t in tokens))
    if not selected or any(name not in catalog for name in selected):
        choices = ", ".join(sorted(p.name for p in catalog.values()))
        raise pytest.UsageError(f"Invalid test selection {selection!r}. Available files: {choices}")
    variants = cfg["variants"]
    if not isinstance(variants, dict) or not variants:
        raise pytest.UsageError("At least one variant is required")
    for name, spec in variants.items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or not isinstance(spec, dict):
            raise pytest.UsageError("Invalid variant")
        if "source" in spec:
            spec["source"] = (path.parent / spec["source"]).resolve()
        if not (spec.get("image") or spec.get("source")):
            raise pytest.UsageError(f"{name} requires image or source")
    config.arena_variants = variants
    config.arena_suites = {catalog[name].parent.name: name for name in selected}
    config.arena_manifest_checks = {}
    config.arena_maven = {}
    config.arena_partial = set()
    config.arena_custom_severity = {}
    config.arena_descriptions = {}
    config.arena_environments = {}
    config.arena_execution = {}
    config.arena_expectations = {}
    for cve in selected:
        path = catalog[cve]
        spec = yaml.safe_load(path.read_text())
        if isinstance(spec, dict) and isinstance(spec.get("description"), str):
            config.arena_descriptions[cve] = spec["description"].strip()
        if not isinstance(spec, dict):
            raise pytest.UsageError(f"{path}: expected a YAML mapping")
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            rating = str(spec.get("severity", "")).strip().lower()
            levels = {"low": "Low", "moderate": "Moderate", "medium": "Moderate",
                      "important": "Important", "high": "Important", "critical": "Critical"}
            if rating not in levels:
                raise pytest.UsageError(f"{path}: custom suites require severity: low, moderate, important, or critical")
            config.arena_custom_severity[cve] = levels[rating]
        expected = spec.get("expected_final")
        if spec.get("coverage") == "partial":
            config.arena_partial.add(cve)
        pending = spec.get("coverage") == "pending"
        checks = set()
        if spec.get("trivy") is True:
            checks.add("test_trivy_advisory")
        if pending:
            if expected or "execution" in spec or "maven" in spec or not checks:
                raise pytest.UsageError(f"{path}: pending coverage must not declare an implemented control")
            expected = {}
            mode = "pending"
        else:
            if not isinstance(expected, dict) or not expected:
                raise pytest.UsageError(f"{path} requires independent expected_final observations")
            mode = spec.get("execution")
            if mode not in ("source", "image", "runtime"):
                raise pytest.UsageError(f"{path}: invalid execution mode")
            if "test_trivy_advisory" in expected:
                raise pytest.UsageError(f"{path}: Trivy is supplemental")
        if "maven" in spec:
            coordinates = spec["maven"]
            if mode != "image" or not isinstance(coordinates, list) or not coordinates:
                raise pytest.UsageError(f"{path}: Maven artifact checks require image execution and coordinates")
            config.arena_maven[cve] = coordinates
            checks.add("test_verified_maven_advisory")
        if checks:
            config.arena_manifest_checks[path] = checks
        setup = spec.get("setup")
        if mode == "runtime":
            if not isinstance(setup, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", setup):
                raise pytest.UsageError(f"{path}: runtime suites must declare a valid setup name")
            if not (ROOT / "setups" / setup / "compose.yaml").is_file():
                raise pytest.UsageError(f"{path}: no compose.yaml for setup {setup}")
            setup = sys.intern(setup)  # Share a session fixture key across independently parsed manifests.
        elif "setup" in spec:
            raise pytest.UsageError(f"{path}: setup applies only to runtime suites")
        config.arena_execution[cve] = (mode, setup)
        for test_name, facts in expected.items():
            if not isinstance(facts, dict) or not facts or any(type(v) is not bool for v in facts.values()):
                raise pytest.UsageError(f"{path}: {test_name} requires boolean final observations")
        config.arena_expectations[cve] = expected


def pytest_ignore_collect(collection_path, config):
    if collection_path.parent == ROOT / "cves" and collection_path.is_dir():
        return collection_path.name not in config.arena_suites
    return None


class AdvisorySuite(pytest.Module):
    def _getobj(self):
        import arena_trivy
        return arena_trivy

    def collect(self):
        names = self.config.arena_manifest_checks[self.path]
        return [item for item in super().collect() if item.originalname in names]


def pytest_collect_file(file_path, parent):
    if file_path in parent.config.arena_manifest_checks:
        return AdvisorySuite.from_parent(parent, path=file_path)


def pytest_generate_tests(metafunc):
    if "variant" in metafunc.fixturenames:
        metafunc.parametrize("variant", list(metafunc.config.arena_variants), scope="session")
    if "setup_name" in metafunc.fixturenames:
        directory = metafunc.definition.path.parent.name
        suite = metafunc.config.arena_suites[directory]
        setup = metafunc.config.arena_execution[suite][1]
        metafunc.parametrize("setup_name", [setup], indirect=True, scope="session")


@pytest.fixture(scope="session")
def setup_name(request):
    return request.param


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items):
    seen = set()
    for item in items:
        if ROOT / "cves" not in item.path.parents:
            continue
        cve = config.arena_suites[item.path.relative_to(ROOT / "cves").parts[0]]
        mode, _ = config.arena_execution[cve]
        name = item.callspec.params["variant"]
        supplemental = item.originalname == "test_trivy_advisory" and isinstance(item.parent, AdvisorySuite)
        item.arena_supplemental = supplemental
        if supplemental:
            mode = "image"
        if mode == "source" and not config.arena_variants[name].get("source"):
            item.add_marker(pytest.mark.skip(reason="Source check skipped: only a container image was supplied"))
        fixtures = {"source": "checkout", "image": "candidate_image", "runtime": "runtime"}
        required = fixtures[mode]
        if mode != "runtime" and "runtime" in item.fixturenames:
            raise pytest.UsageError(f"{cve}: runtime fixture conflicts with execution: {mode}")
        if mode == "source" and "candidate_image" in item.fixturenames:
            raise pytest.UsageError(f"{cve}: image fixture conflicts with execution: source")
        if required not in item.fixturenames or (not supplemental and "observe_final" not in item.fixturenames):
            raise pytest.UsageError(f"{item.nodeid}: execution: {mode} requires fixture {required}")
        item.add_marker(allure.label("execution", mode))
        item.add_marker(allure.parent_suite(name))
        item.add_marker(allure.suite(cve))
        item.add_marker(allure.label("arenaCve", cve))
        item.add_marker(allure.label("arenaVariant", name))
        test_name = item.originalname
        if supplemental:
            item.arena_expected = None
            continue
        if test_name not in config.arena_expectations[cve]:
            raise pytest.UsageError(f"{cve}: missing expected_final for {test_name}")
        item.arena_expected = config.arena_expectations[cve][test_name]
        seen.add((name, cve, test_name))
    def phase(item):
        if ROOT / "cves" not in item.path.parents:
            return ("", 0)
        cve = config.arena_suites[item.path.relative_to(ROOT / "cves").parts[0]]
        mode, setup = config.arena_execution[cve]
        if item.arena_supplemental:
            return (item.callspec.params["variant"], 1, "")
        return (item.callspec.params["variant"], {"source": 0, "image": 1, "runtime": 2}[mode], setup or "")
    items.sort(key=phase)
    expected = {(v, c, test) for v, target in config.arena_variants.items()
                for c, tests in config.arena_expectations.items()
                for test in tests}
    missing = expected - seen
    if missing:
        raise pytest.UsageError(f"Selected CVE suites collected no tests: {sorted(missing)}")


@pytest.fixture(scope="session")
def target(request, variant):
    return request.config.arena_variants[variant]


@pytest.fixture(scope="session")
def checkout(target):
    source = target.get("source")
    if source is None:
        pytest.skip("Source evidence requires a matching checkout")
    if not source.is_dir():
        raise RuntimeError(f"Configured source checkout is missing: {source}")
    return source


@pytest.fixture(scope="session")
def candidate_image(target):
    built = target.get("build", False)
    image = "arena-" + uuid.uuid4().hex + ":local" if built else target.get("image")
    if not image:
        pytest.skip("Image evidence requires an image or build: true")
    if built:
        source = target["source"]
        dockerfile = source / "Dockerfile"
        try:
            if dockerfile.is_file():
                flags = ["-B", "-DskipTestsuite", "-DskipExamples", "-DskipTests"]
                subprocess.run(["bash", "mvnw", *flags, "clean", "install"], cwd=source, check=True)
                subprocess.run(["bash", "mvnw", *flags, "-f", "quarkus/pom.xml", "clean", "install"],
                               cwd=source, check=True)
            else:
                dockerfile = ROOT / "docker/Dockerfile"
            subprocess.run(["docker", "build", "-t", image, "-f", str(dockerfile), str(source)], check=True)
        except (subprocess.CalledProcessError, OSError) as exc:
            target["build_result"] = f"Image build failed: {exc}"
            pytest.skip(target["build_result"])
        target["build_result"] = "Image built successfully"
    else:
        probe = subprocess.run(["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        if probe.returncode:
            subprocess.run(["docker", "pull", image], check=True)
    try:
        info = json.loads(subprocess.check_output(["docker", "image", "inspect", image], text=True))[0]
        yield {"image": image, "image_id": info["Id"], "digests": info.get("RepoDigests") or []}
    finally:
        if built:
            subprocess.run(["docker", "image", "rm", image], check=True)


@pytest.fixture(scope="session")
def jar_hashes(candidate_image):
    from arena_artifacts import packaged_jar_hashes
    return packaged_jar_hashes(candidate_image["image_id"])


@pytest.fixture(scope="session")
def trivy_findings(candidate_image, variant):
    reports = Path(os.environ.get("ARENA_RECORDS", "reports/records.json")).resolve().parent
    reports.mkdir(parents=True, exist_ok=True)
    report = reports / f"trivy-{variant}.json"
    with TemporaryDirectory() as directory:
        archive = Path(directory) / "candidate.tar"
        subprocess.run(["docker", "image", "save", "-o", str(archive), candidate_image["image_id"]], check=True)
        with report.open("w") as stream:
            subprocess.run(["docker", "run", "--rm", "-v", f"{archive}:/candidate.tar:ro",
                            "-v", "arena-trivy-cache:/root/.cache/trivy",
                            "ghcr.io/aquasecurity/trivy:0.69.3", "image", "--input", "/candidate.tar",
                            "--scanners", "vuln", "--format", "json", "--no-progress"],
                           stdout=stream, check=True)
    scan = json.loads(report.read_text())
    if not isinstance(scan.get("Results"), list):
        raise RuntimeError("Trivy did not return a package analysis")
    findings = {}
    for result in scan["Results"]:
        for advisory in result.get("Vulnerabilities") or []:
            item = {key: advisory.get(key) for key in ("PkgName", "InstalledVersion", "FixedVersion", "Status")}
            item["Target"] = result.get("Target")
            findings.setdefault(advisory["VulnerabilityID"], []).append(item)
    return findings


@pytest.fixture(scope="session")
def runtime(candidate_image, setup_name, request):
    project = "arena-" + uuid.uuid4().hex
    env = dict(os.environ, ARENA_IMAGE=candidate_image["image"])
    compose = ["docker", "compose", "-f", str(ROOT / "compose.yaml"), "-p", project]
    overlay = ROOT / "setups" / setup_name / "compose.yaml"
    compose.extend(["-f", str(overlay)])
    suites = sorted(cve for cve, (_, setup) in request.config.arena_execution.items()
                    if setup == setup_name)
    events = request.config.arena_environments.setdefault(setup_name, [])

    def event(message):
        events.append(message)
        terminal = request.config.pluginmanager.getplugin("terminalreporter")
        if terminal:
            terminal.write_line(f"[{setup_name}] {message}")

    def execute(*args):
        return subprocess.check_output(args, env=env, text=True).strip()

    try:
        services = execute(*compose, "config", "--services").splitlines()
        event(f"Selected suites: {', '.join(suites)}")
        definition = str(overlay.relative_to(ROOT))
        event(f"Starting Compose project {project} · {definition} · services: {', '.join(services)}")
        execute(*compose, "up", "-d")
        container = execute(*compose, "ps", "-q", "keycloak")
        address = execute(*compose, "port", "keycloak", "8080")
        if not re.fullmatch(r"127\.0\.0\.1:\d+", address):
            raise RuntimeError(f"Unexpected port mapping: {address}")
        base = "http://" + address
        wait_ready(base)
        event("Keycloak passed the readiness check")
        mailbox = "http://" + execute(*compose, "port", "mailpit", "8025") if "mailpit" in services else None
        yield {**candidate_image, "url": base, "container": container, "mailbox": mailbox}
    finally:
        execute(*compose, "down", "-v", "--remove-orphans")
        event("Environment and volumes removed")



@pytest.fixture(autouse=True)
def evidence(request, variant, target):
    # Variant keys are internal. Show the actual target in the report.
    if target.get("image"):
        allure.dynamic.parameter("image", target["image"])
    suite = request.config.arena_suites.get(request.node.path.parent.name)
    if "candidate_image" in request.fixturenames:
        rt = request.getfixturevalue("candidate_image")
        allure.dynamic.parameter("image_id", rt["image_id"])
        allure.dynamic.parameter("digests", rt["digests"])
    source = target.get("source")
    if source and (source / ".git").exists():
        sha = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        allure.dynamic.parameter("checkout_commit", sha)


@pytest.fixture
def observe_final(request):
    def compare(**observed):
        expected = request.node.arena_expected
        request.node.arena_observed = observed
        allure.attach(json.dumps({"expected": expected, "observed": observed}, indent=2),
                      "Final result", allure.attachment_type.JSON)
        if expected.keys() != observed.keys() or any(type(v) is not bool for v in observed.values()):
            raise RuntimeError(f"Invalid observation fields: expected {expected}, observed {observed}")
        assert expected == observed, f"Expected {expected}, observed {observed}"
    return compare


def pytest_collection_finish(session):
    session.config.arena_items = {}
    for item in session.items:
        if ROOT / "cves" in item.path.parents:
            suite = session.config.arena_suites[item.path.relative_to(ROOT / "cves").parts[0]]
            session.config.arena_items[item.nodeid] = {
                "variant": item.callspec.params["variant"], "expected": item.arena_expected, "observed": None,
                "cve": suite, "supplemental": item.arena_supplemental,
                "partial": suite in session.config.arena_partial,
                "execution": session.config.arena_execution[suite][0],
                "name": item.originalname, "status": "NOT RUN", "message": "Test did not finish",
            }


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    record = item.config.arena_items.get(item.nodeid)
    if record is None:
        return
    record["observed"] = getattr(item, "arena_observed", None)
    if hasattr(item, "arena_package_finding"):
        record["packages"] = item.arena_package_finding
    if rep.failed:
        assertion = call.excinfo and call.excinfo.errisinstance((AssertionError, pytest.fail.Exception))
        status = "FAIL" if rep.when == "call" and assertion else "ERROR"
        if record["status"] != "ERROR":
            record.update(status=status, message=str(call.excinfo.value) if call.excinfo else str(rep.longrepr))
    elif rep.skipped and record["status"] not in ("ERROR", "FAIL"):
        reason = str(rep.longrepr[2]) if isinstance(rep.longrepr, tuple) else str(rep.longrepr)
        omitted = "Source check skipped:" in reason or "Image build failed:" in reason
        record.update(status="SKIPPED" if omitted else "INCONCLUSIVE", message=reason)
    elif rep.when == "call" and rep.passed:
        if record["supplemental"]:
            record.update(status="PASS", message="Scan completed")
        elif record["observed"] is None:
            record.update(status="ERROR", message="Test returned without providing its final observations")
        else:
            record.update(status="PASS", message=getattr(item, "arena_pass_message", "Final result matched"))


def pytest_sessionfinish(session, exitstatus):
    path = os.getenv("ARENA_RECORDS")
    if path:
        records = list(getattr(session.config, "arena_items", {}).values())
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps({"pytest_exit": int(exitstatus), "tests": records,
                                         "descriptions": getattr(session.config, "arena_descriptions", {}),
                                         "custom_severity": getattr(session.config, "arena_custom_severity", {}),
                                         "environments": getattr(session.config, "arena_environments", {}),
                                         "targets": {name: {key: spec[key] for key in
                                             ("repository", "ref", "default_ref", "commit", "image", "ignored_image", "build_result")
                                             if key in spec} for name, spec in getattr(session.config, "arena_variants", {}).items()}}, indent=2))
