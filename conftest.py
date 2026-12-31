"""Collect CVE suites and provide a lazy runtime per candidate variant."""
import json
import os
import re
import subprocess
import uuid
from pathlib import Path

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
    catalog = sorted(p.name for p in (ROOT / "cves").iterdir()
                     if p.is_dir() and re.fullmatch(r"CVE-\d{4}-\d+", p.name))
    selected = cfg["cves"]
    if selected == "all":
        selected = catalog
    elif isinstance(selected, str):
        selected = [selected]
    if not isinstance(selected, list) or not selected or any(c not in catalog for c in selected):
        raise pytest.UsageError(f"Select one or more known CVEs: {catalog}")
    if len(selected) != len(set(selected)):
        raise pytest.UsageError("Duplicate CVE ID")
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
    config.arena_cves = selected
    config.arena_expectations = {}
    for cve in selected:
        path = ROOT / "cves" / cve / "cve.yaml"
        spec = yaml.safe_load(path.read_text())
        expected = spec.get("expected_final") if isinstance(spec, dict) else None
        if not isinstance(expected, dict) or not expected:
            raise pytest.UsageError(f"{path} requires a nonempty expected_final mapping")
        for test_name, facts in expected.items():
            if not isinstance(facts, dict) or not facts or any(type(v) is not bool for v in facts.values()):
                raise pytest.UsageError(f"{path}: {test_name} requires boolean final observations")
        config.arena_expectations[cve] = expected


def pytest_ignore_collect(collection_path, config):
    if collection_path.parent == ROOT / "cves" and collection_path.name.startswith("CVE-"):
        return collection_path.name not in config.arena_cves
    return None


def pytest_generate_tests(metafunc):
    if "variant" in metafunc.fixturenames:
        metafunc.parametrize("variant", list(metafunc.config.arena_variants), scope="session")


def pytest_collection_modifyitems(config, items):
    seen = set()
    for item in items:
        if ROOT / "cves" not in item.path.parents:
            continue
        cve = item.path.relative_to(ROOT / "cves").parts[0]
        name = item.callspec.params["variant"]
        item.add_marker(allure.parent_suite(name))
        item.add_marker(allure.suite(cve))
        item.add_marker(allure.label("arenaCve", cve))
        item.add_marker(allure.label("arenaVariant", name))
        test_name = item.originalname
        if test_name not in config.arena_expectations[cve]:
            raise pytest.UsageError(f"{cve}: missing expected_final for {test_name}")
        item.arena_expected = config.arena_expectations[cve][test_name]
        seen.add((name, cve, test_name))
    missing = {(v, c, test) for v in config.arena_variants for c, tests in config.arena_expectations.items() for test in tests} - seen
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
def runtime(target, pytestconfig):
    project = "arena-" + uuid.uuid4().hex
    built = target.get("build", False)
    image = project + ":local" if built else target.get("image")
    if not image:
        pytest.skip("Runtime evidence requires an image or build: true")
    env = dict(os.environ, ARENA_IMAGE=image)
    compose = ["docker", "compose", "-f", str(ROOT / "compose.yaml"), "-p", project]

    reset = "CVE-2026-18963" in pytestconfig.arena_cves
    if reset:
        compose.extend(["-f", str(ROOT / "cves/CVE-2026-18963/compose.yaml")])

    def execute(*args):
        return subprocess.check_output(args, env=env, text=True).strip()

    if built:
        execute("docker", "build", "-t", image, "-f", str(ROOT / "docker/Dockerfile"), str(target["source"]))
    try:
        execute(*compose, "up", "-d")
        container = execute(*compose, "ps", "-q", "keycloak")
        address = execute(*compose, "port", "keycloak", "8080")
        if not re.fullmatch(r"127\.0\.0\.1:\d+", address):
            raise RuntimeError(f"Unexpected port mapping: {address}")
        base = "http://" + address
        wait_ready(base)
        image_id = execute("docker", "inspect", "-f", "{{.Image}}", container)
        mailbox = "http://" + execute(*compose, "port", "mailpit", "8025") if reset else None
        yield {"mailbox": mailbox, "url": base, "container": container, "image": image, "image_id": image_id,
               "digests": json.loads(execute("docker", "image", "inspect", "-f", "{{json .RepoDigests}}", image_id))}
    finally:
        try:
            execute(*compose, "down", "-v", "--remove-orphans")
        finally:
            if built:
                execute("docker", "image", "rm", image)


@pytest.fixture(autouse=True)
def evidence(request, variant, target):
    allure.dynamic.parameter("variant", variant)
    if target.get("image"):
        allure.dynamic.parameter("image", target["image"])
    if "runtime" in request.fixturenames:
        rt = request.getfixturevalue("runtime")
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
            session.config.arena_items[item.nodeid] = {
                "variant": item.callspec.params["variant"], "expected": item.arena_expected, "observed": None,
                "cve": item.path.relative_to(ROOT / "cves").parts[0],
                "name": item.name, "status": "NOT RUN", "message": "Test did not finish",
            }


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    record = item.config.arena_items.get(item.nodeid)
    if record is None:
        return
    record["observed"] = getattr(item, "arena_observed", None)
    if rep.failed:
        assertion = call.excinfo and call.excinfo.errisinstance((AssertionError, pytest.fail.Exception))
        status = "FAIL" if rep.when == "call" and assertion else "ERROR"
        if record["status"] != "ERROR":
            record.update(status=status, message=str(call.excinfo.value) if call.excinfo else str(rep.longrepr))
    elif rep.skipped and record["status"] not in ("ERROR", "FAIL"):
        record.update(status="INCONCLUSIVE", message=str(rep.longrepr))
    elif rep.when == "call" and rep.passed:
        if record["observed"] is None:
            record.update(status="ERROR", message="Test returned without providing its final observations")
        else:
            record.update(status="PASS", message=getattr(item, "arena_pass_message", "Final result matched"))


def pytest_sessionfinish(session, exitstatus):
    path = os.getenv("ARENA_RECORDS")
    if path:
        records = list(getattr(session.config, "arena_items", {}).values())
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps({"pytest_exit": int(exitstatus), "tests": records}, indent=2))
