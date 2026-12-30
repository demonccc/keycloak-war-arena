"""Run locally scoped, black-box Keycloak checks."""
import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

import yaml

ROOT = Path(__file__).resolve().parent


def read_yaml(path):
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def select_cases(selection):
    catalog = {p.parent.name: p for p in sorted((ROOT / "cases").glob("*/case.yaml"))}
    names = list(catalog) if selection == "all" else selection
    if isinstance(names, str):
        names = [names]
    if not isinstance(names, list) or not names:
        raise ValueError("tests must be all, one case ID, or a nonempty list")
    if any(not isinstance(n, str) or n not in catalog for n in names):
        raise ValueError(f"Unknown case. Available: {', '.join(catalog)}")
    if len(set(names)) != len(names):
        raise ValueError("Duplicate case ID")
    for name in names:
        manifest = catalog[name]
        spec = read_yaml(manifest)
        if not isinstance(spec, dict) or not isinstance(spec.get("title"), str):
            raise ValueError(f"Invalid manifest: {manifest}")
        if not (manifest.parent / "run.sh").is_file():
            raise ValueError(f"Missing run.sh for {name}")
        yield name, manifest, spec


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


def run(config_path):
    cfg = read_yaml(config_path)
    cases = list(select_cases(cfg["tests"]))
    kc = cfg["keycloak"]
    mode = kc["mode"]
    run_id = uuid.uuid4().hex
    project = "arena-" + run_id
    if mode == "source":
        source = (config_path.parent / kc["source"]).resolve()
        if not (source / "mvnw").is_file():
            raise ValueError(f"Missing Maven wrapper in {source}")
        image = project + ":local"
    elif mode == "image":
        image = kc["image"]
        if not isinstance(image, str) or not image or image.startswith("-"):
            raise ValueError("Invalid image reference")
    else:
        raise ValueError("Expected mode: source or image")
    env = dict(os.environ, ARENA_IMAGE=image)
    compose = ["docker", "compose", "-p", project, "-f", str(ROOT / "compose.yaml")]

    def docker(*args, capture=False):
        return subprocess.run(args, check=True, env=env, text=True,
                              stdout=subprocess.PIPE if capture else None)

    report = {"started_at": datetime.now(timezone.utc).isoformat(), "image": image,
              "mode": mode, "selected": [name for name, _, _ in cases], "results": []}
    started = False
    built = False
    try:
        if mode == "source":
            docker("docker", "build", "-f", str(ROOT / "docker/Dockerfile"), "-t", image, str(source))
            built = True
        started = True
        docker(*compose, "up", "-d")
        container = docker(*compose, "ps", "-q", "keycloak", capture=True).stdout.strip()
        report["image_id"] = docker("docker", "inspect", "-f", "{{.Image}}", container, capture=True).stdout.strip()
        report["repo_digests"] = json.loads(docker("docker", "image", "inspect", "-f",
            "{{json .RepoDigests}}", report["image_id"], capture=True).stdout) or []
        address = docker(*compose, "port", "keycloak", "8080", capture=True).stdout.strip()
        host, port = address.rsplit(":", 1)
        if host != "127.0.0.1" or not port.isdigit():
            raise RuntimeError(f"Unexpected port mapping: {address}")
        base = "http://" + address
        wait_ready(base)
        for name, manifest, spec in cases:
            try:
                result = subprocess.run(["bash", "run.sh"], cwd=manifest.parent, text=True,
                    env=dict(env, ARENA_URL=base, CASE_CONFIG=str(manifest), ARENA_PYTHON=sys.executable),
                    capture_output=True, timeout=120)
                status = "pass" if result.returncode == 0 else "fail"
                detail = (result.stdout + result.stderr).strip()
            except subprocess.TimeoutExpired:
                status, detail = "error", "Timed out after 120 seconds"
            report["results"].append(dict(id=name, title=spec["title"], status=status, detail=detail))
            print(f"{name}: {status}", flush=True)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        for enabled, cmd in [(started, [*compose, "down", "-v", "--remove-orphans"]),
                             (built, ["docker", "image", "rm", image])]:
            if enabled:
                try:
                    docker(*cmd)
                except (OSError, subprocess.SubprocessError) as exc:
                    report.setdefault("cleanup_errors", []).append(str(exc))
        directory = ROOT / "reports"
        directory.mkdir(exist_ok=True)
        path = directory / (project + ".json")
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(path)
    if "error" in report:
        print(report["error"], file=sys.stderr)
    return int("error" in report or bool(report.get("cleanup_errors")) or
               any(item["status"] != "pass" for item in report["results"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", nargs="?", type=Path, default=ROOT / "arena.yaml")
    try:
        sys.exit(run(parser.parse_args().config.resolve()))
    except (KeyError, TypeError, ValueError, OSError, yaml.YAMLError) as exc:
        sys.exit(f"Configuration error: {exc}")
