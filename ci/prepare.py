"""Materialize the selected source checkouts and record the exact run inputs."""
import os
import re
import subprocess
from pathlib import Path

import yaml

reports = Path("reports")
reports.mkdir(exist_ok=True)
cfg = yaml.safe_load(Path("arena.yaml").read_text())
selection = os.environ.get("ARENA_CVES", "").strip()
if selection:
    cfg["cves"] = "all" if selection == "all" else [s.strip() for s in selection.split(",")]
inputs = {name: os.environ.get(env, "").strip() for name, env in (
    ("image", "ARENA_IMAGE_INPUT"), ("repository", "ARENA_REPOSITORY_INPUT"), ("ref", "ARENA_REF_INPUT")
)}
if any(inputs.values()):
    cfg["variants"] = {"candidate": {key: value for key, value in inputs.items() if value}}
(reports / "requested.yaml").write_text(yaml.safe_dump(cfg))
compile_on_runner = False
for name, spec in cfg["variants"].items():
    repo, ref = spec.get("repository"), spec.get("ref")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", name):
        raise ValueError(f"Invalid variant name: {name}")
    if not repo and not ref:
        if spec.get("build") or not spec.get("image"):
            raise ValueError(f"{name} requires an image or a source repository and ref")
        if not isinstance(spec["image"], str) or spec["image"].startswith("-"):
            raise ValueError(f"{name}: invalid Docker image reference")
        continue
    if isinstance(repo, str):
        repo = repo.removeprefix("https://github.com/").rstrip("/").removesuffix(".git")
    if not repo or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not isinstance(ref, str) or not ref or ref.startswith("-"):
        raise ValueError(f"{name} requires a GitHub owner/repository and ref")
    spec["repository"] = repo
    spec.pop("image", None)
    spec["build"] = True
    checkout = (Path(".arena-source") / name).resolve()
    checkout.mkdir(parents=True)
    def git(*args):
        return subprocess.check_output(["git", "-C", str(checkout), *args], text=True).strip()
    git("init", "-q")
    git("fetch", "--depth=1", f"https://github.com/{repo}.git", ref)
    git("checkout", "-q", "--detach", "FETCH_HEAD")
    spec["source"] = str(checkout)
    spec["commit"] = git("rev-parse", "HEAD")
    compile_on_runner |= (checkout / "Dockerfile").is_file()
if os.getenv("GITHUB_OUTPUT"):
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        print(f"compile_on_runner={str(compile_on_runner).lower()}", file=stream)
(reports / "config.yaml").write_text(yaml.safe_dump(cfg))
