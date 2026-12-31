"""Materialize the selected source checkouts and record the exact run inputs."""
import os
import re
import subprocess
from pathlib import Path

import yaml

reports = Path("reports")
reports.mkdir(exist_ok=True)
cfg = yaml.safe_load(Path("arena.yaml").read_text())
selection = os.environ.get("ARENA_TESTS", "").strip()
if selection:
    cfg["tests"] = selection
inputs = {name: os.environ.get(env, "").strip() for name, env in (
    ("image", "ARENA_IMAGE_INPUT"), ("repository", "ARENA_REPOSITORY_INPUT"), ("ref", "ARENA_REF_INPUT")
)}
if not inputs["repository"] and not inputs["image"]:
    raise ValueError("Supply a repository or an image when starting the workflow")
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
    if not repo or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or (ref and (not isinstance(ref, str) or ref.startswith("-"))):
        raise ValueError(f"{name} requires a valid GitHub repository and optional ref")
    spec["repository"] = repo
    if spec.get("image"):
        spec["ignored_image"] = spec.pop("image")
    spec["build"] = True
    checkout = (Path(".arena-source") / name).resolve()
    checkout.mkdir(parents=True)
    def git(*args):
        return subprocess.check_output(["git", "-C", str(checkout), *args], text=True).strip()
    git("init", "-q")
    remote = f"https://github.com/{repo}.git"
    spec["default_ref"] = not ref
    if not ref:
        head = git("ls-remote", "--symref", remote, "HEAD")
        match = re.search(r"^ref: (refs/heads/[^\t\n]+)\tHEAD$", head, re.MULTILINE)
        if not match:
            raise ValueError(f"Could not resolve the default branch of {repo}")
        ref = match.group(1)
    spec["ref"] = ref
    git("fetch", "--depth=1", remote, ref)
    git("checkout", "-q", "--detach", "FETCH_HEAD")
    spec["source"] = str(checkout)
    spec["commit"] = git("rev-parse", "HEAD")
    compile_on_runner |= (checkout / "Dockerfile").is_file()
if os.getenv("GITHUB_OUTPUT"):
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        print(f"compile_on_runner={str(compile_on_runner).lower()}", file=stream)
(reports / "config.yaml").write_text(yaml.safe_dump(cfg))
