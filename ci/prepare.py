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
for name, spec in cfg["variants"].items():
    repo, ref = spec.get("repository"), spec.get("ref")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", name):
        raise ValueError(f"Invalid variant name: {name}")
    if not repo and not ref:
        if spec.get("build") or not spec.get("image"):
            raise ValueError(f"{name} requires an image or a source repository and ref")
        continue
    if not repo or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not isinstance(ref, str) or not ref or ref.startswith("-"):
        raise ValueError(f"{name} requires a GitHub owner/repository and ref")
    checkout = (Path(".arena-source") / name).resolve()
    checkout.mkdir(parents=True)
    def git(*args):
        return subprocess.check_output(["git", "-C", str(checkout), *args], text=True).strip()
    git("init", "-q")
    git("fetch", "--depth=1", f"https://github.com/{repo}.git", ref)
    git("checkout", "-q", "--detach", "FETCH_HEAD")
    spec["source"] = str(checkout)
    spec["commit"] = git("rev-parse", "HEAD")
(reports / "config.yaml").write_text(yaml.safe_dump(cfg))
