"""Classify evidence independently of pytest's shared failure/error exit code."""
import html
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

PRIORITY = ["FAIL", "ERROR", "NOT RUN", "INCONCLUSIVE", "SKIPPED", "PASS"]


def publish(directory):
    directory.mkdir(parents=True, exist_ok=True)
    source = directory / "records.json"
    data = json.loads(source.read_text()) if source.exists() else {"pytest_exit": None, "tests": []}
    groups = defaultdict(list)
    for test in data["tests"]:
        groups[test["variant"], test["cve"]].append(test)
    invalid = not groups or data["pytest_exit"] not in (0, 1)
    lines = ["# Keycloak War Arena", "", "| Variant | CVE | Verdict | Tests |", "|---|---|---|---:|"]
    targets = ["## Run inputs and build", ""]
    for name, target in data.get("targets", {}).items():
        targets.append(f"### {name}")
        if target.get("repository"):
            origin = "repository default" if target.get("default_ref") else "requested"
            targets.append(f"- Repository: `{target['repository']}`, {origin} ref: `{target['ref']}`, commit: `{target['commit']}`")
        if target.get("ignored_image"):
            targets.append(f"- Ignored image `{target['ignored_image']}` because repository takes priority.")
        if target.get("image"):
            targets.append(f"- Supplied image: `{target['image']}`")
        if target.get("build_result"):
            targets.append(f"- Build: {target['build_result']}")
        targets.append("")
    lines[2:2] = targets
    details = []
    verdicts = {}
    for (variant, cve), tests in sorted(groups.items()):
        states = {t["status"] for t in tests}
        verdict = next(s for s in PRIORITY if s in states)
        invalid |= "NOT RUN" in states
        verdicts[variant, cve] = verdict
        lines.append(f"| {variant} | {cve} | {verdict} | {len(tests)} |")
        details.extend([f"\n### {variant} / {cve}", ""] +
                       [f"- **{t['status']}** — {t['name']} — {html.escape((t['message'].splitlines() or ['No diagnostic'])[0][:500])}" for t in tests])
    if data["pytest_exit"] == 1 and all(t["status"] not in ("ERROR", "FAIL") for t in data["tests"]):
        invalid = True
    if invalid:
        lines.append("\n**Incomplete execution.** Inspect the job log and test diagnostics.")
    for test in data["tests"]:
        details.extend([f"\n**{test['variant']} / {test['cve']} / {test['name']}**",
                        f"- Expected: `{json.dumps(test['expected'], sort_keys=True)}`",
                        f"- Observed: `{json.dumps(test['observed'], sort_keys=True)}`"])
    summary = "\n".join(lines + details) + "\n"
    (directory / "summary.md").write_text(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
            stream.write(summary)
    # Preserve individual test statuses and expose group verdicts in Allure's Suites tree.
    for path in (directory / "allure-results").glob("*-result.json"):
        result = json.loads(path.read_text())
        labels = result["labels"]
        values = {label["name"]: label["value"] for label in labels}
        key = values.get("arenaVariant"), values.get("arenaCve")
        if key in verdicts:
            result["labels"] = [label for label in labels if label["name"] not in ("suite", "parentSuite")]
            result["labels"].extend([{"name": "parentSuite", "value": key[0]},
                                     {"name": "suite", "value": f"{key[1]} — {verdicts[key]}"}])
            path.write_text(json.dumps(result))
    if not any((directory / "allure-results").glob("*-result.json")):
        invalid = True
    return int(invalid)


if __name__ == "__main__":
    sys.exit(publish(Path(sys.argv[1] if len(sys.argv) > 1 else "reports")))
