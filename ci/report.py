"""Render one Actions job's arena output as a summary and JUnit XML."""
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def clean(text):
    return re.sub(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "", str(text))


def render(report, directory):
    suite = ET.Element("testsuite", name="keycloak-war-arena")
    properties = ET.SubElement(suite, "properties")
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA"):
        ET.SubElement(properties, "property", name=key, value=os.getenv(key, ""))
    for key in ("started_at", "image", "image_id"):
        ET.SubElement(properties, "property", name=key, value=clean(report.get(key, "")))
    rows = []
    counts = {"failures": 0, "errors": 0, "skipped": 0}

    def add(name, status, detail):
        case = ET.SubElement(suite, "testcase", classname="arena", name=clean(name))
        if status != "pass":
            tag, count = {"fail": ("failure", "failures"), "error": ("error", "errors"),
                          "skipped": ("skipped", "skipped")}[status]
            counts[count] += 1
            ET.SubElement(case, tag).text = clean(detail)
        elif detail:
            ET.SubElement(case, "system-out").text = clean(detail)
        rows.append((name, status))

    results = {item["id"]: item for item in report.get("results", [])}
    for name in report.get("selected", []):
        item = results.get(name)
        if item:
            add(name, item["status"], item["detail"])
        else:
            add(name, "skipped", "Case did not start")
    if report.get("error"):
        add("arena.setup-or-execution", "error", report["error"])
    if report.get("cleanup_errors"):
        add("arena.cleanup", "error", "\n".join(report["cleanup_errors"]))
    suite.set("tests", str(len(rows)))
    for key, value in counts.items():
        suite.set(key, str(value))
    directory.mkdir(exist_ok=True)
    ET.ElementTree(suite).write(directory / "junit.xml", encoding="utf-8", xml_declaration=True)
    lines = ["## Keycloak War Arena", "", "| Case | Result |", "| --- | --- |"]
    lines.extend(f"| {name} | {status} |" for name, status in rows)
    summary = "\n".join(lines) + "\n"
    (directory / "summary.md").write_text(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
            stream.write(summary)


if __name__ == "__main__":
    directory = Path("reports")
    reports = sorted(directory.glob("arena-*.json"))
    report = (json.loads(reports[0].read_text()) if len(reports) == 1
              else {"error": f"Expected one run report, found {len(reports)}. See job log."})
    render(report, directory)
    if report.get("error"):
        raise SystemExit(1)
