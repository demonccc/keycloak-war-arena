"""Classify evidence independently of pytest's shared failure/error exit code."""
import html
import json
import os
import re

import requests
import sys
from collections import defaultdict
from pathlib import Path

MARK = {"PASS": "✅", "FAIL": "❌"}


def summarize_tests(tests):
    if not tests:
        return "", "Falta implementar el test propio"
    passed = sum(t["status"] == "PASS" for t in tests)
    failed = sum(t["status"] == "FAIL" for t in tests)
    notes = []
    for test in tests:
        state, reason = test["status"], test["message"]
        if state in MARK:
            continue
        if "Source check skipped:" in reason:
            note = "Omitido: solo se recibió una imagen"
        elif "Image build failed:" in reason:
            note = "Omitido: falló el build"
        elif "Pending functional coverage" in reason:
            note = "Falta implementar el control de autorización"
        elif state == "INCONCLUSIVE":
            note = "Sin evidencia suficiente"
        elif state == "ERROR":
            note = "Error de ejecución"
        else:
            note = "No ejecutado"
        if note not in notes:
            notes.append(note)
    if any(t.get("partial") for t in tests):
        notes.append("Cobertura parcial")
    if len(tests) == 1:
        result = MARK.get(tests[0]["status"], "")
    else:
        result = " ".join(mark + " " + str(count) for mark, count in
                          (("✅", passed), ("❌", failed)) if count)
    return result, " · ".join(notes)


def lookup_severity(suite_ids, custom):
    ratings = {name: {"value": value, "source": "YAML"} for name, value in custom.items()}
    ids = sorted(name for name in suite_ids if re.fullmatch(r"CVE-\d{4}-\d{4,}", name))
    url = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
    with requests.Session() as client:
        for offset in range(0, len(ids), 50):
            batch = ids[offset:offset + 50]
            for name in batch:
                ratings[name] = {"value": None, "source": "Red Hat", "reason": "Sin clasificación publicada"}
            try:
                response = client.get(url, params={"ids": ",".join(batch), "per_page": len(batch)},
                                      timeout=(5, 15))
                response.raise_for_status()
                entries = response.json()
                if not isinstance(entries, list):
                    raise ValueError("Unexpected CVE list")
                for row in entries:
                    if not isinstance(row, dict):
                        continue
                    name = row.get("CVE")
                    level = str(row.get("severity", "")).capitalize()
                    if name in batch and level in ("Low", "Moderate", "Important", "Critical"):
                        ratings[name] = {"value": level, "source": "Red Hat"}
            except (requests.RequestException, ValueError) as exc:
                for name in batch:
                    ratings[name]["reason"] = f"Consulta no disponible ({type(exc).__name__})"
    return ratings


def publish(directory):
    directory.mkdir(parents=True, exist_ok=True)
    source = directory / "records.json"
    data = json.loads(source.read_text()) if source.exists() else {"pytest_exit": None, "tests": []}
    groups = defaultdict(list)
    for test in data["tests"]:
        groups[test["variant"], test["cve"]].append(test)
    invalid = not groups or data["pytest_exit"] not in (0, 1)
    lines = ["# Keycloak War Arena", ""]
    for target in data.get("targets", {}).values():
        if target.get("repository"):
            origin = "predeterminada" if target.get("default_ref") else "solicitada"
            lines.append(f"Repositorio: `{target['repository']}` · Ref {origin}: `{target['ref']}` · Commit: `{target['commit']}`")
        if target.get("image"):
            lines.append(f"Imagen: `{target['image']}`")
        if target.get("ignored_image"):
            lines.append(f"Imagen omitida por prioridad del repositorio: `{target['ignored_image']}`")
        if target.get("build_result"):
            lines.append(f"Build: {target['build_result']}")
    lines.extend(["", "Trivy: ✅ sin hallazgo en el escaneo · ❌ reportado · — no aplica · ⚠️ sin resultado.",
                  "", "| CVE / Test | Severidad | Tipo de test | Resultado del test | Trivy | Observación |",
                  "|---|---|---|:---:|:---:|---|"])
    ratings = lookup_severity({name for _, name in groups}, data.get("custom_severity", {}))
    (directory / "severity.json").write_text(json.dumps(ratings, ensure_ascii=False, indent=2))
    details = []
    suite_types = {}
    modes = {"image": "Imagen", "source": "Código", "runtime": "Runtime"}
    for key, tests in sorted(groups.items()):
        _, cve = key
        primary = [test for test in tests if not test.get("supplemental")]
        scanner = next((test for test in tests if test.get("supplemental")), None)
        badge = "—"
        if scanner:
            badge = "⚠️"
            if "packages" in scanner and scanner["status"] in ("PASS", "FAIL"):
                badge = "❌" if scanner["packages"] else "✅"
        kind = modes.get(primary[0]["execution"], "Sin definir") if primary else "Sin definir"
        suite_types[key] = kind
        result, note = summarize_tests(primary)
        rating = ratings.get(cve, {})
        severity = rating.get("value") or rating.get("reason", "Sin dato")
        lines.append(f"| {cve} | {severity} | {kind} | {result} | {badge} | {note} |")
        details.extend([f"\n### {cve}", ""])
        if scanner:
            details.append(f"- Trivy {badge} · {html.escape(scanner['message'][:500])}")
            for pkg in scanner.get("packages", []):
                details.append(f"  - `{pkg['PkgName']}` · {pkg['InstalledVersion']} · corrección {pkg.get('FixedVersion') or 'sin dato'}")
        for test in primary:
            state = test["status"]
            invalid |= state == "NOT RUN"
            name = test["name"].removesuffix(f"[{key[0]}]")
            mark = MARK.get(state, "")
            message = html.escape(test["message"].strip()[:500])
            details.append(f"- {mark} `{name}` {message}")
            for pkg in test.get("packages", []):
                details.append(f"  - `{pkg['PkgName']}` · instalada `{pkg['InstalledVersion']}` · corrección `{pkg.get('FixedVersion') or 'sin dato'}`")
            if test.get("observed") is not None:
                details.append(f"  - Esperado: `{json.dumps(test['expected'], sort_keys=True)}` · Observado: `{json.dumps(test['observed'], sort_keys=True)}`")
    if data.get("environments"):
        lines += ["", "## Entornos de prueba", ""]
        for setup, events in data["environments"].items():
            lines.append(f"**{setup}**")
            lines.extend(f"- {event}" for event in events)
            lines.append("")
    if invalid:
        lines.append("\nEjecución incompleta. Revisá el diagnóstico del job.")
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
        if key in suite_types:
            result["labels"] = [label for label in labels if label["name"] not in ("suite", "parentSuite")]
            result["labels"].append({"name": "suite", "value": f"{key[1]} · {suite_types[key]}"})
            result["labels"] = [label for label in result["labels"] if label["name"] != "arenaVariant"]
            if ratings.get(key[1], {}).get("value"):
                result["labels"].append({"name": "tag", "value": "Severidad: " + ratings[key[1]]["value"]})
            result["parameters"] = [p for p in result.get("parameters", []) if p["name"] != "variant"]
            result["name"] = result["name"].removesuffix(f"[{key[0]}]")
            path.write_text(json.dumps(result))
    if not any((directory / "allure-results").glob("*-result.json")):
        invalid = True
    return int(invalid)


if __name__ == "__main__":
    sys.exit(publish(Path(sys.argv[1] if len(sys.argv) > 1 else "reports")))
