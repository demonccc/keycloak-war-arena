"""Classify evidence independently of pytest's shared failure/error exit code."""
import html
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

MARK = {"PASS": "✅", "FAIL": "❌"}


def impact(tests):
    if not tests:
        return "Sin determinar · falta prueba específica"
    if any(test.get("partial") for test in tests):
        return "Sin determinar · cobertura funcional parcial"
    states = {test["status"] for test in tests}
    for test in tests:
        if test["status"] == "FAIL" and test.get("observed") is not None:
            return "❌ Afecta según el control"
    if states == {"PASS"}:
        return "✅ No afecta según los controles ejecutados"
    if all("Source check skipped:" in t["message"] for t in tests):
        return "No corresponde · requiere código"
    if any("Image build failed:" in t["message"] for t in tests):
        return "Sin evaluar · falló el build"
    if "ERROR" in states:
        return "Sin determinar · error de ejecución"
    return "Sin determinar"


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
                  "", "| CVE | Comprobación | Resultado del test | Trivy | Afectación del CVE |",
                  "|---|---|:---:|:---:|---|"])
    details = []
    verdicts = {}
    modes = {"image": "Imagen", "source": "Código", "runtime": "Keycloak en ejecución"}
    for key, tests in sorted(groups.items()):
        _, cve = key
        primary = [test for test in tests if not test.get("supplemental")]
        scanner = next((test for test in tests if test.get("supplemental")), None)
        badge = "—"
        if scanner:
            badge = "⚠️"
            if "packages" in scanner and scanner["status"] in ("PASS", "FAIL"):
                badge = "❌" if scanner["packages"] else "✅"
        verdicts[key] = impact(primary)
        details.extend([f"\n### {cve}", ""])
        if scanner:
            details.append(f"- Trivy {badge} · {html.escape(scanner['message'][:500])}")
            for pkg in scanner.get("packages", []):
                details.append(f"  - `{pkg['PkgName']}` · {pkg['InstalledVersion']} · corrección {pkg.get('FixedVersion') or 'sin dato'}")
        if not primary:
            lines.append(f"| {cve} | Prueba específica pendiente | | {badge} | {verdicts[key]} |")
        for test in primary:
            state = test["status"]
            invalid |= state == "NOT RUN"
            name = test["name"].removesuffix(f"[{key[0]}]")
            mark = MARK.get(state, "")
            lines.append(f"| {cve} | {modes.get(test.get('execution'), '')} · `{name}` | {mark} | {badge} | {verdicts[key]} |")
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
        if key in verdicts:
            result["labels"] = [label for label in labels if label["name"] not in ("suite", "parentSuite")]
            result["labels"].append({"name": "suite", "value": f"{key[1]} · {verdicts[key]}"})
            result["labels"] = [label for label in result["labels"] if label["name"] != "arenaVariant"]
            result["parameters"] = [p for p in result.get("parameters", []) if p["name"] != "variant"]
            result["name"] = result["name"].removesuffix(f"[{key[0]}]")
            path.write_text(json.dumps(result))
    if not any((directory / "allure-results").glob("*-result.json")):
        invalid = True
    return int(invalid)


if __name__ == "__main__":
    sys.exit(publish(Path(sys.argv[1] if len(sys.argv) > 1 else "reports")))
