"""Manifest-selected supplemental scan and verified Java artifact checks."""
import json

import allure
import pytest

from arena_artifacts import osv_ids, release_evidence


def test_trivy_advisory(request, trivy_findings):
    matches = trivy_findings.get(request.node.path.stem, [])
    request.node.arena_package_finding = matches
    allure.attach(json.dumps(matches, indent=2), "Trivy", allure.attachment_type.JSON)
    if matches:
        pytest.fail(f"Trivy reportó el CVE en {len(matches)} entrada(s) del escaneo")


def test_verified_maven_advisory(request, jar_hashes, observe_final):
    cve = request.node.path.stem
    evidence = release_evidence(jar_hashes, request.config.arena_maven[cve])
    allure.attach(json.dumps(evidence, indent=2), "JAR bytes and Maven Central release digests",
                  allure.attachment_type.JSON)
    verified = [jar for jar in evidence if jar["sha256"] == jar["upstream_sha256"]]
    for jar in verified:
        if cve in osv_ids(jar["coordinate"], jar["version"]):
            allure.attach(json.dumps(jar, indent=2), "Verified artifact identified in OSV",
                          allure.attachment_type.JSON)
            observe_final(verified_affected_artifact=True)
    if any(jar["upstream_sha256"] and jar["sha256"] != jar["upstream_sha256"] for jar in evidence):
        pytest.skip("Contenido diferente del JAR publicado en Maven Central; requiere revisión del build")
    pytest.skip("Sin evidencia suficiente para determinar la afectación de esta imagen")
