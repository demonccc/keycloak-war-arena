"""Shared pytest suite for per-CVE image advisory manifests."""
import json

import allure
import pytest


def test_image_advisory(request, trivy_findings, observe_final):
    cve = request.node.path.stem
    matches = trivy_findings.get(cve, [])
    if not matches:
        pytest.skip(f"Trivy did not report {cve}; remediation or non-applicability is unverified")
    request.node.arena_package_finding = matches
    allure.attach(json.dumps(matches, indent=2), "Matching package advisories", allure.attachment_type.JSON)
    observe_final(affected_package_reported=bool(matches))
