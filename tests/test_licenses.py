"""Non-vacuous offline tests for validated SPDX expressions, exact-version verification, and scoped expiring exceptions."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from vigillint.parsers import discover_and_parse
from vigillint.registry_intel import RegistryIntelClient
from vigillint.rules_engine import (
    PolicyException,
    VigilPolicy,
    evaluate_scan,
    evaluate_spdx_expression,
    extract_exact_version,
)


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize(
    ("expr", "expected_outcome"),
    [
        ("MIT", "ALLOWED"),
        ("Apache-2.0", "ALLOWED"),
        ("BSD-3-Clause", "ALLOWED"),
        ("MIT OR GPL-3.0-only", "ALLOWED"),
        ("(Apache-2.0 OR MIT) AND BSD-3-Clause", "ALLOWED"),
        ("MIT AND GPL-3.0-only", "BLOCKED"),
        ("GPL-3.0-only", "BLOCKED"),
        ("GPL-3.0-or-later", "BLOCKED"),
        ("AGPL-3.0-only", "BLOCKED"),
        ("LGPL-3.0-or-later", "BLOCKED"),
        ("SSPL-1.0", "BLOCKED"),
        ("GPL-3.0-only WITH Classpath-exception-2.0", "BLOCKED"),
        ("MIT WITH Unknown-Restriction-1.0", "UNKNOWN"),  # WITH exception must NOT be silently discarded
        ("MIT-custom-malicious", "UNKNOWN"),  # Exact allowlist match only (no prefix promotion)
        ("Apache-2.0-modified", "UNKNOWN"),  # Exact allowlist match only
        ("(MIT", "UNKNOWN"),  # Unclosed parenthesis rejected
        ("MIT OR", "UNKNOWN"),  # Trailing operator rejected
        ("GNU General Public License v3 (GPLv3)", "BLOCKED"),
        ("Custom-Proprietary-1.0", "UNKNOWN"),
        ("", "UNKNOWN"),
    ],
)
def test_spdx_boolean_policy_outcomes(expr: str, expected_outcome: str) -> None:
    policy = VigilPolicy()
    outcome, _ = evaluate_spdx_expression(
        expr,
        allowed_licenses=policy.allowed_licenses,
        blocked_licenses=policy.blocked_licenses,
    )
    assert outcome == expected_outcome


def _version_disagreement_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        # Latest 2.0.0 relicensed to GPL-3.0-only, while pinned 1.0.0 is MIT
        if url.endswith("/pypi/relicensed-pkg/json"):
            return httpx.Response(
                200,
                json={
                    "info": {"name": "relicensed-pkg", "version": "2.0.0", "license_expression": "GPL-3.0-only"},
                    "releases": {
                        "1.0.0": [{"upload_time_iso_8601": _iso_days_ago(600)}],
                        "2.0.0": [{"upload_time_iso_8601": _iso_days_ago(50)}],
                    },
                },
            )
        if url.endswith("/pypi/relicensed-pkg/1.0.0/json"):
            return httpx.Response(
                200,
                json={"info": {"name": "relicensed-pkg", "version": "1.0.0", "license_expression": "MIT"}},
            )

        # Pinned 0.5.0 missing on PyPI (404) while latest 2.0.0 is MIT -> MUST NOT fall back to latest!
        if url.endswith("/pypi/missing-ver-pkg/json"):
            return httpx.Response(
                200,
                json={
                    "info": {"name": "missing-ver-pkg", "version": "2.0.0", "license_expression": "MIT"},
                    "releases": {"2.0.0": [{"upload_time_iso_8601": _iso_days_ago(400)}]},
                },
            )
        if url.endswith("/pypi/missing-ver-pkg/0.5.0/json"):
            return httpx.Response(404, json={"message": "Not Found"})

        if url.endswith("/pypi/dual-or-pkg/json"):
            return httpx.Response(
                200,
                json={
                    "info": {"name": "dual-or-pkg", "version": "1.0.0", "license_expression": "MIT OR GPL-3.0-only"},
                    "releases": {
                        "0.9.0": [{"upload_time_iso_8601": _iso_days_ago(400)}],
                        "1.0.0": [{"upload_time_iso_8601": _iso_days_ago(100)}],
                    },
                },
            )
        if url.endswith("/pypi/dual-and-pkg/json"):
            return httpx.Response(
                200,
                json={
                    "info": {"name": "dual-and-pkg", "version": "1.0.0", "license_expression": "MIT AND GPL-3.0-only"},
                    "releases": {
                        "0.9.0": [{"upload_time_iso_8601": _iso_days_ago(400)}],
                        "1.0.0": [{"upload_time_iso_8601": _iso_days_ago(100)}],
                    },
                },
            )

        if "registry.npmjs.org/npm-relicensed" in url:
            return httpx.Response(
                200,
                json={
                    "name": "npm-relicensed",
                    "license": "SSPL-1.0",
                    "dist-tags": {"latest": "2.0.0"},
                    "time": {"created": _iso_days_ago(500)},
                    "versions": {
                        "1.0.0": {"name": "npm-relicensed", "version": "1.0.0", "license": "MIT"},
                        "2.0.0": {"name": "npm-relicensed", "version": "2.0.0", "license": "SSPL-1.0"},
                    },
                },
            )

        return httpx.Response(404, json={"error": "Not found"})

    return httpx.MockTransport(handler)


def test_version_specific_license_and_missing_exact_version_never_falls_back(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "commercial-app"
version = "0.1.0"
dependencies = [
  "relicensed-pkg==1.0.0",
  "missing-ver-pkg==0.5.0",
  "dual-or-pkg==1.0.0",
  "dual-and-pkg==1.0.0",
]
""",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        """
{
  "name": "commercial-web",
  "dependencies": {
    "npm-relicensed": "1.0.0"
  }
}
""",
        encoding="utf-8",
    )

    parse_res = discover_and_parse(tmp_path)
    assert len(parse_res.dependencies) == 5

    cache_dir = tmp_path / "cache"
    client = RegistryIntelClient(
        cache_dir=cache_dir,
        use_cache=True,
        transport=_version_disagreement_transport(),
    )
    meta = asyncio.run(
        client.fetch_many(
            [(d.ecosystem, d.normalized_name, extract_exact_version(d)) for d in parse_res.dependencies]
        )
    )

    # Missing exact version MUST NOT fall back to latest MIT and MUST NOT be cached under @0.5.0
    miss = meta[("pypi", "missing-ver-pkg", "0.5.0")]
    assert miss.version_verified is False
    assert miss.license_name is None
    assert miss.error == "VERSION_NOT_FOUND"
    assert client.cache is not None
    assert client.cache.get("pypi", "missing-ver-pkg", exact_version="0.5.0") is None

    report = evaluate_scan(
        project_name="commercial-app",
        dependencies=parse_res.dependencies,
        registry_metadata=meta,
        code_findings=[],
        files_scanned=0,
        policy=VigilPolicy(),
    )

    lic_tuples = {(f.rule_id, f.target, f.severity) for f in report.findings if f.category == "LICENSE"}
    assert lic_tuples == {("VL-LIC-001", "pypi:dual-and-pkg", "HIGH")}
    assert any("missing-ver-pkg" in g and "VERSION_NOT_FOUND" in g for g in report.coverage_gaps)
    assert report.gate_passed is False


def test_scoped_expiring_policy_exceptions_do_not_blanket_bypass(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("dual-and-pkg==1.0.0\n", encoding="utf-8")
    parse_res = discover_and_parse(tmp_path)

    client = RegistryIntelClient(
        cache_dir=tmp_path,
        use_cache=False,
        transport=_version_disagreement_transport(),
    )
    meta = asyncio.run(
        client.fetch_many(
            [(d.ecosystem, d.normalized_name, extract_exact_version(d)) for d in parse_res.dependencies]
        )
    )

    wrong_rule_policy = VigilPolicy(
        exceptions=[
            PolicyException(
                ecosystem="pypi",
                name="dual-and-pkg",
                rule_id="VL-PIN-001",
                version="1.0.0",
                expires_on="2099-12-31",
            )
        ]
    )
    r1 = evaluate_scan("app", parse_res.dependencies, meta, [], 0, wrong_rule_policy)
    assert any(f.rule_id == "VL-LIC-001" for f in r1.findings)

    expired_policy = VigilPolicy(
        exceptions=[
            PolicyException(
                ecosystem="pypi",
                name="dual-and-pkg",
                rule_id="VL-LIC-001",
                version="1.0.0",
                expires_on="2020-01-01",
            )
        ]
    )
    r2 = evaluate_scan("app", parse_res.dependencies, meta, [], 0, expired_policy)
    assert any(f.rule_id == "VL-LIC-001" for f in r2.findings)

    active_policy = VigilPolicy(
        exceptions=[
            PolicyException(
                ecosystem="pypi",
                name="dual-and-pkg",
                rule_id="VL-LIC-001",
                version="1.0.0",
                expires_on="2099-12-31",
            )
        ]
    )
    r3 = evaluate_scan("app", parse_res.dependencies, meta, [], 0, active_policy)
    assert not any(f.rule_id == "VL-LIC-001" for f in r3.findings)
    assert r3.gate_passed is True


def test_spdx_no_substring_legacy_alias_and_explicit_blocked_with_pair() -> None:
    policy = VigilPolicy(
        allowed_licenses=["MIT"],
        blocked_licenses=["GPL-3.0", "MIT WITH Evil-Restriction"],
    )
    # Substring containing "MIT License" must NOT be silently promoted to MIT
    outcome_sub, _ = evaluate_spdx_expression(
        "MIT License with additional proprietary commercial restrictions",
        allowed_licenses=policy.allowed_licenses,
        blocked_licenses=policy.blocked_licenses,
    )
    assert outcome_sub == "UNKNOWN"

    # Explicit blocked LICENSE WITH EXCEPTION pair must be BLOCKED
    outcome_pair, matched = evaluate_spdx_expression(
        "MIT WITH Evil-Restriction",
        allowed_licenses=policy.allowed_licenses,
        blocked_licenses=policy.blocked_licenses,
    )
    assert outcome_pair == "BLOCKED"
    assert matched == "MIT WITH Evil-Restriction"
