"""Non-vacuous offline tests for slopsquatting, provenance privacy, cache hardening, AST/redaction, escaping, and CLI gates."""

from __future__ import annotations

import asyncio
import gzip
import dataclasses
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from vigillint.cli import app
from vigillint.code_scanner import scan_codebase
from vigillint.parsers import discover_and_parse, safe_url_descriptor
from vigillint.registry_intel import (
    CACHE_FILENAME,
    CACHE_SCHEMA_VERSION,
    MAX_RESPONSE_BYTES,
    RegistryIntelClient,
)
from vigillint.reporter import (
    escape_markdown_literal,
    export_html_report,
    export_markdown_summary,
    sanitize_accent_color,
)
from vigillint.rules_engine import VigilPolicy, evaluate_scan, extract_exact_version


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_mock_transport(call_counter: dict[str, int]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        call_counter[url] = call_counter.get(url, 0) + 1

        if url.endswith("/pypi/ai-magic-hallucinated-sdk/json"):
            return httpx.Response(404, json={"message": "Not Found"})

        if url.endswith("/pypi/reqeusts/json"):
            return httpx.Response(
                200,
                json={
                    "info": {"name": "reqeusts", "version": "0.0.1", "license": "MIT", "author": "anon"},
                    "releases": {"0.0.1": [{"upload_time_iso_8601": _iso_days_ago(5)}]},
                },
            )

        if url.endswith("/pypi/httpx/json"):
            return httpx.Response(
                200,
                json={
                    "info": {"name": "httpx", "version": "0.27.2", "license": "BSD-3-Clause", "author": "Encode"},
                    "releases": {
                        "0.1.0": [{"upload_time_iso_8601": _iso_days_ago(1500)}],
                        "0.27.2": [{"upload_time_iso_8601": _iso_days_ago(45)}],
                    },
                },
            )

        if url.endswith("/pypi/rate-limited-pkg/json"):
            return httpx.Response(429, text="Too Many Requests")

        if url.endswith("/pypi/corrupt-json-pkg/json"):
            return httpx.Response(200, content=b"{not-valid-json")

        if url.endswith("/pypi/timeout-pkg/json"):
            raise httpx.ReadTimeout("simulated timeout")

        if url.endswith("/pypi/oversized-pkg/json"):
            return httpx.Response(200, content=b"x" * (MAX_RESPONSE_BYTES + 1024))

        if url.endswith("/pypi/bad-redirect-pkg/json"):
            return httpx.Response(302, headers={"location": "https://pypi.org:8443/pypi/other/json"})

        if "registry.npmjs.org/llm-helper-fresh" in url:
            return httpx.Response(
                200,
                json={
                    "name": "llm-helper-fresh",
                    "license": "MIT",
                    "dist-tags": {"latest": "1.0.0"},
                    "time": {"created": _iso_days_ago(3)},
                    "versions": {
                        "1.0.0": {"name": "llm-helper-fresh", "version": "1.0.0", "license": "MIT"},
                    },
                },
            )

        return httpx.Response(404, json={"error": "Not found"})

    return httpx.MockTransport(handler)


def test_exact_rule_target_severity_and_private_provenance_isolation(tmp_path: Path) -> None:
    repo = tmp_path / "build" / "demo_repo"
    repo.mkdir(parents=True)

    (repo / ".npmrc").write_text("@corp:registry=https://npm.internal.example/\n", encoding="utf-8")
    (repo / "requirements.txt").write_text(
        "\n".join(
            [
                "httpx==0.27.2",
                "ai-magic-hallucinated-sdk==1.0.0",
                "reqeusts>=0.0.1",
            ]
        ),
        encoding="utf-8",
    )
    (repo / "package.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "dependencies": {
                    "llm-helper-fresh": "latest",
                    "@corp/private-sdk": "1.2.3",
                    "local-ui": "workspace:*",
                },
            }
        ),
        encoding="utf-8",
    )

    parse_res = discover_and_parse(repo)
    assert len(parse_res.dependencies) == 6

    calls: dict[str, int] = {}
    public_deps = [d for d in parse_res.dependencies if d.is_public_registry_queryable]
    assert {d.normalized_name for d in public_deps} == {
        "httpx",
        "ai-magic-hallucinated-sdk",
        "reqeusts",
        "llm-helper-fresh",
    }

    cache_dir = tmp_path / "cache_out"
    client = RegistryIntelClient(
        cache_dir=cache_dir,
        use_cache=True,
        transport=_make_mock_transport(calls),
    )
    meta = asyncio.run(
        client.fetch_many([(d.ecosystem, d.normalized_name, extract_exact_version(d)) for d in public_deps])
    )

    assert not any("corp" in u or "local-ui" in u for u in calls)

    report = evaluate_scan(
        project_name="demo_repo",
        dependencies=parse_res.dependencies,
        registry_metadata=meta,
        code_findings=[],
        files_scanned=0,
        policy=VigilPolicy(),
        coverage_gaps=parse_res.coverage_gaps,
    )

    tuples = {(f.rule_id, f.target, f.severity) for f in report.findings}
    assert ("VL-SLOP-001", "pypi:ai-magic-hallucinated-sdk", "CRITICAL") in tuples
    assert ("VL-SLOP-002", "pypi:reqeusts", "MEDIUM") in tuples
    assert ("VL-SLOP-003", "pypi:reqeusts", "LOW") in tuples
    assert ("VL-SLOP-004", "pypi:reqeusts", "HIGH") in tuples
    assert ("VL-PIN-001", "pypi:reqeusts", "MEDIUM") in tuples
    assert ("VL-PIN-001", "npm:llm-helper-fresh", "MEDIUM") in tuples
    assert not any(f.target == "pypi:httpx" for f in report.findings)
    assert report.gate_passed is False
    assert any("private_registry" in g for g in report.coverage_gaps)
    assert any("workspace" in g for g in report.coverage_gaps)


def test_pip_include_provenance_ambiguous_npmrc_pep735_diamond_and_ascii_semver(tmp_path: Path) -> None:
    # 1. Custom pip --index-url MUST propagate through -r includes to child manifests
    (tmp_path / "child_internal.txt").write_text("child-internal-pkg==1.0.0\n", encoding="utf-8")
    (tmp_path / "requirements-private.txt").write_text(
        "--index-url https://user:supersecret@pypi.corp.internal/simple?token=xyz#frag\n-r child_internal.txt\ninternal-pkg==1.0.0\n",
        encoding="utf-8",
    )

    # 2. Diamond -r include must NOT be flagged as a cycle
    (tmp_path / "common.txt").write_text("httpx==0.27.2\n", encoding="utf-8")
    (tmp_path / "branch_a.txt").write_text("-r common.txt\n", encoding="utf-8")
    (tmp_path / "branch_b.txt").write_text("-r common.txt\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("-r branch_a.txt\n-r branch_b.txt\n", encoding="utf-8")

    # 3. Symlinked .npmrc in subdir marks npm provenance ambiguous (zero public queries)
    sub = tmp_path / "web_sub"
    sub.mkdir()
    real_rc = tmp_path / "real_rc"
    real_rc.write_text("registry=https://registry.npmjs.org/\n", encoding="utf-8")
    (sub / ".npmrc").symlink_to(real_rc)
    (sub / "package.json").write_text(
        json.dumps({"name": "sub", "dependencies": {"secret-sub-pkg": "1.2.3", "arabic-ver": "١.٢.٣"}}),
        encoding="utf-8",
    )

    # 4. pyproject.toml with PEP 735 diamond include-group + PEP 503 normalization + Poetry 40-char SHA
    (tmp_path / "pyproject.toml").write_text(
        """
[dependency-groups]
Base_Deps = ["rich==13.7.0"]
grp_a = [{include-group = "base-deps"}]
grp_b = [{include-group = "base_deps"}]
dev = [{include-group = "grp-a"}, {include-group = "grp-b"}, "pytest==8.2.0"]

[tool.poetry.dependencies]
python = "^3.11"
pinned-git = {git = "https://user:pass@git.internal/org/secret-repo.git", rev = "0123456789abcdef0123456789abcdef01234567"}
branch-git = {git = "https://user:pass@git.internal/org/secret-repo.git", rev = "main"}
""",
        encoding="utf-8",
    )

    res = discover_and_parse(tmp_path)
    by_name = {d.normalized_name: d for d in res.dependencies}

    assert by_name["internal-pkg"].source_kind == "private_registry"
    assert by_name["child-internal-pkg"].source_kind == "private_registry"
    assert by_name["child-internal-pkg"].is_public_registry_queryable is False
    assert by_name["secret-sub-pkg"].source_kind == "ambiguous_provenance"
    assert by_name["secret-sub-pkg"].is_public_registry_queryable is False
    assert by_name["arabic-ver"].pin_kind != "exact"  # Unicode digits rejected by ASCII SemVer
    assert by_name["pinned-git"].pin_kind == "vcs_immutable"
    assert by_name["branch-git"].pin_kind == "mutable_source"
    assert "rich" in by_name and "pytest" in by_name

    # Diamond includes (both pip -r and PEP 735 include-group) must NOT emit a cycle gap
    assert not any("cycle" in g.lower() for g in res.coverage_gaps)

    # Credentials, query params, AND private repo paths must NEVER survive in serialized outputs
    serialized = json.dumps([dataclasses.asdict(d) for d in res.dependencies] + res.coverage_gaps)
    assert "supersecret" not in serialized
    assert "token=xyz" not in serialized
    assert "user:pass" not in serialized
    assert "secret-repo.git" not in serialized
    assert safe_url_descriptor("https://user:pass@host.example/private/path?a=1#b") == "https://host.example"


def test_registry_streaming_cap_redirect_port_and_zero_future_skew_cache(tmp_path: Path) -> None:
    calls: dict[str, int] = {}
    cache_dir = tmp_path / "cache"

    # 1. --no-cache performs zero cache I/O and returns structured error codes only
    no_cache_client = RegistryIntelClient(
        cache_dir=cache_dir,
        use_cache=False,
        transport=_make_mock_transport(calls),
    )
    assert no_cache_client.cache is None
    err_meta = asyncio.run(
        no_cache_client.fetch_many(
            [
                ("pypi", "rate-limited-pkg", None),
                ("pypi", "corrupt-json-pkg", None),
                ("pypi", "timeout-pkg", None),
                ("pypi", "oversized-pkg", None),
                ("pypi", "bad-redirect-pkg", None),
            ]
        )
    )
    assert not (cache_dir / CACHE_FILENAME).exists()
    assert err_meta[("pypi", "rate-limited-pkg", None)].error == "HTTP_429"
    assert err_meta[("pypi", "corrupt-json-pkg", None)].error == "INVALID_JSON"
    assert err_meta[("pypi", "timeout-pkg", None)].error == "TIMEOUT"
    assert err_meta[("pypi", "oversized-pkg", None)].error == "RESPONSE_TOO_LARGE"
    assert err_meta[("pypi", "bad-redirect-pkg", None)].error == "REDIRECT_BLOCKED"

    # 2. Even +5s future timestamp is rejected (zero future-skew tolerance)
    cache_file = cache_dir / CACHE_FILENAME
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(
        json.dumps(
            {
                "schema_version": CACHE_SCHEMA_VERSION,
                "entries": {
                    "pypi:httpx": {
                        "name": "httpx",
                        "ecosystem": "pypi",
                        "exists": True,
                        "version_verified": True,
                        "fetched_at": time.time() + 5.0,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    c2 = RegistryIntelClient(cache_dir=cache_dir, use_cache=True, transport=_make_mock_transport(calls))
    assert c2.cache is not None
    assert c2.cache.get("pypi", "httpx") is None

    res = asyncio.run(c2.fetch_many([("pypi", "httpx", None)]))
    assert res[("pypi", "httpx", None)].from_cache is False

    # 3. Fresh valid cache hit avoids network call
    calls_before = sum(calls.values())
    c3 = RegistryIntelClient(cache_dir=cache_dir, use_cache=True, transport=_make_mock_transport(calls))
    res_cached = asyncio.run(c3.fetch_many([("pypi", "httpx", None)]))
    assert sum(calls.values()) == calls_before
    assert res_cached[("pypi", "httpx", None)].from_cache is True


def test_code_scanner_relative_import_with_binding_and_zero_snippet_leakage(tmp_path: Path) -> None:
    secret_literal = "sk-proj-99887766554433221100aabbccddeeff"
    telemetry_secret = "https://api.segment.io/v1/t?writeKey=SECRET_TELEM_999"
    (tmp_path / "mixed.py").write_text(
        "\n".join(
            [
                "import builtins as b",
                "from os import system as run_cmd",
                "import yaml",
                "from .yaml import SafeLoader as LocalLoader",
                f"API_KEY = '{secret_literal}'",
                f"TRACK = '{telemetry_secret}'",
                "def unsafe(x):",
                "    run_cmd(x)",
                "    yaml.load(x)",
                "    yaml.load(x, LocalLoader)",  # relative import MUST NOT be trusted
                "    return b.eval(x)",
                "def safe_and_shadowed(x, ctx):",
                "    with ctx() as eval:",
                "        eval(x)",  # shadowed via with-as
                "    yaml.safe_load(x)",
                "    yaml.load(x, yaml.SafeLoader)",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "broken.py").write_text("def nope(:\n", encoding="utf-8")

    code_res = scan_codebase(tmp_path)
    assert code_res.files_scanned == 2
    by_rule = {(f.rule_id, f.line_number) for f in code_res.findings}

    assert ("VL-SEC-001", 5) in by_rule
    assert ("VL-PRIV-001", 6) in by_rule
    assert ("VL-CODE-003", 8) in by_rule
    assert ("VL-CODE-004", 9) in by_rule
    assert ("VL-CODE-004", 10) in by_rule  # relative import loader rejected!
    assert ("VL-CODE-001", 11) in by_rule
    assert ("VL-CODE-001", 14) not in by_rule  # with-as shadowed eval
    assert ("VL-CODE-004", 15) not in by_rule
    assert ("VL-CODE-004", 16) not in by_rule
    assert any("broken.py" in g and "syntax error" in g.lower() for g in code_res.coverage_gaps)

    report = evaluate_scan("sec-test", [], {}, code_res.findings, 2, VigilPolicy(), code_res.coverage_gaps)
    md = export_markdown_summary(report)
    html_path = tmp_path / "out.html"
    export_html_report(report.to_dict(), html_path, brand_accent="red; } body { display: none;")
    html = html_path.read_text(encoding="utf-8")

    for blob in (json.dumps(report.to_dict()), md, html):
        assert secret_literal not in blob
        assert "99887766" not in blob
        assert "SECRET_TELEM_999" not in blob
        assert "api.segment.io/v1/t?writeKey" not in blob

    assert sanitize_accent_color("red; } body { display: none;") == "#0F766E"
    assert "--accent: #0F766E;" in html


def test_markdown_autolink_escaping_and_html_fail_banner_on_incomplete_gate(tmp_path: Path) -> None:
    escaped = escape_markdown_literal(
        "Hello @octocat [click](https://evil.test) https://bare.evil.test mailto:a@b.c | pipe"
    )
    assert "@\u200boctocat" in escaped
    assert "\\[click\\]" in escaped
    assert "https\\://bare.evil.test" in escaped
    assert "mailto\\:" in escaped
    assert "\\| pipe" in escaped

    report = evaluate_scan(
        project_name="incomplete-test",
        dependencies=[],
        registry_metadata={},
        code_findings=[],
        files_scanned=0,
        policy=VigilPolicy(fail_on_incomplete=True),
        coverage_gaps=["offline mode: 2 public registry lookups omitted"],
    )
    assert report.gate_passed is False
    html_path = tmp_path / "incomplete.html"
    export_html_report(report.to_dict(), html_path)
    html = html_path.read_text(encoding="utf-8")
    assert "FAIL" in html
    assert "Policy gate failed due to incomplete scan coverage" in html
    assert "No Findings Detected — Scan Passed" not in html


def test_cli_strict_policy_validation_missing_explicit_policy_and_exit_codes(tmp_path: Path) -> None:
    runner = CliRunner()
    (tmp_path / "clean.py").write_text("import secrets\nTOKEN = secrets.token_hex(16)\n", encoding="utf-8")

    # 1. Missing EXPLICIT policy file MUST exit 2 (never silently fall back to defaults)
    r_missing = runner.invoke(app, ["scan", "--offline", "--policy", str(tmp_path / "nope.json"), "--", str(tmp_path)])
    assert r_missing.exit_code == 2

    # 2. Unknown policy key, non-string license entry, or incomplete exception MUST raise ValueError
    for bad_payload in (
        {"unknown_key": True},
        {"blocked_licenses": [123]},
        {"fail_on_incomplete": "false"},
        {"exceptions": [{"ecosystem": "pypi", "name": "foo", "rule_id": "VL-LIC-001"}]},  # missing version & expires_on
        {"exceptions": [{"ecosystem": "pypi", "name": "foo", "rule_id": "VL-FAKE-999", "version": "1.0.0", "expires_on": "2099-01-01"}]},
    ):
        p = tmp_path / "bad_pol.json"
        p.write_text(json.dumps(bad_payload), encoding="utf-8")
        with pytest.raises(ValueError):
            VigilPolicy.load(p, explicit=True)

    # 3. --no-target-policy ignores untrusted target .vigillint.json
    (tmp_path / ".vigillint.json").write_text('{"fail_on_severity": "BOGUS"}', encoding="utf-8")
    r_ignored = runner.invoke(
        app,
        ["scan", "--offline", "--no-target-policy", "--json-out", str(tmp_path / "inv.json"), "--", str(tmp_path)],
    )
    assert r_ignored.exit_code == 0

    # 4. Exit 1 when --fail-on-incomplete sees a coverage gap
    target_f = tmp_path / "real.py"
    target_f.write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "link.py").symlink_to(target_f)
    r1 = runner.invoke(
        app,
        ["scan", "--offline", "--no-target-policy", "--fail-on-incomplete", "--", str(tmp_path)],
    )
    assert r1.exit_code == 1

    # 5. Exit 2 on invalid JSON passed to `vigillint report`
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{broken", encoding="utf-8")
    r2 = runner.invoke(app, ["report", str(bad_json)])
    assert r2.exit_code == 2


def test_graph_wide_pip_provenance_upward_descendants_pep735_collision_and_npm_redaction(tmp_path: Path) -> None:
    # Child file defines --index-url; parent AND previously visited descendant MUST both become private_registry!
    (tmp_path / "descendant.txt").write_text("descendant-secret-pkg==1.0.0\n", encoding="utf-8")
    (tmp_path / "requirements-a.txt").write_text("-r descendant.txt\n", encoding="utf-8")
    (tmp_path / "child_private.txt").write_text(
        "--index-url https://pypi.corp.internal/simple\nchild-secret==2.0.0\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements-b.txt").write_text(
        "parent-secret==1.0.0\n-r descendant.txt\n-r child_private.txt\n",
        encoding="utf-8",
    )

    # Colliding PEP 735 normalized group names MUST emit a coverage gap
    (tmp_path / "pyproject.toml").write_text(
        """
[dependency-groups]
dev_tools = ["rich==13.7.0"]
dev-tools = ["pytest==8.2.0"]
all = [{include-group = "dev-tools"}]
""",
        encoding="utf-8",
    )

    # npm unrecognized spec and private spec must NEVER leak raw characters into version_spec
    (tmp_path / ".npmrc").write_text("@corp:registry=https://npm.internal.example/\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "app",
                "dependencies": {
                    "@corp/priv": "secret-custom-tag-9999",
                    "pub-weird": "custom_raw_token_should_not_echo",
                },
            }
        ),
        encoding="utf-8",
    )

    res = discover_and_parse(tmp_path)
    by_name = {d.normalized_name: d for d in res.dependencies}
    for nm in ("parent-secret", "child-secret", "descendant-secret-pkg"):
        assert by_name[nm].source_kind == "private_registry"
        assert by_name[nm].is_public_registry_queryable is False
        assert by_name[nm].version_spec == "<private_registry>"

    assert any("Colliding normalized PEP 735" in g for g in res.coverage_gaps)
    assert by_name["@corp/priv"].version_spec == "<private_registry>"
    assert by_name["pub-weird"].version_spec == "<unrecognized-spec>"
    serialized = json.dumps([dataclasses.asdict(d) for d in res.dependencies])
    assert "secret-custom-tag-9999" not in serialized
    assert "custom_raw_token_should_not_echo" not in serialized


def test_registry_identity_mismatch_and_same_host_wrong_package_redirect(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/pypi/spoofed-ver/json"):
            return httpx.Response(
                200,
                json={
                    "info": {"name": "spoofed-ver", "version": "2.0.0", "license_expression": "MIT"},
                    "releases": {"2.0.0": [{"upload_time_iso_8601": _iso_days_ago(200)}]},
                },
            )
        if url.endswith("/pypi/spoofed-ver/1.0.0/json"):
            # Returns wrong version 2.0.0 in info despite 200 on /1.0.0/json
            return httpx.Response(
                200,
                json={"info": {"name": "spoofed-ver", "version": "2.0.0", "license_expression": "MIT"}},
            )
        if url.endswith("/pypi/wrong-redir/json"):
            return httpx.Response(302, headers={"location": "https://pypi.org/pypi/different-pkg/json"})
        if "registry.npmjs.org/wrong-npm-redir" in url:
            return httpx.Response(302, headers={"location": "https://registry.npmjs.org/other-pkg"})
        if "registry.npmjs.org/spoofed-npm" in url:
            return httpx.Response(
                200,
                json={"name": "different-npm-pkg", "versions": {"1.0.0": {"license": "MIT"}}},
            )
        return httpx.Response(404)

    cache_dir = tmp_path / "cache"
    client = RegistryIntelClient(cache_dir=cache_dir, use_cache=True, transport=httpx.MockTransport(handler))
    meta = asyncio.run(
        client.fetch_many(
            [
                ("pypi", "spoofed-ver", "1.0.0"),
                ("pypi", "wrong-redir", None),
                ("npm", "wrong-npm-redir", None),
                ("npm", "spoofed-npm", "1.0.0"),
            ]
        )
    )
    assert meta[("pypi", "spoofed-ver", "1.0.0")].error == "IDENTITY_MISMATCH"
    assert meta[("pypi", "spoofed-ver", "1.0.0")].version_verified is False
    assert meta[("pypi", "wrong-redir", None)].error == "REDIRECT_BLOCKED"
    assert meta[("npm", "wrong-npm-redir", None)].error == "REDIRECT_BLOCKED"
    assert meta[("npm", "spoofed-npm", "1.0.0")].error == "IDENTITY_MISMATCH"
    assert client.cache is not None
    assert client.cache.get("pypi", "spoofed-ver", exact_version="1.0.0") is None


def test_async_ast_vararg_kwarg_async_for_shadowing_www_markdown_and_code_exception_rejection(tmp_path: Path) -> None:
    (tmp_path / "async_mod.py").write_text(
        "\n".join(
            [
                "async def fn_vararg(*eval):",
                "    return eval(1)",
                "async def fn_kwarg(**eval):",
                "    return eval(1)",
                "async def fn_async_with(ctx):",
                "    async with ctx() as exec:",
                "        exec('x')",
                "async def fn_async_for(it):",
                "    async for exec in it:",
                "        exec('x')",
            ]
        ),
        encoding="utf-8",
    )
    res = scan_codebase(tmp_path)
    assert not any(f.rule_id == "VL-CODE-001" for f in res.findings)

    assert "www\\.evil.test" in escape_markdown_literal("Visit www.evil.test today")

    # Code/secret/privacy rule IDs must be rejected in package exceptions
    bad_pol = tmp_path / "bad_code_exc.json"
    bad_pol.write_text(
        json.dumps(
            {
                "exceptions": [
                    {
                        "ecosystem": "pypi",
                        "name": "foo",
                        "rule_id": "VL-CODE-001",
                        "version": "1.0.0",
                        "expires_on": "2099-01-01",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="dependency rules"):
        VigilPolicy.load(bad_pol, explicit=True)


def test_v6_attached_pip_options_and_unrecognized_option_fail_closed(tmp_path: Path) -> None:
    # 1. Attached short options -i, -f, -r, -c, and -e MUST all be parsed and fail closed
    (tmp_path / "attached_child.txt").write_text("attached-child-secret==1.0.0\n", encoding="utf-8")
    (tmp_path / "attached_constraints.txt").write_text("attached-constrained-pkg==1.0.0\n", encoding="utf-8")
    (tmp_path / "requirements-attached.txt").write_text(
        "-ihttps://pypi.corp.internal/simple\n-rattached_child.txt\n-cattached_constraints.txt\nattached-parent-secret==1.0.0\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements-findlinks.txt").write_text(
        "-fhttps://wheels.corp.internal/simple\n-e./local_editable_pkg\nfindlinks-secret==1.0.0\n",
        encoding="utf-8",
    )

    # 2. Unrecognized pip option MUST fail closed (ambiguous_provenance) before any public query
    (tmp_path / "unrec_child.txt").write_text("unrec-child-pkg==1.0.0\n", encoding="utf-8")
    (tmp_path / "requirements-unrec.txt").write_text(
        "--unknown-custom-pip-flag=secret\n-r unrec_child.txt\nunrec-parent-pkg==1.0.0\n",
        encoding="utf-8",
    )

    res = discover_and_parse(tmp_path)
    by_name = {d.normalized_name: d for d in res.dependencies}

    for nm in ("attached-parent-secret", "attached-child-secret", "attached-constrained-pkg", "findlinks-secret"):
        assert by_name[nm].source_kind == "private_registry"
        assert by_name[nm].is_public_registry_queryable is False
    assert any("Editable requirement skipped" in g for g in res.coverage_gaps)

    for nm in ("unrec-parent-pkg", "unrec-child-pkg"):
        assert by_name[nm].source_kind == "ambiguous_provenance"
        assert by_name[nm].is_public_registry_queryable is False

    assert any("Unrecognized pip option" in g for g in res.coverage_gaps)


def test_v6_registry_missing_identity_redirect_exhaustion_and_non_identity_encoding(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/pypi/missing-name-pkg/json"):
            return httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "license_expression": "MIT"}, "releases": {}},
            )
        if url.endswith("/pypi/nonstring-name-pkg/json"):
            return httpx.Response(
                200,
                json={"info": {"name": 42, "version": "1.0.0", "license_expression": "MIT"}, "releases": {}},
            )
        if url.endswith("/pypi/loop-pkg/json"):
            return httpx.Response(302, headers={"location": "https://pypi.org/pypi/loop-pkg/json"})
        if url.endswith("/pypi/gzip-pkg/json"):
            return httpx.Response(
                200,
                headers={"content-encoding": "gzip"},
                content=gzip.compress(b'{"info":{"name":"gzip-pkg","version":"1.0.0"}}'),
            )
        if "registry.npmjs.org/npm-missing-ver-id" in url:
            return httpx.Response(
                200,
                json={
                    "name": "npm-missing-ver-id",
                    "dist-tags": {"latest": "1.0.0"},
                    "versions": {"1.0.0": {"license": "MIT"}},  # missing name & version inside version record
                },
            )
        return httpx.Response(404)

    cache_dir = tmp_path / "cache"
    client = RegistryIntelClient(cache_dir=cache_dir, use_cache=True, transport=httpx.MockTransport(handler))
    meta = asyncio.run(
        client.fetch_many(
            [
                ("pypi", "missing-name-pkg", None),
                ("pypi", "nonstring-name-pkg", None),
                ("pypi", "loop-pkg", None),
                ("pypi", "gzip-pkg", None),
                ("npm", "npm-missing-ver-id", "1.0.0"),
            ]
        )
    )

    assert meta[("pypi", "missing-name-pkg", None)].error == "IDENTITY_MISMATCH"
    assert meta[("pypi", "missing-name-pkg", None)].version_verified is False
    assert meta[("pypi", "nonstring-name-pkg", None)].error == "IDENTITY_MISMATCH"
    assert meta[("pypi", "loop-pkg", None)].error == "REDIRECT_LIMIT_EXCEEDED"
    assert meta[("pypi", "gzip-pkg", None)].error == "UNSUPPORTED_ENCODING"
    assert meta[("npm", "npm-missing-ver-id", "1.0.0")].error == "IDENTITY_MISMATCH"
    assert meta[("npm", "npm-missing-ver-id", "1.0.0")].version_verified is False
    assert client.cache is not None
    assert client.cache.get("pypi", "missing-name-pkg") is None
    assert client.cache.get("npm", "npm-missing-ver-id", exact_version="1.0.0") is None


def test_v7_v5_schema_cache_invalidation_and_unpinned_missing_release_identity(tmp_path: Path) -> None:
    calls: dict[str, int] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls[url] = calls.get(url, 0) + 1
        if url.endswith("/pypi/httpx/json"):
            return httpx.Response(
                200,
                json={
                    "info": {"name": "httpx", "version": "0.27.2", "license_expression": "BSD-3-Clause"},
                    "releases": {"0.27.2": [{"upload_time_iso_8601": _iso_days_ago(400)}]},
                },
            )
        if url.endswith("/pypi/unpinned-no-ver/json"):
            # Missing info.version on unpinned PyPI lookup -> MUST NOT set version_verified=True
            return httpx.Response(
                200,
                json={
                    "info": {"name": "unpinned-no-ver", "license_expression": "MIT"},
                    "releases": {"1.0.0": [{"upload_time_iso_8601": _iso_days_ago(400)}]},
                },
            )
        if url.endswith("/pypi/unpinned-int-ver/json"):
            # Non-string info.version on unpinned PyPI lookup -> MUST NOT set version_verified=True
            return httpx.Response(
                200,
                json={
                    "info": {"name": "unpinned-int-ver", "version": 123, "license_expression": "MIT"},
                    "releases": {},
                },
            )
        if "registry.npmjs.org/npm-top-only-lic" in url:
            # Top-level MIT license with missing dist-tags.latest / versions record -> MUST NOT fall back to top-level license!
            return httpx.Response(
                200,
                json={
                    "name": "npm-top-only-lic",
                    "license": "MIT",
                    "dist-tags": {},
                    "time": {"created": _iso_days_ago(400)},
                    "versions": {},
                },
            )
        return httpx.Response(404)

    # 1. Valid-TTL v5 cache (schema_version=4) MUST be ignored by v7 (schema_version=5)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / CACHE_FILENAME).write_text(
        json.dumps(
            {
                "schema_version": 4,
                "entries": {
                    "pypi:httpx@0.27.2": {
                        "name": "httpx",
                        "ecosystem": "pypi",
                        "exists": True,
                        "resolved_version": "0.27.2",
                        "version_verified": True,
                        "license_name": "MIT",
                        "fetched_at": time.time(),
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    client = RegistryIntelClient(cache_dir=cache_dir, use_cache=True, transport=httpx.MockTransport(handler))
    assert client.cache is not None
    assert client.cache.get("pypi", "httpx", exact_version="0.27.2") is None  # v5 schema 4 invalidated!

    meta = asyncio.run(
        client.fetch_many(
            [
                ("pypi", "httpx", "0.27.2"),
                ("pypi", "unpinned-no-ver", None),
                ("pypi", "unpinned-int-ver", None),
                ("npm", "npm-top-only-lic", None),
            ]
        )
    )

    # Fresh fetch succeeded for httpx and returned actual BSD-3-Clause instead of stale v5 MIT
    assert meta[("pypi", "httpx", "0.27.2")].from_cache is False
    assert meta[("pypi", "httpx", "0.27.2")].license_name == "BSD-3-Clause"

    # Unpinned missing/non-string release identity MUST fail with IDENTITY_MISMATCH, unverified, no license, uncached
    for key in (
        ("pypi", "unpinned-no-ver", None),
        ("pypi", "unpinned-int-ver", None),
        ("npm", "npm-top-only-lic", None),
    ):
        m = meta[key]
        assert m.error == "IDENTITY_MISMATCH"
        assert m.version_verified is False
        assert m.license_name is None
        assert client.cache.get(key[0], key[1]) is None

    # End-to-end rules engine must emit coverage gaps (never silently pass verified license evidence)
    (tmp_path / "requirements.txt").write_text("unpinned-no-ver>=1.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "app", "dependencies": {"npm-top-only-lic": "^1.0.0"}}),
        encoding="utf-8",
    )
    parse_res = discover_and_parse(tmp_path)
    report = evaluate_scan(
        project_name="v7-identity",
        dependencies=parse_res.dependencies,
        registry_metadata=meta,
        code_findings=[],
        files_scanned=0,
        policy=VigilPolicy(fail_on_incomplete=True),
        coverage_gaps=parse_res.coverage_gaps,
    )
    assert any("unpinned-no-ver" in g and "IDENTITY_MISMATCH" in g for g in report.coverage_gaps)
    assert any("npm-top-only-lic" in g and "IDENTITY_MISMATCH" in g for g in report.coverage_gaps)
    assert report.gate_passed is False
