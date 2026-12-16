import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vigillint.cli import app
from vigillint.inventory import inventory
from vigillint.reporter import export_html_report
from vigillint.rules_engine import VigilPolicy, evaluate_scan, find_nearest_typosquat


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("requirement", ["httpx==0.27.2", "httpx>=0.27.2"])
def test_incomplete_outputs(tmp_path, strict, requirement):
    (tmp_path / "requirements.txt").write_text(requirement)
    args = ["scan", str(tmp_path), "--offline", "--no-cache"]
    for ext in ["json", "html", "md"]:
        args += [f"--{ext}-out", str(tmp_path / f"result.{ext}")]
    result = CliRunner().invoke(app, args + (["--fail-on-incomplete"] if strict else []))
    assert result.exit_code == int(strict), result.output
    data = json.loads((tmp_path / "result.json").read_text())
    summary = data["summary"]
    assert summary["gate_passed"] is (not strict)
    assert summary["grade"] == summary["coverage_status"] == "INCOMPLETE"
    assert summary["risk_score"] is None
    assert summary["total_findings"] == int(">=" in requirement)
    for text in [result.output, (tmp_path / "result.html").read_text(), (tmp_path / "result.md").read_text()]:
        assert "INCOMPLETE" in text and "0/100" not in text and "None/100" not in text


def test_render_legacy_partial_json_and_license_status(tmp_path):
    data = evaluate_scan("legacy", [], {}, [], 1, VigilPolicy(), ["offline"]).to_dict()
    data["summary"].update(grade="A", risk_score=0)
    data["components"] = [dict(name="demo", license_status="ALLOWED", age_days=None)]
    html = export_html_report(data, tmp_path / "legacy.html").read_text()
    assert "INCOMPLETE" in html and "0/100" not in html and "ALLOWED" in html


def test_empty_and_complete():
    policy = VigilPolicy(fail_on_incomplete=True)
    empty = evaluate_scan("empty", [], {}, [], 0, policy)
    assert not empty.gate_passed and empty.risk_score is None
    complete = evaluate_scan("valid", [], {}, [], 1, policy)
    assert complete.gate_passed and complete.grade == "A" and complete.risk_score == 0


def test_reference_list(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"reference_packages": {"pypi": ["Acme_Tools", "acme-tools"]}}))
    refs = tuple(VigilPolicy.load(path).reference_packages["pypi"])
    assert refs == ("acme-tools",)
    assert find_nearest_typosquat("pypi", "acme-tools", refs) is None
    assert find_nearest_typosquat("pypi", "acme-tolos", refs) == ("acme-tools", 1)


@pytest.mark.parametrize("invalid", [{"other":[]}, {"npm":["bad name"]}, {"pypi":["x"]*251}, []])
def test_reference_schema(tmp_path, invalid):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"reference_packages": invalid}))
    with pytest.raises(ValueError):
        VigilPolicy.load(path)


@pytest.mark.parametrize("version", [2, 3])
def test_nested_npm_and_blocking(tmp_path, version):
    doc = {"lockfileVersion":version, "packages":{
        "": {"name":"example"},
        "node_modules/example": {"version":"1.2.3", "license":"MIT", "resolved":"https://example.org/release"},
        "node_modules/example/node_modules/@demo/lib": {"version":"2.0.0", "license":"GPL-3.0-only"},
        "node_modules/local": {"link":True},
    }}
    (tmp_path / "package-lock.json").write_text(json.dumps(doc))
    output = tmp_path / "inventory.json"
    args = ["inventory", str(tmp_path), "--json-out", str(output)]
    runner = CliRunner()
    assert runner.invoke(app, args).exit_code == 0
    assert runner.invoke(app, args + ["--fail-on-blocked"]).exit_code == 1
    data = json.loads(output.read_text())
    assert "example.org" not in output.read_text()
    assert data["license_counts"] == {"ALLOWED":1, "BLOCKED":1}
    assert data["entries"][1]["name"] == "@demo/lib"


@pytest.mark.parametrize("filename", ["poetry.lock", "uv.lock"])
def test_python_lock(tmp_path, filename):
    (tmp_path / filename).write_text('[[package]]\nname = "demo_app"\nversion = "1.2"\n')
    result = inventory(tmp_path, VigilPolicy())
    assert result["entries"] == [dict(lockfile=filename, ecosystem="pypi", name="demo-app",
                                      version="1.2", license_status="UNVERIFIED")]


def test_invalid_file_and_symlink(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion":1}')
    (tmp_path / "uv.lock").symlink_to(tmp_path / "package-lock.json")
    result = inventory(tmp_path, VigilPolicy())
    assert len(result["coverage_gaps"]) >= 2 and not result["entries"]


def test_module_inventory(tmp_path):
    pytest.importorskip("tree_sitter_typescript")
    (tmp_path / "app.tsx").write_text('import type { X } from "@team/ui/types"; const test = <div/>;')
    (tmp_path / "cart.ts").write_text('export { x } from "lib"; import "./local";')
    (tmp_path / "cart.js").write_text('// require("comment")\nrequire("lib/sub"); import("other");')
    (tmp_path / "broken.js").write_text("const = ;")
    result = inventory(tmp_path, VigilPolicy(), imports=True)
    assert result["module_references"] == {"@team/ui":1, "lib":2, "other":1}
    assert result["source_files_parsed"] == 3 and len(result["coverage_gaps"]) == 1
