import json

import pytest
from typer.testing import CliRunner

from vigillint.cli import app
from vigillint.inventory import inventory
from vigillint.rules_engine import VigilPolicy


def test_npm_local_and_hoisted_cycle(tmp_path):
    data = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1"}},
        "node_modules/a": {"version":"1.0.0", "dependencies":{"b":"2", "c":"1"}},
        "node_modules/b": {"version":"1.0.0"},
        "node_modules/a/node_modules/b": {"version":"2.0.0", "dependencies":{"a":"1"}},
        "node_modules/c": {"version":"1.0.0"},
    }}
    (tmp_path / "package-lock.json").write_text(json.dumps(data))
    result = inventory(tmp_path, VigilPolicy(), graph=True)
    graph = result["graphs"]["package-lock.json"]
    assert graph["roots"] == [-1] and graph["depth"] == [1, None, 2, 2]
    assert {(e["from"], e["to"]) for e in graph["edges"]} == {(-1,0),(0,2),(0,3),(2,0)}
    assert not result["coverage_gaps"]


def test_uv_ambiguous_and_exact_edges(tmp_path):
    (tmp_path / "uv.lock").write_text("""
[[package]]
name = "my-app"
version = "1.0"
source = {editable = "."}
dependencies = [{name="abc_lib"}, {name="abc-lib", version="2"}]
[[package]]
name = "abc-lib"
version = "1"
[[package]]
name = "abc-lib"
version = "2"
""")
    out = tmp_path / "report.json"
    args = ["inventory", str(tmp_path), "--json-out", str(out)]
    assert CliRunner().invoke(app, args).exit_code == 0
    assert CliRunner().invoke(app, args + ["--graph"]).exit_code == 1
    graph = json.loads(out.read_text())["graphs"]["uv.lock"]
    assert graph["depth"] == [0, None, 1]
    assert graph["unresolved_references"] == 1


def test_poetry_does_not_invent_root(tmp_path):
    (tmp_path / "poetry.lock").write_text("""
[[package]]
name="a"
version="1"
[package.dependencies]
b=">=1"
[[package]]
name="b"
version="1"
""")
    graph = inventory(tmp_path, VigilPolicy(), graph=True)["graphs"]["poetry.lock"]
    assert graph["roots"] == [] and graph["depth"] == [None, None]
    assert graph["edges"] == [{"from":0, "to":1, "group":"dependencies"}]


def test_computed_import_is_explicit(tmp_path):
    pytest.importorskip("tree_sitter_typescript")
    (tmp_path / "client.ts").write_text('import("team-lib"); import(moduleName);')
    report = inventory(tmp_path, VigilPolicy(), imports=True)
    assert report["imports_by_file"]["client.ts"] == {"modules":{"team-lib":1}, "computed":1}
    assert report["coverage_gaps"] and "moduleName" not in json.dumps(report)


def test_unresolved_npm_link(tmp_path):
    data = {"lockfileVersion":2, "packages":{
        "": {"dependencies":{"app":"1"}},
        "node_modules/app": {"link":True, "resolved":"packages/app"},
    }}
    (tmp_path / "package-lock.json").write_text(json.dumps(data))
    result = inventory(tmp_path, VigilPolicy(), graph=True)
    assert result["coverage_gaps"] and result["graphs"]["package-lock.json"]["unresolved_references"] == 1
