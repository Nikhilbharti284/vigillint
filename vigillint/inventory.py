"""Offline inventory of lock entries and optional JS/TS module references."""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from collections import Counter
from pathlib import Path

from packaging.version import Version

from .lock_graph import build_graph
from .parsers import SKIP_DIRS, _NPM_EXACT_SEMVER_RE, normalize_pep503
from .rules_engine import VigilPolicy, evaluate_spdx_expression

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "uv.lock", "poetry.lock"}
LANGUAGES = {".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
             ".ts": "ts", ".mts": "ts", ".cts": "ts", ".tsx": "tsx"}
NPM_NAME = re.compile(r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*")
MAX_BYTES = 64 * 1024 * 1024


def _import_parsers():
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_javascript as js
        import tree_sitter_typescript as ts
    except ImportError as exc:
        raise ValueError("Install the imports extra to use --imports.") from exc
    return {k: Parser(Language(f())) for k, f in (
        ("js", js.language), ("ts", ts.language_typescript), ("tsx", ts.language_tsx)
    )}


def _module_counts(parser, data: bytes) -> tuple[Counter, int]:
    root = parser.parse(data).root_node
    if root.has_error:
        raise ValueError("Invalid source syntax")
    counts, computed = Counter(), 0
    stack = [root]
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        source = None
        if node.type in {"import_statement", "export_statement"}:
            source = node.child_by_field_name("source")
        elif node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn and fn.type in {"identifier", "import"} and fn.text in {b"require", b"import"} and args:
                source = next((c for c in args.named_children if c.type != "comment"), None)
                if source is not None and source.type != "string":
                    computed += 1
        if source and source.type == "string":
            spec = source.text[1:-1].decode("utf-8")
            name = "/".join(spec.split("/")[:2 if spec.startswith("@") else 1])
            if len(name) <= 214 and NPM_NAME.fullmatch(name) and ":" not in spec and "\\" not in spec:
                counts[name] += 1
    return counts, computed


def _entries(filename: str, data: str, policy: VigilPolicy):
    if filename.endswith(".json"):
        doc = json.loads(data)
        if not isinstance(doc, dict) or doc.get("lockfileVersion") not in (2, 3):
            raise ValueError("Expected npm lockfile v2/v3")
        packages = doc.get("packages")
        if not isinstance(packages, dict):
            raise ValueError("Missing packages map")
        for path, entry in packages.items():
            if not path or not isinstance(entry, dict) or entry.get("link"):
                if not isinstance(entry, dict):
                    raise ValueError("Invalid npm entry")
                continue
            name = entry.get("name") or path.rsplit("node_modules/", 1)[-1]
            version = entry.get("version")
            if not isinstance(name, str) or len(name) > 214 or not NPM_NAME.fullmatch(name):
                raise ValueError("Invalid package name")
            if not isinstance(version, str) or len(version) > 128 or not _NPM_EXACT_SEMVER_RE.fullmatch(version):
                raise ValueError("Invalid package version")
            lic = entry.get("license")
            status = "UNKNOWN"
            if isinstance(lic, str) and len(lic) <= 512:
                status, _ = evaluate_spdx_expression(lic, policy.allowed_licenses, policy.blocked_licenses)
            yield "npm", name, version, status
    else:
        packages = tomllib.loads(data).get("package")
        if not isinstance(packages, list):
            raise ValueError("Missing package list")
        for entry in packages:
            if not isinstance(entry, dict):
                raise ValueError("Invalid Python entry")
            name, version = entry.get("name"), entry.get("version")
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name):
                raise ValueError("Invalid package name")
            if not isinstance(version, str) or len(version) > 128:
                raise ValueError("Invalid package version")
            yield "pypi", normalize_pep503(name), str(Version(version)), "UNVERIFIED"


def inventory(root: Path, policy: VigilPolicy, imports: bool = False, graph: bool = False) -> dict:
    """Read local files only. No installation, network requests or source execution."""
    parsers = _import_parsers() if imports else {}
    records, gaps, locks = [], [], []
    modules = Counter()
    graphs, files_by_module = {}, {}
    remaining, sources = MAX_BYTES, 0

    def walk_error(_):
        gaps.append("Could not traverse a project directory.")

    for folder, dirs, files in os.walk(root, onerror=walk_error):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(folder) / d).is_symlink())
        for filename in sorted(files):
            path = Path(folder) / filename
            lang = LANGUAGES.get(path.suffix.lower())
            if filename not in LOCKFILES and not (imports and lang):
                continue
            rel = path.relative_to(root).as_posix()
            try:
                limit = min(remaining, (1 if lang else 16) * 1024 * 1024)
                if not stat.S_ISREG(path.lstat().st_mode):
                    raise ValueError("Non-regular file")
                with path.open("rb") as stream:
                    data = stream.read(limit + 1)
                remaining = max(0, remaining - len(data))
                if len(data) > limit:
                    raise ValueError("Size limit")
                decoded = data.decode("utf-8")
                if lang:
                    counts, computed = _module_counts(parsers[lang], data)
                    modules.update(counts)
                    files_by_module[rel] = {"modules": dict(sorted(counts.items())), "computed": computed}
                    if computed:
                        gaps.append(f"Could not resolve {computed} computed module reference(s) in {rel}.")
                    sources += 1
                else:
                    rows = list(_entries(filename, decoded, policy))
                    if graph:
                        result = build_graph(filename, decoded, rows)
                        result["entry_offset"] = len(records)
                        graphs[rel] = result
                        if result["unresolved_references"]:
                            gaps.append(f"Unresolved lock references in {rel}: {result['unresolved_references']}")
                    locks.append(rel)
                    for eco, name, version, status in rows:
                        records.append(dict(lockfile=rel, ecosystem=eco, name=name,
                                            version=version, license_status=status))
            except (OSError, ValueError, RecursionError, OverflowError):
                gaps.append(f"Skipped unsupported, invalid, unreadable or oversized file: {rel}")
        if not remaining:
            gaps.append("Inventory byte budget exhausted.")
            break
    if not locks and not sources:
        gaps.append("No supported lockfiles or requested JS/TS sources could be read.")
    return {
        "scope": "Local lock entries including indirect packages. License labels use lock data only.",
        "lockfiles": locks, "entries": records, "imports_requested": imports,
        "source_files_parsed": sources, "module_references": dict(sorted(modules.items())),
        "license_counts": dict(Counter(row["license_status"] for row in records)),
        "coverage_gaps": gaps,
        "graphs": graphs, "graph_requested": graph, "imports_by_file": files_by_module,
    }
