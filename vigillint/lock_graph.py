"""Resolve declared edges in a local lock snapshot without installing packages."""

from collections import defaultdict, deque
import json
import re
import tomllib

from .parsers import normalize_pep503


def _npm_refs(location, entry, packages):
    for field in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
        if field == "devDependencies" and "node_modules/" in location:
            continue
        refs = entry.get(field, {})
        if not isinstance(refs, dict):
            raise ValueError("Invalid dependency map")
        for name in refs:
            if field == "dependencies" and name in entry.get("optionalDependencies", {}):
                continue
            if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+", name, re.ASCII):
                raise ValueError("Invalid dependency name")
            base = location
            while True:
                key = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
                if key in packages or not base:
                    break
                base = base.rpartition("/")[0]
                if base.endswith("node_modules"):
                    base = base.rpartition("/")[0]
            if key in packages and packages[key].get("link"):
                key = packages[key].get("resolved")
                if not isinstance(key, str) or not key:
                    key = None
            yield field, key


def _python_refs(entry, index):
    for field in ("dependencies", "optional-dependencies", "dev-dependencies"):
        data = entry.get(field, [])
        if isinstance(data, dict):
            if field == "dependencies":
                data = [{"name": name} for name in data]
            else:
                if not all(isinstance(group, list) for group in data.values()):
                    raise ValueError("Invalid group")
                data = [ref for group in data.values() for ref in group]
        if not isinstance(data, list):
            raise ValueError("Invalid dependencies")
        for ref in data:
            if not isinstance(ref, dict) or not isinstance(ref.get("name"), str):
                raise ValueError("Invalid reference")
            name = normalize_pep503(ref["name"])
            if "version" in ref and not isinstance(ref["version"], str):
                raise ValueError("Invalid version reference")
            candidates = index.get((name, ref.get("version")), [])
            yield field, candidates[0] if len(candidates) == 1 else None


def build_graph(filename, text, rows):
    """Reference zero-based entry IDs in this lockfile, reserving -1 for the npm root."""
    npm = filename.endswith(".json")
    roots, pending = [], []
    if npm:
        packages = json.loads(text)["packages"]
        keys = [key for key, item in packages.items() if key and not item.get("link")]
        by_path = {key: i for i, key in enumerate(keys)}
        if "" in packages:
            roots.append(-1)
            by_path[""] = -1
        for key, parent in by_path.items():
            for kind, target in _npm_refs(key, packages[key], packages):
                pending.append((parent, kind, by_path.get(target)))
    else:
        packages = tomllib.loads(text)["package"]
        index = defaultdict(list)
        for i, item in enumerate(packages):
            name = normalize_pep503(item["name"])
            index[name, None].append(i)
            index[name, item["version"]].append(i)
            source = item.get("source")
            if isinstance(source, dict) and (source.get("editable") == "." or source.get("virtual") == "."):
                roots.append(i)
        for i, item in enumerate(packages):
            for kind, target in _python_refs(item, index):
                pending.append((i, kind, target))

    edges, unresolved, children = [], 0, defaultdict(set)
    for parent, kind, target in pending:
        if target is None:
            unresolved += 1
            continue
        edges.append({"from": parent, "to": target, "group": kind})
        children[parent].add(target)
    distances = dict.fromkeys(roots, 0)
    queue = deque(roots)
    while queue:
        parent = queue.popleft()
        for child in children[parent]:
            if child not in distances:
                distances[child] = distances[parent] + 1
                queue.append(child)
    return {"roots": roots, "edges": edges, "unresolved_references": unresolved,
            "depth": [distances.get(i) for i in range(len(rows))]}
