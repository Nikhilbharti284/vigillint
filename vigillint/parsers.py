"""Hardened dependency manifest parsers with graph-wide pip provenance, full .npmrc ancestor checks, and strict redaction."""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from collections import deque
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        "dist",
        "build",
        ".tox",
        ".eggs",
    }
)

MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MiB per manifest
MAX_NPMRC_BYTES = 64 * 1024  # 64 KiB cap for .npmrc

# Strict ASCII SemVer 2.0.0 exact version (no leading 'v', no leading zeros, ASCII digits only)
_NPM_EXACT_SEMVER_RE = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*)?"
    r"(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$",
    flags=re.ASCII,
)
_POETRY_EXACT_VER_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){1,2}$", flags=re.ASCII)
_FULL_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$", flags=re.ASCII)
_URL_COMMIT_SHA_RE = re.compile(r"@[0-9a-fA-F]{40}(?:[#?].*)?$", flags=re.ASCII)
_SAFE_NPM_RANGE_RE = re.compile(r"^[0-9A-Za-z.^~><=*\s|+,-]{1,64}$", flags=re.ASCII)


def normalize_pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(frozen=True)
class DependencySpec:
    """Normalized dependency declaration parsed from a project manifest."""

    name: str
    ecosystem: str  # "pypi" | "npm"
    version_spec: str  # Safe report display label (never leaks private/raw/ambiguous manifest strings)
    source_file: str
    line_number: int
    pin_kind: str  # "exact" | "range" | "tag_or_wildcard" | "vcs_immutable" | "mutable_source" | "unsupported"
    source_kind: str = "registry"  # "registry" | "url" | "vcs" | "local" | "workspace" | "alias" | "private_registry" | "ambiguous_provenance"
    section: str = "dependencies"
    group: str = "default"
    extras: tuple[str, ...] = ()
    marker: str | None = None
    has_hashes: bool = False
    is_dev: bool = False
    exact_version_value: str | None = None  # Machine lookup value (set only for exact public registry pins)

    @property
    def is_unpinned(self) -> bool:
        return self.pin_kind not in {"exact", "vcs_immutable"}

    @property
    def is_public_registry_queryable(self) -> bool:
        return self.source_kind == "registry"

    @property
    def normalized_name(self) -> str:
        if self.ecosystem == "pypi":
            return normalize_pep503(self.name)
        return self.name.strip().lower()


@dataclass
class ParseResult:
    """Result of discovering and parsing manifests, including coverage gaps."""

    dependencies: list[DependencySpec] = field(default_factory=list)
    coverage_gaps: list[str] = field(default_factory=list)
    manifests_scanned: int = 0


def safe_url_descriptor(raw_url: str) -> str:
    """Strip credentials, path, query parameters, and fragments; retain only scheme and host."""
    try:
        parsed = urlparse(raw_url)
        if not parsed.scheme:
            return "<direct-source>"
        host = parsed.hostname or ""
        if not host:
            return f"{parsed.scheme}://<redacted>"
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{host}{port}"
    except Exception:
        return "<direct-source>"


def _read_regular_file_bounded(path: Path, rel: str, max_bytes: int, gaps: list[str]) -> str | None:
    """Reject symlinks and non-regular files before opening; enforce actual bytes-read cap."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        gaps.append(f"Unable to stat manifest {rel}: {exc.strerror or type(exc).__name__}")
        return None
    if stat.S_ISLNK(st.st_mode):
        gaps.append(f"Skipped symlink manifest: {rel}")
        return None
    if not stat.S_ISREG(st.st_mode):
        gaps.append(f"Skipped non-regular manifest file: {rel}")
        return None
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        gaps.append(f"Unreadable manifest {rel}: {exc.strerror or type(exc).__name__}")
        return None
    if len(raw) > max_bytes:
        gaps.append(f"Skipped oversized manifest (> {max_bytes} bytes): {rel}")
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        gaps.append(f"Skipped non-UTF-8 manifest: {rel}")
        return None


def _is_public_npm_origin(registry_url: str) -> bool:
    try:
        parsed = urlparse(registry_url.strip())
        return (
            parsed.scheme.lower() == "https"
            and (parsed.hostname or "").lower() == "registry.npmjs.org"
            and parsed.port in (None, 443)
        )
    except Exception:
        return False


def _read_npmrc_provenance(directory: Path, root: Path, gaps: list[str]) -> tuple[bool, set[str], bool]:
    """Walk every directory from `root` down to `directory` reading `.npmrc`.

    Returns `(default_registry_is_private, private_scopes, ambiguous_provenance)`.
    """
    default_private = False
    private_scopes: set[str] = set()
    ambiguous = False

    chain: list[Path] = []
    cur = directory.resolve()
    res_root = root.resolve()
    while True:
        chain.append(cur)
        if cur == res_root or cur.parent == cur:
            break
        try:
            cur.parent.relative_to(res_root)
        except ValueError:
            break
        cur = cur.parent
    chain.reverse()

    for d in chain:
        npmrc = d / ".npmrc"
        try:
            st = os.lstat(npmrc)
        except FileNotFoundError:
            continue
        except OSError:
            ambiguous = True
            gaps.append(f"Unreadable .npmrc in {d.name}; npm provenance marked ambiguous (no public queries).")
            continue

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            ambiguous = True
            gaps.append(f"Non-regular or symlink .npmrc in {d.name}; npm provenance marked ambiguous.")
            continue

        try:
            with open(npmrc, "rb") as fh:
                raw_bytes = fh.read(MAX_NPMRC_BYTES + 1)
        except OSError:
            ambiguous = True
            gaps.append(f"Failed to read .npmrc in {d.name}; npm provenance marked ambiguous.")
            continue

        if len(raw_bytes) > MAX_NPMRC_BYTES:
            ambiguous = True
            gaps.append(f"Oversized .npmrc in {d.name}; npm provenance marked ambiguous.")
            continue

        try:
            raw = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            ambiguous = True
            gaps.append(f"Non-UTF-8 .npmrc in {d.name}; npm provenance marked ambiguous.")
            continue

        for line in raw.splitlines():
            s = line.strip()
            if not s or s.startswith(("#", ";")):
                continue
            m_default = re.match(r"^registry\s*=\s*(.+)$", s, flags=re.I)
            if m_default:
                default_private = not _is_public_npm_origin(m_default.group(1))
                continue
            m_scope = re.match(r"^(@[A-Za-z0-9_.-]+):registry\s*=\s*(.+)$", s)
            if m_scope:
                if not _is_public_npm_origin(m_scope.group(2)):
                    private_scopes.add(m_scope.group(1).lower())
                else:
                    private_scopes.discard(m_scope.group(1).lower())

    return default_private, private_scopes, ambiguous


def classify_pypi_pin(spec_str: str, url: str | None = None, file_uses_custom_index: bool = False) -> tuple[str, str]:
    if url:
        low = url.lower()
        if low.startswith("file://") or low.startswith((".", "/")):
            return "mutable_source", "local"
        if low.startswith(("git+", "hg+", "svn+", "bzr+")):
            return ("vcs_immutable" if _URL_COMMIT_SHA_RE.search(url) else "mutable_source"), "vcs"
        return "mutable_source", "url"

    source_kind = "private_registry" if file_uses_custom_index else "registry"
    cleaned = spec_str.strip()
    if not cleaned or cleaned in {"*", "latest"}:
        return "tag_or_wildcard", source_kind
    try:
        ss = SpecifierSet(cleaned)
    except Exception:
        return "unsupported", source_kind

    specs = list(ss)
    if not specs:
        return "tag_or_wildcard", source_kind
    if len(specs) == 1 and specs[0].operator in {"==", "==="} and "*" not in specs[0].version:
        return "exact", source_kind
    if any("*" in s.version for s in specs):
        return "tag_or_wildcard", source_kind
    return "range", source_kind


def classify_npm_spec(
    name: str,
    raw_spec: str,
    default_private: bool = False,
    private_scopes: set[str] | None = None,
    ambiguous_provenance: bool = False,
) -> tuple[str, str]:
    spec = raw_spec.strip()
    low = spec.lower()

    if low.startswith("workspace:"):
        return "mutable_source", "workspace"
    if low.startswith(("file:", "link:", "portal:")):
        return "mutable_source", "local"
    if low.startswith("npm:"):
        return "range", "alias"
    if low.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:", "ssh://")):
        return ("vcs_immutable" if _URL_COMMIT_SHA_RE.search(spec) else "mutable_source"), "vcs"
    if low.startswith(("http://", "https://")):
        return "mutable_source", "url"

    if ambiguous_provenance:
        source_kind = "ambiguous_provenance"
    else:
        is_private = default_private
        if name.startswith("@") and private_scopes:
            if name.split("/", 1)[0].lower() in private_scopes:
                is_private = True
        source_kind = "private_registry" if is_private else "registry"

    if not spec or low in {"*", "latest", "next", "canary", "beta", "alpha", "x"}:
        return "tag_or_wildcard", source_kind
    if _NPM_EXACT_SEMVER_RE.match(spec):
        return "exact", source_kind
    if any(ch in spec for ch in ("^", "~", ">", "<", "|", " - ", "x", "X", "*")):
        return "range", source_kind
    return "tag_or_wildcard", source_kind


def _sanitize_npm_display_spec(spec: str, pin_kind: str, source_kind: str) -> str:
    """Strictly separate report display labels from raw manifest values."""
    if source_kind in {"url", "vcs"}:
        return safe_url_descriptor(spec)
    if source_kind in {"local", "workspace", "alias", "private_registry", "ambiguous_provenance"}:
        return f"<{source_kind}>"
    cleaned = spec.strip()
    if pin_kind == "exact" and _NPM_EXACT_SEMVER_RE.match(cleaned):
        return cleaned
    if pin_kind == "range" and _SAFE_NPM_RANGE_RE.match(cleaned):
        return cleaned
    if cleaned.lower() in {"*", "latest", "next", "canary", "beta", "alpha", "x"}:
        return cleaned.lower()
    return "<unrecognized-spec>"


def _join_continued_lines(raw_lines: list[str]) -> list[tuple[int, str]]:
    joined: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for idx, raw in enumerate(raw_lines, start=1):
        stripped = raw.rstrip("\r\n")
        if not buf:
            start_line = idx
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            joined.append((start_line, buf))
            buf = ""
    if buf:
        joined.append((start_line, buf))
    return joined


def _strip_inline_comment(line: str) -> str:
    m = re.search(r"(?:^|\s)#", line)
    return line[: m.start()].strip() if m else line.strip()


@dataclass
class _ReqFileNode:
    resolved: Path
    rel: str
    has_custom_index: bool = False
    has_ambiguous_include: bool = False
    includes: set[Path] = field(default_factory=set)
    deps: list[DependencySpec] = field(default_factory=list)


def _collect_requirements_graph(
    path: Path,
    root: Path,
    active_stack: set[Path],
    nodes: dict[Path, _ReqFileNode],
    result: ParseResult,
    is_constraint: bool = False,
) -> Path | None:
    """Parse requirements file and build full include graph BEFORE finalizing provenance."""
    try:
        st = os.lstat(path)
    except OSError:
        result.coverage_gaps.append(f"Missing or unreadable requirements include: {path.name}")
        return None
    if stat.S_ISLNK(st.st_mode):
        result.coverage_gaps.append(f"Skipped symlink manifest: {path.name}")
        return None

    resolved = path.resolve()
    try:
        rel = str(resolved.relative_to(root))
    except ValueError:
        result.coverage_gaps.append(f"Skipped requirements include outside workspace: {path.name}")
        return None

    if resolved in active_stack:
        result.coverage_gaps.append(f"Cycle detected in requirements include: {rel}")
        return resolved

    if resolved in nodes:
        return resolved

    raw_text = _read_regular_file_bounded(path, rel, MAX_MANIFEST_BYTES, result.coverage_gaps)
    if raw_text is None:
        return None

    active_stack.add(resolved)
    result.manifests_scanned += 1
    node = _ReqFileNode(resolved=resolved, rel=rel)
    nodes[resolved] = node

    is_dev = "dev" in path.name.lower() or "test" in path.name.lower()
    section = "constraints" if is_constraint else "requirements"
    joined_lines = _join_continued_lines(raw_text.splitlines())

    _INDEX_OPT_RE = re.compile(
        r"^(?:--index-url(?:=|\s+)|--extra-index-url(?:=|\s+)|--find-links(?:=|\s+)|-i(?=\s|\S)|-f(?=\s|\S))"
    )
    _INC_OPT_RE = re.compile(
        r"^(?:(?:-r|--requirement|-c|--constraint)(?:\s+|=)|(-r|-c)(?=\S))(.+)$"
    )
    for line_no, full_line in joined_lines:
        cleaned = _strip_inline_comment(full_line)
        if _INDEX_OPT_RE.match(cleaned):
            node.has_custom_index = True
            result.coverage_gaps.append(
                f"Custom pip index/find-links directive in {rel}:{line_no}; entire connected include graph marked private_registry."
            )

    for line_no, full_line in joined_lines:
        cleaned = _strip_inline_comment(full_line)
        if not cleaned:
            continue

        inc_match = _INC_OPT_RE.match(cleaned)
        if inc_match:
            target_str = inc_match.group(2).strip().strip('"').strip("'")
            child_resolved = _collect_requirements_graph(
                path.parent / target_str,
                root,
                active_stack,
                nodes,
                result,
                is_constraint=cleaned.startswith(("-c", "--constraint")),
            )
            if child_resolved is None:
                node.has_ambiguous_include = True
            else:
                node.includes.add(child_resolved)
            continue

        if re.match(r"^(?:-e(?=\s|\S)|--editable(?:=|\s+))", cleaned):
            result.coverage_gaps.append(f"Editable requirement skipped ({rel}:{line_no}).")
            continue

        if cleaned.startswith("-"):
            if not _INDEX_OPT_RE.match(cleaned):
                node.has_ambiguous_include = True
                result.coverage_gaps.append(
                    f"Unrecognized pip option in {rel}:{line_no}; connected include graph marked ambiguous_provenance."
                )
            continue

        has_hashes = "--hash=" in cleaned
        req_part = re.sub(r"\s+--hash=\S+", "", cleaned).strip()
        if req_part.startswith((".", "/", "file://")):
            node.deps.append(
                DependencySpec(
                    name="<local-path>",
                    ecosystem="pypi",
                    version_spec="<local>",
                    source_file=rel,
                    line_number=line_no,
                    pin_kind="mutable_source",
                    source_kind="local",
                    section=section,
                    is_dev=is_dev,
                    has_hashes=has_hashes,
                )
            )
            continue

        try:
            req = Requirement(req_part)
        except InvalidRequirement:
            result.coverage_gaps.append(f"Unparseable PEP 508 requirement ({rel}:{line_no}).")
            continue

        spec_str = str(req.specifier)
        pin_kind, source_kind = classify_pypi_pin(spec_str, url=req.url, file_uses_custom_index=False)
        safe_spec = safe_url_descriptor(req.url) if req.url else (spec_str or "*")
        exact_val = spec_str.lstrip("=").strip() if (pin_kind == "exact" and source_kind == "registry") else None
        node.deps.append(
            DependencySpec(
                name=req.name,
                ecosystem="pypi",
                version_spec=safe_spec,
                source_file=rel,
                line_number=line_no,
                pin_kind=pin_kind,
                source_kind=source_kind,
                section=section,
                group="default",
                extras=tuple(sorted(req.extras)),
                marker=str(req.marker) if req.marker else None,
                has_hashes=has_hashes,
                is_dev=is_dev,
                exact_version_value=exact_val,
            )
        )

    active_stack.remove(resolved)
    return resolved


def _finalize_requirements_graph(nodes: dict[Path, _ReqFileNode], result: ParseResult) -> None:
    """Propagate custom-index and ambiguous-include provenance bidirectionally across each connected include component."""
    # Build undirected adjacency so parent <-> child <-> sibling <-> descendants all share provenance
    adj: dict[Path, set[Path]] = {p: set() for p in nodes}
    for p, node in nodes.items():
        for child in node.includes:
            if child in adj:
                adj[p].add(child)
                adj[child].add(p)

    visited: set[Path] = set()
    for start in nodes:
        if start in visited:
            continue
        comp: list[Path] = []
        q: deque[Path] = deque([start])
        visited.add(start)
        comp_private = False
        comp_ambiguous = False
        while q:
            cur = q.popleft()
            comp.append(cur)
            if nodes[cur].has_custom_index:
                comp_private = True
            if nodes[cur].has_ambiguous_include:
                comp_ambiguous = True
            for nxt in adj[cur]:
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)

        for p in comp:
            for dep in nodes[p].deps:
                if dep.source_kind == "registry":
                    if comp_private:
                        dep = replace(
                            dep,
                            source_kind="private_registry",
                            version_spec="<private_registry>",
                            exact_version_value=None,
                        )
                    elif comp_ambiguous:
                        dep = replace(
                            dep,
                            source_kind="ambiguous_provenance",
                            version_spec="<ambiguous_provenance>",
                            exact_version_value=None,
                        )
                result.dependencies.append(dep)


def _parse_pyproject_file(path: Path, root: Path, result: ParseResult) -> None:
    try:
        st = os.lstat(path)
    except OSError:
        result.coverage_gaps.append(f"Unable to stat {path.name}")
        return
    if stat.S_ISLNK(st.st_mode):
        result.coverage_gaps.append(f"Skipped symlink manifest: {path.name}")
        return

    rel = str(path.resolve().relative_to(root))
    raw_text = _read_regular_file_bounded(path, rel, MAX_MANIFEST_BYTES, result.coverage_gaps)
    if raw_text is None:
        return
    try:
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError:
        result.coverage_gaps.append(f"Malformed TOML in {rel}")
        return

    result.manifests_scanned += 1
    lines = raw_text.splitlines()

    def _find_line(section_hint: str, token: str) -> int:
        in_section = not bool(section_hint)
        for i, ln in enumerate(lines, start=1):
            s = ln.strip()
            if section_hint and s.startswith("["):
                in_section = section_hint in s
            if in_section and token in ln:
                return i
        return 1

    def _add_pep508_list(
        items: Any,
        section: str,
        group: str,
        is_dev: bool,
        hint: str,
        norm_groups_map: dict[str, Any] | None = None,
        colliding_groups: set[str] | None = None,
        active_group_stack: set[str] | None = None,
    ) -> None:
        if not isinstance(items, list):
            result.coverage_gaps.append(f"Unexpected non-list structure in {rel} [{section}.{group}].")
            return
        for item in items:
            if isinstance(item, dict) and "include-group" in item:
                inc_raw = str(item["include-group"])
                inc_norm = normalize_pep503(inc_raw)
                if colliding_groups and inc_norm in colliding_groups:
                    result.coverage_gaps.append(
                        f"Ambiguous PEP 735 include-group '{inc_raw}' due to colliding normalized group names in {rel}."
                    )
                    continue
                if norm_groups_map is not None and inc_norm in norm_groups_map:
                    stack = active_group_stack if active_group_stack is not None else set()
                    if inc_norm in stack:
                        result.coverage_gaps.append(f"Cycle in PEP 735 include-group '{inc_raw}' in {rel}.")
                    else:
                        stack.add(inc_norm)
                        try:
                            _add_pep508_list(
                                norm_groups_map[inc_norm],
                                section,
                                group,
                                is_dev,
                                hint,
                                norm_groups_map,
                                colliding_groups,
                                stack,
                            )
                        finally:
                            stack.discard(inc_norm)
                else:
                    result.coverage_gaps.append(f"Unresolved PEP 735 include-group '{inc_raw}' in {rel}.")
                continue
            if not isinstance(item, str):
                result.coverage_gaps.append(f"Unsupported entry shape in {rel} [{section}.{group}].")
                continue
            try:
                req = Requirement(item)
            except InvalidRequirement:
                result.coverage_gaps.append(f"Unparseable PEP 508 entry in {rel} [{section}.{group}].")
                continue
            spec_str = str(req.specifier)
            pin_kind, source_kind = classify_pypi_pin(spec_str, url=req.url)
            safe_spec = safe_url_descriptor(req.url) if req.url else (spec_str or "*")
            exact_val = spec_str.lstrip("=").strip() if (pin_kind == "exact" and source_kind == "registry") else None
            result.dependencies.append(
                DependencySpec(
                    name=req.name,
                    ecosystem="pypi",
                    version_spec=safe_spec,
                    source_file=rel,
                    line_number=_find_line(hint, req.name),
                    pin_kind=pin_kind,
                    source_kind=source_kind,
                    section=section,
                    group=group,
                    extras=tuple(sorted(req.extras)),
                    marker=str(req.marker) if req.marker else None,
                    is_dev=is_dev,
                    exact_version_value=exact_val,
                )
            )

    project = data.get("project")
    if isinstance(project, dict):
        dynamic = project.get("dynamic") or []
        if isinstance(dynamic, list) and "dependencies" in dynamic:
            result.coverage_gaps.append(f"Dynamic [project].dependencies declared in {rel}; static scan incomplete.")
        if "dependencies" in project:
            _add_pep508_list(project["dependencies"], "project.dependencies", "default", False, "[project]")
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            for grp, reqs in opt.items():
                is_dev = any(k in grp.lower() for k in ("dev", "test", "lint", "doc"))
                _add_pep508_list(reqs, "project.optional-dependencies", str(grp), is_dev, "optional-dependencies")

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        norm_groups_map: dict[str, Any] = {}
        colliding_groups: set[str] = set()
        for k, v in dep_groups.items():
            nk = normalize_pep503(str(k))
            if nk in norm_groups_map:
                colliding_groups.add(nk)
                result.coverage_gaps.append(
                    f"Colliding normalized PEP 735 dependency-group name '{nk}' in {rel}."
                )
            else:
                norm_groups_map[nk] = v

        for grp, reqs in dep_groups.items():
            nk = normalize_pep503(str(grp))
            if nk in colliding_groups:
                continue
            is_dev = any(k in grp.lower() for k in ("dev", "test", "lint", "doc"))
            _add_pep508_list(
                reqs,
                "dependency-groups",
                str(grp),
                is_dev,
                "dependency-groups",
                norm_groups_map,
                colliding_groups,
                {nk},
            )

    poetry = (data.get("tool") or {}).get("poetry")
    if isinstance(poetry, dict):
        poetry_sources = {
            s.get("name") for s in (poetry.get("source") or []) if isinstance(s, dict) and s.get("name")
        }

        def _parse_poetry_table(tbl: Any, section: str, group: str, is_dev: bool, hint: str) -> None:
            if not isinstance(tbl, dict):
                return
            for name, val in tbl.items():
                if name.lower() == "python":
                    continue
                entries = val if isinstance(val, list) else [val]
                for entry in entries:
                    source_kind = "registry"
                    spec_str = ""
                    extras: tuple[str, ...] = ()
                    marker: str | None = None
                    if isinstance(entry, str):
                        spec_str = entry.strip()
                        pin_kind = "exact" if _POETRY_EXACT_VER_RE.match(spec_str) else "range"
                    elif isinstance(entry, dict):
                        extras = tuple(sorted(str(e) for e in (entry.get("extras") or [])))
                        marker = str(entry.get("markers")) if entry.get("markers") else None
                        if "path" in entry:
                            spec_str, pin_kind, source_kind = "<local>", "mutable_source", "local"
                        elif "git" in entry:
                            spec_str = safe_url_descriptor(str(entry["git"]))
                            rev = str(entry.get("rev", "")).strip()
                            pin_kind = "vcs_immutable" if _FULL_HEX_SHA_RE.match(rev) else "mutable_source"
                            source_kind = "vcs"
                        elif "url" in entry:
                            spec_str, pin_kind, source_kind = safe_url_descriptor(str(entry["url"])), "mutable_source", "url"
                        else:
                            spec_str = str(entry.get("version", "*")).strip()
                            pin_kind = "exact" if _POETRY_EXACT_VER_RE.match(spec_str) else "range"
                            if entry.get("source") in poetry_sources:
                                source_kind = "private_registry"
                                spec_str = "<private_registry>"
                    else:
                        pin_kind = "unsupported"
                        spec_str = "<unsupported>"

                    exact_val = spec_str if (pin_kind == "exact" and source_kind == "registry") else None
                    result.dependencies.append(
                        DependencySpec(
                            name=name,
                            ecosystem="pypi",
                            version_spec=spec_str or "*",
                            source_file=rel,
                            line_number=_find_line(hint, name),
                            pin_kind=pin_kind,
                            source_kind=source_kind,
                            section=section,
                            group=group,
                            extras=extras,
                            marker=marker,
                            is_dev=is_dev,
                            exact_version_value=exact_val,
                        )
                    )

        _parse_poetry_table(poetry.get("dependencies"), "tool.poetry.dependencies", "default", False, "tool.poetry.dependencies")
        _parse_poetry_table(poetry.get("dev-dependencies"), "tool.poetry.dev-dependencies", "dev", True, "dev-dependencies")
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for grp_name, grp_cfg in groups.items():
                if isinstance(grp_cfg, dict):
                    is_dev = any(k in grp_name.lower() for k in ("dev", "test", "lint", "doc"))
                    _parse_poetry_table(
                        grp_cfg.get("dependencies"),
                        f"tool.poetry.group.{grp_name}.dependencies",
                        str(grp_name),
                        is_dev,
                        f"tool.poetry.group.{grp_name}",
                    )


def _parse_package_json_file(path: Path, root: Path, result: ParseResult) -> None:
    try:
        st = os.lstat(path)
    except OSError:
        result.coverage_gaps.append(f"Unable to stat {path.name}")
        return
    if stat.S_ISLNK(st.st_mode):
        result.coverage_gaps.append(f"Skipped symlink manifest: {path.name}")
        return

    rel = str(path.resolve().relative_to(root))
    raw_text = _read_regular_file_bounded(path, rel, MAX_MANIFEST_BYTES, result.coverage_gaps)
    if raw_text is None:
        return
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        result.coverage_gaps.append(f"Malformed JSON in {rel}")
        return

    if not isinstance(data, dict):
        result.coverage_gaps.append(f"Unexpected non-object JSON in {rel}")
        return

    result.manifests_scanned += 1
    default_private, private_scopes, ambiguous = _read_npmrc_provenance(path.parent, root, result.coverage_gaps)
    lines = raw_text.splitlines()

    def _find_line(section_name: str, pkg: str) -> int:
        in_sec = False
        needle = f'"{pkg}"'
        sec_needle = f'"{section_name}"'
        for i, ln in enumerate(lines, start=1):
            if sec_needle in ln:
                in_sec = True
            if in_sec and needle in ln:
                return i
        return 1

    for section, is_dev in (
        ("dependencies", False),
        ("optionalDependencies", False),
        ("peerDependencies", False),
        ("devDependencies", True),
    ):
        block = data.get(section)
        if block is None:
            continue
        if not isinstance(block, dict):
            result.coverage_gaps.append(f"Malformed section '{section}' in {rel}")
            continue
        for pkg, spec in block.items():
            if not isinstance(spec, str):
                result.coverage_gaps.append(f"Non-string version spec in {rel} [{section}]")
                continue
            pin_kind, source_kind = classify_npm_spec(
                pkg,
                spec,
                default_private=default_private,
                private_scopes=private_scopes,
                ambiguous_provenance=ambiguous,
            )
            display_spec = _sanitize_npm_display_spec(spec, pin_kind, source_kind)
            exact_val = spec.strip() if (pin_kind == "exact" and source_kind == "registry") else None
            result.dependencies.append(
                DependencySpec(
                    name=pkg,
                    ecosystem="npm",
                    version_spec=display_spec,
                    source_file=rel,
                    line_number=_find_line(section, pkg),
                    pin_kind=pin_kind,
                    source_kind=source_kind,
                    section=section,
                    group=section,
                    is_dev=is_dev,
                    exact_version_value=exact_val,
                )
            )


def discover_and_parse(root: Path) -> ParseResult:
    """Walk relative paths under `root`, build full pip include graph before finalizing provenance, and parse manifests."""
    result = ParseResult()
    try:
        st_root = os.lstat(root)
    except OSError as exc:
        result.coverage_gaps.append(f"Unable to access target path: {exc.strerror or type(exc).__name__}")
        return result
    if stat.S_ISLNK(st_root.st_mode):
        result.coverage_gaps.append("Refused symlink target path.")
        return result

    resolved_root = root.resolve()
    base = resolved_root.parent if resolved_root.is_file() else resolved_root
    active_reqs: set[Path] = set()
    req_nodes: dict[Path, _ReqFileNode] = {}

    def _handle_file(file_path: Path) -> None:
        name = file_path.name
        if name == "pyproject.toml":
            _parse_pyproject_file(file_path, base, result)
        elif name == "package.json":
            _parse_package_json_file(file_path, base, result)
        elif name.startswith("requirements") and name.endswith(".txt"):
            _collect_requirements_graph(file_path, base, active_reqs, req_nodes, result)

    if resolved_root.is_file():
        _handle_file(root)
    else:
        def _on_walk_error(err: OSError) -> None:
            result.coverage_gaps.append(f"Directory traversal error: {err.strerror or type(err).__name__}")

        for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False, onerror=_on_walk_error):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            cur_dir = Path(dirpath)
            for fname in sorted(filenames):
                _handle_file(cur_dir / fname)

    _finalize_requirements_graph(req_nodes, result)

    deduped: list[DependencySpec] = []
    seen_keys: set[tuple[str, str, str, str, str, str, tuple[str, ...], str | None]] = set()
    for dep in result.dependencies:
        k = (
            dep.ecosystem,
            dep.normalized_name,
            dep.source_file,
            dep.section,
            dep.group,
            dep.version_spec,
            dep.extras,
            dep.marker,
        )
        if k not in seen_keys:
            seen_keys.add(k)
            deduped.append(dep)
    result.dependencies = deduped
    return result
