"""Hardened Python AST and multi-language source scanner: zero source snippets, lexical-scope bindings, bounded reads."""

from __future__ import annotations

import ast
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .parsers import SKIP_DIRS

SCANNABLE_EXTENSIONS = frozenset({".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"})
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per file
MAX_TOTAL_BYTES = 25 * 1024 * 1024  # 25 MiB total per scan

_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("AWS Access Key ID", "CRITICAL", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("GitHub Personal Access Token", "CRITICAL", re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("OpenAI / Anthropic API Key", "CRITICAL", re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\b")),
    ("Stripe Live Secret Key", "CRITICAL", re.compile(r"\b(sk_live_[A-Za-z0-9]{20,})\b")),
    ("Slack Token", "CRITICAL", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    (
        "Hardcoded Secret Assignment",
        "HIGH",
        re.compile(
            r"""(?i)\b(?:api_?key|secret_?key|access_?token|auth_?token|private_?key|db_?password)\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{16,})["']"""
        ),
    ),
]

_EXACT_PLACEHOLDERS = frozenset(
    {
        "changeme",
        "your_api_key_here",
        "your-api-key-here",
        "replace_me_with_real_key",
        "example_secret_value_0000",
        "dummy_token_for_local_dev",
    }
)

_TELEMETRY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Google Analytics endpoint literal", re.compile(r"https?://(?:www\.)?(?:google-analytics\.com|analytics\.google\.com)/", re.I)),
    ("Segment API endpoint literal", re.compile(r"https?://api\.segment\.io/v1/", re.I)),
    ("Mixpanel API endpoint literal", re.compile(r"https?://api(?:-eu)?\.mixpanel\.com/", re.I)),
    ("PostHog API endpoint literal", re.compile(r"https?://(?:app|us|eu)\.posthog\.com/", re.I)),
    ("Amplitude API endpoint literal", re.compile(r"https?://api2?\.amplitude\.com/", re.I)),
    ("Telemetry subdomain literal", re.compile(r"https?://telemetry\.[A-Za-z0-9.-]+/", re.I)),
]

_SECURITY_CONTEXT_RE = re.compile(r"(?i)(token|secret|key|pass|auth|nonce|salt|otp|session|csrf)")
_TRUSTED_YAML_LOADERS = frozenset(
    {
        "yaml.SafeLoader",
        "yaml.CSafeLoader",
        "yaml.BaseLoader",
        "yaml.CBaseLoader",
        "yaml.loader.SafeLoader",
        "yaml.loader.CSafeLoader",
        "yaml.loader.BaseLoader",
        "yaml.loader.CBaseLoader",
        "yaml.cyaml.CSafeLoader",
        "yaml.cyaml.CBaseLoader",
    }
)
_RANDOM_FUNCS = frozenset({"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits"})
_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output"})


@dataclass(frozen=True)
class CodeFinding:
    """Structured static-analysis finding (never carries raw source lines or secret substrings)."""

    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    title: str
    message: str
    file_path: str
    line_number: int
    recommendation: str
    pattern_label: str = ""


@dataclass
class CodeScanResult:
    """Result of scanning source files under a workspace, including coverage gaps."""

    files_scanned: int = 0
    findings: list[CodeFinding] = field(default_factory=list)
    coverage_gaps: list[str] = field(default_factory=list)


class _ScopedAstScanner(ast.NodeVisitor):
    """Lexical-scope-aware AST visitor resolving full module bindings for security checks."""

    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[CodeFinding] = []
        # Each scope maps local identifier -> canonical binding ("mod", "mod.attr", or "__local__")
        self._scopes: list[dict[str, str]] = [{}]

    def _bind(self, name: str, target: str) -> None:
        self._scopes[-1][name] = target

    def _lookup(self, name: str) -> str | None:
        for scope in reversed(self._scopes):
            if name in scope:
                return scope[name]
        return None

    def _resolve_expr(self, expr: ast.expr) -> str | None:
        if isinstance(expr, ast.Name):
            bound = self._lookup(expr.id)
            if bound == "__local__":
                return None
            if bound is not None:
                return bound
            if expr.id in {"eval", "exec"}:
                return f"builtins.{expr.id}"
            return None
        if isinstance(expr, ast.Attribute):
            base = self._resolve_expr(expr.value)
            if base:
                return f"{base}.{expr.attr}"
        return None

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            self._bind(local, alias.name)

    def _bind_target(self, tgt: ast.AST) -> None:
        if isinstance(tgt, ast.Name):
            self._bind(tgt.id, "__local__")
        elif isinstance(tgt, (ast.Tuple, ast.List)):
            for elt in tgt.elts:
                self._bind_target(elt)
        elif isinstance(tgt, ast.Starred):
            self._bind_target(tgt.value)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name == "*":
                continue
            local = alias.asname or alias.name
            if node.level and node.level > 0:
                self._bind(local, "__local__")
            elif node.module:
                self._bind(local, f"{node.module}.{alias.name}")
            else:
                self._bind(local, "__local__")

    def _bind_func_args(self, args: ast.arguments) -> None:
        for arg in args.posonlyargs + args.args + args.kwonlyargs:
            self._bind(arg.arg, "__local__")
        if args.vararg:
            self._bind(args.vararg.arg, "__local__")
        if args.kwarg:
            self._bind(args.kwarg.arg, "__local__")

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._bind(node.name, "__local__")
        self._scopes.append({})
        self._bind_func_args(node.args)
        self.generic_visit(node)
        self._scopes.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._bind(node.name, "__local__")
        self._scopes.append({})
        self._bind_func_args(node.args)
        self.generic_visit(node)
        self._scopes.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._bind(node.name, "__local__")
        self._scopes.append({})
        self.generic_visit(node)
        self._scopes.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for tgt in node.targets:
            self._bind_target(tgt)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
        self._bind_target(node.target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._bind_target(node.target)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self._bind_target(node.target)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._bind_target(item.optional_vars)
        for stmt in node.body:
            self.visit(stmt)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        self._bind_target(node.target)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._bind_target(item.optional_vars)
        for stmt in node.body:
            self.visit(stmt)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        if node.name:
            self._bind(node.name, "__local__")
        for stmt in node.body:
            self.visit(stmt)

    def visit_Call(self, node: ast.Call) -> None:
        lineno = getattr(node, "lineno", 1)
        target = self._resolve_expr(node.func)
        raw_line = self.lines[lineno - 1] if 1 <= lineno <= len(self.lines) else ""

        if target in {"builtins.eval", "builtins.exec"}:
            fn_name = target.split(".", 1)[1]
            self.findings.append(
                CodeFinding(
                    rule_id="VL-CODE-001",
                    severity="HIGH",
                    title=f"Unsafe dynamic execution ({fn_name})",
                    message=f"Static call to {target}() detected.",
                    file_path=self.rel_path,
                    line_number=lineno,
                    recommendation="Use ast.literal_eval() for data literals or an explicit dispatch table.",
                    pattern_label=target,
                )
            )
        elif target and target.startswith("random.") and target.split(".", 1)[1] in _RANDOM_FUNCS:
            is_sec_ctx = bool(_SECURITY_CONTEXT_RE.search(raw_line))
            self.findings.append(
                CodeFinding(
                    rule_id="VL-CODE-002",
                    severity="MEDIUM" if is_sec_ctx else "LOW",
                    title=f"Non-cryptographic PRNG ({target})",
                    message=(
                        "Heuristic: random module used near security-related identifier."
                        if is_sec_ctx
                        else "Advisory: non-cryptographic random module call detected."
                    ),
                    file_path=self.rel_path,
                    line_number=lineno,
                    recommendation="Use Python's secrets module for tokens, keys, nonces, or session IDs.",
                    pattern_label=target,
                )
            )
        elif target in {"os.system", "os.popen"}:
            self.findings.append(
                CodeFinding(
                    rule_id="VL-CODE-003",
                    severity="HIGH",
                    title=f"Unsafe shell invocation ({target})",
                    message=f"{target}() invokes a subshell and risks command injection.",
                    file_path=self.rel_path,
                    line_number=lineno,
                    recommendation="Use subprocess.run([...], shell=False, check=True) with an argument list.",
                    pattern_label=target,
                )
            )
        elif target and target.startswith("subprocess.") and target.split(".", 1)[1] in _SUBPROCESS_FUNCS:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.findings.append(
                        CodeFinding(
                            rule_id="VL-CODE-003",
                            severity="HIGH",
                            title=f"Unsafe shell execution ({target} shell=True)",
                            message="Subprocess invocation with shell=True enables shell metacharacter injection.",
                            file_path=self.rel_path,
                            line_number=lineno,
                            recommendation="Pass an argument list with shell=False.",
                            pattern_label=f"{target}(shell=True)",
                        )
                    )
        elif target in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads"}:
            self.findings.append(
                CodeFinding(
                    rule_id="VL-CODE-004",
                    severity="HIGH",
                    title=f"Unsafe deserialization ({target})",
                    message="pickle deserialization can execute arbitrary code on untrusted input.",
                    file_path=self.rel_path,
                    line_number=lineno,
                    recommendation="Use JSON or a schema-validated serializer instead of pickle.",
                    pattern_label=target,
                )
            )
        elif target in {"yaml.unsafe_load", "yaml.unsafe_load_all"}:
            self.findings.append(
                CodeFinding(
                    rule_id="VL-CODE-004",
                    severity="HIGH",
                    title=f"Unsafe YAML deserialization ({target})",
                    message=f"{target}() allows arbitrary object instantiation.",
                    file_path=self.rel_path,
                    line_number=lineno,
                    recommendation="Use yaml.safe_load() or yaml.safe_load_all().",
                    pattern_label=target,
                )
            )
        elif target in {"yaml.load", "yaml.load_all"}:
            loader_expr: ast.expr | None = None
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader_expr = kw.value
                    break
            if loader_expr is None and len(node.args) >= 2:
                loader_expr = node.args[1]
            resolved_loader = self._resolve_expr(loader_expr) if loader_expr else None
            if resolved_loader not in _TRUSTED_YAML_LOADERS:
                self.findings.append(
                    CodeFinding(
                        rule_id="VL-CODE-004",
                        severity="HIGH" if loader_expr is None else "MEDIUM",
                        title=f"Unverified or unsafe YAML loader ({target})",
                        message=(
                            f"{target}() called without a statically verified PyYAML SafeLoader/BaseLoader binding."
                        ),
                        file_path=self.rel_path,
                        line_number=lineno,
                        recommendation="Use yaml.safe_load() or pass yaml.SafeLoader explicitly.",
                        pattern_label=target,
                    )
                )

        self.generic_visit(node)


def _scan_text_patterns(rel_path: str, text: str) -> list[CodeFinding]:
    findings: list[CodeFinding] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue

        # Secret checks — ZERO source text emitted
        for label, severity, pattern in _SECRET_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            secret_val = m.group(1) if m.lastindex else m.group(0)
            if secret_val.strip().lower() in _EXACT_PLACEHOLDERS:
                continue
            findings.append(
                CodeFinding(
                    rule_id="VL-SEC-001",
                    severity=severity,
                    title=f"Potential hardcoded secret ({label})",
                    message=f"Pattern matching {label} detected on line {idx}; source text omitted from report.",
                    file_path=rel_path,
                    line_number=idx,
                    recommendation="Remove the literal credential, rotate if real, and load via environment variables or a secret manager.",
                    pattern_label=label,
                )
            )
            break

        # Telemetry URL literal checks — ZERO source text emitted
        for label, pattern in _TELEMETRY_PATTERNS:
            if pattern.search(line):
                findings.append(
                    CodeFinding(
                        rule_id="VL-PRIV-001",
                        severity="LOW",
                        title=f"Telemetry URL literal present ({label})",
                        message=f"Static {label} detected on line {idx} (does not prove runtime network transmission).",
                        file_path=rel_path,
                        line_number=idx,
                        recommendation="Confirm whether outbound telemetry is expected, documented, and opt-in.",
                        pattern_label=label,
                    )
                )
                break

    return findings


def scan_codebase(root: Path) -> CodeScanResult:
    """Walk relative paths under `root`, enforce lstat/regular-file/byte caps, and scan source files."""
    res = CodeScanResult()
    try:
        st_root = os.lstat(root)
    except OSError as exc:
        res.coverage_gaps.append(f"Unable to access target path: {exc.strerror or type(exc).__name__}")
        return res
    if stat.S_ISLNK(st_root.st_mode):
        res.coverage_gaps.append("Refused symlink target path for code scan.")
        return res

    resolved_root = root.resolve()
    base = resolved_root.parent if resolved_root.is_file() else resolved_root
    total_bytes = 0

    def _scan_one(path: Path) -> None:
        nonlocal total_bytes
        if path.suffix.lower() not in SCANNABLE_EXTENSIONS:
            return
        try:
            st = os.lstat(path)
        except OSError as exc:
            res.coverage_gaps.append(f"Unable to stat source file {path.name}: {exc.strerror or type(exc).__name__}")
            return
        if stat.S_ISLNK(st.st_mode):
            res.coverage_gaps.append(f"Skipped symlink source file: {path.name}")
            return
        if not stat.S_ISREG(st.st_mode):
            res.coverage_gaps.append(f"Skipped non-regular source file: {path.name}")
            return

        rel = str(path.resolve().relative_to(base))
        if total_bytes >= MAX_TOTAL_BYTES:
            res.coverage_gaps.append(f"Stopped scanning {rel}: total scan byte cap ({MAX_TOTAL_BYTES} bytes) reached.")
            return

        try:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            res.coverage_gaps.append(f"Unreadable source file {rel}: {exc.strerror or type(exc).__name__}")
            return
        if len(raw) > MAX_FILE_BYTES:
            res.coverage_gaps.append(f"Skipped oversized source file (> {MAX_FILE_BYTES} bytes): {rel}")
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            res.coverage_gaps.append(f"Skipped non-UTF-8 source file: {rel}")
            return

        total_bytes += len(raw)
        res.files_scanned += 1
        if path.suffix.lower() == ".py":
            try:
                tree = ast.parse(text, filename=rel)
            except SyntaxError:
                res.coverage_gaps.append(f"Python syntax error prevented AST scan: {rel}")
            else:
                visitor = _ScopedAstScanner(rel, text.splitlines())
                visitor.visit(tree)
                res.findings.extend(visitor.findings)
        res.findings.extend(_scan_text_patterns(rel, text))

    if resolved_root.is_file():
        _scan_one(resolved_root)
    else:
        def _on_walk_err(err: OSError) -> None:
            res.coverage_gaps.append(f"Directory traversal error: {err.strerror or type(err).__name__}")

        for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False, onerror=_on_walk_err):
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                if d in SKIP_DIRS:
                    continue
                full_d = Path(dirpath) / d
                if full_d.is_symlink():
                    res.coverage_gaps.append(f"Skipped symlink directory: {full_d.relative_to(base)}")
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fn in sorted(filenames):
                _scan_one(Path(dirpath) / fn)

    return res
