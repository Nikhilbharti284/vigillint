"""Hardened risk scoring, strict policy validation, scoped expiring exceptions, and validated SPDX license screening."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .code_scanner import CodeFinding
from .parsers import DependencySpec, normalize_pep503
from .registry_intel import PackageMetadata

SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
VALID_FAIL_ON = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"})
VALID_ECOSYSTEMS = frozenset({"pypi", "npm"})
DEPENDENCY_EXCEPTION_RULE_IDS = frozenset(
    {
        "VL-SLOP-001",
        "VL-SLOP-002",
        "VL-SLOP-003",
        "VL-SLOP-004",
        "VL-PIN-001",
        "VL-LIC-001",
        "VL-LIC-002",
    }
)
ALLOWED_POLICY_KEYS = frozenset(
    {
        "reference_packages",
        "min_package_age_days",
        "min_release_count",
        "blocked_licenses",
        "allowed_licenses",
        "fail_on_severity",
        "fail_on_incomplete",
        "exceptions",
        "flag_unpinned_dependencies",
        "flag_unknown_licenses",
        "strict_slopsquatting_blocking",
    }
)
REQUIRED_EXCEPTION_KEYS = frozenset({"ecosystem", "name", "rule_id", "version", "expires_on"})

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 30,
    "HIGH": 18,
    "MEDIUM": 8,
    "LOW": 3,
}

POPULAR_PACKAGES: dict[str, tuple[str, ...]] = {
    "pypi": (
        "requests", "numpy", "pandas", "scipy", "flask", "django", "fastapi",
        "pydantic", "httpx", "aiohttp", "pytest", "boto3", "openai", "anthropic",
        "langchain", "sqlalchemy", "cryptography", "pillow", "jinja2", "typer",
        "rich", "uvicorn", "celery", "redis", "urllib3", "pyyaml",
        "beautifulsoup4", "scikit-learn", "tensorflow", "torch",
    ),
    "npm": (
        "react", "react-dom", "next", "express", "lodash", "axios", "typescript",
        "eslint", "webpack", "vite", "tailwindcss", "zod", "prisma", "mongoose",
        "dotenv", "chalk", "commander", "jest", "vitest", "moment", "dayjs",
        "uuid", "jsonwebtoken", "bcrypt", "cors", "openai",
    ),
}

DEFAULT_BLOCKED_LICENSES: tuple[str, ...] = (
    "GPL-3.0", "AGPL-3.0", "GPL-2.0", "SSPL-1.0", "LGPL-3.0", "EUPL-1.2", "CPAL-1.0",
)

DEFAULT_ALLOWED_LICENSES: tuple[str, ...] = (
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC",
    "PSF-2.0", "0BSD", "Unlicense", "MPL-2.0", "CC0-1.0",
)

_VERBOSE_LICENSE_MAP: dict[str, str] = {
    "GNU GENERAL PUBLIC LICENSE V3 (GPLV3)": "GPL-3.0-only",
    "GNU GENERAL PUBLIC LICENSE V3 OR LATER (GPLV3+)": "GPL-3.0-or-later",
    "GNU AFFERO GENERAL PUBLIC LICENSE V3": "AGPL-3.0-only",
    "GNU AFFERO GENERAL PUBLIC LICENSE V3 OR LATER (AGPLV3+)": "AGPL-3.0-or-later",
    "GNU GENERAL PUBLIC LICENSE V2 (GPLV2)": "GPL-2.0-only",
    "GNU LESSER GENERAL PUBLIC LICENSE V3 (LGPLV3)": "LGPL-3.0-only",
    "GNU LESSER GENERAL PUBLIC LICENSE V3 OR LATER (LGPLV3+)": "LGPL-3.0-or-later",
    "SERVER SIDE PUBLIC LICENSE": "SSPL-1.0",
    "MIT LICENSE": "MIT",
    "APACHE SOFTWARE LICENSE": "Apache-2.0",
    "BSD LICENSE": "BSD-3-Clause",
    "ISC LICENSE (ISCL)": "ISC",
    "PYTHON SOFTWARE FOUNDATION LICENSE": "PSF-2.0",
    "MOZILLA PUBLIC LICENSE 2.0 (MPL 2.0)": "MPL-2.0",
}

_SPDX_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*$", flags=re.ASCII)


@dataclass(frozen=True)
class PolicyException:
    """Strictly scoped, version-pinned, expiring exception rule."""

    ecosystem: str
    name: str
    rule_id: str
    version: str
    expires_on: str  # YYYY-MM-DD

    def is_active(self, today: date | None = None) -> bool:
        ref = today or datetime.now(timezone.utc).date()
        try:
            exp = date.fromisoformat(self.expires_on)
            return ref <= exp
        except ValueError:
            return False

    def matches(self, ecosystem: str, normalized_name: str, rule_id: str, version: str | None) -> bool:
        if not self.is_active():
            return False
        if version is None:
            return False
        return (
            self.ecosystem.lower() == ecosystem.lower()
            and self.name.lower() == normalized_name.lower()
            and self.rule_id.upper() == rule_id.upper()
            and self.version == version
        )


def _require_bool(val: Any, field_name: str) -> bool:
    if not isinstance(val, bool):
        raise ValueError(f"Policy field '{field_name}' must be a boolean.")
    return val


def _require_non_neg_int(val: Any, field_name: str) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise ValueError(f"Policy field '{field_name}' must be a non-negative integer.")
    return val


def _require_str_list(val: Any, field_name: str) -> list[str]:
    if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
        raise ValueError(f"Policy field '{field_name}' must be a list of non-empty strings.")
    return [x.strip() for x in val]


def _require_non_empty_str(val: Any, field_name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Field '{field_name}' must be a non-empty string.")
    return val.strip()


@dataclass
class VigilPolicy:
    """Strictly validated screening & risk policy (`.vigillint.json`)."""

    min_package_age_days: int = 30
    min_release_count: int = 2
    blocked_licenses: list[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_LICENSES))
    allowed_licenses: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_LICENSES))
    fail_on_severity: str = "HIGH"
    fail_on_incomplete: bool = False
    exceptions: list[PolicyException] = field(default_factory=list)
    flag_unpinned_dependencies: bool = True
    flag_unknown_licenses: bool = True
    strict_slopsquatting_blocking: bool = False
    reference_packages: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None, *, explicit: bool = False) -> "VigilPolicy":
        if path is None:
            return cls()
        if not path.exists():
            if explicit:
                raise ValueError(f"Explicit policy file does not exist: {path}")
            return cls()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid policy file {path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError(f"Policy file {path} must contain a JSON object.")

        unknown_keys = sorted(set(raw.keys()) - ALLOWED_POLICY_KEYS)
        if unknown_keys:
            raise ValueError(f"Unknown policy key(s): {', '.join(unknown_keys)}")

        raw_fail_on = raw.get("fail_on_severity", "HIGH")
        if not isinstance(raw_fail_on, str) or raw_fail_on.upper() not in VALID_FAIL_ON:
            raise ValueError(f"Invalid fail_on_severity; expected one of {sorted(VALID_FAIL_ON)}.")
        fail_on = raw_fail_on.upper()

        parsed_exceptions: list[PolicyException] = []
        raw_excs = raw.get("exceptions", [])
        if not isinstance(raw_excs, list):
            raise ValueError("Policy field 'exceptions' must be a list of scoped exception objects.")
        for idx, item in enumerate(raw_excs):
            if not isinstance(item, dict):
                raise ValueError(f"Exception #{idx} must be a JSON object.")
            extra_keys = sorted(set(item.keys()) - REQUIRED_EXCEPTION_KEYS)
            missing_keys = sorted(REQUIRED_EXCEPTION_KEYS - set(item.keys()))
            if extra_keys:
                raise ValueError(f"Exception #{idx} contains unknown key(s): {', '.join(extra_keys)}")
            if missing_keys:
                raise ValueError(f"Exception #{idx} missing required key(s): {', '.join(missing_keys)}")

            eco = _require_non_empty_str(item["ecosystem"], "exceptions[].ecosystem").lower()
            if eco not in VALID_ECOSYSTEMS:
                raise ValueError(f"Exception #{idx} invalid ecosystem '{eco}'; expected 'pypi' or 'npm'.")
            name = _require_non_empty_str(item["name"], "exceptions[].name").lower()
            rule_id = _require_non_empty_str(item["rule_id"], "exceptions[].rule_id").upper()
            if rule_id not in DEPENDENCY_EXCEPTION_RULE_IDS:
                raise ValueError(f"Exception #{idx} unsupported rule_id '{rule_id}'; package exceptions apply only to dependency rules.")
            version = _require_non_empty_str(item["version"], "exceptions[].version")
            expires_on = _require_non_empty_str(item["expires_on"], "exceptions[].expires_on")
            try:
                date.fromisoformat(expires_on)
            except ValueError as exc:
                raise ValueError(f"Exception #{idx} invalid ISO date expires_on '{expires_on}'.") from exc

            parsed_exceptions.append(
                PolicyException(
                    ecosystem=eco,
                    name=name,
                    rule_id=rule_id,
                    version=version,
                    expires_on=expires_on,
                )
            )

        blocked = (
            _require_str_list(raw["blocked_licenses"], "blocked_licenses")
            if "blocked_licenses" in raw
            else list(DEFAULT_BLOCKED_LICENSES)
        )
        allowed = (
            _require_str_list(raw["allowed_licenses"], "allowed_licenses")
            if "allowed_licenses" in raw
            else list(DEFAULT_ALLOWED_LICENSES)
        )

        references = raw.get("reference_packages", {})
        if not isinstance(references, dict) or set(references) - VALID_ECOSYSTEMS:
            raise ValueError("reference_packages accepts only pypi and npm keys.")
        normalized = {}
        for eco, names in references.items():
            names = _require_str_list(names, f"reference_packages.{eco}")
            if len(names) > 250:
                raise ValueError("Use at most 250 reference packages per ecosystem.")
            pattern = r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?" if eco == "pypi" else r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
            if any(len(name) > 100 or not re.fullmatch(pattern, name.lower()) for name in names):
                raise ValueError(f"Invalid package name in reference_packages.{eco}.")
            normalized[eco] = sorted({normalize_pep503(n) if eco == "pypi" else n.lower() for n in names})

        return cls(
            reference_packages=normalized,
            min_package_age_days=_require_non_neg_int(raw.get("min_package_age_days", 30), "min_package_age_days"),
            min_release_count=_require_non_neg_int(raw.get("min_release_count", 2), "min_release_count"),
            blocked_licenses=blocked,
            allowed_licenses=allowed,
            fail_on_severity=fail_on,
            fail_on_incomplete=_require_bool(raw.get("fail_on_incomplete", False), "fail_on_incomplete"),
            exceptions=parsed_exceptions,
            flag_unpinned_dependencies=_require_bool(raw.get("flag_unpinned_dependencies", True), "flag_unpinned_dependencies"),
            flag_unknown_licenses=_require_bool(raw.get("flag_unknown_licenses", True), "flag_unknown_licenses"),
            strict_slopsquatting_blocking=_require_bool(raw.get("strict_slopsquatting_blocking", False), "strict_slopsquatting_blocking"),
        )

    def has_exception(self, ecosystem: str, normalized_name: str, rule_id: str, version: str | None) -> bool:
        return any(ex.matches(ecosystem, normalized_name, rule_id, version) for ex in self.exceptions)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


@dataclass(frozen=True)
class Finding:
    """Unified finding emitted by dependency, license, or code rules (zero raw source snippets)."""

    rule_id: str
    category: str
    severity: str
    target: str
    title: str
    description: str
    recommendation: str
    source_file: str
    line_number: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanReport:
    """Complete VigilLint screening result."""

    project_name: str
    scanned_at: str
    risk_score: int | None
    grade: str
    dependencies_scanned: int
    files_scanned: int
    findings: list[Finding]
    inventory_components: list[dict[str, Any]]
    policy_summary: dict[str, Any]
    coverage_gaps: list[str] = field(default_factory=list)
    gate_passed: bool = True

    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def should_fail(self, fail_on_severity: str, fail_on_incomplete: bool = False) -> bool:
        if fail_on_incomplete and self.coverage_gaps:
            return True
        if fail_on_severity.upper() == "NONE":
            return False
        threshold = SEVERITY_RANK.get(fail_on_severity.upper(), SEVERITY_RANK["HIGH"])
        return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "inventoryFormat": "VigilLint-Direct-Inventory",
            "specVersion": "3.0",
            "scopeNote": "Direct manifest declarations only (non-transitive; not a resolved lockfile SBOM).",
            "project_name": self.project_name,
            "scanned_at": self.scanned_at,
            "summary": {
                "coverage_status": "INCOMPLETE" if self.coverage_gaps else "COMPLETE",
                "risk_score": self.risk_score,
                "grade": self.grade,
                "gate_passed": self.gate_passed,
                "dependencies_scanned": self.dependencies_scanned,
                "files_scanned": self.files_scanned,
                "total_findings": len(self.findings),
                "coverage_gaps_count": len(self.coverage_gaps),
                "severity_counts": self.severity_counts(),
            },
            "policy": self.policy_summary,
            "coverage_gaps": self.coverage_gaps,
            "components": self.inventory_components,
            "findings": [asdict(f) for f in self.findings],
        }


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def find_nearest_typosquat(
    ecosystem: str, normalized_name: str, additional: tuple[str, ...] = ()
) -> tuple[str, int] | None:
    popular = POPULAR_PACKAGES.get(ecosystem, ()) + additional
    if normalized_name in popular or len(normalized_name) < 4:
        return None
    best: tuple[str, int] | None = None
    for target in popular:
        if abs(len(normalized_name) - len(target)) > 2:
            continue
        dist = _damerau_levenshtein(normalized_name, target)
        max_dist = 1 if len(target) <= 5 else 2
        if 1 <= dist <= max_dist:
            if best is None or dist < best[1]:
                best = (target, dist)
    return best


def _canonicalize_license_id(raw: str) -> str:
    s = re.sub(r"\s+", " ", raw).strip()
    up = s.upper()
    return _VERBOSE_LICENSE_MAP.get(up, s)


def _classify_single_license(
    lic_id: str,
    exception_id: str | None,
    allowed: list[str],
    blocked: list[str],
) -> tuple[str, str | None]:
    """Classify an SPDX license ID (with optional WITH exception) without silently discarding WITH."""
    full_expr = f"{lic_id} WITH {exception_id}" if exception_id else lic_id
    full_up = full_expr.upper()

    # Match explicit "LICENSE WITH EXCEPTION" pairs in blocked_licenses first, then allowed_licenses
    if exception_id is not None:
        for b in blocked:
            if b.strip().upper() == full_up:
                return "BLOCKED", b
        for a in allowed:
            if a.strip().upper() == full_up:
                return "ALLOWED", a

    base_up = lic_id.upper()
    compact = base_up.replace("-", "").replace(".", "").replace("V", "")

    for b in blocked:
        b_up = b.strip().upper()
        b_compact = b_up.replace("-", "").replace(".", "").replace("V", "")
        if (
            base_up == b_up
            or base_up.startswith(f"{b_up}-")
            or base_up.startswith(f"{b_up}+")
            or compact == b_compact
            or (b_up == "SSPL-1.0" and base_up.startswith("SSPL"))
        ):
            return "BLOCKED", b

    if exception_id is not None:
        # Unknown WITH modifier on a permissive/unblocked license cannot silently be treated as plain allowed
        return "UNKNOWN", None

    for a in allowed:
        a_up = a.strip().upper()
        if base_up == a_up:
            return "ALLOWED", a

    return "UNKNOWN", None


class _SpdxSyntaxError(Exception):
    pass


def evaluate_spdx_expression(
    raw_expr: str | None,
    allowed_licenses: list[str],
    blocked_licenses: list[str],
) -> tuple[str, str | None]:
    """Strictly parse and evaluate an SPDX boolean expression (OR, AND, WITH, balanced parentheses).

    Returns `(outcome, matched_rule)` where `outcome` is `"ALLOWED"`, `"BLOCKED"`, or `"UNKNOWN"`.
    Malformed expressions (unclosed parens, stray operators, invalid WITH) fail closed as `"UNKNOWN"`.
    """
    if not raw_expr or not raw_expr.strip():
        return "UNKNOWN", None

    canon = _canonicalize_license_id(raw_expr)
    tokens = re.findall(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[^()\s]+", canon, flags=re.I)
    if not tokens:
        return "UNKNOWN", None

    pos = 0

    def _parse_or() -> tuple[str, str | None]:
        nonlocal pos
        branches = [_parse_and()]
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            branches.append(_parse_and())
        for outcome, rule in branches:
            if outcome == "ALLOWED":
                return "ALLOWED", rule
        for outcome, rule in branches:
            if outcome == "UNKNOWN":
                return "UNKNOWN", rule
        return "BLOCKED", branches[0][1]

    def _parse_and() -> tuple[str, str | None]:
        nonlocal pos
        branches = [_parse_atom()]
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            branches.append(_parse_atom())
        for outcome, rule in branches:
            if outcome == "BLOCKED":
                return "BLOCKED", rule
        for outcome, rule in branches:
            if outcome == "UNKNOWN":
                return "UNKNOWN", rule
        return "ALLOWED", branches[0][1]

    def _parse_atom() -> tuple[str, str | None]:
        nonlocal pos
        if pos >= len(tokens):
            raise _SpdxSyntaxError("Unexpected end of expression")
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            res = _parse_or()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise _SpdxSyntaxError("Unclosed parenthesis")
            pos += 1
            return res
        if tok in {")"} or tok.upper() in {"AND", "OR", "WITH"}:
            raise _SpdxSyntaxError(f"Unexpected token {tok}")
        if not _SPDX_ID_RE.match(tok):
            raise _SpdxSyntaxError(f"Invalid SPDX token {tok}")
        pos += 1
        exc_id: str | None = None
        if pos < len(tokens) and tokens[pos].upper() == "WITH":
            pos += 1
            if pos >= len(tokens):
                raise _SpdxSyntaxError("Missing exception after WITH")
            cand = tokens[pos]
            if cand in {"(", ")"} or cand.upper() in {"AND", "OR", "WITH"} or not _SPDX_ID_RE.match(cand):
                raise _SpdxSyntaxError("Invalid WITH exception identifier")
            exc_id = cand
            pos += 1
        return _classify_single_license(tok, exc_id, allowed_licenses, blocked_licenses)

    try:
        result = _parse_or()
        if pos != len(tokens):
            return "UNKNOWN", None
        return result
    except _SpdxSyntaxError:
        return "UNKNOWN", None


def compute_risk_score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    raw = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = min(100, raw)
    if score <= 10:
        grade = "A"
    elif score <= 25:
        grade = "B"
    elif score <= 45:
        grade = "C"
    elif score <= 70:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def extract_exact_version(dep: DependencySpec) -> str | None:
    if dep.pin_kind != "exact" or not dep.is_public_registry_queryable:
        return None
    if dep.exact_version_value is not None:
        return dep.exact_version_value
    spec = dep.version_spec.strip()
    if dep.ecosystem == "pypi":
        return spec.lstrip("=").strip()
    return spec.strip()


def evaluate_scan(
    project_name: str,
    dependencies: list[DependencySpec],
    registry_metadata: dict[tuple[str, str, str | None], PackageMetadata],
    code_findings: list[CodeFinding],
    files_scanned: int,
    policy: VigilPolicy,
    coverage_gaps: list[str] | None = None,
) -> ScanReport:
    findings: list[Finding] = []
    inventory_components: list[dict[str, Any]] = []
    gaps = list(coverage_gaps or [])

    for dep in dependencies:
        exact_ver = extract_exact_version(dep)
        key = (dep.ecosystem, dep.normalized_name, exact_ver)
        meta = registry_metadata.get(key)
        resolved_ver = meta.resolved_version if (meta and meta.version_verified) else exact_ver

        # Evaluate license classification label only (never echo raw untrusted external strings)
        license_status = "UNVERIFIED"
        matched_lic_rule: str | None = None
        if meta and meta.exists and meta.error is None and meta.version_verified:
            license_status, matched_lic_rule = evaluate_spdx_expression(
                meta.license_name,
                allowed_licenses=policy.allowed_licenses,
                blocked_licenses=policy.blocked_licenses,
            )

        inventory_components.append(
            {
                "name": dep.name,
                "normalized_name": dep.normalized_name,
                "ecosystem": dep.ecosystem,
                "section": dep.section,
                "group": dep.group,
                "extras": list(dep.extras),
                "version_spec": dep.version_spec,
                "pin_kind": dep.pin_kind,
                "source_kind": dep.source_kind,
                "has_hashes": dep.has_hashes,
                "resolved_version": resolved_ver,
                "version_verified": meta.version_verified if meta else False,
                "latest_version": meta.latest_version if meta else None,
                "license_status": license_status,
                "matched_license_rule": matched_lic_rule,
                "age_days": meta.age_days if meta else None,
                "release_count": meta.release_count if meta else None,
                "exists": meta.exists if meta else None,
                "source_file": dep.source_file,
                "line_number": dep.line_number,
            }
        )

        # Unpinned / non-exact version check
        if (
            policy.flag_unpinned_dependencies
            and dep.is_unpinned
            and not policy.has_exception(dep.ecosystem, dep.normalized_name, "VL-PIN-001", resolved_ver)
        ):
            findings.append(
                Finding(
                    rule_id="VL-PIN-001",
                    category="SUPPLY_CHAIN",
                    severity="MEDIUM",
                    target=f"{dep.ecosystem}:{dep.name}",
                    title=f"Non-exact dependency pin {dep.name} ({dep.pin_kind})",
                    description=(
                        f"Dependency {dep.name} uses a {dep.pin_kind} specifier (source: {dep.source_kind})."
                    ),
                    recommendation="Pin to an exact version or immutable 40-char commit SHA plus lockfile hashes.",
                    source_file=dep.source_file,
                    line_number=dep.line_number,
                    metadata={"pin_kind": dep.pin_kind, "source_kind": dep.source_kind},
                )
            )

        if not dep.is_public_registry_queryable:
            gaps.append(
                f"Skipped public registry lookup for non-public dependency {dep.ecosystem}:{dep.name} (source={dep.source_kind})."
            )
            continue

        if meta is None:
            gaps.append(f"Registry metadata unavailable for {dep.ecosystem}:{dep.name} (offline or skipped).")
            continue

        if meta.error is not None:
            gaps.append(f"Registry lookup incomplete for {dep.ecosystem}:{dep.name} (code={meta.error}).")
            continue

        if not meta.exists:
            if not policy.has_exception(dep.ecosystem, dep.normalized_name, "VL-SLOP-001", resolved_ver):
                findings.append(
                    Finding(
                        rule_id="VL-SLOP-001",
                        category="SLOPSQUATTING",
                        severity="CRITICAL",
                        target=f"{dep.ecosystem}:{dep.name}",
                        title=f"Package {dep.name} not found on public {dep.ecosystem} registry (HTTP 404)",
                        description=(
                            f"{dep.name} returned HTTP 404 on public {dep.ecosystem}. "
                            "Verify whether this is an unconfigured private package or an unregistered/hallucinated name."
                        ),
                        recommendation="Configure private registry provenance or remove the unregistered dependency.",
                        source_file=dep.source_file,
                        line_number=dep.line_number,
                        metadata={"ecosystem": dep.ecosystem, "exists": False},
                    )
                )
            continue

        is_young = meta.age_days is not None and meta.age_days < policy.min_package_age_days
        is_low_rel = meta.release_count < policy.min_release_count and (meta.age_days is None or meta.age_days < 90)

        if is_young and not policy.has_exception(dep.ecosystem, dep.normalized_name, "VL-SLOP-002", resolved_ver):
            findings.append(
                Finding(
                    rule_id="VL-SLOP-002",
                    category="SLOPSQUATTING",
                    severity="HIGH" if policy.strict_slopsquatting_blocking else "MEDIUM",
                    target=f"{dep.ecosystem}:{dep.name}",
                    title=f"Newly published package {dep.name} ({meta.age_days:.1f} days old)",
                    description=(
                        f"{dep.name} was first published {meta.age_days:.1f} days ago (threshold: {policy.min_package_age_days} days)."
                    ),
                    recommendation="Review package provenance and maintainer history before adopting.",
                    source_file=dep.source_file,
                    line_number=dep.line_number,
                    metadata={"age_days": meta.age_days, "created_at": meta.created_at},
                )
            )

        if is_low_rel and not policy.has_exception(dep.ecosystem, dep.normalized_name, "VL-SLOP-003", resolved_ver):
            findings.append(
                Finding(
                    rule_id="VL-SLOP-003",
                    category="SLOPSQUATTING",
                    severity="MEDIUM" if policy.strict_slopsquatting_blocking else "LOW",
                    target=f"{dep.ecosystem}:{dep.name}",
                    title=f"Low-maturity package {dep.name} ({meta.release_count} release)",
                    description=f"{dep.name} has {meta.release_count} release(s) on {dep.ecosystem}.",
                    recommendation="Inspect package contents and upstream repository.",
                    source_file=dep.source_file,
                    line_number=dep.line_number,
                    metadata={"release_count": meta.release_count},
                )
            )

        typo = find_nearest_typosquat(
            dep.ecosystem, dep.normalized_name, tuple(policy.reference_packages.get(dep.ecosystem, []))
        )
        if typo and not policy.has_exception(dep.ecosystem, dep.normalized_name, "VL-SLOP-004", resolved_ver):
            similar_pkg, edit_dist = typo
            elevated = is_young or is_low_rel or policy.strict_slopsquatting_blocking
            findings.append(
                Finding(
                    rule_id="VL-SLOP-004",
                    category="SLOPSQUATTING",
                    severity="HIGH" if elevated else "MEDIUM",
                    target=f"{dep.ecosystem}:{dep.name}",
                    title=f"Name similarity to reference package {similar_pkg} (distance {edit_dist})",
                    description=f"Package {dep.name} is within Damerau-Levenshtein distance {edit_dist} of {similar_pkg}.",
                    recommendation=f"Confirm {dep.name} was intended rather than {similar_pkg}.",
                    source_file=dep.source_file,
                    line_number=dep.line_number,
                    metadata={"similar_to": similar_pkg, "distance": edit_dist},
                )
            )

        # Require verified exact-version metadata before evaluating license on exact pins
        if exact_ver is not None and (not meta.version_verified or meta.resolved_version != exact_ver):
            gaps.append(
                f"Exact-version license metadata unverified for {dep.ecosystem}:{dep.name}=={exact_ver}."
            )
            continue

        # SPDX License Policy Screening
        if license_status == "BLOCKED":
            if not policy.has_exception(dep.ecosystem, dep.normalized_name, "VL-LIC-001", resolved_ver):
                findings.append(
                    Finding(
                        rule_id="VL-LIC-001",
                        category="LICENSE",
                        severity="HIGH",
                        target=f"{dep.ecosystem}:{dep.name}",
                        title=f"Blocked copyleft/viral license policy match ({matched_lic_rule}) in {dep.name}",
                        description=(
                            f"{dep.name} ({resolved_ver or 'latest'}) violated blocked license policy rule '{matched_lic_rule}'."
                        ),
                        recommendation="Replace with a permitted library or add a scoped, version-pinned, expiring exception.",
                        source_file=dep.source_file,
                        line_number=dep.line_number,
                        metadata={"matched_rule": matched_lic_rule, "resolved_version": resolved_ver},
                    )
                )
        elif license_status == "UNKNOWN":
            gaps.append(
                f"Missing, malformed, or unrecognized license evidence for {dep.ecosystem}:{dep.name} ({resolved_ver or 'latest'})."
            )
            if policy.flag_unknown_licenses and not policy.has_exception(
                dep.ecosystem, dep.normalized_name, "VL-LIC-002", resolved_ver
            ):
                findings.append(
                    Finding(
                        rule_id="VL-LIC-002",
                        category="LICENSE",
                        severity="LOW",
                        target=f"{dep.ecosystem}:{dep.name}",
                        title=f"Unrecognized, malformed, or missing license for {dep.name}",
                        description="License metadata could not be validated against configured allowed_licenses or blocked_licenses.",
                        recommendation="Inspect the upstream LICENSE file manually.",
                        source_file=dep.source_file,
                        line_number=dep.line_number,
                        metadata={"license_status": "UNKNOWN", "resolved_version": resolved_ver},
                    )
                )

    for cf in code_findings:
        category = "PRIVACY" if cf.rule_id.startswith("VL-PRIV") else "CODE_SECURITY"
        findings.append(
            Finding(
                rule_id=cf.rule_id,
                category=category,
                severity=cf.severity,
                target=f"{cf.file_path}:{cf.line_number}",
                title=cf.title,
                description=cf.message,
                recommendation=cf.recommendation,
                source_file=cf.file_path,
                line_number=cf.line_number,
                metadata={"pattern_label": cf.pattern_label},
            )
        )

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.source_file, f.line_number))
    if not gaps and not dependencies and not files_scanned:
        gaps.append("No supported source files or dependency declarations were scanned.")
    risk_score, grade = (None, "INCOMPLETE") if gaps else compute_risk_score_and_grade(findings)

    report = ScanReport(
        project_name=project_name,
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        risk_score=risk_score,
        grade=grade,
        dependencies_scanned=len(dependencies),
        files_scanned=files_scanned,
        findings=findings,
        inventory_components=inventory_components,
        policy_summary=asdict(policy),
        coverage_gaps=gaps,
    )
    report.gate_passed = not report.should_fail(policy.fail_on_severity, policy.fail_on_incomplete)
    return report
