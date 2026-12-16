"""Hardened async PyPI and npm registry intelligence fetcher with response identity verification, bound redirects, and pre-extend streaming cap."""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlparse

import httpx

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

CACHE_FILENAME = ".vigillint_cache.json"
CACHE_LOCK_FILENAME = ".vigillint_cache.lock"
CACHE_SCHEMA_VERSION = 5
CACHE_TTL_SECONDS = 24 * 60 * 60  # 24 hours for positive metadata
NEGATIVE_CACHE_TTL_SECONDS = 60 * 60  # 1 hour for 404 responses
MAX_CACHE_ENTRIES = 5000
MAX_CACHE_BYTES = 10 * 1024 * 1024  # 10 MiB bounded cache read
MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MiB pre-extend streaming cap
DEFAULT_USER_AGENT = "VigilLint/1.1.0 (+https://github.com/Nikhilbharti284/vigillint)"


def _norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class PackageMetadata:
    """Normalized metadata fetched from PyPI or npm public JSON APIs."""

    name: str
    ecosystem: str  # "pypi" | "npm"
    exists: bool
    created_at: str | None = None
    age_days: float | None = None
    release_count: int = 0
    latest_version: str | None = None
    resolved_version: str | None = None
    version_verified: bool = True
    license_name: str | None = None
    licenses_all: tuple[str, ...] = ()
    homepage: str | None = None
    author: str | None = None
    fetched_at: float = 0.0
    from_cache: bool = False
    error: str | None = None  # Structured error code only

    @property
    def cache_key(self) -> str:
        ver_suffix = f"@{self.resolved_version}" if self.resolved_version else ""
        return f"{self.ecosystem}:{self.name.lower()}{ver_suffix}"


def _parse_iso_datetime(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _compute_age_days(created_at: str | None, now: datetime | None = None) -> float | None:
    dt = _parse_iso_datetime(created_at)
    if dt is None:
        return None
    ref = now or datetime.now(timezone.utc)
    delta = (ref - dt).total_seconds() / 86400.0
    return round(max(delta, 0.0), 2)


def _extract_pypi_licenses(info: dict[str, Any]) -> tuple[str | None, tuple[str, ...]]:
    """Extract PEP 639 license_expression, bounded license field, and ALL license classifiers."""
    found: list[str] = []

    expr = info.get("license_expression")
    if isinstance(expr, str) and expr.strip() and expr.strip().upper() != "UNKNOWN":
        found.append(expr.strip()[:200])

    raw_lic = info.get("license")
    if isinstance(raw_lic, str):
        stripped = raw_lic.strip()
        if stripped and stripped.upper() != "UNKNOWN" and ("\n" not in stripped and len(stripped) <= 200):
            if stripped not in found:
                found.append(stripped)

    classifiers = info.get("classifiers") or []
    for c in classifiers:
        if isinstance(c, str) and c.startswith("License ::"):
            parts = [p.strip() for p in c.split("::")]
            if len(parts) >= 2 and parts[-1] not in found:
                found.append(parts[-1][:200])

    primary = found[0] if found else None
    return primary, tuple(found)


def _extract_pypi_earliest_upload(releases: dict[str, Any]) -> str | None:
    earliest_dt: datetime | None = None
    earliest_iso: str | None = None
    for files in releases.values():
        if not isinstance(files, list):
            continue
        for f in files:
            if not isinstance(f, dict):
                continue
            ts = f.get("upload_time_iso_8601") or f.get("upload_time")
            dt = _parse_iso_datetime(ts)
            if dt and (earliest_dt is None or dt < earliest_dt):
                earliest_dt = dt
                earliest_iso = dt.isoformat()
    return earliest_iso


def _extract_npm_license_from_obj(obj: dict[str, Any]) -> str | None:
    lic = obj.get("license")
    if isinstance(lic, str) and lic.strip():
        return lic.strip()[:200]
    if isinstance(lic, dict) and isinstance(lic.get("type"), str) and lic["type"].strip():
        return lic["type"].strip()[:200]
    return None


def _extract_npm_license(
    data: dict[str, Any], expected_name: str, exact_version: str | None = None
) -> tuple[str | None, str | None, bool, str | None]:
    """Return (license_name, resolved_version, version_verified, error_code).

    Strictly requires present, matching string identity fields on both top-level and selected version records.
    """
    resp_name = data.get("name")
    if not isinstance(resp_name, str) or resp_name.strip().lower() != expected_name.lower():
        return None, None, False, "IDENTITY_MISMATCH"

    versions = data.get("versions") or {}
    if exact_version is not None:
        v_obj = versions.get(exact_version)
        if not isinstance(v_obj, dict):
            return None, None, False, "VERSION_NOT_FOUND"
        if not isinstance(v_obj.get("name"), str) or v_obj["name"].strip().lower() != expected_name.lower():
            return None, None, False, "IDENTITY_MISMATCH"
        if not isinstance(v_obj.get("version"), str) or v_obj["version"].strip() != exact_version:
            return None, None, False, "IDENTITY_MISMATCH"
        return _extract_npm_license_from_obj(v_obj), exact_version, True, None

    latest = (data.get("dist-tags") or {}).get("latest")
    if not isinstance(latest, str) or not latest.strip():
        return None, None, False, "IDENTITY_MISMATCH"
    v_obj = versions.get(latest)
    if not isinstance(v_obj, dict):
        return None, None, False, "IDENTITY_MISMATCH"
    if not isinstance(v_obj.get("name"), str) or v_obj["name"].strip().lower() != expected_name.lower():
        return None, None, False, "IDENTITY_MISMATCH"
    if not isinstance(v_obj.get("version"), str) or v_obj["version"].strip() != latest:
        return None, None, False, "IDENTITY_MISMATCH"
    return _extract_npm_license_from_obj(v_obj), latest, True, None


def _is_allowed_redirect(
    url: str,
    ecosystem: str,
    expected_name: str,
    expected_version: str | None = None,
) -> bool:
    """Strictly validate scheme, exact host, port 443, and endpoint bound to original package/version."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.port not in (None, 443):
        return False
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False
    host = (parsed.hostname or "").lower()

    if ecosystem == "pypi":
        if host != "pypi.org":
            return False
        parts = [p for p in parsed.path.split("/") if p]
        # Must be /pypi/<name>/json or /pypi/<name>/<ver>/json
        if len(parts) == 3 and parts[0] == "pypi" and parts[2] == "json":
            return expected_version is None and _norm_pypi(unquote(parts[1])) == _norm_pypi(expected_name)
        if len(parts) == 4 and parts[0] == "pypi" and parts[3] == "json":
            return (
                expected_version is not None
                and _norm_pypi(unquote(parts[1])) == _norm_pypi(expected_name)
                and unquote(parts[2]) == expected_version
            )
        return False

    if ecosystem == "npm":
        if host != "registry.npmjs.org":
            return False
        raw_path = unquote(parsed.path.lstrip("/"))
        return raw_path.lower() == expected_name.lower()

    return False


def _read_bounded_json_dict(path: Path) -> dict[str, Any]:
    if not path.exists() or path.is_symlink():
        return {}
    try:
        st = os.lstat(path)
        if st.st_size > MAX_CACHE_BYTES:
            return {}
        with open(path, "rb") as fh:
            raw_bytes = fh.read(MAX_CACHE_BYTES + 1)
        if len(raw_bytes) > MAX_CACHE_BYTES:
            return {}
        raw = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(raw, dict) or raw.get("schema_version") != CACHE_SCHEMA_VERSION:
            return {}
        entries = raw.get("entries")
        return entries if isinstance(entries, dict) else {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}


class RegistryCache:
    """Versioned, bounded, locked atomic local JSON cache with zero future-skew tolerance."""

    def __init__(
        self,
        cache_path: Path,
        ttl_seconds: int = CACHE_TTL_SECONDS,
        negative_ttl_seconds: int = NEGATIVE_CACHE_TTL_SECONDS,
    ) -> None:
        self.cache_path = cache_path
        self.lock_path = cache_path.parent / CACHE_LOCK_FILENAME
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.negative_ttl_seconds = max(1, int(negative_ttl_seconds))
        self._entries: dict[str, dict[str, Any]] = {}
        self._dirty_keys: set[str] = set()
        self._load()

    def _load(self) -> None:
        self._entries = _read_bounded_json_dict(self.cache_path)

    def get(
        self,
        ecosystem: str,
        name: str,
        exact_version: str | None = None,
        now_ts: float | None = None,
    ) -> PackageMetadata | None:
        ver_suffix = f"@{exact_version}" if exact_version else ""
        key = f"{ecosystem}:{name.lower()}{ver_suffix}"
        entry = self._entries.get(key)
        if not isinstance(entry, dict):
            return None

        if entry.get("ecosystem") != ecosystem or str(entry.get("name", "")).lower() != name.lower():
            return None

        if exact_version is not None:
            if entry.get("resolved_version") != exact_version or entry.get("version_verified") is not True:
                return None
        elif entry.get("exists") is True:
            if entry.get("version_verified") is not True or not isinstance(entry.get("resolved_version"), str) or not entry["resolved_version"].strip():
                return None

        raw_ts = entry.get("fetched_at")
        if not isinstance(raw_ts, (int, float)) or isinstance(raw_ts, bool) or not math.isfinite(float(raw_ts)):
            return None
        fetched_at = float(raw_ts)
        ref = now_ts if now_ts is not None else time.time()
        age = ref - fetched_at
        if age < 0.0:  # Zero future-skew tolerance
            return None

        exists = entry.get("exists")
        if not isinstance(exists, bool):
            return None

        ttl = self.ttl_seconds if exists else self.negative_ttl_seconds
        if age > ttl:
            return None

        try:
            licenses_all = tuple(str(x) for x in (entry.get("licenses_all") or []) if isinstance(x, str))
            return PackageMetadata(
                name=str(entry["name"]),
                ecosystem=str(entry["ecosystem"]),
                exists=exists,
                created_at=entry.get("created_at") if isinstance(entry.get("created_at"), str) else None,
                age_days=_compute_age_days(entry.get("created_at")),
                release_count=int(entry.get("release_count", 0)),
                latest_version=entry.get("latest_version") if isinstance(entry.get("latest_version"), str) else None,
                resolved_version=entry.get("resolved_version") if isinstance(entry.get("resolved_version"), str) else None,
                version_verified=bool(entry.get("version_verified", True)),
                license_name=entry.get("license_name") if isinstance(entry.get("license_name"), str) else None,
                licenses_all=licenses_all,
                homepage=entry.get("homepage") if isinstance(entry.get("homepage"), str) else None,
                author=entry.get("author") if isinstance(entry.get("author"), str) else None,
                fetched_at=fetched_at,
                from_cache=True,
                error=None,
            )
        except (KeyError, TypeError, ValueError):
            return None

    def set(self, meta: PackageMetadata, exact_version: str | None = None) -> None:
        if meta.error is not None:
            return
        if meta.exists and (not meta.version_verified or not isinstance(meta.resolved_version, str) or not meta.resolved_version.strip()):
            return
        if exact_version is not None and meta.resolved_version != exact_version:
            return
        ver_suffix = f"@{exact_version}" if exact_version else ""
        key = f"{meta.ecosystem}:{meta.name.lower()}{ver_suffix}"
        payload = asdict(meta)
        payload["from_cache"] = False
        payload["licenses_all"] = list(meta.licenses_all)
        self._entries[key] = payload
        self._dirty_keys.add(key)
        self._prune(self._entries)

    @staticmethod
    def _prune(entries: dict[str, dict[str, Any]]) -> None:
        if len(entries) > MAX_CACHE_ENTRIES:
            oldest_keys = sorted(
                entries.keys(),
                key=lambda k: float(entries[k].get("fetched_at", 0.0))
                if isinstance(entries[k].get("fetched_at"), (int, float))
                else 0.0,
            )[: len(entries) - MAX_CACHE_ENTRIES]
            for k in oldest_keys:
                entries.pop(k, None)

    def save(self) -> None:
        if not self._dirty_keys:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.lock_path, "a+", encoding="utf-8") as lock_fh:
                if fcntl is not None:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    merged = _read_bounded_json_dict(self.cache_path)
                    for k in self._dirty_keys:
                        if k in self._entries:
                            merged[k] = self._entries[k]
                    self._prune(merged)
                    self._entries = merged
                    self._dirty_keys.clear()

                    wrapper = {
                        "schema_version": CACHE_SCHEMA_VERSION,
                        "entries": merged,
                    }
                    fd, tmp_name = tempfile.mkstemp(
                        prefix=".vigillint_cache_",
                        suffix=".tmp",
                        dir=str(self.cache_path.parent),
                    )
                    try:
                        with os.fdopen(fd, "w", encoding="utf-8") as fh:
                            json.dump(wrapper, fh, indent=2, sort_keys=True)
                        os.replace(tmp_name, self.cache_path)
                    except Exception:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
                finally:
                    if fcntl is not None:
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass


def _default_cache_dir() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".cache")
    return base / "vigillint"


class RegistryIntelClient:
    """Async intelligence client for PyPI and npm public JSON endpoints."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        use_cache: bool = True,
        timeout: float = 10.0,
        concurrency: int = 10,
        transport: httpx.AsyncBaseTransport | None = None,
        ttl_seconds: int = CACHE_TTL_SECONDS,
        negative_ttl_seconds: int = NEGATIVE_CACHE_TTL_SECONDS,
    ) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        self.use_cache = use_cache
        self.timeout = timeout
        self.concurrency = min(concurrency, 32)
        self.transport = transport
        self.cache: RegistryCache | None = (
            RegistryCache(
                (cache_dir or _default_cache_dir()) / CACHE_FILENAME,
                ttl_seconds=ttl_seconds,
                negative_ttl_seconds=negative_ttl_seconds,
            )
            if use_cache
            else None
        )

    async def _safe_get_json(
        self,
        client: httpx.AsyncClient,
        url: str,
        ecosystem: str,
        expected_name: str,
        expected_version: str | None = None,
    ) -> tuple[int, dict[str, Any] | None, str | None]:
        """Stream uncompressed JSON with endpoint-bound redirect validation and pre-extend size budget."""
        current_url = url
        redirects = 0
        while True:
            async with client.stream("GET", current_url, follow_redirects=False) as resp:
                if resp.is_redirect:
                    if redirects >= 3:
                        return resp.status_code, None, "REDIRECT_LIMIT_EXCEEDED"
                    loc = resp.headers.get("location")
                    if not loc:
                        return resp.status_code, None, "REDIRECT_BLOCKED"
                    next_url = str(resp.url.join(loc))
                    if not _is_allowed_redirect(next_url, ecosystem, expected_name, expected_version):
                        return resp.status_code, None, "REDIRECT_BLOCKED"
                    current_url = next_url
                    redirects += 1
                    continue

                if resp.status_code == 404:
                    return 404, None, None
                if resp.status_code == 429:
                    return 429, None, "HTTP_429"
                if resp.status_code >= 400:
                    return resp.status_code, None, f"HTTP_{resp.status_code}"

                ce = (resp.headers.get("content-encoding") or "").strip().lower()
                if ce and ce != "identity":
                    return resp.status_code, None, "UNSUPPORTED_ENCODING"

                cl = resp.headers.get("content-length")
                if cl and cl.isdigit() and int(cl) > MAX_RESPONSE_BYTES:
                    return resp.status_code, None, "RESPONSE_TOO_LARGE"

                buf = bytearray()
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    # Enforce remaining budget BEFORE extending buffer
                    if len(buf) + len(chunk) > MAX_RESPONSE_BYTES:
                        return resp.status_code, None, "RESPONSE_TOO_LARGE"
                    buf.extend(chunk)

                try:
                    data = json.loads(buf.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return resp.status_code, None, "INVALID_JSON"

                if not isinstance(data, dict):
                    return resp.status_code, None, "INVALID_JSON"
                return resp.status_code, data, None

    async def _fetch_pypi(
        self, client: httpx.AsyncClient, name: str, exact_version: str | None = None
    ) -> PackageMetadata:
        quoted = quote(name, safe="")
        project_url = f"https://pypi.org/pypi/{quoted}/json"
        now_ts = time.time()
        try:
            status, data, err = await self._safe_get_json(client, project_url, "pypi", name, None)
            if status == 404:
                return PackageMetadata(name=name, ecosystem="pypi", exists=False, fetched_at=now_ts)
            if err or data is None:
                return PackageMetadata(
                    name=name, ecosystem="pypi", exists=True, fetched_at=now_ts, error=err or "EMPTY_PAYLOAD"
                )

            info = data.get("info")
            if not isinstance(info, dict):
                return PackageMetadata(name=name, ecosystem="pypi", exists=True, fetched_at=now_ts, error="INVALID_JSON")

            # Strictly require present, matching string package name in PyPI response
            resp_name = info.get("name")
            if not isinstance(resp_name, str) or _norm_pypi(resp_name) != _norm_pypi(name):
                return PackageMetadata(
                    name=name, ecosystem="pypi", exists=True, version_verified=False, fetched_at=now_ts, error="IDENTITY_MISMATCH"
                )

            releases = data.get("releases") or {}
            created_at = _extract_pypi_earliest_upload(releases)
            raw_latest_ver = info.get("version")
            latest_ver = raw_latest_ver.strip() if isinstance(raw_latest_ver, str) and raw_latest_ver.strip() else None

            if exact_version is not None:
                if latest_ver is not None and exact_version == latest_ver:
                    primary_lic, all_lics = _extract_pypi_licenses(info)
                    resolved_ver: str | None = exact_version
                    version_verified = True
                else:
                    ver_url = f"https://pypi.org/pypi/{quoted}/{quote(exact_version, safe='')}/json"
                    v_status, v_data, v_err = await self._safe_get_json(client, ver_url, "pypi", name, exact_version)
                    if v_status == 200 and v_data and isinstance(v_data.get("info"), dict):
                        v_info = v_data["info"]
                        v_resp_name = v_info.get("name")
                        v_resp_ver = v_info.get("version")
                        name_ok = isinstance(v_resp_name, str) and (_norm_pypi(v_resp_name) == _norm_pypi(name))
                        ver_ok = isinstance(v_resp_ver, str) and v_resp_ver.strip() == exact_version
                        if not (name_ok and ver_ok):
                            return PackageMetadata(
                                name=name,
                                ecosystem="pypi",
                                exists=True,
                                created_at=created_at,
                                age_days=_compute_age_days(created_at),
                                release_count=len(releases),
                                latest_version=latest_ver,
                                resolved_version=None,
                                version_verified=False,
                                license_name=None,
                                licenses_all=(),
                                fetched_at=now_ts,
                                error="IDENTITY_MISMATCH",
                            )
                        primary_lic, all_lics = _extract_pypi_licenses(v_info)
                        resolved_ver = exact_version
                        version_verified = True
                    else:
                        ver_err_code = "VERSION_NOT_FOUND" if v_status == 404 else (v_err or "VERSION_LOOKUP_FAILED")
                        return PackageMetadata(
                            name=name,
                            ecosystem="pypi",
                            exists=True,
                            created_at=created_at,
                            age_days=_compute_age_days(created_at),
                            release_count=len(releases),
                            latest_version=latest_ver,
                            resolved_version=None,
                            version_verified=False,
                            license_name=None,
                            licenses_all=(),
                            fetched_at=now_ts,
                            error=ver_err_code,
                        )
            else:
                if latest_ver is None:
                    return PackageMetadata(
                        name=name,
                        ecosystem="pypi",
                        exists=True,
                        created_at=created_at,
                        age_days=_compute_age_days(created_at),
                        release_count=len(releases),
                        latest_version=None,
                        resolved_version=None,
                        version_verified=False,
                        license_name=None,
                        licenses_all=(),
                        fetched_at=now_ts,
                        error="IDENTITY_MISMATCH",
                    )
                primary_lic, all_lics = _extract_pypi_licenses(info)
                resolved_ver = latest_ver
                version_verified = True

            return PackageMetadata(
                name=name,
                ecosystem="pypi",
                exists=True,
                created_at=created_at,
                age_days=_compute_age_days(created_at),
                release_count=len(releases),
                latest_version=latest_ver,
                resolved_version=resolved_ver,
                version_verified=version_verified,
                license_name=primary_lic,
                licenses_all=all_lics,
                homepage=info.get("home_page") or (info.get("project_urls") or {}).get("Homepage"),
                author=info.get("author") or info.get("maintainer"),
                fetched_at=now_ts,
            )
        except httpx.TimeoutException:
            return PackageMetadata(name=name, ecosystem="pypi", exists=True, fetched_at=now_ts, error="TIMEOUT")
        except Exception:
            return PackageMetadata(name=name, ecosystem="pypi", exists=True, fetched_at=now_ts, error="NETWORK_ERROR")

    async def _fetch_npm(
        self, client: httpx.AsyncClient, name: str, exact_version: str | None = None
    ) -> PackageMetadata:
        encoded = quote(name, safe="@")
        url = f"https://registry.npmjs.org/{encoded}"
        now_ts = time.time()
        try:
            status, data, err = await self._safe_get_json(client, url, "npm", name, None)
            if status == 404:
                return PackageMetadata(name=name, ecosystem="npm", exists=False, fetched_at=now_ts)
            if err or data is None:
                return PackageMetadata(
                    name=name, ecosystem="npm", exists=True, fetched_at=now_ts, error=err or "EMPTY_PAYLOAD"
                )

            time_map = data.get("time") or {}
            created_at = time_map.get("created")
            versions = data.get("versions") or {}
            dist_tags = data.get("dist-tags") or {}
            author_raw = data.get("author")
            author = (
                author_raw.get("name")
                if isinstance(author_raw, dict)
                else (author_raw if isinstance(author_raw, str) else None)
            )
            lic_name, resolved_ver, version_verified, ver_err = _extract_npm_license(
                data, expected_name=name, exact_version=exact_version
            )
            return PackageMetadata(
                name=name,
                ecosystem="npm",
                exists=True,
                created_at=created_at,
                age_days=_compute_age_days(created_at),
                release_count=len(versions),
                latest_version=dist_tags.get("latest"),
                resolved_version=resolved_ver,
                version_verified=version_verified,
                license_name=lic_name,
                licenses_all=(lic_name,) if lic_name else (),
                homepage=data.get("homepage") if isinstance(data.get("homepage"), str) else None,
                author=author,
                fetched_at=now_ts,
                error=ver_err,
            )
        except httpx.TimeoutException:
            return PackageMetadata(name=name, ecosystem="npm", exists=True, fetched_at=now_ts, error="TIMEOUT")
        except Exception:
            return PackageMetadata(name=name, ecosystem="npm", exists=True, fetched_at=now_ts, error="NETWORK_ERROR")

    async def fetch_many(
        self, packages: list[tuple[str, str, str | None]]
    ) -> dict[tuple[str, str, str | None], PackageMetadata]:
        """Fetch metadata for unique (ecosystem, normalized_name, exact_version) tuples concurrently."""
        results: dict[tuple[str, str, str | None], PackageMetadata] = {}
        to_fetch: list[tuple[str, str, str | None]] = []

        unique_pkgs = list(dict.fromkeys((eco, name.lower(), ver) for eco, name, ver in packages))
        for eco, name, ver in unique_pkgs:
            if self.cache is not None:
                cached = self.cache.get(eco, name, exact_version=ver)
                if cached is not None:
                    results[(eco, name, ver)] = cached
                    continue
            to_fetch.append((eco, name, ver))

        if to_fetch:
            sem = asyncio.Semaphore(self.concurrency)
            # Disable transparent compression so pre-extend byte budget cannot be bypassed by compressed bombs
            headers = {
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            }
            client_kwargs: dict[str, Any] = {
                "timeout": self.timeout,
                "headers": headers,
            }
            if self.transport is not None:
                client_kwargs["transport"] = self.transport

            async with httpx.AsyncClient(**client_kwargs) as client:
                async def _worker(eco: str, name: str, ver: str | None) -> tuple[tuple[str, str, str | None], PackageMetadata]:
                    async with sem:
                        if eco == "pypi":
                            meta = await self._fetch_pypi(client, name, exact_version=ver)
                        else:
                            meta = await self._fetch_npm(client, name, exact_version=ver)
                        return (eco, name, ver), meta

                fetched_pairs = await asyncio.gather(*(_worker(e, n, v) for e, n, v in to_fetch))
                for key, meta in fetched_pairs:
                    results[key] = meta
                    if self.cache is not None and meta.error is None:
                        self.cache.set(meta, exact_version=key[2])

            if self.cache is not None:
                self.cache.save()

        return results
