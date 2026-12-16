# VigilLint

**Zero-Server-Cost AI Slopsquatting, Supply-Chain Risk, and License Policy Screening CLI & GitHub Action.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Paid APIs](https://img.shields.io/badge/APIs-100%25%20Public%20%26%20Free-teal.svg)](#architecture--safety-boundaries)

LLM coding assistants can introduce unregistered package names, viral copyleft dependencies, unpinned version ranges, and insecure code patterns. **VigilLint** screens Python and Node.js repositories locally or in GitHub Actions with **zero paid APIs, zero external servers, and zero telemetry**.

## What VigilLint Screens

1. **Supply-Chain & Slopsquatting Risk (`VL-SLOP-001` – `VL-SLOP-004`)**
   - Missing public registry entries (`HTTP 404` on PyPI/npm — distinguishing public registry packages from private/workspace/local/VCS sources).
   - Advisory signals for newly published packages (`< 30 days` old), low release counts, and Damerau-Levenshtein typosquatting similarity (elevated to `HIGH` when combined with low maturity or `strict_slopsquatting_blocking: true`).
2. **SPDX License Policy Screening (`VL-LIC-001`, `VL-LIC-002`)**
   - Evaluates SPDX boolean expressions (`OR`, `AND`, `WITH`, parentheses) against `allowed_licenses` and `blocked_licenses` (`MIT OR GPL-3.0-only` passes when `MIT` is permitted; `MIT AND GPL-3.0-only` is blocked).
   - Queries version-specific metadata when exact versions are pinned.
3. **Version Pinning (`VL-PIN-001`)**
   - Uses `packaging.requirements.Requirement` (PEP 508 / PEP 621 / PEP 735 / Poetry groups) and strict npm semver grammar to distinguish exact pins, ranges, tags/wildcards, immutable 40-char commit SHAs, and mutable sources.
4. **Static Security & Privacy Screening (`VL-CODE-001` – `VL-CODE-004`, `VL-SEC-001`, `VL-PRIV-001`)**
   - Python AST checks with lexical-scope & full-module binding resolution (`eval`/`exec`, `random`, `os.system`/`subprocess(..., shell=True)`, `pickle`, unsafe `yaml.load`).
   - Zero source snippets or raw secret characters in shareable JSON/HTML/Markdown reports.

## Quickstart

```bash
pip install -e .
vigillint init-policy
vigillint scan . --json-out reports/inventory.json --html-out reports/screening.html --org "Acme Security"
```

## GitHub Action Usage (Read-Only Gate — Recommended)

Pin the action to an immutable 40-character commit SHA from a trusted repository (never run `uses: ./` from untrusted PR code with write permissions):

```yaml
name: VigilLint Screening Gate
on: [pull_request]

permissions:
  contents: read

jobs:
  vigillint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: Nikhilbharti284/vigillint@e806c2d9e1bb709b5fff3a2e31cf8803db76399e
        with:
          path: "."
          fail-on: "HIGH"
          fail-on-incomplete: "true"
          comment-pr: "false"
```

In CI, `action.yml` passes `--no-target-policy` so untrusted PR checkouts cannot override policy unless you explicitly pass a trusted `--policy` file.

## Architecture & Safety Boundaries

- **Direct Manifest Screening (Non-Transitive):** Parses `requirements*.txt` (including `-r`/`-c` includes with diamond-safe cycle detection), `pyproject.toml`, and `package.json`. Does not resolve full transitive lockfile graphs.
- **Provenance Privacy:** Private `.npmrc` registries (default or scoped), custom pip `--index-url`/`--extra-index-url` files, `workspace:`, `file:`, `git+`, and `npm:` alias specs are never sent to public PyPI/npm endpoints.
- **Bounded Atomic Cache:** Stores metadata outside the checkout by default (`~/.cache/vigillint/.vigillint_cache.json`) with schema versioning, finite-timestamp checks, 1-hour negative TTL, and atomic `os.replace()`. `--no-cache` performs zero cache I/O.
- **Not Legal Certification:** License screening is an automated policy check, not formal legal advice.

## License

MIT — see [LICENSE](LICENSE).
