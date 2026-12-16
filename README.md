# VigilLint

[![VigilLint CI](https://github.com/Nikhilbharti284/vigillint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Nikhilbharti284/vigillint/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![MIT license](https://img.shields.io/badge/license-MIT-087563.svg)](LICENSE)

**Check Python and npm dependencies before merging a pull request.** Run the open-source CLI or pin the GitHub Action. See missing registry packages, version pinning issues and license policy conflicts alongside a list of checks that could not finish.

[Interactive examples](https://vigillint.charmingbutton8.chatgpt.site/) · [Sample HTML report](https://vigillint.charmingbutton8.chatgpt.site/report.html) · [JSON](docs/sample-inventory.json) · [Pull request summary](docs/sample-summary.md)

**Want help setting it up?** [Request a quote from Nikhil Bharti](https://vigillint.charmingbutton8.chatgpt.site/#setup) for a one-repository workflow, policy configuration, two acceptance checks and handover. The MIT software is free.

## What a result means

| Example | Observed outcome | Evidence |
| --- | --- | --- |
| Pinned httpx and a clean Python file | Passed with zero findings | [Live proof #1](https://github.com/Nikhilbharti284/vigillint/actions/runs/49729413025) |
| Missing package and a Python eval call | Failed with one critical and one high finding | [Live proof #2](https://github.com/Nikhilbharti284/vigillint/actions/runs/49729419658) |
| Offline httpx check with strict coverage | Failed with one gap, no score or grade | [Packaged CLI test](https://github.com/Nikhilbharti284/vigillint/actions/runs/49797345460) |

The first two runs used v1.0.0. The third uses the updated 1.1.0 source. These are maintainer-created examples. Independent validation and detection rates have yet to be established.

![Terminal output for an incomplete offline scan with strict coverage](docs/terminal.svg)

## Quickstart

From a checkout of this repository with Python 3.11 or later, install into a virtual environment and run a local check.

```bash
python -m pip install .
vigillint scan examples/clean --offline --fail-on-incomplete
vigillint scan examples/partial --offline --fail-on-incomplete --json-out reports/partial.json --html-out reports/partial.html
```

The second scan intentionally exits with code 1. Run an online scan on your own project with `vigillint scan /path/to/project --fail-on-incomplete`. Eligible public package names and version information go to PyPI or npm. Offline mode skips those requests. Review reports before sharing as they can include project paths, package names and policy details.

### Reading coverage and exit codes

- A gate outcome reflects the configured policy. Exit 0 means the policy allowed the result. Exit 1 means the gate failed. Invalid CLI or policy input returns 2.
- The CLI permits incomplete coverage by default. Use `--fail-on-incomplete` to require full coverage. The GitHub Action enables it by default. Empty targets also count as incomplete.
- **JSON migration** from spec 2.0 to 3.0 adds `summary.coverage_status`. When incomplete, `grade` is `"INCOMPLETE"` and `risk_score` is `null`. Check `gate_passed` separately. Completed checks still report findings.

## Offline lockfile inventory

```bash
vigillint inventory /path/to/project --json-out reports/locks.json --fail-on-blocked
python -m pip install '.[imports]'
vigillint inventory /path/to/project --imports --json-out reports/modules.json
```

- Reads npm package-lock and npm-shrinkwrap v2/v3, uv.lock and poetry.lock. Lists lock entries, including indirect packages. Counts can include workspace packages and multiple versions. It reads local files without installing dependencies or querying registries.
- Evaluates npm license labels against defaults or an explicit `--policy`. Missing labels remain UNKNOWN and Python lock licenses remain UNVERIFIED. Inventory exits 1 for read or parsing gaps, or for a BLOCKED label when `--fail-on-blocked` is set. This command runs separately from the direct scan.
- The optional Tree-sitter parsers count literal JS/TS imports, re-exports, dynamic imports and require calls. Counts can include built-ins and aliases. Computed module names, runtime resolution and variable shadowing are outside this inventory. Python has the separate AST rules described below.
- File limits are 16 MiB per lockfile, 1 MiB per source and 64 MiB total. Generated directories and symlinked directories are excluded.

### Trace lockfile relationships

```bash
vigillint inventory . --graph --json-out reports/graph.json
```

Each graph has local entry IDs starting at zero. Add `entry_offset` to look up an ID in the combined entries list. The npm project root uses -1. A depth of 1 is a direct reference and 2 or higher is indirect. Null means no path from an identifiable root. Poetry often omits the project root. A missing or ambiguous target increases `unresolved_references` and causes exit 1.

npm lookups prefer nested packages before hoisted ones. Python references use normalized names and exact version hints when present. This is a structural view across dependency groups. It does not select platform markers, solve version constraints, reproduce every workspace layout or simulate an installation. [See the compatibility runs](docs/compatibility.md).

With `--imports`, see `imports_by_file` for literal module counts and unresolved computed calls. Computed calls now add a coverage gap. This inventory does not analyze runtime behavior.

## Team package names

Generate a policy with `vigillint init-policy`. Add public package names your team commonly uses to extend the built-in similarity list. Each ecosystem accepts up to 250 additional names. Reference names can appear in reports. A similarity match is a review signal.

```json
{
  "reference_packages": {
    "pypi": ["polars", "sqlmodel"],
    "npm": ["@tanstack/react-query", "date-fns"]
  },
  "fail_on_incomplete": true
}
```

## Run the test suite

```bash
python -m pip install '.[dev,imports]'
python -m pytest -o addopts='' -q
```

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
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          persist-credentials: false
      - uses: Nikhilbharti284/vigillint@3fb917075063dc76544c822f210e3c0e6852e573
        with:
          path: "."
          fail-on: "HIGH"
          fail-on-incomplete: "true"
          comment-pr: "false"
```

In CI, `action.yml` passes `--no-target-policy` so untrusted PR checkouts cannot override policy unless you explicitly pass a trusted `--policy` file.

## Architecture & Safety Boundaries

- **Direct Manifest Screening (Non-Transitive):** Parses `requirements*.txt` (including `-r`/`-c` includes with diamond-safe cycle detection), `pyproject.toml`, and `package.json`. Use the separate offline inventory command for supported lockfiles. The inventory can trace declared lockfile edges with `--graph`.
- **Provenance Privacy:** Private `.npmrc` registries (default or scoped), custom pip `--index-url`/`--extra-index-url` files, `workspace:`, `file:`, `git+`, and `npm:` alias specs are never sent to public PyPI/npm endpoints.
- **Bounded Atomic Cache:** Stores metadata outside the checkout by default (`~/.cache/vigillint/.vigillint_cache.json`) with schema versioning, finite-timestamp checks, 1-hour negative TTL, and atomic `os.replace()`. `--no-cache` performs zero cache I/O.
- **Not Legal Certification:** License screening is an automated policy check, not formal legal advice.

## License

MIT — see [LICENSE](LICENSE).
