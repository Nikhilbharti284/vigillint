# Offline lockfile compatibility

These maintainer-run checks used upstream lockfiles as data. No upstream code was executed. Neither project reviewed or endorsed VigilLint.

| Input snapshot | Entries | Resolved references | Unresolved | Exit |
| --- | ---: | ---: | ---: | ---: |
| [Click uv.lock](https://github.com/pallets/click/blob/656c391b60c93f2cb052967f7e9c66a8d678900d/uv.lock) | 74 | 144 | 0 | 0 |
| [node-glob package-lock.json](https://github.com/isaacs/node-glob/blob/5d7fd97a8f3071549c796f51d76f020898c7db84/package-lock.json) | 159 | 242 | 6 | 1 |

Save each linked file in its own empty directory. Compare the raw bytes with the SHA-256 values below before running the inventory.

```text
57380c9f6f8ff549bf3d47e048fcb1120e2afbee9f4435db28ccad662764d2ac  click/uv.lock
84a5841b076457f2e48ecddcaa420d5a2f07aff9f518a8c96e22cf14fbf547bd  node-glob/package-lock.json
```

```bash
vigillint inventory click --graph --json-out click.json
vigillint inventory node-glob --graph --json-out node-glob.json
```

Count the top-level entries and the edges under each graph. An unresolved reference can be optional, ambiguous or absent. The nonzero exit records incomplete coverage. No conclusion about a project's quality or safety follows from these counts.
