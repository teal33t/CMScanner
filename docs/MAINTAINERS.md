# Maintainers & Ownership

## Ownership

| Item | Owner |
|---|---|
| Product / repo | [teal33t](https://github.com/teal33t) — Saman Esmaeil |
| Source copyright | Saman Esmaeil, 2026 |
| License | MIT |

## Decision rules

1. **Security fixes** merge first; no feature work blocks them.
2. **Breaking CLI / report schema** requires a major version bump + CHANGELOG entry.
3. **Signature datasets** are curated inventory hints; do not bundle third-party paid intel without license review.
4. **No exploit execution** features. Detection and advisory mapping only.
5. **Authorized-use notices** stay in README, CLI `--banner`, and SECURITY.md.

## Module ownership

| Area | Reviewer focus |
|---|---|
| `models` / `pipeline` | API stability, type correctness |
| `net` | TLS, timeouts, injection safety |
| `detect` / `scanners` | False positives, target politeness |
| `signatures` | Data provenance, size, format |
| `report` | Schema stability for JSON/SARIF consumers |
| CI / release | Supply chain, Trusted Publishing |

## Release checklist

1. `ruff`, `pyright`, `pytest` green
2. CHANGELOG updated
3. `version` bumped in `pyproject.toml` + `cmscanner.__init__`
4. Tag `vX.Y.Z` and publish
