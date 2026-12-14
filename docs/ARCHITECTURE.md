# Architecture

CMScanner is a layered, injection-friendly scanner. Modules do not share mutable global state.

```
CLI (cli.py)
  └─ pipeline.run_scan(Target, ScanConfig)
       ├─ detect.detect_cms()          → DetectionResult
       ├─ checks.headers / exposure    → list[Finding]
       ├─ scanners.<cms>.scan()        → list[Finding]
       └─ report.render_*()            → console / json / markdown / sarif
```

## Package map

| Package | Responsibility | Must not |
|---|---|---|
| `cmscanner.models` | Immutable config + findings DTOs | Perform I/O |
| `cmscanner.net` | HTTP, TLS, timeouts, rate limit | Know about CMS logic |
| `cmscanner.detect` | Multi-signal fingerprinting | Write files or print |
| `cmscanner.scanners` | Per-CMS checks | Touch CLI args |
| `cmscanner.checks` | Cross-CMS hygiene checks | Depend on scanners |
| `cmscanner.signatures` | Curated name lists + manifest | Call the network |
| `cmscanner.report` | Serialization / presentation | Mutate findings |
| `cmscanner.pipeline` | Orchestration | Parse argv |

## Finding model

Every observation is a `Finding`:

- `severity` (info → critical)
- `category` (`detection`, `inventory`, `exposure`, `headers`, `error`)
- `confidence` (`high` / `medium` / `low`)
- optional `component`, `version`, `cve`, `references`, `evidence`, `url`

Pipeline results are `ScanResult` with `to_dict()` for stable JSON.

## Concurrency & safety

- HTTP goes only through `HttpClient`
- No `eval` / `os.system` / shell interpolation of targets
- Target URLs are parsed and control-character stripped before requests
- Workers should take immutable `ScanConfig` (threads reserved for future parallel fan-out)

## Extension points

1. New CMS → add `scanners/<name>.py`, register in `scanners.SCANNERS`, add detect signals
2. New check group → `checks/<name>.py`, wire in `pipeline.run_scan`
3. New report format → `report/__init__.py` + CLI `--format` choice
4. Signature refresh → regenerate `signatures/data/*.jsonl` and bump `manifest.toml`

## Testing strategy

- Unit: models, target parsing, report serializers
- HTTP contract: `respx` mocks per scanner behavior
- Integration (optional/local): Docker fixtures for WP / Joomla / Drupal / Moodle
- Regression: every bugfix lands with a test
