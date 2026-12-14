# CMScanner

Modern CMS security scanner for **authorized** testing. Fingerprints and assesses WordPress, Joomla, Drupal, Moodle, Ghost, PrestaShop, and Strapi installations with a typed, testable Python pipeline.

```
cmscanner scan https://target.example --format json -o report.json
```

> **Authorized use only.** Scanning systems without explicit permission is illegal. You are responsible for complying with all applicable laws.

## Features

- **Scored CMS detection** — multi-signal fingerprinting (not single-path guessing)
- **WordPress / Joomla / Drupal / Moodle / Ghost / PrestaShop / Strapi** scanners
- **Inventory** — themes, plugins/modules, version hints
- **Exposure checks** — backup files, `.git`, `.env`, config leaks, REST user enum
- **Header / TLS hygiene** — CSP, HSTS, frame options, banner disclosure
- **Reports** — console, JSON, Markdown, SARIF (GitHub code-scanning friendly)
- **Headless & scriptable** — exit codes for CI; no interactive prompts
- **Zero global mutable state** — injectable HTTP client and signature store

## Install

Requires Python 3.11+.

```bash
# from source
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# or with uv
uv sync --extra dev
uv run cmscanner --help
```

Docker:

```bash
docker build -t cmscanner .
docker run --rm cmscanner scan https://target.example
```

## Usage

```text
cmscanner scan TARGET [options]
cmscanner scan -i targets.txt --format sarif -o out.sarif
cmscanner doctor
```

| Flag | Description |
|---|---|
| `--cms auto\|wp\|joomla\|drupal\|moodle` | Force CMS type |
| `--plugins small\|full\|none` | Component enumeration depth |
| `--format console\|json\|markdown\|sarif` | Output format |
| `-o FILE` | Write report to file |
| `-t N` | Threads (default 8) |
| `--timeout SEC` | Per-request timeout |
| `--insecure` | Skip TLS verification |
| `--rate-limit SEC` | Delay between requests |
| `--no-headers` / `--no-exposure` | Disable check groups |
| `--banner` | Print authorization notice |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, no high/critical findings |
| 1 | High or critical findings present |
| 2 | Usage / invalid target |
| 3 | Scan runtime failure |

## Examples

```bash
# Quick scan
cmscanner scan https://example.com

# Force WordPress, skip plugin enum, JSON out
cmscanner scan example.com --cms wp --plugins none --format json -o report.json

# Multi-target with rate limit
cmscanner scan -i hosts.txt --rate-limit 0.25 --format markdown -o report.md

# Local health check
cmscanner doctor
```

## Architecture

```
src/cmscanner/
  models.py        # Target, ScanConfig, Finding, ScanResult
  net/client.py    # HTTP facade (httpx)
  detect/          # scored CMS fingerprinting
  scanners/        # WordPress, Joomla, Drupal, Moodle
  checks/          # headers + generic exposure
  signatures/      # curated component lists + manifest
  report/          # console, JSON, Markdown, SARIF
  pipeline.py      # run_scan()
  cli.py           # argparse entrypoint
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

```bash
uv sync --extra dev
uv run ruff check src tests
uv run ruff format src tests
uv run pyright src
uv run pytest --cov=cmscanner
```

## Signature data

Curated component names live in `src/cmscanner/signatures/data/` with `manifest.toml`.  
They are **inventory hints**, not vulnerability feeds. Refresh them from official marketplaces when you bump releases.

## Security

Report vulnerabilities via [GitHub Security Advisories](https://github.com/teal33t/CMScanner/security).  
See [SECURITY.md](SECURITY.md) and [docs/AUTHORIZED_USE.md](docs/AUTHORIZED_USE.md).

## License

MIT © 2026 Saman Esmaeil (teal33t). See [LICENSE](LICENSE).
