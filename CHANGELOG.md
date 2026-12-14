# Changelog

All notable changes to CMScanner are documented here.

## [2.1.0] — 2026-12-14

### Added

- **Ghost** scanner: version hints, admin/API exposure, `.ghost.json`, theme + integration inventory
- **PrestaShop** scanner: version file, installer/config exposure, module inventory
- **Strapi** scanner: admin/API health, Swagger/CTB exposure, plugin hints
- Scored detection signals for Ghost, PrestaShop, and Strapi
- Curated signature sets: ghost themes/integrations, prestashop modules, strapi plugins
- CLI `--cms` aliases: `ghost`, `g`, `prestashop`, `ps`, `strapi`, `s`

## [2.0.0] — 2026-12-14

### Added

- Initial CMScanner release as a modern CMS security scanner
- Scored multi-signal CMS detection (WordPress, Joomla, Drupal, Moodle)
- WordPress scanner: version hints, REST user enumeration, backup/config exposure
- Joomla / Drupal / Moodle scanners with inventory + exposure checks
- Generic exposure checks (`.git`, `.env`, SQL dumps, phpinfo, server-status)
- HTTP security header and TLS hygiene checks
- Reports: console, JSON, Markdown, SARIF
- Curated signature datasets + `manifest.toml`
- CLI: `cmscanner scan`, `cmscanner doctor`
- Typed models, injectable HTTP client, no module-level mutable state
- pytest suite with `respx` HTTP mocks
- GitHub Actions CI (lint, typecheck, tests, build)
- Dockerfile and MIT license

### Notes

- Authorized testing only; see SECURITY.md and docs/AUTHORIZED_USE.md
- Exit codes designed for CI gating (0 / 1 / 2 / 3)
