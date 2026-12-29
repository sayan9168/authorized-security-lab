# Changelog

All notable changes to Authorized Security Lab are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.3.0] - 2026-12-29

### Added

- `scanner/ssh_audit`: SSH banner parsing and KEXINIT algorithm listing
  (KEX, host keys, ciphers, MACs, compression) with weak-crypto findings
  (SHA-1/group1 KEX, ssh-dss, legacy ssh-rsa, arcfour/3des/blowfish ciphers,
  MD5/SHA1-96 MACs, hmac-sha1, zlib compression, outdated OpenSSH).
- `scanner/cms_detect`: bounded CMS fingerprinting (WordPress, Joomla,
  Drupal, Ghost, Shopify, Wix) from generator meta, asset paths and
  headers, plus status-only exposure checks for `/.git/HEAD`, `/.env`
  and `/wp-json/`.
- Cron scheduling (`aslab/core/cronsched.py`): 5-field cron expressions
  (`*`, lists, ranges, steps; dom/dow OR rule, Sunday 0/7), `next_after`,
  `ScheduleManager` with once-per-minute due semantics, JSON persistence
  in `.aslab/schedules.json`.
- CLI: `aslab ssh`, `aslab cms`, `aslab serve`, and
  `aslab schedule add|list|remove|run` (with `--force`).
- Console: `schedule add|list|remove|run` (background thread executes due
  jobs and records findings) and `dashboard [port]|stop`.
- Read-only web dashboard (`aslab/core/dashboard.py`, stdlib
  `http.server`): `/`, `/api/status`, `/api/modules`, `/api/findings`,
  `/api/inventory`, `/healthz`.

### Changed

- Version bumped to 0.3.0; six built-in scanner modules; 50 tests.

## [0.2.0] - 2026-12-29

### Added

- Non-interactive CLI (`aslab` entry point / `python -m aslab`):
  `scan`, `tls`, `http`, `dns`, `modules`, `doctor`, `config show|init`, `repl`.
- New scanners: `scanner/dns_audit`, `scanner/tls_audit`, `scanner/http_audit`.
- Findings workflow in the console: `findings`, `report json|md|html|sarif`,
  with findings persisted to `.aslab/state.json`.
- Asset inventory in the console (`inventory add|list|search|remove`),
  auto-populated from run targets.
- `aslab.toml` configuration (`aslab/core/config.py`) with `ASLAB_*` env
  overrides and a starter `aslab.toml.example`.
- `doctor` health check (Python version, `rich`, module discovery/load
  errors, state-dir writability).
- Console: `info`, `audit`, `config`, `doctor`, `runs`, `version`, `clear`,
  readline history (`.aslab/history`), module load-error reporting.
- `EventBus`: bounded history, `job.*`-style pattern subscriptions,
  `unsubscribe`, `clear_history`.
- `AssessmentJobManager`: `wait()`, `cancel()` for queued jobs,
  created/finished timestamps.
- `SQLiteStore`: `list_audit`, `save_job`/`list_jobs`, findings table with
  `save_finding`/`list_findings`.
- HTML report generator; SARIF export from finding dicts.
- `Policy.is_allowed_target()` convenience check.

### Changed

- `scanner/port_scan`: IPv6 support, service-name mapping, optional
  `BANNER` grab, duration/closed counts, findings for risky exposed
  services; result `data` now includes `resolved_ip`, `address_family`,
  `services` and `findings`.
- `ModuleLoader`: a broken module is recorded in `loader.errors` instead of
  aborting discovery of all modules; added `info()` / `describe_all()`.
- `ApiKeyStore`: tokens are stored as SHA-256 hashes only; the plaintext is
  returned once from `create()`. Added `get()` / `list_keys()`.
- `Finding` gained `finding_id`/`id`; `FindingStore` is thread-safe with
  `add_unique`, filtering, sorting and dict round-trip support.
- Markdown reports now use the `asset` field, include a severity summary,
  evidence JSON and remediation; HTML output is escaped.
- The console `exploit` alias no longer runs modules: it explains that
  exploit execution is intentionally unavailable (see README safety model).
- Version bumped to 0.2.0 (`aslab/__init__.py`, `pyproject.toml`) and the
  `aslab` console script entry point was added.

### Fixed

- Port scanner used `AF_INET` unconditionally, breaking IPv6 targets.
- Markdown report read a non-existent `target` key instead of `asset`.
- `RateLimiter` accepted non-positive limits/windows.

## [0.1.0]

- Initial safe assessment core: interactive console, bounded TCP port
  scanner, session metadata listener, policy/RBAC, BAS scenario runner,
  audit chain, manifests, reporting (JSON/Markdown/SARIF), schedulers.
