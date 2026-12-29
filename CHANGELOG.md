# Changelog

All notable changes to Authorized Security Lab are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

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
