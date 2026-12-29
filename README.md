# Authorized Security Lab

Enterprise-grade security assessment and adversarial-emulation core for
**explicitly authorized** environments.

This repository intentionally excludes weaponized payload delivery, arbitrary
remote command execution, credential theft, persistence, and exploit
automation. The core focuses on safe assessment orchestration, bounded network
auditing, session metadata, module lifecycle, and auditable results.

> **Only scan assets you own or have explicit permission to assess.**

## What's new in 0.2.0

- **Non-interactive CLI** — `aslab scan|tls|http|dns|modules|doctor|config`
  in addition to the interactive console.
- **3 new bounded scanners** — DNS audit, TLS certificate audit, and HTTP
  security-header audit (`scanner/dns_audit`, `scanner/tls_audit`,
  `scanner/http_audit`).
- **Port scanner upgrades** — IPv6, service names, optional banner grab,
  duration stats, and findings for risky exposed services (Telnet, FTP,
  SMB, exposed Redis/MongoDB/RDP, …).
- **Findings workflow** — every run can record findings; view them with
  `findings`, export them with `report json|md|html|sarif <path>`.
- **Asset inventory** — `inventory add/list/search/remove`, auto-populated
  from run targets and persisted locally (`.aslab/state.json`).
- **Config file** — optional `aslab.toml` (see `aslab.toml.example`) plus
  `ASLAB_*` environment overrides; `aslab config init` to create one.
- **Doctor check** — `aslab doctor` verifies Python, dependencies, module
  discovery and state-directory writability.
- **Core hardening** — tamper-evident audit chain wired into the console,
  hashed API-key storage, resilient module loading (one bad module no
  longer kills the lab), event history + pattern subscriptions, job
  cancel/wait, thread-safe finding/inventory stores.

## Quick start

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m aslab            # interactive console
# or: pip install .        # provides the `aslab` command
aslab --help
```

### Interactive console

```
asl> show modules
asl> use scanner/port_scan
asl (scanner/port_scan)> set RHOST 127.0.0.1
asl (scanner/port_scan)> set PORTS 22,80,443
asl (scanner/port_scan)> run
asl> findings
asl> report json report.json
```

Console commands: `use`, `set`, `show`, `info`, `run`, `findings`,
`inventory`, `report`, `audit`, `config`, `doctor`, `listeners`,
`sessions`, `runs`, `background`, `reload`, `version`, `clear`, `exit`.
Command history is stored in `.aslab/history`. Note: there is deliberately
**no `exploit` execution** — the old alias now explains the safety model.

### CLI (scriptable)

```bash
aslab scan 127.0.0.1 --ports 22,80,443 --banner --json
aslab tls example.com --port 443
aslab http https://example.com
aslab dns localhost
aslab modules --json
aslab doctor
aslab config show
aslab config init            # writes ./aslab.toml
python -m aslab scan ...     # same thing without installing
```

Exit code is `0` on success, `1` on audit/usage failure, so the CLI drops
neatly into scripts and CI.

## Modules

| Module | What it does |
| --- | --- |
| `scanner/port_scan` | Bounded TCP connect audit (IPv4/IPv6, ranges, optional banner, service names, risky-port findings) |
| `scanner/dns_audit` | Hostname → addresses (A/AAAA), aliases, reverse DNS |
| `scanner/tls_audit` | TLS version/cipher, certificate issuer/SANs, expiry (expired / <30 days findings) |
| `scanner/http_audit` | Security headers (HSTS, CSP, clickjacking, cookie flags, disclosure headers), bounded GET, ≤3 redirects |

Modules follow one contract (`aslab/modules/base.py`): typed options via
`get_option` / `int_option` / `float_option` / `bool_option`, a `validate()`
for required options, and `run() -> Result` with structured `data`
(including a `findings` list when something is worth recording).
To add a module, drop a `Module` subclass in `aslab/modules/scanners/` —
it is discovered automatically (`reload` in the console picks it up).

## Configuration

`aslab.toml` is optional; safe defaults are used when it is missing.
Search order: `$ASLAB_CONFIG`, `./aslab.toml`, `./.aslab/config.toml`,
`~/.config/aslab/aslab.toml`. Environment overrides: `ASLAB_STATE_DIR`,
`ASLAB_LISTENER_HOST`, `ASLAB_LISTENER_PORT`, `ASLAB_LOG_LEVEL`.
See [`aslab.toml.example`](aslab.toml.example).

State (findings, inventory, history) lives in `.aslab/` by default and is
git-ignored.

## Core services (library use)

```python
from aslab.core.config import LabConfig
from aslab.core.findings import Finding, FindingStore
from aslab.core.inventory import AssetInventory
from aslab.core.reporting import ReportGenerator
from aslab.core.audit_chain import AuditChain
from aslab.core.events import EventBus          # history + "job.*" patterns
from aslab.core.jobs import AssessmentJobManager  # submit / wait / cancel
from aslab.core.loader import ModuleLoader       # resilient discovery
from aslab.core.policy import Policy, PolicyEngine
from aslab.core.storage import SQLiteStore       # audit / jobs / findings tables
```

## Safety model

- Every built-in module is **bounded**: port counts, workers, timeouts and
  response/body sizes all have hard caps.
- The session listener (`listeners`) only records cooperative client hello
  metadata — there is **no remote command channel**.
- `Policy` (`aslab/core/policy.py`) defaults to private/loopback networks
  and denies `exec`, `credential_access`, `persistence`, `payload_delivery`
  and `exploit_delivery` actions for BAS scenarios.
- Runs are written to a tamper-evident audit chain (`audit` command).

## Development

```bash
pip install -r requirements.txt pytest
python -m pytest          # 29 tests, no network required
python -m compileall -q aslab
```

See [CHANGELOG.md](CHANGELOG.md) for release notes and
[SECURITY.md](SECURITY.md) for the safety policy.

## License

MIT — see project metadata in `pyproject.toml`.
