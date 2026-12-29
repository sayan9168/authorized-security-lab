from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from aslab import __version__
from aslab.core.config import LabConfig
from aslab.core.cronsched import ScheduledTask, ScheduleManager, load_tasks, save_tasks
from aslab.core.dashboard import DashboardServer
from aslab.core.findings import FindingStore
from aslab.core.inventory import AssetInventory
from aslab.core.loader import ModuleLoader
from aslab.core.persistence import JsonStore


def _make_module(name: str, options: dict[str, str]):
    module = ModuleLoader().create(name)
    for key, value in options.items():
        if value is not None:
            module.set_option(key, str(value))
    return module


def _print_result(result, as_json: bool) -> int:
    if as_json:
        payload = {
            "status": result.status,
            "message": result.message,
            "data": result.data,
            "timestamp": result.timestamp.isoformat(),
        }
        print(json.dumps(payload, indent=2, sort_keys=True, default=str))
    else:
        print(result.message)
        data = result.data or {}
        if data.get("open_ports"):
            print(f"Open ports: {', '.join(map(str, data['open_ports']))}")
        if data.get("resolved_ips"):
            print(f"Resolved: {', '.join(data['resolved_ips'])}")
        if data.get("checks"):
            for check in data["checks"]:
                mark = "OK " if check["status"] == "present" else "MISS"
                print(f"[{mark}] {check['check']}: {check['value'] or '-'}")
        if data.get("certificate"):
            cert = data["certificate"]
            print(f"TLS: {data.get('tls_version')} via {data.get('cipher')}")
            print(f"Expires: {cert.get('not_after')} ({cert.get('days_until_expiry')} day(s) left)")
        if data.get("banner"):
            banner = data["banner"]
            print(f"SSH banner: {banner.get('raw', '')}")
            if data.get("algorithms"):
                algos = data["algorithms"]
                print(f"KEX: {', '.join(algos.get('kex_algorithms', []))}")
                print(f"Host keys: {', '.join(algos.get('server_host_key_algorithms', []))}")
        if data.get("detected_cms"):
            for entry in data["detected_cms"]:
                version = f" {entry['version']}" if entry.get("version") else ""
                print(f"CMS: {entry['name']}{version} ({'; '.join(entry.get('evidence', []))})")
        for finding in data.get("findings", []):
            print(f"[{finding.get('severity', 'info').upper()}] {finding.get('title')} — {finding.get('description', '')}")
    return 0 if result.status == "ok" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aslab",
        description="Authorized Security Lab — safe, bounded security assessment for assets you own.",
    )
    parser.add_argument("--version", action="version", version=f"aslab {__version__}")
    sub = parser.add_subparsers(dest="command")

    repl = sub.add_parser("repl", help="start the interactive console (default)")
    repl.set_defaults(func=lambda args: _cmd_repl(args))

    scan = sub.add_parser("scan", help="bounded TCP port audit")
    scan.add_argument("host", help="IPv4/IPv6 address or hostname you are authorized to audit")
    scan.add_argument("--ports", default="22,80,443,8080", help="ports or ranges, e.g. 22,80,443 or 1-1024 (max 1024)")
    scan.add_argument("--timeout", default="0.75")
    scan.add_argument("--workers", default="32")
    scan.add_argument("--banner", action="store_true", help="grab a short banner from open ports")
    scan.add_argument("--json", action="store_true")
    scan.set_defaults(func=lambda a: _run_module("scanner/port_scan", {"RHOST": a.host, "PORTS": a.ports, "TIMEOUT": a.timeout, "WORKERS": a.workers, "BANNER": "true" if a.banner else "false"}, a.json))

    tls = sub.add_parser("tls", help="TLS certificate audit")
    tls.add_argument("host")
    tls.add_argument("--port", default="443")
    tls.add_argument("--timeout", default="5")
    tls.add_argument("--no-verify", action="store_true", help="skip certificate verification (lab only)")
    tls.add_argument("--json", action="store_true")
    tls.set_defaults(func=lambda a: _run_module("scanner/tls_audit", {"HOST": a.host, "PORT": a.port, "TIMEOUT": a.timeout, "VERIFY": "false" if a.no_verify else "true"}, a.json))

    http = sub.add_parser("http", help="HTTP security-header audit")
    http.add_argument("host", help="host or http(s):// URL")
    http.add_argument("--path", default="/")
    http.add_argument("--timeout", default="5")
    http.add_argument("--json", action="store_true")
    http.set_defaults(func=lambda a: _run_module("scanner/http_audit", {"HOST": a.host, "PATH": a.path, "TIMEOUT": a.timeout}, a.json))

    dns = sub.add_parser("dns", help="DNS resolution audit")
    dns.add_argument("host")
    dns.add_argument("--json", action="store_true")
    dns.set_defaults(func=lambda a: _run_module("scanner/dns_audit", {"HOST": a.host}, a.json))

    ssh = sub.add_parser("ssh", help="SSH banner + algorithm audit")
    ssh.add_argument("host")
    ssh.add_argument("--port", default="22")
    ssh.add_argument("--timeout", default="5")
    ssh.add_argument("--no-kexinfo", action="store_true", help="banner only, skip KEXINIT algorithm listing")
    ssh.add_argument("--json", action="store_true")
    ssh.set_defaults(func=lambda a: _run_module("scanner/ssh_audit", {"HOST": a.host, "PORT": a.port, "TIMEOUT": a.timeout, "KEXINFO": "false" if a.no_kexinfo else "true"}, a.json))

    cms = sub.add_parser("cms", help="safe CMS fingerprint + exposure audit")
    cms.add_argument("target", help="host or http(s):// URL")
    cms.add_argument("--timeout", default="5")
    cms.add_argument("--json", action="store_true")
    cms.set_defaults(func=lambda a: _run_module("scanner/cms_detect", {"TARGET": a.target, "TIMEOUT": a.timeout}, a.json))

    modules = sub.add_parser("modules", help="list discovered modules")
    modules.add_argument("--json", action="store_true")
    modules.set_defaults(func=lambda a: _cmd_modules(a.json))

    doctor = sub.add_parser("doctor", help="check python, dependencies, config and modules")
    doctor.add_argument("--json", action="store_true")
    doctor.set_defaults(func=lambda a: _cmd_doctor(a.json))

    config = sub.add_parser("config", help="show or initialise configuration")
    config_sub = config.add_subparsers(dest="config_command")
    show = config_sub.add_parser("show", help="show effective configuration")
    show.add_argument("--json", action="store_true")
    show.set_defaults(func=lambda a: _cmd_config_show(a.json))
    init = config_sub.add_parser("init", help="write a starter aslab.toml")
    init.add_argument("path", nargs="?", default="aslab.toml")
    init.set_defaults(func=lambda a: _cmd_config_init(a.path))

    serve = sub.add_parser("serve", help="start the read-only web dashboard")
    serve.add_argument("--host", default="127.0.0.1", help="bind address (use 0.0.0.0 for LAN/preview access)")
    serve.add_argument("--port", type=int, default=8088)
    serve.set_defaults(func=lambda a: _cmd_serve(a.host, a.port))

    schedule = sub.add_parser("schedule", help="cron-schedule module runs (stored in .aslab/schedules.json)")
    schedule_sub = schedule.add_subparsers(dest="schedule_command")
    sched_add = schedule_sub.add_parser("add", help='add a schedule: aslab schedule add NAME "CRON" MODULE KEY=VAL ...')
    sched_add.add_argument("name")
    sched_add.add_argument("cron", help='5-field cron expression, e.g. "0 2 * * *"')
    sched_add.add_argument("module", help="module name, e.g. scanner/port_scan")
    sched_add.add_argument("options", nargs="*", help="module options as KEY=VALUE")
    sched_add.set_defaults(func=lambda a: _cmd_schedule_add(a.name, a.cron, a.module, a.options))
    sched_list = schedule_sub.add_parser("list", help="list schedules with next run times")
    sched_list.add_argument("--json", action="store_true")
    sched_list.set_defaults(func=lambda a: _cmd_schedule_list(a.json))
    sched_remove = schedule_sub.add_parser("remove", help="remove a schedule by name")
    sched_remove.add_argument("name")
    sched_remove.set_defaults(func=lambda a: _cmd_schedule_remove(a.name))
    sched_run = schedule_sub.add_parser("run", help="run schedules that are due now (or all with --force)")
    sched_run.add_argument("--force", action="store_true", help="run every enabled schedule regardless of cron")
    sched_run.set_defaults(func=lambda a: _cmd_schedule_run(a.force))
    return parser


def _run_module(name: str, options: dict[str, str], as_json: bool) -> int:
    try:
        module = _make_module(name, options)
    except (KeyError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return _print_result(module.run(), as_json)


def _cmd_repl(_args) -> int:
    from aslab.core.console import Console

    Console().cmdloop()
    return 0


def _cmd_modules(as_json: bool) -> int:
    loader = ModuleLoader()
    loader.discover()
    rows = loader.describe_all()
    if as_json:
        print(json.dumps({"modules": rows, "load_errors": loader.errors}, indent=2, sort_keys=True))
    else:
        for row in rows:
            print(f"{row['name']:<22} {row['description']}")
        if loader.errors:
            print("\nLoad errors:")
            for err in loader.errors:
                print(f"  - {err}")
    return 0


def doctor_report() -> dict:
    loader = ModuleLoader()
    names = loader.discover()
    cfg = LabConfig.load()
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    check("python_version", sys.version_info >= (3, 11), f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    try:
        import rich  # noqa: F401

        check("rich_dependency", True, getattr(rich, "__version__", "installed"))
    except ImportError as exc:
        check("rich_dependency", False, str(exc))
    check("modules_discovered", len(names) >= 1, f"{len(names)} module(s): {', '.join(names)}")
    check("module_load_errors", not loader.errors, "; ".join(loader.errors) or "none")
    state = Path(cfg.state_dir)
    try:
        state.mkdir(parents=True, exist_ok=True)
        writable = state.is_dir()
    except OSError as exc:
        writable, detail = False, str(exc)
        check("state_dir_writable", writable, detail)
    else:
        check("state_dir_writable", writable, str(state.resolve()))
    check("config", True, f"listener {cfg.listener_host}:{cfg.listener_port}, workers={cfg.default_workers}")
    return {"ok": all(c["ok"] for c in checks), "version": __version__, "checks": checks}


def _cmd_doctor(as_json: bool) -> int:
    report = doctor_report()
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for item in report["checks"]:
            mark = "OK " if item["ok"] else "FAIL"
            print(f"[{mark}] {item['check']}: {item['detail']}")
    return 0 if report["ok"] else 1


def _cmd_config_show(as_json: bool) -> int:
    cfg = LabConfig.load()
    if as_json:
        print(json.dumps(cfg.to_dict(), indent=2, sort_keys=True))
    else:
        for key, value in cfg.to_dict().items():
            if key != "extra":
                print(f"{key} = {value}")
    return 0


def _cmd_config_init(path: str) -> int:
    target = LabConfig().save(path)
    print(f"Wrote {target}")
    return 0


def _schedule_path() -> Path:
    return LabConfig.load().state_path / "schedules.json"


def _module_executor(loader: ModuleLoader):
    def execute(task: ScheduledTask):
        module = loader.create(task.module)
        for key, value in task.options.items():
            module.set_option(key, value)
        result = module.run()
        print(f"[{task.name}] {result.message}")
        return result

    return execute


def _parse_option_tokens(tokens: list[str]) -> dict[str, str] | None:
    options: dict[str, str] = {}
    for token in tokens:
        if "=" not in token:
            print(f"error: option must be KEY=VALUE, got {token!r}", file=sys.stderr)
            return None
        key, value = token.split("=", 1)
        options[key] = value
    return options


def _cmd_schedule_add(name: str, cron: str, module_name: str, option_tokens: list[str]) -> int:
    options = _parse_option_tokens(option_tokens)
    if options is None:
        return 2
    manager = ScheduleManager(load_tasks(_schedule_path()))
    try:
        ModuleLoader().create(module_name)  # validate the module exists (instance discarded)
        task = manager.add(ScheduledTask(name, cron, module_name, options))
    except (KeyError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    save_tasks(_schedule_path(), manager.list())
    nxt = manager.next_run(task)
    print(f"Schedule '{name}' added: {cron} -> {module_name}" + (f" (next: {nxt.isoformat()})" if nxt else ""))
    return 0


def _cmd_schedule_list(as_json: bool) -> int:
    manager = ScheduleManager(load_tasks(_schedule_path()))
    rows = []
    for task in manager.list():
        nxt = manager.next_run(task) if task.enabled else None
        rows.append(
            {
                "name": task.name,
                "cron": task.cron,
                "module": task.module,
                "options": task.options,
                "enabled": task.enabled,
                "next_run": nxt.isoformat() if nxt else None,
                "last_run": task.last_run,
                "last_status": task.last_status,
            }
        )
    if as_json:
        print(json.dumps({"schedules": rows}, indent=2, sort_keys=True))
    elif not rows:
        print("No schedules. Add one: aslab schedule add NAME \"0 2 * * *\" scanner/port_scan RHOST=127.0.0.1")
    else:
        for row in rows:
            print(
                f"{row['name']:<16} {row['cron']:<18} {row['module']:<22} "
                f"next={row['next_run'] or '-'} last_status={row['last_status'] or '-'}"
            )
    return 0


def _cmd_schedule_remove(name: str) -> int:
    manager = ScheduleManager(load_tasks(_schedule_path()))
    if not manager.remove(name):
        print(f"error: schedule not found: {name}", file=sys.stderr)
        return 1
    save_tasks(_schedule_path(), manager.list())
    print(f"Schedule '{name}' removed.")
    return 0


def _cmd_schedule_run(force: bool) -> int:
    loader = ModuleLoader()
    loader.discover()
    manager = ScheduleManager(load_tasks(_schedule_path()))
    executor = _module_executor(loader)
    outcomes = manager.run_all(executor) if force else manager.run_due(executor)
    save_tasks(_schedule_path(), manager.list())
    for task, status in outcomes:
        print(f"{task.name}: {status}")
    if not outcomes:
        print("No schedules due right now. Use --force to run all enabled schedules.")
    return 0


def _cmd_serve(host: str, port: int) -> int:
    cfg = LabConfig.load()
    loader = ModuleLoader()
    loader.discover()
    state = JsonStore(cfg.state_path / "state.json").read()
    findings = FindingStore()
    for row in state.get("findings", []):
        if isinstance(row, dict):
            findings.add_dict(row)
    inventory = AssetInventory.from_list(state.get("inventory", [])) if isinstance(state.get("inventory"), list) else AssetInventory()
    server = DashboardServer(findings, inventory, loader, host=host, port=port)
    url = server.start()
    print(f"Authorized Security Lab dashboard: {url}")
    print("Read-only. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping dashboard...")
    finally:
        server.stop()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        # No subcommand (or bare `config`/`schedule`): interactive console / help.
        if getattr(args, "command", None) in {"config", "schedule"}:
            parser.print_help()
            return 2
        return _cmd_repl(args)
    return int(func(args))
