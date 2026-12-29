from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aslab import __version__
from aslab.core.config import LabConfig
from aslab.core.loader import ModuleLoader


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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        # No subcommand (or bare `config`): interactive console / help.
        if getattr(args, "command", None) == "config":
            parser.print_help()
            return 2
        return _cmd_repl(args)
    return int(func(args))
