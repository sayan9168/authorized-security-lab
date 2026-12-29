from __future__ import annotations

import cmd
import shlex
import threading
from typing import Any

from rich.console import Console as RichConsole
from rich.panel import Panel
from rich.table import Table

from aslab import __version__
from aslab.core.audit_chain import AuditChain
from aslab.core.cli import doctor_report
from aslab.core.config import LabConfig
from aslab.core.cronsched import ScheduledTask, ScheduleManager, load_tasks, save_tasks
from aslab.core.dashboard import DashboardServer
from aslab.core.findings import FindingStore
from aslab.core.handler import SessionHandler
from aslab.core.inventory import AssetInventory
from aslab.core.loader import ModuleLoader
from aslab.core.persistence import JsonStore
from aslab.core.reporting import ReportGenerator
from aslab.modules.base import Module

_COMMANDS = [
    "use", "set", "show", "info", "run", "listeners", "sessions", "background",
    "reload", "findings", "inventory", "report", "audit", "config", "doctor",
    "schedule", "dashboard", "runs", "version", "clear", "help", "exit", "quit",
]


class Console(cmd.Cmd):
    prompt = "asl> "

    def __init__(self, config: LabConfig | None = None) -> None:
        super().__init__()
        self.config = config or LabConfig.load()
        self.intro = (
            f"\n{self.config.lab_name} {__version__} — type 'help' for commands.\n"
            "Only assess assets you own or have explicit permission to test.\n"
        )
        self.prompt = "asl> "
        self.output = RichConsole()
        self.loader = ModuleLoader()
        self.loader.discover()
        self.handler = SessionHandler(host=self.config.listener_host, port=self.config.listener_port)
        self.current: Module | None = None
        self._run_lock = threading.Lock()
        self.findings = FindingStore()
        self.inventory = AssetInventory()
        self.audit_chain = AuditChain()
        self._runs: list[dict[str, Any]] = []
        self._store = JsonStore(self.config.state_path / "state.json")
        self._load_state()
        self._schedules_path = self.config.state_path / "schedules.json"
        self.schedule_manager = ScheduleManager(load_tasks(self._schedules_path))
        self._schedule_stop = threading.Event()
        self._schedule_thread: threading.Thread | None = None
        self._dashboard: DashboardServer | None = None
        if len(self.schedule_manager):
            self._start_schedule_loop()

    # -- persistence --------------------------------------------------------
    def _load_state(self) -> None:
        try:
            state = self._store.read()
        except Exception:
            return
        for row in state.get("findings", []):
            if isinstance(row, dict):
                self.findings.add_dict(row)
        self.inventory = AssetInventory.from_list(state.get("inventory", []))

    def _persist_state(self) -> None:
        try:
            self._store.write({"findings": self.findings.to_list(), "inventory": self.inventory.to_list()})
        except Exception:
            pass  # state persistence must never break a session

    # -- cron scheduling ------------------------------------------------------
    def _persist_schedules(self) -> None:
        try:
            save_tasks(self._schedules_path, self.schedule_manager.list())
        except Exception:
            pass

    def _run_scheduled_task(self, task: ScheduledTask):
        module = self.loader.create(task.module)
        for key, value in task.options.items():
            module.set_option(key, value)
        result = module.run()
        self.output.print(f"[cyan][schedule {task.name}][/cyan] {result.message}")
        self._record_run(module, result)
        return result

    def _schedule_loop(self) -> None:
        while not self._schedule_stop.wait(10):
            try:
                outcomes = self.schedule_manager.run_due(self._run_scheduled_task)
            except Exception:
                continue
            if outcomes:
                self._persist_schedules()

    def _start_schedule_loop(self) -> None:
        if self._schedule_thread is not None and self._schedule_thread.is_alive():
            return
        self._schedule_thread = threading.Thread(target=self._schedule_loop, name="aslab-scheduler", daemon=True)
        self._schedule_thread.start()

    def _record_run(self, module: Module, result) -> None:
        entry = {"module": module.name, "status": result.status, "message": result.message}
        self._runs.append(entry)
        self.audit_chain.append("console", f"run:{module.name}", result.status, {"options": module.option_values()})
        added = 0
        for row in (result.data or {}).get("findings", []):
            if isinstance(row, dict) and self.findings.add_dict(row, unique=True) is not None:
                added += 1
        # Auto-inventory the target when the module reports one.
        data = result.data or {}
        asset = data.get("resolved_ip") or data.get("host")
        if asset:
            self.inventory.add(asset, str(asset), str(data.get("host", "")), {module.name.split("/")[-1]})
        self._persist_state()
        if added:
            self.output.print(f"[cyan]+{added} finding(s) recorded — type 'findings' to view.[/cyan]")

    # -- readline history -----------------------------------------------------
    def preloop(self) -> None:
        try:
            import readline

            history_file = self.config.state_path / "history"
            history_file.parent.mkdir(parents=True, exist_ok=True)
            if history_file.exists():
                readline.read_history_file(str(history_file))
            self._history_file = str(history_file)
        except Exception:
            self._history_file = None  # type: ignore[attr-defined]

    def postcmd(self, stop, line):  # type: ignore[override]
        try:
            import readline

            if getattr(self, "_history_file", None):
                readline.write_history_file(self._history_file)
        except Exception:
            pass
        return stop

    def emptyline(self) -> None:
        return

    # -- module selection -----------------------------------------------------
    def do_use(self, line: str) -> None:
        """use <module> — select an assessment module."""
        name = line.strip()
        if not name:
            self.output.print("[yellow]Usage: use <module>[/yellow]")
            return
        try:
            self.current = self.loader.create(name)
            self.prompt = f"asl ({name})> "
            self.output.print(f"[green]Selected {name}[/green]")
            self.audit_chain.append("console", f"use:{name}", "ok", {})
        except KeyError as exc:
            self.output.print(f"[red]{exc}[/red]")

    def complete_use(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        prefix = text.lower()
        return [name for name in self.loader.names() if name.lower().startswith(prefix)]

    def do_set(self, line: str) -> None:
        """set <option> <value> — set a module option."""
        if self.current is None:
            self.output.print("[yellow]Select a module first.[/yellow]")
            return
        try:
            parts = shlex.split(line)
            if len(parts) < 2:
                raise ValueError("Usage: set <option> <value>")
            self.current.set_option(parts[0], " ".join(parts[1:]))
        except (ValueError, KeyError) as exc:
            self.output.print(f"[red]{exc}[/red]")

    def complete_set(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        if self.current is None:
            return []
        prefix = text.upper()
        return [name for name in self.current.options if name.startswith(prefix)]

    def do_info(self, line: str) -> None:
        """info [module] — show module metadata and options."""
        name = line.strip()
        module: Module | None = self.current
        if name:
            try:
                module = self.loader.create(name)
            except KeyError as exc:
                self.output.print(f"[red]{exc}[/red]")
                return
        if module is None:
            self.output.print("[yellow]Usage: info [module] — or select one with 'use'.[/yellow]")
            return
        self.output.print(Panel(f"{module.description}\nAuthor: {module.author}", title=module.name))
        self.do_show("options") if module is self.current else None
        if module is not self.current:
            table = Table(title=module.name)
            table.add_column("Option")
            table.add_column("Required")
            table.add_column("Value")
            table.add_column("Description")
            for option in module.options.values():
                table.add_row(option.name, "yes" if option.required else "no", option.value or "", option.description)
            self.output.print(table)

    def do_show(self, line: str) -> None:
        """show options|modules — display module options or the module list."""
        arg = line.strip()
        if arg == "modules":
            table = Table(title="Modules")
            table.add_column("Name")
            table.add_column("Description")
            table.add_column("Author")
            for row in self.loader.describe_all():
                table.add_row(row["name"], row["description"], row["author"])
            self.output.print(table)
            if self.loader.errors:
                self.output.print("[yellow]Load errors: " + "; ".join(self.loader.errors) + "[/yellow]")
            return
        if arg != "options" or self.current is None:
            self.output.print("[yellow]Usage: show options | show modules[/yellow]")
            return
        table = Table(title=self.current.name)
        table.add_column("Option")
        table.add_column("Required")
        table.add_column("Value")
        table.add_column("Description")
        for option in self.current.options.values():
            table.add_row(option.name, "yes" if option.required else "no", option.value or "", option.description)
        self.output.print(table)

    def complete_show(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        return [name for name in ("options", "modules") if name.startswith(text)]

    # -- execution ------------------------------------------------------------
    def do_run(self, _: str) -> None:
        """run — execute the selected bounded assessment module."""
        if self.current is None:
            self.output.print("[yellow]Select a module first.[/yellow]")
            return
        if not self._run_lock.acquire(blocking=False):
            self.output.print("[yellow]Another module run is already active.[/yellow]")
            return
        try:
            result = self.current.run()
            style = "green" if result.status == "ok" else "red"
            self.output.print(f"[{style}]{result.message}[/{style}]")
            if result.data:
                printable = {k: v for k, v in result.data.items() if k != "findings"}
                self.output.print_json(data=printable)
            self._record_run(self.current, result)
        except Exception as exc:
            self.output.print(f"[red]Module execution failed safely: {exc}[/red]")
        finally:
            self._run_lock.release()

    def do_exploit(self, _: str) -> None:
        """exploit — intentionally unavailable (see README safety model)."""
        self.output.print(
            "[yellow]Exploit execution is intentionally unavailable in Authorized Security Lab. "
            "Use 'run' for bounded, non-destructive audits.[/yellow]"
        )

    # -- sessions ---------------------------------------------------------------
    def do_listeners(self, _: str) -> None:
        """listeners — start the cooperative session metadata listener."""
        self.handler.start()
        self.output.print(f"[green]Listener active on {self.handler.host}:{self.handler.port}[/green]")

    def do_sessions(self, line: str) -> None:
        """sessions [-i <id>] — list sessions or inspect one session's metadata."""
        parts = shlex.split(line)
        if len(parts) == 2 and parts[0] == "-i":
            try:
                sid = int(parts[1])
            except ValueError:
                self.output.print("[red]Session ID must be an integer.[/red]")
                return
            session = self.handler.registry.get(sid)
            if session is None:
                self.output.print("[yellow]Session not found.[/yellow]")
                return
            self.output.print_json(
                data={
                    "id": session.session_id,
                    "ip": session.peer_ip,
                    "port": session.peer_port,
                    "hostname": session.hostname,
                    "transport": session.transport,
                    "age_seconds": session.age_seconds,
                }
            )
            return
        table = Table(title="Active Sessions")
        for col in ("ID", "IP", "Port", "Hostname", "Transport", "Age"):
            table.add_column(col)
        for session in self.handler.sessions():
            table.add_row(
                str(session.session_id), session.peer_ip, str(session.peer_port),
                session.hostname, session.transport, f"{session.age_seconds}s",
            )
        self.output.print(table)

    def complete_sessions(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        return [str(s.session_id) for s in self.handler.sessions() if str(s.session_id).startswith(text)]

    # -- findings / inventory / reports -----------------------------------------
    def do_findings(self, line: str) -> None:
        """findings [--severity <level>] — list recorded findings with summary."""
        parts = shlex.split(line)
        severity = None
        if "--severity" in parts:
            idx = parts.index("--severity")
            if idx + 1 < len(parts):
                severity = parts[idx + 1]
        items = self.findings.filter(severity=severity) if severity else self.findings.all()
        summary = self.findings.summary()
        self.output.print(
            Panel(
                ", ".join(f"{k}: {v}" for k, v in summary.items()) + f"  |  total: {len(self.findings)}",
                title="Findings summary",
            )
        )
        if not items:
            self.output.print("[yellow]No findings recorded yet. Run a module first.[/yellow]")
            return
        table = Table(title="Findings")
        for col in ("ID", "Severity", "Title", "Asset"):
            table.add_column(col)
        for finding in items:
            table.add_row(finding.finding_id, finding.severity, finding.title, finding.asset)
        self.output.print(table)

    def do_inventory(self, line: str) -> None:
        """inventory add <id> <address> [hostname] [tag,...] | list | search <text> | remove <id>"""
        parts = shlex.split(line)
        if not parts or parts[0] == "list":
            table = Table(title="Asset inventory")
            for col in ("ID", "Address", "Hostname", "Tags"):
                table.add_column(col)
            for asset in self.inventory.all():
                table.add_row(asset.asset_id, asset.address, asset.hostname, ", ".join(sorted(asset.tags)))
            self.output.print(table)
            return
        if parts[0] == "add" and len(parts) >= 3:
            tags = set(parts[4].split(",")) if len(parts) > 4 and parts[4] else set()
            hostname = parts[3] if len(parts) > 3 else ""
            self.inventory.add(parts[1], parts[2], hostname, tags)
            self._persist_state()
            self.output.print(f"[green]Asset {parts[1]} saved.[/green]")
            return
        if parts[0] == "search" and len(parts) == 2:
            for asset in self.inventory.search(parts[1]):
                self.output.print_json(data=asset.to_dict())
            return
        if parts[0] == "remove" and len(parts) == 2:
            removed = self.inventory.remove(parts[1])
            self._persist_state()
            self.output.print("[green]Removed.[/green]" if removed else "[yellow]Not found.[/yellow]")
            return
        self.output.print("[yellow]Usage: inventory add <id> <address> [hostname] [tag,...] | list | search <text> | remove <id>[/yellow]")

    def do_report(self, line: str) -> None:
        """report <json|md|html|sarif> <path> — export recorded findings."""
        parts = shlex.split(line)
        if len(parts) != 2 or parts[0] not in {"json", "md", "html", "sarif"}:
            self.output.print("[yellow]Usage: report <json|md|html|sarif> <path>[/yellow]")
            return
        fmt, path = parts
        findings = self.findings.to_list()
        title = self.config.lab_name + " report"
        try:
            if fmt == "json":
                out = ReportGenerator.json_report(title, findings, path)
            elif fmt == "md":
                out = ReportGenerator.markdown_report(title, findings, path)
            elif fmt == "html":
                out = ReportGenerator.html_report(title, findings, path)
            else:
                out = ReportGenerator.sarif_report(findings, path)
        except OSError as exc:
            self.output.print(f"[red]Could not write report: {exc}[/red]")
            return
        self.audit_chain.append("console", f"report:{fmt}", "ok", {"path": str(out), "count": len(findings)})
        self.output.print(f"[green]Report written to {out} ({len(findings)} finding(s)).[/green]")

    # -- audit / config / doctor --------------------------------------------------
    def do_audit(self, line: str) -> None:
        """audit [verify] — show the tamper-evident audit chain status."""
        entries = self.audit_chain.entries()
        valid = self.audit_chain.verify()
        self.output.print(
            f"Audit chain: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}, "
            f"integrity: {'[green]VALID[/green]' if valid else '[red]BROKEN[/red]'}"
        )
        for entry in entries[-10:]:
            self.output.print(f"#{entry.sequence} {entry.timestamp} {entry.actor} {entry.action} -> {entry.outcome}")

    def do_config(self, _: str) -> None:
        """config — show effective configuration."""
        table = Table(title="Configuration")
        table.add_column("Key")
        table.add_column("Value")
        for key, value in self.config.to_dict().items():
            if key != "extra":
                table.add_row(key, str(value))
        self.output.print(table)

    def do_doctor(self, _: str) -> None:
        """doctor — check python, dependencies, config and modules."""
        report = doctor_report()
        for item in report["checks"]:
            mark = "OK " if item["ok"] else "FAIL"
            style = "green" if item["ok"] else "red"
            self.output.print(f"[{style}][{mark}][/] {item['check']}: {item['detail']}")

    def do_runs(self, _: str) -> None:
        """runs — show modules run in this console session."""
        if not self._runs:
            self.output.print("[yellow]No runs yet in this session.[/yellow]")
            return
        table = Table(title="Session runs")
        for col in ("Module", "Status", "Message"):
            table.add_column(col)
        for entry in self._runs:
            table.add_row(entry["module"], entry["status"], entry["message"])
        self.output.print(table)

    # -- misc ---------------------------------------------------------------------
    def do_background(self, _: str) -> None:
        """background — return to the top-level prompt."""
        self.current = None
        self.prompt = "asl> "
        self.output.print("[cyan]Module context cleared.[/cyan]")

    def do_reload(self, _: str) -> None:
        """reload — rediscover modules from disk."""
        self.loader.discover()
        detail = f"Discovered {len(self.loader.names())} module(s)."
        if self.loader.errors:
            detail += " Load errors: " + "; ".join(self.loader.errors)
        self.output.print(f"[green]{detail}[/green]")

    def do_version(self, _: str) -> None:
        """version — print the lab version."""
        self.output.print(f"Authorized Security Lab {__version__}")

    def do_schedule(self, line: str) -> None:
        """schedule add <name> "<cron>" <module> [KEY=VAL ...] | list | remove <name> | run — manage cron-scheduled module runs."""
        usage = 'Usage: schedule add <name> "<cron>" <module> [KEY=VAL ...] | schedule list | schedule remove <name> | schedule run'
        parts = shlex.split(line)
        if not parts:
            self.output.print(f"[yellow]{usage}[/yellow]")
            return
        action = parts[0]
        if action == "add":
            if len(parts) < 4:
                self.output.print(f"[yellow]{usage}[/yellow]")
                return
            name, cron, module_name = parts[1], parts[2], parts[3]
            options: dict[str, str] = {}
            for token in parts[4:]:
                if "=" not in token:
                    self.output.print(f"[red]Option must be KEY=VALUE, got {token!r}.[/red]")
                    return
                key, value = token.split("=", 1)
                options[key] = value
            try:
                self.loader.create(module_name)  # validate the module exists
                task = self.schedule_manager.add(ScheduledTask(name, cron, module_name, options))
            except (KeyError, ValueError) as exc:
                self.output.print(f"[red]{exc}[/red]")
                return
            self._persist_schedules()
            self._start_schedule_loop()
            nxt = self.schedule_manager.next_run(task)
            suffix = f" Next run: {nxt.isoformat()}." if nxt else ""
            self.output.print(f"[green]Schedule '{name}' added ({cron} -> {module_name}).{suffix}[/green]")
            return
        if action == "list":
            if not len(self.schedule_manager):
                self.output.print('[yellow]No schedules. Add one with: schedule add <name> "0 2 * * *" <module> KEY=VAL[/yellow]')
                return
            table = Table(title="Schedules")
            for col in ("Name", "Cron", "Module", "Next run", "Last status"):
                table.add_column(col)
            for task in self.schedule_manager.list():
                nxt = self.schedule_manager.next_run(task) if task.enabled else None
                table.add_row(task.name, task.cron, task.module, nxt.isoformat() if nxt else "-", task.last_status or "-")
            self.output.print(table)
            return
        if action == "remove" and len(parts) == 2:
            removed = self.schedule_manager.remove(parts[1])
            self._persist_schedules()
            self.output.print("[green]Removed.[/green]" if removed else "[yellow]Schedule not found.[/yellow]")
            return
        if action == "run" and len(parts) == 1:
            outcomes = self.schedule_manager.run_due(self._run_scheduled_task)
            self._persist_schedules()
            self.output.print(f"[cyan]{len(outcomes)} due schedule(s) executed.[/cyan]" if outcomes else "[yellow]No schedules due right now.[/yellow]")
            return
        self.output.print(f"[yellow]{usage}[/yellow]")

    def complete_schedule(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        tokens = line.strip().split()
        if len(tokens) <= 2:
            return [name for name in ("add", "list", "remove", "run") if name.startswith(text)]
        if len(tokens) == 3 and tokens[1] == "remove":
            return [task.name for task in self.schedule_manager.list() if task.name.startswith(text)]
        return []

    def do_dashboard(self, line: str) -> None:
        """dashboard [port] | dashboard stop — start/stop the read-only web dashboard."""
        arg = line.strip()
        if arg == "stop":
            if self._dashboard is None:
                self.output.print("[yellow]Dashboard is not running.[/yellow]")
                return
            self._dashboard.stop()
            self._dashboard = None
            self.output.print("[cyan]Dashboard stopped.[/cyan]")
            return
        if self._dashboard is not None:
            self.output.print(f"[yellow]Dashboard already running at {self._dashboard.url}[/yellow]")
            return
        port = 8088
        if arg:
            try:
                port = int(arg)
                if not 1 <= port <= 65535:
                    raise ValueError
            except ValueError:
                self.output.print("[yellow]Usage: dashboard [port] | dashboard stop[/yellow]")
                return
        self._dashboard = DashboardServer(
            self.findings, self.inventory, self.loader, host=self.config.listener_host, port=port
        )
        url = self._dashboard.start()
        self.audit_chain.append("console", "dashboard:start", "ok", {"url": url})
        self.output.print(f"[green]Dashboard: {url}[/green] (read-only — 'dashboard stop' to stop)")

    def do_clear(self, _: str) -> None:
        """clear — clear the terminal."""
        self.output.clear()

    def do_exit(self, _: str) -> bool:
        """exit — stop services and quit."""
        self._schedule_stop.set()
        if self._dashboard is not None:
            self._dashboard.stop()
            self._dashboard = None
        self.handler.stop()
        return True

    do_quit = do_exit
    do_EOF = do_exit

    def completenames(self, text: str, *ignored: Any) -> list[str]:
        return [name for name in _COMMANDS if name.startswith(text)]
