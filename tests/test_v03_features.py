import json
import struct
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aslab.core.cli import main
from aslab.core.config import LabConfig
from aslab.core.console import Console
from aslab.core.cronsched import (
    CronExpression,
    ScheduledTask,
    ScheduleManager,
    load_tasks,
    save_tasks,
)
from aslab.core.dashboard import DashboardServer
from aslab.core.findings import FindingStore
from aslab.core.inventory import AssetInventory
from aslab.core.loader import ModuleLoader
from aslab.modules.scanners.cms_detect import detect_cms
from aslab.modules.scanners.ssh_audit import (
    build_kexinit,
    evaluate_algorithms,
    parse_banner,
    parse_kexinit_payload,
)

UTC = timezone.utc


# --------------------------------------------------------------------- cron
def test_cron_parse_and_match():
    expr = CronExpression.parse("*/15 9-17 * * 1-5")
    assert expr.matches(datetime(2026, 1, 5, 9, 30, tzinfo=UTC))  # Monday 09:30
    assert not expr.matches(datetime(2026, 1, 5, 9, 31, tzinfo=UTC))
    assert not expr.matches(datetime(2026, 1, 4, 9, 30, tzinfo=UTC))  # Sunday


def test_cron_dom_dow_or_rule_and_sunday_aliases():
    expr = CronExpression.parse("0 0 1 * 1")  # 1st of month OR Monday
    assert expr.matches(datetime(2026, 2, 1, 0, 0, tzinfo=UTC))  # Sunday the 1st
    assert expr.matches(datetime(2026, 1, 5, 0, 0, tzinfo=UTC))  # Monday the 5th
    assert not expr.matches(datetime(2026, 1, 6, 0, 0, tzinfo=UTC))  # Tuesday the 6th
    for text in ("0 9 * * 0", "0 9 * * 7"):
        assert CronExpression.parse(text).matches(datetime(2026, 1, 4, 9, 0, tzinfo=UTC))  # Sunday


def test_cron_next_after():
    daily = CronExpression.parse("0 2 * * *")
    assert daily.next_after(datetime(2026, 1, 1, 1, 59, tzinfo=UTC)) == datetime(2026, 1, 1, 2, 0, tzinfo=UTC)
    assert daily.next_after(datetime(2026, 1, 1, 2, 0, tzinfo=UTC)) == datetime(2026, 1, 2, 2, 0, tzinfo=UTC)
    leap = CronExpression.parse("0 12 29 2 *")
    assert leap.next_after(datetime(2025, 1, 1, tzinfo=UTC)) == datetime(2028, 2, 29, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    "text",
    ["61 * * * *", "* * * *", "a b c d e", "5-1 * * * *", "*/0 * * * *", "* * 32 * *"],
)
def test_cron_invalid(text):
    with pytest.raises(ValueError):
        CronExpression.parse(text)


def test_schedule_manager_due_once_per_minute_and_errors():
    calls: list[str] = []

    def ok_executor(task):
        calls.append(task.name)
        return type("R", (), {"status": "ok"})()

    def boom_executor(task):
        raise RuntimeError("boom")

    manager = ScheduleManager()
    manager.add(ScheduledTask("every-minute", "* * * * *", "scanner/dns_audit", {"HOST": "localhost"}))
    manager.add(ScheduledTask("bad", "* * * * *", "scanner/dns_audit", {}))
    with pytest.raises(ValueError):
        manager.add(ScheduledTask("every-minute", "* * * * *", "scanner/dns_audit", {}))

    now = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    outcomes = manager.run_due(lambda t: ok_executor(t) if t.name == "every-minute" else boom_executor(t), now=now)
    statuses = {task.name: status for task, status in outcomes}
    assert statuses["every-minute"] == "ok"
    assert statuses["bad"].startswith("error:")
    assert manager.get("bad").last_status.startswith("error:")
    assert calls == ["every-minute"]
    # Second tick in the same minute must not re-run anything.
    assert manager.run_due(ok_executor, now=now) == []
    assert manager.remove("bad") is True
    assert manager.get("bad") is None


def test_schedule_persistence_roundtrip(tmp_path):
    path = tmp_path / "schedules.json"
    tasks = [ScheduledTask("nightly", "0 2 * * *", "scanner/port_scan", {"RHOST": "127.0.0.1"})]
    save_tasks(path, tasks)
    loaded = load_tasks(path)
    assert len(loaded) == 1
    assert loaded[0].name == "nightly"
    assert loaded[0].options["RHOST"] == "127.0.0.1"
    assert loaded[0].to_dict()["cron"] == "0 2 * * *"


# ---------------------------------------------------------------------- ssh
def _name_list(values):
    raw = ",".join(values).encode()
    return struct.pack(">I", len(raw)) + raw


def test_ssh_banner_and_kexinit_parsing():
    banner = parse_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")
    assert banner["software"] == "OpenSSH_9.6p1"
    assert banner["openssh_version"] == (9, 6)
    assert banner["comments"] == "Ubuntu-3ubuntu13"
    assert parse_banner("HTTP/1.1 200 OK")["software"] == ""

    packet = build_kexinit()
    (length,) = struct.unpack(">I", packet[:4])
    assert length == len(packet) - 4
    assert len(packet) % 8 == 0
    padlen = packet[4]
    parsed = parse_kexinit_payload(packet[5 : len(packet) - padlen])
    assert "curve25519-sha256" in parsed["kex_algorithms"]
    assert "ssh-ed25519" in parsed["server_host_key_algorithms"]

    payload = (
        b"\x14"
        + b"\x00" * 16
        + b"".join(
            _name_list(values)
            for values in (
                ["diffie-hellman-group1-sha1"],
                ["ssh-ed25519"],
                ["aes256-ctr"],
                [],
                ["hmac-sha2-256"],
                [],
                ["none"],
                [],
                [],
                [],
            )
        )
    )
    manual = parse_kexinit_payload(payload)
    assert manual["kex_algorithms"] == ["diffie-hellman-group1-sha1"]
    assert manual["mac_algorithms_server_to_client"] == []


def test_ssh_evaluate_algorithms_flags_weak_crypto():
    algorithms = {
        "kex_algorithms": ["diffie-hellman-group1-sha1", "curve25519-sha256"],
        "server_host_key_algorithms": ["ssh-dss"],
        "encryption_algorithms_client_to_server": ["arcfour256"],
        "encryption_algorithms_server_to_client": ["aes256-ctr"],
        "mac_algorithms_client_to_server": ["hmac-md5"],
        "mac_algorithms_server_to_client": ["hmac-sha2-256"],
        "compression_algorithms_client_to_server": ["none"],
        "compression_algorithms_server_to_client": [],
    }
    banner = {"software": "OpenSSH_7.4", "openssh_version": (7, 4)}
    findings = evaluate_algorithms(algorithms, banner, "10.0.0.9")
    by_title = {f["title"]: f["severity"] for f in findings}
    assert by_title["Weak SSH key-exchange algorithms offered"] == "high"
    assert by_title["Deprecated SSH DSS host key offered"] == "high"
    assert by_title["Weak SSH encryption algorithms offered"] == "medium"
    assert by_title["Weak SSH MAC algorithms offered"] == "medium"
    assert by_title["Outdated OpenSSH version banner"] == "low"
    assert all(f["asset"] == "10.0.0.9" for f in findings)


def test_ssh_module_closed_port_errors_safely():
    module = ModuleLoader().create("scanner/ssh_audit")
    module.set_option("HOST", "127.0.0.1")
    module.set_option("PORT", "1")
    module.set_option("TIMEOUT", "0.3")
    result = module.run()
    assert result.status == "error"


# ---------------------------------------------------------------------- cms
def test_detect_cms_pure():
    wp = detect_cms(
        '<meta name="generator" content="WordPress 6.5.2"><img src="/wp-content/uploads/a.jpg">',
        {},
    )
    assert wp and wp[0]["name"] == "WordPress" and wp[0]["version"] == "6.5.2"

    drupal = detect_cms("<html></html>", {"X-Generator": "Drupal 10 (https://www.drupal.org)"})
    assert drupal and drupal[0]["name"] == "Drupal"

    joomla = detect_cms('<meta name="generator" content="Joomla! - Open Source Content Management">', {})
    assert joomla and joomla[0]["name"] == "Joomla"

    assert detect_cms("<html>plain</html>", {}) == []


class _CmsHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib name
        if self.path == "/.git/HEAD":
            body, code = b"ref: refs/heads/main\n", 200
        elif self.path == "/":
            body = (
                b'<html><head><meta name="generator" content="WordPress 6.5.2">'
                b'<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.5.2" rel="stylesheet">'
                b"</head><body><img src=\"/wp-content/uploads/x.jpg\"></body></html>"
            )
            code = 200
        else:
            body, code = b"not found", 404
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_cms_module_detects_wordpress_and_git_exposure():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CmsHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        module = ModuleLoader().create("scanner/cms_detect")
        module.set_option("TARGET", f"http://127.0.0.1:{server.server_port}/")
        module.set_option("TIMEOUT", "2")
        result = module.run()
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == "ok"
    detected = result.data["detected_cms"]
    assert detected and detected[0]["name"] == "WordPress" and detected[0]["version"] == "6.5.2"
    titles = {f["title"]: f["severity"] for f in result.data["findings"]}
    assert titles["CMS detected: WordPress 6.5.2"] == "info"
    assert titles["Git repository metadata exposed"] == "high"


def test_loader_discovers_new_modules():
    names = ModuleLoader().discover()
    assert "scanner/ssh_audit" in names
    assert "scanner/cms_detect" in names


# ---------------------------------------------------------------- dashboard
def test_dashboard_endpoints():
    findings = FindingStore()
    findings.add_dict({"title": "Open ports", "severity": "low", "asset": "127.0.0.1", "description": "22 open"})
    inventory = AssetInventory()
    inventory.add("127.0.0.1", "127.0.0.1", "localhost", {"lab"})
    loader = ModuleLoader()
    loader.discover()
    server = DashboardServer(findings, inventory, loader, host="127.0.0.1", port=0)
    server.start()
    try:
        page = urllib.request.urlopen(server.url, timeout=5).read().decode("utf-8")
        assert "Authorized Security Lab" in page
        status = json.loads(urllib.request.urlopen(server.url + "api/status", timeout=5).read())
        assert status["findings"] == 1
        assert status["assets"] == 1
        assert status["modules"] >= 6
        payload = json.loads(urllib.request.urlopen(server.url + "api/findings", timeout=5).read())
        assert payload["findings"][0]["title"] == "Open ports"
        health = json.loads(urllib.request.urlopen(server.url + "healthz", timeout=5).read())
        assert health["ok"] is True
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(server.url + "nope", timeout=5)
        assert exc_info.value.code == 404
    finally:
        server.stop()


# ---------------------------------------------------------------------- cli
def test_cli_schedule_lifecycle(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ASLAB_STATE_DIR", str(tmp_path))
    assert main(["schedule", "add", "demo-dns", "* * * * *", "scanner/dns_audit", "HOST=localhost"]) == 0
    assert "demo-dns" in capsys.readouterr().out

    assert main(["schedule", "list", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schedules"][0]["name"] == "demo-dns"
    assert payload["schedules"][0]["next_run"]

    assert main(["schedule", "run", "--force"]) == 0
    assert "demo-dns" in capsys.readouterr().out

    assert main(["schedule", "remove", "demo-dns"]) == 0
    assert main(["schedule", "remove", "demo-dns"]) == 1


def test_cli_ssh_and_cms_closed_ports_exit_1(capsys):
    assert main(["ssh", "127.0.0.1", "--port", "1", "--timeout", "0.3"]) == 1
    assert main(["cms", "http://127.0.0.1:1/", "--timeout", "0.3"]) == 1


def test_console_schedule_add_list_remove(tmp_path):
    console = Console(config=LabConfig(state_dir=str(tmp_path)))
    console.do_schedule('add nightly "0 0 1 1 *" scanner/dns_audit HOST=localhost')
    assert console.schedule_manager.get("nightly") is not None
    console.do_schedule("list")
    console.do_schedule("remove nightly")
    assert console.schedule_manager.get("nightly") is None
    console.do_exit("")
