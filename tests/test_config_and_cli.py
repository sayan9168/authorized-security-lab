import json

from aslab.core.cli import main
from aslab.core.config import LabConfig


def test_config_defaults_without_file(tmp_path):
    cfg = LabConfig.load(tmp_path / "missing.toml")
    assert cfg.listener_port == 8765
    assert cfg.default_workers == 32


def test_config_loads_toml(tmp_path):
    path = tmp_path / "aslab.toml"
    path.write_text(
        '[listener]\nhost = "127.0.0.1"\nport = 9999\n\n[scan]\nworkers = 8\ntimeout = 1.5\n',
        encoding="utf-8",
    )
    cfg = LabConfig.load(path)
    assert cfg.listener_port == 9999
    assert cfg.default_workers == 8
    assert cfg.default_timeout == 1.5


def test_config_save_roundtrip(tmp_path):
    path = tmp_path / "aslab.toml"
    LabConfig(listener_port=1234).save(path)
    assert LabConfig.load(path).listener_port == 1234


def test_cli_modules_json(capsys):
    assert main(["modules", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    names = {row["name"] for row in payload["modules"]}
    assert "scanner/port_scan" in names
    assert "scanner/tls_audit" in names
    assert "scanner/http_audit" in names
    assert "scanner/dns_audit" in names


def test_cli_doctor_json(capsys):
    assert main(["doctor", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert {c["check"] for c in payload["checks"]} >= {"python_version", "modules_discovered"}


def test_cli_config_show(capsys):
    assert main(["config", "show", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "listener_port" in payload


def test_cli_scan_closed_local_port(capsys):
    # 127.0.0.1:1 is closed/refused locally; audit itself must succeed offline.
    assert main(["scan", "127.0.0.1", "--ports", "1", "--timeout", "0.2", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["data"]["checked"] == 1
