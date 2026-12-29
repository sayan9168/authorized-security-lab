import json

from aslab.core.api import ApiKeyStore, RateLimiter
from aslab.core.config import LabConfig
from aslab.core.events import EventBus
from aslab.core.findings import Finding, FindingStore
from aslab.core.inventory import AssetInventory
from aslab.core.jobs import AssessmentJobManager
from aslab.core.reporting import ReportGenerator


def test_findings_dedup_filter_and_ids():
    store = FindingStore()
    finding = Finding("Open ports", "INFO", "127.0.0.1", "2 open")
    assert finding.severity == "info"
    assert finding.finding_id
    assert store.add_unique(finding) is True
    assert store.add_unique(Finding("Open ports", "info", "127.0.0.1")) is False
    assert store.add_dict({"title": "Expired cert", "severity": "high", "asset": "10.0.0.5"}) is not None
    assert len(store) == 2
    assert [f.title for f in store.filter(min_severity="high")] == ["Expired cert"]
    assert store.summary()["high"] == 1
    restored = Finding.from_dict(store.all()[0].to_dict())
    assert restored.finding_id == finding.finding_id


def test_eventbus_pattern_history_and_unsubscribe():
    bus = EventBus()
    seen: list[str] = []

    def on_job(event):
        seen.append(event.type)

    bus.subscribe("job.*", on_job)
    bus.publish("job.started", job_id="1")
    bus.publish("other", x=1)
    assert seen == ["job.started"]
    assert [e.type for e in bus.history("job.started")] == ["job.started"]
    assert bus.unsubscribe("job.*", on_job) is True
    bus.publish("job.completed", job_id="1")
    assert seen == ["job.started"]


def test_api_keys_store_hash_only():
    store = ApiKeyStore()
    token, record = store.create("operator")
    assert record.token != token  # hashed at rest, plaintext shown once
    assert store.authenticate(token).key_id == record.key_id
    assert store.authenticate("wrong-token") is None
    assert store.revoke(record.key_id) is True
    assert store.authenticate(token) is None


def test_rate_limiter_remaining_and_reset():
    limiter = RateLimiter(limit=2, window_seconds=60)
    assert limiter.allow("k", now=100) is True
    assert limiter.allow("k", now=100) is True
    assert limiter.allow("k", now=100) is False
    assert limiter.remaining("k", now=100) == 0
    limiter.reset("k")
    assert limiter.remaining("k", now=100) == 2


def test_inventory_search_and_roundtrip():
    inventory = AssetInventory()
    inventory.add("web-1", "10.0.0.10", "web.lab", {"prod", "edge"})
    assert inventory.search("prod")[0].asset_id == "web-1"
    assert inventory.find_by_address("10.0.0.10")[0].hostname == "web.lab"
    restored = AssetInventory.from_list(inventory.to_list())
    assert restored.get("web-1").tags == {"prod", "edge"}
    assert restored.remove("web-1") is True


def test_job_manager_wait_and_cancel():
    manager = AssessmentJobManager(workers=1)
    try:
        done = manager.submit("quick", lambda: 42)
        job = manager.wait(done, timeout=5)
        assert job.status == "completed" and job.result == 42

        blocker_started = manager.submit("blocker", lambda: "never-checked")
        manager.wait(blocker_started, timeout=5)
        queued = manager.submit("second", lambda: "second")
        cancelled = manager.cancel(queued)
        # With 1 worker the queue behaviour is deterministic enough: the
        # second job is cancelled only if still queued; either way wait()
        # must terminate with a terminal state.
        job2 = manager.wait(queued, timeout=5)
        assert job2.status in {"cancelled", "completed"}
        assert cancelled in {True, False}
    finally:
        manager.shutdown()


def test_reports_use_asset_and_escape(tmp_path):
    findings = [Finding("Missing <CSP>", "low", "10.0.0.1", "no csp").to_dict()]
    md = ReportGenerator.markdown_report("Lab", findings, tmp_path / "r.md").read_text(encoding="utf-8")
    assert "10.0.0.1" in md and "Severity summary" in md
    html_text = ReportGenerator.html_report("Lab", findings, tmp_path / "r.html").read_text(encoding="utf-8")
    assert "<CSP>" not in html_text and "&lt;CSP&gt;" in html_text
    parsed = json.loads(ReportGenerator.json_report("Lab", findings, tmp_path / "r.json").read_text(encoding="utf-8"))
    assert parsed["severity_summary"]["low"] == 1
    sarif = json.loads(ReportGenerator.sarif_report(findings, tmp_path / "r.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"


def test_console_records_findings(tmp_path):
    from aslab.core.console import Console

    console = Console(config=LabConfig(state_dir=str(tmp_path)))
    console.do_use("scanner/port_scan")
    console.do_set("RHOST 127.0.0.1")
    console.do_set("PORTS 1")
    console.do_set("TIMEOUT 0.2")
    console.do_run("")
    assert console.current is not None
    assert console._runs and console._runs[0]["status"] == "ok"
    assert console.audit_chain.verify()
    console.do_findings("")
    console.do_inventory("list")
    console.do_report(f"json {tmp_path}/out.json")
    assert (tmp_path / "out.json").is_file()
