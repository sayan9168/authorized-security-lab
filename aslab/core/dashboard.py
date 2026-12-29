from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from aslab import __version__
from aslab.core.findings import FindingStore
from aslab.core.inventory import AssetInventory
from aslab.core.loader import ModuleLoader

_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorized Security Lab — Dashboard</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #0b1220; color: #e2e8f0; }
  header { padding: 1.5rem 2rem 0.5rem; }
  h1 { margin: 0; font-size: 1.6rem; }
  .sub { color: #94a3b8; margin-top: 0.25rem; }
  main { padding: 1rem 2rem 2rem; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 0.9rem; padding: 1rem 1.25rem; }
  .card .value { font-size: 2rem; font-weight: 700; }
  .card .label { color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; }
  section { margin-bottom: 2rem; }
  h2 { font-size: 1.15rem; margin: 0 0 0.75rem; }
  table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 0.9rem; overflow: hidden; }
  th, td { padding: 0.6rem 0.9rem; text-align: left; border-bottom: 1px solid #334155; vertical-align: top; }
  th { background: #0f172a; color: #94a3b8; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }
  tr:last-child td { border-bottom: none; }
  .badge { display: inline-block; padding: 0.1rem 0.55rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }
  .sev-critical { background: #7f1d1d; color: #fecaca; }
  .sev-high { background: #9a3412; color: #ffedd5; }
  .sev-medium { background: #854d0e; color: #fef9c3; }
  .sev-low { background: #155e75; color: #cffafe; }
  .sev-info { background: #334155; color: #e2e8f0; }
  .empty { color: #94a3b8; font-style: italic; }
  footer { color: #64748b; font-size: 0.85rem; padding: 0 2rem 1.5rem; }
  code { background: #0f172a; padding: 0.1rem 0.35rem; border-radius: 0.35rem; }
</style>
</head>
<body>
<header>
  <h1>Authorized Security Lab</h1>
  <p class="sub">Read-only assessment dashboard · v<span id="version">…</span> · <span id="generated"></span></p>
</header>
<main>
  <div class="cards">
    <div class="card"><div class="value" id="stat-modules">–</div><div class="label">Modules</div></div>
    <div class="card"><div class="value" id="stat-findings">–</div><div class="label">Findings</div></div>
    <div class="card"><div class="value" id="stat-high">–</div><div class="label">Critical + High</div></div>
    <div class="card"><div class="value" id="stat-assets">–</div><div class="label">Assets</div></div>
  </div>

  <section>
    <h2>Findings</h2>
    <p class="sub" id="severity-summary"></p>
    <table><thead><tr><th>Severity</th><th>Title</th><th>Asset</th><th>Description</th></tr></thead>
    <tbody id="findings-body"></tbody></table>
  </section>

  <section>
    <h2>Modules</h2>
    <table><thead><tr><th>Name</th><th>Description</th><th>Author</th></tr></thead>
    <tbody id="modules-body"></tbody></table>
  </section>

  <section>
    <h2>Asset inventory</h2>
    <table><thead><tr><th>ID</th><th>Address</th><th>Hostname</th><th>Tags</th></tr></thead>
    <tbody id="inventory-body"></tbody></table>
  </section>
</main>
<footer>Data comes from this lab's local state (<code>.aslab/state.json</code>). This dashboard is read-only — bind it to loopback or a trusted lab network. Only assess assets you own or have explicit permission to test.</footer>
<script>
function cell(text) { const td = document.createElement("td"); td.textContent = text == null || text === "" ? "—" : String(text); return td; }
function emptyRow(tbody, cols, message) {
  const tr = document.createElement("tr"); const td = document.createElement("td");
  td.colSpan = cols; td.className = "empty"; td.textContent = message; tr.appendChild(td); tbody.appendChild(tr);
}
async function loadJson(path) { const r = await fetch(path); if (!r.ok) throw new Error(path + " -> " + r.status); return r.json(); }
async function render() {
  const status = await loadJson("/api/status");
  document.getElementById("version").textContent = status.version;
  document.getElementById("generated").textContent = "generated " + status.generated_at;
  document.getElementById("stat-modules").textContent = status.modules;
  document.getElementById("stat-findings").textContent = status.findings;
  const summary = status.severity_summary || {};
  document.getElementById("stat-high").textContent = (summary.critical || 0) + (summary.high || 0);
  document.getElementById("stat-assets").textContent = status.assets;
  document.getElementById("severity-summary").textContent =
    Object.entries(summary).map(([k, v]) => k + ": " + v).join(" · ") || "No findings recorded yet.";

  const findingsBody = document.getElementById("findings-body");
  const findings = (await loadJson("/api/findings")).findings || [];
  if (!findings.length) emptyRow(findingsBody, 4, "No findings yet — run a module in the console or CLI.");
  for (const f of findings) {
    const tr = document.createElement("tr");
    const sevTd = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "badge sev-" + (f.severity || "info");
    badge.textContent = f.severity || "info";
    sevTd.appendChild(badge); tr.appendChild(sevTd);
    tr.appendChild(cell(f.title)); tr.appendChild(cell(f.asset)); tr.appendChild(cell(f.description));
    findingsBody.appendChild(tr);
  }

  const modulesBody = document.getElementById("modules-body");
  const modules = (await loadJson("/api/modules")).modules || [];
  if (!modules.length) emptyRow(modulesBody, 3, "No modules discovered.");
  for (const m of modules) {
    const tr = document.createElement("tr");
    tr.appendChild(cell(m.name)); tr.appendChild(cell(m.description)); tr.appendChild(cell(m.author));
    modulesBody.appendChild(tr);
  }

  const inventoryBody = document.getElementById("inventory-body");
  const inventory = (await loadJson("/api/inventory")).inventory || [];
  if (!inventory.length) emptyRow(inventoryBody, 4, "Inventory is empty — assets appear here after a scan.");
  for (const a of inventory) {
    const tr = document.createElement("tr");
    tr.appendChild(cell(a.asset_id)); tr.appendChild(cell(a.address)); tr.appendChild(cell(a.hostname));
    tr.appendChild(cell((a.tags || []).join(", ")));
    inventoryBody.appendChild(tr);
  }
}
render().catch((err) => {
  document.getElementById("severity-summary").textContent = "Failed to load dashboard data: " + err.message;
});
</script>
</body>
</html>
"""


class _Handler(BaseHTTPRequestHandler):
    def __init__(self, *args, provider: "DashboardServer | None" = None, **kwargs):
        self.provider = provider
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: object) -> None:  # keep console output clean
        return

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, payload: dict) -> None:
        self._send(code, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        provider = self.provider
        if provider is None:
            self._json(500, {"error": "dashboard provider unavailable"})
            return
        path = urlparse(self.path).path
        if path == "/":
            self._send(200, _PAGE.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/healthz":
            self._json(200, {"ok": True})
        elif path == "/api/status":
            self._json(200, provider.status())
        elif path == "/api/modules":
            self._json(200, {"modules": provider.loader.describe_all()})
        elif path == "/api/findings":
            self._json(200, {"findings": provider.findings.to_list(), "summary": provider.findings.summary()})
        elif path == "/api/inventory":
            self._json(200, {"inventory": provider.inventory.to_list()})
        else:
            self._json(404, {"error": "not found", "path": path})


class DashboardServer:
    """Read-only HTTP dashboard over the lab's findings / inventory / modules.

    Standard-library only. There is no authentication: bind to loopback
    (the default) or a trusted lab network.
    """

    def __init__(
        self,
        findings: FindingStore,
        inventory: AssetInventory,
        loader: ModuleLoader,
        host: str = "127.0.0.1",
        port: int = 8088,
    ) -> None:
        self.findings = findings
        self.inventory = inventory
        self.loader = loader
        self.host = host
        self._server = ThreadingHTTPServer((host, port), partial(_Handler, provider=self))
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def status(self) -> dict:
        return {
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "modules": len(self.loader.names()),
            "findings": len(self.findings),
            "severity_summary": self.findings.summary(),
            "assets": len(self.inventory),
        }

    def start(self) -> str:
        if self._thread is not None and self._thread.is_alive():
            return self.url
        self._thread = threading.Thread(target=self._server.serve_forever, name="aslab-dashboard", daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            self._server.shutdown()
            self._thread.join(timeout=5)
            self._thread = None
        self._server.server_close()

    def __enter__(self) -> DashboardServer:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
