import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aslab.core.loader import ModuleLoader
from aslab.modules.scanners.http_audit import evaluate_headers
from aslab.modules.scanners.port_scan import PortScan, sanitize_banner, service_name
from aslab.modules.scanners.tls_audit import parse_cert_time, summarize_cert


def _module(name):
    return ModuleLoader().create(name)


def test_loader_discovers_all_scanners():
    names = ModuleLoader().discover()
    for expected in ("scanner/port_scan", "scanner/dns_audit", "scanner/http_audit", "scanner/tls_audit"):
        assert expected in names


def test_port_scan_parsing_and_helpers():
    assert PortScan._ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert service_name(443) == "https"
    assert sanitize_banner(b"SSH-2.0\x00 OpenSSH\r\n") == "SSH-2.0  OpenSSH"


def test_port_scan_closed_local_port():
    module = _module("scanner/port_scan")
    module.set_option("RHOST", "127.0.0.1")
    module.set_option("PORTS", "1")
    module.set_option("TIMEOUT", "0.2")
    result = module.run()
    assert result.status == "ok"
    assert result.data["checked"] == 1
    assert result.data["open_ports"] == []


def test_dns_audit_localhost():
    module = _module("scanner/dns_audit")
    module.set_option("HOST", "localhost")
    result = module.run()
    assert result.status == "ok"
    assert result.data["resolved_ips"]


def test_tls_helpers():
    expiry = parse_cert_time("Jun  1 12:00:00 2027 GMT")
    assert expiry is not None and expiry.year == 2027
    cert = {
        "subject": ((("commonName", "example.test"),),),
        "issuer": ((("organizationName", "Lab CA"),),),
        "notAfter": "Jun  1 12:00:00 2027 GMT",
        "subjectAltName": (("DNS", "example.test"),),
    }
    from datetime import datetime, timezone

    summary = summarize_cert(cert, now=datetime(2027, 5, 20, tzinfo=timezone.utc))
    assert summary["days_until_expiry"] == 12
    assert summary["expires_soon"] is True
    assert summary["sans"] == ["example.test"]


def test_tls_audit_connection_refused_is_error_not_crash():
    module = _module("scanner/tls_audit")
    module.set_option("HOST", "127.0.0.1")
    module.set_option("PORT", "1")
    module.set_option("TIMEOUT", "0.5")
    result = module.run()
    assert result.status == "error"


def test_http_header_evaluation():
    checks = evaluate_headers({"Content-Type": "text/html", "Server": "lab/1.0"})
    by_header = {c["header"]: c for c in checks}
    assert by_header["content-security-policy"]["status"] == "missing"
    assert by_header["server"]["value"] == "lab/1.0"
    good = evaluate_headers(
        {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
            "X-Frame-Options": "DENY",
            "Set-Cookie": "sid=1; HttpOnly; Secure; SameSite=Lax",
        }
    )
    assert all(c["status"] == "present" for c in good if c["header"] != "set-cookie")


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib name
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):  # keep test output clean
        pass


def test_http_audit_against_local_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        module = _module("scanner/http_audit")
        module.set_option("HOST", f"http://127.0.0.1:{server.server_port}/")
        module.set_option("TIMEOUT", "2")
        result = module.run()
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == "ok"
    assert result.data["status"] == 200
    assert "content-security-policy" in result.data["missing_headers"]
    assert "x-content-type-options" not in result.data["missing_headers"]
    assert result.data["findings"]
