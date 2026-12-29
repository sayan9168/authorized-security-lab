from __future__ import annotations

import http.client
import ssl
from urllib.parse import urlparse

from aslab.core.models import Option, Result
from aslab.modules.base import Module

_TRACKED = (
    ("strict-transport-security", "Strict-Transport-Security (HSTS)", "high"),
    ("content-security-policy", "Content-Security-Policy", "medium"),
    ("x-content-type-options", "X-Content-Type-Options", "low"),
    ("referrer-policy", "Referrer-Policy", "low"),
    ("permissions-policy", "Permissions-Policy", "low"),
)


def evaluate_headers(headers: dict[str, str]) -> list[dict]:
    """Pure checker: header dict (any case) -> list of check results."""
    lowered = {k.lower(): v for k, v in headers.items()}
    checks: list[dict] = []
    for header, label, severity_if_missing in _TRACKED:
        present = header in lowered
        checks.append(
            {
                "check": label,
                "header": header,
                "status": "present" if present else "missing",
                "severity": "info" if present else severity_if_missing,
                "value": lowered.get(header, ""),
            }
        )
    has_xfo = "x-frame-options" in lowered
    csp = lowered.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp
    checks.append(
        {
            "check": "Clickjacking protection (X-Frame-Options / frame-ancestors)",
            "header": "x-frame-options",
            "status": "present" if (has_xfo or has_frame_ancestors) else "missing",
            "severity": "info" if (has_xfo or has_frame_ancestors) else "medium",
            "value": lowered.get("x-frame-options", ""),
        }
    )
    for disclosing in ("server", "x-powered-by"):
        if disclosing in lowered:
            checks.append(
                {
                    "check": f"Version disclosure header: {disclosing}",
                    "header": disclosing,
                    "status": "present",
                    "severity": "info",
                    "value": lowered[disclosing],
                }
            )
    cookie = lowered.get("set-cookie", "")
    if cookie:
        low = cookie.lower()
        checks.append(
            {
                "check": "Cookie flags (HttpOnly/Secure/SameSite)",
                "header": "set-cookie",
                "status": "present" if ("httponly" in low and "samesite" in low) else "weak",
                "severity": "info" if ("httponly" in low and "samesite" in low) else "low",
                "value": cookie[:200],
                "httponly": "httponly" in low,
                "secure": "secure" in low,
                "samesite": "samesite=" in low,
            }
        )
    return checks


class HttpAudit(Module):
    name = "scanner/http_audit"
    author = "SAYANOX"
    description = "Bounded GET audit of HTTP security headers for an authorized web service."
    options = {
        "HOST": Option("HOST", "Hostname, host:port, or http(s):// URL to audit", True),
        "PATH": Option("PATH", "Path to request", False, "/"),
        "TIMEOUT": Option("TIMEOUT", "Timeout in seconds", False, "5"),
        "FOLLOW": Option("FOLLOW", "Follow redirects up to 3 hops (true/false)", False, "true"),
    }

    @staticmethod
    def _parse_target(raw: str, path_option: str) -> tuple[str, str, int, str]:
        text = raw.strip()
        if "://" not in text:
            text = "https://" + text
        parsed = urlparse(text)
        scheme = parsed.scheme.lower() if parsed.scheme in {"http", "https"} else "https"
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or path_option or "/"
        if parsed.query:
            path += "?" + parsed.query
        return scheme, host, port, path

    def run(self) -> Result:
        missing = self.validate()
        if missing:
            return Result("error", f"Missing required options: {', '.join(missing)}")
        raw_host = self.get_option("HOST").strip()
        try:
            timeout = self.float_option("TIMEOUT", minimum=0.1, maximum=30)
        except ValueError as exc:
            return Result("error", str(exc))
        scheme, host, port, path = self._parse_target(raw_host, self.get_option("PATH"))
        if not host:
            return Result("error", f"Could not parse HOST: {raw_host}")
        follow = self.bool_option("FOLLOW")

        final_url = f"{scheme}://{host}:{port}{path}"
        redirects: list[str] = []
        headers: dict[str, str] = {}
        status = 0
        try:
            for _hop in range(4 if follow else 1):
                if scheme == "https":
                    conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                        host, port, timeout=timeout, context=ssl.create_default_context()
                    )
                else:
                    conn = http.client.HTTPConnection(host, port, timeout=timeout)
                try:
                    conn.request(
                        "GET",
                        path,
                        headers={
                            "User-Agent": "AuthorizedSecurityLab/0.2",
                            "Accept": "*/*",
                            "Accept-Encoding": "identity",
                            "Connection": "close",
                        },
                    )
                    response = conn.getresponse()
                    status = response.status
                    headers = {k: v for k, v in response.getheaders()}
                    response.read(8192)  # bounded read; body is not needed
                finally:
                    conn.close()
                location = next((v for k, v in headers.items() if k.lower() == "location"), "")
                if follow and status in {301, 302, 303, 307, 308} and location:
                    redirects.append(location)
                    nxt = urlparse(location)
                    if nxt.hostname:
                        scheme = nxt.scheme or scheme
                        host = nxt.hostname
                        port = nxt.port or (443 if scheme == "https" else 80)
                    path = nxt.path or "/"
                    if nxt.query:
                        path += "?" + nxt.query
                    final_url = f"{scheme}://{host}:{port}{path}"
                    continue
                break
        except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError, ValueError) as exc:
            return Result("error", f"HTTP audit failed for {raw_host}: {exc}", {"host": host, "port": port})

        checks = evaluate_headers(headers)
        missing_checks = [c for c in checks if c["status"] == "missing"]
        data = {
            "url": final_url,
            "host": host,
            "port": port,
            "scheme": scheme,
            "status": status,
            "headers": headers,
            "redirects": redirects,
            "checks": checks,
            "missing_headers": [c["header"] for c in missing_checks],
        }
        findings: list[dict] = []
        for check in checks:
            if check["status"] == "missing":
                findings.append(
                    {
                        "title": f"Missing security header: {check['header']}",
                        "severity": check["severity"],
                        "asset": host,
                        "description": f"{check['check']} is not present on {final_url} (HTTP {status}).",
                        "evidence": {"url": final_url, "status": status, "header": check["header"]},
                        "remediation": f"Add the {check['check']} header.",
                    }
                )
            elif check["status"] == "weak":
                findings.append(
                    {
                        "title": "Weak cookie flags",
                        "severity": "low",
                        "asset": host,
                        "description": "Set-Cookie is missing HttpOnly and/or SameSite.",
                        "evidence": {"url": final_url, "set_cookie": check["value"]},
                        "remediation": "Set HttpOnly, Secure (on HTTPS) and SameSite on session cookies.",
                    }
                )
        data["findings"] = findings
        return Result(
            "ok",
            f"HTTP audit complete: {final_url} -> {status}, {len(missing_checks)} missing security header(s).",
            data,
        )
