from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from aslab.core.models import Option, Result
from aslab.modules.base import Module


def parse_cert_time(value: str) -> datetime | None:
    """Parse an OpenSSL ``notAfter`` string like 'Jun  1 12:00:00 2027 GMT'."""
    text = " ".join(value.split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def summarize_cert(cert: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    not_after_raw = str(cert.get("notAfter", ""))
    not_after = parse_cert_time(not_after_raw) if not_after_raw else None
    days_left = int((not_after - now).total_seconds() // 86400) if not_after else None
    subject = {k: v for rdn in cert.get("subject", ()) for k, v in rdn} if isinstance(cert.get("subject"), (list, tuple)) else {}
    issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn} if isinstance(cert.get("issuer"), (list, tuple)) else {}
    sans = [value for kind, value in cert.get("subjectAltName", ()) if kind.lower() == "dns"]
    return {
        "subject": subject,
        "issuer": issuer,
        "not_before": cert.get("notBefore", ""),
        "not_after": not_after_raw,
        "days_until_expiry": days_left,
        "expired": bool(days_left is not None and days_left < 0),
        "expires_soon": bool(days_left is not None and 0 <= days_left < 30),
        "sans": sans,
    }


class TlsAudit(Module):
    name = "scanner/tls_audit"
    author = "SAYANOX"
    description = "Inspect the TLS certificate of an authorized HTTPS service (expiry, issuer, SANs, protocol)."
    options = {
        "HOST": Option("HOST", "Hostname or address of the TLS service", True),
        "PORT": Option("PORT", "TCP port", False, "443"),
        "TIMEOUT": Option("TIMEOUT", "Connection timeout in seconds", False, "5"),
        "VERIFY": Option("VERIFY", "Verify the certificate chain (true/false)", False, "true"),
    }

    def run(self) -> Result:
        missing = self.validate()
        if missing:
            return Result("error", f"Missing required options: {', '.join(missing)}")
        host = self.get_option("HOST").strip()
        try:
            port = self.int_option("PORT", minimum=1, maximum=65535)
            timeout = self.float_option("TIMEOUT", minimum=0.1, maximum=30)
            verify = self.bool_option("VERIFY")
        except ValueError as exc:
            return Result("error", str(exc))

        context = ssl.create_default_context() if verify else ssl._create_unverified_context()  # noqa: S323 - explicit lab option
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert() or {}
                    summary = summarize_cert(cert)
                    data: dict = {
                        "host": host,
                        "port": port,
                        "verified": verify,
                        "tls_version": tls_sock.version(),
                        "cipher": tls_sock.cipher()[0] if tls_sock.cipher() else None,
                        "certificate": summary,
                    }
        except ssl.SSLCertVerificationError as exc:
            return Result(
                "error",
                f"TLS certificate verification failed for {host}:{port}: {exc}",
                {"host": host, "port": port, "verified": verify, "error": str(exc)},
            )
        except (ssl.SSLError, socket.gaierror, TimeoutError, OSError, ConnectionError) as exc:
            return Result("error", f"TLS audit failed for {host}:{port}: {exc}", {"host": host, "port": port})

        findings: list[dict] = []
        if summary["expired"]:
            findings.append(
                {
                    "title": "TLS certificate expired",
                    "severity": "high",
                    "asset": host,
                    "description": f"Certificate expired on {summary['not_after']}.",
                    "evidence": {"host": host, "port": port, "not_after": summary["not_after"]},
                    "remediation": "Renew the certificate and automate renewal (e.g. ACME).",
                }
            )
        elif summary["expires_soon"]:
            findings.append(
                {
                    "title": "TLS certificate expires soon",
                    "severity": "medium",
                    "asset": host,
                    "description": f"Certificate expires in {summary['days_until_expiry']} day(s) ({summary['not_after']}).",
                    "evidence": {"host": host, "port": port, "days_until_expiry": summary["days_until_expiry"]},
                    "remediation": "Renew the certificate before it expires.",
                }
            )
        if not verify:
            findings.append(
                {
                    "title": "TLS audit ran without certificate verification",
                    "severity": "low",
                    "asset": host,
                    "description": "VERIFY=false was used, so the chain was not validated.",
                    "evidence": {"host": host, "port": port},
                    "remediation": "Re-run with VERIFY=true once a trusted chain is installed.",
                }
            )
        findings.append(
            {
                "title": "TLS service reachable",
                "severity": "info",
                "asset": host,
                "description": f"{host}:{port} negotiates {data['tls_version']} / {data['cipher']}.",
                "evidence": {"host": host, "port": port, "tls_version": data["tls_version"]},
                "remediation": "Prefer TLS 1.2+ with strong ciphers and disable old protocols.",
            }
        )
        data["findings"] = findings
        days = summary["days_until_expiry"]
        days_text = f", expires in {days} day(s)" if days is not None else ""
        return Result("ok", f"TLS audit complete for {host}:{port} ({data['tls_version']}{days_text}).", data)
