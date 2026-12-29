from __future__ import annotations

import socket

from aslab.core.models import Option, Result
from aslab.modules.base import Module


class DnsAudit(Module):
    name = "scanner/dns_audit"
    author = "SAYANOX"
    description = "Resolve a hostname (A/AAAA), aliases and reverse DNS for an authorized asset."
    options = {
        "HOST": Option("HOST", "Hostname or address to resolve", True),
    }

    @staticmethod
    def _resolve(host: str) -> dict:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses: list[dict] = []
        seen: set[str] = set()
        for family, _type, _proto, _canon, sockaddr in infos:
            ip = str(sockaddr[0])
            if ip in seen:
                continue
            seen.add(ip)
            addresses.append(
                {
                    "ip": ip,
                    "family": "IPv6" if family == socket.AF_INET6 else "IPv4",
                }
            )
        canonical = ""
        aliases: list[str] = []
        reverse: list[str] = []
        try:
            canonical, aliases, ips = socket.gethostbyname_ex(host)
        except (socket.gaierror, UnicodeError):
            ips = []
        for entry in addresses:
            try:
                name, _aliases, _ips = socket.gethostbyname_ex(entry["ip"])
                if name and name not in reverse:
                    reverse.append(name)
            except (socket.gaierror, UnicodeError, OSError):
                continue
        return {
            "host": host,
            "canonical": canonical,
            "aliases": aliases,
            "addresses": addresses,
            "resolved_ips": [a["ip"] for a in addresses] or list(ips),
            "reverse_hostnames": reverse,
        }

    def run(self) -> Result:
        missing = self.validate()
        if missing:
            return Result("error", f"Missing required options: {', '.join(missing)}")
        host = self.get_option("HOST").strip()
        try:
            data = self._resolve(host)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            return Result("error", f"Unable to resolve {host}: {exc}")
        if not data["resolved_ips"]:
            return Result("error", f"No addresses found for {host}")
        findings = [
            {
                "title": "Hostname resolves to address(es)",
                "severity": "info",
                "asset": host,
                "description": f"{host} -> {', '.join(data['resolved_ips'])}",
                "evidence": data,
                "remediation": "Confirm these addresses belong to the authorized scope.",
            }
        ]
        data["findings"] = findings
        return Result("ok", f"{host} resolves to {', '.join(data['resolved_ips'])}.", data)
