from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from aslab.core.models import Option, Result
from aslab.modules.base import Module

# Ports where an exposed service deserves a louder finding than "info".
RISKY_PORTS = {
    21: ("low", "FTP may transmit credentials in clear text", "Disable FTP or force SFTP/FTPS with strong auth."),
    23: ("medium", "Telnet sends credentials in clear text", "Disable Telnet; use SSH instead."),
    445: ("medium", "SMB exposed to the network increases worm/ransomware blast radius", "Restrict SMB to trusted segments / VPN."),
    6379: ("high", "Redis is often reachable without authentication when exposed", "Bind to loopback/private only and require AUTH + ACLs."),
    27017: ("high", "MongoDB exposed to the network is a frequent breach source", "Bind to loopback/private only and require authentication."),
    3389: ("medium", "RDP exposed to the network is heavily brute-forced", "Put RDP behind VPN/gateway and enforce MFA."),
}

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 993: "imaps",
    995: "pop3s", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}


def service_name(port: int) -> str:
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def sanitize_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    return "".join(ch if ch.isprintable() else " " for ch in text).strip()[:200]


class PortScan(Module):
    name = "scanner/port_scan"
    author = "SAYANOX"
    description = "Bounded TCP connect audit for explicitly authorized assets. IPv4/IPv6, optional banner grab."
    options = {
        "RHOST": Option("RHOST", "IPv4/IPv6 address or hostname to audit", True),
        "PORTS": Option("PORTS", "Comma-separated TCP ports or ranges, e.g. 22,80,443 or 1-1024", False, "22,80,443,8080"),
        "TIMEOUT": Option("TIMEOUT", "Per-connection timeout in seconds", False, "0.75"),
        "WORKERS": Option("WORKERS", "Maximum concurrent connection checks", False, "32"),
        "BANNER": Option("BANNER", "Grab a short banner from open ports (true/false)", False, "false"),
    }

    @staticmethod
    def _ports(raw: str) -> list[int]:
        ports: set[int] = set()
        for token in raw.split(","):
            token = token.strip()
            if not token:
                continue
            if "-" in token:
                left, right = token.split("-", 1)
                start, end = int(left), int(right)
                if start > end:
                    raise ValueError("PORTS range must be ascending")
                if end - start > 1024:
                    raise ValueError("PORTS range is limited to 1025 entries per run")
                ports.update(range(start, end + 1))
            else:
                ports.add(int(token))
        if not ports or any(p < 1 or p > 65535 for p in ports):
            raise ValueError("PORTS must contain values from 1 to 65535")
        if len(ports) > 1024:
            raise ValueError("PORTS is limited to 1024 entries per run")
        return sorted(ports)

    @staticmethod
    def _resolve(host: str) -> tuple[int, str]:
        """Resolve *host* to (family, ip). Supports IPv6 literals + hostnames."""
        try:
            address = ipaddress.ip_address(host)
            if address.is_unspecified or address.is_multicast:
                raise ValueError("RHOST must be a specific unicast address")
            return (socket.AF_INET6 if address.version == 6 else socket.AF_INET), str(address)
        except ValueError as exc:
            if "unicast" in str(exc):
                raise
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if not infos:
            raise ValueError(f"Unable to resolve RHOST: {host}")
        family, _type, _proto, _canon, sockaddr = infos[0]
        return family, str(sockaddr[0])

    def run(self) -> Result:
        values = self.option_values()
        missing = self.validate()
        if missing:
            return Result("error", f"Missing required options: {', '.join(missing)}")

        host = values["RHOST"].strip()
        try:
            family, resolved = self._resolve(host)
        except (ValueError, socket.gaierror, UnicodeError) as exc:
            return Result("error", str(exc))

        try:
            ports = self._ports(values["PORTS"])
            timeout = float(values["TIMEOUT"])
            workers = int(values["WORKERS"])
            if not 0.05 <= timeout <= 10:
                raise ValueError("TIMEOUT must be between 0.05 and 10 seconds")
            if not 1 <= workers <= 128:
                raise ValueError("WORKERS must be between 1 and 128")
            grab_banner = values.get("BANNER", "").strip().lower() in {"1", "true", "yes", "on"}
        except ValueError as exc:
            return Result("error", str(exc))

        started = time.monotonic()

        def check(port: int) -> tuple[int, bool, str]:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            try:
                code = sock.connect_ex((resolved, port))
                is_open = code == 0
                banner = ""
                if is_open and grab_banner:
                    try:
                        sock.settimeout(min(timeout, 2.0))
                        banner = sanitize_banner(sock.recv(1024))
                    except OSError:
                        banner = ""
                return port, is_open, banner
            except OSError:
                return port, False, ""
            finally:
                sock.close()

        results: list[tuple[int, bool, str]] = []
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="audit") as pool:
            futures = [pool.submit(check, port) for port in ports]
            for future in as_completed(futures):
                results.append(future.result())

        results.sort()
        open_ports = [port for port, is_open, _ in results if is_open]
        banners = {str(port): banner for port, is_open, banner in results if is_open and banner}
        services = {str(port): service_name(port) for port in open_ports}
        duration_ms = round((time.monotonic() - started) * 1000, 1)

        findings: list[dict] = []
        if open_ports:
            findings.append(
                {
                    "title": "Open TCP ports discovered",
                    "severity": "info",
                    "asset": resolved,
                    "description": f"{len(open_ports)} open TCP port(s): {', '.join(map(str, open_ports))}",
                    "evidence": {"host": host, "open_ports": open_ports, "services": services},
                    "remediation": "Confirm every exposed service is intended; close unused ports.",
                }
            )
            for port in open_ports:
                if port in RISKY_PORTS:
                    severity, desc, fix = RISKY_PORTS[port]
                    findings.append(
                        {
                            "title": f"Risky service exposed: {services[str(port)]} ({port})",
                            "severity": severity,
                            "asset": resolved,
                            "description": desc,
                            "evidence": {"port": port, "service": services[str(port)]},
                            "remediation": fix,
                        }
                    )

        data: dict = {
            "host": host,
            "resolved_ip": resolved,
            "address_family": "IPv6" if family == socket.AF_INET6 else "IPv4",
            "open_ports": open_ports,
            "services": services,
            "checked": len(results),
            "closed": len(results) - len(open_ports),
            "duration_ms": duration_ms,
            "findings": findings,
        }
        if grab_banner:
            data["banners"] = banners
        return Result(
            "ok",
            f"Audit complete: {len(open_ports)} open TCP port(s) found on {resolved} ({duration_ms} ms).",
            data,
        )
