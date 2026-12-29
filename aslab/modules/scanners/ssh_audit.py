from __future__ import annotations

import re
import secrets
import socket
import struct

from aslab.core.models import Option, Result
from aslab.modules.base import Module

# Modern algorithms we propose in our KEXINIT (the server replies with its own list).
CLIENT_KEX_ALGORITHMS = [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
]
CLIENT_HOST_KEY_ALGORITHMS = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
]
CLIENT_ENCRYPTION_ALGORITHMS = [
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes192-ctr",
    "aes128-ctr",
]
CLIENT_MAC_ALGORITHMS = [
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512",
    "hmac-sha2-256",
]
CLIENT_COMPRESSION_ALGORITHMS = ["none", "zlib@openssh.com"]

_KEX_KEYS = (
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_algorithms_client_to_server",
    "encryption_algorithms_server_to_client",
    "mac_algorithms_client_to_server",
    "mac_algorithms_server_to_client",
    "compression_algorithms_client_to_server",
    "compression_algorithms_server_to_client",
    "languages_client_to_server",
    "languages_server_to_client",
)

_BANNER_RE = re.compile(r"^SSH-(?P<proto>[^-]+)-(?P<software>\S+)(?:[ ](?P<comments>.*))?$")
_OPENSSH_RE = re.compile(r"OpenSSH[_-](\d+)\.(\d+)")


def parse_banner(line: str) -> dict:
    """Parse an SSH version string like ``SSH-2.0-OpenSSH_9.6p1 Ubuntu-3``."""
    text = line.strip()
    match = _BANNER_RE.match(text)
    if not match:
        return {"raw": text, "protocol": "", "software": "", "comments": "", "openssh_version": None}
    version = None
    version_match = _OPENSSH_RE.search(match.group("software"))
    if version_match:
        version = (int(version_match.group(1)), int(version_match.group(2)))
    return {
        "raw": text,
        "protocol": match.group("proto"),
        "software": match.group("software"),
        "comments": match.group("comments") or "",
        "openssh_version": version,
    }


def _name_list(values: list[str]) -> bytes:
    raw = ",".join(values).encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def build_kexinit() -> bytes:
    """Build a well-formed SSH_MSG_KEXINIT packet with modern proposals."""
    payload = b"\x14" + secrets.token_bytes(16)  # message 20 = KEXINIT
    payload += _name_list(CLIENT_KEX_ALGORITHMS)
    payload += _name_list(CLIENT_HOST_KEY_ALGORITHMS)
    payload += _name_list(CLIENT_ENCRYPTION_ALGORITHMS)
    payload += _name_list(CLIENT_ENCRYPTION_ALGORITHMS)
    payload += _name_list(CLIENT_MAC_ALGORITHMS)
    payload += _name_list(CLIENT_MAC_ALGORITHMS)
    payload += _name_list(CLIENT_COMPRESSION_ALGORITHMS)
    payload += _name_list(CLIENT_COMPRESSION_ALGORITHMS)
    payload += _name_list([])
    payload += _name_list([])
    payload += struct.pack(">I", 0)  # first_kex_packet_follows = false
    payload += struct.pack(">I", 0)  # reserved
    blocksize = 8
    padlen = blocksize - ((4 + 1 + len(payload)) % blocksize)
    if padlen < 4:
        padlen += blocksize
    return struct.pack(">I", 1 + len(payload) + padlen) + bytes([padlen]) + payload + b"\x00" * padlen


def parse_kexinit_payload(payload: bytes) -> dict[str, list[str]]:
    """Parse the payload of an SSH_MSG_KEXINIT packet into algorithm lists."""
    if len(payload) < 17 or payload[0] != 20:
        raise ValueError("not an SSH_MSG_KEXINIT payload")
    offset = 17  # message byte + 16-byte cookie
    result: dict[str, list[str]] = {}
    for key in _KEX_KEYS:
        if offset + 4 > len(payload):
            raise ValueError("truncated KEXINIT packet")
        (length,) = struct.unpack(">I", payload[offset : offset + 4])
        offset += 4
        raw = payload[offset : offset + length]
        if len(raw) != length:
            raise ValueError("truncated KEXINIT name-list")
        offset += length
        text = raw.decode("utf-8", errors="replace")
        result[key] = [item for item in text.split(",") if item] if text else []
    return result


def evaluate_algorithms(algorithms: dict[str, list[str]], banner: dict, asset: str) -> list[dict]:
    """Turn parsed SSH algorithm lists into findings (pure function)."""
    findings: list[dict] = []

    def add(title: str, severity: str, description: str, evidence: dict, remediation: str) -> None:
        findings.append(
            {
                "title": title,
                "severity": severity,
                "asset": asset,
                "description": description,
                "evidence": evidence,
                "remediation": remediation,
            }
        )

    kex = algorithms.get("kex_algorithms", [])
    weak_kex = [a for a in kex if a.endswith("-sha1")]
    if weak_kex:
        severity = "high" if "diffie-hellman-group1-sha1" in weak_kex else "medium"
        add(
            "Weak SSH key-exchange algorithms offered",
            severity,
            "Server offers SHA-1 based key exchange: " + ", ".join(weak_kex),
            {"algorithms": weak_kex, "category": "kex_algorithms"},
            "Remove *-sha1 / group1 KEX algorithms; prefer curve25519-sha256 and ecdh-sha2-*.",
        )

    host_keys = algorithms.get("server_host_key_algorithms", [])
    if "ssh-dss" in host_keys:
        add(
            "Deprecated SSH DSS host key offered",
            "high",
            "ssh-dss (DSA, max 1024-bit) is offered as a host-key algorithm.",
            {"algorithms": ["ssh-dss"], "category": "server_host_key_algorithms"},
            "Disable ssh-dss; use ssh-ed25519 or ecdsa host keys.",
        )
    if "ssh-rsa" in host_keys and "ssh-dss" not in host_keys:
        add(
            "Legacy ssh-rsa host-key signature offered",
            "low",
            "ssh-rsa uses SHA-1 signatures; modern clients prefer rsa-sha2-256/512.",
            {"algorithms": ["ssh-rsa"], "category": "server_host_key_algorithms"},
            "Prefer rsa-sha2-256/512 or ssh-ed25519 host keys; drop plain ssh-rsa.",
        )
    modern_host_keys = ("ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512")
    if algorithms and host_keys and not any(a.startswith(modern_host_keys) or a.startswith("ecdsa-") for a in host_keys):
        add(
            "No modern SSH host-key algorithms offered",
            "low",
            "Host-key list has no ed25519 / ecdsa / rsa-sha2 algorithms: " + ", ".join(host_keys),
            {"algorithms": host_keys, "category": "server_host_key_algorithms"},
            "Generate an ed25519 (or ecdsa) host key and offer it first.",
        )

    encryption = algorithms.get("encryption_algorithms_client_to_server", []) + algorithms.get(
        "encryption_algorithms_server_to_client", []
    )
    weak_enc = sorted(
        {a for a in encryption if a.startswith("arcfour") or a in {"3des-cbc", "cast128-cbc", "blowfish-cbc"}}
    )
    if weak_enc:
        add(
            "Weak SSH encryption algorithms offered",
            "medium",
            "Server offers legacy ciphers: " + ", ".join(weak_enc),
            {"algorithms": weak_enc, "category": "encryption"},
            "Disable arcfour/3des/cbc legacy ciphers; prefer chacha20-poly1305@openssh.com or aes-gcm/ctr.",
        )

    macs = algorithms.get("mac_algorithms_client_to_server", []) + algorithms.get(
        "mac_algorithms_server_to_client", []
    )
    weak_mac = sorted({a for a in macs if "md5" in a or a.endswith("sha1-96")})
    if weak_mac:
        add(
            "Weak SSH MAC algorithms offered",
            "medium",
            "Server offers weak MACs: " + ", ".join(weak_mac),
            {"algorithms": weak_mac, "category": "mac"},
            "Remove MD5 / SHA1-96 MACs; prefer hmac-sha2-256-etm@openssh.com or hmac-sha2-512-etm@openssh.com.",
        )
    elif "hmac-sha1" in macs:
        add(
            "Legacy HMAC-SHA1 MAC offered",
            "low",
            "hmac-sha1 is still offered; prefer SHA-2 MACs (encrypt-then-MAC variants).",
            {"algorithms": ["hmac-sha1"], "category": "mac"},
            "Prefer hmac-sha2-*-etm@openssh.com MAC algorithms.",
        )

    compression = algorithms.get("compression_algorithms_client_to_server", []) + algorithms.get(
        "compression_algorithms_server_to_client", []
    )
    if "zlib@openssh.com" in compression:
        add(
            "SSH compression enabled",
            "info",
            "zlib@openssh.com compression is offered (delayed compression is the safer default).",
            {"algorithms": ["zlib@openssh.com"], "category": "compression"},
            "Consider Compression no / delayed unless bandwidth requires it.",
        )

    version = banner.get("openssh_version")
    if version:
        major, minor = version
        if (major, minor) < (7, 0):
            severity, note = "medium", "very old"
        elif (major, minor) < (8, 0):
            severity, note = "low", "old"
        else:
            severity, note = "", ""
        if severity:
            add(
                "Outdated OpenSSH version banner",
                severity,
                f"Banner reports OpenSSH {major}.{minor} ({note}); supported releases receive security fixes.",
                {"software": banner.get("software", ""), "openssh_version": f"{major}.{minor}"},
                "Upgrade OpenSSH to a currently supported release.",
            )
    return findings


class SshAudit(Module):
    name = "scanner/ssh_audit"
    author = "SAYANOX"
    description = "Read an SSH service banner and offered algorithms (KEXINIT) of an authorized asset; flag weak crypto."
    options = {
        "HOST": Option("HOST", "Hostname or address of the SSH service", True),
        "PORT": Option("PORT", "TCP port", False, "22"),
        "TIMEOUT": Option("TIMEOUT", "Connection timeout in seconds", False, "5"),
        "KEXINFO": Option("KEXINFO", "Also negotiate algorithm listing via KEXINIT (true/false)", False, "true"),
    }

    @staticmethod
    def _read_exact(stream, count: int) -> bytes:
        chunks: list[bytes] = []
        remaining = count
        while remaining > 0:
            chunk = stream.read(remaining)
            if not chunk:
                raise ConnectionError("connection closed early")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    @classmethod
    def _read_banner(cls, stream) -> str:
        for _ in range(20):  # servers may send pre-banner lines (RFC 4253)
            raw = stream.readline(512)
            if not raw:
                raise ConnectionError("server closed connection before banner")
            line = raw.decode("ascii", errors="replace").strip()
            if line.startswith("SSH-"):
                return line
        raise ValueError("no SSH banner received")

    @classmethod
    def _read_kexinit(cls, stream) -> dict[str, list[str]]:
        header = cls._read_exact(stream, 4)
        (length,) = struct.unpack(">I", header)
        if length < 12 or length > 35000:
            raise ValueError(f"implausible SSH packet length: {length}")
        packet = cls._read_exact(stream, length)
        padlen = packet[0]
        payload = packet[1 : len(packet) - padlen] if padlen else packet[1:]
        return parse_kexinit_payload(payload)

    def run(self) -> Result:
        missing = self.validate()
        if missing:
            return Result("error", f"Missing required options: {', '.join(missing)}")
        host = self.get_option("HOST").strip()
        try:
            port = self.int_option("PORT", minimum=1, maximum=65535)
            timeout = self.float_option("TIMEOUT", minimum=0.1, maximum=30)
            kexinfo = self.bool_option("KEXINFO")
        except ValueError as exc:
            return Result("error", str(exc))

        banner: dict = {}
        algorithms: dict[str, list[str]] = {}
        kex_error = ""
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                stream = sock.makefile("rb")
                try:
                    banner = parse_banner(self._read_banner(stream))
                    if not banner["software"]:
                        return Result(
                            "error",
                            f"Service on {host}:{port} does not look like SSH.",
                            {"host": host, "port": port, "banner": banner},
                        )
                    if kexinfo:
                        try:
                            sock.sendall(b"SSH-2.0-AuthorizedSecurityLab\r\n" + build_kexinit())
                            algorithms = self._read_kexinit(stream)
                        except (OSError, ConnectionError, ValueError, struct.error) as exc:
                            kex_error = str(exc)
                finally:
                    stream.close()
        except (socket.gaierror, TimeoutError, ConnectionError, OSError) as exc:
            return Result("error", f"SSH audit failed for {host}:{port}: {exc}", {"host": host, "port": port})
        except ValueError as exc:
            return Result("error", str(exc), {"host": host, "port": port, "banner": banner})

        findings: list[dict] = [
            {
                "title": "SSH service banner",
                "severity": "info",
                "asset": host,
                "description": f"{host}:{port} identifies as {banner['software']}.",
                "evidence": {"host": host, "port": port, "banner": banner["raw"]},
                "remediation": "Confirm the SSH version is supported and patched.",
            }
        ]
        if algorithms:
            findings.extend(evaluate_algorithms(algorithms, banner, host))
        elif kexinfo and kex_error:
            findings.append(
                {
                    "title": "SSH algorithm listing unavailable",
                    "severity": "info",
                    "asset": host,
                    "description": f"Server closed before KEXINIT: {kex_error}",
                    "evidence": {"host": host, "port": port, "error": kex_error},
                    "remediation": "Re-run with KEXINFO=true on a reachable SSH service to list algorithms.",
                }
            )

        data: dict = {"host": host, "port": port, "banner": banner, "algorithms": algorithms, "findings": findings}
        if kex_error:
            data["kex_error"] = kex_error
        version_text = f" (OpenSSH {banner['openssh_version'][0]}.{banner['openssh_version'][1]})" if banner.get("openssh_version") else ""
        return Result("ok", f"SSH audit complete for {host}:{port}: {banner['software']}{version_text}.", data)
