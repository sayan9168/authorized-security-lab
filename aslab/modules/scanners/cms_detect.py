from __future__ import annotations

import http.client
import re
import ssl
from urllib.parse import urlparse

from aslab.core.models import Option, Result
from aslab.modules.base import Module

_MAX_BODY = 131072

_GENERATOR_RES = (
    re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']+)", re.IGNORECASE),
    re.compile(r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]*name=[\"']generator[\"']", re.IGNORECASE),
)
_WP_VERSION_RES = (
    re.compile(r"wordpress\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE),
    re.compile(r"wp-includes/[^\"'\s]*\?ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
)


def _generator_meta(html: str) -> str:
    for pattern in _GENERATOR_RES:
        match = pattern.search(html)
        if match:
            return match.group(1).strip()
    return ""


def _first_version(patterns, text: str) -> str | None:
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            return match.group(1)
    return None


def detect_cms(html: str, headers: dict[str, str] | None = None) -> list[dict]:
    """Pure fingerprinter: page HTML + response headers -> detected CMS list."""
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    lower = html.lower()
    generator = _generator_meta(html)
    gen_low = generator.lower()
    detected: list[dict] = []

    wp_markers: list[str] = []
    if "wp-content/" in lower:
        wp_markers.append("wp-content asset path")
    if "wp-includes/" in lower:
        wp_markers.append("wp-includes asset path")
    if "wordpress" in gen_low:
        wp_markers.append(f"generator meta: {generator}")
    if wp_markers:
        detected.append(
            {"name": "WordPress", "version": _first_version(_WP_VERSION_RES, generator or html), "evidence": wp_markers[:3]}
        )

    joomla_markers: list[str] = []
    if "joomla" in gen_low:
        joomla_markers.append(f"generator meta: {generator}")
    if "/media/jui/" in lower:
        joomla_markers.append("/media/jui/ asset path")
    if joomla_markers:
        version = None
        match = re.search(r"joomla!?\s*-?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", generator, re.IGNORECASE)
        if match:
            version = match.group(1)
        detected.append({"name": "Joomla", "version": version, "evidence": joomla_markers[:3]})

    drupal_markers: list[str] = []
    if "drupal" in hdrs.get("x-generator", "").lower():
        drupal_markers.append(f"X-Generator: {hdrs['x-generator']}")
    if "drupal" in gen_low:
        drupal_markers.append(f"generator meta: {generator}")
    if "/core/misc/drupal.js" in lower or "data-drupal" in lower:
        drupal_markers.append("Drupal asset/markup attribute")
    if drupal_markers:
        match = re.search(r"drupal\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", generator, re.IGNORECASE)
        detected.append({"name": "Drupal", "version": match.group(1) if match else None, "evidence": drupal_markers[:3]})

    ghost_markers: list[str] = []
    if "ghost" in gen_low:
        ghost_markers.append(f"generator meta: {generator}")
    if "cdn.ghost.io" in lower or "/ghost/" in lower:
        ghost_markers.append("Ghost asset path")
    if ghost_markers:
        match = re.search(r"ghost\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", generator, re.IGNORECASE)
        detected.append({"name": "Ghost", "version": match.group(1) if match else None, "evidence": ghost_markers[:3]})

    shopify_markers: list[str] = []
    if "cdn.shopify.com" in lower:
        shopify_markers.append("cdn.shopify.com asset")
    if "x-shopid" in hdrs:
        shopify_markers.append("X-ShopId header")
    if shopify_markers:
        detected.append({"name": "Shopify", "version": None, "evidence": shopify_markers[:3]})

    wix_markers: list[str] = []
    if "wixstatic.com" in lower:
        wix_markers.append("wixstatic.com asset")
    if any(key.startswith("x-wix") for key in hdrs):
        wix_markers.append("X-Wix header")
    if wix_markers:
        detected.append({"name": "Wix", "version": None, "evidence": wix_markers[:3]})

    return detected


def _fetch(scheme: str, host: str, port: int, path: str, timeout: float) -> tuple[int, dict[str, str], bytes]:
    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "User-Agent": "AuthorizedSecurityLab/0.3",
                "Accept": "*/*",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = conn.getresponse()
        headers = {k: v for k, v in response.getheaders()}
        body = response.read(_MAX_BODY)
        return response.status, headers, body
    finally:
        conn.close()


class CmsDetect(Module):
    name = "scanner/cms_detect"
    author = "SAYANOX"
    description = "Safely fingerprint the CMS of an authorized web service (WordPress/Joomla/Drupal/Ghost/Shopify/Wix) and check for exposed .git/.env files."
    options = {
        "TARGET": Option("TARGET", "Hostname, host:port, or http(s):// URL to audit", True),
        "TIMEOUT": Option("TIMEOUT", "Timeout in seconds", False, "5"),
    }

    @staticmethod
    def _parse_target(raw: str) -> tuple[str, str, int, str]:
        text = raw.strip()
        if "://" not in text:
            text = "https://" + text
        parsed = urlparse(text)
        scheme = parsed.scheme.lower() if parsed.scheme in {"http", "https"} else "https"
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        return scheme, host, port, path

    def run(self) -> Result:
        missing = self.validate()
        if missing:
            return Result("error", f"Missing required options: {', '.join(missing)}")
        raw_target = self.get_option("TARGET").strip()
        try:
            timeout = self.float_option("TIMEOUT", minimum=0.1, maximum=30)
        except ValueError as exc:
            return Result("error", str(exc))
        scheme, host, port, path = self._parse_target(raw_target)
        if not host:
            return Result("error", f"Could not parse TARGET: {raw_target}")

        final_url = f"{scheme}://{host}:{port}{path}"
        status = 0
        headers: dict[str, str] = {}
        body = b""
        try:
            for _hop in range(4):
                status, headers, body = _fetch(scheme, host, port, path, timeout)
                location = next((v for k, v in headers.items() if k.lower() == "location"), "")
                if status in {301, 302, 303, 307, 308} and location:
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
            return Result("error", f"CMS audit failed for {raw_target}: {exc}", {"host": host, "port": port})

        html = body.decode("utf-8", errors="replace")
        detected = detect_cms(html, headers)
        findings: list[dict] = []
        exposure_checks: list[dict] = []

        for entry in detected:
            version_text = f" {entry['version']}" if entry.get("version") else ""
            findings.append(
                {
                    "title": f"CMS detected: {entry['name']}{version_text}",
                    "severity": "info",
                    "asset": host,
                    "description": f"{final_url} fingerprints as {entry['name']}{version_text}.",
                    "evidence": {"url": final_url, "status": status, "markers": entry["evidence"]},
                    "remediation": "Keep the CMS core, themes and plugins updated; remove unused components.",
                }
            )
        if not detected:
            findings.append(
                {
                    "title": "No known CMS fingerprint matched",
                    "severity": "info",
                    "asset": host,
                    "description": f"No supported CMS markers found at {final_url} (HTTP {status}).",
                    "evidence": {"url": final_url, "status": status},
                    "remediation": "Confirm the target is in scope; fingerprinting is heuristic.",
                }
            )

        # Bounded exposure checks: status/shape only, file contents are never recorded.
        try:
            git_status, _git_headers, git_body = _fetch(scheme, host, port, "/.git/HEAD", timeout)
            exposure_checks.append({"path": "/.git/HEAD", "status": git_status})
            if git_status == 200 and (git_body.startswith(b"ref:") or re.match(rb"[0-9a-f]{40}", git_body)):
                findings.append(
                    {
                        "title": "Git repository metadata exposed",
                        "severity": "high",
                        "asset": host,
                        "description": f"{host}:{port}/.git/HEAD is web-accessible; source history may be downloadable.",
                        "evidence": {"path": "/.git/HEAD", "status": git_status},
                        "remediation": "Block /.git at the web server/reverse proxy and purge it from the web root.",
                    }
                )
        except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError):
            exposure_checks.append({"path": "/.git/HEAD", "status": 0})

        try:
            env_status, _env_headers, env_body = _fetch(scheme, host, port, "/.env", timeout)
            exposure_checks.append({"path": "/.env", "status": env_status})
            if env_status == 200 and env_body and b"=" in env_body[:4096]:
                findings.append(
                    {
                        "title": "Environment file exposed",
                        "severity": "high",
                        "asset": host,
                        "description": f"{host}:{port}/.env is web-accessible ({len(env_body)} bytes); secrets may leak.",
                        "evidence": {"path": "/.env", "status": env_status, "bytes": len(env_body)},
                        "remediation": "Remove .env from the web root, block it in the server config, and rotate any exposed secrets.",
                    }
                )
        except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError):
            exposure_checks.append({"path": "/.env", "status": 0})

        if any(entry["name"] == "WordPress" for entry in detected):
            try:
                wp_status, _wp_headers, _wp_body = _fetch(scheme, host, port, "/wp-json/", timeout)
                exposure_checks.append({"path": "/wp-json/", "status": wp_status})
                if wp_status == 200:
                    findings.append(
                        {
                            "title": "WordPress REST API reachable",
                            "severity": "info",
                            "asset": host,
                            "description": "/wp-json/ responds publicly; ensure only intended routes are exposed.",
                            "evidence": {"path": "/wp-json/", "status": wp_status},
                            "remediation": "Review REST routes/permissions; disable unused endpoints or require auth.",
                        }
                    )
            except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError):
                exposure_checks.append({"path": "/wp-json/", "status": 0})

        interesting = {
            k: v
            for k, v in headers.items()
            if k.lower() in {"server", "x-powered-by", "x-generator"}
        }
        data = {
            "url": final_url,
            "host": host,
            "port": port,
            "scheme": scheme,
            "status": status,
            "detected_cms": detected,
            "headers_of_interest": interesting,
            "exposure_checks": exposure_checks,
            "findings": findings,
        }
        names = ", ".join(entry["name"] for entry in detected) or "no known CMS"
        return Result("ok", f"CMS audit complete: {final_url} -> {status}, detected {names}.", data)
