from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _asset_of(finding: dict[str, Any]) -> str:
    return str(finding.get("asset") or finding.get("target") or "n/a")


def severity_summary(findings: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for finding in findings:
        counts[str(finding.get("severity", "info")).lower()] += 1
    return dict(counts)


def _atomic_write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp") if path.suffix else path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)
    return path


class ReportGenerator:
    @staticmethod
    def json_report(title: str, findings: list[dict[str, Any]], destination: str | Path) -> Path:
        output = {
            "title": title,
            "generated_at": _now(),
            "finding_count": len(findings),
            "severity_summary": severity_summary(findings),
            "findings": findings,
        }
        return _atomic_write(Path(destination), json.dumps(output, indent=2, sort_keys=True))

    @staticmethod
    def markdown_report(title: str, findings: list[dict[str, Any]], destination: str | Path) -> Path:
        summary = severity_summary(findings)
        lines = [
            f"# {html.escape(title, quote=True)}",
            "",
            f"Generated: {_now()}",
            "",
            f"Findings: {len(findings)}",
            "",
            "## Severity summary",
            "",
            "| Severity | Count |",
            "| --- | --- |",
        ]
        for severity in ("critical", "high", "medium", "low", "info"):
            lines.append(f"| {severity} | {summary.get(severity, 0)} |")
        lines.append("")
        for index, finding in enumerate(findings, 1):
            evidence = finding.get("evidence", {})
            evidence_text = json.dumps(evidence, sort_keys=True) if isinstance(evidence, dict) else str(evidence)
            lines.extend(
                [
                    f"## Finding {index}: {finding.get('title', 'Untitled')}",
                    "",
                    f"- Severity: {finding.get('severity', 'info')}",
                    f"- Asset: {_asset_of(finding)}",
                    f"- Description: {finding.get('description', '')}",
                    f"- Evidence: `{evidence_text}`",
                    f"- Remediation: {finding.get('remediation', 'n/a')}",
                    "",
                ]
            )
        return _atomic_write(Path(destination), "\n".join(lines))

    @staticmethod
    def html_report(title: str, findings: list[dict[str, Any]], destination: str | Path) -> Path:
        summary = severity_summary(findings)
        rows = []
        for index, finding in enumerate(findings, 1):
            evidence = finding.get("evidence", {})
            evidence_text = json.dumps(evidence, sort_keys=True) if isinstance(evidence, dict) else str(evidence)
            rows.append(
                "<tr>"
                f"<td>{index}</td>"
                f"<td>{html.escape(str(finding.get('severity', 'info')))}</td>"
                f"<td>{html.escape(str(finding.get('title', 'Untitled')))}</td>"
                f"<td>{html.escape(_asset_of(finding))}</td>"
                f"<td>{html.escape(str(finding.get('description', '')))}</td>"
                f"<td><code>{html.escape(evidence_text)}</code></td>"
                f"<td>{html.escape(str(finding.get('remediation', '')))}</td>"
                "</tr>"
            )
        summary_text = ", ".join(f"{k}: {v}" for k, v in sorted(summary.items())) or "none"
        document = (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<title>{html.escape(title)}</title>"
            "<style>body{font-family:system-ui,sans-serif;margin:2rem}table{border-collapse:collapse;width:100%}"
            "th,td{border:1px solid #ccc;padding:.5rem;text-align:left;vertical-align:top}</style></head><body>"
            f"<h1>{html.escape(title)}</h1><p>Generated: {html.escape(_now())}</p>"
            f"<p>Findings: {len(findings)} ({html.escape(summary_text)})</p>"
            "<table><thead><tr><th>#</th><th>Severity</th><th>Title</th><th>Asset</th>"
            "<th>Description</th><th>Evidence</th><th>Remediation</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></body></html>"
        )
        return _atomic_write(Path(destination), document)

    @staticmethod
    def sarif_report(findings: list[dict[str, Any]], destination: str | Path, tool_name: str = "Authorized Security Lab") -> Path:
        from aslab.core.findings import Finding
        from aslab.core.sarif import to_sarif

        objects = [Finding.from_dict(f) for f in findings]
        return _atomic_write(Path(destination), to_sarif(objects, tool_name=tool_name))
