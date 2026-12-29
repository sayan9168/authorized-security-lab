from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class SQLiteStore:
    def __init__(self, path: str | Path = "aslab.db") -> None:
        self.path = str(path)
        self._initialize()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self.connection() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','operator','auditor','viewer')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                result_json TEXT,
                error TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                outcome TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                asset TEXT NOT NULL,
                description TEXT,
                evidence_json TEXT,
                remediation TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_log(created_at);
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            """)

    def audit(self, actor: str, action: str, outcome: str, target: str = "", details: str = "") -> None:
        with self.connection() as db:
            db.execute(
                "INSERT INTO audit_log(actor,action,target,outcome,details) VALUES(?,?,?,?,?)",
                (actor, action, target, outcome, details),
            )

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),)
            ).fetchall()
        return [dict(row) for row in rows]

    def save_job(self, job_id: str, name: str, status: str, result: Any = None, error: str = "") -> None:
        with self.connection() as db:
            db.execute(
                "INSERT INTO jobs(id,name,status,result_json,error) VALUES(?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, result_json=excluded.result_json, error=excluded.error",
                (job_id, name, status, json.dumps(result, default=str) if result is not None else None, error),
            )

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (max(1, min(limit, 1000)),)
            ).fetchall()
        return [dict(row) for row in rows]

    def save_finding(self, finding: dict[str, Any]) -> None:
        finding_id = str(finding.get("finding_id") or finding.get("id") or "")
        if not finding_id:
            return
        with self.connection() as db:
            db.execute(
                "INSERT OR IGNORE INTO findings(id,title,severity,asset,description,evidence_json,remediation) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    finding_id,
                    str(finding.get("title", "Untitled")),
                    str(finding.get("severity", "info")),
                    str(finding.get("asset", finding.get("target", "unknown"))),
                    str(finding.get("description", "")),
                    json.dumps(finding.get("evidence", {}), default=str),
                    str(finding.get("remediation", "")),
                ),
            )

    def list_findings(self, limit: int = 200) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM findings ORDER BY created_at DESC LIMIT ?", (max(1, min(limit, 1000)),)
            ).fetchall()
        return [dict(row) for row in rows]
