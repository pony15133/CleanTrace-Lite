from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


VALID_TERM_TYPES = {"name", "email", "phone", "username"}


class Database:
    """Small sqlite3 wrapper for CleanTrace Lite persistence."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS watch_terms (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    term_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    value_norm TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    CHECK (term_type IN ('name', 'email', 'phone', 'username')),
                    UNIQUE (term_type, value_norm)
                );

                CREATE TABLE IF NOT EXISTS whitelisted_domains (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS url_scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    monitor_only INTEGER NOT NULL DEFAULT 0,
                    risk_score INTEGER NOT NULL DEFAULT 1,
                    http_status INTEGER,
                    content_length INTEGER NOT NULL DEFAULT 0,
                    matches_json TEXT NOT NULL DEFAULT '[]',
                    takedown_draft TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    fetched_at TEXT
                );
                """
            )

    def add_watch_term(self, term_type: str, value: str) -> None:
        term_type = term_type.strip().lower()
        value = value.strip()
        if term_type not in VALID_TERM_TYPES:
            raise ValueError(f"Unsupported watch term type: {term_type}")
        if not value:
            raise ValueError("Watch term value cannot be empty")

        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO watch_terms (term_type, value, value_norm)
                VALUES (?, ?, ?)
                """,
                (term_type, value, value.lower()),
            )

    def list_watch_terms(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, term_type, value, created_at
                FROM watch_terms
                ORDER BY term_type, value_norm
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def add_whitelisted_domain(self, domain: str) -> None:
        normalized = normalize_domain(domain)
        if not normalized:
            raise ValueError("Domain cannot be empty")

        with self.connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO whitelisted_domains (domain) VALUES (?)",
                (normalized,),
            )

    def list_whitelisted_domains(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, domain, created_at
                FROM whitelisted_domains
                ORDER BY domain
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def create_scan(self, url: str, domain: str, monitor_only: bool) -> int:
        with self.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO url_scans (url, domain, monitor_only)
                VALUES (?, ?, ?)
                """,
                (url, domain, int(monitor_only)),
            )
            return int(cursor.lastrowid)

    def update_scan(
        self,
        scan_id: int,
        *,
        status: str,
        monitor_only: bool,
        risk_score: int,
        http_status: int | None,
        content_length: int,
        matches: list[dict[str, str]],
        takedown_draft: str,
        error: str = "",
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE url_scans
                SET status = ?,
                    monitor_only = ?,
                    risk_score = ?,
                    http_status = ?,
                    content_length = ?,
                    matches_json = ?,
                    takedown_draft = ?,
                    error = ?,
                    fetched_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    status,
                    int(monitor_only),
                    risk_score,
                    http_status,
                    content_length,
                    json.dumps(matches),
                    takedown_draft,
                    error,
                    scan_id,
                ),
            )

    def list_scans(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, url, domain, status, monitor_only, risk_score,
                       http_status, content_length, matches_json, takedown_draft,
                       error, created_at, fetched_at
                FROM url_scans
                ORDER BY id DESC
                """
            ).fetchall()

        scans: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["monitor_only"] = bool(item["monitor_only"])
            item["matches"] = json.loads(item.pop("matches_json"))
            scans.append(item)
        return scans


def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    if "://" in value:
        from urllib.parse import urlparse

        value = urlparse(value).netloc
    value = value.split("@")[-1].split(":")[0].strip(".")
    if value.startswith("www."):
        value = value[4:]
    return value
