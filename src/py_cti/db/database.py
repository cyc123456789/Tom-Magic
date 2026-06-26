import sqlite3
import json
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path("data/logs.db")


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS ask_logs (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            lang         TEXT    NOT NULL DEFAULT 'en',
            question     TEXT    NOT NULL,
            answer       TEXT    NOT NULL,
            sources      TEXT    NOT NULL DEFAULT '[]',
            source_count INTEGER NOT NULL DEFAULT 0,
            duration_ms  INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS hunt_logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            lang        TEXT    NOT NULL DEFAULT 'en',
            platform    TEXT    NOT NULL,
            iocs        TEXT    NOT NULL DEFAULT '[]',
            ttps        TEXT    NOT NULL DEFAULT '[]',
            context     TEXT    NOT NULL DEFAULT '',
            result      TEXT    NOT NULL,
            duration_ms INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_ask_created  ON ask_logs(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_hunt_created ON hunt_logs(created_at DESC);
        """)


@contextmanager
def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def log_ask(question: str, answer: str, sources: list, lang: str, duration_ms: int) -> int:
    with _conn() as conn:
        cur = conn.execute(
            """INSERT INTO ask_logs (lang, question, answer, sources, source_count, duration_ms)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (lang, question, answer, json.dumps(sources, ensure_ascii=False),
             len(sources), duration_ms),
        )
        return cur.lastrowid


def log_hunt(platform: str, iocs: list, ttps: list, context: str,
             result: str, lang: str, duration_ms: int) -> int:
    with _conn() as conn:
        cur = conn.execute(
            """INSERT INTO hunt_logs (lang, platform, iocs, ttps, context, result, duration_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (lang, platform,
             json.dumps(iocs, ensure_ascii=False),
             json.dumps(ttps, ensure_ascii=False),
             context, result, duration_ms),
        )
        return cur.lastrowid


def get_ask_logs(limit: int = 50, offset: int = 0) -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(
            "SELECT * FROM ask_logs WHERE question NOT LIKE '[MITRE KB]%' ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()
        return [dict(r) for r in rows]


def get_mitre_ask_logs(limit: int = 200, offset: int = 0) -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(
            "SELECT * FROM ask_logs WHERE question LIKE '[MITRE KB]%' ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()
        return [dict(r) for r in rows]


def get_hunt_logs(limit: int = 50, offset: int = 0) -> list[dict]:
    with _conn() as conn:
        rows = conn.execute(
            "SELECT * FROM hunt_logs ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["iocs"] = json.loads(d["iocs"])
            d["ttps"] = json.loads(d["ttps"])
            result.append(d)
        return result


def get_stats() -> dict:
    with _conn() as conn:
        ask_count   = conn.execute("SELECT COUNT(*) FROM ask_logs WHERE question NOT LIKE '[MITRE KB]%'").fetchone()[0]
        mitre_count = conn.execute("SELECT COUNT(*) FROM ask_logs WHERE question LIKE '[MITRE KB]%'").fetchone()[0]
        hunt_count  = conn.execute("SELECT COUNT(*) FROM hunt_logs").fetchone()[0]
        ask_avg     = conn.execute("SELECT AVG(duration_ms) FROM ask_logs WHERE question NOT LIKE '[MITRE KB]%'").fetchone()[0] or 0
        hunt_avg    = conn.execute("SELECT AVG(duration_ms) FROM hunt_logs").fetchone()[0] or 0
        return {
            "ask_count":    ask_count,
            "mitre_count":  mitre_count,
            "hunt_count":   hunt_count,
            "ask_avg_ms":   round(ask_avg),
            "hunt_avg_ms":  round(hunt_avg),
        }
