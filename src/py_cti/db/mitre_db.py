"""SQLite store for MITRE ATT&CK techniques and CAR analytics.

Separate database file (data/mitre.db) populated from upstream MITRE sources
by scripts/update_mitre.py (cron) or the /api/mitre/update endpoint (manual).
"""
import sqlite3
import json
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path("data/mitre.db")


@contextmanager
def _conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with _conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS attack_techniques (
            mitre_id        TEXT PRIMARY KEY,
            stix_id         TEXT,
            name            TEXT NOT NULL,
            description     TEXT DEFAULT '',
            tactics         TEXT DEFAULT '[]',
            platforms       TEXT DEFAULT '[]',
            data_sources    TEXT DEFAULT '[]',
            detection       TEXT DEFAULT '',
            domain          TEXT DEFAULT 'enterprise',
            is_subtechnique INTEGER DEFAULT 0,
            parent_id       TEXT DEFAULT '',
            url             TEXT DEFAULT '',
            version         TEXT DEFAULT '',
            deprecated      INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS car_analytics (
            car_id          TEXT PRIMARY KEY,
            title           TEXT NOT NULL,
            description     TEXT DEFAULT '',
            coverage        TEXT DEFAULT '[]',
            implementations TEXT DEFAULT '[]',
            platforms       TEXT DEFAULT '[]',
            submission_date TEXT DEFAULT '',
            url             TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS mitre_meta (
            key   TEXT PRIMARY KEY,
            value TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_attck_name ON attack_techniques(name);
        CREATE INDEX IF NOT EXISTS idx_car_title  ON car_analytics(title);
        """)


# ── Writers (used by the updater) ──────────────────────────────────────────
def replace_techniques(rows: list[dict]) -> int:
    with _conn() as conn:
        conn.execute("DELETE FROM attack_techniques")
        conn.executemany(
            """INSERT OR REPLACE INTO attack_techniques
               (mitre_id, stix_id, name, description, tactics, platforms,
                data_sources, detection, domain, is_subtechnique, parent_id,
                url, version, deprecated)
               VALUES (:mitre_id, :stix_id, :name, :description, :tactics,
                       :platforms, :data_sources, :detection, :domain,
                       :is_subtechnique, :parent_id, :url, :version, :deprecated)""",
            rows,
        )
        return len(rows)


def replace_car(rows: list[dict]) -> int:
    with _conn() as conn:
        conn.execute("DELETE FROM car_analytics")
        conn.executemany(
            """INSERT OR REPLACE INTO car_analytics
               (car_id, title, description, coverage, implementations,
                platforms, submission_date, url)
               VALUES (:car_id, :title, :description, :coverage,
                       :implementations, :platforms, :submission_date, :url)""",
            rows,
        )
        return len(rows)


def set_meta(key: str, value: str) -> None:
    with _conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO mitre_meta (key, value) VALUES (?, ?)",
            (key, value),
        )


# ── Readers (used by the API) ──────────────────────────────────────────────
def _row_to_technique(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("tactics", "platforms", "data_sources"):
        try:
            d[k] = json.loads(d[k] or "[]")
        except (json.JSONDecodeError, TypeError):
            d[k] = []
    d["is_subtechnique"] = bool(d.get("is_subtechnique"))
    d["deprecated"] = bool(d.get("deprecated"))
    return d


def _row_to_car(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in ("coverage", "implementations", "platforms"):
        try:
            d[k] = json.loads(d[k] or "[]")
        except (json.JSONDecodeError, TypeError):
            d[k] = []
    return d


def search_techniques(q: str = "", tactic: str = "", limit: int = 60) -> list[dict]:
    clauses, params = ["deprecated = 0"], []
    if q:
        clauses.append("(name LIKE ? OR mitre_id LIKE ? OR description LIKE ?)")
        like = f"%{q}%"
        params += [like, like, like]
    if tactic:
        clauses.append("tactics LIKE ?")
        params.append(f"%{tactic}%")
    sql = (
        "SELECT * FROM attack_techniques WHERE "
        + " AND ".join(clauses)
        + " ORDER BY mitre_id LIMIT ?"
    )
    params.append(limit)
    with _conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_technique(r) for r in rows]


def get_technique(mitre_id: str) -> dict | None:
    with _conn() as conn:
        r = conn.execute(
            "SELECT * FROM attack_techniques WHERE mitre_id = ?", (mitre_id.upper(),)
        ).fetchone()
        return _row_to_technique(r) if r else None


def search_car(q: str = "", limit: int = 60) -> list[dict]:
    if q:
        like = f"%{q}%"
        sql = ("SELECT * FROM car_analytics WHERE "
               "title LIKE ? OR car_id LIKE ? OR description LIKE ? OR coverage LIKE ? "
               "ORDER BY car_id LIMIT ?")
        params = [like, like, like, like, limit]
    else:
        sql = "SELECT * FROM car_analytics ORDER BY car_id LIMIT ?"
        params = [limit]
    with _conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_car(r) for r in rows]


def get_car(car_id: str) -> dict | None:
    with _conn() as conn:
        r = conn.execute(
            "SELECT * FROM car_analytics WHERE car_id = ?", (car_id,)
        ).fetchone()
        return _row_to_car(r) if r else None


def get_stats() -> dict:
    with _conn() as conn:
        try:
            tech = conn.execute(
                "SELECT COUNT(*) FROM attack_techniques WHERE deprecated = 0"
            ).fetchone()[0]
            car = conn.execute("SELECT COUNT(*) FROM car_analytics").fetchone()[0]
            meta = {
                r["key"]: r["value"]
                for r in conn.execute("SELECT key, value FROM mitre_meta").fetchall()
            }
        except sqlite3.OperationalError:
            return {"techniques": 0, "car": 0, "meta": {}}
    return {"techniques": tech, "car": car, "meta": meta}
