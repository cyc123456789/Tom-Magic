"""SQLite store for MITRE ATT&CK techniques and CAR analytics.

Separate database file (data/mitre.db) populated from upstream MITRE sources
by scripts/update_mitre.py (cron) or the /api/mitre/update endpoint (manual).
"""
import sqlite3
import json
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path("data/mitre.db")

TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]

TACTIC_LABELS: dict[str, str] = {
    "reconnaissance":           "Reconnaissance",
    "resource-development":     "Resource Development",
    "initial-access":           "Initial Access",
    "execution":                "Execution",
    "persistence":              "Persistence",
    "privilege-escalation":     "Privilege Escalation",
    "defense-evasion":          "Defense Evasion",
    "credential-access":        "Credential Access",
    "discovery":                "Discovery",
    "lateral-movement":         "Lateral Movement",
    "collection":               "Collection",
    "command-and-control":      "Command & Control",
    "exfiltration":             "Exfiltration",
    "impact":                   "Impact",
    "impair-process-control":   "Impair Process Control",
    "inhibit-response-function":"Inhibit Response Function",
    "defense-impairment":       "Defense Impairment",
    "stealth":                  "Stealth",
}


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
            deprecated      INTEGER DEFAULT 0,
            mitigations      TEXT DEFAULT '[]',
            procedures       TEXT DEFAULT '[]',
            detection_refs   TEXT DEFAULT '[]'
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
        # Migrate existing DBs that predate the mitigations/procedures columns
        for col_def in (
            "mitigations    TEXT DEFAULT '[]'",
            "procedures     TEXT DEFAULT '[]'",
            "detection_refs TEXT DEFAULT '[]'",
        ):
            try:
                conn.execute(f"ALTER TABLE attack_techniques ADD COLUMN {col_def}")
            except Exception:  # noqa: BLE001
                pass  # column already exists


# ── Writers (used by the updater) ──────────────────────────────────────────
def replace_techniques(rows: list[dict]) -> int:
    with _conn() as conn:
        conn.execute("DELETE FROM attack_techniques")
        conn.executemany(
            """INSERT OR REPLACE INTO attack_techniques
               (mitre_id, stix_id, name, description, tactics, platforms,
                data_sources, detection, domain, is_subtechnique, parent_id,
                url, version, deprecated, mitigations, procedures, detection_refs)
               VALUES (:mitre_id, :stix_id, :name, :description, :tactics,
                       :platforms, :data_sources, :detection, :domain,
                       :is_subtechnique, :parent_id, :url, :version, :deprecated,
                       :mitigations, :procedures, :detection_refs)""",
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
    for k in ("tactics", "platforms", "data_sources", "mitigations", "procedures", "detection_refs"):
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
    like = f"%{q}%" if q else None
    if q:
        clauses.append("(name LIKE ? OR mitre_id LIKE ? OR description LIKE ?)")
        params += [like, like, like]
    if tactic:
        clauses.append("tactics LIKE ?")
        params.append(f"%{tactic}%")
    # Prioritise: exact mitre_id match → name match → description match
    order = (
        "CASE WHEN mitre_id LIKE ? THEN 0 WHEN name LIKE ? THEN 1 ELSE 2 END, mitre_id"
        if q else "mitre_id"
    )
    if q:
        params += [like, like]
    sql = (
        "SELECT * FROM attack_techniques WHERE "
        + " AND ".join(clauses)
        + f" ORDER BY {order} LIMIT ?"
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


def get_matrix() -> dict:
    """Return all techniques grouped by tactic for the Navigator matrix view.
    Returns compact per-cell data (counts, not full text) for fast load."""
    with _conn() as conn:
        rows = conn.execute(
            "SELECT mitre_id, name, tactics, platforms, is_subtechnique, parent_id, "
            "url, procedures, mitigations "
            "FROM attack_techniques WHERE deprecated = 0 ORDER BY mitre_id"
        ).fetchall()

    by_tactic: dict[str, list] = {}
    parent_cells: dict[str, dict] = {}
    sub_cells: dict[str, list] = {}

    for r in rows:
        d = dict(r)
        tactics = json.loads(d.get("tactics") or "[]")
        procs   = len(json.loads(d.get("procedures") or "[]"))
        mits    = len(json.loads(d.get("mitigations") or "[]"))
        plats   = json.loads(d.get("platforms") or "[]")
        is_sub  = bool(d.get("is_subtechnique"))

        cell: dict = {
            "id":    d["mitre_id"],
            "name":  d["name"],
            "t":     tactics,
            "p":     plats,
            "sub":   is_sub,
            "pid":   d.get("parent_id", ""),
            "url":   d.get("url", ""),
            "procs": procs,
            "mits":  mits,
            "subs":  [],
        }

        if is_sub:
            sub_cells.setdefault(d.get("parent_id", ""), []).append(cell)
        else:
            parent_cells[d["mitre_id"]] = cell
            for tac in tactics:
                by_tactic.setdefault(tac, [])
                if not any(x["id"] == d["mitre_id"] for x in by_tactic[tac]):
                    by_tactic[tac].append(cell)

    # Attach sorted sub-techniques to their parent cells
    for pid, slist in sub_cells.items():
        if pid in parent_cells:
            parent_cells[pid]["subs"] = sorted(slist, key=lambda x: x["id"])
            # Also propagate into the tactic column copies
            for tac_cells in by_tactic.values():
                for pc in tac_cells:
                    if pc["id"] == pid:
                        pc["subs"] = parent_cells[pid]["subs"]
                        break

    # Build ordered tactics list (canonical enterprise order first, extras appended)
    seen: set[str] = set()
    ordered_tactics: list[dict] = []
    for t in TACTIC_ORDER:
        if t in by_tactic:
            ordered_tactics.append({"id": t, "name": TACTIC_LABELS.get(t, t.replace("-", " ").title())})
            seen.add(t)
    for t in sorted(by_tactic.keys()):
        if t not in seen:
            ordered_tactics.append({"id": t, "name": TACTIC_LABELS.get(t, t.replace("-", " ").title())})

    return {
        "tactics":    ordered_tactics,
        "techniques": {t: sorted(cells, key=lambda x: x["id"]) for t, cells in by_tactic.items()},
    }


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
