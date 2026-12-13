"""SQLite scan history."""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    TEXT    NOT NULL,
    kind          TEXT    NOT NULL CHECK (kind IN ('file', 'url')),
    target        TEXT    NOT NULL,
    sha256        TEXT,
    md5           TEXT,
    detected_type TEXT,
    risk_score    INTEGER NOT NULL,
    verdict       TEXT    NOT NULL,
    reasons_json  TEXT    NOT NULL,
    findings_json TEXT    NOT NULL,
    details_json  TEXT    NOT NULL,
    duration_ms   REAL
);
CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_sha256  ON scans(sha256);
"""


class ScanStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def save(self, result: dict) -> int:
        d = result["details"]
        hashes = d.get("hashes", {})
        with self._conn() as c:
            cur = c.execute(
                """INSERT INTO scans (created_at, kind, target, sha256, md5, detected_type, risk_score,
                   verdict, reasons_json, findings_json, details_json, duration_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (datetime.now(timezone.utc).isoformat(timespec="seconds"), result["kind"], result["target"],
                 hashes.get("sha256"), hashes.get("md5"), d.get("file_type", {}).get("id"),
                 result["risk_score"], result["verdict"], json.dumps(result["reasons"]),
                 json.dumps(result["findings"]), json.dumps(d, default=str), result.get("duration_ms")))
            return cur.lastrowid

    def get(self, scan_id: int):
        with self._conn() as c:
            row = c.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return _row(row) if row else None

    def search(self, q: str = "", verdict: str = "", kind: str = "", limit: int = 200):
        sql, args = "SELECT * FROM scans WHERE 1=1", []
        if q:
            like = f"%{q}%"
            sql += " AND (target LIKE ? OR sha256 LIKE ? OR md5 LIKE ? OR detected_type LIKE ? OR reasons_json LIKE ?)"
            args += [like] * 5
        if verdict:
            sql += " AND verdict = ?"
            args.append(verdict)
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._conn() as c:
            return [_row(r) for r in c.execute(sql, args).fetchall()]

    def stats(self) -> dict:
        with self._conn() as c:
            rows = c.execute("SELECT verdict, COUNT(*) n FROM scans GROUP BY verdict").fetchall()
        counts = {r["verdict"]: r["n"] for r in rows}
        counts["Total"] = sum(counts.values())
        return counts


def _row(row) -> dict:
    d = dict(row)
    d["reasons"] = json.loads(d.pop("reasons_json"))
    d["findings"] = json.loads(d.pop("findings_json"))
    d["details"] = json.loads(d.pop("details_json"))
    return d
