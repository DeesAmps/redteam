"""Findings / observations storage (SQLite)."""
import json
import sqlite3
import time
from pathlib import Path

DB_PATH = Path.home() / ".local" / "share" / "redteam" / "findings.db"

SEVERITIES = ["info", "low", "medium", "high", "critical"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target TEXT NOT NULL,
    module TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT DEFAULT '',
    evidence TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target TEXT NOT NULL,
    kind TEXT NOT NULL,          -- 'action' | 'result' | 'ai'
    content TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,          -- 'scan' | 'hunt' | 'manual'
    status TEXT DEFAULT 'active',
    summary TEXT DEFAULT ''
);
"""


class Store:
    def __init__(self, path: str | None = None):
        p = Path(path) if path else DB_PATH
        p.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(p))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(_SCHEMA)
        self.db.commit()

    # -- findings ---------------------------------------------------------
    def add_finding(self, target, module, severity, title, detail="", evidence=""):
        assert severity in SEVERITIES, severity
        dup = self.db.execute(
            "SELECT id FROM findings WHERE target=? AND title=?",
            (target, title)).fetchone()
        if dup:  # dedupe; upgrade severity if the new finding is more severe
            if SEVERITIES.index(severity) > SEVERITIES.index(
                    self.db.execute("SELECT severity FROM findings WHERE id=?",
                                   (dup["id"],)).fetchone()["severity"]):
                self.db.execute("UPDATE findings SET severity=? WHERE id=?",
                                (severity, dup["id"]))
                self.db.commit()
            return dup["id"]
        cur = self.db.execute(
            "INSERT INTO findings (ts,target,module,severity,title,detail,evidence) "
            "VALUES (?,?,?,?,?,?,?)",
            (time.time(), target, module, severity, title, detail, evidence),
        )
        self.db.commit()
        return cur.lastrowid

    def findings(self, target=None, severity=None):
        q = "SELECT * FROM findings"
        w, a = [], []
        if target:
            w.append("target LIKE ?")
            a.append(f"%{target}%")
        if severity:
            w.append("severity = ?")
            a.append(severity)
        if w:
            q += " WHERE " + " AND ".join(w)
        q += " ORDER BY ts"
        return [dict(r) for r in self.db.execute(q, a)]

    # -- observations (AI hunt transcript) ---------------------------------
    def log_obs(self, target, kind, content):
        self.db.execute(
            "INSERT INTO observations (ts,target,kind,content) VALUES (?,?,?,?)",
            (time.time(), target, kind, content),
        )
        self.db.commit()

    def observations(self, target, limit=100):
        rows = self.db.execute(
            "SELECT * FROM observations WHERE target LIKE ? ORDER BY id DESC LIMIT ?",
            (f"%{target}%", limit),
        ).fetchall()
        return [dict(r) for r in reversed(rows)]

    # -- runs ---------------------------------------------------------------
    def start_run(self, target, mode):
        cur = self.db.execute(
            "INSERT INTO runs (ts,target,mode,status) VALUES (?,?,?,'active')",
            (time.time(), target, mode),
        )
        self.db.commit()
        return cur.lastrowid

    def end_run(self, run_id, status, summary=""):
        self.db.execute(
            "UPDATE runs SET status=?, summary=? WHERE id=?", (status, summary, run_id)
        )
        self.db.commit()

    def runs(self, limit=20):
        return [
            dict(r)
            for r in self.db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,))
        ]
