"""SQLite storage for session predictions, alerts and processed pcap files."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY,
  client_ip TEXT, window_start REAL, window_end REAL,
  decision TEXT, top_label TEXT, probabilities TEXT, prediction_set TEXT,
  outlier_score REAL, model_version TEXT, pcap_file TEXT, created_at REAL
);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at REAL, session_id TEXT UNIQUE, client_ip TEXT,
  window_start REAL, window_end REAL, decision TEXT, severity TEXT,
  reason TEXT, model_version TEXT
);
CREATE TABLE IF NOT EXISTS processed_files (
  path TEXT PRIMARY KEY, processed_at REAL, sessions INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY, os TEXT NOT NULL, ip TEXT NOT NULL,
  last_seen REAL NOT NULL, clock_offset REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS device_connections (
  device_id TEXT NOT NULL, ts REAL NOT NULL, pid INTEGER NOT NULL, process_name TEXT NOT NULL,
  laddr TEXT NOT NULL, lport INTEGER NOT NULL, raddr TEXT NOT NULL, rport INTEGER NOT NULL,
  seen_until REAL,
  observer TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_connection_lookup ON device_connections(laddr,lport,rport,ts);
CREATE INDEX IF NOT EXISTS idx_device_connection_ts ON device_connections(ts);
CREATE TABLE IF NOT EXISTS device_runs (
  device_id TEXT NOT NULL, run_id TEXT NOT NULL, pid INTEGER NOT NULL,
  role TEXT NOT NULL, start REAL NOT NULL, end REAL NOT NULL,
  PRIMARY KEY (device_id, run_id)
);
"""


def _open_replay(path: Path) -> sqlite3.Connection:
    """Open a stopped recording without creating or updating its sidecars."""
    uri = path.as_uri() + '?mode=ro'
    wal = Path(f'{path}-wal')
    try:
        pending = wal.stat().st_size > 0
    except FileNotFoundError:
        pending = False
    if not pending:
        return sqlite3.connect(uri + '&immutable=1', uri=True, check_same_thread=False)

    # Immutable SQLite ignores the WAL. Even mode=ro alone can rewrite -shm.
    # For a static snapshot, use a private WAL index in memory. The no-lock
    # VFS lets SQLite enter exclusive mode with a read-only file handle.
    vfs = 'win32-none' if os.name == 'nt' else 'unix-none'
    conn = None
    try:
        conn = sqlite3.connect(uri + '&vfs=' + vfs, uri=True, check_same_thread=False)
        if conn.execute('PRAGMA locking_mode=EXCLUSIVE').fetchone() != ('exclusive',):
            raise sqlite3.OperationalError('private WAL index unavailable')
        if conn.execute('PRAGMA journal_mode').fetchone() != ('wal',):
            raise sqlite3.OperationalError('database is not in WAL mode')
        conn.execute('SELECT count(*) FROM sqlite_schema').fetchone()
        return conn
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        missing = f'Missing {path}-shm. ' if not Path(f'{path}-shm').exists() else ''
        raise sqlite3.OperationalError(
            f'{missing}Cannot replay {wal} read-only ({exc}). Keep the .sqlite, -wal and -shm '
            'files together and run demo-stop.ps1 on the original gateway before copying.'
        ) from exc


class Store:
    def __init__(self, path: str | Path, readonly: bool = False, *, wal: bool = False):
        if not readonly:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_counts: dict | None = None
        self.conn = (_open_replay(Path(path).resolve()) if readonly else
                     sqlite3.connect(str(path), check_same_thread=False))
        self.conn.row_factory = sqlite3.Row
        if readonly:
            self.conn.execute('PRAGMA query_only=ON')
            return
        if wal:
            self.conn.execute('PRAGMA journal_mode=WAL')
        self.conn.executescript(SCHEMA)
        for table, column, kind in [('sessions', 'process_name', 'TEXT'), ('sessions', 'pid', 'INTEGER'), ('sessions', 'device_id', 'TEXT'), ('sessions', 'provider', 'TEXT'), ('sessions', 'packet_timeline', 'TEXT'), ('sessions', 'explanation', 'TEXT'), ('sessions', 'iforest_threshold', 'REAL'), ('processed_files', 'duration_s', 'REAL'), ('device_connections', 'seen_until', 'REAL'), ('device_connections', 'observer', 'TEXT')]:
            existing = {r[1] for r in self.conn.execute(f'PRAGMA table_info({table})')}
            if column not in existing:
                self.conn.execute(f'ALTER TABLE {table} ADD COLUMN {column} {kind}')
        self.conn.commit()

    # --- writes -------------------------------------------------------------
    def upsert_session(self, rec: dict) -> None:
        with self._lock, self.conn:
            self._upsert_session(rec)

    def _upsert_session(self, rec: dict) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO sessions (session_id,client_ip,window_start,window_end,decision,top_label,probabilities,prediction_set,outlier_score,model_version,pcap_file,created_at,process_name,pid,device_id,provider,packet_timeline,explanation,iforest_threshold) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                rec["session_id"], rec["client_ip"], rec["window_start"], rec["window_end"],
                rec["decision"], rec["top_label"], json.dumps(rec["probabilities"]),
                json.dumps(rec["prediction_set"]), rec["outlier_score"], rec["model_version"],
                rec.get("pcap_file", ""), time.time(), rec.get("process_name", ""), rec.get("pid", 0), rec.get("device_id", ""),
                rec.get('provider','Unknown'), json.dumps(rec.get('packet_timeline',[])), json.dumps(rec.get('explanation',[])), rec.get('iforest_threshold'),
            ),
        )

    def add_alert(self, rec: dict, severity: str, reason: str) -> None:
        with self._lock, self.conn:
            self._add_alert(rec, severity, reason)

    def _add_alert(self, rec: dict, severity: str, reason: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO alerts (created_at, session_id, client_ip, window_start, window_end, "
            "decision, severity, reason, model_version) VALUES (?,?,?,?,?,?,?,?,?)",
            (time.time(), rec["session_id"], rec["client_ip"], rec["window_start"], rec["window_end"],
             rec["decision"], severity, reason, rec["model_version"]),
        )

    def save_predictions(
        self,
        records: list[dict],
        alerts: list[tuple[dict, str, str]],
        covered: set[tuple[str, float, float, str]] | None = None,
    ) -> None:
        """Save predictions atomically, with optional full-rebuild packet coverage."""
        with self._lock, self.conn:
            if covered:
                self._remove_stale_unknowns({rec["session_id"] for rec in records}, covered)
            for rec in records:
                self._upsert_session(rec)
            for rec, severity, reason in alerts:
                self._add_alert(rec, severity, reason)

    def _remove_stale_unknowns(
        self, rebuilt: set[str], covered: set[tuple[str, float, float, str]],
    ) -> None:
        candidates = self.conn.execute(
            "SELECT session_id, device_id, client_ip, window_start, window_end "
            "FROM sessions WHERE process_name = 'unknown'"
        )
        stale = []
        for session_id, device_id, ip, start, end in candidates:
            identity = session_id.rsplit("@", 1)[0]
            if device_id:
                identity = identity.removeprefix(f"{device_id}:")
            endpoint = identity.removeprefix("unknown:")
            if session_id not in rebuilt and (ip, start, end, endpoint) in covered:
                stale.append((session_id,))
        self.conn.executemany("DELETE FROM alerts WHERE session_id = ?", stale)
        self.conn.executemany("DELETE FROM sessions WHERE session_id = ?", stale)

    def mark_processed(self, path: str, sessions: int, duration_s: float = 0) -> None:
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO processed_files (path,processed_at,sessions,duration_s) VALUES (?,?,?,?)", (path, time.time(), sessions, duration_s))
            self.conn.commit()

    def add_device_batch(self, device_id: str, batch) -> None:
        now = time.time()
        with self._lock:
            self.conn.execute('INSERT OR REPLACE INTO devices VALUES (?,?,?,?,?)',
                              (device_id, batch.os, batch.device_ip, now, batch.clock_offset))
            self.conn.executemany("""
                INSERT INTO device_connections (device_id,ts,pid,process_name,laddr,lport,raddr,rport,seen_until,observer)
                SELECT :device_id,:ts,:pid,:process_name,:laddr,:lport,:raddr,:rport,:seen_until,:observer
                WHERE NOT EXISTS (
                    SELECT 1 FROM device_connections WHERE laddr=:laddr AND lport=:lport AND rport=:rport
                      AND ts=:ts AND device_id=:device_id AND pid=:pid AND raddr=:raddr
                      AND process_name=:process_name AND seen_until IS :seen_until AND observer IS :observer
                )""", [
                dict(r.model_dump(), device_id=device_id, ts=r.ts + batch.clock_offset,
                     seen_until=None if r.seen_until is None else r.seen_until + batch.clock_offset)
                for r in batch.records
            ])
            self.conn.executemany('INSERT OR REPLACE INTO device_runs VALUES (?,?,?,?,?,?)',
                [(device_id, r.run_id, r.pid, r.role, r.start + batch.clock_offset, r.end + batch.clock_offset) for r in batch.runs])
            self.conn.commit()

    # Serialize cursor creation AND consumption with the writer. Do expensive
    # decoding and API response formatting after releasing the connection.
    def devices(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute('SELECT * FROM devices ORDER BY device_id')]

    def device_records(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute('SELECT * FROM device_connections ORDER BY ts')]

    def device_runs(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute('SELECT * FROM device_runs')]

    def latest_gateway_ip(self) -> str:
        with self._lock:
            row = self.conn.execute('SELECT raddr FROM device_connections ORDER BY ts DESC LIMIT 1').fetchone()
            return row[0] if row else '127.0.0.1'

    def is_processed(self, path: str) -> bool:
        with self._lock:
            return self.conn.execute("SELECT 1 FROM processed_files WHERE path=?", (path,)).fetchone() is not None

    def alerts(self, since: float | None = None, decision: str | None = None, limit: int = 100) -> list[dict]:
        q, args = "SELECT alerts.*, sessions.device_id AS device_id, sessions.pid AS pid FROM alerts LEFT JOIN sessions ON alerts.session_id=sessions.session_id WHERE 1=1", []
        if since is not None:
            q += " AND alerts.created_at >= ?"
            args.append(since)
        if decision:
            q += " AND alerts.decision = ?"
            args.append(decision)
        q += " ORDER BY alerts.id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self.conn.execute(q, args).fetchall()
        return [dict(r) for r in rows]

    def alert(self, alert_id: int) -> dict | None:
        with self._lock:
            r = self.conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return dict(r) if r else None

    def sessions(self, client_ip: str | None = None, limit: int = 100) -> list[dict]:
        q, args = "SELECT * FROM sessions", []
        if client_ip:
            q += " WHERE client_ip = ?"
            args.append(client_ip)
        q += " ORDER BY window_start DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            records = self.conn.execute(q, args).fetchall()
        rows = []
        for r in records:
            d = dict(r)
            d["probabilities"] = json.loads(d["probabilities"])
            d["prediction_set"] = json.loads(d["prediction_set"])
            d["process_name"] = d.get("process_name") or ""
            d["pid"] = d.get("pid") or 0
            d["device_id"] = d.get("device_id") or ""
            d['provider'] = d.get('provider') or 'Unknown'
            d['packet_timeline'] = json.loads(d.get('packet_timeline') or '[]')
            d['explanation'] = json.loads(d.get('explanation') or '[]')
            d.pop("created_at", None)
            rows.append(d)
        return rows

    def processing_metrics(self) -> tuple[dict, float, list[dict]]:
        with self._lock:
            counts = dict(self.conn.execute("SELECT decision, COUNT(*) FROM sessions GROUP BY decision"))
            elapsed = self.conn.execute("SELECT AVG(duration_s) FROM processed_files").fetchone()[0]
            rows = self.conn.execute(
                "SELECT path, duration_s FROM processed_files ORDER BY processed_at DESC LIMIT 1000"
            ).fetchall()
        return counts, elapsed or 0, [dict(path=r[0], duration_s=r[1] or 0) for r in rows]

    def counts(self) -> dict | None:
        with self._lock:
            try:
                row = self.conn.execute("""
                    SELECT COUNT(*) AS pcaps_processed, MAX(processed_at) AS last_processed_at,
                           (SELECT COUNT(*) FROM sessions) AS sessions_total,
                           (SELECT COUNT(*) FROM alerts) AS alerts_total
                    FROM processed_files
                """).fetchone()
                if row is None or any(row[k] is None for k in ('pcaps_processed', 'sessions_total', 'alerts_total')):
                    raise sqlite3.DatabaseError("missing count result")
                self._last_counts = dict(row)
            except sqlite3.Error as exc:
                fallback = 'using previous counts' if self._last_counts else 'no counts available'
                print(f"[store] counts failed: {exc}; {fallback}", flush=True)
            return self._last_counts.copy() if self._last_counts else None
