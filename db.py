"""
Honeypot Database Layer
SQLite-backed storage for all attack events.
"""
import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "db", "honeypot.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT    NOT NULL,
    service     TEXT    NOT NULL,       -- ssh | ftp | http
    src_ip      TEXT    NOT NULL,
    src_port    INTEGER,
    username    TEXT,
    password    TEXT,
    payload     TEXT,                  -- raw bytes / request line
    extra       TEXT,                  -- JSON blob for service-specific fields
    success     INTEGER DEFAULT 0,     -- 1 = attacker got "in" (never really)
    country     TEXT,
    asn         TEXT
);

CREATE INDEX IF NOT EXISTS idx_ts      ON events(ts);
CREATE INDEX IF NOT EXISTS idx_service ON events(service);
CREATE INDEX IF NOT EXISTS idx_src_ip  ON events(src_ip);

CREATE TABLE IF NOT EXISTS blocked_ips (
    ip          TEXT PRIMARY KEY,
    blocked_at  TEXT NOT NULL,
    reason      TEXT
);
"""

def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_conn()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()

def log_event(service: str, src_ip: str, src_port: int = None,
              username: str = None, password: str = None,
              payload: str = None, extra: dict = None,
              success: bool = False, country: str = None, asn: str = None):
    conn = get_conn()
    conn.execute("""
        INSERT INTO events
            (ts, service, src_ip, src_port, username, password, payload, extra, success, country, asn)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)
    """, (
        datetime.utcnow().isoformat(),
        service, src_ip, src_port,
        username, password, payload,
        json.dumps(extra) if extra else None,
        1 if success else 0,
        country, asn
    ))
    conn.commit()
    conn.close()

def get_recent_events(limit=100, service=None, ip=None):
    conn = get_conn()
    q = "SELECT * FROM events"
    conds, params = [], []
    if service:
        conds.append("service=?"); params.append(service)
    if ip:
        conds.append("src_ip=?"); params.append(ip)
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    rows = [dict(r) for r in conn.execute(q, params).fetchall()]
    conn.close()
    return rows

def get_stats():
    conn = get_conn()
    total      = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    by_service = {r[0]: r[1] for r in conn.execute(
        "SELECT service, COUNT(*) FROM events GROUP BY service").fetchall()}
    top_ips    = [dict(r) for r in conn.execute(
        "SELECT src_ip, COUNT(*) as cnt FROM events GROUP BY src_ip ORDER BY cnt DESC LIMIT 10"
    ).fetchall()]
    top_users  = [dict(r) for r in conn.execute(
        "SELECT username, COUNT(*) as cnt FROM events WHERE username IS NOT NULL "
        "GROUP BY username ORDER BY cnt DESC LIMIT 10"
    ).fetchall()]
    top_passes = [dict(r) for r in conn.execute(
        "SELECT password, COUNT(*) as cnt FROM events WHERE password IS NOT NULL "
        "GROUP BY password ORDER BY cnt DESC LIMIT 10"
    ).fetchall()]
    hourly     = [dict(r) for r in conn.execute(
        "SELECT strftime('%Y-%m-%dT%H:00:00',ts) as hour, service, COUNT(*) as cnt "
        "FROM events GROUP BY hour, service ORDER BY hour DESC LIMIT 48"
    ).fetchall()]
    unique_ips = conn.execute("SELECT COUNT(DISTINCT src_ip) FROM events").fetchone()[0]
    conn.close()
    return {
        "total": total,
        "unique_ips": unique_ips,
        "by_service": by_service,
        "top_ips": top_ips,
        "top_usernames": top_users,
        "top_passwords": top_passes,
        "hourly": hourly,
    }

def is_blocked(ip: str) -> bool:
    conn = get_conn()
    r = conn.execute("SELECT 1 FROM blocked_ips WHERE ip=?", (ip,)).fetchone()
    conn.close()
    return r is not None

def block_ip(ip: str, reason: str = "threshold"):
    conn = get_conn()
    conn.execute(
        "INSERT OR REPLACE INTO blocked_ips(ip,blocked_at,reason) VALUES(?,?,?)",
        (ip, datetime.utcnow().isoformat(), reason)
    )
    conn.commit()
    conn.close()
