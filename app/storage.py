import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def state():
    directory=Path(os.environ.get("LINKSENTRY_STATE",ROOT/"state")).resolve()
    directory.mkdir(parents=True,exist_ok=True)
    return directory

@contextmanager
def database():
    conn=sqlite3.connect(state()/"linksentry.sqlite3",timeout=8)
    conn.row_factory=sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()

def initialize():
    with database() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,password TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'user'
            CHECK(role IN ('user','admin')));
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),
            expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),
            host TEXT NOT NULL,created_at TEXT NOT NULL,payload TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS scans_owner ON scans(user_id,created_at DESC);
        CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY,user_id INTEGER REFERENCES users(id),
            host TEXT NOT NULL,display_url TEXT NOT NULL,url_hash TEXT NOT NULL,reason TEXT NOT NULL,
            created_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',features TEXT NOT NULL,
            group_name TEXT NOT NULL,review_note TEXT,reviewer INTEGER REFERENCES users(id),review_time TEXT);
        CREATE TABLE IF NOT EXISTS releases(id TEXT PRIMARY KEY,created_at TEXT NOT NULL,
            status TEXT NOT NULL,metrics TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 0);
        CREATE UNIQUE INDEX IF NOT EXISTS one_active ON releases(active) WHERE active=1;
        CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,created_at TEXT NOT NULL,
            status TEXT NOT NULL,detail TEXT NOT NULL,actor INTEGER REFERENCES users(id),started REAL NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS one_job ON jobs((1)) WHERE status IN ('queued','running');
        CREATE TABLE IF NOT EXISTS activations(id INTEGER PRIMARY KEY,release_id TEXT,actor INTEGER,created_at TEXT);
        """)
        preferred_path = ROOT / "models" / "default.json"
        preferred = json.loads(preferred_path.read_text(encoding="utf-8"))["release"] if preferred_path.exists() else "initial"
        for identifier in ("initial", "enhanced"):
            metrics_path = release_dir(identifier) / "metrics.json"
            if metrics_path.is_file():
                data = metrics_path.read_text(encoding="utf-8")
                metrics = json.loads(data)
                db.execute("""INSERT INTO releases VALUES(?,?,?, ?,0)
                              ON CONFLICT(id) DO UPDATE SET metrics=excluded.metrics
                              WHERE releases.metrics<>excluded.metrics""",
                           (identifier, metrics.get("created_at") or stamp(), "approved" if identifier == preferred else "candidate", data))
        db.execute("""UPDATE releases SET active=1 WHERE id=?
                    AND NOT EXISTS(SELECT 1 FROM releases WHERE active=1)""", (preferred,))
        db.execute("DELETE FROM sessions WHERE expires<?",(time.time(),))
        db.execute("UPDATE jobs SET status='failed',detail='Training stopped before completion.' WHERE status IN ('running','queued') AND started<?",(time.time()-10800,))

def stamp():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")

def password_hash(password,salt=None):
    salt=salt or secrets.token_bytes(16)
    result=hashlib.scrypt(password.encode(),salt=salt,n=32768,r=8,p=1,dklen=32,maxmem=96*1024*1024)
    return salt.hex()+"."+result.hex()

def verify_password(password,stored):
    return hmac.compare_digest(stored,password_hash(password,bytes.fromhex(stored.split(".")[0])))

def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()

def release_dir(release_id):
    if release_id in ("initial", "enhanced"):
        return ROOT / "models" / release_id
    if len(release_id)!=16 or any(c not in "abcdef0123456789" for c in release_id):
        raise ValueError("Invalid release identifier")
    return state()/"releases"/release_id
