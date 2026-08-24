"""Thin SQLite layer. Schema mirrors the Pentest-Vault templates:
Engagement-Board, Target-Template, Vulnerability-Template."""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    created TEXT NOT NULL,
    work_root TEXT
);

-- allowlist: what the executor is permitted to touch
CREATE TABLE IF NOT EXISTS scope (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,            -- domain | cidr | ip
    value TEXT NOT NULL,
    UNIQUE(engagement_id, kind, value)
);

-- the pool of targets; collect first, work each one via `active`
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,            -- domain | subdomain | host | ip
    value TEXT NOT NULL,
    source TEXT,                   -- scope | subfinder | crt.sh | dig | ...
    status TEXT DEFAULT 'new',     -- new | live | no-ports | out-of-scope | scanning
    active INTEGER DEFAULT 0,
    created TEXT NOT NULL,
    UNIQUE(engagement_id, value)
);

CREATE TABLE IF NOT EXISTS variables (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,  -- NULL => global/loot
    scope TEXT NOT NULL,           -- target | global | loot
    key TEXT NOT NULL,
    value TEXT
);
-- NULL-safe uniqueness: global/loot rows share asset_id NULL, so key off COALESCE
CREATE UNIQUE INDEX IF NOT EXISTS ux_variables
    ON variables(engagement_id, COALESCE(asset_id, -1), key);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    proto TEXT DEFAULT 'tcp',
    name TEXT,
    product TEXT,
    version TEXT,
    extra TEXT,
    created TEXT NOT NULL,
    UNIQUE(engagement_id, asset_id, port, proto)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT DEFAULT 'info',  -- Critical | High | Medium | Low | Info
    status TEXT DEFAULT 'open',    -- open | confirmed | reported | fixed
    tool TEXT,
    location TEXT,
    cvss TEXT,
    description TEXT,
    poc TEXT,
    created TEXT NOT NULL,
    UNIQUE(engagement_id, title, location)
);

CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    kind TEXT,                     -- subs | urls | params | nmap-xml | ffuf-json | ...
    lines INTEGER,
    meta TEXT,
    created TEXT NOT NULL,
    UNIQUE(engagement_id, path)
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
    step_id TEXT NOT NULL,
    cmd TEXT,
    risk TEXT,
    status TEXT,                   -- queued|running|done|error|blocked|awaiting_approval
    exit_code INTEGER,
    output_path TEXT,
    started TEXT,
    finished TEXT
);

CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    kind TEXT DEFAULT 'ok',        -- ok | warn | find | error
    message TEXT NOT NULL
);

-- explicit graph edges (a node action grows the graph from the acted-on node)
CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    UNIQUE(engagement_id, src, dst)
);

-- status of node actions run from the graph (per node, per action)
CREATE TABLE IF NOT EXISTS node_runs (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    status TEXT,                   -- done | error | blocked | awaiting_approval
    reason TEXT,
    exit_code INTEGER,
    output_path TEXT,
    ts TEXT NOT NULL
);

-- Generic branch-on facts the coarse tables can't hold (param class, web-tech, CVE,
-- OS, DNS record, WAF, auth-surface, cloud). One row per observation. See RULE-SCHEMA §2.
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,            -- param | tech | cms | cve | os | dns | waf | auth-surface | path | cloud
    name TEXT,                     -- e.g. param name, product, record type
    value TEXT,                    -- e.g. url, version, record value
    class TEXT,                    -- routing class: sqli | xss | lfi | ssrf | idor | ...
    meta TEXT,                     -- optional JSON
    source TEXT,
    created TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_observations
    ON observations(engagement_id, kind, COALESCE(name,''), COALESCE(value,''));

-- Reusable secrets found along the way (creds/hashes/keys) — has its own reuse lifecycle.
CREATE TABLE IF NOT EXISTS loot (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,            -- cred | hash | key | token | secret
    username TEXT,
    secret TEXT,                   -- the hash/password/key material
    service TEXT,                  -- where it applies (ssh/smb/web/db/…)
    location TEXT,                 -- where it was found
    cracked INTEGER DEFAULT 0,     -- 1 once a hash has a plaintext
    source TEXT,
    created TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_loot
    ON loot(engagement_id, kind, COALESCE(username,''), COALESCE(secret,''));

-- Unified done-set for the merged rule engine. node_id NULL = engagement-scoped run.
-- Reads union with legacy runs/node_runs so nothing regresses (see GAP-ANALYSIS §3d).
CREATE TABLE IF NOT EXISTS rule_runs (
    id INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    node_id TEXT,                  -- NULL => engagement-scoped
    status TEXT,                   -- done | error | blocked | awaiting_approval
    reason TEXT,
    exit_code INTEGER,
    output_path TEXT,
    ts TEXT NOT NULL
);
"""

# additive migrations for DBs created by an earlier schema version
_MIGRATIONS = [
    ("node_runs", "output_path", "TEXT"),
    ("findings", "class", "TEXT"),   # routing class for finding-class chaining
    ("assets", "os", "TEXT"),        # host OS (linux/windows) for privesc branch
]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        for table, col, coltype in _MIGRATIONS:
            cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
            if col not in cols:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {coltype}")


@contextmanager
def cursor():
    conn = connect()
    try:
        yield conn.cursor()
        conn.commit()
    finally:
        conn.close()


def log(engagement_id: int, message: str, kind: str = "ok") -> None:
    with cursor() as c:
        c.execute(
            "INSERT INTO timeline(engagement_id, ts, kind, message) VALUES (?,?,?,?)",
            (engagement_id, now(), kind, message),
        )
