"""SQLite persistence layer with WAL, synchronous=FULL, parallel reads, and bigint day helpers."""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from typing import Iterator

INT64_MAX = (1 << 63) - 1


def db_day(value: int) -> int | str:
    """Encode non-negative day integer safely for SQLite (INT64 fast path, TEXT for >= 2^63)."""
    return value if value <= INT64_MAX else str(value)


def py_day(value: int | str | None) -> int | None:
    """Decode SQLite INTEGER/TEXT day value back to exact Python arbitrary-precision int."""
    if value is None:
        return None
    return value if type(value) is int else int(value)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS teams (
    team_id TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS tokens (
    token TEXT PRIMARY KEY,
    caller_id TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('feed', 'scanner', 'ops', 'team')),
    team_id TEXT NULL REFERENCES teams(team_id)
);

CREATE TABLE IF NOT EXISTS used_tokens (
    token TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL REFERENCES teams(team_id),
    criticality INTEGER NOT NULL,
    windows_json TEXT NOT NULL,
    last_scan_day NULL
);

CREATE TABLE IF NOT EXISTS releases (
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    v_major INTEGER NOT NULL,
    v_minor INTEGER NOT NULL,
    v_patch INTEGER NOT NULL,
    day NOT NULL,
    PRIMARY KEY (package, version)
);

CREATE INDEX IF NOT EXISTS idx_releases_pkg_ver
    ON releases (package, v_major, v_minor, v_patch);

CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    package TEXT NOT NULL,
    ranges_json TEXT NOT NULL,
    severity INTEGER NOT NULL,
    likelihood INTEGER NOT NULL,
    published_day NOT NULL,
    exploited_day NULL
);

CREATE INDEX IF NOT EXISTS idx_advisories_pkg
    ON advisories (package);

CREATE TABLE IF NOT EXISTS deployment_packages (
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    v_major INTEGER NOT NULL,
    v_minor INTEGER NOT NULL,
    v_patch INTEGER NOT NULL,
    PRIMARY KEY (deployment_id, package)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_dep_pkgs_pkg
    ON deployment_packages (package);

CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
    advisory_id TEXT NOT NULL REFERENCES advisories(advisory_id),
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    opened_day NOT NULL,
    fix_by NOT NULL,
    PRIMARY KEY (deployment_id, advisory_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS plans (
    day_str TEXT PRIMARY KEY,
    slots INTEGER NOT NULL,
    upgrades_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    caller_id TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    PRIMARY KEY (caller_id, idem_key)
);
"""


class Database:
    """Thread-safe SQLite manager with crash-safe single writer and parallel WAL readers."""

    def __init__(self, db_path: str) -> None:
        self.db_path = os.path.abspath(db_path)
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

        self._write_lock = threading.RLock()
        self._cache_lock = threading.Lock()
        self._read_conns_lock = threading.Lock()
        self._local = threading.local()
        self._read_conns: list[sqlite3.Connection] = []

        self._summary_epoch: int = 0
        self._summary_cache: tuple[int, str] | None = None
        self._dirty_summary: bool = False

        self._conn = sqlite3.connect(
            self.db_path,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._write_lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA cache_size=-65536;")
            self._conn.execute("PRAGMA temp_store=MEMORY;")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('highest_accepted_day', '0')"
                )
                self._conn.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('has_bigint_days', '0')"
                )
                self._conn.execute("COMMIT;")
            except BaseException:
                self._conn.execute("ROLLBACK;")
                raise

    def _get_read_conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "read_conn", None)
        if conn is None:
            conn = sqlite3.connect(
                self.db_path,
                timeout=5.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.execute("PRAGMA query_only=ON;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA cache_size=-65536;")
            conn.execute("PRAGMA temp_store=MEMORY;")
            conn.row_factory = sqlite3.Row
            self._local.read_conn = conn
            with self._read_conns_lock:
                self._read_conns.append(conn)
        return conn

    def mark_summary_dirty(self) -> None:
        """Mark the current write transaction as invalidating GET /summary cache."""
        self._dirty_summary = True

    def get_summary_cache(self) -> tuple[int, str | None]:
        """Return (current_epoch, cached_json_or_None)."""
        with self._cache_lock:
            if self._summary_cache is not None and self._summary_cache[0] == self._summary_epoch:
                return (self._summary_epoch, self._summary_cache[1])
            return (self._summary_epoch, None)

    def set_summary_cache(self, epoch: int, body_json: str) -> None:
        """Populate summary cache only if no invalidating write committed since `epoch`."""
        with self._cache_lock:
            if self._summary_epoch == epoch:
                self._summary_cache = (epoch, body_json)

    @contextmanager
    def read_tx(self) -> Iterator[sqlite3.Connection]:
        """Acquire a thread-local read-only WAL snapshot (never blocks writers or other readers)."""
        conn = self._get_read_conn()
        conn.execute("BEGIN;")
        try:
            yield conn
        finally:
            if conn.in_transaction:
                conn.execute("COMMIT;")

    @contextmanager
    def write_tx(self, *, invalidate_summary: bool = False) -> Iterator[sqlite3.Connection]:
        """Acquire an exclusive atomic write transaction."""
        with self._write_lock:
            self._dirty_summary = invalidate_summary
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                yield self._conn
                if self._dirty_summary:
                    with self._cache_lock:
                        self._conn.execute("COMMIT;")
                        self._summary_epoch += 1
                        self._summary_cache = None
                else:
                    self._conn.execute("COMMIT;")
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise
            finally:
                self._dirty_summary = False

    def ping(self) -> bool:
        with self.read_tx() as conn:
            row = conn.execute("SELECT 1").fetchone()
            return row is not None and row[0] == 1

    def close(self) -> None:
        with self._write_lock:
            with self._read_conns_lock:
                for conn in self._read_conns:
                    try:
                        conn.close()
                    except sqlite3.Error:
                        pass
                self._read_conns.clear()
            self._conn.close()
