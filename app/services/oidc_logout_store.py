"""Durable, session-scoped receipts for authenticated OIDC logout events."""

import argparse
import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

APPLICATION_ID = 0x5A544C4F
MAX_EVENTS = 100_000
MAX_LOGOUT_EVENT_AGE_SECONDS = 120


class LogoutStoreUnavailable(RuntimeError):
    pass


class LogoutEventConflict(ValueError):
    pass


def _digest(*values: str) -> str:
    return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


def provision(path: Path) -> None:
    """Create a new private database explicitly. Never overwrite a prior file."""
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"):
        pass
    connection = sqlite3.connect(path)
    try:
        with connection:
            connection.executescript(f"""
                BEGIN;
                PRAGMA application_id={APPLICATION_ID};
                PRAGMA user_version=1;
                CREATE TABLE logout_event (
                    namespace TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    retain_until INTEGER NOT NULL,
                    PRIMARY KEY (namespace, event_id)
                ) WITHOUT ROWID;
                CREATE INDEX logout_by_session ON logout_event (namespace, session_id, retain_until);
                CREATE INDEX logout_by_expiry ON logout_event (retain_until);
                COMMIT;
            """)
    finally:
        connection.close()


@contextmanager
def _connect(path: Path, *, write: bool):
    mode = "rw" if write else "ro"
    connection = None
    try:
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=0.5)
        if (connection.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
                or connection.execute("PRAGMA user_version").fetchone()[0] != 1):
            raise LogoutStoreUnavailable("OIDC logout database format is unavailable")
        if write:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
        with connection:
            yield connection
    except (OSError, sqlite3.Error) as exc:
        raise LogoutStoreUnavailable("OIDC logout database is unavailable") from exc
    finally:
        if connection is not None:
            connection.close()


def record_logout(path: Path, issuer: str, client_id: str, session_id: str, event_id: str,
                  *, now: int, retain_until: int) -> None:
    namespace = _digest(issuer, client_id)
    event_key, session_key = _digest(event_id), _digest(session_id)
    with _connect(path, write=True) as connection:
        connection.execute("DELETE FROM logout_event WHERE retain_until <= ?", (now,))
        prior = connection.execute(
            "SELECT session_id FROM logout_event WHERE namespace=? AND event_id=?",
            (namespace, event_key),
        ).fetchone()
        if prior is not None:
            if prior[0] != session_key:
                raise LogoutEventConflict("OIDC logout event identifies a different session")
            return
        total = connection.execute("SELECT count(*) FROM logout_event").fetchone()[0]
        if total >= MAX_EVENTS:
            raise LogoutStoreUnavailable("OIDC logout database is full")
        connection.execute(
            "INSERT INTO logout_event VALUES (?, ?, ?, ?)",
            (namespace, event_key, session_key, retain_until),
        )


def is_revoked(path: Path, issuer: str, client_id: str, session_id: str, *, now: float) -> bool:
    with _connect(path, write=False) as connection:
        return connection.execute(
            "SELECT 1 FROM logout_event WHERE namespace=? AND session_id=? AND retain_until>? LIMIT 1",
            (_digest(issuer, client_id), _digest(session_id), now),
        ).fetchone() is not None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Provision a new OIDC back-channel logout database.")
    parser.add_argument("database", type=Path)
    provision(parser.parse_args().database)
