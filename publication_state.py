"""Local, consumer-owned replay state for a single pinned publication stream."""

from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3


def _location(state, folder, *, create):
    if state is None:
        raise ValueError("Live consumption requires --state")
    root = state.resolve()
    if (state.is_symlink() or root.is_relative_to(Path(__file__).resolve().parent)
            or root.is_relative_to(folder.resolve()) or folder.resolve().is_relative_to(root)):
        raise ValueError("Use independent private state outside the output and checkout")
    if create:
        root.mkdir(mode=0o700)
    if not root.is_dir():
        raise ValueError("Missing replay state. Stop and reconcile before recovery.")
    if os.name == "posix" and (root.stat().st_mode & 0o077 or root.stat().st_uid != os.getuid()):
        raise ValueError("Replay directory must be private and owned by this user")
    path = root / "consumer.sqlite3"
    if create:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("Missing or unsafe replay database")
    return path


def _accept(db, pin, mode, stamp, digest, consume, create):
    if create:
        db.execute("""CREATE TABLE publication_state (
            id INTEGER PRIMARY KEY CHECK(id=1), pin TEXT NOT NULL, mode TEXT NOT NULL,
            stamp TEXT NOT NULL, digest TEXT NOT NULL, consumed INTEGER NOT NULL
            CHECK(consumed IN (0,1)))""")
        db.execute("INSERT INTO publication_state VALUES(1,?,?,?,?,0)",
                   (pin, mode, stamp.isoformat(), digest))
        return
    rows = db.execute("SELECT id,pin,mode,stamp,digest,consumed FROM publication_state").fetchall()
    if len(rows) != 1 or rows[0][:3] != (1, pin, mode):
        raise ValueError("Unexpected replay state, signing key or mode")
    previous, last, used = rows[0][3:]
    if (not isinstance(previous, str) or not isinstance(last, str)
            or not re.fullmatch("[0-9a-f]{64}", last) or used not in (0, 1)):
        raise ValueError("Invalid replay state")
    prior = datetime.fromisoformat(previous)
    if prior.tzinfo is None or stamp < prior:
        raise ValueError("Publication rollback refused")
    if stamp == prior:
        if digest != last:
            raise ValueError("Conflicting publication at same timestamp")
        if consume and used:
            raise ValueError("Publication already consumed")
        if not consume:
            return
    db.execute("UPDATE publication_state SET stamp=?, digest=?, consumed=? WHERE id=1",
               (stamp.isoformat(), digest, int(consume)))


def accept(state, folder, pin, mode, stamp, digest, max_age, *, consume, bootstrap, recheck):
    """Reserve delivery before releasing bytes. No automatic state recreation."""
    create = bootstrap is not None
    if create and (consume or bootstrap != digest):
        raise ValueError("Initial publication must match independently confirmed digest")
    path = _location(state, folder, create=create)
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True,
                                     isolation_level=None)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            # Another reader could have advanced the state while this one waited.
            _accept(db, pin, mode, stamp, digest, consume, create)
            recheck()
            if not 0 <= (datetime.now(timezone.utc) - stamp).total_seconds() < max_age:
                raise ValueError("Publication expired while waiting for state")
            db.commit()
    except sqlite3.Error as exc:
        raise ValueError("Replay state unavailable or corrupt. Stop and investigate.") from exc
