"""M6 `report --watch`: redraws only on change, tolerates a missing/locked DB, never writes."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from recon_fw.report import ReportData, watch
from recon_fw.store import Host, Store


def _snap(d: Path) -> dict[str, str]:
    return {
        str(p.relative_to(d)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(d.rglob("*"))
        if p.is_file() and not p.name.endswith(("-wal", "-shm"))
    }


def test_watch_redraws_only_on_change(tmp_path: Path) -> None:
    db = tmp_path / "recon.db"
    store = Store(db)
    seen: list[ReportData] = []
    ticks = {"n": 0}

    def sleep(_: float) -> None:
        ticks["n"] += 1
        if ticks["n"] == 2:  # change the DB between tick 2 and 3
            with store.session() as s:
                s.add(Host(ip="10.0.0.5", source="test", in_scope=True))

    n = watch(db, seen.append, interval=0, max_iterations=4, sleep=sleep)
    assert n == 2  # initial draw + one after the change; unchanged ticks don't redraw
    assert len(seen[-1].hosts) == 1
    store.close()


def test_watch_waits_for_missing_db(tmp_path: Path) -> None:
    db = tmp_path / "recon.db"
    seen: list[ReportData] = []

    def sleep(_: float) -> None:
        if not db.exists():
            Store(db).close()

    assert watch(db, seen.append, max_iterations=3, sleep=sleep) == 1
    assert not seen[0].hosts


def test_watch_survives_held_write_lock_and_never_writes(tmp_path: Path) -> None:
    db = tmp_path / "recon.db"
    Store(db).close()
    before = _snap(tmp_path)
    writer = sqlite3.connect(db, isolation_level=None)
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("BEGIN IMMEDIATE")
    writer.execute(
        "INSERT INTO findings (kind, title, severity) VALUES ('suggestion', 'uncommitted', 'info')"
    )
    seen: list[ReportData] = []
    try:
        watch(db, seen.append, max_iterations=2, sleep=lambda _: None)
    finally:
        writer.execute("ROLLBACK")
        writer.close()
    assert len(seen) == 1  # WAL reader reads the last committed state without blocking
    assert _snap(tmp_path) == before
