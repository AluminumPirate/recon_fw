"""--passive-only is absolute: zero active jobs are created, none is ever spawned."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest

from recon_fw.config import Scope
from recon_fw.orchestrator import PassiveOnlyViolation
from recon_fw.store import Job

from .conftest import FakeNmap, run_cli, write_scope

SCOPE = Scope(cidrs=["10.10.1.0/24"])


def test_cli_scan_passive_only_creates_zero_jobs(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    scope = write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    r = run_cli(["scan", "--scope", str(scope), "--passive-only"], fake_nmap.env(), tmp_path)
    assert r.returncode == 0, r.stderr
    con = sqlite3.connect(tmp_path / "recon_out" / "recon.db")
    assert con.execute("select count(*) from jobs").fetchone() == (0,)
    con.close()
    assert fake_nmap.calls() == []


def test_enqueue_active_job_refused(make_orch) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, passive_only=True)
    with pytest.raises(PassiveOnlyViolation):
        orch.enqueue("discovery", "10.10.1.0/24")
    assert orch.seed() == []


def test_preexisting_pending_active_job_never_spawned(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    active = make_orch(SCOPE)
    active.enqueue("discovery", "10.10.1.0/24")
    active.store.close()
    passive = make_orch(SCOPE, passive_only=True)  # same DB, e.g. `resume --passive-only`
    asyncio.run(passive.run())
    assert spawn_spy == []
    with passive.store.session() as s:
        assert [j.state for j in s.query(Job)] == ["pending"]
