"""Scope is law: an out-of-scope target is never passed to any subprocess."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from sqlalchemy import select

from recon_fw.config import Scope, ScopeError, ScopeViolation, load_scope
from recon_fw.store import Job
from recon_fw.tools import spawn

from .conftest import write_scope

SCOPE = Scope(cidrs=["10.10.1.0/24"], domains=["lab.example"])


@pytest.mark.parametrize(
    "target,ok",
    [
        ("10.10.1.0/24", True),
        ("10.10.1.77", True),
        ("10.10.1.128/25", True),
        ("10.10.2.0/24", False),
        ("10.10.0.0/16", False),  # superset of scope: not allowed
        ("10.10.1.5/24", False),  # host bits set: never widened
        ("8.8.8.8", False),
        ("::1", False),
        ("-oX", False),  # argv injection
        ("--script=evil", False),
        ("", False),
        ("lab.example", True),
        ("www.lab.example", True),
        ("evil-lab.example", False),
        ("lab.example.evil.com", False),
    ],
)
def test_allows(target: str, ok: bool) -> None:
    assert SCOPE.allows(target) is ok


def test_load_scope_validation(tmp_path: Path) -> None:
    good = write_scope(tmp_path / "s.yaml", ["192.168.56.0/24"])
    assert load_scope(good).allows("192.168.56.101")
    with pytest.raises(ScopeError):
        load_scope(tmp_path / "missing.yaml")
    with pytest.raises(ScopeError):
        load_scope(write_scope(tmp_path / "bad.yaml", ["192.168.56.5/24"]))
    empty = tmp_path / "empty.yaml"
    empty.write_text("cidrs: []\n")
    with pytest.raises(ScopeError):
        load_scope(empty)


def _no_oos_in_argv(calls: list[list[str]], needle: str) -> None:
    assert all(needle not in arg for argv in calls for arg in argv), calls


def test_enqueue_rejects_out_of_scope(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE)
    with pytest.raises(ScopeViolation):
        orch.enqueue("discovery", "8.8.8.0/24")
    with orch.store.session() as s:
        assert s.scalars(select(Job)).all() == []
    asyncio.run(orch.run())
    assert spawn_spy == []


def test_job_row_inserted_directly_in_db_never_spawns(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    """Bypass route 1: a job row for an out-of-scope target written straight into the DB."""
    orch = make_orch(SCOPE)
    orch.enqueue("discovery", "10.10.1.0/24")
    with orch.store.session() as s:
        s.add(Job(module="discovery", target="8.8.8.0/24", state="pending", active=True))
    summary = asyncio.run(orch.run())
    assert summary.skipped == 1  # the out-of-scope row; everything else is in-scope follow-up
    assert [a for argv in spawn_spy for a in argv if "10.10.1.0/24" in a]  # in-scope did run
    _no_oos_in_argv(spawn_spy, "8.8.8")
    with orch.store.session() as s:
        oos = s.scalar(select(Job).where(Job.target == "8.8.8.0/24"))
        assert oos is not None and oos.state == "skipped"


def test_scope_narrowed_between_scan_and_resume(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    """Bypass route 2: jobs queued under a wide scope, then the scope file shrinks."""
    wide = Scope(cidrs=["10.10.1.0/24", "10.10.2.0/24"])
    first = make_orch(wide)
    first.enqueue("discovery", "10.10.1.0/24")
    first.enqueue("discovery", "10.10.2.0/24")
    first.store.close()
    narrow = Scope(cidrs=["10.10.1.0/24"])
    second = make_orch(narrow)  # same workdir/DB
    asyncio.run(second.run())
    _no_oos_in_argv(spawn_spy, "10.10.2.0")
    with second.store.session() as s:
        states = {
            j.target: j.state for j in s.scalars(select(Job).where(Job.module == "discovery"))
        }
    assert states == {"10.10.1.0/24": "done", "10.10.2.0/24": "skipped"}
    _no_oos_in_argv(spawn_spy, "10.10.2.")  # nor any host of it, via light/full follow-ups


def test_spawn_gate_blocks_before_subprocess(spawn_spy, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    """Final choke point: spawn() itself refuses an out-of-scope declared target."""
    with pytest.raises(ScopeViolation):
        asyncio.run(
            spawn(
                ["/bin/echo", "8.8.8.8"],
                targets=["8.8.8.8"],
                scope=SCOPE,
                out_path=tmp_path / "o.log",
                timeout=5,
            )
        )
    assert spawn_spy == []
