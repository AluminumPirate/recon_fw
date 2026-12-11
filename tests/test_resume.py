"""Resume spine: a hard-killed run skips completed jobs on rerun and repeats no work."""

from __future__ import annotations

import asyncio
import os
import signal
import sqlite3
import subprocess
import time
from pathlib import Path

from recon_fw.config import Scope
from recon_fw.store import Job

from .conftest import CONSOLE_SCRIPT, FakeNmap, run_cli, write_scope

A, B = "10.10.1.0/24", "10.10.2.0/24"


def _rows(db: Path, sql: str) -> list[tuple]:
    con = sqlite3.connect(db)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def test_sigkill_mid_run_then_resume_skips_done_jobs(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    scope = write_scope(tmp_path / "scope.yaml", [A, B])
    (tmp_path / "cfg.yaml").write_text("max_concurrency: 1\n")  # deterministic order: A then B
    common = ["--scope", str(scope), "--config", str(tmp_path / "cfg.yaml")]
    db = tmp_path / "recon_out" / "recon.db"

    # Run 1: fake nmap hangs on B. Own session so SIGKILL on the group reaches the nmap child.
    proc = subprocess.Popen(
        [CONSOLE_SCRIPT, "scan", *common],
        env=fake_nmap.env(hang=B),
        cwd=tmp_path,
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 30
    while B not in fake_nmap.calls():
        assert time.time() < deadline, "second job never started"
        time.sleep(0.05)
    os.killpg(proc.pid, signal.SIGKILL)  # hard kill: no cleanup code can run
    proc.wait()

    states = dict(_rows(db, "select target, state from jobs where module = 'discovery'"))
    assert states == {A: "done", B: "running"}  # B was left mid-flight
    a_before = _rows(
        db, f"select id, finished, exit_code, artifact_id from jobs where target='{A}'"
    )
    a_artifacts = _rows(db, "select id, path from artifacts where job_id = 1")
    assert a_artifacts

    # Run 2: resume.
    done = run_cli(["resume", *common], fake_nmap.env(), tmp_path)
    assert done.returncode == 0, done.stderr

    sn = fake_nmap.calls("sn")
    assert sn.count(A) == 1, f"completed job was repeated: {sn}"
    assert sn.count(B) == 2  # interrupted attempt + the resumed one
    states = dict(_rows(db, "select target, state from jobs where module = 'discovery'"))
    assert states == {A: "done", B: "done"}
    # M1: the follow-up light/full jobs created for A's hosts also ran exactly once.
    assert not _rows(db, "select 1 from jobs where state != 'done'")
    assert a_before == _rows(
        db, f"select id, finished, exit_code, artifact_id from jobs where target='{A}'"
    )
    assert a_artifacts == _rows(db, "select id, path from artifacts where job_id = 1")
    assert len(_rows(db, "select ip from hosts")) == 4  # 2 live hosts per CIDR

    # A further `scan` and `resume` do no work at all.
    invoked = fake_nmap.invocations()
    assert run_cli(["scan", *common], fake_nmap.env(), tmp_path).returncode == 0
    assert run_cli(["resume", *common], fake_nmap.env(), tmp_path).returncode == 0
    assert fake_nmap.invocations() == invoked


def test_requeue_interrupted_and_retry_failed_but_not_done(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(Scope(cidrs=[A, B, "10.10.3.0/24"]))
    for t in (A, B, "10.10.3.0/24"):
        orch.enqueue("discovery", t)
    with orch.store.session() as s:
        jobs = {j.target: j for j in s.query(Job)}
        jobs[A].state = "done"
        jobs[B].state = "running"  # as left behind by a killed process
        jobs["10.10.3.0/24"].state = "failed"
    summary = asyncio.run(orch.run())
    assert summary.failed == 0 and summary.skipped == 0
    ran = [argv[-1] for argv in spawn_spy if "-sn" in argv]
    assert sorted(ran) == [B, "10.10.3.0/24"]  # A (done) never re-run
    with orch.store.session() as s:
        assert {j.state for j in s.query(Job).filter(Job.module == "discovery")} == {"done"}
