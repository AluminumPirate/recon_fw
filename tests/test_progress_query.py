"""Live progress lines on scan/resume, and the read-only `query` command."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from recon_fw import query as q

from .conftest import FakeNmap, run_cli, write_scope


def _scan(tmp_path: Path, fake_nmap: FakeNmap, *extra: str):
    scope = write_scope(tmp_path / "scope.yaml", cidrs=["10.0.0.0/30"])
    args = ["scan", "--scope", str(scope), "--workdir", str(tmp_path / "out"), *extra]
    return run_cli(args, fake_nmap.env(), tmp_path)


def test_scan_prints_progress_to_stderr(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    r = _scan(tmp_path, fake_nmap)
    assert r.returncode == 0, r.stderr
    assert "running" in r.stderr and "discovery" in r.stderr and "done" in r.stderr
    assert "done=" in r.stdout  # final summary stays on stdout


def test_quiet_suppresses_progress(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    r = _scan(tmp_path, fake_nmap, "--quiet")
    assert r.returncode == 0 and "running" not in r.stderr


def test_query_presets_and_adhoc(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    assert _scan(tmp_path, fake_nmap, "-q").returncode == 0
    out = str(tmp_path / "out")
    assert "services" in run_cli(["query"], fake_nmap.env(), tmp_path).stdout  # lists presets
    for name in q.PRESETS:
        r = run_cli(["query", name, "--workdir", out], fake_nmap.env(), tmp_path)
        assert r.returncode == 0, (name, r.stderr)
    r = run_cli(
        ["query", "--sql", "SELECT COUNT(*) AS n FROM hosts", "--workdir", out],
        fake_nmap.env(),
        tmp_path,
    )
    assert r.returncode == 0 and "n" in r.stdout


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM hosts",
        "SELECT 1; DROP TABLE hosts",
        "WITH x AS (SELECT 1) DELETE FROM hosts",
        "SELECT 1 FROM hosts; PRAGMA query_only=OFF",
        "ATTACH DATABASE 'x.db' AS x",
    ],
)
def test_query_rejects_non_select(sql: str) -> None:
    with pytest.raises(q.QueryError):
        q.check_select(sql)


def test_query_cannot_write_even_if_guard_bypassed(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    assert _scan(tmp_path, fake_nmap, "-q").returncode == 0
    db = tmp_path / "out" / "recon.db"
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    with pytest.raises(q.QueryError):  # skips check_select: the connection itself is read-only
        q.run_query(db, "DELETE FROM hosts")
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before


def test_query_without_db_errors(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    r = run_cli(["query", "hosts", "--workdir", str(tmp_path / "none")], fake_nmap.env(), tmp_path)
    assert r.returncode == 2 and not (tmp_path / "none").exists()
