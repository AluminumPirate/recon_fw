"""M0 criterion 1 end-to-end through the real console script, and report read-only-ness."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .conftest import FakeNmap, run_cli, write_scope


def _snapshot(d: Path) -> dict[str, str]:
    return {
        str(p.relative_to(d)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(d.rglob("*"))
        if p.is_file()
    }


def test_scan_then_report_lists_live_hosts(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    scope = write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    env = fake_nmap.env()
    r = run_cli(["scan", "--scope", "scope.yaml"], env, tmp_path)
    assert r.returncode == 0, r.stderr
    # 1 discovery + light and full for each of the 2 live hosts + 1 privesc advisor pass per host
    assert "done=7" in r.stdout
    assert scope.exists()

    st = run_cli(["status"], env, tmp_path)
    assert "done=7" in st.stdout and "hosts: 2" in st.stdout

    before = _snapshot(tmp_path / "recon_out")
    rep = run_cli(["report"], env, tmp_path)  # no flags: same default workdir as `scan`
    assert rep.returncode == 0, rep.stderr
    assert "10.10.1.5" in rep.stdout and "meta5.lab" in rep.stdout  # up host + hostname
    assert "10.10.1.7" in rep.stdout  # up host whose MAC address came first in the XML
    assert "10.10.1.6" not in rep.stdout  # down host filtered
    assert "AA:BB:CC" not in rep.stdout  # MAC never stored as a host
    for fmt in ("md", "html"):
        out = run_cli(["report", "--format", fmt], env, tmp_path)
        assert "10.10.1.5" in out.stdout
    assert _snapshot(tmp_path / "recon_out") == before  # report never writes

    # Raw tool output was kept on disk (rule 4).
    assert list((tmp_path / "recon_out" / "artifacts").glob("job-1-discovery.xml"))


def test_report_without_db_errors_cleanly_and_creates_nothing(
    tmp_path: Path, fake_nmap: FakeNmap
) -> None:
    for cmd in ("report", "status"):
        r = run_cli([cmd], fake_nmap.env(), tmp_path)
        assert r.returncode == 2 and "no database" in r.stderr
    assert not (tmp_path / "recon_out").exists()
