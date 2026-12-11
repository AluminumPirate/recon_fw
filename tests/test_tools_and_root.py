"""Rule 3 (never root) and rule 6 (missing tools degrade to suggestions)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from recon_fw.cli import app
from recon_fw.tools import ToolRegistry

from .conftest import FakeNmap, run_cli, write_scope


def test_registry_uses_shutil_which(fake_nmap: FakeNmap, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(fake_nmap.bin_dir))
    reg = ToolRegistry.detect(["nmap", "definitely-not-a-real-tool"])
    assert reg.path("nmap") == shutil.which("nmap") == fake_nmap.path
    assert reg.missing() == ["definitely-not-a-real-tool"]


def test_missing_nmap_degrades_to_suggestion(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    scope = write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    empty_bin = tmp_path / "emptybin"
    empty_bin.mkdir()
    no_nmap = {**fake_nmap.env(), "PATH": str(empty_bin)}
    r = run_cli(["scan", "--scope", str(scope)], no_nmap, tmp_path)
    assert r.returncode == 0, r.stderr  # never crashes
    assert "missing tools:" in r.stderr and "nmap" in r.stderr
    rep = run_cli(["report"], no_nmap, tmp_path)
    assert rep.returncode == 0
    assert "nmap -sn -T3 --max-rate 100" in rep.stdout and "10.10.1.0/24" in rep.stdout
    assert "skipped=1" in run_cli(["scan", "--scope", str(scope)], no_nmap, tmp_path).stdout
    assert fake_nmap.calls() == []

    # Installing the tool later and rerunning completes the skipped job.
    again = run_cli(["scan", "--scope", str(scope)], fake_nmap.env(), tmp_path)
    # discovery, then light + full for both live hosts, + 1 privesc advisor pass per host
    assert "done=7" in again.stdout
    assert fake_nmap.calls("sn") == ["10.10.1.0/24"]
    assert "not installed" not in run_cli(["report"], fake_nmap.env(), tmp_path).stdout


def test_refuses_to_run_as_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_nmap: FakeNmap
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    scope = write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    res = CliRunner().invoke(app, ["scan", "--scope", str(scope), "--workdir", str(tmp_path / "w")])
    assert res.exit_code == 2
    assert not (tmp_path / "w").exists()
    assert fake_nmap.calls() == []


def test_scope_file_is_required(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    assert run_cli(["scan"], fake_nmap.env(), tmp_path).returncode == 2
    bad = run_cli(["scan", "--scope", str(tmp_path / "nope.yaml")], fake_nmap.env(), tmp_path)
    assert bad.returncode == 2 and fake_nmap.calls() == []
