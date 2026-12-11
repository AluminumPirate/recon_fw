"""Core-install coverage (no fastapi needed): HTML escaping, and M6 CLI error paths."""

from __future__ import annotations

from pathlib import Path

from recon_fw.report import ReportData, render
from recon_fw.report.render import EnumResult, HostCard

from .conftest import FakeNmap, run_cli

XSS = "<script>alert(1)</script>"


def _data() -> ReportData:
    card = HostCard(ip="10.0.0.5", hostname=XSS, os=None, source="t", in_scope=True)
    card.enumeration.append(EnumResult(XSS, "cmd", XSS))
    return ReportData(hosts=[card])


def test_html_report_escapes_target_controlled_strings() -> None:
    html = render(_data(), "html")
    assert XSS not in html and "&lt;script&gt;" in html


def test_markdown_report_is_not_html_escaped() -> None:
    assert XSS in render(_data(), "md")


def test_watch_markdown_without_out_is_rejected(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    r = run_cli(["report", "--watch", "--format", "md"], fake_nmap.env(), tmp_path)
    assert r.returncode == 2 and "--out" in r.stderr


def test_dashboard_without_db_errors_and_creates_nothing(
    tmp_path: Path, fake_nmap: FakeNmap
) -> None:
    r = run_cli(["dashboard"], fake_nmap.env(), tmp_path)
    assert r.returncode == 2
    assert not (tmp_path / "recon_out").exists()
