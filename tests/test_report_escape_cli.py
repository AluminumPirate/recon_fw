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


def test_markdown_report_has_no_raw_html() -> None:
    md = render(_data(), "md")
    prose = "\n".join(ln for ln in md.splitlines() if not ln.startswith("  "))  # outside fences
    assert XSS not in prose and "&lt;script&gt;" in prose


def test_markdown_report_neutralises_target_controlled_text() -> None:
    card = HostCard(
        ip="10.0.0.5", hostname="a|b <img src=x>\n# h", os=None, source="t", in_scope=True
    )
    card.enumeration.append(EnumResult("t [x](http://evil)", "c", "out\n```\n<script>x</script>"))
    md = render(ReportData(hosts=[card]), "md")
    assert "<img" not in md and "&lt;img" in md  # HTML neutralised
    assert "a\\|b" in md and "\n# h" not in md  # cell pipe escaped, newline can't start a heading
    assert "[x](http" not in md  # link syntax escaped
    # the target's ``` run cannot close our fence: ours is longer
    assert "  ````\n" in md


def test_console_report_does_not_interpret_rich_markup() -> None:
    from io import StringIO

    from rich.console import Console

    from recon_fw.report import print_console
    from recon_fw.report.render import Suggestion

    card = HostCard(ip="10.0.0.5", hostname="[red]evil[/red]", os=None, source="t", in_scope=True)
    card.suggestions.append(Suggestion("[bold]t[/bold]", "echo [/oops]"))
    buf = StringIO()
    print_console(ReportData(hosts=[card]), Console(file=buf, width=200, force_terminal=False))
    out = buf.getvalue()
    assert "[red]evil[/red]" in out and "[bold]t[/bold]" in out and "echo [/oops]" in out


def test_dashboard_refuses_non_loopback_bind_by_default(
    tmp_path: Path, fake_nmap: FakeNmap
) -> None:
    r = run_cli(["dashboard", "--host", "0.0.0.0"], fake_nmap.env(), tmp_path)
    assert r.returncode == 2 and "--allow-non-loopback" in r.stderr


def test_watch_markdown_without_out_is_rejected(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    r = run_cli(["report", "--watch", "--format", "md"], fake_nmap.env(), tmp_path)
    assert r.returncode == 2 and "--out" in r.stderr


def test_dashboard_without_db_errors_and_creates_nothing(
    tmp_path: Path, fake_nmap: FakeNmap
) -> None:
    r = run_cli(["dashboard"], fake_nmap.env(), tmp_path)
    assert r.returncode == 2
    assert not (tmp_path / "recon_out").exists()
