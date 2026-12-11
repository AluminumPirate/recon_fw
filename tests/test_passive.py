"""M2: passive collectors run in parallel, normalize into hosts/findings, scope verification
flags out-of-scope data, and --passive-only never creates or runs an active job."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from recon_fw.config import Scope
from recon_fw.modules.passive import parse_crtsh, parse_dig_answers
from recon_fw.store import Finding, Host, Job

from .conftest import FakeNmap, FakePassive, run_cli, write_scope

SCOPE = Scope(cidrs=["10.10.1.0/24"], domains=["lab.test"])


def _kinds(orch) -> dict[str, list[str]]:  # type: ignore[no-untyped-def]
    out: dict[str, list[str]] = {}
    with orch.store.session() as s:
        for f in s.query(Finding):
            out.setdefault(f.kind, []).append(f.title)
    return out


def test_passive_only_emits_zero_active_jobs_cli(
    tmp_path: Path, fake_nmap: FakeNmap, fake_passive: FakePassive
) -> None:
    """M2 acceptance: passive jobs run to done, zero active job rows, nmap never invoked."""
    scope = write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"], ["lab.test"])
    env = fake_passive.env(fake_nmap.env())
    r = run_cli(["scan", "--scope", str(scope), "--passive-only"], env, tmp_path)
    assert r.returncode == 0, r.stderr
    con = sqlite3.connect(tmp_path / "recon_out" / "recon.db")
    assert con.execute("select count(*) from jobs where active = 1").fetchone() == (0,)
    modules = {m for (m,) in con.execute("select module from jobs where state = 'done'")}
    assert {"dig", "crtsh", "whois", "dorks", "resolve"} <= modules
    assert not modules & {"discovery", "light", "full"}
    assert con.execute("select count(*) from jobs where state != 'done'").fetchone() == (0,)
    con.close()
    assert fake_nmap.calls() == []


def test_passive_only_never_spawns_nmap(make_orch, fake_passive, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, passive_only=True, extra_tools=fake_passive.registry())
    orch.seed()
    asyncio.run(orch.run())
    assert spawn_spy and all(not argv[0].endswith("nmap") for argv in spawn_spy)
    with orch.store.session() as s:
        assert not [j.module for j in s.query(Job) if j.active]


def test_results_normalized_and_pruned(make_orch, fake_passive) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, passive_only=True, extra_tools=fake_passive.registry())
    orch.seed()
    asyncio.run(orch.run())
    kinds = _kinds(orch)
    # wildcard prefix stripped, SANs split on newline, out-of-scope SAN pruned but kept as data
    assert sorted(kinds["subdomain"]) == ["a.lab.test", "b.lab.test", "c.lab.test", "d.lab.test"]
    # "x" = fake common_name; ns.provider.net = out-of-scope NS: pruned, and no AXFR suggestion
    assert sorted(kinds["pruned"]) == ["ns.provider.net", "outside.example.com", "x"]
    assert any(t.startswith("MX lab.test") for t in kinds["dns"])
    assert len(kinds["dork"]) >= 5 and kinds["whois"] == ["whois lab.test"]
    # AXFR contacts the nameserver => only ever a suggestion, never a job
    axfr = [t for t in kinds["suggestion"] if "zone transfer" in t]
    assert axfr
    with orch.store.session() as s:
        cmd = s.query(Finding).filter(Finding.title.like("Try a zone%")).one().command
        assert cmd == "dig AXFR lab.test @ns1.lab.test"
        assert {j.module for j in s.query(Job)} <= {"dig", "crtsh", "whois", "dorks", "resolve"}
        host = s.query(Host).one()  # every name resolved to the same in-scope IP
        assert (host.ip, host.in_scope, host.source) == ("10.10.1.20", True, "dns")


def test_report_renders_passive_sections(
    tmp_path: Path, fake_nmap: FakeNmap, fake_passive: FakePassive
) -> None:
    scope = write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"], ["lab.test"])
    env = fake_passive.env(fake_nmap.env())
    assert run_cli(["scan", "--scope", str(scope), "--passive-only"], env, tmp_path).returncode == 0
    for fmt in ("console", "md", "html"):
        r = run_cli(["report", "--format", fmt], env, tmp_path)
        assert r.returncode == 0, r.stderr
        out = r.stdout
        assert "a.lab.test" in out and "Lab Registrar" in out
        assert "google.com/search" in out and ("v=spf1 [all]" in out or "v=spf1 \\[all\\]" in out)
        assert "ns.provider.net" in out  # pruned section
    md = run_cli(["report", "--format", "md"], env, tmp_path).stdout
    assert "dig AXFR lab.test @ns1.lab.test" in md
    assert "AXFR lab.test @ns.provider.net" not in md


def test_in_scope_comes_from_cidrs_not_resolving_domain(
    make_orch, fake_nmap, fake_passive
) -> None:  # type: ignore[no-untyped-def]
    scope = Scope(cidrs=["10.10.1.0/24"], domains=["lab.test", "example.com"])
    orch = make_orch(scope, extra_tools=fake_passive.registry())
    orch.seed()
    asyncio.run(orch.run())
    with orch.store.session() as s:
        outside = s.query(Host).filter(Host.ip == "203.0.113.9").one()
        assert outside.in_scope is False  # resolved from an in-scope domain, IP not in a CIDR
    assert "203.0.113.9" not in fake_nmap.calls()  # never light-scanned
    assert "10.10.1.20" in fake_nmap.calls("light")


def test_resume_does_not_redo_passive_work(make_orch, fake_passive) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, passive_only=True, extra_tools=fake_passive.registry())
    orch.seed()
    asyncio.run(orch.run())
    first = len(fake_passive.invocations())
    assert first > 0
    orch.seed()
    summary = asyncio.run(orch.run())
    assert len(fake_passive.invocations()) == first and summary.done == 0


def test_missing_passive_tools_become_suggestions(make_orch) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(
        SCOPE, passive_only=True, extra_tools={"dig": None, "curl": None, "whois": None}
    )
    orch.seed()
    summary = asyncio.run(orch.run())  # never crashes
    assert summary.skipped == 3 and summary.done == 1  # dorks needs no tool
    with orch.store.session() as s:
        cmds = [f.command for f in s.query(Finding).filter(Finding.kind == "suggestion")]
    assert any(c and c.startswith("dig +noall") for c in cmds)
    assert any(c and "crt.sh" in c for c in cmds) and "whois lab.test" in cmds


def test_verify_scope_flags_hosts_when_scope_narrows(make_orch, fake_passive) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, passive_only=True, extra_tools=fake_passive.registry())
    orch.seed()
    asyncio.run(orch.run())
    orch.scope = Scope(cidrs=["10.99.0.0/24"], domains=["lab.test"])
    assert orch.verify_scope() == 1
    with orch.store.session() as s:
        assert s.query(Host).one().in_scope is False  # flagged, never deleted
    assert orch.verify_scope() == 0  # idempotent


def test_parsers() -> None:
    text = "; c\nlab.test. 300 IN A 1.2.3.4\nbad line\nlab.test. 60 IN MX 10 m.lab.test.\n"
    assert parse_dig_answers(text) == [
        ("lab.test", "A", "1.2.3.4"),
        ("lab.test", "MX", "10 m.lab.test."),
    ]
    assert parse_dig_answers("") == []
    assert parse_crtsh("") == set()
    assert parse_crtsh('[{"name_value": "*.X.test\\ny.test"}]') == {"x.test", "y.test"}
