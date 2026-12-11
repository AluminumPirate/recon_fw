"""M1: light + full nmap tiers, -oX parsed by attribute into `services`, per-host report cards,
and the full-scan policy. Fixtures are constructed per nmap.dtd, not captured from a live box."""

from __future__ import annotations

import asyncio
import os
import signal
import sqlite3
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from recon_fw.config import Scope, Settings
from recon_fw.modules.scan import (
    FullScanHandler,
    LightScanHandler,
    ParsedService,
    parse_nmap_scan,
)
from recon_fw.store import Host, Job, Service, Store

from .conftest import CONSOLE_SCRIPT, FIXTURES, FakeNmap, run_cli, write_scope

SCOPE = Scope(cidrs=["10.10.1.0/24"])
H5, H7 = "10.10.1.5", "10.10.1.7"


def _rows(db: Path, sql: str) -> list[tuple[Any, ...]]:
    con = sqlite3.connect(db)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def _seed_discovered(orch, *ips: str) -> None:  # type: ignore[no-untyped-def]
    """State as left by a finished discovery job: the job row is done and hosts exist."""
    with orch.store.session() as s:
        s.add(Job(module="discovery", target="10.10.1.0/24", state="done", active=True))
        for ip in ips:
            s.add(Host(ip=ip, source="nmap-sn", in_scope=True))


# ---- parser: attribute-driven, schema-accurate fixtures ---------------------------------------
def test_light_fixture_services_by_attribute() -> None:
    [scan] = parse_nmap_scan((FIXTURES / "nmap_sv_light.xml").read_text())
    assert scan.ip == "192.168.56.101" and scan.os is None
    by_key = {(s.port, s.proto): s for s in scan.services}
    assert len(scan.services) == len(by_key) == 10  # tcp/53 and udp/53 are distinct rows
    assert by_key[21, "tcp"] == ParsedService(21, "tcp", "open", "ftp", "vsftpd", "2.3.4")
    assert by_key[22, "tcp"].version == "4.7p1 Debian 8ubuntu1"  # extrainfo is not the version
    assert by_key[25, "tcp"] == ParsedService(25, "tcp", "open", "smtp", "Postfix smtpd", None)
    assert by_key[53, "tcp"].product == "ISC BIND" and by_key[53, "tcp"].state == "open"
    assert by_key[53, "udp"] == ParsedService(53, "udp", "open|filtered", "domain", None, None)
    assert by_key[1524, "tcp"].state == "closed"
    # attributes listed in non-canonical order in the fixture: read by name, same result.
    assert by_key[3306, "tcp"] == ParsedService(
        3306, "tcp", "open", "mysql", "MySQL", "5.0.51a-3ubuntu5"
    )
    assert by_key[5900, "tcp"] == ParsedService(5900, "tcp", "open", "vnc", None, None)
    assert by_key[6000, "tcp"] == ParsedService(6000, "tcp", "filtered", None, None, None)


def test_child_order_is_irrelevant() -> None:
    """The fixtures are DTD-valid, so <state> precedes <service>. Move every <service> (and
    <extraports>) to the front of its parent and the parse must be identical."""
    for name in ("nmap_sv_light.xml", "nmap_sv_full.xml"):
        text = (FIXTURES / name).read_text()
        expected = parse_nmap_scan(text)
        root = ET.fromstring(text)
        for port in root.iter("port"):
            for svc in port.findall("service"):
                port.remove(svc)
                port.insert(0, svc)  # now before <state>
        for ports in root.iter("ports"):
            for ex in ports.findall("extraports"):
                ports.remove(ex)
                ports.append(ex)  # now after the <port>s
        for host in root.iter("host"):
            ports_el = host.find("ports")
            assert ports_el is not None
            host.remove(ports_el)
            host.insert(0, ports_el)  # <ports> before <status>/<address>
        assert parse_nmap_scan(ET.tostring(root, encoding="unicode")) == expected


def test_closed_host_has_no_services_and_full_fixture_picks_best_os() -> None:
    [closed] = parse_nmap_scan((FIXTURES / "nmap_sv_light_closed.xml").read_text())
    assert closed.services == ()
    [full] = parse_nmap_scan((FIXTURES / "nmap_sv_full.xml").read_text())
    assert full.ip == "192.168.56.101"  # MAC listed first in this fixture
    assert len(full.services) == 7
    assert full.os == "Linux 2.6.9 - 2.6.33"  # accuracy 96, listed second


def test_down_host_and_malformed_ports_are_ignored() -> None:
    xml = """<nmaprun>
      <host><status state="down"/><address addr="10.0.0.1" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host>
      <host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/><ports>
        <port protocol="tcp" portid="nope"><state state="open"/></port>
        <port protocol="tcp" portid="23"/>
        <port portid="24"><state state="open"/></port>
        <port protocol="tcp" portid="25"><state state="open"/></port>
      </ports></host></nmaprun>"""
    scans = parse_nmap_scan(xml)
    assert [(s.ip, [(p.port, p.state) for p in s.services]) for s in scans] == [
        ("10.0.0.2", [(25, "open")])
    ]


# ---- store: idempotent upsert, scoped to the job's host ---------------------------------------
def test_upsert_is_idempotent_and_full_extends_light(tmp_path: Path) -> None:
    store = Store(tmp_path / "t.db")
    target = "10.10.1.5"
    with store.session() as s:
        s.add(Host(ip=target, source="nmap-sn", in_scope=True))
    light_xml = (FIXTURES / "nmap_sv_light.xml").read_text().replace("192.168.56.101", target)
    full_xml = (FIXTURES / "nmap_sv_full.xml").read_text().replace("192.168.56.101", target)
    (tmp_path / "l.xml").write_text(light_xml)
    (tmp_path / "f.xml").write_text(full_xml)
    for _ in range(2):  # reparsing changes nothing
        with store.session() as s:
            LightScanHandler().parse(s, tmp_path / "l.xml", SCOPE, target)
    with store.session() as s:
        assert s.query(Service).count() == 10
        FullScanHandler().parse(s, tmp_path / "f.xml", SCOPE, target)
    with store.session() as s:
        assert s.query(Service).count() == 13  # 10 light + 3 new; shared ports not duplicated
        assert s.scalar(select(Host.os).where(Host.ip == target)) == "Linux 2.6.9 - 2.6.33"
        ssh = s.scalar(select(Service).where(Service.port == 22))
        assert ssh is not None and ssh.product == "OpenSSH"


def test_parse_never_touches_other_hosts_or_out_of_scope(tmp_path: Path) -> None:
    store = Store(tmp_path / "t.db")
    with store.session() as s:
        s.add_all([Host(ip="10.10.1.5", source="x"), Host(ip="192.168.56.101", source="x")])
    xml = tmp_path / "l.xml"
    xml.write_text((FIXTURES / "nmap_sv_light.xml").read_text())  # about 192.168.56.101
    with store.session() as s:  # job target differs from the XML's host: nothing ingested
        assert LightScanHandler().parse(s, xml, SCOPE, "10.10.1.5") == 0
        # XML host == target but target not in scope: nothing ingested
        assert LightScanHandler().parse(s, xml, SCOPE, "192.168.56.101") == 0
        assert s.query(Service).count() == 0


# ---- argv: politeness, tiers, privilege -------------------------------------------------------
def test_tier_argv_and_privilege_and_timeouts() -> None:
    st = Settings()
    xml = Path("o.xml")
    light = LightScanHandler().build_argv("nmap", "10.0.0.5", st, xml)
    assert light == [
        *["nmap", "--top-ports", "100", "-sV", "-T3", "--max-rate", "100"],
        *["-oX", "o.xml", "10.0.0.5"],
    ]
    full = FullScanHandler().build_argv("nmap", "10.0.0.5", st, xml)
    assert full[:4] == ["nmap", "-p-", "-sV", "-sC"] and "-O" not in full
    assert "-T3" in full and "--max-rate" in full and full[-1] == "10.0.0.5"
    os_on = Settings(full_os_detect=True)
    assert "-O" in FullScanHandler().build_argv("nmap", "10.0.0.5", os_on, xml)
    assert FullScanHandler().needs_raw(os_on) and not FullScanHandler().needs_raw(st)
    assert not LightScanHandler().needs_raw(os_on)
    # -p- at --max-rate 100 needs >= 655 s of probing; the shared 900 s cap would kill it.
    assert FullScanHandler().timeout(st) > 655 + 900 / 2
    assert LightScanHandler().timeout(st) == st.tool_timeout


def test_sudo_prefix_only_on_raw_jobs(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, full_os_detect=True, full_all=True, sudo_prefix=["env", "X=1"])
    _seed_discovered(orch, H5)
    asyncio.run(orch.run())
    by_mode = {("full" if "-p-" in a else "light"): a for a in spawn_spy}
    assert by_mode["full"][:2] == ["env", "X=1"] and "-O" in by_mode["full"]
    assert by_mode["light"][0].endswith("nmap")  # light never needs raw: never prefixed


# ---- orchestration: fan-out, policy, resume ---------------------------------------------------
def test_end_to_end_policy_and_report_cards(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    env = fake_nmap.env(closed=H7)  # light scan of .7 finds no open ports
    r = run_cli(["scan", "--scope", "scope.yaml"], env, tmp_path)
    assert r.returncode == 0, r.stderr
    # discovery + 2 light + 1 full + 1 privesc advisor pass per host (2)
    assert "done=6 failed=0 skipped=0" in r.stdout
    assert sorted(fake_nmap.calls("light")) == [H5, H7]
    assert fake_nmap.calls("full") == [H5]  # only the policy-flagged host

    db = tmp_path / "recon_out" / "recon.db"
    rows = _rows(
        db,
        f"select port, proto, state, name, product, version from services s "
        f"join hosts h on h.id = s.host_id where h.ip = '{H5}' order by port, proto",
    )
    assert (21, "tcp", "open", "ftp", "vsftpd", "2.3.4") in rows
    assert (3632, "tcp", "open", "distccd", "distccd", "v1") in rows  # only the full scan sees it
    assert not _rows(
        db, f"select 1 from services s join hosts h on h.id = s.host_id " f"where h.ip = '{H7}'"
    )
    assert _rows(db, f"select os from hosts where ip = '{H5}'") == [("Linux 2.6.9 - 2.6.33",)]

    rep = run_cli(["report"], env, tmp_path).stdout
    assert "21/tcp" in rep and "vsftpd" in rep and "2.3.4" in rep and "OpenSSH" in rep
    assert "not flagged" in rep  # .7's card says why it got no full scan
    md = run_cli(["report", "--format", "md"], env, tmp_path).stdout
    assert f"### {H5} (meta5.lab)" in md and "| 21/tcp | open | ftp | vsftpd | 2.3.4 |" in md
    assert "full scan: done" in md and "full scan: not flagged" in md
    html = run_cli(["report", "--format", "html"], env, tmp_path).stdout
    assert "<td>21/tcp</td>" in html and "<td>vsftpd</td>" in html

    # Raw output of every tier is on disk and in `artifacts`.
    assert len(list((tmp_path / "recon_out" / "artifacts").glob("job-*-*.xml"))) == 4
    # A rerun does no further work.
    n = len(fake_nmap.invocations())
    run_cli(["scan", "--scope", "scope.yaml"], env, tmp_path)
    assert len(fake_nmap.invocations()) == n


def test_full_all_overrides_policy(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    (tmp_path / "cfg.yaml").write_text("full_all: true\n")
    env = fake_nmap.env(closed=H7)
    r = run_cli(["scan", "--scope", "scope.yaml", "--config", "cfg.yaml"], env, tmp_path)
    assert r.returncode == 0, r.stderr
    assert sorted(fake_nmap.calls("full")) == [H5, H7]


def test_full_scan_argv_as_spawned(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    run_cli(
        ["scan", "--scope", "scope.yaml", "--max-rate", "50", "-T", "2"], fake_nmap.env(), tmp_path
    )
    for inv in fake_nmap.invocations():
        assert "-T2" in inv["argv"] and inv["argv"][inv["argv"].index("--max-rate") + 1] == "50"
    full = next(i for i in fake_nmap.invocations() if i["mode"] == "full")
    assert {"-p-", "-sV", "-sC"} <= set(full["argv"]) and "-O" not in full["argv"]


def test_passive_only_creates_zero_light_or_full_jobs(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, passive_only=True)
    _seed_discovered(orch, H5, H7)  # discovery done earlier; hosts exist, nothing planned yet
    with orch.store.session() as s:  # and a pre-existing pending active job must not run either
        s.add(Job(module="light", target=H5, state="pending", active=True))
    summary = asyncio.run(orch.run())
    with orch.store.session() as s:
        jobs = {(j.module, j.target): j.state for j in s.scalars(select(Job))}
    assert [k for k in jobs if k[0] == "full"] == []  # none created
    assert [k for k in jobs if k[0] == "light" and k[1] != H5] == []  # none created
    assert jobs["light", H5] == "pending"  # left untouched, never spawned
    assert spawn_spy == [] and summary.done == 0


def test_followups_are_derived_from_db_after_kill_between_parent_and_children(  # type: ignore[no-untyped-def]
    make_orch, spawn_spy
) -> None:
    """Discovery committed `done` and the process died before any light job existed. Discovery
    never re-runs, so the follow-ups must be rebuilt from the DB on the next run."""
    orch = make_orch(SCOPE)
    _seed_discovered(orch, H5)
    summary = asyncio.run(orch.run())
    assert summary.done == 2 and summary.failed == 0  # light + full for H5
    assert not [a for argv in spawn_spy for a in argv if a == "-sn"]  # discovery not repeated
    assert sorted(a[-1] for a in spawn_spy) == [H5, H5]


def test_out_of_scope_host_never_scanned(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    env = fake_nmap.env(extra_host="8.8.8.8")  # discovery output includes a host outside scope
    r = run_cli(["scan", "--scope", "scope.yaml"], env, tmp_path)
    assert r.returncode == 0, r.stderr
    assert "8.8.8.8" not in fake_nmap.calls()  # never passed to nmap in any tier
    db = tmp_path / "recon_out" / "recon.db"
    assert _rows(db, "select in_scope from hosts where ip = '8.8.8.8'") == [(0,)]  # flagged
    assert not _rows(db, "select 1 from jobs where target = '8.8.8.8'")
    assert "NO" in run_cli(["report"], env, tmp_path).stdout


def test_host_row_outside_current_scope_is_not_scanned(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    """in_scope=True in the DB, but the scope file has since narrowed: the gate still holds."""
    orch = make_orch(SCOPE)
    _seed_discovered(orch, H5, "8.8.4.4")
    summary = asyncio.run(orch.run())
    assert any("8.8.4.4" in n for n in summary.notes)
    assert all("8.8.4.4" not in a for argv in spawn_spy for a in argv)
    with orch.store.session() as s:
        assert s.scalar(select(Job).where(Job.target == "8.8.4.4")) is None


def test_missing_nmap_makes_per_host_suggestions_then_recovers(  # type: ignore[no-untyped-def]
    make_orch, fake_nmap, tmp_path: Path
) -> None:
    no_nmap = make_orch(SCOPE, nmap=False)
    _seed_discovered(no_nmap, H5)
    asyncio.run(no_nmap.run())  # must not crash
    from recon_fw import report as report_mod

    data = report_mod.collect(no_nmap.store)
    [card] = data.hosts
    cmds = [sg.command for sg in card.suggestions]
    assert any("--top-ports 100 -sV" in c and H5 in c for c in cmds)
    assert card.scans["light"] == "skipped"
    assert "waiting on light scan" in card.scans["full"]
    no_nmap.store.close()

    again = make_orch(SCOPE)  # same workdir; nmap now available
    summary = asyncio.run(again.run())
    assert summary.failed == 0 and summary.done == 2
    [card] = report_mod.collect(again.store).hosts
    assert card.suggestions == [] and card.scans == {"light": "done", "full": "done"}
    # 7 open from the light scan + 3 only the full scan sees; 53/udp is open|filtered, not open
    assert len(card.open_services) == 10


def test_sigkill_during_light_scan_then_resume(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    scope = write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    (tmp_path / "cfg.yaml").write_text("max_concurrency: 1\n")
    common = ["--scope", str(scope), "--config", str(tmp_path / "cfg.yaml")]
    db = tmp_path / "recon_out" / "recon.db"
    proc = subprocess.Popen(
        [CONSOLE_SCRIPT, "scan", *common],
        env=fake_nmap.env(hang=H7),  # light scan of .7 hangs; .5's light scan finishes first
        cwd=tmp_path,
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 30
    while H7 not in fake_nmap.calls("light"):
        assert time.time() < deadline, "light scan of .7 never started"
        time.sleep(0.05)
    os.killpg(proc.pid, signal.SIGKILL)
    proc.wait()

    states = {(m, t): st for m, t, st in _rows(db, "select module, target, state from jobs")}
    assert states["discovery", "10.10.1.0/24"] == "done"
    assert states["light", H5] == "done" and states["light", H7] == "running"
    before = _rows(
        db, "select id, module, target, finished, artifact_id from jobs " "where state = 'done'"
    )
    assert len(before) == 2

    assert run_cli(["resume", *common], fake_nmap.env(), tmp_path).returncode == 0
    assert fake_nmap.calls("sn") == ["10.10.1.0/24"]  # discovery never repeated
    light = fake_nmap.calls("light")
    assert light.count(H5) == 1 and light.count(H7) == 2  # only the killed one re-ran
    assert sorted(fake_nmap.calls("full")) == [H5, H7]  # both flagged (nothing was marked closed)
    assert not _rows(db, "select 1 from jobs where state != 'done'")
    for row in before:  # completed jobs untouched
        assert row in _rows(db, "select id, module, target, finished, artifact_id from jobs")


def test_passive_only_cli_runs_no_nmap_at_all(tmp_path: Path, fake_nmap: FakeNmap) -> None:
    write_scope(tmp_path / "scope.yaml", ["10.10.1.0/24"])
    r = run_cli(["scan", "--scope", "scope.yaml", "--passive-only"], fake_nmap.env(), tmp_path)
    assert r.returncode == 0, r.stderr
    assert fake_nmap.invocations() == []
    assert _rows(tmp_path / "recon_out" / "recon.db", "select count(*) from jobs") == [(0,)]


@pytest.mark.parametrize("tier", ["light", "full"])
def test_tier_jobs_are_active_flagged(make_orch, tier: str) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE)
    assert orch.enqueue(tier, H5).active is True
    orch2 = make_orch(SCOPE, passive_only=True)
    from recon_fw.orchestrator import PassiveOnlyViolation

    with pytest.raises(PassiveOnlyViolation):
        orch2.enqueue(tier, H7)
