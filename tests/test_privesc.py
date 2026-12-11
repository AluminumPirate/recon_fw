"""M5: `privesc.yaml` catalog + local-enum pack; the advisor ranks techniques by detected
conditions, quick-win first; nothing executes unless `--privesc-run` is passed (and even then,
this build has no wired execution path at all — see recon_fw/modules/privesc.py)."""

from __future__ import annotations

import asyncio

import pytest

from recon_fw.config import Scope, ScopeError
from recon_fw.modules.privesc import (
    LOCAL_ENUM_SCRIPT,
    PrivescError,
    Technique,
    detect_conditions,
    ingest_local_enum,
    load_catalog,
    parse_local_enum,
    rank,
)
from recon_fw.store import Finding, Host, Job, Loot

SCOPE = Scope(cidrs=["10.10.1.0/24"])
IP = "10.10.1.20"

SAMPLE_TRANSCRIPT = """\
=== whoami ===
msfadmin
=== uname ===
Linux metasploitable 2.6.24-16-server #1 SMP x86_64 GNU/Linux
=== sudo_l ===
User msfadmin may run the following commands:
    (ALL : ALL) ALL
=== suid ===
/usr/bin/nmap
/usr/bin/passwd
=== cron ===
*/5 * * * * root /tmp/cleanup.sh
=== writable ===
/tmp/cleanup.sh
/tmp/other
=== ps ===
root 1 0.0 0.0 init
=== shadow ===
READABLE
"""


# ---- unit: the real seed catalog --------------------------------------------------------------
def test_seed_catalog_loads_quick_win_first_kernel_last() -> None:
    catalog = load_catalog()
    assert [t.id for t in catalog] == [
        "cred_reuse",
        "sudo_misconfig",
        "suid_abuse",
        "cron_hijack",
        "symlink_abuse",
        "udev_netlink",
        "dirtycow",
    ]
    assert catalog[-1].risk == "high"  # dirtycow: riskiest, ranked last


def test_malformed_catalog_raises(tmp_path) -> None:  # type: ignore[no-untyped-def]
    bad = tmp_path / "privesc.yaml"
    bad.write_text("not: {a: mapping}\n")
    with pytest.raises(PrivescError):
        load_catalog(bad)
    bad.write_text("techniques:\n  - {id: x, detect: d, action: a, risk: extreme}\n")
    with pytest.raises(PrivescError):
        load_catalog(bad)


# ---- unit: parsing the local-enum pack transcript ----------------------------------------------
def test_parse_local_enum_splits_every_section() -> None:
    facts = parse_local_enum(SAMPLE_TRANSCRIPT)
    assert facts.whoami == "msfadmin"
    assert "2.6.24" in facts.uname
    assert "(ALL : ALL) ALL" in facts.sudo_l
    assert facts.suid_paths == ["/usr/bin/nmap", "/usr/bin/passwd"]
    assert facts.writable_paths == ["/tmp/cleanup.sh", "/tmp/other"]
    assert facts.shadow_readable is True


def test_parse_local_enum_missing_sections_are_empty_not_an_error() -> None:
    facts = parse_local_enum("=== whoami ===\nroot\n")
    assert facts.whoami == "root"
    assert facts.sudo_l == "" and facts.suid_paths == [] and facts.shadow_readable is False


# ---- unit: detection + ranking ------------------------------------------------------------------
def test_detect_conditions_from_full_transcript_and_kernel() -> None:
    facts = parse_local_enum(SAMPLE_TRANSCRIPT)
    hits = detect_conditions("Linux 2.6.9 - 2.6.33", facts, has_creds=True)
    assert hits.keys() == {
        "cred_reuse",
        "sudo_misconfig",
        "suid_abuse",
        "cron_hijack",
        "udev_netlink",
        "dirtycow",
    }
    assert "nmap" in hits["suid_abuse"]


def test_detect_conditions_empty_when_nothing_matches() -> None:
    assert detect_conditions(None, None, has_creds=False) == {}
    clean = parse_local_enum("=== sudo_l ===\nUser msfadmin may run no commands.\n")
    assert detect_conditions("Linux 5.15.0", clean, has_creds=False) == {}


def test_rank_filters_but_preserves_catalog_order() -> None:
    catalog = load_catalog()
    detected = {"dirtycow": "x", "cred_reuse": "y"}
    ranked = rank(catalog, detected)
    assert [t.id for t, _ in ranked] == ["cred_reuse", "dirtycow"]  # catalog order, not insertion


# ---- acceptance: ranked findings land in the DB; nothing is ever executed ---------------------
def _host(orch, ip: str = IP, os_: str | None = None) -> int:  # type: ignore[no-untyped-def]
    """A host with no open services and its light/full tiers already `done`, so the
    orchestrator's own `_active_wanted()` never re-queues a scan for it (mirrors
    test_exploits.py's `_add_open_service`)."""
    with orch.store.session() as s:
        host = Host(ip=ip, source="test", in_scope=True, os=os_)
        s.add(host)
        s.flush()
        for tier in ("light", "full"):
            s.add(Job(module=tier, target=ip, state="done", active=True))
        hid = host.id
    return hid


def _privesc_findings(orch) -> list[Finding]:  # type: ignore[no-untyped-def]
    with orch.store.session() as s:
        rows = s.query(Finding).filter_by(kind="privesc").order_by(Finding.id).all()
        s.expunge_all()
    return rows


CATALOG = [
    Technique(id="cred_reuse", detect="d1", action="a1", risk="low"),
    Technique(id="udev_netlink", detect="d2", action="a2", risk="medium"),
    Technique(id="dirtycow", detect="d3", action="a3", risk="high"),
]


def test_privesc_job_stores_ranked_findings_never_executes_anything(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, catalog=CATALOG)
    hid = _host(orch, os_="Linux 2.6.9 - 2.6.33")
    with orch.store.session() as s:
        s.add(Loot(host_id=hid, kind="cred", value="msfadmin:msfadmin", source="cred_reuse test"))
    summary = asyncio.run(orch.run())
    assert summary.failed == 0
    findings = _privesc_findings(orch)
    # quick-win first, dirtycow last — exactly the catalog order, never reordered
    assert [f.title for f in findings] == [
        "[low] cred_reuse",
        "[medium] udev_netlink",
        "[high] dirtycow",
    ]
    assert [f.severity for f in findings] == ["low", "medium", "high"]
    for f in findings:
        assert f.command in ("a1", "a2", "a3")  # the catalog's own action text, nothing more
    # Nothing was ever spawned for the privesc job itself (it is a local DB/loot match).
    assert spawn_spy == []
    with orch.store.session() as s:
        job = s.query(Job).filter_by(module="privesc").one()
        assert job.active is False  # never contacts the target


def test_privesc_also_suggests_the_local_enum_pack_and_never_runs_it(make_orch) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, catalog=CATALOG)
    _host(orch)
    asyncio.run(orch.run())
    with orch.store.session() as s:
        sugg = (
            s.query(Finding).filter_by(kind="suggestion", command=LOCAL_ENUM_SCRIPT).one_or_none()
        )
        assert sugg is not None
        assert "recon_fw never runs this itself" in (sugg.detail or "")


def test_empty_catalog_disables_the_advisor_entirely(make_orch) -> None:  # type: ignore[no-untyped-def]
    """Mirrors `rules.lookup`: an empty catalog means no privesc jobs or suggestions at all."""
    orch = make_orch(SCOPE)  # default fixture catalog is []
    _host(orch, os_="Linux 2.6.9 - 2.6.33")
    asyncio.run(orch.run())
    assert _privesc_findings(orch) == []
    with orch.store.session() as s:
        assert s.query(Finding).filter_by(kind="suggestion", command=LOCAL_ENUM_SCRIPT).count() == 0


def test_privesc_run_flag_never_causes_execution_of_any_technique(make_orch, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    """`--privesc-run` is accepted but wired to nothing: with it on or off, the privesc job
    never spawns a subprocess (advisor review: a call-count check alone would miss a technique's
    `action` being run alongside it, so this also checks the findings' commands are untouched)."""
    for privesc_run in (False, True):
        orch = make_orch(SCOPE, catalog=CATALOG, privesc_run=privesc_run)
        hid = _host(orch, ip=f"10.10.1.{30 + int(privesc_run)}", os_="Linux 2.6.9 - 2.6.33")
        asyncio.run(orch.run())
        assert orch.privesc_run == privesc_run  # stored, but...
        assert spawn_spy == []  # ...never acted on
        findings = [f for f in _privesc_findings(orch) if f.host_id == hid]
        assert findings and all(f.command in ("a1", "a2", "a3") for f in findings)


def test_privesc_ingest_stores_loot_and_feeds_the_next_pass(make_orch) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, catalog=CATALOG)
    _host(orch)
    ingest_local_enum(orch.store, SCOPE, IP, SAMPLE_TRANSCRIPT)
    with orch.store.session() as s:
        loot = s.query(Loot).filter_by(kind="file", source="local-enum-pack").one()
        assert "2.6.24" in loot.value
    asyncio.run(orch.run())
    # dirtycow fires from the ingested kernel string (2.6.24 < 4.8), even with no host.os set.
    titles = [f.title for f in _privesc_findings(orch)]
    assert "[high] dirtycow" in titles
    assert "[medium] udev_netlink" in titles


def test_privesc_ingest_refuses_out_of_scope_host(make_orch) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, catalog=CATALOG)
    with pytest.raises(ScopeError):
        ingest_local_enum(orch.store, SCOPE, "203.0.113.9", SAMPLE_TRANSCRIPT)


def test_privesc_ingest_cli_rejects_unknown_host(tmp_path, make_orch) -> None:  # type: ignore[no-untyped-def]
    orch = make_orch(SCOPE, catalog=CATALOG)
    with pytest.raises(PrivescError):
        ingest_local_enum(orch.store, SCOPE, IP, SAMPLE_TRANSCRIPT)  # no such host yet
