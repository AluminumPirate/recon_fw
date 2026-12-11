"""M3: services.yaml drives enumeration. `safe` actions auto-run; `active`/`intrusive` are only
suggestions; a new service needs a YAML edit and no code; scope / --passive-only / resume hold."""

from __future__ import annotations

import asyncio
import json
import stat
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from recon_fw.config import Scope, ScopeViolation, Settings
from recon_fw.modules.enumerate import (
    EnumError,
    RulesError,
    ServiceCtx,
    load_rules,
    make_target,
    render_argv,
)
from recon_fw.orchestrator import Orchestrator, PassiveOnlyViolation
from recon_fw.store import Finding, Host, Job, Service

SCOPE = Scope(cidrs=["10.10.1.0/24"])
IP = "10.10.1.20"

FAKE_TOOL = textwrap.dedent("""\
    #!@PYTHON@
    import json, os, sys
    with open(os.environ["FAKE_ENUM_LOG"], "a") as f:
        f.write(json.dumps({"tool": os.path.basename(sys.argv[0]), "argv": sys.argv[1:]}) + "\\n")
    if "--json" in sys.argv[1:]:  # the M4 `exploit` job's searchsploit --json query
        print(json.dumps({"RESULTS_EXPLOIT": []}))
    else:
        print("output of", os.path.basename(sys.argv[0]), *sys.argv[1:])
    """)

RULES = """\
lookup: false
ftp:
  ports: [21]
  actions:
    - {tag: safe, cmd: "faketool --ftp {ip} {port}"}
    - {tag: active, cmd: "activetool --brute {ip}"}
    - {tag: intrusive, cmd: "intrusivetool {ip}:{port}"}
"""


class Env:
    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.root = root
        self.bin = root / "enumbin"
        self.bin.mkdir()
        self.log = root / "enum.log"
        self.log.touch()
        monkeypatch.setenv("FAKE_ENUM_LOG", str(self.log))
        for name in ("faketool", "activetool", "intrusivetool", "searchsploit", "gopherscan"):
            exe = self.bin / name
            exe.write_text(FAKE_TOOL.replace("@PYTHON@", sys.executable))
            exe.chmod(exe.stat().st_mode | stat.S_IXUSR)

    def tools(self, *names: str) -> dict[str, str | None]:
        return {n: str(self.bin / n) for n in names}

    def calls(self, tool: str | None = None) -> list[dict[str, Any]]:
        rows = [json.loads(ln) for ln in self.log.read_text().splitlines() if ln]
        return [r for r in rows if tool in (None, r["tool"])]

    def rules_file(self, text: str) -> Path:
        p = self.root / "services.yaml"
        p.write_text(text)
        return p


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Env:
    return Env(tmp_path, monkeypatch)


def _orch(make_orch: Callable[..., Orchestrator], env: Env, rules: str, **kw: Any) -> Orchestrator:
    return make_orch(
        kw.pop("scope", SCOPE),
        rules=load_rules(env.rules_file(rules)),
        extra_tools=kw.pop("tools", env.tools("faketool", "activetool", "intrusivetool")),
        **kw,
    )


def _add_service(
    orch: Orchestrator,
    port: int,
    *,
    ip: str = IP,
    name: str = "ftp",
    product: str = "vsftpd",
    version: str = "2.3.4",
    in_scope: bool = True,
    state: str = "open",
) -> None:
    with orch.store.session() as s:
        host = s.query(Host).filter_by(ip=ip).one_or_none()
        if host is None:
            host = Host(ip=ip, source="test", in_scope=in_scope)
            s.add(host)
            s.flush()
            # The scan tiers already ran (done), so only enumeration is left for the planner.
            for tier in ("light", "full"):
                s.add(Job(module=tier, target=ip, state="done", active=True))
        s.add(
            Service(
                host_id=host.id,
                port=port,
                proto="tcp",
                name=name,
                product=product,
                version=version,
                state=state,
            )
        )


def _jobs(orch: Orchestrator, module: str | None = None) -> list[Job]:
    with orch.store.session() as s:
        rows = s.query(Job).all()
        s.expunge_all()
    return [j for j in rows if module in (None, j.module)]


def _findings(orch: Orchestrator, kind: str) -> list[Finding]:
    with orch.store.session() as s:
        rows = s.query(Finding).filter_by(kind=kind).all()
        s.expunge_all()
    return rows


# ---- acceptance: safe auto-runs, the rest are suggestions only -------------------------------
def test_safe_runs_and_active_intrusive_are_suggestions_only(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    orch = _orch(make_orch, env, RULES)
    _add_service(orch, 21)
    summary = asyncio.run(orch.run())
    assert summary.failed == 0
    assert [c["tool"] for c in env.calls()] == ["faketool"]  # activetool/intrusivetool NEVER run
    assert env.calls()[0]["argv"] == ["--ftp", IP, "21"]
    assert len(_jobs(orch, "enum")) == 1  # only the safe action became a job
    sugg = {f.command: f.title for f in _findings(orch, "suggestion")}
    assert f"activetool --brute {IP}" in sugg and f"intrusivetool {IP}:21" in sugg
    assert any(t.startswith("[active]") for t in sugg.values())
    assert any(t.startswith("[intrusive]") for t in sugg.values())
    out = _findings(orch, "enum")
    assert len(out) == 1 and "output of faketool" in (out[0].detail or "")


def test_new_service_needs_only_a_yaml_edit(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    """M3 acceptance: add a service by editing YAML only; already-done work is not redone."""
    orch = _orch(make_orch, env, RULES)
    _add_service(orch, 21)
    _add_service(orch, 70, name="gopher", product="", version="")
    asyncio.run(orch.run())
    assert [c["tool"] for c in env.calls()] == ["faketool"]  # gopher has no rule yet
    gopher = (
        RULES
        + 'gopher:\n  ports: [70]\n  actions:\n    - {tag: safe, cmd: "gopherscan {ip} {port}"}\n'
    )
    orch2 = _orch(make_orch, env, gopher, tools=env.tools("faketool", "gopherscan"))
    asyncio.run(orch2.run())
    tools = [c["tool"] for c in env.calls()]
    assert tools == ["faketool", "gopherscan"]  # new rule ran; the done ftp job was skipped
    assert env.calls("gopherscan")[0]["argv"] == [IP, "70"]


def test_packaged_services_yaml_is_valid_and_matches_by_port_and_name() -> None:
    rules = load_rules()
    assert {"ftp", "ssh", "smtp", "http", "smb", "snmp", "rpc", "mysql"} <= set(rules.rules)
    assert {a.tag for r in rules.rules.values() for a in r.actions} == {
        "safe",
        "active",
        "intrusive",
    }
    assert rules.matching(8180, None) and rules.matching(2121, "ftp")
    assert not rules.matching(31337, "weird")


@pytest.mark.parametrize(
    "bad",
    [
        "ftp:\n  ports: [21]\n  actions:\n    - {tag: yolo, cmd: 'x {ip}'}\n",
        "ftp:\n  ports: [21]\n  actions:\n    - {tag: safe, cmd: 'x {nope}'}\n",
        "ftp:\n  ports: [21]\n  actions:\n    - {tag: safe, cmd: ''}\n",
        "- not a mapping\n",
    ],
)
def test_invalid_rules_are_rejected(env: Env, bad: str) -> None:
    with pytest.raises(RulesError):
        load_rules(env.rules_file(bad))


# ---- scope is law ---------------------------------------------------------------------------
def test_out_of_scope_host_gets_no_jobs_and_no_tool_runs(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    orch = _orch(make_orch, env, RULES)
    _add_service(orch, 21, ip="203.0.113.7", in_scope=False)
    asyncio.run(orch.run())
    assert _jobs(orch, "enum") == [] and env.calls() == []
    assert _findings(orch, "suggestion") == []


def test_enqueue_rejects_out_of_scope_and_malformed_targets(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    orch = _orch(make_orch, env, RULES)
    with pytest.raises(ScopeViolation):
        orch.enqueue("enum", make_target("8.8.8.8", 21, "tcp", "abc"))
    with pytest.raises(ScopeViolation):
        orch.enqueue("enum", "not-a-target")


def test_tampered_enum_row_is_skipped_not_spawned(make_orch, env, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    orch = _orch(make_orch, env, RULES)
    with orch.store.session() as s:
        s.add(Job(module="enum", target=make_target("8.8.8.8", 21, "tcp", "abc"), active=True))
    summary = asyncio.run(orch.run())
    assert summary.skipped == 1 and env.calls() == []
    assert not [a for a in spawn_spy if "faketool" in a[0]]


# ---- --passive-only -------------------------------------------------------------------------
def test_passive_only_creates_no_enum_job(make_orch, env, spawn_spy) -> None:  # type: ignore[no-untyped-def]
    orch = _orch(make_orch, env, RULES, passive_only=True)
    _add_service(orch, 21)
    asyncio.run(orch.run())
    assert not [j for j in _jobs(orch) if j.module in ("enum", "lookup")]
    assert env.calls() == [] and spawn_spy == []
    with pytest.raises(PassiveOnlyViolation):
        orch.enqueue("enum", make_target(IP, 21, "tcp", "abc"))


# ---- rule 6: missing tool -> suggestion; resume ---------------------------------------------
def test_missing_tool_degrades_to_suggestion_then_recovers(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    orch = _orch(make_orch, env, RULES, tools={})  # faketool absent
    _add_service(orch, 21)
    summary = asyncio.run(orch.run())
    assert summary.skipped == 1 and summary.failed == 0
    assert any("faketool not installed" in f.title for f in _findings(orch, "suggestion"))
    orch2 = _orch(make_orch, env, RULES)  # tool installed now: skipped job is retried
    asyncio.run(orch2.run())
    assert [c["tool"] for c in env.calls()] == ["faketool"]
    assert not any("not installed" in f.title for f in _findings(orch2, "suggestion"))


def test_done_enum_job_is_not_rerun(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    orch = _orch(make_orch, env, RULES)
    _add_service(orch, 21)
    asyncio.run(orch.run())
    asyncio.run(_orch(make_orch, env, RULES).run())
    assert len(env.calls("faketool")) == 1
    assert len(_findings(orch, "enum")) == 1  # parse is idempotent too


# ---- safety of command construction ---------------------------------------------------------
def test_banner_cannot_inject_a_flag_or_a_shell(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    rules = (
        "lookup: false\nftp:\n  ports: [21]\n  actions:\n"
        "    - {tag: safe, cmd: 'faketool {product}'}\n"
    )
    orch = _orch(make_orch, env, rules)
    _add_service(orch, 21, product="-oN /tmp/pwned")
    summary = asyncio.run(orch.run())
    assert summary.failed == 1 and env.calls() == []
    # shell metacharacters stay inside ONE argv token, never interpreted
    ctx = ServiceCtx(IP, 21, "tcp", "ftp", "a; rm -rf / $(id)", "1")
    act = load_rules(env.rules_file(rules)).rules["ftp"].actions[0]
    assert render_argv(act, ctx, Settings(), "/bin/faketool") == [
        "/bin/faketool",
        "a; rm -rf / $(id)",
    ]
    with pytest.raises(EnumError):
        render_argv(act, ServiceCtx(IP, 21, "tcp", "ftp", "-x", ""), Settings(), "t")


def test_rule_driven_nmap_gets_politeness_flags(env: Env) -> None:
    act = load_rules().rules["ftp"].actions[0]
    argv = render_argv(act, ServiceCtx(IP, 21, "tcp", "ftp", "", ""), Settings(max_rate=7), "nmap")
    assert argv[:4] == ["nmap", "-T3", "--max-rate", "7"] and argv[-1] == IP


# ---- searchsploit lookup + report -----------------------------------------------------------
def test_searchsploit_lookup_is_local_and_non_active(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    orch = _orch(
        make_orch, env, "ftp:\n  ports: [21]\n  actions: []\n", tools=env.tools("searchsploit")
    )
    _add_service(orch, 21, product="vsftpd", version="2.3.4 extra")
    asyncio.run(orch.run())
    (job,) = _jobs(orch, "lookup")
    assert job.active is False and job.state == "done"
    # M4 also plans an `exploit` job against the same local tool; pick out the plain-dump call.
    calls = env.calls("searchsploit")
    lookup_calls = [c["argv"] for c in calls if "--json" not in c["argv"]]
    assert lookup_calls == [["--disable-colour", "vsftpd", "2.3.4"]]
    assert len(_findings(orch, "lookup")) == 1
    (exploit_job,) = _jobs(orch, "exploit")
    assert exploit_job.active is False and exploit_job.state == "done"


def test_report_shows_enumeration_per_host(make_orch, env) -> None:  # type: ignore[no-untyped-def]
    from recon_fw import report as report_mod

    orch = _orch(make_orch, env, RULES)
    _add_service(orch, 21)
    asyncio.run(orch.run())
    data = report_mod.collect(orch.store)
    (card,) = data.hosts
    assert card.enumeration and "output of faketool" in card.enumeration[0].output
    assert "faketool" in report_mod.render(data, "md")
    assert "faketool" in report_mod.render(data, "html")
    assert any("activetool" in s.command for s in card.suggestions)
