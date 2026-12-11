"""Shared fixtures: a fake `nmap` on PATH, a subprocess spy, and CLI helpers."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import subprocess
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from recon_fw.config import Scope, Settings
from recon_fw.modules.enumerate import Rules
from recon_fw.modules.privesc import Technique
from recon_fw.orchestrator import Orchestrator
from recon_fw.store import Store
from recon_fw.tools import ToolRegistry

CONSOLE_SCRIPT = str(Path(sys.executable).parent / "recon_fw")

FIXTURES = Path(__file__).parent / "fixtures"
# Fake nmap. Branches on the tier flags (-sn / --top-ports / -p-), logs one JSON line per call
# (full argv), and serves the schema-accurate fixtures re-addressed to the requested target.
# Discovery XML is modelled on real `nmap -sn -oX`: a down host and a MAC listed BEFORE the ipv4.
FAKE_NMAP = textwrap.dedent('''\
    #!@PYTHON@
    import ipaddress, json, os, sys, time

    args = sys.argv[1:]
    target = args[-1]
    xml_path = args[args.index("-oX") + 1]
    mode = "sn" if "-sn" in args else "full" if "-p-" in args else "light"
    with open(os.environ["FAKE_NMAP_LOG"], "a") as f:
        f.write(json.dumps({"mode": mode, "target": target, "argv": args}) + "\\n")
    if target == os.environ.get("FAKE_NMAP_HANG"):
        time.sleep(3600)
    if mode == "sn":
        base = ipaddress.ip_network(target).network_address
        up, down, mac_first = base + 5, base + 6, base + 7
        xml = f"""<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" args="nmap -sn {target}" start="1" version="7.94">
    <host><status state="up" reason="syn-ack"/><address addr="{up}" addrtype="ipv4"/>
    <hostnames><hostname name="meta{int(up) % 256}.lab" type="PTR"/></hostnames></host>
    <host><status state="down" reason="no-response"/>
    <address addr="{down}" addrtype="ipv4"/></host>
    <host><status state="up" reason="arp-response"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Test"/>
    <address addr="{mac_first}" addrtype="ipv4"/><hostnames/></host>
    <runstats><finished time="2"/><hosts up="2" down="1" total="3"/></runstats>
    </nmaprun>"""
        # FAKE_NMAP_EXTRA_HOST: an out-of-scope host that a (buggy/hostile) discovery reports
        extra = os.environ.get("FAKE_NMAP_EXTRA_HOST")
        if extra:
            xml = xml.replace(
                "<runstats>",
                f'<host><status state="up" reason="syn-ack"/>'
                f'<address addr="{extra}" addrtype="ipv4"/></host><runstats>',
            )
    else:
        closed = os.environ.get("FAKE_NMAP_CLOSED", "").split(",")
        name = "nmap_sv_full.xml" if mode == "full" else (
            "nmap_sv_light_closed.xml" if target in closed else "nmap_sv_light.xml")
        xml = open(os.path.join(os.environ["FAKE_NMAP_FIXTURES"], name)).read()
        xml = xml.replace("192.168.56.101", target)
    with open(xml_path, "w") as f:
        f.write(xml)
    ''')


# Fake dig / curl / whois: log argv as one JSON line, then emit canned output. No real network.
# crt.sh returns in-scope names, an out-of-scope SAN, and a wildcard; dig resolves every name
# to 10.10.1.20 (in a CIDR scope) unless it is `outside.example.com` (203.0.113.9).
FAKE_PASSIVE = textwrap.dedent("""\
    #!@PYTHON@
    import json, os, sys

    tool = os.path.basename(sys.argv[0])
    args = sys.argv[1:]
    with open(os.environ["FAKE_PASSIVE_LOG"], "a") as f:
        f.write(json.dumps({"tool": tool, "argv": args}) + "\\n")
    if tool == "dig":
        names = [a for a in args if not a.startswith(("+", "@")) and a not in
                 ("A", "MX", "NS", "TXT", "SOA")]
        name = names[0]
        ip = "203.0.113.9" if name.startswith("outside") else "10.10.1.20"
        print(f"{name}. 300 IN A {ip}")
        if "NS" in args:
            print(f"{name}. 300 IN NS ns1.{name}.")
            print(f"{name}. 300 IN NS ns.provider.net.")
            print(f"{name}. 300 IN MX 10 mail.{name}.")
            print(f'{name}. 300 IN TXT "v=spf1 [all]"')
            print("; comment line")
    elif tool == "curl":
        out = args[args.index("-o") + 1]
        names = ["a.lab.test", "b.lab.test\\nc.lab.test", "*.d.lab.test", "outside.example.com"]
        with open(out, "w") as f:
            json.dump([{"name_value": n, "common_name": "x"} for n in names], f)
    elif tool == "whois":
        print("Domain Name: LAB.TEST\\nRegistrar: Lab Registrar\\nName Server: ns1.lab.test")
        print("Junk: ignored")
    """)


class FakePassive:
    TOOLS = ("dig", "curl", "whois")

    def __init__(self, root: Path) -> None:
        self.bin_dir = root / "fakepassive"
        self.bin_dir.mkdir()
        for name in self.TOOLS:
            exe = self.bin_dir / name
            exe.write_text(FAKE_PASSIVE.replace("@PYTHON@", sys.executable))
            exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        self.log = root / "passive_invocations.log"
        self.log.touch()

    def registry(self) -> dict[str, str | None]:
        return {n: str(self.bin_dir / n) for n in self.TOOLS}

    def invocations(self, tool: str | None = None) -> list[dict[str, Any]]:
        rows = [json.loads(ln) for ln in self.log.read_text().splitlines() if ln]
        return [r for r in rows if tool in (None, r["tool"])]

    def env(self, base: dict[str, str]) -> dict[str, str]:
        env = dict(base)
        env["PATH"] = str(self.bin_dir) + os.pathsep + env["PATH"]
        env["FAKE_PASSIVE_LOG"] = str(self.log)
        return env


@pytest.fixture
def fake_passive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakePassive:
    f = FakePassive(tmp_path)
    monkeypatch.setenv("FAKE_PASSIVE_LOG", str(f.log))
    return f


class FakeNmap:
    def __init__(self, root: Path) -> None:
        self.bin_dir = root / "fakebin"
        self.bin_dir.mkdir()
        exe = self.bin_dir / "nmap"
        exe.write_text(FAKE_NMAP.replace("@PYTHON@", sys.executable))
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        self.log = root / "nmap_invocations.log"
        self.log.touch()

    @property
    def path(self) -> str:
        return str(self.bin_dir / "nmap")

    def invocations(self) -> list[dict[str, Any]]:
        return [json.loads(ln) for ln in self.log.read_text().splitlines() if ln]

    def calls(self, mode: str | None = None) -> list[str]:
        """Targets nmap was invoked with, optionally only for one tier (sn | light | full)."""
        return [i["target"] for i in self.invocations() if mode in (None, i["mode"])]

    def env(
        self, hang: str | None = None, closed: str | None = None, extra_host: str | None = None
    ) -> dict[str, str]:
        env = dict(os.environ)
        env["PATH"] = str(self.bin_dir) + os.pathsep + env.get("PATH", "")
        env["FAKE_NMAP_LOG"] = str(self.log)
        env["FAKE_NMAP_FIXTURES"] = str(FIXTURES)
        env["COLUMNS"] = "200"
        env["RECON_FW_SERVICES"] = str(FIXTURES / "services_none.yaml")
        for k in ("FAKE_NMAP_HANG", "FAKE_NMAP_CLOSED", "FAKE_NMAP_EXTRA_HOST"):
            env.pop(k, None)
        if hang:
            env["FAKE_NMAP_HANG"] = hang
        if closed:
            env["FAKE_NMAP_CLOSED"] = closed
        if extra_host:
            env["FAKE_NMAP_EXTRA_HOST"] = extra_host
        return env


@pytest.fixture
def fake_nmap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeNmap:
    f = FakeNmap(tmp_path)
    monkeypatch.setenv("FAKE_NMAP_LOG", str(f.log))
    monkeypatch.setenv("FAKE_NMAP_FIXTURES", str(FIXTURES))
    monkeypatch.delenv("FAKE_NMAP_HANG", raising=False)
    return f


# Fake searchsploit: logs the query, replies with zero candidates by default so M4's `exploit`
# job (planned for every open, in-scope service with a product — DESIGN §7.4) runs to completion
# instead of being reported "skipped: tool missing" in tests that predate M4.
FAKE_SEARCHSPLOIT = textwrap.dedent("""\
    #!@PYTHON@
    import json, os, sys
    with open(os.environ["FAKE_SPLOIT_LOG"], "a") as f:
        f.write(json.dumps({"tool": "searchsploit", "argv": sys.argv[1:]}) + "\\n")
    print(json.dumps({"SEARCH": " ".join(sys.argv[1:]), "RESULTS_EXPLOIT": []}))
    """)


class FakeSearchsploit:
    def __init__(self, root: Path) -> None:
        self.bin_dir = root / "fakesploit"
        self.bin_dir.mkdir()
        exe = self.bin_dir / "searchsploit"
        exe.write_text(FAKE_SEARCHSPLOIT.replace("@PYTHON@", sys.executable))
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        self.log = root / "searchsploit_invocations.log"
        self.log.touch()

    @property
    def path(self) -> str:
        return str(self.bin_dir / "searchsploit")

    def invocations(self) -> list[dict[str, Any]]:
        return [json.loads(ln) for ln in self.log.read_text().splitlines() if ln]


@pytest.fixture
def fake_searchsploit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeSearchsploit:
    f = FakeSearchsploit(tmp_path)
    monkeypatch.setenv("FAKE_SPLOIT_LOG", str(f.log))
    return f


@pytest.fixture
def spawn_spy(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Spy on asyncio.create_subprocess_exec itself (below our own spawn() wrapper)."""
    calls: list[list[str]] = []
    real = asyncio.create_subprocess_exec

    async def spy(*argv: str, **kw: object):  # type: ignore[no-untyped-def]
        calls.append([str(a) for a in argv])
        return await real(*argv, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    return calls


@pytest.fixture
def make_orch(
    tmp_path: Path, fake_nmap: FakeNmap, fake_searchsploit: FakeSearchsploit
) -> Callable[..., Orchestrator]:
    def _make(
        scope: Scope,
        *,
        passive_only: bool = False,
        exploit_run: bool = False,
        privesc_run: bool = False,
        nmap: bool = True,
        extra_tools: dict[str, str | None] | None = None,
        rules: Rules | None = None,
        catalog: list[Technique] | None = None,
        **overrides: Any,
    ) -> Orchestrator:
        settings = Settings(workdir=tmp_path / "work", max_concurrency=1, **overrides)
        tools = ToolRegistry(
            {
                "nmap": fake_nmap.path if nmap else None,
                "searchsploit": fake_searchsploit.path,
                **(extra_tools or {}),
            }
        )
        return Orchestrator(
            Store(settings.db_path),
            scope,
            settings,
            tools,
            passive_only=passive_only,
            exploit_run=exploit_run,
            privesc_run=privesc_run,
            # M0-M2 tests predate enumeration: default to no rules and no lookup.
            rules=rules if rules is not None else Rules({}, lookup=False),
            # Tests predating M5 default to an empty catalog: no privesc jobs/suggestions.
            catalog=catalog if catalog is not None else [],
        )

    return _make


def write_scope(
    path: Path, cidrs: list[str] | None = None, domains: list[str] | None = None
) -> Path:
    lines = ["cidrs:"] + [f"  - {c}" for c in cidrs or []]
    if domains:
        lines += ["domains:"] + [f"  - {d}" for d in domains]
    path.write_text("\n".join(lines) + "\n")
    return path


def run_cli(args: list[str], env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [CONSOLE_SCRIPT, *args], env=env, cwd=cwd, capture_output=True, text=True, timeout=60
    )
