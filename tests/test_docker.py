"""Static checks on the Kali image (no docker build here): non-root, tools, safe capability."""

from __future__ import annotations

import re
from pathlib import Path

from recon_fw.modules.enumerate import load_rules
from recon_fw.tools import KNOWN_TOOLS

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = (ROOT / "Dockerfile").read_text()
# tool binary -> apt package, where they differ
APT = {
    "dig": "bind9-dnsutils",
    "snmp-check": "snmpcheck",
    "searchsploit": "exploitdb",
    "msfconsole": "metasploit-framework",
    "rpcclient": "smbclient",
    "rpcinfo": "rpcbind",
}


def test_runs_as_non_root() -> None:
    users = re.findall(r"^USER\s+(\S+)", DOCKERFILE, re.M)
    assert users and users[-1] not in ("root", "0")


def test_every_tool_is_installed() -> None:
    tools = set(KNOWN_TOOLS) | load_rules(ROOT / "recon_fw" / "modules" / "services.yaml").tools()
    for t in tools:
        assert re.search(rf"\b{re.escape(APT.get(t, t))}\b", DOCKERFILE), t


def test_nmap_gets_only_cap_net_raw() -> None:
    caps = re.findall(r"^RUN setcap\s+(\S+)", DOCKERFILE, re.M)
    assert caps == ["cap_net_raw+eip"]
    assert "NMAP_PRIVILEGED=1" in DOCKERFILE


def test_dockerignore_excludes_state() -> None:
    ignored = (ROOT / ".dockerignore").read_text().split()
    assert {"recon_out", ".venv"} <= set(ignored)
