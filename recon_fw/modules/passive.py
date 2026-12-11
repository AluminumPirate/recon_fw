"""Passive recon collectors (DESIGN §7.1). Every collector is a job type with `active = False`:
none contacts the target's own hosts (dig asks the resolver, crt.sh/whois are third parties,
dorks are only URLs we build and never fetch), so all of them may run under --passive-only.

Zone transfers (AXFR) and dnsenum/fierce contact the target's nameservers and are NOT jobs here:
AXFR is emitted as a suggested command only (rule 1). Results are normalized into `hosts` /
`findings`; Host.in_scope is decided solely by the scope file (CIDR check on the IP)."""

from __future__ import annotations

import ipaddress
import json
import shlex
from pathlib import Path
from urllib.parse import quote_plus

from sqlalchemy import select
from sqlalchemy.orm import Session

from recon_fw.config import _HOSTNAME_RE, Scope, Settings
from recon_fw.store.models import Finding, Host

DIG_TYPES = ("A", "MX", "NS", "TXT", "SOA")
WHOIS_KEYS = (
    "registrar",
    "registrant organization",
    "registrant org",
    "creation date",
    "registry expiry date",
    "name server",
    "org-name",
    "orgname",
    "netrange",
    "cidr",
    "origin",
    "originas",
)
DORKS = (
    "site:{d}",
    "site:{d} filetype:pdf",
    "site:{d} filetype:xls OR filetype:xlsx OR filetype:doc OR filetype:docx",
    "site:{d} filetype:sql OR filetype:env OR filetype:bak OR filetype:log",
    "site:{d} inurl:admin OR inurl:login OR inurl:portal",
    'site:{d} intitle:"index of"',
    'site:{d} "password" OR "api_key" ext:txt OR ext:cfg',
)


def add_finding(
    session: Session,
    kind: str,
    title: str,
    *,
    detail: str | None = None,
    command: str | None = None,
    host_id: int | None = None,
    severity: str = "info",
) -> bool:
    """Insert unless an identical (kind, title, command) exists. True if a row was added."""
    title = title[:255]
    exists = session.scalar(
        select(Finding.id).where(
            Finding.kind == kind, Finding.title == title, Finding.command == command
        )
    )
    if exists is not None:
        return False
    session.add(
        Finding(
            kind=kind,
            title=title,
            detail=detail,
            command=command,
            host_id=host_id,
            severity=severity,
        )
    )
    session.flush()
    return True


class _PassiveBase:
    """Defaults shared by collectors: one job per scope domain, passive, stdout is the output."""

    module = ""
    tool: str | None = None
    active = False
    safety_tag = "safe"

    def needs_raw(self, settings: Settings) -> bool:
        return False

    def timeout(self, settings: Settings) -> float:
        return settings.passive_timeout + 10  # tool's own cap fires first where it has one

    def seed_targets(self, scope: Scope) -> list[str]:
        return list(scope.domains)

    def output_path(self, artifacts_dir: Path, job_id: int) -> Path:
        return artifacts_dir / f"job-{job_id}-{self.module}.log"  # == the spawn log (stdout)

    def inline_output(self, target: str) -> str | None:
        return None

    def succeeded(self, code: int, out_path: Path) -> bool:
        # An empty answer (NXDOMAIN, no records) is a legitimate result; a non-zero exit is not.
        return code == 0 and out_path.is_file()

    def suggestion(self, target: str, settings: Settings) -> str:
        return shlex.join(self.build_argv(self.tool or "", target, settings, Path("out")))

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, out_path: Path
    ) -> list[str]:
        raise NotImplementedError


# ---- DNS ----------------------------------------------------------------------------------
def parse_dig_answers(text: str) -> list[tuple[str, str, str]]:
    """(name, rtype, rdata) from `dig +noall +answer`. Split by column, never by line number;
    comment/blank/malformed lines are ignored."""
    out: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 5 or line.lstrip().startswith(";") or parts[2].upper() != "IN":
            continue
        out.append((parts[0].rstrip(".").lower(), parts[3].upper(), parts[4].strip()))
    return out


def _record_dns(session: Session, scope: Scope, text: str) -> int:
    n = 0
    for name, rtype, rdata in parse_dig_answers(text):
        if rtype in ("A", "AAAA"):
            try:
                ip = str(ipaddress.ip_address(rdata))
            except ValueError:
                continue
            host = session.scalar(select(Host).where(Host.ip == ip))
            if host is None:
                # in_scope comes from the scope file's CIDRs, never from the name that resolved.
                session.add(Host(ip=ip, hostname=name, source="dns", in_scope=scope.allows(ip)))
                session.flush()
                n += 1
            elif not host.hostname:
                host.hostname = name
        n += add_finding(session, "dns", f"{rtype} {name} {rdata}", detail=rdata)
        if rtype == "NS":
            ns = rdata.rstrip(".").lower()
            domain = name
            if not scope.allows(ns):
                # A third-party nameserver is out of scope: no ready-to-paste command for it.
                add_finding(session, "pruned", ns, detail="out-of-scope nameserver (NS record)")
            elif _HOSTNAME_RE.match(domain):
                # Contacts the nameserver => active. Suggest only; never auto-run (rule 1).
                add_finding(
                    session,
                    "suggestion",
                    f"Try a zone transfer of {domain} from {ns} (active; run manually)",
                    command=shlex.join(["dig", "AXFR", domain, f"@{ns}"]),
                    severity="info",
                )
    return n


class DigHandler(_PassiveBase):
    """A/MX/NS/TXT/SOA for a scope domain in one dig invocation."""

    module = "dig"
    tool = "dig"

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, out_path: Path
    ) -> list[str]:
        argv = [
            tool_path,
            "+noall",
            "+answer",
            "+tries=1",
            f"+time={int(settings.passive_timeout)}",
        ]
        for rtype in DIG_TYPES:
            argv += [target, rtype]
        return argv

    def parse(self, session: Session, out_path: Path, scope: Scope, target: str) -> int:
        return _record_dns(session, scope, out_path.read_text())


class ResolveHandler(_PassiveBase):
    """A record lookup for one subdomain a collector found. Planned from the DB, not seeded."""

    module = "resolve"
    tool = "dig"

    def seed_targets(self, scope: Scope) -> list[str]:
        return []

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, out_path: Path
    ) -> list[str]:
        return [
            tool_path,
            "+noall",
            "+answer",
            "+tries=1",
            f"+time={int(settings.passive_timeout)}",
            target,
            "A",
        ]

    def parse(self, session: Session, out_path: Path, scope: Scope, target: str) -> int:
        return _record_dns(session, scope, out_path.read_text())


# ---- crt.sh -------------------------------------------------------------------------------
def parse_crtsh(text: str) -> set[str]:
    """Distinct lower-cased names from crt.sh JSON (`name_value` is newline-separated SANs)."""
    names: set[str] = set()
    for entry in json.loads(text) if text.strip() else []:
        if not isinstance(entry, dict):
            continue
        for key in ("name_value", "common_name"):
            for raw in str(entry.get(key) or "").splitlines():
                name = raw.strip().lower().removeprefix("*.").rstrip(".")
                if name:
                    names.add(name)
    return names


class CrtshHandler(_PassiveBase):
    module = "crtsh"
    tool = "curl"

    def output_path(self, artifacts_dir: Path, job_id: int) -> Path:
        return artifacts_dir / f"job-{job_id}-{self.module}.json"

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, out_path: Path
    ) -> list[str]:
        return [
            tool_path,
            "-sS",
            "--fail",
            "--max-time",
            str(int(settings.passive_timeout)),
            "-o",
            str(out_path),
            f"https://crt.sh/?q=%25.{target}&output=json",
        ]

    def succeeded(self, code: int, out_path: Path) -> bool:
        return code == 0 and out_path.is_file()

    def parse(self, session: Session, out_path: Path, scope: Scope, target: str) -> int:
        n = 0
        for name in sorted(parse_crtsh(out_path.read_text())):
            if scope.allows(name):
                n += add_finding(session, "subdomain", name, detail="crt.sh")
            else:  # SAN names for other orgs share certs; keep as data, flagged, never queued
                add_finding(session, "pruned", name, detail="out of scope (crt.sh)")
        return n


# ---- whois --------------------------------------------------------------------------------
class WhoisHandler(_PassiveBase):
    module = "whois"
    tool = "whois"

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, out_path: Path
    ) -> list[str]:
        return [tool_path, target]

    def succeeded(self, code: int, out_path: Path) -> bool:
        return code == 0 and out_path.is_file() and out_path.stat().st_size > 0

    def parse(self, session: Session, out_path: Path, scope: Scope, target: str) -> int:
        keep: list[str] = []
        for line in out_path.read_text(errors="replace").splitlines():
            key, sep, value = line.partition(":")
            if sep and value.strip() and key.strip().lower() in WHOIS_KEYS:
                keep.append(f"{key.strip()}: {value.strip()}")
        if not keep:
            return 0
        title = f"whois {target}"
        existing = session.scalar(
            select(Finding).where(Finding.kind == "whois", Finding.title == title)
        )
        detail = "\n".join(dict.fromkeys(keep))
        if existing is None:
            add_finding(session, "whois", title, detail=detail)
            return 1
        existing.detail = detail
        return 0


# ---- dorks --------------------------------------------------------------------------------
class DorksHandler(_PassiveBase):
    """Builds search URLs only. Nothing is fetched or scraped: they are suggestions to open in
    a browser. No subprocess, but still a job row so it resumes like every other collector."""

    module = "dorks"
    tool = None

    def output_path(self, artifacts_dir: Path, job_id: int) -> Path:
        return artifacts_dir / f"job-{job_id}-{self.module}.txt"

    def inline_output(self, target: str) -> str | None:
        return "".join(
            f"{q}\thttps://www.google.com/search?q={quote_plus(q)}\n"
            for q in (d.format(d=target) for d in DORKS)
        )

    def suggestion(self, target: str, settings: Settings) -> str:
        return ""

    def parse(self, session: Session, out_path: Path, scope: Scope, target: str) -> int:
        n = 0
        for line in out_path.read_text().splitlines():
            query, _, url = line.partition("\t")
            if url:
                n += add_finding(session, "dork", query, command=url)
        return n
