"""Active scanning: tiered nmap (discovery -> light -> full). Every tier writes `-oX` and is
parsed by attribute (never by element position) into `hosts` / `services`."""

from __future__ import annotations

import ipaddress
import shlex
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from recon_fw.config import Scope, Settings
from recon_fw.store.models import Host, Service


@dataclass(frozen=True)
class ParsedHost:
    ip: str
    hostname: str | None = None
    mac: str | None = None
    mac_vendor: str | None = None


def _clean(value: str | None) -> str | None:
    value = (value or "").strip()
    return value or None


def host_addresses(host_el: ET.Element) -> tuple[str | None, str | None, str | None]:
    """(ip, mac, mac_vendor) of one nmap <host>, chosen by each <address>'s `addrtype`
    attribute and never by element order: nmap lists ipv4/mac in either order."""
    by_type: dict[str, ET.Element] = {}
    for a in host_el.findall("address"):
        addrtype, addr = a.get("addrtype"), _clean(a.get("addr"))
        if addrtype and addr and addrtype not in by_type:
            by_type[addrtype] = a
    ip_el = by_type.get("ipv4") if "ipv4" in by_type else by_type.get("ipv6")
    mac_el = by_type.get("mac")
    return (
        _clean(ip_el.get("addr")) if ip_el is not None else None,
        _clean(mac_el.get("addr")) if mac_el is not None else None,
        _clean(mac_el.get("vendor")) if mac_el is not None else None,
    )


def _hostname(host_el: ET.Element) -> str | None:
    """Prefer the DNS PTR name, then any name, by the `type` attribute (not position)."""
    names = [(h.get("type"), _clean(h.get("name"))) for h in host_el.findall("hostnames/hostname")]
    for wanted in ("PTR", None):
        for typ, name in names:
            if name and (wanted is None or typ == wanted):
                return name
    return None


def is_up(host_el: ET.Element) -> bool:
    status = host_el.find("status")
    return status is not None and status.get("state") == "up"


def parse_nmap_hosts(xml_text: str) -> list[ParsedHost]:
    """Live hosts from `nmap -oX`: status 'up' with an IP address (a MAC alone is not a host)."""
    root = ET.fromstring(xml_text)
    hosts: list[ParsedHost] = []
    for h in root.iter("host"):
        if not is_up(h):
            continue
        ip, mac, vendor = host_addresses(h)
        if ip:
            hosts.append(ParsedHost(ip, _hostname(h), mac, vendor))
    return hosts


@dataclass(frozen=True)
class ParsedService:
    port: int
    proto: str
    state: str
    name: str | None = None
    product: str | None = None
    version: str | None = None


@dataclass(frozen=True)
class ParsedScan:
    ip: str
    services: tuple[ParsedService, ...] = ()
    os: str | None = None


def _parse_service(port_el: ET.Element) -> ParsedService | None:
    """One <port>. Child lookup is by tag name, so <service> may precede <state>; a port with
    no <service> (or none of product/version) is still recorded with just its state."""
    try:
        port = int(port_el.get("portid", ""))
    except ValueError:
        return None
    proto = _clean(port_el.get("protocol"))
    state_el = port_el.find("state")
    state = _clean(state_el.get("state")) if state_el is not None else None
    if proto is None or state is None:
        return None
    svc = port_el.find("service")
    get = (lambda k: _clean(svc.get(k))) if svc is not None else (lambda k: None)
    return ParsedService(port, proto, state, get("name"), get("product"), get("version"))


def _best_os(host_el: ET.Element) -> str | None:
    """OS guess with the highest `accuracy` attribute (not simply the first <osmatch>)."""
    best: tuple[int, str] | None = None
    for m in host_el.findall("os/osmatch"):
        name = _clean(m.get("name"))
        try:
            acc = int(m.get("accuracy", "0"))
        except ValueError:
            acc = 0
        if name and (best is None or acc > best[0]):
            best = (acc, name)
    return best[1] if best else None


def parse_nmap_scan(xml_text: str) -> list[ParsedScan]:
    """Per-host port/service results from a `-sV` / `-p-` XML. Only hosts with status 'up'."""
    root = ET.fromstring(xml_text)
    out: list[ParsedScan] = []
    for h in root.iter("host"):
        if not is_up(h):
            continue
        ip, _mac, _vendor = host_addresses(h)
        if not ip:
            continue
        services = tuple(sv for p in h.findall("ports/port") if (sv := _parse_service(p)))
        out.append(ParsedScan(ip, services, _best_os(h)))
    return out


def same_ip(a: str, b: str) -> bool:
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return False


class _NmapOutput:
    """Output contract shared by every nmap tier: `-oX <file>`, success = exit 0 + the file."""

    module = ""

    def output_path(self, artifacts_dir: Path, job_id: int) -> Path:
        return artifacts_dir / f"job-{job_id}-{self.module}.xml"

    def inline_output(self, target: str) -> str | None:
        return None  # always a real subprocess

    def succeeded(self, code: int, out_path: Path) -> bool:
        return code == 0 and out_path.is_file()


class DiscoveryHandler(_NmapOutput):
    """nmap -sn host discovery. Touches the network, so `active` is True regardless of the
    'safe' tag (safe = may auto-run; active = contacts the target, banned by --passive-only)."""

    module = "discovery"
    tool = "nmap"
    active = True
    safety_tag = "safe"

    def needs_raw(self, settings: Settings) -> bool:
        return True  # sudo_prefix applies if configured; default is unprivileged

    def timeout(self, settings: Settings) -> float:
        return settings.tool_timeout

    def seed_targets(self, scope: Scope) -> list[str]:
        return [str(c) for c in scope.cidrs]

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, xml_path: Path
    ) -> list[str]:
        return [
            tool_path,
            "-sn",
            f"-T{settings.nmap_timing}",
            "--max-rate",
            str(settings.max_rate),
            "-oX",
            str(xml_path),
            target,
        ]

    def suggestion(self, target: str, settings: Settings) -> str:
        argv = self.build_argv("nmap", target, settings, Path("discovery.xml"))
        return shlex.join(argv)

    def parse(self, session: Session, xml_path: Path, scope: Scope, target: str) -> int:
        """Upsert live hosts. Idempotent: reparsing the same XML adds nothing."""
        n = 0
        for ph in parse_nmap_hosts(xml_path.read_text()):
            host = session.scalar(select(Host).where(Host.ip == ph.ip))
            if host is None:
                session.add(
                    Host(
                        ip=ph.ip,
                        hostname=ph.hostname,
                        source="nmap-sn",
                        in_scope=scope.allows(ph.ip),
                    )
                )
                n += 1
            elif ph.hostname and not host.hostname:
                host.hostname = ph.hostname
        return n


class _PortScanHandler(_NmapOutput):
    """Shared parse for the light and full tiers. Job target = one host IP, created by the
    orchestrator's planner (never seeded from scope)."""

    tool = "nmap"
    active = True  # contacts the target (see DiscoveryHandler)
    safety_tag = "safe"
    module = ""

    def seed_targets(self, scope: Scope) -> list[str]:
        return []

    def needs_raw(self, settings: Settings) -> bool:
        return False

    def timeout(self, settings: Settings) -> float:
        return settings.tool_timeout

    def extra_flags(self, settings: Settings) -> list[str]:
        raise NotImplementedError

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, xml_path: Path
    ) -> list[str]:
        return [
            tool_path,
            *self.extra_flags(settings),
            f"-T{settings.nmap_timing}",
            "--max-rate",
            str(settings.max_rate),
            "-oX",
            str(xml_path),
            target,
        ]

    def suggestion(self, target: str, settings: Settings) -> str:
        return shlex.join(self.build_argv("nmap", target, settings, Path(f"{self.module}.xml")))

    def parse(self, session: Session, xml_path: Path, scope: Scope, target: str) -> int:
        """Upsert services (select-then-update on host/port/proto: idempotent, and no unique
        constraint so M0-era databases keep working). Only the job's own, in-scope host is
        touched; a scan never invents hosts."""
        n = 0
        for scan in parse_nmap_scan(xml_path.read_text()):
            if not same_ip(scan.ip, target) or not scope.allows(scan.ip):
                continue
            host = session.scalar(select(Host).where(Host.ip == target))
            if host is None:
                continue
            if scan.os:
                host.os = scan.os
            for ps in scan.services:
                svc = session.scalar(
                    select(Service).where(
                        Service.host_id == host.id,
                        Service.port == ps.port,
                        Service.proto == ps.proto,
                    )
                )
                if svc is None:
                    svc = Service(host_id=host.id, port=ps.port, proto=ps.proto)
                    session.add(svc)
                    n += 1
                svc.state, svc.name = ps.state, ps.name
                svc.product, svc.version = ps.product, ps.version
        return n


class LightScanHandler(_PortScanHandler):
    module = "light"

    def extra_flags(self, settings: Settings) -> list[str]:
        return ["--top-ports", str(settings.light_top_ports), "-sV"]


class FullScanHandler(_PortScanHandler):
    module = "full"

    def extra_flags(self, settings: Settings) -> list[str]:
        return ["-p-", "-sV", "-sC", *(["-O"] if settings.full_os_detect else [])]

    def needs_raw(self, settings: Settings) -> bool:
        return settings.full_os_detect  # only -O needs raw sockets

    def timeout(self, settings: Settings) -> float:
        return settings.full_timeout
