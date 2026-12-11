"""Report: a pure read-only view over the DB (rule 4). Never writes to the store."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from jinja2 import Environment, PackageLoader
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import selectinload

from recon_fw.store import Finding, Host, Job, ScopeEntry, Service, Store, StoreNotFound
from recon_fw.store.models import JOB_STATES

SCAN_TIERS = ("light", "full")
ENUM_KINDS = ("enum", "lookup", "exploit", "privesc")
ENUM_LINES = 15


@dataclass
class ServiceRow:
    port: int
    proto: str
    state: str
    name: str
    product: str
    version: str

    @property
    def is_open(self) -> bool:
        return self.state == "open"  # same rule as the full-scan policy


@dataclass
class Suggestion:
    title: str
    command: str


@dataclass
class EnumResult:
    title: str
    command: str
    output: str  # first lines only; the full text stays in the raw artifact


@dataclass
class HostCard:
    ip: str
    hostname: str | None
    os: str | None
    source: str
    in_scope: bool
    services: list[ServiceRow] = field(default_factory=list)
    scans: dict[str, str] = field(default_factory=dict)  # tier -> state or why it has none
    suggestions: list[Suggestion] = field(default_factory=list)
    enumeration: list[EnumResult] = field(default_factory=list)

    @property
    def open_services(self) -> list[ServiceRow]:
        return [s for s in self.services if s.is_open]


PASSIVE_KINDS = (
    ("subdomain", "Subdomains (in scope)"),
    ("dns", "DNS records"),
    ("whois", "Whois"),
    ("dork", "Search dorks (open in a browser; never fetched)"),
    ("pruned", "Pruned: out of scope (kept as data, never scanned)"),
)


@dataclass
class PassiveItem:
    title: str
    detail: str = ""
    command: str = ""


@dataclass
class PassiveSection:
    kind: str
    label: str
    items: list[PassiveItem] = field(default_factory=list)


@dataclass
class ReportData:
    scope: list[tuple[str, str]] = field(default_factory=list)
    job_counts: dict[str, int] = field(default_factory=dict)
    hosts: list[HostCard] = field(default_factory=list)
    suggestions: list[Suggestion] = field(default_factory=list)  # not tied to a host
    passive: list[PassiveSection] = field(default_factory=list)  # passive-recon findings


def _scan_states(jobs: dict[str, Job]) -> dict[str, str]:
    light, full = jobs.get("light"), jobs.get("full")
    states: dict[str, str] = {"light": light.state if light else "not queued"}
    if full is not None:
        states["full"] = full.state
    elif light is not None and light.state == "done":
        states["full"] = "not flagged (light scan found no open ports)"
    elif light is not None:
        states["full"] = "waiting on light scan"
    else:
        states["full"] = "not queued"
    return states


def collect(store: Store) -> ReportData:
    with store.session() as s:
        counts = dict(s.execute(select(Job.state, func.count()).group_by(Job.state)).all())
        jobs_by_target: dict[str, dict[str, Job]] = {}
        for j in s.scalars(select(Job).where(Job.module.in_(SCAN_TIERS))):
            jobs_by_target.setdefault(j.target, {})[j.module] = j
        suggestions = list(s.scalars(select(Finding).where(Finding.kind == "suggestion")))
        by_host: dict[int, list[Suggestion]] = {}
        loose: list[Suggestion] = []
        for f in suggestions:
            item = Suggestion(f.title, f.command or "")
            if f.host_id is None:
                loose.append(item)
            else:
                by_host.setdefault(f.host_id, []).append(item)
        enum_by_host: dict[int, list[EnumResult]] = {}
        for f in s.scalars(
            select(Finding)
            .where(Finding.kind.in_(ENUM_KINDS), Finding.host_id.is_not(None))
            .order_by(Finding.id)
        ):
            head = "\n".join((f.detail or "").splitlines()[:ENUM_LINES])
            enum_by_host.setdefault(f.host_id, []).append(
                EnumResult(f.title, f.command or "", head)
            )
        cards = [
            HostCard(
                ip=h.ip,
                hostname=h.hostname,
                os=h.os,
                source=h.source,
                in_scope=h.in_scope,
                services=[
                    ServiceRow(
                        sv.port,
                        sv.proto,
                        sv.state or "?",
                        sv.name or "",
                        sv.product or "",
                        sv.version or "",
                    )
                    for sv in sorted(h.services, key=lambda x: (x.port, x.proto))
                ],
                scans=_scan_states(jobs_by_target.get(h.ip, {})),
                suggestions=by_host.get(h.id, []),
                enumeration=enum_by_host.get(h.id, []),
            )
            for h in s.scalars(select(Host).options(selectinload(Host.services)).order_by(Host.id))
        ]
        passive: list[PassiveSection] = []
        for kind, label in PASSIVE_KINDS:
            rows = s.scalars(select(Finding).where(Finding.kind == kind).order_by(Finding.id))
            items = [PassiveItem(f.title, f.detail or "", f.command or "") for f in rows]
            if items:
                passive.append(PassiveSection(kind, label, items))
        return ReportData(
            passive=passive,
            scope=[
                (e.kind, e.value) for e in s.scalars(select(ScopeEntry).order_by(ScopeEntry.id))
            ],
            job_counts={st: counts.get(st, 0) for st in JOB_STATES},
            hosts=cards,
            suggestions=loose,
        )


def signature(store: Store) -> tuple[object, ...]:
    """Cheap change marker for `--watch`: job state counts, newest job activity, newest finding,
    host/service counts. Read-only; re-render only when it differs from the previous tick."""
    with store.session() as s:
        return (
            tuple(sorted(s.execute(select(Job.state, func.count()).group_by(Job.state)).all())),
            s.scalar(select(func.max(Job.finished))),
            s.scalar(select(func.max(Finding.id))),
            s.scalar(select(func.count()).select_from(Host)),
            s.scalar(select(func.count()).select_from(Service)),
        )


def watch(
    db_path: Path,
    draw: Callable[[ReportData], None],
    *,
    interval: float = 2.0,
    max_iterations: int | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Poll the DB read-only and call `draw` whenever it changed. A missing DB or a transient
    SQLite error (locked, mid-checkpoint) means "try again next tick", never a crash.
    Returns the number of redraws."""
    prev: tuple[object, ...] | None = None
    draws = 0
    n = 0
    while max_iterations is None or n < max_iterations:
        n += 1
        store: Store | None = None
        try:
            store = Store(db_path, read_only=True)
            cur = signature(store)
            if cur != prev:
                draw(collect(store))
                prev, draws = cur, draws + 1
        except (StoreNotFound, OperationalError):
            pass
        finally:
            if store is not None:
                store.close()
        if max_iterations is None or n < max_iterations:
            sleep(interval)
    return draws


_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~#])")


def md_text(value: object) -> str:
    """Make target-controlled text inert in Markdown: one line, HTML-escaped, markup escaped."""
    s = " ".join(str(value).split())
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", s)


def _fence_for(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def md_inline_code(value: object) -> str:
    s = " ".join(str(value).split())
    fence = "`" * (max((len(m) for m in re.findall(r"`+", s)), default=0) + 1)
    return f"{fence} {s} {fence}"


def md_block(value: object, indent: int = 2) -> str:
    """Fenced code block whose fence is longer than any backtick run inside, so target output
    can never close it early. Indented to sit inside a list item."""
    text = str(value).rstrip("\n")
    fence = _fence_for(text)
    pad = " " * indent
    body = "\n".join(pad + ln for ln in text.splitlines())
    return f"{pad}{fence}\n{body}\n{pad}{fence}"


def _env() -> Environment:
    env = Environment(
        loader=PackageLoader("recon_fw.report", "templates"),
        # Template names are report.html.j2 / report.md.j2: match on ".html." (a plain "html"
        # suffix never matches ".j2"). Target-controlled strings (hostnames, banners) are XSS.
        autoescape=lambda name: bool(name) and ".html." in name,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters.update(md=md_text, mdcode=md_inline_code, mdblock=md_block)
    return env


def render(data: ReportData, fmt: str) -> str:
    if fmt not in ("md", "html"):
        raise ValueError(f"unknown report format {fmt!r}")
    return _env().get_template(f"report.{fmt}.j2").render(d=data)


def write(data: ReportData, fmt: str, out: Path) -> None:
    out.write_text(render(data, fmt))


def print_console(data: ReportData, console: Console | None = None) -> None:
    c = console or Console()
    c.print("[bold]recon_fw report[/bold]")
    if data.scope:
        c.print("Scope: " + escape(", ".join(v for _, v in data.scope)))
    c.print("Jobs: " + ", ".join(f"{k}={v}" for k, v in data.job_counts.items()))
    t = Table(title=f"Live hosts ({len(data.hosts)})")
    for col in ("IP", "Hostname", "OS", "Open ports", "Source", "In scope"):
        t.add_column(col)
    for h in data.hosts:
        t.add_row(
            escape(h.ip),
            escape(h.hostname or "-"),
            escape(h.os or "-"),
            str(len(h.open_services)),
            escape(h.source),
            "yes" if h.in_scope else "NO",
        )
    c.print(t)
    for h in data.hosts:
        title = escape(f"{h.ip}" + (f" ({h.hostname})" if h.hostname else ""))
        scans = escape("  ".join(f"{k}: {v}" for k, v in h.scans.items()))
        c.print(f"\n[bold]{title}[/bold]  {scans}")
        if h.services:
            st = Table(show_header=True)
            for col in ("Port", "State", "Service", "Product", "Version"):
                st.add_column(col)
            for sv in h.services:
                st.add_row(
                    escape(f"{sv.port}/{sv.proto}"),
                    escape(sv.state),
                    escape(sv.name),
                    escape(sv.product),
                    escape(sv.version),
                )
            c.print(st)
        for sg in h.suggestions:
            c.print(
                f"  [yellow]{escape(sg.title)}[/yellow]\n    $ {escape(sg.command)}",
                highlight=False,
            )
        for en in h.enumeration:
            c.print(
                f"  [green]{escape(en.title)}[/green]\n    $ {escape(en.command)}", highlight=False
            )
            for ln in en.output.splitlines():
                c.print(f"      {escape(ln)}", highlight=False)
    for sec in data.passive:
        c.print(f"\n[bold]{sec.label} ({len(sec.items)})[/bold]")
        for it in sec.items:
            title = escape(it.title)
            if sec.kind == "whois":
                c.print(f"  {title}\n    {escape(it.detail)}", highlight=False)
            else:
                cmd = f"  [dim]{escape(it.command)}[/dim]" if it.command else ""
                c.print(f"  {title}{cmd}", highlight=False)
    if data.suggestions:
        c.print("\n[bold]Suggested commands (run manually)[/bold]")
        for f in data.suggestions:
            c.print(
                f"  [yellow]{escape(f.title)}[/yellow]\n    $ {escape(f.command)}", highlight=False
            )
