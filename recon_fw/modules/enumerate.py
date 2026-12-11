"""Enumeration engine (DESIGN §7.3): a declarative rules file maps a service to command
templates. `safe` actions become auto-run jobs; `active` / `intrusive` ones are only ever stored
as suggested commands (rule 1). Adding a service means editing services.yaml, not code.

Two job modules share one target format `<ip>@<port>/<proto>@<action-key>`:
  * `enum`   - a rules-file action. Contacts the target, so `active = True` (gated by
               --passive-only) even though the action's tag is `safe`.
  * `lookup` - the engine-appended local `searchsploit` query. Never touches the target."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import shlex
import string
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from recon_fw.config import Scope, Settings
from recon_fw.store import Finding, Host, Service, Store

PLACEHOLDERS = frozenset({"ip", "port", "proto", "name", "product", "version"})
DEFAULT_RULES = Path(__file__).with_name("services.yaml")
MAX_VALUE = 128
OUTPUT_CAP = 4000
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

Tag = Literal["safe", "active", "intrusive"]


class RulesError(ValueError):
    """services.yaml is missing, malformed, or has an invalid action."""


class EnumError(RuntimeError):
    """A job's rule no longer exists, or its command cannot be built safely."""


class Action(BaseModel):
    tag: Tag
    cmd: str

    @field_validator("cmd")
    @classmethod
    def _valid_template(cls, v: str) -> str:
        try:
            tokens = shlex.split(v)
        except ValueError as e:
            raise ValueError(f"unparseable command {v!r}: {e}") from e
        if not tokens:
            raise ValueError("empty command")
        for tok in tokens:
            for _, field_name, _, _ in string.Formatter().parse(tok):
                if field_name is not None and field_name not in PLACEHOLDERS:
                    raise ValueError(f"unknown placeholder {{{field_name}}} in {v!r}")
        return v

    @property
    def tokens(self) -> list[str]:
        return shlex.split(self.cmd)

    @property
    def tool(self) -> str:
        return Path(self.tokens[0]).name


class ServiceRule(BaseModel):
    ports: list[int] = Field(default_factory=list)
    names: list[str] = Field(default_factory=list)
    actions: list[Action] = Field(default_factory=list)


def action_key(rule: str, action: Action) -> str:
    return hashlib.sha1(f"{rule}\0{action.cmd}".encode()).hexdigest()[:10]


@dataclass(frozen=True)
class ServiceCtx:
    ip: str
    port: int
    proto: str
    name: str
    product: str
    version: str

    def values(self) -> dict[str, str]:
        raw = {
            "ip": self.ip,
            "port": str(self.port),
            "proto": self.proto,
            "name": self.name,
            "product": self.product,
            "version": self.version,
        }
        # Banner-derived text is untrusted: strip control chars and cap its length.
        return {k: _CONTROL.sub("", v)[:MAX_VALUE].strip() for k, v in raw.items()}


class Rules:
    def __init__(self, rules: dict[str, ServiceRule], *, lookup: bool = True) -> None:
        self.rules = rules
        self.lookup = lookup  # append the local searchsploit lookup per service

    def tools(self) -> set[str]:
        return {a.tool for r in self.rules.values() for a in r.actions}

    def matching(self, port: int, name: str | None) -> list[tuple[str, Action]]:
        out: list[tuple[str, Action]] = []
        for rname, rule in self.rules.items():
            if port in rule.ports or (name and name in rule.names):
                out += [(rname, a) for a in rule.actions]
        return out

    def find(self, key: str) -> tuple[str, Action]:
        for rname, rule in self.rules.items():
            for a in rule.actions:
                if action_key(rname, a) == key:
                    return rname, a
        raise EnumError(f"no rule with action key {key!r} (services.yaml changed?)")


def load_rules(path: Path | None = None) -> Rules:
    path = path or DEFAULT_RULES
    try:
        raw = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as e:
        raise RulesError(f"cannot load services file {path}: {e}") from e
    if not isinstance(raw, dict):
        raise RulesError(f"services file {path} must map service names to rules")
    lookup = raw.pop(
        "lookup", True
    )  # reserved key: `lookup: false` turns the searchsploit lookup off
    if not isinstance(lookup, bool):
        raise RulesError(f"services file {path}: `lookup` must be true or false")
    try:
        return Rules({str(k): ServiceRule.model_validate(v) for k, v in raw.items()}, lookup=lookup)
    except ValidationError as e:
        raise RulesError(f"services file {path}: {e}") from e


def render_argv(action: Action, ctx: ServiceCtx, settings: Settings, tool_path: str) -> list[str]:
    """Fill each template token on its own (no shell). A pure `{field}` token whose value is empty
    is dropped. A value that would turn a non-flag token into a flag is refused, so a hostile
    banner can never inject an option."""
    vals = ctx.values()
    argv: list[str] = [tool_path]
    for tok in action.tokens[1:]:
        out = tok.format_map(vals)
        if out == "" and tok != "":
            continue
        if out.startswith("-") and not tok.startswith("-"):
            raise EnumError(f"refusing flag-like value {out!r} for token {tok!r}")
        argv.append(out)
    if action.tool == "nmap":  # politeness (rule 7) applies to rule-driven nmap too
        argv[1:1] = _nmap_politeness(argv, settings)
    return argv


def _nmap_politeness(argv: list[str], settings: Settings) -> list[str]:
    extra: list[str] = []
    if not any(a.startswith("-T") for a in argv):
        extra.append(f"-T{settings.nmap_timing}")
    if "--max-rate" not in argv:
        extra += ["--max-rate", str(settings.max_rate)]
    return extra


def lookup_argv(ctx: ServiceCtx, tool_path: str) -> list[str]:
    vals = ctx.values()
    argv = [tool_path, "--disable-colour", *vals["product"].split()]
    if vals["version"]:
        argv.append(vals["version"].split()[0])
    if any(a.startswith("-") for a in argv[2:]):
        raise EnumError("refusing flag-like product/version for searchsploit")
    return argv


def make_target(ip: str, port: int, proto: str, key: str) -> str:
    return f"{ip}@{port}/{proto}@{key}"


def split_target(target: str) -> tuple[str, int, str, str]:
    try:
        ip, pp, key = target.rsplit("@", 2)
        port, proto = pp.split("/")
        return str(ipaddress.ip_address(ip)), int(port), proto, key
    except ValueError as e:
        raise EnumError(f"malformed enumeration target {target!r}") from e


def _ctx(session: Session, ip: str, port: int, proto: str) -> ServiceCtx:
    row = session.execute(
        select(Service)
        .join(Host, Host.id == Service.host_id)
        .where(Host.ip == ip, Service.port == port, Service.proto == proto)
    ).scalar()
    if row is None:
        raise EnumError(f"no service {port}/{proto} on {ip} in the database")
    return ServiceCtx(ip, port, proto, row.name or "", row.product or "", row.version or "")


class _EnumBase:
    """Shared job-handler plumbing. Needs the store: the command is built from the service row
    (product/version) at run time, and the rules file is re-read on each run, so edits apply."""

    module = ""
    tool: str | None = None  # varies per job: see tool_for
    active = True
    safety_tag = "safe"

    def __init__(self, store: Store, rules: Rules, settings: Settings) -> None:
        self.store = store
        self.rules = rules
        self.settings = settings

    def needs_raw(self, settings: Settings) -> bool:
        return False  # e.g. `nmap -sU` needs setcap/sudo; the job then fails and is reported

    def timeout(self, settings: Settings) -> float:
        return settings.tool_timeout

    def seed_targets(self, scope: Scope) -> list[str]:
        return []  # planned from services in the DB, never seeded from scope

    def output_path(self, artifacts_dir: Path, job_id: int) -> Path:
        return artifacts_dir / f"job-{job_id}-{self.module}.log"  # == the spawn log (stdout)

    def inline_output(self, target: str) -> str | None:
        return None

    def succeeded(self, code: int, out_path: Path) -> bool:
        return code == 0 and out_path.is_file()

    def scope_target(self, target: str) -> str:
        """The host that must be in scope, whatever else the target encodes."""
        return split_target(target)[0]

    def tool_for(self, target: str) -> str:
        raise NotImplementedError

    def argv_for(self, tool_path: str, target: str, settings: Settings) -> list[str]:
        raise NotImplementedError

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, out_path: Path
    ) -> list[str]:
        return self.argv_for(tool_path, target, settings)

    def suggestion(self, target: str, settings: Settings) -> str:
        try:
            return shlex.join(self.argv_for(self.tool_for(target), target, settings))
        except EnumError:
            return ""

    def _ctx_for(self, target: str) -> ServiceCtx:
        ip, port, proto, _ = split_target(target)
        with self.store.session() as s:
            return _ctx(s, ip, port, proto)

    def parse(self, session: Session, out_path: Path, scope: Scope, target: str) -> int:
        ip, port, proto, key = split_target(target)
        host = session.scalar(select(Host).where(Host.ip == ip))
        svc = session.scalar(
            select(Service).where(
                Service.host_id == (host.id if host else -1),
                Service.port == port,
                Service.proto == proto,
            )
        )
        if host is None or svc is None:
            return 0
        cmd = self.suggestion(target, self.settings)
        title = f"{self.tool_for(target)} {self.module} {port}/{proto}"
        exists = session.scalar(
            select(Finding.id).where(
                Finding.kind == self.module,
                Finding.service_id == svc.id,
                Finding.title == title,
                Finding.command == cmd,
            )
        )
        text = out_path.read_text(errors="replace")
        if exists is not None:
            return 0
        session.add(
            Finding(
                host_id=host.id,
                service_id=svc.id,
                kind=self.module,
                title=title,
                detail=text[:OUTPUT_CAP],
                command=cmd,
                severity="info",
            )
        )
        return 1


class EnumHandler(_EnumBase):
    module = "enum"
    active = True  # contacts the target (tag `safe` only means "may auto-run")

    def tool_for(self, target: str) -> str:
        return self.rules.find(split_target(target)[3])[1].tool

    def argv_for(self, tool_path: str, target: str, settings: Settings) -> list[str]:
        action = self.rules.find(split_target(target)[3])[1]
        if action.tag != "safe":  # last line of defence: only `safe` may ever become a process
            raise EnumError(f"refusing to run a {action.tag} action")
        return render_argv(action, self._ctx_for(target), settings, tool_path)


class LookupHandler(_EnumBase):
    """searchsploit lookup per service (DESIGN §7.3). Local database query: not `active`."""

    module = "lookup"
    active = False

    def tool_for(self, target: str) -> str:
        return "searchsploit"

    def argv_for(self, tool_path: str, target: str, settings: Settings) -> list[str]:
        return lookup_argv(self._ctx_for(target), tool_path)


LOOKUP_KEY = "searchsploit"


def plan_enumeration(
    session: Session, rules: Rules, scope: Scope
) -> tuple[list[tuple[str, str]], list[tuple[int, str, str]]]:
    """From open, in-scope services in the DB: (`enum` job targets for safe actions + `lookup`
    targets), and (host_id, title, command) suggestions for active/intrusive actions."""
    jobs: list[tuple[str, str]] = []
    suggestions: list[tuple[int, str, str]] = []
    rows = session.execute(
        select(Host, Service)
        .join(Service, Service.host_id == Host.id)
        .where(Host.in_scope, Service.state == "open")
        .order_by(Host.id, Service.port)
    ).all()
    for host, svc in rows:
        if not scope.allows(host.ip):
            continue
        ctx = ServiceCtx(
            host.ip, svc.port, svc.proto, svc.name or "", svc.product or "", svc.version or ""
        )
        for rname, action in rules.matching(svc.port, svc.name):
            if action.tag == "safe":
                jobs.append(
                    ("enum", make_target(host.ip, svc.port, svc.proto, action_key(rname, action)))
                )
                continue
            try:
                cmd = shlex.join(render_argv(action, ctx, Settings(), action.tokens[0]))
            except EnumError:
                continue
            suggestions.append(
                (host.id, f"[{action.tag}] {rname} {svc.port}/{svc.proto}: not auto-run", cmd)
            )
        if rules.lookup and ctx.product:
            jobs.append(("lookup", make_target(host.ip, svc.port, svc.proto, LOOKUP_KEY)))
    return jobs, suggestions
