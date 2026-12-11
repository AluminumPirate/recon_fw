"""PrivEsc advisor (DESIGN §7.5): two parts.

(a) **Local-enum pack** — one read-only, side-effect-free command line (`LOCAL_ENUM_SCRIPT`)
    covering `whoami`, `uname -a`, `sudo -l`, `find / -perm -4000`, cron, world-writable paths,
    `ps aux`, and whether `/etc/shadow` is readable. recon_fw never has a shell on the target, so
    it never runs this itself: it is emitted as a `suggestion` finding to paste into a shell the
    operator already has on the box (console, an existing SSH session, …). `recon_fw privesc-
    ingest` parses pasted output back in, as a `Loot` row, for the next run's advisor pass.

(b) **Technique catalog** (`privesc.yaml`) — each entry declares a detector condition, an
    action, and a risk tier. `detect_conditions()` matches the host's nmap OS guess and any
    ingested local-enum facts against those conditions; `rank()` filters the catalog down to the
    ids that fired, keeping the catalog's own order (already quick-win-first, kernel/DirtyCow
    last — DESIGN Appendix B) rather than inventing a second ranking.

**Suggest, not run.** Exactly like `exploits.py` (M4): nothing here, or anywhere else in
recon_fw, ever executes a technique's `action` or the local-enum script against the target.
CLAUDE.md rule 1 reserves running anything privesc-shaped behind an explicit, defaulted-off
opt-in (`--privesc-run`); wiring real execution — even just running the local-enum pack over an
SSH credential already in `loot` — is a decision to raise with the maintainer, not to make
silently. `--privesc-run` is accepted on the CLI for interface completeness (DESIGN §6) but is
currently a no-op: there is nothing for it to gate yet.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from recon_fw.config import Scope, Settings
from recon_fw.store import Finding, Host, Loot, Store

DEFAULT_CATALOG = Path(__file__).with_name("privesc.yaml")
LOOT_SOURCE_PREFIX = "local-enum-pack"

Risk = Literal["low", "medium", "high"]
_RISK_TO_SEVERITY: dict[str, str] = {"low": "low", "medium": "medium", "high": "high"}

# A read-only recon command: nothing here writes, deletes, or escalates anything by itself.
# `=== marker ===` lines let parse_local_enum() split the pasted transcript back into sections
# regardless of which commands a given target actually has.
LOCAL_ENUM_SCRIPT = (
    "echo '=== whoami ==='; whoami; "
    "echo '=== uname ==='; uname -a; "
    "echo '=== sudo_l ==='; sudo -l; "
    "echo '=== suid ==='; find / -perm -4000 -type f 2>/dev/null; "
    "echo '=== cron ==='; cat /etc/crontab 2>/dev/null; ls -la /etc/cron.d 2>/dev/null; "
    "echo '=== writable ==='; "
    "find / -xdev -writable -type f 2>/dev/null | grep -v '^/proc' | head -n 200; "
    "echo '=== ps ==='; ps aux; "
    "echo '=== shadow ==='; (head -c0 /etc/shadow && echo READABLE) 2>/dev/null"
)

# A small, curated GTFOBins subset: binaries whose SUID bit or an unrestricted `sudo` rule is a
# well-known escape. Not exhaustive — this is a heuristic trigger, not a GTFOBins mirror.
GTFOBINS = frozenset(
    {
        "nmap",
        "vim",
        "vi",
        "find",
        "bash",
        "sh",
        "less",
        "more",
        "cp",
        "python",
        "python3",
        "perl",
        "awk",
        "nc",
        "ncat",
        "socat",
        "man",
        "env",
        "ftp",
        "gdb",
        "tar",
        "sed",
    }
)

_MARKER_RE = re.compile(r"^=== (\w+) ===\s*$")
_KERNEL_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


class PrivescError(ValueError):
    """privesc.yaml is missing or malformed."""


class Technique(BaseModel):
    id: str
    detect: str
    action: str
    risk: Risk


def load_catalog(path: Path | None = None) -> list[Technique]:
    path = path or DEFAULT_CATALOG
    try:
        raw = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as e:
        raise PrivescError(f"cannot load privesc catalog {path}: {e}") from e
    if not isinstance(raw, dict) or not isinstance(raw.get("techniques"), list):
        raise PrivescError(f"privesc catalog {path} must map to a `techniques` list")
    try:
        return [Technique.model_validate(t) for t in raw["techniques"]]
    except ValidationError as e:
        raise PrivescError(f"privesc catalog {path}: {e}") from e


@dataclass(frozen=True)
class LocalEnumFacts:
    """Parsed local-enum pack output (§a). Every field is the raw section text; detection logic
    does its own substring/regex matching rather than attempting a full parse of each tool's
    output, which varies by distro."""

    whoami: str = ""
    uname: str = ""
    sudo_l: str = ""
    suid: str = ""
    cron: str = ""
    writable: str = ""
    ps: str = ""
    shadow: str = ""

    @property
    def shadow_readable(self) -> bool:
        return "READABLE" in self.shadow

    @property
    def suid_paths(self) -> list[str]:
        return [ln.strip() for ln in self.suid.splitlines() if ln.strip()]

    @property
    def writable_paths(self) -> list[str]:
        return [ln.strip() for ln in self.writable.splitlines() if ln.strip()]


def parse_local_enum(text: str) -> LocalEnumFacts:
    """Split a local-enum pack transcript on its `=== section ===` markers. Unknown or missing
    sections are simply absent (empty string), never an error: a target without `sudo` installed
    still yields usable facts for every other section."""
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        m = _MARKER_RE.match(line.strip())
        if m:
            current = m.group(1)
            sections[current] = []
            continue
        if current is not None:
            sections[current].append(line)
    fields = LocalEnumFacts.__annotations__
    return LocalEnumFacts(**{k: "\n".join(v).strip() for k, v in sections.items() if k in fields})


def _kernel_version(text: str) -> tuple[int, ...] | None:
    m = _KERNEL_RE.search(text)
    if not m:
        return None
    return tuple(int(g) for g in m.groups() if g is not None)


def _has_gtfobins_hit(text: str) -> str | None:
    for tok in re.split(r"\s+", text):
        name = tok.strip().rstrip("*").rsplit("/", 1)[-1]
        if name in GTFOBINS:
            return name
    return None


def detect_conditions(
    host_os: str | None, facts: LocalEnumFacts | None, *, has_creds: bool
) -> dict[str, str]:
    """technique id -> one-line reason it fired. Detection only ever reads data already in the
    DB (the nmap OS guess) or ingested local-enum text (`privesc-ingest`); it never contacts the
    target itself. Not every catalog entry has an automatic detector (e.g. `symlink_abuse` needs
    judgement calls a heuristic can't make safely) — those stay in the catalog for the operator
    to apply by hand, and simply never appear in a ranked finding on their own."""
    hits: dict[str, str] = {}
    if has_creds:
        hits["cred_reuse"] = "a cracked hash or credential is already in loot for this host"
    if facts is not None:
        sudo_l = facts.sudo_l
        if sudo_l:
            gtfo = _has_gtfobins_hit(sudo_l)
            if "(ALL" in sudo_l or "NOPASSWD" in sudo_l or gtfo:
                why = gtfo and f"sudo rule allows {gtfo!r} (GTFOBins)" or "sudo -l shows (ALL) ALL"
                hits["sudo_misconfig"] = why
        for path in facts.suid_paths:
            gtfo = _has_gtfobins_hit(path)
            if gtfo:
                hits["suid_abuse"] = f"SUID bit on GTFOBins binary {gtfo!r} ({path})"
                break
        if facts.cron and facts.writable_paths:
            overlap = [w for w in facts.writable_paths if w and w in facts.cron]
            if overlap:
                hits["cron_hijack"] = f"cron references world-writable path {overlap[0]!r}"
    # Prefer the ingested `uname -a` (exact) over the nmap OS guess (fuzzy); either is enough.
    kernel_text = (facts.uname if facts else "") or host_os or ""
    for label in ("udev_netlink", "dirtycow"):
        kv = _kernel_version(kernel_text)
        if kv is None:
            continue
        major, minor = kv[0], kv[1] if len(kv) > 1 else 0
        if label == "udev_netlink" and (major, minor) == (2, 6):
            hits["udev_netlink"] = f"kernel {'.'.join(map(str, kv))} matches CVE-2009-1185"
        if label == "dirtycow" and (major, minor) < (4, 8):
            hits["dirtycow"] = f"kernel {'.'.join(map(str, kv))} predates the CVE-2016-5195 fix"
    return hits


def rank(catalog: list[Technique], detected: dict[str, str]) -> list[tuple[Technique, str]]:
    """Catalog order IS the ranking (quick-win first, kernel/DirtyCow last) — filter, don't
    reorder, so re-ordering privesc.yaml is the only way to change priority (no code change)."""
    return [(t, detected[t.id]) for t in catalog if t.id in detected]


class PrivescHandler:
    """One job per in-scope host (DESIGN §7.5). Entirely a local catalog/loot match — like
    `exploit`, it never contacts the target — so `tool` is None and `active` is False."""

    module = "privesc"
    tool: str | None = None
    active = False

    def __init__(self, store: Store, settings: Settings, catalog: list[Technique]) -> None:
        self.store = store
        self.settings = settings
        self.catalog = catalog

    # ---- JobHandler protocol ---------------------------------------------------------------
    def needs_raw(self, settings: Settings) -> bool:
        return False

    def timeout(self, settings: Settings) -> float:
        return settings.passive_timeout + 10

    def seed_targets(self, scope: Scope) -> list[str]:
        return []  # planned from hosts already in the DB, never seeded from scope

    def output_path(self, artifacts_dir: Path, job_id: int) -> Path:
        return artifacts_dir / f"job-{job_id}-{self.module}.log"

    def build_argv(
        self, tool_path: str, target: str, settings: Settings, out_path: Path
    ) -> list[str]:
        raise NotImplementedError  # tool is None: the orchestrator never calls this

    def inline_output(self, target: str) -> str | None:
        return f"privesc advisor pass for {target}\n"

    def succeeded(self, code: int, out_path: Path) -> bool:
        return code == 0 and out_path.is_file()

    def scope_target(self, target: str) -> str:
        return target  # the target IS the host ip

    def suggestion(self, target: str, settings: Settings) -> str:
        return ""  # no subprocess tool to fall back to when missing

    def _facts_for(self, session: Session, host_id: int) -> LocalEnumFacts | None:
        row = session.scalar(
            select(Loot)
            .where(Loot.host_id == host_id, Loot.kind == "file", Loot.source == LOOT_SOURCE_PREFIX)
            .order_by(Loot.id.desc())
        )
        return parse_local_enum(row.value) if row is not None else None

    def _has_creds(self, session: Session, host_id: int) -> bool:
        return (
            session.scalar(
                select(Loot.id).where(Loot.host_id == host_id, Loot.kind.in_(("cred", "hash")))
            )
            is not None
        )

    def parse(self, session: Session, out_path: Path, scope: Scope, target: str) -> int:
        host = session.scalar(select(Host).where(Host.ip == target))
        if host is None:
            return 0
        facts = self._facts_for(session, host.id)
        detected = detect_conditions(host.os, facts, has_creds=self._has_creds(session, host.id))
        added = 0
        for technique, reason in rank(self.catalog, detected):
            title = f"[{technique.risk}] {technique.id}"
            exists = session.scalar(
                select(Finding.id).where(
                    Finding.kind == "privesc", Finding.host_id == host.id, Finding.title == title
                )
            )
            if exists is not None:
                continue
            session.add(
                Finding(
                    host_id=host.id,
                    kind="privesc",
                    title=title,
                    detail=f"Detect: {technique.detect}\nFires because: {reason}",
                    command=technique.action,
                    severity=_RISK_TO_SEVERITY[technique.risk],
                )
            )
            added += 1
        suggestion_title = "local-enum pack: run on the target, then `recon_fw privesc-ingest`"
        exists = session.scalar(
            select(Finding.id).where(
                Finding.kind == "suggestion",
                Finding.host_id == host.id,
                Finding.command == LOCAL_ENUM_SCRIPT,
            )
        )
        if exists is None:
            session.add(
                Finding(
                    host_id=host.id,
                    kind="suggestion",
                    title=suggestion_title,
                    detail="Read-only; recon_fw never runs this itself. Paste its output into a "
                    "file and run `recon_fw privesc-ingest` to refine the ranking above.",
                    command=LOCAL_ENUM_SCRIPT,
                    severity="info",
                )
            )
            added += 1
        return added


def ingest_local_enum(store: Store, scope: Scope, host_ip: str, text: str) -> None:
    """`recon_fw privesc-ingest`: store a pasted local-enum transcript as `loot` so the next
    advisor pass can detect sudo/SUID/cron conditions from it. Scope-gated like every other
    write path (rule 2); never executes anything in `text`."""
    scope.require(host_ip)
    with store.session() as s:
        host = s.scalar(select(Host).where(Host.ip == host_ip))
        if host is None:
            raise PrivescError(f"no host {host_ip!r} in the database yet")
        s.add(Loot(host_id=host.id, kind="file", value=text, source=LOOT_SOURCE_PREFIX))


__all__ = [
    "LOCAL_ENUM_SCRIPT",
    "LocalEnumFacts",
    "PrivescError",
    "PrivescHandler",
    "Technique",
    "detect_conditions",
    "ingest_local_enum",
    "load_catalog",
    "parse_local_enum",
    "rank",
]
