"""Scope + settings. Scope is law: every job target is checked against it."""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeError(ValueError):
    """Scope file is invalid, or a target is outside scope."""


class ScopeViolation(ScopeError):
    """A job/subprocess target is not inside the scope."""


class Scope(BaseModel):
    """CIDRs + domains bounding the engagement. Immutable after load."""

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    cidrs: tuple[IPNetwork, ...] = ()
    domains: tuple[str, ...] = ()

    @field_validator("cidrs", mode="before")
    @classmethod
    def _parse_cidrs(cls, v: object) -> tuple[IPNetwork, ...]:
        out: list[IPNetwork] = []
        for item in v or ():  # type: ignore[attr-defined]
            if isinstance(item, ipaddress.IPv4Network | ipaddress.IPv6Network):
                out.append(item)
                continue
            try:
                # strict: "10.0.0.5/24" is an error, never silently widened to /24
                out.append(ipaddress.ip_network(str(item).strip(), strict=True))
            except ValueError as e:
                raise ValueError(f"invalid scope CIDR {item!r}: {e}") from e
        return tuple(out)

    @field_validator("domains", mode="before")
    @classmethod
    def _parse_domains(cls, v: object) -> tuple[str, ...]:
        out: list[str] = []
        for item in v or ():  # type: ignore[attr-defined]
            d = str(item).strip().lower().rstrip(".")
            if not _HOSTNAME_RE.match(d):
                raise ValueError(f"invalid scope domain {item!r}")
            out.append(d)
        return tuple(out)

    def is_empty(self) -> bool:
        return not self.cidrs and not self.domains

    def allows(self, target: str) -> bool:
        """True only if `target` (IP, CIDR, or hostname) lies wholly inside scope.

        Anything unparseable (including leading-dash argv-injection strings) is rejected.
        """
        t = target.strip()
        if not t or t.startswith("-"):
            return False
        try:
            net = ipaddress.ip_network(t, strict=True)
        except ValueError:
            net = None
        if net is not None:
            return any(
                net.version == s.version and net.subnet_of(s)  # type: ignore[arg-type]
                for s in self.cidrs
            )
        host = t.lower().rstrip(".")
        if not _HOSTNAME_RE.match(host):
            return False
        return any(host == d or host.endswith("." + d) for d in self.domains)

    def require(self, target: str) -> None:
        if not self.allows(target):
            raise ScopeViolation(f"target {target!r} is not in scope")

    def entries(self) -> list[tuple[Literal["cidr", "domain"], str]]:
        return [("cidr", str(c)) for c in self.cidrs] + [("domain", d) for d in self.domains]


def load_scope(path: Path) -> Scope:
    """Load scope.yaml: `cidrs: [...]`, `domains: [...]`. A scope file is mandatory."""
    try:
        raw = yaml.safe_load(path.read_text())
    except OSError as e:
        raise ScopeError(f"cannot read scope file {path}: {e}") from e
    except yaml.YAMLError as e:
        raise ScopeError(f"scope file {path} is not valid YAML: {e}") from e
    if not isinstance(raw, dict):
        raise ScopeError(f"scope file {path} must be a mapping with 'cidrs' and/or 'domains'")
    unknown = set(raw) - {"cidrs", "domains"}
    if unknown:
        raise ScopeError(f"scope file {path}: unknown keys {sorted(unknown)}")
    try:
        scope = Scope(cidrs=raw.get("cidrs") or (), domains=raw.get("domains") or ())
    except ValueError as e:
        raise ScopeError(f"scope file {path}: {e}") from e
    if scope.is_empty():
        raise ScopeError(f"scope file {path} defines no cidrs or domains")
    return scope


class Settings(BaseModel):
    """Run settings. Politeness defaults are ON (rule 7)."""

    workdir: Path = Path("recon_out")
    max_concurrency: int = Field(default=4, ge=1, le=64)
    nmap_timing: int = Field(default=3, ge=0, le=5)
    max_rate: int = Field(default=100, ge=1)
    tool_timeout: float = Field(default=900.0, gt=0)
    # -p- at the default max_rate needs >= 655 s of probing alone, so full scans get their own cap.
    full_timeout: float = Field(default=7200.0, gt=0)
    # Passive collectors (dig / crt.sh / whois): short cap so a dead resolver never stalls a batch.
    passive_timeout: float = Field(default=60.0, gt=0)
    light_top_ports: int = Field(default=100, ge=1, le=65535)
    # Full-scan policy: by default only hosts whose light scan found an open port get one.
    full_all: bool = False
    # -O needs raw sockets; off by default. When on, the full job is `needs_raw` (sudo_prefix).
    full_os_detect: bool = False
    # Enumeration rules (DESIGN §7.3). None = the packaged modules/services.yaml.
    services_file: Path | None = Field(
        default_factory=lambda: Path(p) if (p := os.environ.get("RECON_FW_SERVICES")) else None
    )
    # PrivEsc technique catalog (DESIGN §7.5). None = the packaged modules/privesc.yaml.
    privesc_file: Path | None = Field(
        default_factory=lambda: Path(p) if (p := os.environ.get("RECON_FW_PRIVESC")) else None
    )
    # Prefix for subprocesses that need raw sockets, e.g. ["sudo", "-n"].
    # Empty by default; prefer `setcap cap_net_raw+eip $(which nmap)`.
    sudo_prefix: list[str] = Field(default_factory=list)

    @property
    def db_path(self) -> Path:
        return self.workdir / "recon.db"

    @property
    def artifacts_dir(self) -> Path:
        return self.workdir / "artifacts"


def load_settings(config: Path | None, **overrides: object) -> Settings:
    data: dict[str, object] = {}
    if config is not None:
        try:
            loaded = yaml.safe_load(config.read_text()) or {}
        except (OSError, yaml.YAMLError) as e:
            raise ScopeError(f"cannot load config {config}: {e}") from e
        if not isinstance(loaded, dict):
            raise ScopeError(f"config {config} must be a mapping")
        data.update(loaded)
    data.update({k: v for k, v in overrides.items() if v is not None})
    return Settings(**data)  # type: ignore[arg-type]
