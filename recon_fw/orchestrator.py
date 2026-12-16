"""Job queue + resume loop. All work is `jobs` rows; reruns skip `done` and resume the rest."""

from __future__ import annotations

import asyncio
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from recon_fw.config import Scope, ScopeViolation, Settings
from recon_fw.modules.enumerate import (
    EnumError,
    EnumHandler,
    LookupHandler,
    Rules,
    load_rules,
    plan_enumeration,
)
from recon_fw.modules.exploits import EXPLOIT_KEY, ExploitHandler, make_target
from recon_fw.modules.passive import (
    CrtshHandler,
    DigHandler,
    DorksHandler,
    ResolveHandler,
    WhoisHandler,
)
from recon_fw.modules.privesc import PrivescHandler, Technique, load_catalog
from recon_fw.modules.scan import DiscoveryHandler, FullScanHandler, LightScanHandler
from recon_fw.store import Artifact, Finding, Host, Job, ScopeEntry, Service, Store
from recon_fw.store.models import utcnow
from recon_fw.tools import ToolRegistry, ToolTimeout, spawn

# States re-evaluated on every (re)run. `done` is never touched. `skipped` is re-evaluated
# because a skip (tool missing / target out of scope) is not completed work, and the scope
# gate runs again on every attempt.
RUNNABLE_STATES = ("pending", "failed", "skipped")


class PassiveOnlyViolation(RuntimeError):
    """An active job was requested under --passive-only."""


class JobHandler(Protocol):
    module: str
    tool: str | None  # None: no subprocess; the handler renders its own output (e.g. dorks)
    active: bool  # contacts the target: gates --passive-only (independent of the safe tag)

    def needs_raw(self, settings: Settings) -> bool: ...
    def timeout(self, settings: Settings) -> float: ...
    def seed_targets(self, scope: Scope) -> list[str]: ...
    def output_path(self, artifacts_dir: Path, job_id: int) -> Path: ...
    def build_argv(
        self, tool_path: str, target: str, settings: Settings, out_path: Path
    ) -> list[str]: ...
    def inline_output(self, target: str) -> str | None: ...
    def succeeded(self, code: int, out_path: Path) -> bool: ...
    def suggestion(self, target: str, settings: Settings) -> str: ...
    def parse(self, session: Session, out_path: Path, scope: Scope, target: str) -> int: ...


HANDLERS: dict[str, JobHandler] = {
    h.module: h
    for h in (
        DiscoveryHandler(),
        LightScanHandler(),
        FullScanHandler(),
        DigHandler(),
        ResolveHandler(),
        CrtshHandler(),
        WhoisHandler(),
        DorksHandler(),
    )
}


def scope_target(handler: JobHandler, target: str) -> str:
    """The host/name that must be in scope. Most handlers' target IS that; enumeration jobs
    encode `<ip>@<port>/<proto>@<action>` and expose scope_target() to extract the host."""
    fn = getattr(handler, "scope_target", None)
    return str(fn(target)) if fn else target


def tool_name(handler: JobHandler, target: str) -> str | None:
    """Per-job tool: enumeration handlers pick it from the rule via tool_for()."""
    fn = getattr(handler, "tool_for", None)
    return str(fn(target)) if fn else handler.tool


@dataclass
class RunSummary:
    done: int = 0
    failed: int = 0
    skipped: int = 0
    notes: list[str] = field(default_factory=list)


class Orchestrator:
    def __init__(
        self,
        store: Store,
        scope: Scope,
        settings: Settings,
        tools: ToolRegistry,
        *,
        passive_only: bool = False,
        exploit_run: bool = False,
        privesc_run: bool = False,
        rules: Rules | None = None,
        catalog: list[Technique] | None = None,
        on_event: Callable[[str, str, str, str | None], None] | None = None,
    ) -> None:
        # on_event(state, module, target, detail): progress hook for the CLI; never affects work.
        self.on_event = on_event
        self.store = store
        self.scope = scope
        self.settings = settings
        self.tools = tools
        self.passive_only = passive_only
        # Reserved for a future, explicitly-raised milestone (CLAUDE.md rule 1 / DESIGN §6):
        # nothing in this build executes an exploit, so this flag currently gates nothing.
        self.exploit_run = exploit_run
        # Same reservation as exploit_run, for privesc (DESIGN §7.5 / M5): nothing in this build
        # ever runs a technique's action or the local-enum pack against the target.
        self.privesc_run = privesc_run
        self.rules = rules if rules is not None else load_rules(settings.services_file)
        self.catalog = catalog if catalog is not None else load_catalog(settings.privesc_file)
        self.handlers: dict[str, JobHandler] = {
            **HANDLERS,
            "enum": EnumHandler(store, self.rules, settings),
            "lookup": LookupHandler(store, self.rules, settings),
            "exploit": ExploitHandler(store, settings),
            "privesc": PrivescHandler(store, settings, self.catalog),
        }

    # ---- job creation: the scope / passive-only gate -------------------------------------
    def enqueue(self, module: str, target: str, *, depends_on: int | None = None) -> Job:
        handler = self.handlers[module]
        if handler.active and self.passive_only:
            raise PassiveOnlyViolation(f"{module} is an active job; refused under --passive-only")
        try:
            self.scope.require(scope_target(handler, target))
        except EnumError as e:  # malformed composite target: never queued
            raise ScopeViolation(str(e)) from e
        with self.store.session() as s:
            job = s.scalar(select(Job).where(Job.module == module, Job.target == target))
            if job is None:
                job = Job(
                    module=module, target=target, active=handler.active, depends_on=depends_on
                )
                s.add(job)
                s.flush()
            return job

    def seed(self) -> list[Job]:
        """Create the initial jobs from scope. Under --passive-only, active modules are not
        even considered, so zero active job rows are ever created."""
        jobs: list[Job] = []
        for handler in self.handlers.values():
            if handler.active and self.passive_only:
                continue
            for target in handler.seed_targets(self.scope):
                jobs.append(self.enqueue(handler.module, target))
        return jobs

    def sync_scope(self) -> None:
        with self.store.session() as s:
            s.query(ScopeEntry).delete()
            for kind, value in self.scope.entries():
                s.add(ScopeEntry(kind=kind, value=value, active=True))

    # ---- resume ---------------------------------------------------------------------------
    def requeue_interrupted(self) -> int:
        """Jobs left `running` by a killed process go back to `pending`."""
        with self.store.session() as s:
            stuck = s.scalars(select(Job).where(Job.state == "running")).all()
            for j in stuck:
                j.state = "pending"
                j.error = "interrupted; re-queued"
            return len(stuck)

    def _runnable_ids(self, attempted: set[int]) -> list[int]:
        with self.store.session() as s:
            jobs = s.scalars(
                select(Job).where(Job.state.in_(RUNNABLE_STATES)).order_by(Job.id)
            ).all()
            ids: list[int] = []
            for j in jobs:
                if j.id in attempted:
                    continue
                if j.active and self.passive_only:
                    continue  # left untouched; never spawned
                if j.depends_on is not None:
                    dep = s.get(Job, j.depends_on)
                    if dep is None or dep.state != "done":
                        continue
                ids.append(j.id)
            return ids

    # ---- planning: follow-up jobs derived from DB state ----------------------------------
    def plan(self, summary: RunSummary) -> None:
        """Create follow-up jobs from what is in the DB. Idempotent, and re-run at the start of
        every run, so a kill between a parent finishing and its children being created loses
        nothing. Every job still goes through enqueue(): scope and --passive-only gate it."""
        self._try_enqueue(self._passive_wanted(), summary)  # passive planning runs in every mode
        if self.passive_only:
            return  # no active job may be created at all (light/full/enum are active)
        self._try_enqueue(self._active_wanted(), summary)
        self._try_enqueue(self._enumeration_wanted(), summary)
        self._try_enqueue(self._exploit_wanted(), summary)
        self._try_enqueue(self._privesc_wanted(), summary)

    def _enumeration_wanted(self) -> list[tuple[str, str, int | None]]:
        """Per open in-scope service: `safe` rule actions become jobs; `active`/`intrusive`
        ones are written as suggestions only and never become a job (rule 1)."""
        with self.store.session() as s:
            jobs, suggestions = plan_enumeration(s, self.rules, self.scope)
            for host_id, title, cmd in suggestions:
                exists = s.scalar(
                    select(Finding.id).where(Finding.kind == "suggestion", Finding.command == cmd)
                )
                if exists is None:
                    s.add(
                        Finding(
                            host_id=host_id,
                            kind="suggestion",
                            title=title,
                            detail="Not run automatically; review scope and run it yourself.",
                            command=cmd,
                            severity="info",
                        )
                    )
        return [(module, target, None) for module, target in jobs]

    def _exploit_wanted(self) -> list[tuple[str, str, int | None]]:
        """Exploit mapping (DESIGN §7.4): one `exploit` job per open, in-scope service with a
        known product. It is a local searchsploit-database query, not a target contact, so it
        is planned alongside enumeration rather than gated like `light`/`full`/`enum`. Shares
        the services.yaml `lookup` toggle with the M3 `lookup` job: both only ever consult the
        local exploit-db, so one switch turns that off entirely."""
        if not self.rules.lookup:
            return []
        with self.store.session() as s:
            rows = s.execute(
                select(Host.ip, Service.port, Service.proto)
                .join(Service, Service.host_id == Host.id)
                .where(
                    Host.in_scope,
                    Service.state == "open",
                    Service.product.is_not(None),
                    Service.product != "",
                )
            ).all()
        return [
            ("exploit", make_target(ip, port, proto, EXPLOIT_KEY), None)
            for ip, port, proto in rows
            if self.scope.allows(ip)
        ]

    def _privesc_wanted(self) -> list[tuple[str, str, int | None]]:
        """PrivEsc advisor (DESIGN §7.5): one `privesc` job per in-scope host. A local
        catalog/loot match, never a target contact. Like `enum`/`exploit`, once a host's job is
        `done` it stays done; re-running the advisor after a `privesc-ingest` means resetting
        that host's job to `pending` first (same resume rule as every other module)."""
        if not self.catalog:  # empty catalog = advisor disabled, same idea as rules.lookup
            return []
        with self.store.session() as s:
            ips = [h.ip for h in s.scalars(select(Host).where(Host.in_scope).order_by(Host.id))]
        return [("privesc", ip, None) for ip in ips if self.scope.allows(ip)]

    def _try_enqueue(self, wanted: list[tuple[str, str, int | None]], summary: RunSummary) -> None:
        for module, target, dep in wanted:
            try:
                self.enqueue(module, target, depends_on=dep)
            except (ScopeViolation, PassiveOnlyViolation) as e:
                note = f"{module} {target}: not queued ({e})"
                if note not in summary.notes:
                    summary.notes.append(note)

    def _passive_wanted(self) -> list[tuple[str, str, int | None]]:
        """Resolve every in-scope subdomain a collector found (one `resolve` job per name)."""
        with self.store.session() as s:
            names = s.scalars(
                select(Finding.title).where(Finding.kind == "subdomain").order_by(Finding.id)
            ).all()
        return [("resolve", n, None) for n in names if n not in self.scope.domains]

    def verify_scope(self) -> int:
        """Scope verification (DESIGN §7.1), run last: re-check every collected host and name
        against scope. Never deletes (rule 4): out-of-scope rows are flagged and stay as data.
        In-scope is decided only by the scope file, never inferred from where a name resolved
        from. Idempotent."""
        changed = 0
        with self.store.session() as s:
            for h in s.scalars(select(Host)):
                allowed = self.scope.allows(h.ip)
                if h.in_scope != allowed:
                    h.in_scope = allowed
                    changed += 1
            for f in s.scalars(select(Finding).where(Finding.kind == "subdomain")):
                if not self.scope.allows(f.title):
                    f.kind, f.detail = "pruned", "out of scope"
                    changed += 1
        return changed

    def _active_wanted(self) -> list[tuple[str, str, int | None]]:
        with self.store.session() as s:
            hosts = [h.ip for h in s.scalars(select(Host).where(Host.in_scope).order_by(Host.id))]
            open_ips = set(
                s.scalars(
                    select(Host.ip)
                    .join(Service, Service.host_id == Host.id)
                    .where(Service.state == "open")
                )
            )
            light_done = {
                j.target: j.id
                for j in s.scalars(select(Job).where(Job.module == "light", Job.state == "done"))
            }
        wanted: list[tuple[str, str, int | None]] = [("light", ip, None) for ip in hosts]
        wanted += [
            ("full", ip, jid)
            for ip, jid in light_done.items()
            if self.settings.full_all or ip in open_ips  # the full-scan policy
        ]
        return wanted

    async def run(self) -> RunSummary:
        summary = RunSummary()
        self.requeue_interrupted()
        sem = asyncio.Semaphore(self.settings.max_concurrency)
        attempted: set[int] = set()
        tasks: set[asyncio.Task[None]] = set()
        try:
            while True:
                self.plan(summary)  # new work appears as parents finish; nothing waits on a batch
                for jid in self._runnable_ids(attempted):
                    attempted.add(jid)
                    tasks.add(asyncio.create_task(self._run_job(jid, sem, summary)))
                if not tasks:
                    break
                finished, tasks = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for t in finished:
                    t.result()  # surface unexpected errors
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        self.verify_scope()  # last step; idempotent, so a killed run just does it next time
        return summary

    # ---- one job --------------------------------------------------------------------------
    def _finish(
        self,
        job_id: int,
        state: str,
        summary: RunSummary,
        error: str | None = None,
        exit_code: int | None = None,
    ) -> None:
        with self.store.session() as s:
            job = s.get(Job, job_id)
            assert job is not None
            job.state = state
            job.error = error
            job.exit_code = exit_code
            job.finished = utcnow()
            module, target = job.module, job.target
        setattr(summary, state, getattr(summary, state) + 1)
        self._emit(state, module, target, error)

    def _emit(self, state: str, module: str, target: str, detail: str | None = None) -> None:
        if self.on_event is not None:
            self.on_event(state, module, target, detail)

    async def _run_job(self, job_id: int, sem: asyncio.Semaphore, summary: RunSummary) -> None:
        async with sem:
            with self.store.session() as s:
                job = s.get(Job, job_id)
                assert job is not None
                module, target = job.module, job.target
            handler = self.handlers.get(module)
            if handler is None:
                self._finish(job_id, "failed", summary, error=f"unknown module {module!r}")
                return
            # Scope gate #2: re-checked on every attempt (covers rows inserted directly into the
            # DB and a scope file narrowed between `scan` and `resume`).
            try:
                host = scope_target(handler, target)
            except EnumError as e:
                self._finish(job_id, "failed", summary, error=str(e))
                return
            if not self.scope.allows(host):
                self._finish(job_id, "skipped", summary, error="target not in scope")
                summary.notes.append(f"job {job_id}: {target} is out of scope; skipped")
                return
            if handler.active and self.passive_only:  # belt and braces: never spawn active work
                return
            try:
                tool = tool_name(handler, target)
            except EnumError as e:  # rule removed from services.yaml since the job was planned
                self._finish(job_id, "failed", summary, error=str(e))
                return
            tool_label = tool or module
            tool_path: str | None = None
            if tool is not None:
                tool_path = self.tools.path(tool)
                if tool_path is None:
                    self._skip_missing_tool(job_id, handler, target, tool)
                    self._finish(job_id, "skipped", summary, error=f"{tool} not installed")
                    return

            out_path = handler.output_path(self.settings.artifacts_dir, job_id)
            log_path = self.settings.artifacts_dir / f"job-{job_id}-{module}.log"
            argv: list[str] = []
            if tool_path is not None:
                try:
                    argv = handler.build_argv(tool_path, target, self.settings, out_path)
                except EnumError as e:  # e.g. a banner value that would inject a flag
                    self._finish(job_id, "failed", summary, error=str(e))
                    return
                if handler.needs_raw(self.settings) and self.settings.sudo_prefix:
                    argv = [*self.settings.sudo_prefix, *argv]
            with self.store.session() as s:
                job = s.get(Job, job_id)
                assert job is not None
                job.state = "running"
                job.started = utcnow()
                job.finished = None
                job.error = None
                # display only; never executed through a shell
                job.cmd = shlex.join(argv) if argv else f"(built in) {module} {target}"
                cmd_shown = job.cmd
            self._emit("running", module, target, cmd_shown)
            code = 0
            if tool_path is not None:
                try:
                    code = await spawn(
                        argv,
                        targets=[host],
                        scope=self.scope,
                        out_path=log_path,
                        timeout=handler.timeout(self.settings),
                    )
                except (ToolTimeout, OSError, ScopeViolation) as e:
                    self._finish(job_id, "failed", summary, error=str(e))
                    return
            else:  # no subprocess: the handler renders its own output, still kept as an artifact
                text = handler.inline_output(target) or ""
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(text)
            # Raw output is data (rule 4): keep it on disk and in `artifacts` even on failure.
            if not handler.succeeded(code, out_path):
                self._record_artifacts(job_id, tool_label, out_path, log_path, primary=False)
                self._finish(
                    job_id, "failed", summary, error=f"{tool_label} exited {code}", exit_code=code
                )
                return
            try:
                # Parse + artifacts + `done` in ONE transaction: a kill can't leave a half-done job.
                with self.store.session() as s:
                    handler.parse(s, out_path, self.scope, target)
                    if tool is not None:
                        s.execute(  # job really ran now: drop its stale "tool missing" suggestion
                            delete(Finding).where(
                                Finding.kind == "suggestion",
                                Finding.command == handler.suggestion(target, self.settings),
                            )
                        )
                    art_id = self._add_artifacts(s, job_id, tool_label, out_path, log_path)
                    job = s.get(Job, job_id)
                    assert job is not None
                    job.state, job.error, job.exit_code = "done", None, code
                    job.artifact_id, job.finished = art_id, utcnow()
                summary.done += 1
                self._emit("done", module, target)
            except Exception as e:  # malformed tool output must not crash the run
                self._record_artifacts(job_id, tool_label, out_path, log_path, primary=False)
                self._finish(job_id, "failed", summary, error=f"parse error: {e}", exit_code=code)

    # ---- helpers --------------------------------------------------------------------------
    def _add_artifacts(self, s: Session, job_id: int, tool: str, *paths: Path) -> int | None:
        primary: int | None = None
        for p in dict.fromkeys(paths):  # stdout tools use one file as both output and log
            if not p.is_file():
                continue
            art = Artifact(job_id=job_id, path=str(p), tool=tool)
            s.add(art)
            s.flush()
            primary = primary if primary is not None else art.id
        return primary

    def _record_artifacts(
        self, job_id: int, tool: str, xml_path: Path, log_path: Path, *, primary: bool
    ) -> None:
        with self.store.session() as s:
            art_id = self._add_artifacts(s, job_id, tool, xml_path, log_path)
            if primary:
                job = s.get(Job, job_id)
                assert job is not None
                job.artifact_id = art_id

    def _skip_missing_tool(self, job_id: int, handler: JobHandler, target: str, tool: str) -> None:
        """Rule 6: a missing tool becomes a suggestion in the report, not a crash."""
        cmd = handler.suggestion(target, self.settings)
        title = f"{tool} not installed: run {handler.module} manually"
        with self.store.session() as s:
            exists = s.scalar(
                select(Finding.id).where(Finding.kind == "suggestion", Finding.command == cmd)
            )
            if exists is None:
                s.add(
                    Finding(
                        host_id=s.scalar(
                            select(Host.id).where(Host.ip == scope_target(handler, target))
                        ),
                        kind="suggestion",
                        title=title,
                        detail=f"job {job_id} skipped: `{tool}` was not found on PATH.",
                        command=cmd,
                        severity="info",
                    )
                )
