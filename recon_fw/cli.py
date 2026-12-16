"""CLI entrypoint: scan, resume, report, status. The CLI is the engine (no HTTP control plane)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from recon_fw import report as report_mod
from recon_fw.config import Scope, ScopeError, Settings, load_scope, load_settings
from recon_fw.modules.enumerate import RulesError, load_rules
from recon_fw.modules.privesc import PrivescError, ingest_local_enum, load_catalog
from recon_fw.orchestrator import Orchestrator, RunSummary
from recon_fw.store import Store, StoreNotFound
from recon_fw.tools import KNOWN_TOOLS, ToolRegistry

app = typer.Typer(add_completion=False, no_args_is_help=True, help=__doc__)
console = Console()
err = Console(stderr=True)

ScopeOpt = Annotated[Path, typer.Option("--scope", help="scope.yaml (cidrs/domains); required.")]
WorkdirOpt = Annotated[
    Path, typer.Option("--workdir", help="Directory holding recon.db and artifacts/.")
]
ConfigOpt = Annotated[Path | None, typer.Option("--config", help="Optional settings YAML.")]
PassiveOpt = Annotated[
    bool, typer.Option("--passive-only", help="Never create or run an active job.")
]
ExploitOpt = Annotated[
    bool,
    typer.Option(
        "--exploit",
        help="Reserved (DESIGN §6). Exploit mapping always stores ranked findings only; "
        "this build never executes an exploit, so the flag currently gates nothing.",
    ),
]
PrivescRunOpt = Annotated[
    bool,
    typer.Option(
        "--privesc-run",
        help="Reserved (DESIGN §6). The privesc advisor always stores ranked findings only; "
        "this build never runs a technique or the local-enum pack, so the flag currently "
        "gates nothing.",
    ),
]
MaxRateOpt = Annotated[int | None, typer.Option("--max-rate", help="nmap --max-rate (pps).")]
TimingOpt = Annotated[int | None, typer.Option("-T", help="nmap timing template 0-5.")]
QuietOpt = Annotated[
    bool, typer.Option("--quiet", "-q", help="No live per-job progress lines (stderr).")
]

_STATE_STYLE = {"running": "cyan", "done": "green", "failed": "red", "skipped": "yellow"}


def _progress(state: str, module: str, target: str, detail: str | None) -> None:
    """One stderr line per job transition. Target-derived text is markup-escaped."""
    style = _STATE_STYLE.get(state, "white")
    tail = f"  {escape(detail)}" if detail else ""
    err.print(
        f"[{style}]{state:<7}[/{style}] {escape(module)} {escape(target)}{tail}", highlight=False
    )


def _fail(msg: str, code: int = 2) -> typer.Exit:
    err.print(f"[red]error:[/red] {msg}")
    return typer.Exit(code)


@app.callback()
def _main() -> None:
    # Rule 3: never run as root. Elevate only specific subprocesses via sudo_prefix/setcap.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise _fail("refusing to run as root; run as a normal user (see README: setcap nmap)")


def _setup(
    scope_path: Path, workdir: Path, config: Path | None, max_rate: int | None, timing: int | None
) -> tuple[Scope, Settings]:
    try:
        scope = load_scope(scope_path)
        settings = load_settings(config, workdir=workdir, max_rate=max_rate, nmap_timing=timing)
    except (ScopeError, ValueError) as e:
        raise _fail(str(e)) from e
    return scope, settings


def _orchestrator(
    store: Store,
    scope: Scope,
    settings: Settings,
    passive_only: bool,
    exploit_run: bool = False,
    privesc_run: bool = False,
    quiet: bool = False,
) -> Orchestrator:
    try:
        rules = load_rules(settings.services_file)
    except RulesError as e:
        raise _fail(str(e)) from e
    try:
        catalog = load_catalog(settings.privesc_file)
    except PrivescError as e:
        raise _fail(str(e)) from e
    tools = ToolRegistry.detect({*KNOWN_TOOLS, *rules.tools()})
    return Orchestrator(
        store,
        scope,
        settings,
        tools,
        passive_only=passive_only,
        exploit_run=exploit_run,
        privesc_run=privesc_run,
        rules=rules,
        catalog=catalog,
        on_event=None if quiet else _progress,
    )


def _report_run(orch: Orchestrator, summary: RunSummary) -> None:
    for note in summary.notes:
        err.print(f"[yellow]{note}[/yellow]")
    missing = orch.tools.missing()
    if missing:
        err.print(
            f"[yellow]missing tools: {', '.join(missing)}; their actions are suggestions "
            f"in `recon_fw report`[/yellow]"
        )
    console.print(
        f"done={summary.done} failed={summary.failed} skipped={summary.skipped}"
        + ("  (passive-only: no active jobs)" if orch.passive_only else "")
    )


@app.command()
def scan(
    scope: ScopeOpt,
    workdir: WorkdirOpt = Path("recon_out"),
    config: ConfigOpt = None,
    passive_only: PassiveOpt = False,
    exploit: ExploitOpt = False,
    privesc_run: PrivescRunOpt = False,
    max_rate: MaxRateOpt = None,
    timing: TimingOpt = None,
    quiet: QuietOpt = False,
) -> None:
    """Seed jobs from the scope file and run them (resumes automatically if a DB exists)."""
    sc, settings = _setup(scope, workdir, config, max_rate, timing)
    store = Store(settings.db_path)
    orch = _orchestrator(store, sc, settings, passive_only, exploit, privesc_run, quiet)
    orch.sync_scope()
    orch.seed()
    _report_run(orch, asyncio.run(orch.run()))
    store.close()


@app.command()
def resume(
    scope: ScopeOpt,
    workdir: WorkdirOpt = Path("recon_out"),
    config: ConfigOpt = None,
    passive_only: PassiveOpt = False,
    exploit: ExploitOpt = False,
    privesc_run: PrivescRunOpt = False,
    max_rate: MaxRateOpt = None,
    timing: TimingOpt = None,
    quiet: QuietOpt = False,
) -> None:
    """Re-queue interrupted jobs, run pending/failed ones, skip done ones. Seeds nothing new."""
    sc, settings = _setup(scope, workdir, config, max_rate, timing)
    if not settings.db_path.is_file():
        raise _fail(f"no database at {settings.db_path}; nothing to resume (run `scan`)")
    store = Store(settings.db_path)
    orch = _orchestrator(store, sc, settings, passive_only, exploit, privesc_run, quiet)
    orch.sync_scope()
    _report_run(orch, asyncio.run(orch.run()))
    store.close()


@app.command(name="privesc-ingest")
def privesc_ingest(
    host: Annotated[str, typer.Argument(help="In-scope host IP already in the database.")],
    transcript: Annotated[
        Path, typer.Argument(help="File with the pasted local-enum pack output.")
    ],
    scope: ScopeOpt,
    workdir: WorkdirOpt = Path("recon_out"),
) -> None:
    """Store pasted local-enum pack output as loot (DESIGN §7.5a). Parses nothing live, never
    contacts the target: the operator ran the script themselves and is pasting its output back
    in so the next `scan`/`resume` can refine the privesc ranking from it."""
    try:
        sc = load_scope(scope)
    except ScopeError as e:
        raise _fail(str(e)) from e
    try:
        text = transcript.read_text()
    except OSError as e:
        raise _fail(f"cannot read {transcript}: {e}") from e
    db_path = workdir / "recon.db"
    if not db_path.is_file():
        raise _fail(f"no database at {db_path}; nothing to ingest into (run `scan` first)")
    store = Store(db_path)
    try:
        ingest_local_enum(store, sc, host, text)
    except (ScopeError, PrivescError) as e:
        raise _fail(str(e)) from e
    finally:
        store.close()
    console.print(f"stored local-enum transcript for {host} ({len(text)} bytes)")


@app.command()
def report(
    workdir: WorkdirOpt = Path("recon_out"),
    fmt: Annotated[str, typer.Option("--format", help="console | md | html")] = "console",
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Write md/html here.")] = None,
    watch: Annotated[
        bool, typer.Option("--watch", help="Re-render whenever the DB changes (Ctrl-C to stop).")
    ] = False,
    interval: Annotated[
        float, typer.Option("--interval", min=0.2, help="Watch poll seconds.")
    ] = 2.0,
) -> None:
    """Render the report (read-only view over the DB)."""
    if fmt not in ("console", "md", "html"):
        raise _fail("--format must be console, md or html")
    if watch:
        if fmt != "console" and out is None:
            raise _fail("--watch with md/html needs --out FILE")

        def draw(data: report_mod.ReportData) -> None:
            if fmt == "console":
                console.clear()
                report_mod.print_console(data, console)
            else:
                assert out is not None
                report_mod.write(data, fmt, out)

        try:
            report_mod.watch(workdir / "recon.db", draw, interval=interval)
        except KeyboardInterrupt:
            pass
        return
    try:
        store = Store(workdir / "recon.db", read_only=True)
    except StoreNotFound as e:
        raise _fail(str(e)) from e
    data = report_mod.collect(store)
    store.close()
    if fmt == "console":
        report_mod.print_console(data, console)
    elif out is not None:
        report_mod.write(data, fmt, out)
        console.print(f"wrote {out}")
    else:
        typer.echo(report_mod.render(data, fmt))


@app.command()
def dashboard(
    workdir: WorkdirOpt = Path("recon_out"),
    host: Annotated[str, typer.Option("--host", help="Bind address (loopback by default).")] = (
        "127.0.0.1"
    ),
    port: Annotated[int, typer.Option("--port")] = 8765,
    allow_non_loopback: Annotated[
        bool,
        typer.Option(
            "--allow-non-loopback",
            help="Permit binding a non-loopback --host (e.g. 0.0.0.0 inside Docker). The data "
            "is recon loot and there is no auth: publish the port to host loopback only.",
        ),
    ] = False,
) -> None:
    """Serve the read-only dashboard (GET-only; cannot launch or configure scans)."""
    if host not in ("127.0.0.1", "localhost", "::1") and not allow_non_loopback:
        raise _fail(
            f"refusing to bind {host}: the dashboard has no auth; pass --allow-non-loopback"
        )
    try:
        import uvicorn

        from recon_fw.web import create_app
    except ImportError as e:
        raise _fail("dashboard needs the optional extra: pip install 'recon_fw[web]'") from e
    db_path = workdir / "recon.db"
    if not db_path.is_file():
        raise _fail(f"no database at {db_path} (run `recon_fw scan` first)")
    extra = () if host in ("0.0.0.0", "::") else (host,)  # wildcard binds add no extra names
    uvicorn.run(create_app(db_path, extra), host=host, port=port, log_level="warning")


@app.command()
def query(
    preset: Annotated[
        str | None, typer.Argument(help="Preset name; omit to list them (see --sql for ad-hoc).")
    ] = None,
    sql: Annotated[
        str | None, typer.Option("--sql", help="Ad-hoc read-only SELECT/WITH statement.")
    ] = None,
    workdir: WorkdirOpt = Path("recon_out"),
    limit: Annotated[int, typer.Option(help="Max rows to show.")] = 500,
) -> None:
    """Query the engagement database (read-only). e.g. `recon_fw query services`."""
    from rich.table import Table

    from recon_fw import query as q

    if sql is None and preset is None:
        for name, (desc, _) in q.PRESETS.items():
            console.print(f"[bold]{name:<12}[/bold] {desc}")
        console.print('\nad-hoc: recon_fw query --sql "SELECT ... FROM hosts"')
        return
    if sql is None:
        assert preset is not None
        if preset not in q.PRESETS:
            raise _fail(f"unknown preset {preset!r}; run `recon_fw query` to list them")
        sql = q.PRESETS[preset][1]
    else:
        try:
            sql = q.check_select(sql)
        except q.QueryError as e:
            raise _fail(str(e)) from e
    db = workdir / "recon.db"
    if not db.is_file():
        raise _fail(f"no database at {db} (run `recon_fw scan` first)")
    try:
        cols, rows = q.run_query(db, sql, limit)
    except q.QueryError as e:
        raise _fail(str(e)) from e
    table = Table(*cols, show_lines=False)
    for row in rows:
        table.add_row(*(escape("" if v is None else str(v)) for v in row))
    console.print(table)
    console.print(f"{len(rows)} row(s)")


@app.command()
def status(workdir: WorkdirOpt = Path("recon_out")) -> None:
    """Job counts and host count (read-only)."""
    try:
        store = Store(workdir / "recon.db", read_only=True)
    except StoreNotFound as e:
        raise _fail(str(e)) from e
    data = report_mod.collect(store)
    store.close()
    console.print("jobs: " + ", ".join(f"{k}={v}" for k, v in data.job_counts.items()))
    console.print(f"hosts: {len(data.hosts)}")


if __name__ == "__main__":
    app()
