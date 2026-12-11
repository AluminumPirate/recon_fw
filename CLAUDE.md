# CLAUDE.md — recon_fw

Agent working rules for this repo. These are **invariants**. Read `DESIGN.md` for the
full spec and the per-milestone acceptance criteria. Build in milestone order
(**M0 first**); do not skip ahead.

## What this is

`recon_fw` is an end-to-end reconnaissance → privilege-escalation **automation and
advisory** framework for **authorized security-lab targets only** (Metasploitable 2,
Hack The Box, TryHackMe). It drives one engagement from a seed (a domain or CIDR)
through recon, enumeration, exploit mapping, and privesc advice, accumulating results
in a resumable store. It is a course project.

## Non-negotiable rules

Violating any of these is a defect, no matter how convenient the shortcut.

1. **Suggest, don't auto-fire.** Only actions tagged `safe` (passive queries, banner
   grabs, nmap discovery NSE) may run automatically. Exploitation and
   privilege-escalation *execution* are **emitted as suggested commands** and run only
   behind an explicit CLI flag (`--exploit`, `--privesc-run`) that defaults OFF. Never
   wire automatic exploitation or automatic privesc, even if asked to "make it one
   command."
2. **Scope is law.** A scope file (CIDRs + domains) is required for any run. Never
   invoke any tool against a host that is not in scope. `--passive-only` is absolute:
   in that mode the orchestrator must never create an active/scanning job. Enforce
   scope at the point where jobs are created, and cover it with a test.
3. **Never run as root.** The orchestrator runs as a normal user. Only subprocesses
   that need raw sockets (nmap `-sS`, `-O`) may be elevated via a configurable `sudo`
   prefix; prefer documenting `setcap cap_net_raw+eip $(which nmap)` so no sudo is
   needed at all. Do not `os.setuid`, do not require running the whole process as root.
4. **Everything is data.** Every external tool's raw output is written to the artifacts
   dir and parsed into the DB. The report is a pure read-only view over the DB.
5. **Idempotent & resumable.** All work is `jobs` rows with a state. A rerun resumes:
   re-queue `pending`/`failed`, skip `done`. Never redo completed work. This must
   survive a hard kill.
6. **Degrade gracefully on missing tools.** Detect external tools with `shutil.which`
   at startup. A missing tool never crashes a run — its actions become suggestions in
   the report. This is what lets the core run on macOS where the Kali toolchain is
   incomplete.
7. **Polite by default.** Concurrency caps and nmap rate limits (`--max-rate`, `-T`)
   are on by default and come from config.

## Stack & conventions

- Python 3.11+. `asyncio` throughout; spawn tools with
  `asyncio.create_subprocess_exec` and an argv list — **never** `shell=True` with an
  interpolated target value.
- CLI: `typer`. Store: `SQLAlchemy` + SQLite. Config/models: `pydantic`. Report:
  `jinja2` + `rich`.
- Add no dependency that isn't named in `DESIGN.md` without flagging it first.
- Full type hints. Format with `black`, lint with `ruff`.
- Every module is a job type behind the orchestrator; no module keeps cross-phase
  state anywhere but the DB.
- Tests with `pytest`. Scope enforcement, the resume loop, and "no active job under
  `--passive-only`" each need a dedicated test.

## Security posture

This is an offensive-capable tool; keep misuse hard by default: suggest-first,
scope-gated, no networked control plane. If a change would let the tool run
exploits/privesc without an explicit in-scope opt-in, or would expose scan-launching
over HTTP, **stop and raise it** rather than implementing it. Any web interface is
**read-only** over the DB.

## Build order

Follow `DESIGN.md` milestones M0 → M6. Each has acceptance criteria; a milestone isn't
done until its criteria pass. Start with M0 (store + job runner + resume + nmap
discovery + report) and prove the resume loop before adding any module.

## Working style

- Create and change code with Write/Edit, never by pasting code into Bash heredocs.
- No inline `python3 - <<EOF` scripts; verify with pytest tests in `tests/` so checks are kept.
- Don't reprint code just written; summarize in 1-3 sentences with `file:line` references.
- No preamble or recap; report only results, failures, and decisions needed from me.
- Run tests with `pytest -q` and show only failures.
- Call the advisor only at milestone start, when stuck, and before declaring a milestone done.
