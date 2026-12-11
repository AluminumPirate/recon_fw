# recon_fw — Design Spec

An end-to-end reconnaissance → privilege-escalation **automation and advisory**
framework for **authorized security labs** (Metasploitable 2, HTB, THM). It drives one
engagement from a seed through recon, enumeration, exploit mapping, and privesc advice,
storing every result so runs are resumable and the report fills in live.

> Read `CLAUDE.md` first for the non-negotiable rules. This file is the *what* and the
> *done-criteria*; `CLAUDE.md` is the *invariants*. Build in milestone order (M0 first).

## 1. Goals & operating principles

1. **Suggest first, run on opt-in.** Default run enumerates and emits ranked,
   ready-to-paste commands. Exploitation and privesc execution are gated behind
   explicit flags that default off.
2. **Scope-gated.** A mandatory scope file bounds everything; `--passive-only` is
   absolute; passive and active steps are separated.
3. **Idempotent & resumable.** Every unit of work is a job row with state; reruns
   resume and never redo done work.
4. **Everything is data.** Raw tool output → disk; parsed → DB; the report is a view.
5. **Politeness by default.** Concurrency caps and nmap rate limits on by default.
6. **Portable core, graceful degradation.** The orchestrator is pure Python; external
   tools are detected at runtime and missing ones become suggestions, not crashes.

## 2. Architecture

A single resumable pipeline. The orchestrator drives each phase as a job, and every job
reads and writes one shared store.

```mermaid
flowchart TD
    seed["Seed: domain / CIDR"] --> passive["Passive recon"]
    passive --> scan["Active scan (tiered nmap)"]
    scan --> enum["Enumerate (rules engine)"]
    enum --> exploit["Exploit mapping — suggest (opt-in)"]
    exploit --> privesc["PrivEsc advise — suggest (opt-in)"]
    privesc --> report["Report (live)"]
    store[("Store: SQLite + artifacts<br/>jobs · hosts · services · findings · loot")]
    passive <-. "read / write" .-> store
    scan <-.-> store
    enum <-.-> store
    exploit <-.-> store
    privesc <-.-> store
    report -. "reads" .-> store
```

Exploit mapping and privesc are the only offensive phases — suggested by default, run
only on an explicit, in-scope opt-in.

## 3. Tech stack & layout

- **Python 3.11+**, `asyncio` — tools spawned via `asyncio.create_subprocess_exec`
  (argv list, never `shell=True` with target interpolation), output streamed to disk.
- **CLI**: `typer` — subcommands `scan`, `resume`, `report`, `status`.
- **Store**: `SQLAlchemy` + **SQLite** — one file, zero-config, resumable, inspectable.
- **Config / models**: `pydantic`; scope and settings files are YAML, read with `pyyaml`.
- **nmap parsing**: `python-libnmap`, or parse `-oX` XML directly.
- **Report**: `jinja2` (Markdown/HTML), `rich` (console).
- **Optional web dashboard (M6)**: `FastAPI`, read-only over the DB.

```
recon_fw/
  cli.py            # typer entrypoint (scan, resume, report, status)
  config.py         # scope + settings (pydantic)
  tools.py          # external-tool detection (shutil.which) + registry
  store/            # SQLAlchemy models + session + migrations
  orchestrator.py   # job queue, dependency DAG, concurrency, resume
  modules/
    passive.py      # dorking, dig/AXFR, crt.sh, whois/ASN, subs, shodan
    scan.py         # tiered nmap + XML parsing
    enumerate.py    # service -> action rules engine
    exploits.py     # version -> CVE / searchsploit correlation
    privesc.py      # local-enum pack + technique catalog
  rules/
    services.yaml   # enumeration rules (editable, no code change) — seed in Appendix A
    privesc.yaml    # privesc technique catalog — seed in Appendix B
  report/           # jinja2 templates (+ FastAPI app at M6)
  web/              # optional read-only dashboard (M6)
tests/              # pytest suite + tests/fixtures (nmap XML); lives at the repo root
```

**Privilege handling.** Do not run the framework as root. Only elevate the specific
subprocesses that need raw sockets (nmap `-sS`, `-O`) via a configurable `sudo` prefix —
or document `setcap cap_net_raw+eip $(which nmap)` and drop sudo entirely (nmap also needs
`NMAP_PRIVILEGED=1` in the environment, or `--privileged`, to use the capability; the
orchestrator passes its environment through to subprocesses). Refresh the
sudo timestamp up front (`sudo -v`) for long runs; keep nothing root-owned in the
project dir.

## 4. Data model

One SQLite file holds the whole engagement. `jobs` is the resume engine; the rest is
normalized findings.

| Table | Key columns | Purpose |
| --- | --- | --- |
| `scope` | id, kind (cidr/domain), value, active | What is in bounds; nothing runs outside it |
| `hosts` | id, ip, hostname, os, source, in_scope | Discovered hosts, passive + active |
| `services` | id, host_id, port, proto, name, product, version, state | Per-port service/version from nmap |
| `findings` | id, host_id, service_id, kind, title, detail, command, severity | Enumeration results, suggested commands, CVE candidates |
| `jobs` | id, module, target, state, active, cmd, started, finished, exit_code, artifact_id, depends_on, error | Work queue + resume ledger. `active` = contacts-target flag (§4.1); unique on (module, target) |
| `artifacts` | id, job_id, path, tool, created | Raw tool output on disk |
| `loot` | id, host_id, kind (cred/hash/file), value, source | Credentials, hashes, files to reuse |

`jobs.state` ∈ {pending, running, done, failed, skipped}. State + raw output both
persist, so a killed run resumes: jobs left `running` are reset to `pending`;
`pending`, `failed` **and `skipped`** jobs are re-queued; `done` jobs are never re-run.
`skipped` is re-queued because a skip (tool missing, target out of scope) is not
completed work — installing the tool, or widening scope, takes effect on the next run.
**The scope check re-runs on every attempt**, so a job whose target has since left scope
(narrowed scope file, tampered row) is skipped again, never spawned. A job's parse,
artifact rows and `done` state commit in one transaction, so a kill cannot leave a
half-finished job marked done.

### 4.1 Two orthogonal job dimensions

Do not conflate these; they gate different things.

| Dimension | Values | Stored as | Gates |
| --- | --- | --- | --- |
| **Contacts-target** | yes / no | `jobs.active` (bool) | `--passive-only`: a contacts-target job is never created or run in that mode |
| **Intrusiveness** | `safe` / `active` / `intrusive` | tag on the module or rule | auto-run vs suggest: only `safe` may run automatically; the rest are emitted as suggested commands |

They vary independently. Example: **nmap discovery (`-sn`) is tagged `safe`** — it may
auto-run — **but it contacts the target**, so `jobs.active = true` and `--passive-only`
refuses it. Passive lookups (crt.sh, whois) are `safe` and do not contact the target.
Note the name clash: the intrusiveness *tag* `active` (§7.3) is unrelated to the
`jobs.active` *column*, which is the contacts-target flag.

## 5. Orchestration & concurrency

- **Dependency DAG.** Jobs declare `depends_on`: discovery → light scan → full scan →
  per-service enumeration → exploit mapping. A job runs only when its deps are `done`.
- **Parallel where independent.** All passive collectors fan out at once; per-host
  scans and per-service enumerations run concurrently under an `asyncio.Semaphore`.
- **Accumulating, not blocking.** Each job writes results to the DB on completion, so
  the report fills live. A slow `-p-` scan is one job others don't wait on.
- **Politeness.** Global concurrency cap + nmap `--max-rate` / `-T` from config;
  per-tool timeouts stop a dead host stalling a batch.
- **Resume.** On startup reset `running` → `pending`, re-queue pending/failed/skipped,
  never touch done; scope is re-checked on every attempt (§4). Follow-up jobs (light →
  full) are derived from the DB on every run, not held in memory, so a kill between a
  parent finishing and its children being created loses nothing. SQLite + on-disk
  output make it crash-safe.

## 6. Interfaces

- **CLI is the engine and source of truth.** `scan` (start/continue a run), `resume`,
  `report`, `status`. Flags: `--scope`, `--passive-only`, `--exploit` (off),
  `--privesc-run` (off), `--max-rate`, `-T`, `--watch`.
- **Optional read-only web dashboard (M6).** FastAPI reading the same DB, auto-
  refreshing — the "pop back once results exist" view. A React SPA over a read-only
  `/api` is a fine alternative.
- **No control-plane GUI.** Never expose scan-launching/configuration over HTTP; that
  turns the tool into a networked attack controller. Any UI is read-only.

## 7. Modules

### 7.1 Passive recon (`modules/passive.py`)
Independent jobs, each normalizing into `hosts`/`findings`. All passive except where
noted. Dorking (build `site:`/`filetype:`/`inurl:` URLs as suggestions; don't scrape
Google), `waybackurls`/`gau`, `dig` A/MX/NS/TXT/SOA + AXFR attempt per NS, `crt.sh`
JSON, `sublist3r`/`amass -passive` (passive) vs `dnsenum`/`fierce` (active, flag-gated),
`whois` + ASN→netblocks, Shodan (API key in config). A **scope-verification** step runs
last and prunes anything not resolving to the scoped org.

### 7.2 Active scanning (`modules/scan.py`)
Tiered nmap, each tier a job type. All tiers are `safe`-tagged but contact the target
(`jobs.active = true`), so none exists under `--passive-only`.
1. **Discovery** — `nmap -sn` across scope → live hosts.
2. **Light** — `nmap --top-ports 100 -sV` per live host (job target = the host IP).
3. **Full** — `nmap -p- -sV -sC` per flagged host; depends on that host's light job.
   `-O` is off unless `full_os_detect: true` (it needs raw sockets, so only then does the
   job count as `needs_raw` and get the `sudo_prefix`).

**Full-scan policy:** a host is flagged when its light scan is `done` **and** found at
least one port with `state="open"`, or when `full_all: true` in config (default false).
Unflagged hosts get no full job; the report says why.

Every tier gets `-T` / `--max-rate` from config. Full scans have their own
`full_timeout` (default 7200 s): `-p-` at the default `--max-rate 100` needs ≥ 655 s just
to send probes, past the 900 s `tool_timeout`.

Each scan writes `-oX`; the XML is parsed **by attribute, never by position** (an
`<address>`'s `addrtype`, a `<port>`'s `portid`/`protocol`, `<state state>`,
`<service name|product|version>`) and upserted into `hosts`/`services` on
(host, port, proto). Services are attached only to the host whose address equals the job
target and is in scope. `-sC` script output stays in the raw artifact; parsing it is the
enumeration module's job (M3). Full scans run under the concurrency cap alongside other
jobs; nothing waits on a slow `-p-` except its own dependents.

### 7.3 Enumeration engine (`modules/enumerate.py`)
The core "suggest commands per service" idea. A declarative rules file maps a service to
actions, each a command template with placeholders and a safety tag. On discovery, the
engine materializes concrete commands into `findings`, **auto-runs `safe` ones**, and
leaves `active`/`intrusive` ones as suggestions. It also appends a
`searchsploit {product} {version}` lookup per service. New services = new rules, not
code. Seed rules in **Appendix A**.

### 7.4 Exploit mapping (`modules/exploits.py`)
Per `(product, version)`: `searchsploit --json` → ranked candidates; optional offline
CVE/NVD lookup for references/severity; store each in `findings` with its searchsploit
path or msf module and a reference link. **Suggest, not run** — `--exploit` is the only
thing that may launch anything, and it defaults off.

### 7.5 PrivEsc knowledge base (`modules/privesc.py`)
Two parts. **(a) Local-enum pack** — a script (and a parser for its output) covering
`whoami`, `uname -a`, `sudo -l`, `find / -perm -4000 -type f 2>/dev/null`, cron files,
world-writable paths, `ps aux`, readable `/etc/shadow`. Print it to run on the target,
or parse pasted output. **(b) Technique catalog** (Appendix B): each entry declares
detection + action + risk; the advisor matches detected conditions (kernel version,
SUID list, sudo rules) to entries and ranks **quick-win-first, kernel/DirtyCow last**
(riskiest — can crash the host). Optional: wire `local_exploit_suggester` / linPEAS.

## 8. Portability (Kali + Mac)

- **Target runtime: Kali Linux** — the full toolchain (nmap, smbmap, smbclient,
  searchsploit, sublist3r, dnsenum, fierce, msfconsole, snmp-check, dirsearch) ships
  preinstalled.
- **Core is cross-platform.** Orchestrator, store, CLI, and report are pure Python and
  run on macOS. External tools vary; rule 6 (tool detection + graceful degradation)
  means on macOS you get the core plus whatever is installed (nmap/dig/whois via brew,
  Python tools via pip) and *suggestions* for the rest.
- **"Runs anywhere" path: a Kali-based Docker image (M6).** Carries the full toolchain;
  run the container from macOS or Kali for identical behavior. This is the recommended
  way to get Mac parity without fighting Homebrew.

## 9. Reporting

The report is a pure view over the DB, always available mid-run. `report` renders
Markdown + HTML (jinja2) and a `rich` console summary. `--watch` re-renders as jobs
complete. Structure mirrors the phases: a card per host with services, suggested
enumeration commands, exploit candidates, and privesc notes. Exports a per-host
**command playbook** — the ranked, ready-to-paste commands you work from in the lab.

## 10. Build roadmap & acceptance criteria

Each milestone is independently useful against Meta2. A milestone is done only when its
criteria pass.

**M0 — Skeleton (do this first).**
- `recon_fw scan --scope scope.yaml` runs `nmap -sn`, writes live hosts to SQLite;
  `recon_fw report` lists them.
- CLI has `scan`, `resume`, `report`, `status`.
- **Resume proven by test**: kill mid-run, rerun → completed jobs are skipped, no work
  repeated.
- **Scope test**: a target outside `scope.yaml` is never passed to any subprocess.

**M1 — Active scanning.** Light + full tiers parse `-oX` into `services`; report shows
per-host services (a card per host); full scan runs only on policy-flagged hosts (§7.2).
Parsing is attribute-driven and tested against a schema-accurate fixture.

> **TODO (validation gap):** every nmap parser (`-sn` in M0, `-sV` in M1) is verified only
> against fixtures built to nmap's XML schema and a fake nmap — **not** a live run. Before
> relying on results, run `recon_fw scan` against a live Metasploitable 2 and diff the
> `services` table against the raw `artifacts/*.xml`.

**M2 — Passive recon.** Collectors run in parallel; results normalized into
`hosts`/`findings`; scope verification prunes out-of-scope; **`--passive-only` emits
zero active jobs (test).**

**M3 — Enumeration engine.** `services.yaml` drives enumeration; `safe` actions
auto-run, `active`/`intrusive` stored as suggestions; adding a service requires editing
YAML only (no code change) — covered by a test.

**M4 — Exploit mapping.** searchsploit/CVE correlation yields ranked candidates in
`findings`; **no exploit runs unless `--exploit` is passed (test).** `--exploit` is accepted
on the CLI but is currently inert: nothing in this build executes an exploit regardless of
the flag, so the acceptance test is satisfied vacuously; wiring real execution is a decision
to raise, not to make silently (CLAUDE.md rule 1 / security posture).

> **TODO (validation gap):** `recon_fw/modules/exploits.py`'s `--json` parsing is verified
> only against a hand-written fixture (`tests/test_exploits.py`'s `CANDIDATES`), not a real
> `searchsploit` (not installed on this dev machine — `which searchsploit` found nothing).
> Before relying on results: (1) **field names** — confirm a real install's JSON actually
> uses `Date`/`Type`/`Platform`/`Codes`/`EDB-ID`/`Path`; a newer exploitdb release may use
> different keys (e.g. `Date_Published`), which would silently rank/parse as "no CVE" or
> drop fields rather than error. (2) **exit code on zero hits** — confirm `searchsploit`
> exits `0` when a product has no matches; if it exits non-zero instead, `succeeded()`
> currently marks that job `failed`, and it would be re-queued (not skipped) on every run
> for every service with no candidates.

**M5 — PrivEsc advisor.** `privesc.yaml` catalog + local-enum pack; advisor ranks
techniques by detected conditions, quick-win first; **nothing executes unless
`--privesc-run` is passed (test).**

> **Docker validated (arm64, Docker Desktop on macOS):** the image builds, every tool in
> `KNOWN_TOOLS` + `services.yaml` is on PATH as uid 1000, and `nmap -sS`/`-O` run non-root.
> Not run live: a full `recon_fw scan` inside the container against a lab target, and amd64.

**M6 — Polish.** Live `--watch` report; optional read-only FastAPI dashboard; Kali-based
Docker image runs the full toolchain from macOS or Kali.

---

## Appendix A — seed `services.yaml`

```yaml
ftp:
  ports: [21]
  actions:
    - {tag: safe, cmd: "nmap -sV --script ftp-anon,ftp-syst -p{port} {ip}"}
ssh:
  ports: [22]
  actions:
    - {tag: safe, cmd: "nmap -sV --script ssh2-enum-algos -p{port} {ip}"}
smtp:
  ports: [25, 465, 587]
  actions:
    - {tag: safe,   cmd: "nmap -p{port} --script smtp-commands {ip}"}
    - {tag: active, cmd: "smtp-user-enum -M VRFY -U users.txt -t {ip}"}
http:
  ports: [80, 8080, 8180]
  actions:
    - {tag: safe,   cmd: "whatweb http://{ip}:{port}"}
    - {tag: safe,   cmd: "nmap -p{port} --script http-title,http-headers,http-methods {ip}"}
    - {tag: active, cmd: "dirsearch -u http://{ip}:{port}/"}
smb:
  ports: [139, 445]
  actions:
    - {tag: safe,      cmd: "smbmap -H {ip}"}
    - {tag: safe,      cmd: "nmap --script smb-enum-shares,smb-enum-users,smb-os-discovery -p{port} {ip}"}
    - {tag: safe,      cmd: "smbclient -L //{ip}/ -N"}
    - {tag: intrusive, cmd: "msfconsole -q -x 'use auxiliary/scanner/smb/smb_lookupsid; set RHOSTS {ip}; run; exit'"}
snmp:
  ports: [161]
  actions:
    - {tag: safe, cmd: "snmp-check {ip}"}
    - {tag: safe, cmd: "nmap -sU -p{port} --script snmp-info {ip}"}
rpc:
  ports: [111, 135]
  actions:
    - {tag: safe, cmd: "rpcinfo -p {ip}"}
    - {tag: safe, cmd: "rpcclient -U \"\" -N {ip} -c enumdomusers"}
mysql:
  ports: [3306]
  actions:
    - {tag: safe, cmd: "nmap -sV -p{port} --script mysql-info {ip}"}
```

## Appendix B — seed `privesc.yaml`

```yaml
# ranked quick-win first; kernel/DirtyCow last (riskiest, can crash the host)
techniques:
  - id: cred_reuse
    detect: "cracked hash in loot (e.g. msfadmin)"
    action: "reuse on ssh / su / service logins"
    risk: low
  - id: sudo_misconfig
    detect: "sudo -l shows (ALL) ALL or a GTFOBins-listed binary"
    action: "run the matching GTFOBins sudo escape"
    risk: low
  - id: suid_abuse
    detect: "find / -perm -4000 hits a GTFOBins binary (e.g. old nmap)"
    action: "GTFOBins SUID escape; e.g. nmap --interactive then !sh"
    risk: low
  - id: cron_hijack
    detect: "world-writable script referenced by a root cron job"
    action: "overwrite the script with a payload; wait for the job"
    risk: medium
  - id: symlink_abuse
    detect: "root process writes to a path the current user controls"
    action: "symlink that path into a privileged location"
    risk: medium
  - id: udev_netlink
    detect: "kernel 2.6.x with udevd using netlink (CVE-2009-1185)"
    action: "the Metasploitable 2 classic; exploit-db 8572"
    risk: medium
  - id: dirtycow
    detect: "kernel vulnerable to CVE-2016-5195"
    action: "last resort — can panic the box; use only when nothing else works"
    risk: high
```
