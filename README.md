# recon_fw

Recon -> privesc automation and advisory framework for **authorized labs only**
(Metasploitable 2, HTB, THM). See `DESIGN.md` (spec) and `CLAUDE.md` (invariants).

Status: **M6** (M0-M5 + live `--watch`, read-only dashboard, Kali Docker image).

```
uv venv --python 3.12 .venv && uv pip install -p .venv/bin/python -e '.[dev]'
recon_fw scan --scope scope.yaml     # discovery -> light scan per live host -> full scan on flagged hosts; reruns resume
recon_fw status | report [--format md|html [-o file]]
recon_fw resume --scope scope.yaml   # re-queue interrupted/failed, skip done
```

`scope.yaml` (required for every run):

```yaml
cidrs: [192.168.56.0/24]
domains: [lab.example]   # used by passive modules (M2); discovery seeds only CIDRs
```

State lives in `./recon_out/` (override with `--workdir`; the same default is used by every
command): `recon.db` plus raw tool output in `artifacts/`.

Never run as root; the tool refuses. For raw-socket scans give nmap the capability instead:
`sudo setcap cap_net_raw,cap_net_admin+eip $(which nmap)` **and** `export NMAP_PRIVILEGED=1`
(nmap otherwise assumes it is unprivileged unless euid is 0 and quits on `-O`/`-sS`), or set
`sudo_prefix: [sudo, -n]` in `--config`.

## Scan tiers (M1)

`nmap -sn` discovery, then `--top-ports 100 -sV` per live host, then `-p- -sV -sC` only on
hosts the light scan found an open port on. All tiers use `-T` / `--max-rate` from config
(default `-T3`, `--max-rate 100`). Settings for `--config`:

```yaml
full_all: false        # true = full-scan every live host, not just those with open ports
full_os_detect: false  # true adds -O to the full scan (raw sockets: setcap, or sudo_prefix)
full_timeout: 7200     # seconds; -p- at --max-rate 100 needs >= 11 min of probing alone
light_top_ports: 100
```

Raw `-oX` output for every job is kept in `recon_out/artifacts/`; `-sC` script output stays there
(it is parsed into findings by the enumeration module, M3, not here).

**Not yet validated against a live box.** The nmap parsers are tested against fixtures built to
nmap's XML schema plus a fake nmap; run a scan against a live Metasploitable 2 and compare the
`services` table with `artifacts/*.xml` before relying on results (see DESIGN.md TODO).

## Polish (M6)

- **Live report:** `recon_fw report --watch [--interval 2]` re-renders the console view whenever the
  DB changes; `--format md|html --watch --out FILE` rewrites the file. Read-only; waits for the DB
  to appear and rides out transient locks.
- **Live progress:** `scan`/`resume` print one stderr line per job (`running`/`done`/`failed`/
  `skipped`, with the command); `-q` silences it.
- **Query the DB:** `recon_fw query` lists presets (`hosts`, `services`, `ports`, `versions`,
  `findings`, `suggestions`, `jobs`, `failed`, `running`, `slowest`, `artifacts`, `loot`);
  `recon_fw query --sql "SELECT ..."` runs ad-hoc read-only SELECTs. Or `sqlite3 -readonly
  recon_out/recon.db`.
- **Dashboard:** `pip install '.[web]'`, then `recon_fw dashboard` serves `http://127.0.0.1:8765`
  (auto-refresh, `/api/report` JSON). GET-only over the DB; it cannot launch or configure scans.
  Binds loopback by default; the data is recon loot, so only change `--host` deliberately.
- **Docker (Kali toolchain):** `docker build -t recon_fw .` then
  `docker run --rm --user $(id -u):$(id -g) -v "$PWD:/work" recon_fw scan --scope scope.yaml`.
  Dashboard from the container: `docker run --rm -p 127.0.0.1:8765:8765 -v "$PWD:/work"
  recon_fw dashboard --host 0.0.0.0 --allow-non-loopback` (published to host loopback only).
  The image runs non-root; nmap has only `cap_net_raw` (so `-sS` works, `-O` already worked in testing; if not it needs
  `--cap-add=NET_ADMIN` and a setcap rebuild). Docker Desktop on macOS cannot reach host-only
  VirtualBox networks; for an HTB/THM VPN inside the container add
  `--cap-add=NET_ADMIN --device /dev/net/tun`. Built and smoke-tested on arm64 (see DESIGN.md).
