"""Read-only database queries: named presets plus guarded ad-hoc SELECT. Never writes."""

from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from recon_fw.store import Store

PRESETS: dict[str, tuple[str, str]] = {
    "hosts": (
        "Live hosts with open-service counts",
        "SELECT h.ip, h.hostname, h.os, h.in_scope, COUNT(s.id) AS services "
        "FROM hosts h LEFT JOIN services s ON s.host_id = h.id AND s.state = 'open' "
        "GROUP BY h.id ORDER BY h.ip",
    ),
    "services": (
        "Every open service, by host and port",
        "SELECT h.ip, s.port, s.proto, s.name, s.product, s.version FROM services s "
        "JOIN hosts h ON h.id = s.host_id WHERE s.state = 'open' ORDER BY h.ip, s.port",
    ),
    "ports": (
        "Which hosts expose each port (spot the odd one out)",
        "SELECT s.port, s.proto, s.name, COUNT(*) AS hosts, GROUP_CONCAT(h.ip) AS ips "
        "FROM services s JOIN hosts h ON h.id = s.host_id WHERE s.state = 'open' "
        "GROUP BY s.port, s.proto ORDER BY hosts DESC, s.port",
    ),
    "versions": (
        "Product/version strings (feed for searchsploit / CVE lookup)",
        "SELECT h.ip, s.port, s.product, s.version FROM services s "
        "JOIN hosts h ON h.id = s.host_id "
        "WHERE s.state = 'open' AND s.product IS NOT NULL ORDER BY s.product, s.version",
    ),
    "findings": (
        "Findings by severity",
        "SELECT f.severity, f.kind, h.ip, f.title FROM findings f "
        "LEFT JOIN hosts h ON h.id = f.host_id ORDER BY "
        "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
        "WHEN 'low' THEN 3 ELSE 4 END, h.ip",
    ),
    "suggestions": (
        "Suggested commands (nothing was run)",
        "SELECT h.ip, f.title, f.command FROM findings f "
        "LEFT JOIN hosts h ON h.id = f.host_id WHERE f.kind = 'suggestion' ORDER BY h.ip",
    ),
    "jobs": (
        "Job state counts per module",
        "SELECT module, state, COUNT(*) AS n FROM jobs GROUP BY module, state ORDER BY module",
    ),
    "failed": (
        "Failed/skipped jobs and why",
        "SELECT id, module, target, state, exit_code, error FROM jobs "
        "WHERE state IN ('failed', 'skipped') ORDER BY id",
    ),
    "running": (
        "Jobs in flight right now, with their command",
        "SELECT id, module, target, started, cmd FROM jobs WHERE state = 'running' ORDER BY id",
    ),
    "slowest": (
        "Slowest finished jobs (seconds)",
        "SELECT id, module, target, "
        "ROUND((julianday(finished) - julianday(started)) * 86400, 1) AS secs FROM jobs "
        "WHERE finished IS NOT NULL AND started IS NOT NULL ORDER BY secs DESC LIMIT 15",
    ),
    "artifacts": (
        "Raw tool output files on disk",
        "SELECT a.id, a.job_id, a.tool, a.path FROM artifacts a ORDER BY a.id",
    ),
    "loot": (
        "Stored credentials / hashes / files",
        "SELECT l.kind, h.ip, l.value, l.source FROM loot l "
        "LEFT JOIN hosts h ON h.id = l.host_id ORDER BY l.id",
    ),
}

_FORBIDDEN = re.compile(
    r"\b(attach|detach|pragma|load_extension|vacuum|insert|update|delete|drop|create|alter)\b", re.I
)


class QueryError(ValueError):
    pass


def check_select(sql: str) -> str:
    """Ad-hoc SQL must be one SELECT/WITH statement. Defence in depth: the connection is also
    opened with PRAGMA query_only=ON, so even a bypass cannot write."""
    stmt = sql.strip().rstrip(";").strip()
    if ";" in stmt:
        raise QueryError("only a single statement is allowed")
    if not re.match(r"(select|with)\b", stmt, re.I):
        raise QueryError("only SELECT / WITH queries are allowed")
    if _FORBIDDEN.search(stmt):
        raise QueryError("write, attach and pragma statements are not allowed")
    return stmt


def run_query(
    db_path: Path, sql: str, limit: int = 500
) -> tuple[list[str], list[tuple[object, ...]]]:
    store = Store(db_path, read_only=True)
    try:
        with store.engine.connect() as conn:
            res = conn.execute(text(sql))
            cols = list(res.keys())
            rows = [tuple(r) for r in res.fetchmany(limit)]
        return cols, rows
    except DBAPIError as e:
        raise QueryError(str(e.orig)) from e
    finally:
        store.close()
