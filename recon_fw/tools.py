"""External-tool detection (rule 6) and the single subprocess choke point."""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Iterable, Mapping
from pathlib import Path

from recon_fw.config import Scope

KNOWN_TOOLS = ("nmap", "dig", "curl", "whois", "searchsploit")


class ToolRegistry:
    """Which external tools exist on this machine. Missing tools never crash a run."""

    def __init__(self, found: Mapping[str, str | None]) -> None:
        self._found = dict(found)

    @classmethod
    def detect(cls, names: Iterable[str] = KNOWN_TOOLS) -> ToolRegistry:
        return cls({n: shutil.which(n) for n in names})

    def path(self, name: str) -> str | None:
        return self._found.get(name)

    def has(self, name: str) -> bool:
        return self.path(name) is not None

    def missing(self) -> list[str]:
        return sorted(n for n, p in self._found.items() if p is None)


class ToolTimeout(Exception):
    pass


async def spawn(
    argv: list[str],
    *,
    targets: Iterable[str],
    scope: Scope,
    out_path: Path,
    timeout: float,
) -> int:
    """Run `argv` (never via a shell), streaming stdout+stderr to `out_path`.

    Final scope gate: every declared target is re-checked here, so no code path can hand an
    out-of-scope target to a subprocess even if a job row was tampered with.
    """
    for t in targets:
        scope.require(t)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as fh:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdin=asyncio.subprocess.DEVNULL, stdout=fh, stderr=asyncio.subprocess.STDOUT
        )
        try:
            return await asyncio.wait_for(proc.wait(), timeout)
        except TimeoutError as e:
            proc.kill()
            await proc.wait()
            raise ToolTimeout(f"{argv[0]} exceeded {timeout}s") from e
        except BaseException:
            if proc.returncode is None:
                proc.kill()
            raise
