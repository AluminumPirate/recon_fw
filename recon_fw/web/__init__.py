"""Read-only dashboard over the DB (DESIGN §6). GET-only; no job creation, no subprocesses.

Deliberately imports nothing from the orchestrator or tools: this surface can only read.
"""

from recon_fw.web.app import create_app

__all__ = ["create_app"]
