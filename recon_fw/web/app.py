"""FastAPI app: GET-only views over the report data. Each request opens the store read-only."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy.exc import OperationalError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from recon_fw import report as report_mod
from recon_fw.store import Store, StoreNotFound

REFRESH_SECONDS = 5


LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]", "::1")


def create_app(db_path: Path, extra_hosts: tuple[str, ...] = ()) -> FastAPI:
    app = FastAPI(
        title="recon_fw dashboard (read-only)", docs_url=None, redoc_url=None, openapi_url=None
    )
    # DNS-rebinding defence: a hostile web page can point its own domain at 127.0.0.1 and read
    # /api/report from the victim's browser. Only requests addressed to a known name get through.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[*LOOPBACK_HOSTS, *extra_hosts])

    def _data() -> report_mod.ReportData:
        try:
            store = Store(db_path, read_only=True)
        except StoreNotFound as e:
            raise HTTPException(503, str(e)) from e
        try:
            return report_mod.collect(store)
        except OperationalError as e:  # transient lock while a scan writes: client retries
            raise HTTPException(503, "database busy") from e
        finally:
            store.close()

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        html = report_mod.render(_data(), "html")
        return html.replace(
            "<head>", f'<head><meta http-equiv="refresh" content="{REFRESH_SECONDS}">', 1
        )

    @app.get("/api/report")
    def api_report() -> dict[str, Any]:
        return dataclasses.asdict(_data())

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app
