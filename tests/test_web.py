"""M6 dashboard: read-only by construction (GET/HEAD only, no writes, no exec capability)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.routing import APIRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import recon_fw.web as web_pkg  # noqa: E402
from recon_fw.store import Host, Store  # noqa: E402
from recon_fw.web import create_app  # noqa: E402


def _snap(d: Path) -> dict[str, str]:
    return {
        str(p.relative_to(d)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(d.rglob("*"))
        if p.is_file() and not p.name.endswith(("-wal", "-shm"))
    }


@pytest.fixture
def db(tmp_path: Path) -> Path:
    path = tmp_path / "recon.db"
    s = Store(path)
    with s.session() as sess:
        sess.add(Host(ip="10.0.0.5", hostname="<script>x</script>", source="t", in_scope=True))
    s.close()
    return path


def test_only_get_head_routes(db: Path) -> None:
    app = create_app(db)
    methods = {m for r in app.routes if isinstance(r, APIRoute) for m in r.methods}
    assert methods <= {"GET", "HEAD"}


def test_endpoints_never_write_and_escape_html(db: Path) -> None:
    before = _snap(db.parent)
    c = TestClient(create_app(db), base_url="http://localhost")
    html = c.get("/")
    assert html.status_code == 200 and "10.0.0.5" in html.text
    assert 'http-equiv="refresh"' in html.text
    assert "<script>x</script>" not in html.text  # autoescaped
    api = c.get("/api/report").json()
    assert api["hosts"][0]["ip"] == "10.0.0.5"
    assert c.get("/healthz").status_code == 200
    for method in (c.post, c.put, c.delete, c.patch):
        assert method("/").status_code == 405
        assert method("/api/report").status_code == 405
    assert _snap(db.parent) == before


def test_rebinding_host_header_is_rejected(db: Path) -> None:
    c = TestClient(create_app(db), base_url="http://localhost")
    assert c.get("/api/report", headers={"host": "evil.example:8765"}).status_code == 400
    assert c.get("/api/report", headers={"host": "localhost:8765"}).status_code == 200
    assert c.get("/api/report", headers={"host": "127.0.0.1:8765"}).status_code == 200


def test_missing_db_is_503_not_created(tmp_path: Path) -> None:
    c = TestClient(create_app(tmp_path / "recon.db"), base_url="http://localhost")
    assert c.get("/api/report").status_code == 503
    assert not (tmp_path / "recon.db").exists()


def test_web_module_cannot_execute_anything() -> None:
    banned = {"subprocess", "os", "asyncio", "recon_fw.orchestrator", "recon_fw.tools"}
    for py in Path(web_pkg.__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(py.read_text())):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for n in names:
                assert n not in banned and not n.startswith("recon_fw.modules"), (py.name, n)
