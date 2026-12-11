"""Constructed nmap fixtures must validate against nmap's own DTD.

Set NMAP_DTD to a copy of nmap's docs/nmap.dtd (not vendored); skipped if unset or no xmllint.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from .conftest import FIXTURES

DTD = os.environ.get("NMAP_DTD")


@pytest.mark.skipif(not DTD or not shutil.which("xmllint"), reason="NMAP_DTD/xmllint unavailable")
@pytest.mark.parametrize(
    "name", ["nmap_sv_light.xml", "nmap_sv_light_closed.xml", "nmap_sv_full.xml"]
)
def test_constructed_fixture_is_dtd_valid(name: str) -> None:
    assert DTD is not None
    r = subprocess.run(
        ["xmllint", "--noout", "--dtdvalid", str(Path(DTD)), str(FIXTURES / name)],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
