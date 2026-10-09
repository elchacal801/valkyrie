"""
Shared test isolation.

Tests must never write into a real case: if the suite is run from a shell set up
for an investigation (VALKYRIE_CASE_DIR / VALKYRIE_EVIDENCE_PATH exported), those
variables are removed, the MCP server's cached case dir is cleared, and evidence
registrations made by a test are rolled back.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "mcp-server"))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))


@pytest.fixture(autouse=True)
def _isolate_valkyrie_env(monkeypatch):
    monkeypatch.delenv("VALKYRIE_CASE_DIR", raising=False)
    monkeypatch.delenv("VALKYRIE_EVIDENCE_PATH", raising=False)
    import denylist
    saved = set(denylist.BLOCKED_WRITE_PATHS)
    server = sys.modules.get("server")
    if server is not None:
        monkeypatch.setattr(server, "CASE_DIR", "")
    yield
    denylist.BLOCKED_WRITE_PATHS.clear()
    denylist.BLOCKED_WRITE_PATHS.update(saved)
