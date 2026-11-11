"""The shareable report folds the small recipient organizations into exactly one row.

On DuckDB 1.4.0 to 1.4.3 the organizations query (a window arg_max, then GROUP BY shown with count(DISTINCT corg))
sometimes returned the folded row twice: one row with the sums and one with organizations=1 and NULLs. The result
varied from run to run, so the report is written several times on one case.

The export is SYNTHETIC: examples/sendgrid/make_synthetic_export.py generates it from a fixed seed (see
tests/test_examples.py).
"""

import csv
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid.shareable import FOLDED

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "sendgrid" / "make_synthetic_export.py"
WINDOW = ["--requested-start", "2026-09-15T13:58:00Z", "--requested-end", "2026-09-15T14:30:00Z"]
FILTER = ["--filter", "all activity for API key demo-key (synthetic)"]
RUNS = 6


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", text)[:3])


def test_declared_duckdb_floor_is_installed():
    assert _version(duckdb.__version__) >= (1, 4, 4)
    for name in ("requirements.txt", "pyproject.toml"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "duckdb>=1.4.4,<2" in text, name


@pytest.fixture(scope="module")
def demo_case(tmp_path_factory):
    work = tmp_path_factory.mktemp("folded")
    export = work / "demo-export.csv"
    proc = subprocess.run([sys.executable, "-I", str(GENERATOR), str(export)], capture_output=True, text=True,
                          cwd=work, timeout=120)
    assert proc.returncode == 0, proc.stderr
    case = work / "cases" / "DEMO-001"
    assert main(["case", "init", str(case)]) == 0
    evidence = case / "evidence" / export.name
    evidence.write_bytes(export.read_bytes())
    os.chmod(evidence, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    assert main(["intake", str(case), str(evidence), "--source", "sendgrid-activity-csv", *WINDOW, *FILTER]) in (0, 1)
    yield case
    for p in [case, *case.rglob("*")]:
        if not p.is_symlink():
            os.chmod(p, os.stat(p).st_mode | stat.S_IWUSR)


def test_shareable_report_has_one_folded_row(demo_case, capsys):
    for run in range(RUNS):
        assert main(["sendgrid", "report", str(demo_case), "--shareable"]) in (0, 1)
        capsys.readouterr()
        tables = sorted(demo_case.rglob("organizations.csv"), key=lambda p: p.stat().st_mtime_ns)
        checked = 0
        for table in tables:
            with open(table, newline="", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            if "organizations" not in (reader.fieldnames or []):
                continue  # the full report's organizations.csv, which has no organizations column
            checked += 1
            folded = [r for r in rows if r["org_domain"] == FOLDED]
            assert len(folded) <= 1, (run, table, folded)
            assert all(r["organizations"] not in ("", "0") for r in rows), (run, table)
        assert checked, "no shareable organizations.csv written"
        for md in demo_case.rglob("*.md"):
            for shown, total in re.findall(r"Showing ([\d,]+) of ([\d,]+)\.", md.read_text(encoding="utf-8")):
                assert int(shown.replace(",", "")) <= int(total.replace(",", "")), (run, md)
