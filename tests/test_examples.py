"""The README quick start, run on the synthetic SendGrid export from examples/sendgrid/.

The export is SYNTHETIC. examples/sendgrid/make_synthetic_export.py generates it from a fixed seed: organization,
sender and link domains under the reserved .example top-level domain, generated "synthetic-NNNN" local parts at
public mailbox domains, and IP addresses from the documentation ranges. It holds no real people's data.

The commands are the ones in README.md and examples/sendgrid/README.md, run through valkyrie_ir.cli.main.
"""

import csv
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from valkyrie_ir.cli import main

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "sendgrid" / "make_synthetic_export.py"
COLUMNS = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
           "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
           "attempt", "url"]
# The figures examples/sendgrid/README.md quotes for the generated file.
EXPECTED_LINE = "Wrote 7,289 events for 3,053 messages to {} (synthetic data)."
EXPECTED_SHA256 = "fabba9d8f9833a48ec8eba1930b1138d730b98321739809561ca1e173390cbe8"
WINDOW = ["--requested-start", "2026-09-15T13:58:00Z", "--requested-end", "2026-09-15T14:30:00Z"]
FILTER = ["--filter", "all activity for API key demo-key (synthetic)"]
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _generate(directory: Path, name: str = "demo-export.csv") -> tuple[Path, subprocess.CompletedProcess]:
    out = directory / name
    proc = subprocess.run([sys.executable, "-I", str(GENERATOR), str(out)], capture_output=True, text=True,
                          cwd=directory, timeout=120)
    return out, proc


def _make_writable(path: Path) -> None:
    for p in [path, *path.rglob("*")]:
        if not p.is_symlink():
            os.chmod(p, os.stat(p).st_mode | stat.S_IWUSR)


@pytest.fixture(scope="module")
def demo_export(tmp_path_factory) -> Path:
    out, proc = _generate(tmp_path_factory.mktemp("export"))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == EXPECTED_LINE.format(out)
    return out


def test_generator_writes_the_documented_file(demo_export, tmp_path):
    assert hashlib.sha256(demo_export.read_bytes()).hexdigest() == EXPECTED_SHA256
    with open(demo_export, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[0] == COLUMNS
    body = [dict(zip(COLUMNS, r)) for r in rows[1:]]
    assert {r["event"] for r in body} == {"processed", "delivered", "bounce", "deferred", "open", "click",
                                          "spamreport"}
    assert all(r["api_key_id"] == "" for r in body)
    for r in body:
        for col in ("originating_ip", "outbound_ip"):
            assert r[col] == "" or r[col].startswith(("192.0.2.", "198.51.100.", "203.0.113.")), r[col]
        domain = r["email"].rsplit("@", 1)[1]
        assert domain.endswith(".example") or domain in ("gmail.com", "web.de", "qq.com", "mail.ru", "yahoo.co.jp")
        if not domain.endswith(".example"):
            assert r["email"].startswith("synthetic-")
        assert r["from"].endswith(".example")

    again, proc = _generate(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert again.read_bytes() == demo_export.read_bytes()
    _, proc = _generate(tmp_path)   # the same name again: never overwritten
    assert proc.returncode == 1 and "already exists" in proc.stderr
    assert again.read_bytes() == demo_export.read_bytes()


def test_readme_quick_start(demo_export, tmp_path, capsys):
    case = tmp_path / "cases" / "DEMO-001"
    assert main(["case", "init", str(case)]) == 0
    evidence = case / "evidence" / demo_export.name
    evidence.write_bytes(demo_export.read_bytes())
    os.chmod(evidence, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    try:
        assert main(["sendgrid", "inspect", str(evidence)]) == 0
        assert main(["intake", str(case), str(evidence), "--source", "sendgrid-activity-csv", *WINDOW, *FILTER]) in (0, 1)
        capsys.readouterr()
        assert main(["sendgrid", "report", str(case)]) in (0, 1)
        printed = capsys.readouterr().out
        assert "Report: " in printed
        assert main(["verify", str(case)]) == 0
        assert "Verification passed" in capsys.readouterr().out

        reports = sorted((case / "reports").glob("sendgrid-triage-*.md"))
        assert len(reports) == 1
        md = reports[0].read_text(encoding="utf-8")
        assert "## 1. Read this first" in md
        assert "## 8. Targeting: who was sent to" in md
        for section in ("8.1 Recipient domain types", "8.2 Organizations targeted", "8.4 Countries", "8.6 Campaigns",
                        "8.7 Languages, scripts and locales", "8.8 Trends"):
            assert f"### {section}" in md
        for language in ("English", "German", "Spanish", "Japanese", "Russian"):
            assert f"| {language} |" in md
        assert "mixed scripts in one label (CYRILLIC+LATIN)" in md

        # No recipient address appears in the shareable outputs (only From addresses, which are senders).
        with open(evidence, newline="", encoding="utf-8") as f:
            recipients = {r["email"] for r in csv.DictReader(f)}
            f.seek(0)
            senders = {r["from"] for r in csv.DictReader(f)}
        shareable = [reports[0], reports[0].with_suffix(".json"),
                     *(case / "analysis" / "valkyrie" / "results").rglob("*.csv")]
        for path in shareable:
            found = set(EMAIL.findall(path.read_text(encoding="utf-8")))
            assert not (found & (recipients - senders)), path
        json.loads(reports[0].with_suffix(".json").read_text(encoding="utf-8"))
    finally:
        _make_writable(case)
