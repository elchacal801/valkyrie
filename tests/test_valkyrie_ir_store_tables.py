"""Per-source store tables (K4): the first SendGrid intake of a case creates every SendGrid table at once, as
valkyrie-ir 0.2.0.dev1 did; no other command creates a table or a store; and every reader of a SendGrid table reads a
store without it correctly.

Fixtures: schema-derived, not captures. The evidence of the six SendGrid source types is the one
tests/test_valkyrie_ir_v020_combined.py writes (schema-derived, invented values). The table names and columns of
0.2.0.dev1 are read from its own store in tests/fixtures/sendgrid/released/ (a capture) for the activity and
statistics tables, and listed below for the tables of the packs, as commit 047ffab (master, 0.2.0.dev1) creates them.
"""

import contextlib
import io
import tarfile
from pathlib import Path

import duckdb
import pytest

from tests.test_valkyrie_ir_v020_combined import _intake, _write_evidence
from valkyrie_ir import store
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main

RELEASED = Path(__file__).parent / "fixtures" / "sendgrid" / "released" / "case-0.2.0.dev1-master-99c7a23.tar.gz"
# Every table the first intake of 0.2.0.dev1 (047ffab) creates, whatever the source type.
SENDGRID_TABLES = ["sg_cfg_object", "sg_cfg_reject", "sg_cfg_response", "sg_event", "sg_logs_event",
                   "sg_logs_message", "sg_logs_reject", "sg_logs_response", "sg_reject", "sg_stats",
                   "sg_webhook_batch", "sg_webhook_event", "sg_webhook_reject"]
KINDS = {"csv": "sendgrid-activity-csv", "json": "sendgrid-activity-json", "stats": "sendgrid-stats-json",
         "logs": "sendgrid-email-logs", "webhook": "sendgrid-webhook", "config": "sendgrid-config"}


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main([str(a) for a in argv])
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def _db(root: Path) -> Path:
    return root / "analysis" / "valkyrie" / "evidence.duckdb"


def _columns(path: Path) -> dict[str, list[tuple[str, str]]]:
    con = duckdb.connect(str(path), read_only=True)
    try:
        rows = con.execute("SELECT table_name, column_name, data_type FROM information_schema.columns "
                           "WHERE table_schema = 'main' ORDER BY table_name, ordinal_position").fetchall()
    finally:
        con.close()
    out: dict[str, list[tuple[str, str]]] = {}
    for t, c, ty in rows:
        out.setdefault(t, []).append((c, ty))
    return out


def _new_case(tmp_path: Path) -> Path:
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    return root


@pytest.mark.parametrize("kind", list(KINDS))
def test_the_first_intake_of_any_sendgrid_source_type_creates_every_sendgrid_table(tmp_path, kind):
    root = _new_case(tmp_path)
    cfg = _write_evidence(root / "evidence")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert _intake(root, kind, cfg) in (0, 1)
    cols = _columns(_db(root))
    assert sorted(cols) == SENDGRID_TABLES
    # the activity and statistics tables have the columns of the released version's own store
    with tarfile.open(RELEASED) as tar:
        tar.extractall(tmp_path / "released", filter="data")
    released = _columns(_db(tmp_path / "released" / "case"))
    assert sorted(released) == ["sg_event", "sg_reject", "sg_stats"]
    for table, columns in released.items():
        assert cols[table] == columns


@pytest.mark.parametrize("source", list(KINDS.values()))
def test_a_first_intake_that_fails_still_leaves_a_store_that_holds_every_sendgrid_table(tmp_path, source):
    # 0.2.0.dev1's verify reads sg_event in every store that exists, so a store is never left without it
    root = _new_case(tmp_path)
    bad = root / "evidence" / "bad.json"
    bad.write_text("this is not an export\n", encoding="utf-8")
    extra = {"sendgrid-config": ["--snapshot", "s1", "--collected-utc", "2026-10-06T00:00:00Z"],
             "sendgrid-webhook": ["--webhook-id", "w1"]}.get(source, [])
    window = (["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end",
               "2026-10-06T01:00:00Z"] if source in ("sendgrid-activity-csv", "sendgrid-activity-json") else [])
    rc, _out, err = run("intake", root, bad, "--source", source, *window, *extra)
    assert rc != 0 or "skipped" in err or "not parsed" in err
    assert sorted(_columns(_db(root))) == SENDGRID_TABLES
    assert run("verify", root)[0] == 0


def test_no_command_but_intake_creates_the_store(tmp_path):
    root = _new_case(tmp_path)
    for argv in (("verify", root), ("sendgrid", "report", root), ("sendgrid", "report", root, "--shareable"),
                 ("show", root, "abcdef1234"), ("sendgrid", "recipients", root, "--include-personal-data"),
                 ("sendgrid", "enrich-export", root), ("case", "repair", root)):
        run(*argv)
        assert not _db(root).exists(), argv
    assert run("verify", root)[0] == 0


def test_a_store_without_the_sendgrid_tables_reads_as_one_with_no_sendgrid_evidence(tmp_path):
    # as the store of a case that holds only another pack's evidence will
    root = _new_case(tmp_path)
    duckdb.connect(str(_db(root))).close()
    rc, out, _err = run("verify", root)
    assert rc == 0, out
    rc, _out, err = run("sendgrid", "report", root, "--shareable")
    assert rc == 1 and "nothing to analy" in err
    rc, _out, err = run("show", root, "abcdef1234")
    assert rc == 3 and "no record_id starts with abcdef1234" in err
    assert run("case", "repair", root)[0] == 0
    assert _columns(_db(root)) == {}   # no command but intake created a table
    assert run("verify", root)[0] == 0


def test_verify_reports_parsed_evidence_whose_table_is_missing(tmp_path):
    root = _new_case(tmp_path)
    cfg = _write_evidence(root / "evidence")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert _intake(root, "stats", cfg) in (0, 1)
    con = duckdb.connect(str(_db(root)))
    con.execute("DROP TABLE sg_stats")
    con.close()
    rc, out, _err = run("verify", root)
    assert rc == 1
    assert "PROBLEM: store: evidence 1 (sendgrid-stats-json) is parsed, but the store has no sg_stats table" in out


def test_ensure_tables_creates_the_pack_tables_once_and_names_them(tmp_path):
    root = _new_case(tmp_path)
    case = Case.open(root)
    con = store.connect(case)
    try:
        assert store.existing_tables(con) == set()
        assert store.ensure_tables(con, "sendgrid-webhook") == SENDGRID_TABLES
        assert store.ensure_tables(con, "sendgrid-activity-csv") == []
        with pytest.raises(ValueError):
            store.ensure_tables(con, "no-such-source")
    finally:
        con.close()


def test_a_store_written_before_the_packs_gains_their_tables_only_at_an_intake(tmp_path):
    with tarfile.open(RELEASED) as tar:
        tar.extractall(tmp_path, filter="data")
    root = tmp_path / "case"
    for argv in (("verify", root), ("sendgrid", "report", root), ("sendgrid", "report", root, "--shareable")):
        assert run(*argv)[0] in (0, 1), argv
        assert sorted(_columns(_db(root))) == ["sg_event", "sg_reject", "sg_stats"], argv
    cfg = _write_evidence(root / "evidence" / "more")
    rc, _out, err = run("intake", root, root / "evidence" / "more" / "stats.json", "--source", "sendgrid-stats-json",
                        "--aggregated-by", "day")
    assert rc in (0, 1), err
    assert sorted(_columns(_db(root))) == SENDGRID_TABLES
    assert cfg and run("verify", root)[0] == 0


def test_the_report_refuses_a_store_without_the_tables_of_its_parsed_evidence(tmp_path):
    # not read as empty: the store lost what the manifest says it holds
    root = _new_case(tmp_path)
    cfg = _write_evidence(root / "evidence")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert _intake(root, "csv", cfg) in (0, 1)
    _db(root).unlink()
    duckdb.connect(str(_db(root))).close()
    rc, _out, err = run("sendgrid", "report", root)
    assert rc == 3 and "has no SendGrid tables although the manifest lists parsed SendGrid evidence (1)" in err
    assert not list((root / "reports").iterdir())
