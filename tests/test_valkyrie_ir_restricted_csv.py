"""The restricted CSV files are written from Python (recipients.write_query_csv), each through Case.guard_output,
in the format that DuckDB's COPY ... TO (FORMAT csv, HEADER true) wrote them in before; the store connection that
'sendgrid recipients' reads them from can write no file.

Fixtures: schema-derived, not captures. The Email Logs search responses are built by tests/sg_emaillogs_fixtures.py
(schema-derived from tsg_logs_v3.json); the released case is the capture in tests/fixtures/sendgrid/released/. The
expected file below was compared with what DuckDB 1.4.0 and 1.5.6 write with COPY ... TO for the same query.
"""

import tarfile
from pathlib import Path

import duckdb
import pytest

from tests import sg_emaillogs_fixtures as F
from valkyrie_ir import store
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import recipients

ARCHIVE = Path(__file__).parent / "fixtures" / "sendgrid" / "released" / "case-0.2.0.dev1-master-2d07276.tar.gz"


@pytest.mark.parametrize("value, field", [
    (None, ""), ("", '""'), ("a", "a"), (" a ", " a "), ("NULL", "NULL"), ("a\tb", "a\tb"), ("'=1", "'=1"),
    ("a,b", '"a,b"'), ('a"b', '"a""b"'), ("a\nb", '"a\nb"'), ("a\rb", '"a\rb"'), ("#a", '"#a"'), ("a#", '"a#"'),
    ("a;b", "a;b"), ("\u00e9\u2028", "\u00e9\u2028"), (True, "true"), (False, "false"), (0, "0"), (-12, "-12"),
    (10 ** 20, "100000000000000000000"),
])
def test_a_value_is_written_as_copy_to_wrote_it(value, field):
    assert recipients.csv_cell(value) == field


def test_a_value_of_another_type_is_refused():
    for v in (1.5, b"x", [1]):
        with pytest.raises(TypeError):
            recipients.csv_cell(v)


def _case(tmp_path) -> Case:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return Case.open(root)


def test_the_writer_checks_the_final_path_writes_the_header_alone_and_removes_a_failed_file(tmp_path):
    case = _case(tmp_path)
    con = duckdb.connect()
    out = case.analysis_dir / "t.csv"
    p = recipients.write_query_csv(case, con, out, "SELECT 1 AS \"a,b\", 'x' AS c WHERE false")
    assert p.read_bytes() == b'"a,b",c\n'
    with pytest.raises(FileExistsError):      # never overwrites
        recipients.write_query_csv(case, con, out, "SELECT 1 AS a")
    with pytest.raises(CaseError):
        recipients.write_query_csv(case, con, case.evidence_dir / "t.csv", "SELECT 1 AS a")
    assert not (case.evidence_dir / "t.csv").exists()
    with pytest.raises(TypeError):
        recipients.write_query_csv(case, con, case.analysis_dir / "f.csv", "SELECT 1.5 AS a")
    assert not (case.analysis_dir / "f.csv").exists()
    q = "SELECT i, CASE WHEN i % 2 = 0 THEN '' END AS s, i % 3 = 0 AS b FROM range(25000) t(i) ORDER BY i"
    p = recipients.write_query_csv(case, con, case.analysis_dir / "many.csv", q)
    lines = p.read_bytes().split(b"\n")
    assert len(lines) == 25002 and lines[0] == b"i,s,b" and lines[1] == b'0,"",true' and lines[2] == b"1,,false"
    assert lines[-2] == b"24999,,true" and lines[-1] == b""


def test_the_email_logs_search_recipients_file(tmp_path):
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    ev = root / "evidence"
    msgs = [F.search_message(F.sg_message_id(1, 0), "ann@harbor.example", F.T0 + 10),
            F.search_message(F.sg_message_id(1, 1), "ann@harbor.example", F.T0 + 20, status="bounced"),
            F.search_message(F.sg_message_id(2, 0), "=bo@harbor.example", F.T0 + 30, status="processed"),
            F.search_message(F.sg_message_id(3, 0), "cy#1@quay.example", F.T0 + 40)]
    F.write_pull(ev, "logs", [F.search_response(msgs)], bodies=[F.search_body(F.T0, F.T0 + 900)])
    for f in ev.iterdir():
        f.chmod(0o444)
    assert main(["intake", str(root), str(ev / "logs.json"), "--source", "sendgrid-email-logs",
                 "--collected-utc", "2026-10-09T12:00:00Z"]) in (0, 1)
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    assert (rdir / "email_logs_search_recipients.csv").read_bytes() == (
        b"email,messages,statuses,first_created_utc,last_created_utc\n"
        b"'=bo@harbor.example,1,processed,2026-10-06T00:00:30Z,2026-10-06T00:00:30Z\n"
        b'ann@harbor.example,2,"bounced,delivered",2026-10-06T00:00:10Z,2026-10-06T00:00:20Z\n'
        b'"cy#1@quay.example",1,delivered,2026-10-06T00:00:40Z,2026-10-06T00:00:40Z\n')


def test_the_connection_recipients_reads_from_writes_no_file(tmp_path, monkeypatch):
    with tarfile.open(ARCHIVE) as tar:
        tar.extractall(tmp_path, filter="data")
    root = tmp_path / "case"
    opened = []
    real = store.connect

    def spy(case, *a, **kw):
        con = real(case, *a, **kw)
        opened.append(kw)
        target = case.analysis_dir / "restricted" / "copy.csv"
        with pytest.raises(duckdb.Error):
            con.execute(f"COPY (SELECT 1 AS a) TO '{target}' (FORMAT csv)")
        assert not target.exists()
        return con
    monkeypatch.setattr(store, "connect", spy)
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    assert opened == [{"mode": "query"}]
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    assert (rdir / "recipients.csv").is_file()
