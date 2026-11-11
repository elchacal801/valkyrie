"""DuckDB connection modes and settings (store.MODES): every connection has external access off, no extension
install or load and a locked configuration; a query connection is read-only, reads no file and still spills to its
temporary folder; an intake connection reads only the files named and its own folders.

Fixtures: schema-derived, not captures. The activity records use the Email Activity CSV column names; every value is
invented (.example domains, RFC 5737 addresses). The rows used to make DuckDB spill are generated here.
"""

import contextlib
import io
import os
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir import store
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import ingest

T0 = 1791244800   # 2026-10-06T00:00:00Z
WINDOW = ["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]
HEADER = "processed,message_id,event,api_key_id,email,originating_ip,subject,from\n"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main([str(a) for a in argv])
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def _row(i: int, subject: str = "Your order") -> str:
    return f"{T0 + i},m{i:04d}.f.1.0,processed,KeyAbc123,u{i}@harbor.example,192.0.2.10,{subject},s@sender.example\n"


def _case(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    p = root / "evidence" / "a.csv"
    p.write_text(HEADER + "".join(_row(i) for i in range(5)), encoding="utf-8")
    assert run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    return root, p


def _setting(con, name: str) -> str:
    return str(con.execute("SELECT current_setting(?)", [name]).fetchone()[0]).lower()


def _refused(con, sql: str, *params) -> str:
    with pytest.raises(duckdb.Error) as exc:
        con.execute(sql, list(params)).fetchall()
    return str(exc.value)


def test_the_settings_exist_in_the_installed_duckdb():
    con = duckdb.connect()
    try:
        names = {r[0] for r in con.execute("SELECT name FROM duckdb_settings()").fetchall()}
    finally:
        con.close()
    assert {n for n, _v in store.LOCKED_SETTINGS} | {"allowed_paths", "allowed_directories"} <= names


# What every connection ends with, written out here so that a setting dropped from store.LOCKED_SETTINGS fails.
EXPECTED_LOCKED = [("enable_external_access", "false"), ("autoinstall_known_extensions", "false"),
                   ("autoload_known_extensions", "false"), ("allow_community_extensions", "false"),
                   ("lock_configuration", "true")]


def test_the_locked_settings_are_the_expected_ones():
    assert list(store.LOCKED_SETTINGS) == EXPECTED_LOCKED


@pytest.mark.parametrize("mode", list(store.MODES) + ["memory"])
def test_every_mode_has_external_access_and_extensions_off_and_its_configuration_locked(tmp_path, mode):
    root, _p = _case(tmp_path)
    case = Case.open(root)
    con = store.connect_memory(case) if mode == "memory" else store.connect(case, mode=mode)
    try:
        for name, value in EXPECTED_LOCKED:
            assert _setting(con, name) == value, name
        assert _setting(con, "TimeZone") == "utc"
        assert "locked" in _refused(con, "SET enable_external_access = true")
        assert "locked" in _refused(con, "SET threads = 1")
        assert "locked" in _refused(con, "RESET lock_configuration")
        _refused(con, "INSTALL httpfs")
        _refused(con, "LOAD httpfs")
        _refused(con, f"ATTACH '{tmp_path / 'other.duckdb'}' AS other")
        assert not (tmp_path / "other.duckdb").exists()
    finally:
        con.close()


def test_a_query_connection_is_read_only_and_reads_or_writes_no_file(tmp_path):
    root, p = _case(tmp_path)
    con = store.connect(Case.open(root), mode="query")
    try:
        assert con.execute("SELECT count(*) FROM sg_event").fetchone()[0] == 5
        assert "Permission" in _refused(con, "SELECT * FROM read_csv(?)", str(p))
        assert "Permission" in _refused(con, f"SELECT * FROM read_text('{p}')")
        assert "Permission" in _refused(con, f"COPY (SELECT 1) TO '{tmp_path / 'out.csv'}'")
        _refused(con, "CREATE TABLE x (a INTEGER)")
        _refused(con, "DELETE FROM sg_event")
        con.execute("CREATE TEMP TABLE t AS SELECT 1 AS a")   # the analysis works in temporary tables
    finally:
        con.close()
    assert not (tmp_path / "out.csv").exists()


def test_a_query_connection_spills_to_its_temp_directory_under_a_low_memory_limit(tmp_path, monkeypatch):
    """A sort of about 150 MB of rows under a 64 MB limit, on one thread: DuckDB spills it to the connection's temp
    directory. With more threads each one pins its own sort blocks, and at this limit DuckDB 1.4.4 sometimes stopped
    with "failed to pin block" instead of spilling."""
    root, _p = _case(tmp_path)
    case = Case.open(root)
    con = store.connect(case, mode="write-derived")
    try:
        con.execute("CREATE TABLE spill AS SELECT i, md5(CAST(i AS VARCHAR)) || md5(CAST(i + 1 AS VARCHAR)) AS s "
                    "FROM range(2000000) r(i)")
        con.execute("CHECKPOINT")
    finally:
        con.close()
    monkeypatch.setenv("VALKYRIE_MEMORY_LIMIT", "64MB")
    monkeypatch.setenv("VALKYRIE_THREADS", "1")
    tmp = root / "analysis" / "valkyrie" / "duckdb_tmp"
    con = store.connect(case, mode="query")
    try:
        assert _setting(con, "memory_limit") in ("61.0 mib", "64.0 mb", "61.0mib")
        assert _setting(con, "threads") == "1"
        assert Path(_setting(con, "temp_directory")) == Path(str(tmp).lower())
        n, last = con.execute("SELECT count(*), max(s) FROM (SELECT s FROM spill ORDER BY s, i)").fetchone()
        assert n == 2_000_000 and last
        con.execute("CREATE TEMP TABLE sorted AS SELECT * FROM spill ORDER BY s")
        spilled = con.execute("SELECT count(*), coalesce(sum(size), 0) FROM duckdb_temporary_files()").fetchone()
        files = [f for f in os.listdir(tmp) if f.startswith("duckdb_temp")] if tmp.is_dir() else []
        assert spilled[0] >= 1 and spilled[1] > 64 * 1024 * 1024 and files, (spilled, files)
    finally:
        con.close()


def test_an_intake_connection_reads_only_the_files_named_and_its_own_folders(tmp_path):
    root, p = _case(tmp_path)
    case = Case.open(root)
    other = root / "evidence" / "b.csv"
    other.write_text(HEADER + _row(9), encoding="utf-8")
    work = ingest.work_dir(case)
    work.mkdir(parents=True, exist_ok=True)
    con = store.connect(case, mode="intake", allowed_paths=[p], allowed_directories=[work, case.extracted_dir])
    try:
        assert con.execute("SELECT count(*) FROM read_csv(?)", [str(p)]).fetchone()[0] == 5
        assert "Permission" in _refused(con, "SELECT * FROM read_csv(?)", str(other))
        assert "Permission" in _refused(con, "SELECT * FROM read_csv(?)", str(work / ".." / ".." / ".." / "evidence"
                                                                          / "b.csv"))
        # a file named for reading is not writable
        before = p.read_bytes()
        assert "Permission" in _refused(con, f"COPY (SELECT 1 AS a) TO '{p}'")
        assert p.read_bytes() == before
        con.execute(f"COPY (SELECT 1 AS a) TO '{work / 'stage.csv'}'")   # its working folder is
        assert (work / "stage.csv").is_file()
    finally:
        con.close()
        (work / "stage.csv").unlink(missing_ok=True)


def test_an_unknown_mode_is_refused(tmp_path):
    root, _p = _case(tmp_path)
    with pytest.raises(ValueError, match="unknown store connection mode"):
        store.connect(Case.open(root), mode="anything")


@pytest.mark.parametrize("name, encoding", [("a[1].csv", "utf-8"), ("w.csv", "cp1252"), ("w{2}.csv", "cp1252")])
def test_intake_and_verify_read_files_through_aliases_and_copies(tmp_path, name, encoding):
    # a name with glob characters is read through a link outside the case, a cp1252 file through a UTF-8 copy
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    p = root / "evidence" / name
    p.write_bytes((HEADER + _row(1, "Café") + _row(2)).encode(encoding))
    extra = ["--encoding", encoding] if encoding != "utf-8" else []
    rc, _out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW, *extra)
    assert rc in (0, 1), err
    rc, out, _err = run("verify", root)
    assert rc == 0, out
    assert "Verification passed" in out
    work = ingest.work_dir(Case.open(root))
    assert not work.exists() or not any(work.iterdir())


@pytest.mark.parametrize("var, value", [("VALKYRIE_MEMORY_LIMIT", "bogus"), ("VALKYRIE_MEMORY_LIMIT", "8 GBs"),
                                        ("VALKYRIE_THREADS", "four"), ("VALKYRIE_THREADS", "2.5")])
def test_a_first_intake_with_a_bad_setting_creates_no_store(tmp_path, monkeypatch, var, value):
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    p = root / "evidence" / "a.csv"
    p.write_text(HEADER + _row(1), encoding="utf-8")
    db = root / "analysis" / "valkyrie" / "evidence.duckdb"
    before = (root / "case.json").read_bytes(), (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    monkeypatch.setenv(var, value)
    rc, _out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc == 3 and var in err, err
    assert not db.exists() and not db.with_name(db.name + ".wal").exists()
    assert ((root / "case.json").read_bytes(), (root / "logs" / "valkyrie-audit.jsonl").read_bytes()) == before
    monkeypatch.delenv(var)
    assert run("verify", root)[0] == 0
    assert run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    assert run("verify", root)[0] == 0


def test_a_settings_failure_after_the_store_is_created_removes_the_file(tmp_path, monkeypatch):
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    case = Case.open(root)

    def fail(*_a, **_kw):
        raise duckdb.InvalidInputException("a setting DuckDB refuses")
    monkeypatch.setattr(store, "_settings", fail)
    with pytest.raises(duckdb.InvalidInputException):
        store.connect(case, mode="intake")
    assert not case.db_path.exists() and not case.db_path.with_name(case.db_path.name + ".wal").exists()
    monkeypatch.undo()
    con = store.connect(case, mode="intake")    # a store that exists is never removed
    con.execute("CREATE TABLE keep (a INTEGER)")
    con.close()
    monkeypatch.setattr(store, "_settings", fail)
    with pytest.raises(duckdb.InvalidInputException):
        store.connect(case, mode="intake")
    assert case.db_path.exists()


# ----- a case path with glob characters ------------------------------------------------------------------------------
# DuckDB reads [ ] * ? { } in a path as a glob, so intake reads such files through a link in a folder whose path has
# none, which the intake connection may read. DuckDB 1.4 checks the link's own path against allowed_directories, and
# DuckDB 1.5 the file it points to; these tests pass on both.

def _glob_case(tmp_path: Path, monkeypatch) -> tuple[Path, Path]:
    systmp = tmp_path / "systmp"
    systmp.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(systmp))
    root = tmp_path / "A[1]" / "C"
    assert run("case", "init", root)[0] == 0
    return root, systmp


@pytest.mark.parametrize("kind", ["csv", "cp1252", "zip"])
def test_a_case_path_with_glob_characters_is_read_on_every_supported_duckdb(tmp_path, monkeypatch, kind):
    import json
    import zipfile
    root, systmp = _glob_case(tmp_path, monkeypatch)
    body = HEADER + _row(1, "Café") + _row(2)
    extra = []
    if kind == "csv":
        p = root / "evidence" / "a.csv"
        p.write_text(body, encoding="utf-8")
    elif kind == "cp1252":
        p = root / "evidence" / "w.csv"
        p.write_bytes(body.encode("cp1252"))
        extra = ["--encoding", "cp1252"]
    else:
        p = root / "evidence" / "a.zip"
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("export/a.csv", body)
    rc, _out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW, *extra)
    assert rc in (0, 1) and "not parsed" not in err, err
    data = json.loads((root / "case.json").read_text(encoding="utf-8"))
    roles = [e["role"] for e in data["evidence"]]
    assert roles == (["parsed"] if kind != "zip" else ["container", "parsed"]), roles
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        assert con.execute("SELECT count(*), count(*) FILTER (WHERE subject = 'Café') FROM sg_event").fetchone() \
            == (2, 1)
    finally:
        con.close()
    assert list(systmp.iterdir()) == []   # the folder of links is removed
    rc, out, _err = run("verify", root)
    assert rc == 0 and "Verification passed" in out, out
    assert list(systmp.iterdir()) == []


def test_a_glob_case_path_with_a_glob_temp_folder_is_refused_before_anything_is_recorded(tmp_path, monkeypatch):
    root, _systmp = _glob_case(tmp_path, monkeypatch)
    bad = tmp_path / "tmp{x}"
    bad.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(bad))
    p = root / "evidence" / "a.csv"
    p.write_text(HEADER + _row(1), encoding="utf-8")
    before = (root / "case.json").read_bytes(), (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    rc, _out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc == 3 and "glob characters" in err and "temporary folder" in err, err
    assert ((root / "case.json").read_bytes(), (root / "logs" / "valkyrie-audit.jsonl").read_bytes()) == before
    assert not (root / "analysis" / "valkyrie" / "evidence.duckdb").exists()
    assert list(bad.iterdir()) == []


def test_cmd_intake_names_only_the_files_and_its_own_folders(tmp_path, monkeypatch):
    """Through 'valkyrie-ir intake': the intake connection names the files given and the working and extraction
    folders, never the evidence folder, the case root or a folder above them."""
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    p = root / "evidence" / "a.csv"
    p.write_text(HEADER + _row(1), encoding="utf-8")
    seen = []
    real = store.connect

    def spy(case, *a, **kw):
        seen.append((kw.get("mode"), list(kw.get("allowed_paths", ())), list(kw.get("allowed_directories", ()))))
        return real(case, *a, **kw)
    monkeypatch.setattr(store, "connect", spy)
    assert run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW)[0] in (0, 1)
    case = Case.open(root)
    assert [m for m, _f, _d in seen] == ["intake"]
    _mode, files, dirs = seen[0]
    assert [os.path.realpath(f) for f in files] == [os.path.realpath(p)]
    assert sorted(os.path.realpath(d) for d in dirs) == sorted(os.path.realpath(d) for d in (
        ingest.work_dir(case), case.extracted_dir))
    for d in dirs:
        d = Path(os.path.realpath(d))
        for kept in (root / "evidence", root):
            kept = Path(os.path.realpath(kept))
            assert d != kept and d not in kept.parents, (d, kept)


@pytest.mark.parametrize("mode", store.MODES)
def test_store_connect_refuses_on_an_old_duckdb_before_it_opens_the_store(tmp_path, monkeypatch, mode):
    from valkyrie_ir.case import CaseError
    root = tmp_path / "case"
    assert run("case", "init", root)[0] == 0
    case = Case.open(root)
    if mode == "query":   # a query connection needs a store
        store.connect(case, mode="intake").close()
    existed = case.db_path.exists()
    opened = []
    monkeypatch.setattr(duckdb, "connect", lambda *a, **kw: opened.append(a))
    monkeypatch.setattr(duckdb, "__version__", "1.4.3")
    with pytest.raises(CaseError, match="needs DuckDB 1.4.4"):
        store.connect(case, mode=mode)
    assert opened == [] and case.db_path.exists() == existed
