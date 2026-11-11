"""valkyrie-ir refuses to run on a DuckDB older than store.MIN_DUCKDB, before any command changes anything.

The installed DuckDB's version string is replaced in the test; no other DuckDB is needed.
"""

import re

import duckdb
import pytest

from valkyrie_ir import store
from valkyrie_ir.case import CaseError
from valkyrie_ir.cli import main


@pytest.mark.parametrize("text, expected", [("1.4.4", (1, 4, 4)), ("1.5.0", (1, 5, 0)),
                                            ("1.5.1.dev42", (1, 5, 1)), ("1.4", (1, 4))])
def test_version_numbers(text, expected):
    assert store.duckdb_version(text) == expected


@pytest.mark.parametrize("version", ["1.4.4", "1.4.5", "1.5.0", "1.5.6", "1.5.1.dev42"])
def test_supported_versions_pass(monkeypatch, version):
    monkeypatch.setattr(duckdb, "__version__", version)
    store.check_duckdb()


@pytest.mark.parametrize("version", ["1.4.0", "1.4.3", "1.3.2", "1.4", "", "nightly"])
def test_older_or_unreadable_versions_are_refused(monkeypatch, version):
    monkeypatch.setattr(duckdb, "__version__", version)
    with pytest.raises(CaseError, match="needs DuckDB 1.4.4 or later"):
        store.check_duckdb()


def test_main_refuses_before_the_command_runs(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(duckdb, "__version__", "1.4.3")
    case = tmp_path / "CASE-1"
    assert main(["case", "init", str(case)]) == 3
    err = capsys.readouterr().err
    assert "DuckDB 1.4.3 is installed; valkyrie-ir needs DuckDB 1.4.4 or later" in err
    assert "Nothing was changed." in err
    assert not case.exists()


def test_a_connection_refuses_on_an_old_duckdb(monkeypatch, tmp_path, capsys):
    case = tmp_path / "CASE-2"
    assert main(["case", "init", str(case)]) == 0
    capsys.readouterr()
    from valkyrie_ir.case import Case
    monkeypatch.setattr(duckdb, "__version__", "1.4.0")
    with pytest.raises(CaseError, match="needs DuckDB 1.4.4"):
        store.connect_memory(Case.open(case))
    assert not (case / "analysis" / "valkyrie" / "evidence.duckdb").exists()


# ----- PEP 440 ordering: pre-releases of 1.4.4 come before it, and 2.0 and later are outside duckdb>=1.4.4,<2 ------

@pytest.mark.parametrize("version", ["1.4.4.dev5", "1.4.4rc1", "1.4.4a1", "1.4.4b2", "1.4.4.rc1", "1.4.4-rc.1",
                                     "1.4.3.post2", "1.4.4.dev0+g1234"])
def test_pre_releases_of_the_floor_are_refused(monkeypatch, version):
    monkeypatch.setattr(duckdb, "__version__", version)
    with pytest.raises(CaseError, match=re.escape(f"DuckDB {version} is installed; valkyrie-ir needs DuckDB 1.4.4 or later (")):
        store.check_duckdb()


@pytest.mark.parametrize("version", ["2.0.0", "2.0", "2.1.3", "2.0.0.dev1", "2.0.0rc1", "10.0.0"])
def test_2_0_and_later_are_refused(monkeypatch, version):
    monkeypatch.setattr(duckdb, "__version__", version)
    with pytest.raises(CaseError, match=r"needs DuckDB 1.4.4 or later, before 2\.0 \(pip install 'duckdb>=1.4.4,<2'\)"):
        store.check_duckdb()


@pytest.mark.parametrize("version", ["1.4.4.post1", "1.4.5.dev3", "1.5.1.dev42", "1.5.0rc2", "1.9.9", "1.5.6+local",
                                     "v1.5.0"])
def test_later_builds_before_2_pass(monkeypatch, version):
    monkeypatch.setattr(duckdb, "__version__", version)
    store.check_duckdb()


@pytest.mark.parametrize("version", ["1.4.4x", "1.5.0 beta", "1.5.0.final", "1..5"])
def test_a_version_pep_440_cannot_read_is_refused(monkeypatch, version):
    monkeypatch.setattr(duckdb, "__version__", version)
    with pytest.raises(CaseError, match="needs DuckDB 1.4.4 or later"):
        store.check_duckdb()


def test_main_refuses_2_0_before_the_command_runs(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(duckdb, "__version__", "2.0.0")
    case = tmp_path / "CASE-3"
    assert main(["case", "init", str(case)]) == 3
    assert "DuckDB 2.0.0 is installed" in capsys.readouterr().err
    assert not case.exists()


# ----- references check and references list open no store, so they run on any DuckDB ------------------------------

@pytest.mark.parametrize("argv, rc", [(["references", "check"], 0), (["references", "check", "--json"], 0),
                                      (["references", "list"], 0)])
def test_the_references_commands_run_on_an_old_duckdb(monkeypatch, capsys, argv, rc):
    monkeypatch.setattr(duckdb, "__version__", "1.4.3")
    assert main(argv) == rc
    assert "needs DuckDB" not in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["verify", "CASE"], ["sendgrid", "report", "CASE"], ["case", "init", "CASE"]])
def test_other_commands_still_refuse_an_old_duckdb(monkeypatch, tmp_path, capsys, argv):
    monkeypatch.setattr(duckdb, "__version__", "1.4.3")
    assert main([str(tmp_path / a) if a == "CASE" else a for a in argv]) == 3
    assert "DuckDB 1.4.3 is installed; valkyrie-ir needs DuckDB 1.4.4 or later" in capsys.readouterr().err
