"""valkyrie-ir refuses to run on a DuckDB older than store.MIN_DUCKDB, before any command changes anything.

The installed DuckDB's version string is replaced in the test; no other DuckDB is needed.
"""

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
