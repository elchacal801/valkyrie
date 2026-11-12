"""The case id is checked as a whole value: a trailing newline, or any other character after a valid id, is
refused, whether the id is given with --case-id or taken from the directory name.

Fixtures: none (cases are created in a temporary directory).
"""

import pytest

from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.cli import main


@pytest.mark.parametrize("bad", ["case-1\n", "case-1\r\n", "case-1\n\n", "case-1 ", "\ncase-1", "case-1\x00",
                                 "a" * 65, ".hidden", "-x"])
def test_a_case_id_with_anything_around_it_is_refused(tmp_path, bad):
    root = tmp_path / "case"
    with pytest.raises(CaseError, match="must be 1-64 characters"):
        Case.init(root, bad)
    assert not (root / "case.json").exists()


def test_case_id_option_with_a_trailing_newline_is_refused_by_the_command(tmp_path, capsys):
    root = tmp_path / "case"
    assert main(["case", "init", str(root), "--case-id", "IR-2026-001\n"]) == 3
    assert "must be 1-64 characters" in capsys.readouterr().err
    assert not (root / "case.json").exists()


def test_a_directory_name_with_a_trailing_newline_is_refused(tmp_path, capsys):
    root = tmp_path / "IR-2026-002\n"
    assert main(["case", "init", str(root)]) == 3
    assert "must be 1-64 characters" in capsys.readouterr().err
    assert not (root / "case.json").exists()


@pytest.mark.parametrize("good", ["IR-2026-001", "a", "A.b_c-9", "a" * 64])
def test_valid_case_ids_are_kept(tmp_path, good):
    case = Case.init(tmp_path / "case", good)
    assert case.data["case_id"] == good
