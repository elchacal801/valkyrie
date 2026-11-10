"""Tests for evidence details (export filters, notes and their annotation history) that hold a recipient address split
by a line break, a control character or an invisible format character: they are withheld with a note in section 1,
never shown and never a reason to refuse the report.

Every input here is a small SYNTHETIC CSV built inline (reserved .example domains); none is a capture of real SendGrid
output.
"""

import json

import pytest

duckdb = pytest.importorskip("duckdb")

from tests.test_valkyrie_ir_sendgrid import OK, T0, intake, new_case, row, write_csv  # noqa: E402
from valkyrie_ir.cli import main  # noqa: E402

RCPT = ["jo@harbourline.example", "karin.moreno@harbourline.example", "tina.turner@northgate.example"]
SPLIT = ["jo at\nharbourline.example", "jo\u00adat\u00adharbourline.example", "jo at\x01harbourline.example",
         "jo at\x00harbourline.example", "jo at\x7fharbourline.example", "jo\u202eat\u202eharbourline.example",
         "jo@\nharbourline.example", "jo\u2028at\u2028harbourline.example", "tina.turner\nat northgate.example"]


def _case(tmp_path):
    root = new_case(tmp_path)
    f = write_csv(root / "evidence" / "act.csv", [row(T0 + 60 * i, i, email=RCPT[i % 3]) for i in range(9)])
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T01:00:00Z",
                  filter="API key: dev-key") in OK
    return root


def _report(root, *extra):
    rc = main(["sendgrid", "report", str(root), *extra])
    assert rc in OK, rc
    js = sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1]
    md = js.with_suffix(".md")
    return json.loads(js.read_text(encoding="utf-8")), md.read_text(encoding="utf-8")


def _leaks(text):
    low = text.lower()
    return [s for s in ("harbourline", "northgate") if s in low]


@pytest.mark.parametrize("field", ["filter", "note"])
def test_split_addresses_in_evidence_details_are_withheld_not_refused(tmp_path, capsys, field):
    root = _case(tmp_path)
    for i, text in enumerate(SPLIT):
        assert main(["evidence", "annotate", str(root), "1", f"--{field}", f"complaint from {text} (#{i})"]) == 0
        capsys.readouterr()
        js, md = _report(root)
        err = capsys.readouterr().err
        ev = js["evidence"][0]
        # shown as <email> where the address can be replaced in place, withheld (with a note) where it cannot
        if ev[field] != "<withheld: holds a recipient address>":
            assert ev[field] == f"complaint from <email> (#{i})", (text, ev[field])
        else:
            assert "Evidence details hold a recipient address" in err and "evidence 1: " in err
        assert not _leaks(json.dumps(js["evidence"]) + md.split("## 3.")[0]), text
    # after the value is corrected, neither report shows the address in any form: the history stays withheld
    assert main(["evidence", "annotate", str(root), "1", f"--{field}", "complaint from the customer"]) == 0
    capsys.readouterr()
    js, md = _report(root)
    ev = js["evidence"][0]
    assert ev[field] == "complaint from the customer"
    news = [a["changes"][field]["new"] for a in ev["annotations"] if field in a["changes"]]
    assert news[-1] == "complaint from the customer"
    assert all(n == "<withheld: holds a recipient address>" or "<email>" in n for n in news[:-1]), news
    assert not _leaks(json.dumps(js["evidence"]))
    assert "annotation history" in capsys.readouterr().err


def test_the_shareable_report_is_not_refused_either(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["evidence", "annotate", str(root), "1", "--filter", "API key: dev-key (jo at\nharbourline.example)"]) \
        == 0
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    err = capsys.readouterr().err
    assert "privacy gate" not in err or "was not kept" not in err


def test_ordinary_text_with_line_breaks_is_kept(tmp_path):
    root = _case(tmp_path)
    assert main(["evidence", "annotate", str(root), "1", "--note", "collected by SOC\nticket 4711 at 09:00"]) == 0
    js, _ = _report(root)
    assert js["evidence"][0]["note"] == "collected by SOC\nticket 4711 at 09:00"


PRE = "API key: dev-key; complaint from "


@pytest.mark.parametrize("value", [
    # the cut at 80 characters (section 2) falls right after the recipient's domain
    PRE + "x" * (80 - len(PRE) - len(" jo at harbourline.example")) + " jo at harbourline.examplezzzz",
    PRE + "x" * (80 - len(PRE) - len(" jo at harbourline.example")) + " jo at harbourline.example-zz",
    PRE + "x" * (80 - len(PRE) - len(" jo@harbourline.example")) + " jo@harbourline.example-zz",
    # the cut at 200 characters (section 3)
    "y" * (200 - len(" karin.moreno at harbourline.example")) + " karin.moreno at harbourline.examplezz",
])
def test_evidence_text_whose_cut_ends_at_a_recipient_domain_is_withheld_not_refused(tmp_path, capsys, value):
    root = _case(tmp_path)
    assert main(["evidence", "annotate", str(root), "1", "--filter", value]) == 0
    capsys.readouterr()
    js, md = _report(root)
    shown = js["evidence"][0]["filter"]
    # withheld, or (an address with '@') replaced with <email> where it is
    assert shown == "<withheld: holds a recipient address>" or (shown.endswith(" <email>") and "@" in value), shown
    if shown.startswith("<withheld"):
        assert "Evidence details hold a recipient address" in capsys.readouterr().err
    assert js["coverage"][0]["filter"] == shown
    filters = [ln for ln in md.splitlines() if ln.startswith("| 1 | `act.csv`") or ln.startswith("- Export filter")]
    assert len(filters) == 2 and all(shown in ln for ln in filters), filters
    assert not _leaks(json.dumps(js["evidence"]) + json.dumps(js["coverage"]) + md.split("## 4.")[0])
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert "privacy gate" not in capsys.readouterr().err


def test_a_value_cut_elsewhere_is_kept(tmp_path):
    root = _case(tmp_path)
    value = PRE + "x" * (80 - len(PRE) - len(" jo at harbourline.ex")) + " jo at harbourline.examplezzzz"
    assert main(["evidence", "annotate", str(root), "1", "--filter", value]) == 0
    js, md = _report(root)
    assert js["evidence"][0]["filter"] == value


def test_an_evidence_file_name_whose_cut_ends_at_a_recipient_domain_is_withheld(tmp_path, capsys):
    root = new_case(tmp_path)
    name = "x" * (60 - len(" jo at harbourline.example")) + " jo at harbourline.examplezz.csv"
    f = write_csv(root / "evidence" / name, [row(T0 + 60 * i, i, email=RCPT[i % 3]) for i in range(9)])
    assert intake(root, f, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T01:00:00Z",
                  filter="API key: dev-key") in OK
    capsys.readouterr()
    js, md = _report(root)
    assert js["evidence"][0]["path"] == "<withheld: holds a recipient address>"
    assert not _leaks(md.split("## 3.")[0])
