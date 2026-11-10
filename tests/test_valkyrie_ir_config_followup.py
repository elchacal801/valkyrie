"""Tests of the account configuration pack (--source sendgrid-config) for the follow-up findings of its second
review: ISO times read the same on every supported Python version, an API key list that is complete and empty, a
template list filtered to one generation over two pages, a webhook verification key replaced by another key, the
masking of an e-mail domain in the people lead, and what 'sendgrid recipients' says the restricted folder holds.

Every response is synthetic and schema-derived (tests/sg_config_fixtures.py, from the SendGrid OpenAPI
specification), not a capture; the activity records are written in the documented CSV export columns.
"""

import csv
import json
from datetime import datetime
from pathlib import Path

import pytest

from tests import sg_config_fixtures as fx
from valkyrie_ir.cli import build_parser, main
from valkyrie_ir.sendgrid.config import catalog

OK = (0, 1)
API = fx.API
T1, T2 = "2026-10-06T15:00:00Z", "2026-10-08T15:00:00Z"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _when(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def _intake(root: Path, files, snapshot, collected=T1) -> int:
    return main(["intake", str(root)] + [str(f) for f in files]
                + ["--source", "sendgrid-config", "--collected-utc", collected, "--snapshot", snapshot])


def _snapshot(root: Path, acc, label: str, collected: str, skip=()) -> None:
    folder = root / "evidence" / f"config-{label}"
    files = fx.write_snapshot(folder, acc, collected, skip)
    fx.read_only(folder)
    assert _intake(root, files, label, collected) in OK


def _report(root: Path, *extra) -> tuple[str, dict]:
    assert main(["sendgrid", "report", str(root), *extra]) in OK
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    return md, js


def _shareable(root: Path) -> tuple[str, dict]:
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    smd = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text()
    sjs = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text())
    return smd, sjs


def _activity(root: Path, rows) -> None:
    p = root / "evidence" / "activity.csv"
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"])
        w.writerows(rows)
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", "2026-10-01T00:00:00Z", "--requested-end", "2026-10-12T00:00:00Z"]) in OK


# ----- ISO times ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, want, zoned", [
    ("2026-10-05T10:00:00Z", (2026, 10, 5, 10, 0, 0, 0), True),
    ("2026-10-05T10:00:00.1Z", (2026, 10, 5, 10, 0, 0, 100000), True),
    ("2026-10-05T10:00:00.12Z", (2026, 10, 5, 10, 0, 0, 120000), True),
    ("2026-10-05T10:00:00.1234Z", (2026, 10, 5, 10, 0, 0, 123400), True),
    ("2026-10-05T10:00:00.12345Z", (2026, 10, 5, 10, 0, 0, 123450), True),
    ("2026-10-05T10:00:00.1234567Z", (2026, 10, 5, 10, 0, 0, 123456), True),
    ("2026-10-05T10:00:00.12345678Z", (2026, 10, 5, 10, 0, 0, 123456), True),
    ("2026-10-05T10:00:00.123456789Z", (2026, 10, 5, 10, 0, 0, 123456), True),
    ("2026-10-05T12:00:00+0200", (2026, 10, 5, 10, 0, 0, 0), True),
    ("2026-10-05T12:00:00+02:00", (2026, 10, 5, 10, 0, 0, 0), True),
    ("2026-10-05T12:00:00+02", (2026, 10, 5, 10, 0, 0, 0), True),
    ("2026-10-05T10:00:00+0000", (2026, 10, 5, 10, 0, 0, 0), True),
    ("2026-10-05T07:30:00-0230", (2026, 10, 5, 10, 0, 0, 0), True),
    ("2026-10-05 10:00:00", (2026, 10, 5, 10, 0, 0, 0), False),
    ("2026-10-05T10:00", (2026, 10, 5, 10, 0, 0, 0), False),
])
def test_iso_times_are_read_by_the_catalog_alone(text, want, zoned):
    assert catalog.read_iso(text) == (datetime(*want), zoned)


@pytest.mark.parametrize("text", ["2020-12-12 58:26:65", "Tue, 06 Oct 2026 15:05:00 GMT", "2026-13-01T00:00:00Z",
                                  "2026-10-05", "2026-10-05T10:00:00+2500", "2026-10-05T10:00:00.Z", "", None, 17,
                                  "2026-10-05T10:00:00Z trailing"])
def test_values_that_are_not_iso_times_are_not_read(text):
    assert catalog.read_iso(text) == (None, None)


def test_the_time_readers_do_not_depend_on_the_python_version():
    """datetime.fromisoformat reads fewer forms before Python 3.11, so the catalog never calls it."""
    import inspect
    from valkyrie_ir.sendgrid.config import intake, state
    for mod in (catalog, intake, state):
        assert "fromisoformat" not in inspect.getsource(mod), mod.__name__


def test_times_with_a_short_fraction_or_a_compact_offset_reach_the_timeline(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.webhooks[0]["updated_date"] = "2026-10-05T12:00:00.5+0200"
    acc.exports = [{"id": "e1", "status": "ready", "created_at": "2026-10-05T03:00:00.1234567Z"}]
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    tl = {x["what"]: x["time_utc"] for x in js["config"]["timeline"]["top"]}
    assert tl["Event Webhook last changed"] == "2026-10-05T10:00:00Z"
    assert tl["contact export created"] == "2026-10-05T03:00:00Z"
    assert js["config"]["times_unparsed"] == 0


# ----- an API key list that is complete and empty --------------------------------------------------------------

def test_an_empty_complete_key_list_reads_none_never_not_pulled(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.api_keys = []
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    rows = {r["kind"]: r for r in js["config"]["endpoints"]}
    assert (rows["api_key"]["state"], rows["api_key"]["objects"]) == ("complete", 0)
    assert rows["api_key_detail"]["state"] == "complete"
    assert rows["api_key_detail"]["reason"] == "the API key list is complete and holds no key"
    head = [i["text"] for i in js["headline_items"] if "not pulled in at least one snapshot" in i["text"]]
    assert not any("API key" in t for t in head)
    assert "API keys: none in the responses." in md
    smd, sjs = _shareable(root)
    assert sjs["config"]["snapshots"][0]["api_keys"] == {"listed": 0, "list_state": "complete",
                                                         "scopes_state": "complete", "by_capability": {}}
    assert "API keys: none (the key list is complete and holds no key)." in smd
    assert "API keys: not pulled" not in smd


def test_a_key_list_that_was_not_pulled_still_reads_not_pulled(tmp_path):
    root = _case(tmp_path)
    _snapshot(root, fx.Account(), "S1", T1, skip=("api_keys", "api_key_details"))
    smd, sjs = _shareable(root)
    assert sjs["config"]["snapshots"][0]["api_keys"]["list_state"] == "not pulled"
    assert "API keys: not pulled (not known, never 'none')." in smd


# ----- a filtered template list over two pages -----------------------------------------------------------------

def test_a_filtered_template_list_over_two_pages_reads_filtered_and_keeps_the_earlier_list(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.templates.append({"id": fx.uid(200), "name": "Second", "generation": "dynamic",
                          "updated_at": "2025-05-01 10:00:00", "versions": []})
    _snapshot(root, acc, "S1", T1)
    folder = root / "evidence" / "config-S2"
    folder.mkdir(parents=True)
    nxt = f"{API}/templates?page_size=1&page_token=TOKEN2"
    pages = [(f"{API}/templates?generations=dynamic&page_size=1", {"result": acc.templates[:1],
                                                                   "_metadata": {"next": nxt}}),
             (nxt, {"result": acc.templates[1:], "_metadata": {}})]
    f = folder / "templates.json"
    f.write_text("".join(json.dumps(b) + "\n" for _, b in pages))
    (folder / "templates.request.txt").write_text("".join(f"GET {u}\n" for u, _ in pages))
    (folder / "templates.headers.txt").write_text(fx.headers(_when(T2)) * 2)
    assert _intake(root, [f], "S2", T2) in OK
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "template" and r["snapshot"] == "S2")
    assert row["state"] == "filtered (not the whole list)"
    assert row["reason"] == "requested with generations=dynamic: part of the list only"
    t = js["config"]["state"][0]["tables"]["template"]
    assert t["snapshot"] == "S1" and t["state"] == "complete" and t["total"] == 2
    ch = [c for c in js["config"]["changes"]["top"] if c["kind"] == "template"]
    assert [c["change"] for c in ch] == ["not comparable"]


def test_a_page_token_without_its_first_page_is_incomplete(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    f = fx.write_response(folder, "templates", f"{API}/templates?page_size=1&page_token=TOKEN2",
                          {"result": [], "_metadata": {}}, _when(T1))
    assert _intake(root, [f], "S1") in OK
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "template")
    assert (row["state"], row["reason"]) == ("incomplete", "the first page was not pulled")


# ----- a webhook verification key ------------------------------------------------------------------------------

OTHER_KEY = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + "B" * 86 + "=="


@pytest.mark.parametrize("old, new, needle", [
    (fx.PUBLIC_KEY, OTHER_KEY, "had its verification key replaced by another key (signature verification stayed on)"),
    (fx.PUBLIC_KEY, None, "had signature verification turned off (its verification key is gone)"),
    (None, fx.PUBLIC_KEY, "had signature verification turned on (it has a verification key now)"),
])
def test_a_verification_key_change_says_replaced_turned_on_or_turned_off(tmp_path, old, new, needle):
    root = _case(tmp_path)
    for label, t, key in (("S1", T1, old), ("S2", T2, new)):
        acc = fx.Account()
        if key is None:
            del acc.webhooks[0]["public_key"]
        else:
            acc.webhooks[0]["public_key"] = key
        _snapshot(root, acc, label, t)
    md, js = _report(root)
    texts = [x["text"] for x in js["config"]["leads"]["top"] if "verification" in x["text"]]
    assert len(texts) == 1 and needle in texts[0]
    assert "turned off or on" not in md


# ----- the people lead ---------------------------------------------------------------------------------------------

def test_the_people_lead_masks_a_recipient_name_in_the_e_mail_domain(tmp_path):
    root = _case(tmp_path)
    _activity(root, [["2026-10-05 10:00:00", "m1", "processed", "k", "kristoffersen@victim.example", "192.0.2.1",
                      "Hello", "a@spoof.example"]])
    acc = fx.Account()
    acc.teammates.append({"username": "helper", "email": "helper@kristoffersen.freemail-zq.example",
                          "user_type": "teammate", "is_admin": False, "scopes": []})
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    lead = next(x["text"] for x in js["config"]["leads"]["top"] if "teammate helper" in x["text"]
                and "outside the account's domains" in x["text"])
    assert "kristoffersen" not in lead and "freemail-zq[.]example" in lead
    assert "kristoffersen" not in md.split("## 11.")[1].split("## 12.")[0]


# ----- what 'sendgrid recipients' says the restricted folder holds ----------------------------------------------

def test_recipients_warning_and_readme_name_the_account_data_of_a_config_only_case(tmp_path, capsys):
    root = _case(tmp_path)
    _snapshot(root, fx.Account(), "S1", T1)
    capsys.readouterr()
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    err = capsys.readouterr().err
    assert ("these files hold personal data of third parties (the account's users and sender identities from "
            "configuration snapshots) and may hold account secrets; README.txt in the folder lists what each file "
            "holds.") in err
    assert "recipient e-mail addresses" not in err
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    readme = (rdir / "README.txt").read_text()
    assert readme.startswith("RESTRICTED: these files hold personal data of third parties (the account's users and "
                             "sender identities from configuration snapshots) and may hold account secrets; each "
                             "file is listed below with what it holds.")
    assert "recipient e-mail addresses" not in readme.split("\n")[0]
    assert main(["sendgrid", "recipients", str(root), "--delete", str(rdir)]) == 0
    assert "the data the folder held remains in the evidence" in capsys.readouterr().err


def test_recipients_warning_names_both_when_the_case_has_recipients_and_snapshots(tmp_path, capsys):
    root = _case(tmp_path)
    _activity(root, [["2026-10-05 10:00:00", "m1", "processed", "k", "rcpt@victim.example", "192.0.2.1", "Hello",
                      "a@spoof.example"]])
    _snapshot(root, fx.Account(), "S1", T1)
    capsys.readouterr()
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    err = capsys.readouterr().err
    assert ("these files hold personal data of third parties (recipient e-mail addresses, and the account's users "
            "and sender identities from configuration snapshots) and may hold account secrets; README.txt in the "
            "folder lists what each file holds. Keep them inside the case and share them only with people who need "
            "them.") in err


def test_recipients_help_says_what_the_folder_can_hold(capsys):
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["sendgrid", "recipients", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "confirm that recipient addresses, other personal data and account secrets may be written out" in text
    assert "The data stays in the evidence and the store" in text
    with pytest.raises(SystemExit):
        parser.parse_args(["sendgrid", "--help"])
    assert ("the account's users, sender identities and secrets from configuration snapshots"
            in " ".join(capsys.readouterr().out.split()))
