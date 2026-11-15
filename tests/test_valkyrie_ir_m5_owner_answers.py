"""The owner's answers on M4 run 2 that M5 run 1 builds (design section 13):

- the core ``--filter`` and ``--note`` of intake and ``evidence annotate`` are recorded with their addresses masked in
  case.json (privacy.redact, as ``--part-of`` is) and in the audit log's command line, for every source type;
- ``--assume-tz`` is recorded as given or not, so that a stated ``--assume-tz UTC`` reads as stated and the default
  stays assumed;
- Q34: ``--powershell-session`` states the session of a saved cmdlet output, so that ``UnifiedAuditLogIngestionEnabled``
  False reads as auditing off at collection only in Exchange Online PowerShell;
- Q35: ``Get-OrganizationConfig`` ``AuditDisabled`` as the fifth cmdlet kind ``exo.organization_config``.

Fixtures: SYNTHETIC. The SendGrid activity CSV follows the column set of tests/test_valkyrie_ir_sources.py; the UAL,
message trace and snapshot files are schema-derived (tests/m365_ual_fixtures.py, m365_trace_fixtures.py,
m365_snapshot_fixtures.py say from which pages). Addresses are under the reserved .example domain.
"""

import csv
import json
from pathlib import Path

import duckdb
import pytest

from tests import m365_snapshot_fixtures as sfx
from tests import m365_trace_fixtures as tfx
from tests import m365_ual_fixtures as ufx
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import licenses

OK = (0, 1)
ADDRESS = "jo.harbor@harborline.example"
SECRET = "harborline"
SG_HEADER = ["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"]


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _put(root: Path, name: str, data: bytes) -> Path:
    p = root / "evidence" / name
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _sendgrid_csv(root: Path, name: str = "a.csv") -> Path:
    p = root / "evidence" / name
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(SG_HEADER)
        w.writerow(["1791700000", "m1.filter", "processed", "k1", "al@x.example", "192.0.2.1", "Hi", "b@x.example"])
    p.chmod(0o444)
    return p


def _ual(root: Path, name: str = "ual.csv") -> Path:
    return _put(root, name, ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(3)))


def _entries(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _written(root: Path) -> str:
    """Every byte of case.json, the audit log and the manifest copies, as text."""
    parts = [(root / "case.json").read_text(encoding="utf-8"),
             (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8")]
    parts += [p.read_text(encoding="utf-8") for p in sorted((root / "logs").rglob("*.json"))]
    return "\n".join(parts)


# ----- --filter and --note: addresses masked in case.json and the audit log -------------------------------------------

@pytest.mark.parametrize("source,make", [("sendgrid-activity-csv", _sendgrid_csv), ("m365-ual", _ual)])
@pytest.mark.parametrize("form", ["spaced", "equals", "abbreviated"])
def test_filter_and_note_hold_no_address_in_case_json_or_the_audit_log(tmp_path, capsys, source, make, form):
    root = _case(tmp_path)
    p = make(root)
    flt, note = f"UserIds: {ADDRESS}", f"from {ADDRESS} by mail"
    if form == "spaced":
        opts = ["--filter", flt, "--note", note]
    elif form == "equals":
        opts = [f"--filter={flt}", f"--note={note}"]
    else:
        opts = ["--filt", flt, "--no", note]
    extra = (["--requested-start", "2026-10-01T00:00:00Z", "--requested-end", "2026-10-02T00:00:00Z"]
             if source == "sendgrid-activity-csv" else [])
    assert main(["intake", str(root), str(p), "--source", source, *extra, *opts]) in OK
    capsys.readouterr()
    e = _entries(root)[-1]
    assert e["filter"] == "UserIds: <email>" and e["note"] == "from <email> by mail"
    assert SECRET not in _written(root)
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    assert any("<email>" in a for a in log[-1]["argv"])
    # evidence annotate masks them the same way
    assert main(["evidence", "annotate", str(root), str(e["evidence_id"]), "--note", f"seen by {ADDRESS}",
                 "--filter", f"user {ADDRESS}"]) == 0
    e = _entries(root)[-1]
    assert e["note"] == "seen by <email>" and e["filter"] == "user <email>"
    assert SECRET not in _written(root)


def test_a_failed_intake_records_its_filter_and_note_masked(tmp_path, capsys):
    root = _case(tmp_path)
    p = _put(root, "bad.csv", b"not,a,ual,file\r\n1,2,3,4\r\n")
    assert main(["intake", str(root), str(p), "--source", "m365-ual", "--filter", ADDRESS, "--note", ADDRESS]) == 3
    capsys.readouterr()
    assert SECRET not in _written(root)


def test_a_filter_and_note_without_an_address_are_recorded_as_given(tmp_path, capsys):
    root = _case(tmp_path)
    p = _sendgrid_csv(root)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--filter", "api key k1",
                 "--note", "pulled by the on-call analyst", "--requested-start", "2026-10-01T00:00:00Z",
                 "--requested-end", "2026-10-02T00:00:00Z"]) in OK
    e = _entries(root)[-1]
    assert e["filter"] == "api key k1" and e["note"] == "pulled by the on-call analyst"
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    assert "api key k1" in log[-1]["argv"] and "pulled by the on-call analyst" in log[-1]["argv"]


# ----- --assume-tz: stated or assumed -----------------------------------------------------------------------------------

def _trace(root):
    return _put(root, "t.csv", tfx.csv_bytes([tfx.row(0, origin_timestamp="2026-10-01 10:00:00"), tfx.row(1)]))


def test_the_default_zone_reads_as_assumed(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["intake", str(root), str(_trace(root)), "--source", "exo-message-trace"]) == 1
    err = capsys.readouterr().err
    e = _entries(root)[-1]
    assert e["time_zone"]["basis"].startswith("default: UTC") and "time_zone_assumed" in e["qualifiers"]
    assert "placed in UTC as if they were UTC" in err
    assert main(["verify", str(root)]) == 0


def test_a_stated_utc_reads_as_stated(tmp_path, capsys):
    """Before M5 run 1 a stated --assume-tz UTC was recorded as the default: the option's default was UTC."""
    root = _case(tmp_path)
    assert main(["intake", str(root), str(_trace(root)), "--source", "exo-message-trace", "--assume-tz", "UTC"]) in OK
    err = capsys.readouterr().err
    e = _entries(root)[-1]
    assert e["time_zone"] == {"assumed": "UTC", "basis": "--assume-tz", "records": 1}
    assert "time_zone_assumed" not in e["qualifiers"] and "stated_by_analyst" in e["qualifiers"]
    assert "as if they were UTC" not in err
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:   # the time model's basis of a zone that is not in the value, stated or not
        assert con.execute("SELECT DISTINCT ts_basis FROM m365_trace WHERE ts_assumed_tz").fetchall() == [("assumed",)]
    finally:
        con.close()
    assert main(["verify", str(root)]) == 0


def test_an_entry_without_the_option_keeps_assume_tz_utc_for_sendgrid(tmp_path, capsys):
    root = _case(tmp_path)
    assert main(["intake", str(root), str(_sendgrid_csv(root)), "--source", "sendgrid-activity-csv",
                 "--requested-start", "2026-10-01T00:00:00Z", "--requested-end", "2026-10-02T00:00:00Z"]) in OK
    e = _entries(root)[-1]
    assert e["assume_tz"] == "UTC" and "assume_tz_explicit" not in e


# ----- Q34: --powershell-session --------------------------------------------------------------------------------------

def _aalc(root, value, *session):
    p = _put(root, f"aalc-{len(_entries(root))}.json", json.dumps({"UnifiedAuditLogIngestionEnabled": value}).encode())
    return main(["intake", str(root), str(p), "--source", "m365-snapshot", "--collected-utc", "2026-11-02T10:00:00Z",
                 "--command", sfx.AALC, *session])


def _state(root):
    c = Case.open(root)
    con = duckdb.connect(str(c.db_path), read_only=True)
    try:
        return licenses.state(c, con)
    finally:
        con.close()


@pytest.mark.parametrize("value,session,want", [
    (False, ["--powershell-session", "exchange-online"], "off_at_collection"),
    (False, ["--powershell-session", "security-compliance"], "not_established"),
    (False, [], "not_established"),
    (True, ["--powershell-session", "exchange-online"], "on_at_collection"),
    (True, [], "on_at_collection"),
    (True, ["--powershell-session", "security-compliance"], "not_established")])
def test_ingestion_false_reads_as_off_only_in_a_stated_exchange_online_session(tmp_path, capsys, value, session,
                                                                               want):
    root = _case(tmp_path)
    assert _aalc(root, value, *session) in OK
    out = capsys.readouterr()
    e = _entries(root)[-1]
    if session:
        assert e["powershell_session"] == session[1]
        assert e["powershell_session_basis"] == "stated by analyst, not reproduced"
        assert "stated_by_analyst" in e["qualifiers"]
    else:
        assert "powershell_session" not in e and "no session is stated" in out.err
    got = licenses.auditing_at_collection(_state(root))
    assert got["state"] == want, got
    assert main(["verify", str(root)]) == 0


def test_the_session_is_refused_without_a_command_line_and_for_other_source_types(tmp_path, capsys):
    root = _case(tmp_path)
    p = _put(root, "skus.json", sfx.body("subscribedSkus", [sfx.sku(sfx.SPB)]))
    assert main(["intake", str(root), str(p), "--source", "m365-snapshot", "--collected-utc", "2026-11-02T10:00:00Z",
                 "--request", sfx.request("subscribedSkus"), "--powershell-session", "exchange-online"]) == 3
    assert "applies only with --command" in capsys.readouterr().err
    assert main(["intake", str(root), str(_ual(root)), "--source", "m365-ual", "--powershell-session",
                 "exchange-online"]) == 3
    assert "--powershell-session does not apply to --source m365-ual" in capsys.readouterr().err
    assert main(["intake", str(root), str(_sendgrid_csv(root)), "--source", "sendgrid-activity-csv",
                 "--powershell-session", "exchange-online"]) == 3
    assert "Microsoft 365 evidence only" in capsys.readouterr().err
    assert _entries(root) == []


# ----- Q35: Get-OrganizationConfig AuditDisabled ----------------------------------------------------------------------

ORGCFG = "Get-OrganizationConfig | Select-Object AuditDisabled | ConvertTo-Json"


@pytest.mark.parametrize("data,completeness,want", [
    (b'{"AuditDisabled": false}', "complete", "on_at_collection"),
    (b'{"AuditDisabled": true}', "complete", "off_at_collection"),
    (b'[{"AuditDisabled": false}, {"AuditDisabled": true}]', "not_evaluable", None),
    (b'{"AuditDisabled": "maybe"}', "complete", "not_established")])
def test_audit_disabled_is_the_fifth_cmdlet_kind(tmp_path, capsys, data, completeness, want):
    root = _case(tmp_path)
    p = _put(root, "orgcfg.json", data)
    assert main(["intake", str(root), str(p), "--source", "m365-snapshot", "--collected-utc", "2026-11-02T10:00:00Z",
                 "--command", ORGCFG, "--powershell-session", "exchange-online"]) in OK
    out = capsys.readouterr()
    e = _entries(root)[-1]
    assert e["snapshot_kind"] == "exo.organization_config" and e["completeness"] == completeness
    assert "AuditDisabled is read as the state at collection" in out.err
    got = licenses.mailbox_auditing_at_collection(_state(root))
    if want is not None:
        assert got["state"] == want, got
    # however it reads, AuditEnabled never shows a mailbox set with Set-Mailbox -AuditEnabled $true
    assert "Set-Mailbox -AuditEnabled $true" in got["audit_enabled_reading"] or "ignored" in got["audit_enabled_reading"]
    assert main(["verify", str(root)]) == 0


def test_without_the_kind_mailbox_auditing_is_not_established():
    got = licenses.mailbox_auditing_at_collection({})
    assert got["state"] == "not_established" and got["reason"] == "no Get-OrganizationConfig snapshot"


def test_inspect_reads_the_kind_and_the_session(tmp_path, capsys):
    p = tmp_path / "orgcfg.json"
    p.write_bytes(b'{"AuditDisabled": false}')
    assert main(["m365", "inspect", str(p), "--command", ORGCFG, "--powershell-session", "exchange-online"]) in OK
    assert "exo.organization_config" in capsys.readouterr().out
