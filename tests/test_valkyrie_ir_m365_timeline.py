"""``m365 timeline`` (valkyrie_ir.m365.timeline, cli.cmd_m365_timeline) and ``m365 pivot`` (valkyrie_ir.m365.pivot,
cli.cmd_m365_pivot), design sections 7 and 8: rows with their time-model fields, identities and join bases; the
coverage of each family over the span from the cells of coverage.compute; the JSONL export with the Timesketch fields
[E4], pseudonymized, and the restricted export in clear; the pivot's link bases (same_value, same_record,
documented_field, heuristic, never merged); the audit log's command line without a clear identity, IP address, device
ID or message ID; and no identity value of a generator profile in any result file.

Fixtures: SCHEMA-DERIVED (tests/m365_ual_fixtures.py and tests/m365_entra_fixtures.py say from which pages; the
``AppAccessContext.UniqueTokenId`` set here is a property of the AppAccessContext complex type of the Management
Activity API schema page, read on Microsoft Learn on 2026-11-16) and SYNTHETIC, SCHEMA-DERIVED generator bundles
(examples/m365/make_synthetic_tenant.py).
"""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from tests import m365_entra_fixtures as efx
from tests import m365_ual_fixtures as ufx
from valkyrie_ir import pseudonyms
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import identity_gate, pivot, timeline

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "m365" / "make_synthetic_tenant.py"
COLLECTED = "2026-10-06T09:00:00Z"
SESSION = "0a1b2c3d-0000-4000-8000-00000000aa01"
TOKEN = "dGVzdHRva2VuAAAA0001"


def _case(tmp_path, name="case") -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root, name, data: bytes) -> Path:
    p = root / "evidence" / name
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _ual(root, records=None):
    records = records or [ufx.audit_data(k, AppAccessContext={"AADSessionId": SESSION, "UniqueTokenId": TOKEN,
                                                              "ClientAppId": "00000002-0000-0ff1-ce00-000000000000"})
                          for k in range(3)]
    rows = [ufx.sual_row(ad, k + 1, len(records)) for k, ad in enumerate(records)]
    p = _file(root, "ual.csv", ufx.csv_bytes(ufx.SUAL_HEADER, rows))
    return main(["intake", str(root), str(p), "--source", "m365-ual", "--requested-start", "2026-09-25T00:00:00Z",
                 "--requested-end", COLLECTED, "--collected-utc", COLLECTED])


def _signins(root, **over):
    recs = [efx.signin_beta(n, sessionId=SESSION if n == 1 else efx.guid(n, 4), **over) for n in (1, 2)]
    p = _file(root, "signins.json", efx.body_bytes(efx.body(recs, version="beta")))
    return main(["intake", str(root), str(p), "--source", "entra-signins", "--collected-utc", COLLECTED,
                 "--request", efx.request("beta")])


def _audit(root):
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]


def _results(root, pattern="*"):
    return sorted((root / "analysis" / "valkyrie" / "results").glob(pattern))


def _jsonl(root):
    (p,) = _results(root, "timeline-*.jsonl")
    return [json.loads(x) for x in p.read_text().splitlines()]


@pytest.fixture
def small(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert _signins(root) in (0, 1)
    return root


# ----- the text ----------------------------------------------------------------------------------------------------

def test_text_rows_are_in_time_order_with_their_time_model_and_identities_and_write_nothing(small, capsys):
    log = (small / "logs" / "valkyrie-audit.jsonl").read_bytes()
    capsys.readouterr()
    assert main(["m365", "timeline", str(small)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("valkyrie-ir ") and "runs no detections" in out.splitlines()[0]
    rows = [x for x in out.splitlines() if x.startswith("2026-")]
    assert len(rows) == 5 and [x[:20] for x in rows] == sorted(x[:20] for x in rows)
    assert all("[recorded, utc_by_schema]  ual" in x for x in rows if "  ual  " in x)
    assert all("[occurred, " in x for x in rows if "  signin  " in x)
    assert "actor upn jo@contoso.example (cluster-" in out   # the terminal shows identities in clear (section 8)
    assert "Rows in the span: 5; ual 3, signin 2, dir_audit 0, trace 0" in out
    assert "IP intelligence: no IP intelligence in this case" in out
    assert "dir_audit: not_covered; 0 row(s) in the span: not evaluable: " in out
    assert "not evaluable for these days" in out
    # text writes nothing: no audit entry, no key, no result file
    assert (small / "logs" / "valkyrie-audit.jsonl").read_bytes() == log
    assert pseudonyms.load(Case.open(small)) is None and _results(small, "timeline-*") == []


def test_limit_caps_the_rows_after_the_filters_and_the_total_is_printed(small, capsys):
    capsys.readouterr()
    assert main(["m365", "timeline", str(small), "--family", "ual", "--limit", "2"]) == 1
    out = capsys.readouterr().out
    assert len([x for x in out.splitlines() if x.startswith("2026-")]) == 2
    assert "Rows in the span: 3 (2 shown, --limit 2); ual 3" in out
    assert "  signin:" not in out


def test_a_day_outside_the_incident_window_is_not_assessed_never_none(small, capsys):
    capsys.readouterr()
    assert main(["m365", "timeline", str(small), "--from", "2026-09-20T00:00:00Z", "--to", "2026-09-26T00:00:00Z",
                 "--family", "trace"]) == 1
    out = capsys.readouterr().out
    assert "2026-09-20 to 2026-09-24 (5 days): not assessed: outside the incident window" in out
    assert "trace: not_covered; 0 row(s) in the span: not evaluable: part of the span is outside" in out


def test_without_an_incident_window_every_family_is_not_evaluable(tmp_path, capsys):
    root = _case(tmp_path)
    p = _file(root, "ual.csv", ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(2)))
    assert main(["intake", str(root), str(p), "--source", "m365-ual"]) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "timeline", str(root)]) == 1
    out = capsys.readouterr().out
    assert "Incident window: none: the case has no incident window" in out
    assert "ual: not_evaluable; 2 row(s) in the span: 2 found; not evaluable: the case has no incident window" in out


def test_a_record_without_a_time_is_counted_never_dropped_silently(small, capsys, monkeypatch):
    real = timeline.rows

    def with_one(con, families=timeline.FAMILY_NAMES):
        got = real(con, families)
        if got:
            got.append(dict(got[0], ts_utc=None, record_id="f" * 64))
        return got
    monkeypatch.setattr(timeline, "rows", with_one)
    capsys.readouterr()
    assert main(["m365", "timeline", str(small)]) == 1
    io = capsys.readouterr()
    assert "Rows in the span: 5;" in io.out
    assert "ual: 1 record(s) without a time (ts_utc) are in no span and not shown" in io.err


def test_evidence_strings_are_escaped_in_the_text(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert _signins(root, userAgent="Mozilla\x1b[31m\nFORGED 2026-01-01 line") in (0, 1)
    capsys.readouterr()
    assert main(["m365", "pivot", str(root), "--session", SESSION]) == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\nFORGED" not in out


# ----- the JSONL export --------------------------------------------------------------------------------------------

def test_the_export_has_the_timesketch_fields_pseudonyms_and_a_manifest(small, capsys):
    capsys.readouterr()
    assert main(["m365", "timeline", str(small), "--format", "jsonl"]) == 1
    lines = _jsonl(small)
    assert len(lines) == 5
    for x in lines:
        assert x["message"] and x["timestamp_desc"] and x["datetime"].endswith("Z")
        assert x["timestamp_desc"] in ("recorded (CreationTime)", "occurred (createdDateTime)")
    key = pseudonyms.load(Case.open(small))
    jo = pseudonyms.token(key, "user", "jo@contoso.example")
    text = "".join(p.read_text() for p in _results(small, "timeline-*"))
    assert "@" not in text and "jo@contoso" not in text and "Jo Example" not in text
    assert "192.0.2.10" not in text and jo in text
    ual = [x for x in lines if x["family"] == "ual"][0]
    assert ual["session_id"] == SESSION and ual["unique_token_id"] == TOKEN   # joins need them in clear
    assert ual["client_ip"].startswith("ip-") and ual["client_ip_class"] == "documentation"
    assert "internet_message_id" not in ual and "raw" not in ual and "audit_data" not in ual
    (m,) = [json.loads(p.read_text()) for p in _results(small, "timeline-*.json")]
    assert m["banner"].startswith("valkyrie-ir ") and m["counts"]["rows_in_span"] == 5
    assert set(m["coverage"]) == set(timeline.FAMILY_NAMES) and m["status"] == "not_covered"
    assert m["export"]["timesketch_fields"] == ["message", "datetime", "timestamp_desc"]
    e = _audit(small)[-1]
    assert e["command"] == "m365 timeline" and e["result"]["pseudonym_key"]["created"] is True
    assert len(e["outputs"]) == 2
    assert main(["verify", str(small)]) == 0


def test_a_value_longer_than_32766_bytes_is_cut_with_a_flag(tmp_path, capsys):
    root = _case(tmp_path)
    assert _signins(root, userAgent="A" * 40000) in (0, 1)
    assert main(["m365", "declare", str(root), "--incident-start", "2026-09-30T00:00:00Z"]) == 0
    capsys.readouterr()
    assert main(["m365", "timeline", str(root), "--format", "jsonl"]) == 1
    lines = _jsonl(root)
    assert lines and all(len(x["user_agent"].encode()) == timeline.CUT_BYTES and x["user_agent_cut"] is True
                         and x["cut_fields"] == ["user_agent"] for x in lines)
    (m,) = [json.loads(p.read_text()) for p in _results(root, "timeline-*.json")]
    assert m["counts"]["values_cut"] == 2


def test_an_address_the_export_would_hold_refuses_it_and_nothing_is_written(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert _signins(root, userAgent="client of someone@elsewhere.example") in (0, 1)
    log = (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    capsys.readouterr()
    assert main(["m365", "timeline", str(root), "--format", "jsonl"]) == 3
    err = capsys.readouterr().err
    assert "holds an address at line " in err and "someone" not in err
    assert _results(root, "timeline-*") == [] and (root / "logs" / "valkyrie-audit.jsonl").read_bytes() == log


def test_identity_in_clear_or_as_pseudonym_selects_the_same_rows_and_the_log_holds_no_clear_value(small, capsys):
    capsys.readouterr()
    assert main(["m365", "timeline", str(small), "--format", "jsonl", "--identity", "jo@contoso.example"]) == 1
    a = _jsonl(small)
    key = pseudonyms.load(Case.open(small))
    tok = pseudonyms.token(key, "user", "jo@contoso.example")
    (old,) = _results(small, "timeline-*.jsonl")
    shutil.move(str(old), str(old) + ".first")
    for p in _results(small, "timeline-*.json"):
        shutil.move(str(p), str(p) + ".first")
    assert main(["m365", "timeline", str(small), "--format", "jsonl", "--ident=" + tok]) == 1
    b = _jsonl(small)
    assert [x["record_id"] for x in a] == [x["record_id"] for x in b] and len(a) == 5
    for e in _audit(small)[-2:]:
        assert "jo@contoso.example" not in json.dumps(e) and tok in e["argv"][-1]


def test_include_personal_data_writes_the_restricted_folder_in_clear(small, capsys):
    capsys.readouterr()
    assert main(["m365", "timeline", str(small), "--include-personal-data"]) == 2
    assert main(["m365", "timeline", str(small), "--format", "jsonl", "--include-personal-data"]) == 1
    (d,) = (small / "analysis" / "valkyrie" / "restricted").glob("timeline-*")
    assert stat.S_IMODE(os.lstat(d).st_mode) == 0o700
    assert sorted(p.name for p in d.iterdir()) == ["README.txt", "timeline.json", "timeline.jsonl"]
    assert all(stat.S_IMODE(os.lstat(p).st_mode) == 0o600 for p in d.iterdir())
    text = (d / "timeline.jsonl").read_text()
    assert "jo@contoso.example" in text and "192.0.2.10" in text
    assert _results(small, "timeline-*") == []
    e = _audit(small)[-1]
    assert e["result"]["restricted"] is True and len(e["outputs"]) == 3
    assert main(["verify", str(small)]) == 0


# ----- pivot -------------------------------------------------------------------------------------------------------

def test_pivot_on_a_session_links_ual_and_sign_in_by_documented_field_as_an_inference(small, capsys):
    capsys.readouterr()
    assert main(["m365", "pivot", str(small), "--session", SESSION]) == 1
    out = capsys.readouterr().out
    assert "Pivot on --session: 4 record(s) in the span" in out
    assert "ual (3):" in out and "signin (1):" in out
    assert ("link: documented_field (ual.session_id, documented as AppAccessContext.AADSessionId, an inference) "
            "[B16]") in out
    assert "documented_field (signin.session_id, documented as signIn sessionId, an inference) [B16]" in out
    assert "not evaluable for these days" in out


def test_pivot_on_a_token_and_an_app(small, capsys):
    capsys.readouterr()
    assert main(["m365", "pivot", str(small), "--token", TOKEN]) == 1
    out = capsys.readouterr().out
    assert "Pivot on --token: 3 record(s) in the span" in out
    assert "documented_field (ual.unique_token_id, documented as AppAccessContext.UniqueTokenId, an inference) [B16]" in out
    assert main(["m365", "pivot", str(small), "--app", "de8bc8b5-d9f9-48b1-a8ad-b748da725064"]) == 1
    assert "Pivot on --app: 2 record(s) in the span" in capsys.readouterr().out


def test_pivot_on_an_identity_gives_same_value_and_same_record_and_heuristic_apart(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [ufx.audit_data(0), ufx.audit_data(1, UserId="JO@contoso.example", UserKey="10032000AAAA0009")]
    assert _ual(root, recs) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "pivot", str(root), "--identity", "jo@contoso.example"]) == 1
    out = capsys.readouterr().out
    assert "Pivot on --identity: 1 record(s) in the span, 1 more by a heuristic link (not merged)" in out
    assert "link: same_record (upn in user_id, actor, cluster-" in out
    assert "heuristic, not merged: ual (1):" in out and "link: heuristic (upn in user_id, cluster-" in out


def test_pivot_on_an_ip_in_clear_and_as_pseudonym_and_its_json(small, capsys):
    capsys.readouterr()
    assert main(["m365", "pivot", str(small), "--ip", "192.0.2.10", "--json"]) == 1
    (p,) = _results(small, "pivot-*.json")
    doc = json.loads(p.read_text())
    key = pseudonyms.load(Case.open(small))
    tok = pseudonyms.token(key, "ip", "192.0.2.10")
    assert doc["value"] == tok and doc["counts"]["records"] == 5 and doc["banner"].startswith("valkyrie-ir ")
    assert set(doc["records"]) == {"ual", "signin"} and doc["status"] == "not_covered"
    assert all(li["basis"] == "documented_field" for fam in doc["records"].values() for r in fam for li in r["links"])
    text = p.read_text()
    assert "192.0.2.10" not in text and "@" not in text and "Jo Example" not in text
    capsys.readouterr()
    assert main(["m365", "pivot", str(small), "--ip", tok]) == 1
    assert "Pivot on --ip: 5 record(s) in the span" in capsys.readouterr().out
    e = [x for x in _audit(small) if x["command"] == "m365 pivot"][-1]
    assert "192.0.2.10" not in json.dumps(e) and tok in e["argv"]
    assert e["result"]["pseudonym_key"]["key_id"] == pseudonyms.key_id(key)
    assert main(["verify", str(small)]) == 0


def test_pivot_on_a_message_id_writes_its_msg_pseudonym_and_the_log_records_it(tmp_path, capsys):
    root = _case(tmp_path)
    recs = [ufx.audit_data(0, InternetMessageId="<abc123@mail.contoso.example>")]
    assert _ual(root, recs) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "pivot", str(root), "--message-id", "<abc123@mail.contoso.example>", "--json"]) == 1
    assert "Pivot on --message-id: 1 record(s) in the span" in capsys.readouterr().out
    (p,) = _results(root, "pivot-*.json")
    doc = json.loads(p.read_text())
    tok = pseudonyms.token(pseudonyms.load(Case.open(root)), "msg", "<abc123@mail.contoso.example>")
    assert doc["value"] == tok and "@" not in p.read_text()   # Q64
    e = _audit(root)[-1]
    assert e["argv"][-2] == tok and "abc123" not in json.dumps(e)
    capsys.readouterr()
    assert main(["m365", "pivot", str(root), "--message-id", "abc123@MAIL.contoso.example"]) == 1
    assert "0 record(s) in the span, 1 more by a heuristic link (not merged)" in capsys.readouterr().out


def test_pivot_refuses_a_pseudonym_of_the_wrong_class_and_one_without_a_key(small, capsys):
    capsys.readouterr()
    assert main(["m365", "pivot", str(small), "--ip", "ip-000000000000"]) == 3
    assert "no pseudonym key" in capsys.readouterr().err
    assert main(["m365", "pivot", str(small), "--device", "user-000000000000"]) == 3
    assert "a device- pseudonym" in capsys.readouterr().err


def test_the_selector_argv_masks_every_spelling():
    from valkyrie_ir import cli
    key = b"\2" * 32
    got = cli._selector_argv(["m365", "pivot", "c", "--ident", "Jo Example", "--ip=192.0.2.1", "--dev", "d1",
                              "--message-id=<x@y.example>", "--session", "s1"], key)
    assert got[4] == pseudonyms.token(key, "user", "Jo Example")
    assert got[5] == "--ip=" + pseudonyms.token(key, "ip", "192.0.2.1")
    assert got[7] == pseudonyms.token(key, "device", "d1")
    assert got[8] == "--message-id=" + pseudonyms.token(key, "msg", "<x@y.example>")
    assert got[9:] == ["--session", "s1"]
    assert cli._selector_argv(["--identity", "jo@x.example"], None)[1] == "<masked>"


def test_link_bases_keep_the_identity_bases_and_add_documented_field():
    from valkyrie_ir import identity
    assert pivot.LINK_BASES == ("same_value", "same_record", "documented_field", "heuristic")
    assert identity.LINK_BASES == ("same_value", "same_record", "heuristic")


# ----- privacy over the generator profiles -------------------------------------------------------------------------

@pytest.fixture(scope="module")
def bundles(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("gen") / "bundles"
    proc = subprocess.run([sys.executable, "-I", str(GENERATOR), str(out), "--profile", "all"], capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    return out


@pytest.mark.parametrize("name", ["smb-late", "p1-mid", "e5-mixed"])
def test_no_identity_value_of_a_profile_in_the_timeline_export_or_pivot_result(bundles, tmp_path, capsys, name):
    root = _case(tmp_path)
    ev = root / "evidence" / "b"
    shutil.copytree(bundles / name, ev)
    truth = json.loads((bundles / name / "GROUND_TRUTH.json").read_text())
    for f in truth["files"]:
        a = list(f["intake"])
        if "--query-object" in a:
            a[a.index("--query-object") + 1] = str(ev / a[a.index("--query-object") + 1])
        assert main(["intake", str(root), str(ev / f["path"]), *a]) in (0, 1)
    if truth.get("declare"):
        assert main(["m365", "declare", str(root), *truth["declare"]]) == 0
    capsys.readouterr()
    assert main(["m365", "timeline", str(root), "--format", "jsonl"]) == 1
    upn = truth["world"]["users"][0]["upn"]
    assert main(["m365", "pivot", str(root), "--identity", upn, "--json"]) == 1
    files = _results(root, "timeline-*") + _results(root, "pivot-*")
    assert len(files) == 3
    lines = [json.loads(x) for x in _results(root, "timeline-*.jsonl")[0].read_text().splitlines()]
    assert lines and all({"message", "datetime", "timestamp_desc"} <= set(x) for x in lines)
    people = [x for u in truth["world"]["users"] for x in (u["upn"], u["upn"].split("@")[0])]
    people += [f"Synthetic User {n:02d}" for n in range(1, 8)] + ["Synthetic Shared Mailbox", "Synthetic Contoso"]
    for t in [p.read_text(encoding="utf-8") for p in files] + [json.dumps(e) for e in _audit(root)[-2:]]:
        low = pseudonyms.TOKEN.sub("<pseudonym>", t).lower()
        assert not [x for x in people if x.lower() in low]
        assert not identity_gate.ADDRESS.search(t)
    assert main(["verify", str(root)]) == 0


# ----- labels: IP intelligence, first-party applications, devices ---------------------------------------------------

INTEL = ("network,asn,as_org,country,label\n"
         "192.0.2.0/24,AS64496,Example Transit,NL,vpn exit\n")   # documentation network and ASN (RFC 5737, 5398)


def test_ip_intelligence_and_first_party_app_names_label_the_rows_and_the_export(small, capsys):
    p = _file(small, "intel.csv", INTEL.encode())
    assert main(["intake", str(small), str(p), "--source", "ip-intel"]) == 0
    capsys.readouterr()
    assert main(["m365", "timeline", str(small), "--family", "ual"]) == 1
    out = capsys.readouterr().out
    assert "ip 192.0.2.10 (AS64496 Example Transit NL, stated by analyst, not reproduced)" in out
    assert "IP intelligence: 1 network(s) of IP intelligence" in out
    assert "client_app app_id 00000002-0000-0ff1-ce00-000000000000 [Office 365 Exchange Online (first_party_apps" \
           ".json, " in out
    assert main(["m365", "timeline", str(small), "--family", "ual", "--format", "jsonl"]) == 1
    x = _jsonl(small)[0]
    assert (x["client_ip_asn"], x["client_ip_country"]) == (64496, "NL") and x["client_ip"].startswith("ip-")
    assert "Example Transit" not in json.dumps(x)   # the export keeps the ASN and country only (section 8)
    app = [i for i in x["identities"] if i["key_type"] == "app_id"][0]
    assert app["value"] == "00000002-0000-0ff1-ce00-000000000000"
    assert app["label"].startswith("Office 365 Exchange Online (first_party_apps.json, ")


def test_device_ids_and_names_are_device_pseudonyms_and_an_empty_device_id_gets_none(tmp_path, capsys):
    root = _case(tmp_path)
    dev = {"deviceId": efx.guid(3, 9), "displayName": "LAPTOP-QX-7731", "operatingSystem": "Windows",
           "browser": "Edge", "isCompliant": None, "isManaged": None, "trustType": None}
    recs = [efx.signin_beta(1, deviceDetail=dev), efx.signin_beta(2)]   # the second's deviceId is ""
    p = _file(root, "signins.json", efx.body_bytes(efx.body(recs, version="beta")))
    assert main(["intake", str(root), str(p), "--source", "entra-signins", "--collected-utc", COLLECTED,
                 "--request", efx.request("beta")]) in (0, 1)
    assert main(["m365", "declare", str(root), "--incident-start", "2026-09-30T00:00:00Z"]) == 0
    capsys.readouterr()
    assert main(["m365", "timeline", str(root)]) == 1
    assert "device LAPTOP-QX-7731" in capsys.readouterr().out   # the terminal shows it in clear
    assert main(["m365", "timeline", str(root), "--format", "jsonl"]) == 1
    lines = _jsonl(root)
    key = pseudonyms.load(Case.open(root))
    a, b = lines
    assert a["device_id"] == pseudonyms.token(key, "device", efx.guid(3, 9))
    assert a["device_name"] == pseudonyms.token(key, "device", "LAPTOP-QX-7731")
    assert "device_id" not in b and "device_name" not in b
    text = _results(root, "timeline-*.jsonl")[0].read_text()
    assert "LAPTOP-QX" not in text and efx.guid(3, 9) not in text
    assert main(["m365", "pivot", str(root), "--device", efx.guid(3, 9)]) == 1
    out = capsys.readouterr().out
    assert "Pivot on --device: 1 record(s) in the span" in out
    assert "documented_field (signin.device_id, documented as signIn deviceDetail.deviceId)" in out
    assert main(["m365", "pivot", str(root), "--device", a["device_id"]]) == 1
    assert "Pivot on --device: 1 record(s) in the span" in capsys.readouterr().out


def test_the_export_and_pivot_over_the_invictus_capture_hold_no_address(tmp_path, capsys):
    root = _case(tmp_path)
    cap = ROOT / "tests" / "fixtures" / "m365" / "captures" / "invictus" / "auditrecords-excerpt.csv"
    p = _file(root, "invictus.csv", cap.read_bytes())
    assert main(["intake", str(root), str(p), "--source", "m365-ual"]) == 1
    capsys.readouterr()
    assert main(["m365", "timeline", str(root), "--format", "jsonl"]) == 1
    lines = _jsonl(root)
    # m365_ual_unique holds 25 records; the one whose AuditData is empty has no time: counted, not exported
    (m,) = [json.loads(p.read_text()) for p in _results(root, "timeline-*.json")]
    assert len(lines) == 24 and m["counts"]["without_time"] == {"ual": 1}
    con_ids = [i for x in lines for i in x["identities"] if i["key_type"] == "upn"]
    assert con_ids and all(pseudonyms.TOKEN.fullmatch(i["value"]) for i in con_ids)
    assert main(["m365", "pivot", str(root), "--ip", lines[0].get("client_ip") or "ip-000000000000", "--json"]) in (1, 3)
    for f in _results(root, "timeline-*") + _results(root, "pivot-*"):
        assert not identity_gate.ADDRESS.search(f.read_text()), f.name
