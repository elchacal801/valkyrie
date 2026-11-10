"""Regression tests for the second review of the valkyrie-ir core: 'verify' checks every column of a stored activity
record against what intake derives from the record's raw values (a changed ts_utc, api_key_id, subject or From was
passed), and the bookkeeping of a multi-file intake grows with the number of files, not with its square (the
manifest was rewritten, hashed and copied, and the whole audit log read, once per file).

Fixtures: schema-derived, not captures. The activity CSV rows use the Email Activity CSV column names (the names of
SendGrid's support article on the export and the other names schema.ALIASES recognizes), and the activity JSON
records the same names, as in tests/test_valkyrie_ir_activity_json.py. Every value is invented: RFC 5737 addresses,
.example domains, IDs in the documented formats.
"""

import csv
import json
import re
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir import audit, cli
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import ingest

OK = (0, 1)
T0 = 1791244800                 # 2026-10-06T00:00:00Z
WINDOW = ["--filter", "all", "--requested-start", "2026-10-05T00:00:00Z", "--requested-end", "2026-10-07T00:00:00Z"]
REPO = Path(__file__).resolve().parent.parent
CSV_HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "subject", "from", "email",
              "originating_ip", "outbound_ip", "outbound_ip_type"]


def _sg_message_id(i: int, n: int) -> str:
    return f"msg{i:019d}.recvd-1a2b3c4d5e-abcde-1-{i:08X}-{i:X}.{n}"


def _recv_msgid(i: int) -> str:
    return f"recv{i:018d}"


# ----- helpers -----------------------------------------------------------------------------------------------------

def _case(tmp_path: Path, name: str = "case") -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    (root / "evidence").mkdir(exist_ok=True)
    return root


def _db(root: Path) -> Path:
    return root / "analysis" / "valkyrie" / "evidence.duckdb"


def _sql(root: Path, sql: str, params=None):
    con = duckdb.connect(str(_db(root)))
    try:
        return con.execute(sql, params or []).fetchall()
    finally:
        con.close()


def _entries(root: Path) -> list[dict]:
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines() if x.strip()]


def _verify(root: Path, capsys) -> tuple[int, str]:
    capsys.readouterr()
    rc = main(["verify", str(root)])
    return rc, capsys.readouterr().out


def _failed_checks(out: str) -> dict[str, int]:
    """{column: records} of every 'fail the check of COLUMN' problem verify printed."""
    return {m.group(2): int(m.group(1).replace(",", ""))
            for m in re.finditer(r"store: evidence \d+: ([\d,]+) record\(s\) fail the check of (\w+)", out)}


def _write_csv(path: Path, header: list[str], rows: list[list]) -> Path:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    path.chmod(0o444)
    return path


# ----- verify: every stored column of an activity record ---------------------------------------------------------

def test_verify_reports_a_changed_ts_utc_api_key_subject_and_from(tmp_path, capsys):
    """The review's scenario: one record's ts_utc moved by three days, its subject, API key and From changed in the
    store. verify passed and the report showed the changed values."""
    root = _case(tmp_path)
    rows = [{"processed": T0 + 60 * i, "message_id": _sg_message_id(i, 0), "event": "processed",
             "api_key_id": "kA1b2C3d4", "recv_message_id": _recv_msgid(i), "subject": "Invoice overdue",
             "from": "billing@sender.example", "email": f"user{i}@harbor-victim.example",
             "originating_ip": "192.0.2.10", "outbound_ip": "", "outbound_ip_type": ""} for i in range(6)]
    a = _write_csv(root / "evidence" / "a.csv", CSV_HEADER, [[r[k] for k in CSV_HEADER] for r in rows])
    assert main(["intake", str(root), str(a), "--source", "sendgrid-activity-csv", *WINDOW]) in OK
    assert _verify(root, capsys)[0] == 0
    _sql(root, "UPDATE sg_event SET ts_utc = ts_utc + INTERVAL 3 DAY, subject = 'Tampered', api_key_id = 'EVILKEY', "
               "from_addr = 'x@evil.example' WHERE ordinal = 1")
    rc, out = _verify(root, capsys)
    assert rc == 1 and "Verification FAILED" in out
    assert _failed_checks(out) == {"ts_utc": 1, "api_key_id": 1, "from_addr": 1, "subject": 1}


FULL_HEADER = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
               "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type",
               "mx", "attempt", "url", "categories", "subuser", "useragent", "subject"]


def _full_rows() -> list[list]:
    """Rows that exercise each derivation: naive times read in --assume-tz, UNIX seconds and milliseconds, a 1970
    placeholder (implausible: ts_utc empty), an unparseable time, padded and capitalized events and recipients, a
    message ID without a '.', categories as a JSON array and as plain text, a percent-encoded URL host, empty
    cells, and a repeated 'subject' column (stored as subject_2, not read)."""
    times = ["2026-10-06 08:00:00", str(T0 + 60), str((T0 + 120) * 1000), "1970-01-01T00:00:00Z", "not a time",
             "2026-10-06T08:05:00.250Z"]
    out = []
    for i, ts in enumerate(times):
        out.append([ts, _sg_message_id(i, 0) if i != 3 else "plainid", " Delivered " if i % 2 else "click",
                    f" kA1b2C3d{i} ", _recv_msgid(i), f"cred{i}" if i % 2 else "", f"Invoice {i}",
                    f"Billing <billing{i}@sender.example>", f"  User{i}@Harbor.Example ", str(100 + i), f"tpl-{i}",
                    f" 192.0.2.{10 + i} ", "250 2.0.0 OK" if i % 2 else "", f"198.51.100.{i}", "dedicated",
                    f"mx{i}.harbor.example", str(i),
                    ["https://link.sender.example/a", "https://%6C%69%6E%6B.sender.example/b", "",
                     "mailto:x@harbor.example", "https://[2001:db8::1]/c", "//no-scheme.example/d"][i],
                    ['["promo","q4"]', "promo", "", '["a b"]', "x,y", "[]"][i], f" sub{i} ",
                    f"Mozilla/5.0 test {i}", f"second subject {i}"])
    return out


def test_verify_rederives_every_column_of_an_activity_csv(tmp_path, capsys):
    root = _case(tmp_path)
    p = _write_csv(root / "evidence" / "full.csv", FULL_HEADER, _full_rows())
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--assume-tz", "America/New_York",
                 *WINDOW]) in OK
    e = Case.open(root).evidence[0]
    assert e["ts_implausible"] == 1 and e["ts_unparsed"] == 1 and e["duplicate_header_names"]
    assert _verify(root, capsys)[0] == 0          # a store as intake wrote it passes
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", *WINDOW]) in OK   # skipped
    assert _verify(root, capsys)[0] == 0          # and still passes after the next intake's housekeeping

    # Every derived column of record 2 changed in the store: each is reported on its own.
    sets = []
    for c in ingest.DERIVED_EVENT_COLUMNS:
        if c == "ts_utc":
            sets.append("ts_utc = coalesce(ts_utc + INTERVAL 1 SECOND, TIMESTAMP '2026-10-06 00:00:00')")
        elif c == "ts_assumed_tz":
            sets.append("ts_assumed_tz = NOT coalesce(ts_assumed_tz, false)")
        elif c == "ts_precision":
            sets.append("ts_precision = CASE WHEN ts_precision = 'day' THEN 's' ELSE 'day' END")
        else:
            sets.append(f"{c} = coalesce({c}, '') || 'X'")
    _sql(root, f"UPDATE sg_event SET {', '.join(sets)} WHERE ordinal = 2")
    rc, out = _verify(root, capsys)
    assert rc == 1
    assert _failed_checks(out) == {c: 1 for c in ingest.DERIVED_EVENT_COLUMNS}


def test_verify_rederives_the_time_of_an_implausible_or_moved_record(tmp_path, capsys):
    """ts_utc is checked against the plausible-time range the manifest records: a time filled in for a 1970
    placeholder, or a usable time emptied, is reported."""
    root = _case(tmp_path)
    p = _write_csv(root / "evidence" / "full.csv", FULL_HEADER, _full_rows())
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", *WINDOW]) in OK
    _sql(root, "UPDATE sg_event SET ts_utc = TIMESTAMP '1970-01-01 00:00:00' WHERE ordinal = 4")
    _sql(root, "UPDATE sg_event SET ts_utc = NULL WHERE ordinal = 1")
    rc, out = _verify(root, capsys)
    assert rc == 1 and _failed_checks(out) == {"ts_utc": 2}


def test_verify_reports_record_numbers_that_are_not_one_to_n(tmp_path, capsys):
    root = _case(tmp_path)
    p = _write_csv(root / "evidence" / "full.csv", FULL_HEADER, _full_rows())
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", *WINDOW]) in OK
    sha = Case.open(root).evidence[0]["sha256"]
    # Record 4 renumbered 3, with a record_id to match: every per-record check passes, the numbering does not.
    _sql(root, "UPDATE sg_event SET ordinal = 3, record_id = sha256(? || ':3') WHERE ordinal = 4", [sha])
    rc, out = _verify(root, capsys)
    assert rc == 1 and _failed_checks(out) == {}
    assert "the record numbers are not 1 to 6, each once (found 5 distinct, from 1 to 6)" in out


def test_verify_reads_a_column_whose_name_starts_with_a_dollar_sign(tmp_path, capsys):
    """A column mapped with --map whose name DuckDB would take as a JSON path ('$subj') is read by name."""
    root = _case(tmp_path)
    p = _write_csv(root / "evidence" / "d.csv", ["processed", "event", "email", "$subj", "/from"],
                   [[str(T0 + i), "processed", f"user{i}@harbor.example", f"Subject {i}", f"s{i}@sender.example"]
                    for i in range(3)])
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--map", "$subj=subject",
                 "--map", "/from=from_addr", *WINDOW]) in OK
    assert _sql(root, "SELECT subject, from_addr FROM sg_event WHERE ordinal = 2") == [("Subject 1",
                                                                                       "s1@sender.example")]
    assert _verify(root, capsys)[0] == 0
    _sql(root, "UPDATE sg_event SET subject = 'Changed' WHERE ordinal = 2")
    rc, out = _verify(root, capsys)
    assert rc == 1 and _failed_checks(out) == {"subject": 1}


def test_verify_rederives_an_activity_json_export_with_alternate_keys(tmp_path, capsys):
    """An activity export in JSON: a field read from the first of several keys a record holds (email, then
    to_email), categories as arrays and strings, numbers as values."""
    root = _case(tmp_path)
    recs = []
    for i in range(6):
        r = {"processed": T0 + i, "message_id": f"m{i:05d}.filter0001.1.0", "event": "Processed",
             "api_key_id": " KeyAbc123 ", "originating_ip": "192.0.2.10", "subject": "Your order",
             "from": "shop@sender.example", "category": ["promo", "q4"] if i % 2 else "promo", "attempt": i,
             "url": "https://%6C%69%6E%6B.sender.example/x"}
        if i < 3:
            r["email"] = f" User{i}@Harbor.example"
        else:
            r["to_email"] = f"user{i}@harbor.example"
        recs.append(r)
    p = root / "evidence" / "activity.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-json", *WINDOW]) in OK
    assert Case.open(root).evidence[0]["column_alternates"] == {"email": ["to_email"]}
    assert _verify(root, capsys)[0] == 0
    _sql(root, "UPDATE sg_event SET email = 'other@harbor.example', email_domain = 'harbor.example' "
               "WHERE ordinal = 5")
    _sql(root, "UPDATE sg_event SET category = '[\"promo\"]', attempt = '9', url_domain = 'evil.example' "
               "WHERE ordinal = 2")
    rc, out = _verify(root, capsys)
    assert rc == 1
    assert _failed_checks(out) == {"email": 1, "category": 1, "attempt": 1, "url_domain": 1}


# ----- a multi-file intake: bookkeeping per file, not per file in the case -----------------------------------------

def _hooks(root: Path, n: int, start: int = 0) -> list[Path]:
    """Many small evidence files: one activity export in JSON per file, each with one record."""
    d = root / "evidence" / "hooks"
    d.mkdir(parents=True, exist_ok=True)
    out = []
    for i in range(start, start + n):
        p = d / f"batch-{i:05d}.json"
        p.write_text(json.dumps([{"processed": T0 + i, "event": "delivered", "email": f"user{i}@harbor.example",
                                  "message_id": _sg_message_id(i, 0)}]), encoding="utf-8")
        p.chmod(0o444)
        out.append(p)
    return out


def _intake_hooks(root: Path, files: list[Path]) -> int:
    return main(["intake", str(root), *map(str, files), "--source", "sendgrid-activity-json", *WINDOW])


def test_a_multi_file_intake_writes_and_copies_the_manifest_once(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "INTAKE_FLUSH_SECONDS", 3600.0, raising=False)
    root = _case(tmp_path)
    files = _hooks(root, 12)
    calls = {"save": 0, "snapshot": 0}
    real_save, real_snap = Case.save, Case.snapshot_manifest

    def save(self):
        calls["save"] += 1
        return real_save(self)

    def snap(self):
        calls["snapshot"] += 1
        return real_snap(self)

    monkeypatch.setattr(Case, "save", save)
    monkeypatch.setattr(Case, "snapshot_manifest", snap)
    before = len(_entries(root))
    assert _intake_hooks(root, files) in OK
    assert calls == {"save": 1, "snapshot": 1}
    new = _entries(root)[before:]
    assert [x["command"] for x in new] == ["intake"]
    assert sorted(i["path"] for i in new[0]["inputs"]) == sorted(f"evidence/hooks/{p.name}" for p in files)
    assert [s["evidence_id"] for s in new[0]["result"]["evidence"]] == list(range(1, 13))
    assert len(list((root / "logs" / "manifests").glob("*.json"))) == 1
    monkeypatch.undo()
    assert _verify(root, capsys)[0] == 0


def test_an_audit_append_reads_only_the_last_entry(tmp_path, monkeypatch):
    log = tmp_path / "logs" / "valkyrie-audit.jsonl"
    for i in range(300):
        audit.append(log, "show", ["show", str(i)])
    loads = {"n": 0}
    real = json.loads

    def counting(s, *a, **kw):
        loads["n"] += 1
        return real(s, *a, **kw)

    monkeypatch.setattr(audit.json, "loads", counting)
    e = audit.append(log, "show", ["show", "last"])
    monkeypatch.undo()
    assert loads["n"] <= 1
    assert e["seq"] == 301 and audit.verify(log) == (True, 301, [])


def test_an_audit_append_refuses_a_cut_or_invalid_last_line(tmp_path):
    log = tmp_path / "logs" / "valkyrie-audit.jsonl"
    audit.append(log, "show", ["show"])
    good = log.read_bytes()
    log.write_bytes(good + good[:40])                       # a write cut short
    with pytest.raises(audit.AuditError, match="does not end with a line break"):
        audit.append(log, "show", ["show"])
    log.write_bytes(good + b'{"seq": 2}\n')                  # a line that is not an entry
    with pytest.raises(audit.AuditError, match="not a valid entry"):
        audit.append(log, "show", ["show"])
    log.write_bytes(good + b"\n\n")                         # blank lines after the last entry are skipped
    assert audit.append(log, "show", ["show"])["seq"] == 2


def test_guarding_outputs_does_not_rescan_the_manifest_for_each_file(tmp_path, monkeypatch):
    """Every output path is guarded against the evidence files: the lookups grow with the files added, not with the
    files added times the files in the case."""
    monkeypatch.setattr(cli, "INTAKE_FLUSH_SECONDS", 3600.0, raising=False)
    counts = {}
    real = Case.resolve
    n = {"resolve": 0}

    def resolve(self, recorded):
        n["resolve"] += 1
        return real(self, recorded)

    monkeypatch.setattr(Case, "resolve", resolve)
    for files in (8, 32):
        root = _case(tmp_path, f"case{files}")
        hooks = _hooks(root, files)
        n["resolve"] = 0
        assert _intake_hooks(root, hooks) in OK
        counts[files] = n["resolve"]
    assert counts[32] <= 5 * counts[8], counts


def test_a_flush_per_file_and_a_kill_between_manifest_and_audit_are_repaired(tmp_path, monkeypatch, capsys):
    """With a flush after every file (as a slow file gets), a kill between writing case.json and recording it leaves
    the files recorded before it, and 'case repair' restores the last recorded case.json."""
    monkeypatch.setattr(cli, "INTAKE_FLUSH_SECONDS", 0.0, raising=False)
    monkeypatch.setattr(cli, "INTAKE_FLUSH_FACTOR", 0.0, raising=False)
    root = _case(tmp_path)
    files = _hooks(root, 3)
    real = cli._audit
    seen = {"n": 0}

    class Killed(BaseException):
        pass

    def killed(case, command, *rest, **kw):   # from the second intake entry on, nothing is recorded (kill -9)
        if command.startswith("intake"):
            seen["n"] += 1
            if seen["n"] >= 2:
                raise Killed()
        return real(case, command, *rest, **kw)

    monkeypatch.setattr(cli, "_audit", killed)
    with pytest.raises(Killed):
        _intake_hooks(root, files)
    monkeypatch.setattr(cli, "_audit", real)
    assert len(Case.open(root).evidence) == 2              # saved, but the second file was never recorded
    assert [x["command"] for x in _entries(root)] == ["case init", "intake"]
    assert main(["case", "repair", str(root)]) == 1
    assert [e["evidence_id"] for e in Case.open(root).evidence] == [1]
    assert _verify(root, capsys)[0] == 0
    assert _intake_hooks(root, files) in OK
    assert [e["evidence_id"] for e in Case.open(root).evidence] == [1, 2, 3]
    assert _verify(root, capsys)[0] == 0


KILL = """
import os, sys
sys.path.insert(0, {src!r})
from valkyrie_ir import cli
from valkyrie_ir.sendgrid import ingest
real = ingest._parse_one
def dies(con, path, *rest):
    if path.name == {name!r}:
        os._exit(137)          # kill -9: nothing after it runs
    return real(con, path, *rest)
ingest._parse_one = dies
cli.INTAKE_FLUSH_SECONDS = {flush}
cli.INTAKE_FLUSH_FACTOR = 0.0
cli.main(sys.argv[1:])
"""


@pytest.mark.parametrize("flush", [0.0, 3600.0])
def test_a_kill_in_the_middle_of_a_multi_file_intake_leaves_a_case_that_repairs(tmp_path, capsys, flush):
    """A real process exit while the third of four files is parsed, with a flush after every file and with none
    due: the case either opens as it is or 'case repair' brings it back, verify passes, and the same command
    intakes what is missing."""
    root = _case(tmp_path)
    files = _hooks(root, 4)
    script = KILL.format(src=str(REPO / "src"), name=files[2].name, flush=flush)
    r = subprocess.run([sys.executable, "-c", script, "intake", str(root), *map(str, files), "--source",
                        "sendgrid-activity-json", *WINDOW], capture_output=True, text=True)
    assert r.returncode == 137, r.stderr
    kept = [e["evidence_id"] for e in Case.open(root).evidence]
    assert kept == ([1, 2] if flush == 0.0 else [])
    assert main(["case", "repair", str(root)]) in OK     # removes the store rows of the files not recorded
    assert _verify(root, capsys)[0] == 0
    assert _intake_hooks(root, files) in OK
    assert [e["evidence_id"] for e in Case.open(root).evidence] == [1, 2, 3, 4]
    assert _verify(root, capsys)[0] == 0
