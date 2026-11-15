"""The source-type seam (valkyrie_ir.sendgrid.sources): the registry, the options each source type reads, files read
with an evidence file, and what a pack module gets from intake, 'show' and 'verify'.

Fixtures: synthetic, built in the tests. The pack here is a test double registered for the test (no SendGrid source
writes such files); the activity rows use the column names of SendGrid's support article on the Email Activity CSV
export, with invented values (.example domains, RFC 5737 addresses).
"""

import csv
import hashlib
import json
import os
import sys
import types
import zipfile
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir import store
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import ingest, sources

OK = (0, 1)
FAKE_TYPE = "sendgrid-fake-pack"
HEADER = ["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"]
WINDOW = ["--filter", "t", "--requested-start", "2026-10-11T00:00:00Z", "--requested-end", "2026-10-12T00:00:00Z"]


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _csv(path: Path, rows=None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        w.writerows(rows or [["1791700000", "m1.filter", "processed", "k1", "jo@harbor.example", "192.0.2.1", "Hi",
                              "a@x.example"]])
    path.chmod(0o444)
    return path


def _entries(root) -> list[dict]:
    return json.loads((root / "case.json").read_text())["evidence"]


def test_registry_lists_every_source_type_and_its_module():
    assert sources.names() == ("sendgrid-activity-csv", "sendgrid-activity-json", "sendgrid-stats-json",
                               "sendgrid-email-logs", "sendgrid-webhook", "sendgrid-config")
    assert ingest.SOURCES == sources.names()
    assert sources.module("sendgrid-activity-csv") is None and sources.module("sendgrid-stats-json") is None
    assert sources.module("sendgrid-activity-json").__name__ == "valkyrie_ir.sendgrid.activity_json"
    assert sources.module("sendgrid-email-logs").__name__ == "valkyrie_ir.sendgrid.emaillogs"
    assert sources.module("sendgrid-config").__name__ == "valkyrie_ir.sendgrid.config"
    assert sources.module("no-such-type") is None and sources.get("no-such-type") is None
    # the configuration pack is analyzed first, so that the packs after it can read its block
    assert [p.KEY for p in sources.packs()] == ["config", "email_logs", "webhook"]
    assert sources.pack_for("sendgrid-activity-json") is None
    assert sources.pack_for("sendgrid-email-logs") is sources.module("sendgrid-email-logs")
    assert sources.pack_for("sendgrid-config") is sources.module("sendgrid-config")
    assert sources.tables_written("sendgrid-config") == ("sg_cfg_response", "sg_cfg_object", "sg_cfg_reject")
    assert sources.reads_sidecars("sendgrid-config") and sources.get("sendgrid-config").repeat_ok
    assert not sources.get("sendgrid-config").events and not sources.get("sendgrid-config").zip_ok
    assert sources.PACK_OPTIONS == ("request", "request_body", "headers", "records_key", "snapshot", "on_behalf_of",
                                    "webhook_id", "public_key_file")
    assert sources.module("sendgrid-webhook").__name__ == "valkyrie_ir.sendgrid.webhook"
    assert sources.pack_for("sendgrid-webhook") is sources.module("sendgrid-webhook")
    assert sources.tables_written("sendgrid-webhook") == ("sg_webhook_batch", "sg_webhook_event", "sg_webhook_reject")
    wh = sources.get("sendgrid-webhook")
    assert wh.events and wh.repeat_ok and not wh.windowed and not wh.zip_ok and wh.uses == ("ts_format", "assume_tz")
    assert sources.reads_sidecars("sendgrid-webhook")
    assert sources.module("sendgrid-webhook").OPTIONS == ("headers", "webhook_id", "public_key_file")
    # a webhook entry joins the activity analysis once its intake recorded the column map of its projection
    assert sources.is_event_entry({"role": "parsed", "source_type": "sendgrid-webhook", "column_map": {}})
    assert not sources.is_event_entry({"role": "parsed", "source_type": "sendgrid-webhook"})
    assert not sources.is_activity_entry({"role": "parsed", "source_type": "sendgrid-webhook", "column_map": {}})
    assert sources.tables_written("sendgrid-email-logs") == ("sg_logs_response", "sg_logs_message", "sg_logs_event",
                                                             "sg_logs_reject")
    for s in sources.SOURCE_TYPES:
        assert set(s.uses) <= {k for k, _flag, _on in sources.GENERAL_OPTIONS}
        mod = sources.module(s.name)
        if mod is not None:
            assert set(mod.OPTIONS) <= set(sources.PACK_OPTIONS) and callable(mod.check_options)
    assert sources.tables_written("sendgrid-activity-csv") == ("sg_event", "sg_reject")
    assert sources.tables_written("sendgrid-activity-json") == ("sg_event", "sg_reject")
    assert sources.tables_written("sendgrid-stats-json") == ("sg_stats",)
    assert sources.tables_written("no-such-type") == ()
    # EVENT_COLUMNS is the layout of sg_event, in table order
    con = duckdb.connect()
    con.execute(store.SCHEMA)
    cols = con.execute("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'sg_event' "
                       "ORDER BY ordinal_position").fetchall()
    assert [(c, t) for c, t in cols] == list(sources.EVENT_COLUMNS)
    assert set(ingest.DERIVED_EVENT_COLUMNS) == \
        {c for c, _ in sources.EVENT_COLUMNS} - {"evidence_id", "ordinal", "record_id", "row_sha256", "raw"}
    assert sources.is_activity_entry({"role": "parsed", "source_type": "sendgrid-activity-json"})
    assert not sources.is_activity_entry({"role": "container", "source_type": "sendgrid-activity-csv"})
    assert not sources.is_event_entry({"role": "parsed", "source_type": "sendgrid-stats-json"})


@pytest.mark.parametrize("source,opts,named,takes", [
    ("sendgrid-stats-json", ["--map", "a=ts"], "--map", "of these options it takes only --aggregated-by"),
    ("sendgrid-stats-json", ["--encoding", "cp1252", "--delimiter", ";"], "--encoding, --delimiter do not apply", ""),
    ("sendgrid-stats-json", ["--ts-format", "%Y"], "--ts-format does not apply", ""),
    ("sendgrid-stats-json", ["--assume-tz", "Europe/Paris"], "--assume-tz does not apply", ""),
    ("sendgrid-stats-json", ["--accept-unaccounted-lines"], "--accept-unaccounted-lines does not apply", ""),
    ("sendgrid-stats-json", ["--requested-start", "2026-10-11T00:00:00Z"], "--requested-start does not apply",
     "the requested window is that of an activity export"),
    ("sendgrid-activity-csv", ["--aggregated-by", "day"], "--aggregated-by does not apply", ""),
    ("sendgrid-activity-json", ["--delimiter", ";"], "--delimiter does not apply",
     "it takes only --map, --encoding, --ts-format, --assume-tz, --requested-start, --requested-end"),
])
def test_a_general_option_is_refused_for_a_source_that_does_not_read_it(tmp_path, capsys, source, opts, named, takes):
    root = _case(tmp_path)
    before = (root / "case.json").read_bytes(), (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    f = _csv(root / "evidence" / "a.csv")
    assert main(["intake", str(root), str(f), "--source", source, *opts]) == 3
    err = capsys.readouterr().err
    assert named in err and f"--source {source}" in err and takes in err
    assert before == ((root / "case.json").read_bytes(), (root / "logs" / "valkyrie-audit.jsonl").read_bytes())
    assert not (root / "analysis" / "valkyrie" / "evidence.duckdb").exists()


def test_options_at_their_defaults_are_not_refused(tmp_path):
    """--encoding utf-8, --delimiter ',' and --assume-tz UTC say what every source type does anyway."""
    root = _case(tmp_path)
    s = root / "evidence" / "stats.json"
    s.write_text(json.dumps([{"date": "2026-10-11", "stats": [{"metrics": {"processed": 1}}]},
                             {"date": "2026-10-12", "stats": [{"metrics": {"processed": 2}}]}]))
    s.chmod(0o444)
    assert main(["intake", str(root), str(s), "--source", "sendgrid-stats-json", "--encoding", "utf-8",
                 "--delimiter", ",", "--assume-tz", "UTC"]) in OK
    assert _entries(root)[0]["stats_rows"] == 2


def test_pack_option_refused_for_a_source_that_does_not_take_it(tmp_path, capsys):
    root = _case(tmp_path)
    f = _csv(root / "evidence" / "a.csv")
    for source in ("sendgrid-activity-csv", "sendgrid-stats-json"):
        assert main(["intake", str(root), str(f), "--source", source, "--records-key", "data"]) == 3
        assert f"--records-key does not apply to --source {source}" in capsys.readouterr().err
    assert _entries(root) == []
    with pytest.raises(ingest.IntakeError, match="unknown --source"):
        ingest.check_options({"source": "sendgrid-nothing"})


def test_annotate_refuses_a_window_for_evidence_that_covers_no_time(tmp_path, capsys):
    root = _case(tmp_path)
    s = root / "evidence" / "stats.json"
    s.write_text(json.dumps([{"date": "2026-10-11", "stats": [{"metrics": {"processed": 1}}]},
                             {"date": "2026-10-12", "stats": [{"metrics": {"processed": 2}}]}]))
    s.chmod(0o444)
    assert main(["intake", str(root), str(s), "--source", "sendgrid-stats-json"]) in OK
    assert main(["evidence", "annotate", str(root), "1", "--requested-start", "2026-10-11T00:00:00Z"]) == 3
    assert "the requested window applies to activity exports" in capsys.readouterr().err
    assert main(["evidence", "annotate", str(root), "1", "--note", "pulled by the on-call"]) == 0
    assert "requested_start" not in (_entries(root)[0].get("annotations") or [{}])[0].get("changes", {})
    # a zip of activity exports and other members: the window goes to the members that cover time
    f = _csv(root / "evidence" / "a.csv")
    assert main(["intake", str(root), str(f), "--source", "sendgrid-activity-csv", "--filter", "t"]) in OK
    assert main(["evidence", "annotate", str(root), "2", "--requested-start", "2026-10-11T00:00:00Z",
                 "--requested-end", "2026-10-12T00:00:00Z"]) == 0
    assert _entries(root)[1]["requested_start"] == "2026-10-11T00:00:00Z"


# ----- a pack module, as a later source registers it ------------------------------------------------------------

def _fake_pack() -> types.ModuleType:
    m = types.ModuleType("valkyrie_ir_fake_pack")
    m.SOURCE_TYPES = (FAKE_TYPE,)
    m.OPTIONS = ("records_key",)
    m.READS_SIDECARS = True
    m.TABLES = ("sg_fake_event",)
    m.SCHEMA = """CREATE TABLE IF NOT EXISTS sg_fake_event (evidence_id INTEGER NOT NULL, ordinal BIGINT NOT NULL,
                  record_id VARCHAR NOT NULL, row_sha256 VARCHAR NOT NULL, ts_raw VARCHAR, ts_utc TIMESTAMP,
                  event VARCHAR, message_id VARCHAR, email VARCHAR, raw JSON);"""
    m.RECORD_TABLES = (("sg_fake_event", "raw"),)
    m.check_options = lambda opts: None

    def ingest_file(case, con, path, comp, stats, entry, opts, label):
        side = ingest.read_sidecar(case, path, "headers", None, (".headers.txt",))
        rows = json.loads(path.read_text(encoding="utf-8"))
        for i, r in enumerate(rows, 1):
            raw = json.dumps(r, sort_keys=True)
            con.execute("INSERT INTO sg_fake_event VALUES (?, ?, ?, ?, ?, to_timestamp(CAST(? AS BIGINT)), ?, ?, "
                        "?, ?)", [entry["evidence_id"], i, hashlib.sha256(f"{entry['sha256']}:{i}".encode())
                                  .hexdigest(), hashlib.sha256(raw.encode()).hexdigest(), str(r["ts"]), r["ts"],
                                  r["event"], r["message_id"], r["email"].lower(), raw])
        out = {"records_parsed": len(rows), "records_rejected": 0}
        if side:
            out["sidecars"] = [side[0]]
        return out
    m.ingest = ingest_file
    m.intake_lines = lambda e: [f"{e['records_parsed']} fake records"]
    m.intake_warnings = lambda e: ([], ["fake note"])

    def verify_store(con, case, e):
        n = con.execute("SELECT count(*) FROM sg_fake_event WHERE evidence_id = ?", [e["evidence_id"]]).fetchone()[0]
        return [] if n == e["records_parsed"] else [f"evidence {e['evidence_id']}: {n} fake records in the store"]
    m.verify_store = verify_store
    return m


@pytest.fixture
def fake_pack(monkeypatch):
    m = _fake_pack()
    monkeypatch.setitem(sys.modules, m.__name__, m)
    st = sources.SourceType(FAKE_TYPE, m.__name__, True, False, False, True, "synthetic test pack")
    monkeypatch.setattr(sources, "SOURCE_TYPES", sources.SOURCE_TYPES + (st,))
    monkeypatch.setattr(sources, "_BY_NAME", {**sources._BY_NAME, FAKE_TYPE: st})
    monkeypatch.setattr(sources, "PACKS", sources.PACKS + (m.__name__,))
    monkeypatch.setattr(ingest, "SOURCES", sources.names())
    return m


def _batch(path: Path, rows=None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rows or [
        {"ts": 1791700000, "event": "processed", "message_id": "m1.filter", "email": "jo@harbor.example"},
        {"ts": 1791700100, "event": "delivered", "message_id": "m2.filter", "email": "kim@harbor.example"}]))
    path.chmod(0o444)
    return path


def test_a_pack_is_taken_in_shown_and_verified_through_the_seam(tmp_path, fake_pack, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    batch = _batch(ev / "batch.json")
    (ev / "batch.headers.txt").write_text("X-Test: 1\r\n")
    (ev / "batch.headers.txt").chmod(0o444)
    assert main(["intake", str(root), str(batch), "--source", FAKE_TYPE]) == 0
    io = capsys.readouterr()
    assert "2 fake records" in io.out and "fake note" in io.err and "batch.headers.txt (headers)" in io.out
    entry = _entries(root)[0]
    assert entry["source_type"] == FAKE_TYPE and entry["sidecars"][0]["role"] == "headers"
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    assert sorted(i["path"] for i in log[-1]["inputs"]) == ["evidence/batch.headers.txt", "evidence/batch.json"]
    assert store.all_tables() == ("sg_event", "sg_reject", "sg_stats", "sg_logs_response", "sg_logs_message",
                                  "sg_logs_event", "sg_logs_reject", "sg_webhook_batch", "sg_webhook_event",
                                  "sg_webhook_reject", "sg_cfg_response", "sg_cfg_object", "sg_cfg_reject",
                                  "sg_fake_event", "ipintel_net", "m365_ual", "m365_reject", "m365_field_stats",
                                  "m365_identity_obs", "m365_signin", "m365_dir_audit", "m365_trace",
                                  "m365_snap_response", "m365_snap_object", "m365_snap_reject")
    assert sources.tables_written(FAKE_TYPE) == ("sg_fake_event",)
    # the file read with it is evidence: no output may be written onto it
    os.link(ev / "batch.headers.txt", root / "reports" / "link")
    with pytest.raises(CaseError, match="it is a link to an evidence file"):
        Case.open(root).guard_output(root / "reports" / "link")
    (root / "reports" / "link").unlink()
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        rid = con.execute("SELECT record_id FROM sg_fake_event WHERE ordinal = 2").fetchone()[0]
    finally:
        con.close()
    assert main(["show", str(root), rid[:16]]) == 0
    io = capsys.readouterr()
    assert '"kim@harbor.example"' in io.out and "canonical JSON" in io.err
    assert main(["verify", str(root)]) == 0
    assert "Evidence 1 headers: ok" in capsys.readouterr().out
    # a general option the pack does not read, and a pack option it does not take
    more = _batch(ev / "more.json", [{"ts": 1791700200, "event": "open", "message_id": "m3.f", "email": "a@b.example"}])
    assert main(["intake", str(root), str(more), "--source", FAKE_TYPE, "--map", "a=ts"]) == 3
    assert "it takes none of these options" in capsys.readouterr().err
    # a changed file read with the evidence, and a changed store, are verify problems
    (ev / "batch.headers.txt").chmod(0o644)
    (ev / "batch.headers.txt").write_text("X-Test: 2\r\n")
    assert main(["verify", str(root)]) == 1
    assert "headers file evidence/batch.headers.txt SHA-256 is now" in capsys.readouterr().out
    (ev / "batch.headers.txt").write_text("X-Test: 1\r\n")
    assert main(["verify", str(root)]) == 0
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))
    con.execute("DELETE FROM sg_fake_event WHERE ordinal = 2")
    con.execute("INSERT INTO sg_stats VALUES (1, DATE '2026-10-11', 'global', '', 'processed', 5)")
    con.close()
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "store: evidence 1: 1 fake records in the store" in out
    assert f"1 sg_stats row(s) for evidence 1 ({FAKE_TYPE}), whose intake never writes that table" in out


def test_sidecar_files_are_skipped_and_zips_refused_for_pack_sources(tmp_path, fake_pack, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    batch = _batch(ev / "batch.json")
    side = ev / "batch.headers.txt"
    side.write_text("X-Test: 1\r\n")
    assert main(["intake", str(root), str(batch), str(side), "--source", FAKE_TYPE]) in OK
    err = capsys.readouterr().err
    assert "batch.headers.txt skipped: named like a file that is read with the file it belongs to" in err
    assert [e["path"] for e in _entries(root)] == ["evidence/batch.json"]
    z = ev / "batches.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("b.json", "[]")
    assert main(["intake", str(root), str(z), "--source", FAKE_TYPE]) == 3
    assert "a zip cannot be intaken as --source sendgrid-fake-pack" in capsys.readouterr().err
    # an activity export named like such a file is read: only a source that reads sidecars skips them
    odd = ev / "export.request.json"
    odd.write_text(json.dumps([{"processed": 1791700000, "event": "processed", "email": "jo@harbor.example"}]))
    odd.chmod(0o444)
    assert main(["intake", str(root), str(odd), "--source", "sendgrid-activity-json", *WINDOW]) in OK
    assert _entries(root)[-1]["records_parsed"] == 1


def test_a_repeated_observation_is_read_again_and_a_rerun_skips_it(tmp_path, fake_pack, capsys):
    """A source type whose files are observations (repeat_ok) reads a file with the bytes of an earlier one again,
    under its own evidence number; the same command run again skips each file at its own path."""
    root = _case(tmp_path)
    ev = root / "evidence"
    a, b = _batch(ev / "pull1" / "list.json"), _batch(ev / "pull2" / "list.json")
    assert main(["intake", str(root), str(a), str(b), "--source", FAKE_TYPE]) == 0
    es = _entries(root)
    assert [e["path"] for e in es] == ["evidence/pull1/list.json", "evidence/pull2/list.json"]
    assert es[0]["sha256"] == es[1]["sha256"] and es[1]["same_content_as"] == 1 and "same_content_as" not in es[0]
    capsys.readouterr()
    assert main(["intake", str(root), str(a), str(b), "--source", FAKE_TYPE]) == 0
    assert capsys.readouterr().err.count("already in the case with the same SHA-256") == 2
    assert len(_entries(root)) == 2
    # an activity export is not an observation: the same content under another path is refused
    f = _csv(ev / "a.csv")
    g = ev / "copy.csv"
    g.write_bytes(f.read_bytes())
    assert main(["intake", str(root), str(f), "--source", "sendgrid-activity-csv", *WINDOW]) in OK
    assert main(["intake", str(root), str(g), "--source", "sendgrid-activity-csv", *WINDOW]) == 3
    assert "is already in the case as evidence 3" in capsys.readouterr().err


def test_read_sidecar_names_places_and_limits(tmp_path, monkeypatch):
    root = _case(tmp_path)
    case = Case.open(root)
    ev = root / "evidence"
    main_file = ev / "pull" / "logs.json.gz"
    main_file.parent.mkdir(parents=True)
    main_file.write_bytes(b"x")
    assert ingest.read_sidecar(case, main_file, "headers", None, (".headers.txt",)) is None
    (ev / "pull" / "logs.json.gz.headers.txt").write_text("B: 2\n")
    rec, data = ingest.read_sidecar(case, main_file, "headers", None, (".headers.txt",))
    assert rec["path"] == "evidence/pull/logs.json.gz.headers.txt" and data == b"B: 2\n"
    (ev / "pull" / "logs.headers.txt").write_text("A: 1\n")       # <base><suffix> comes before <name><suffix>
    rec, data = ingest.read_sidecar(case, main_file, "headers", None, (".headers.txt",))
    assert rec == {"role": "headers", "path": "evidence/pull/logs.headers.txt",
                   "realpath": "evidence/pull/logs.headers.txt", "sha256": hashlib.sha256(b"A: 1\n").hexdigest(),
                   "size_bytes": 5, "writable_at_intake": True}
    other = ev / "elsewhere" / "h.txt"
    other.parent.mkdir()
    other.write_text("C: 3\n")
    assert ingest.read_sidecar(case, main_file, "headers", str(other))[1] == b"C: 3\n"     # an evidence folder
    with pytest.raises(ingest.IntakeError, match="does not exist"):
        ingest.read_sidecar(case, main_file, "headers", str(ev / "missing.txt"))
    outside = tmp_path / "outside.txt"
    outside.write_text("D: 4\n")
    with pytest.raises(ingest.IntakeError, match="neither in the folder of logs.json.gz nor in an evidence folder"):
        ingest.read_sidecar(case, main_file, "headers", str(outside))
    written = root / "reports" / "h.txt"
    written.write_text("E: 5\n")
    with pytest.raises(ingest.IntakeError, match="neither in the folder"):     # nor a file valkyrie-ir wrote
        ingest.read_sidecar(case, main_file, "headers", str(written))
    monkeypatch.setattr(ingest, "MAX_SIDECAR_BYTES", 3)
    with pytest.raises(ingest.IntakeError, match="larger than 3 bytes"):
        ingest.read_sidecar(case, main_file, "headers", str(other))
