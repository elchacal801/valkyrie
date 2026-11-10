"""The analysis and report hooks of the pack seam (valkyrie_ir.sendgrid.sources), exercised with a synthetic pack:
check_store, projection_sql, recipient_sql, analyze, render at every place of the full report, write_tables,
strip_for_json, shareable, render_shareable at every place of the shareable report, write_shareable_tables,
restricted_files, and analyze.sending_window. A pack without these hooks adds nothing and breaks nothing.

The synthetic pack's records are invented and follow no vendor schema: its table holds the sg_event fields the
projection needs, so that the test shows what the seam does with a pack, not what a real source looks like.
"""

import hashlib
import json
import sys
import types
from pathlib import Path

import pytest

from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import analyze, ingest, sources

FAKE_TYPE = "sendgrid-fake-hooks"
OK = (0, 1)
T0 = 1791700000   # 2026-10-11T06:26:40Z


def _pack(hooks: bool) -> types.ModuleType:
    m = types.ModuleType("valkyrie_ir_fake_hooks" + ("" if hooks else "_bare"))
    m.SOURCE_TYPES = (FAKE_TYPE,)
    m.OPTIONS = ()
    m.TABLES = ("sg_fakeh_event",)
    m.SCHEMA = """CREATE TABLE IF NOT EXISTS sg_fakeh_event (evidence_id INTEGER NOT NULL, ordinal BIGINT NOT NULL,
                  record_id VARCHAR NOT NULL, row_sha256 VARCHAR NOT NULL, ts_raw VARCHAR, ts_utc TIMESTAMP,
                  event VARCHAR, message_id VARCHAR, email VARCHAR, bcc VARCHAR, raw JSON);"""
    m.RECORD_TABLES = (("sg_fakeh_event", "raw"),)
    m.check_options = lambda opts: None

    def ingest_file(case, con, path, comp, stats, entry, opts, label):
        rows = json.loads(path.read_text(encoding="utf-8"))
        for i, r in enumerate(rows, 1):
            raw = json.dumps(r, sort_keys=True)
            con.execute("INSERT INTO sg_fakeh_event VALUES (?, ?, ?, ?, ?, to_timestamp(CAST(? AS BIGINT)), ?, ?, ?, "
                        "?, ?)", [entry["evidence_id"], i,
                                  hashlib.sha256(f"{entry['sha256']}:{i}".encode()).hexdigest(),
                                  hashlib.sha256(raw.encode()).hexdigest(), str(r["ts"]), r["ts"], r["event"],
                                  r["message_id"], r["email"].lower(), r.get("bcc", "").lower(), raw])
        out = {"records_parsed": len(rows), "records_rejected": 0}
        if hooks:   # an entry whose records are projected into the activity analysis records what they are read from
            out["column_map"] = {"ts": "ts", "event": "event", "message_id": "message_id", "email": "email"}
        return out
    m.ingest = ingest_file
    m.intake_lines = lambda e: [f"{e['records_parsed']} fake records"]
    m.intake_warnings = lambda e: ([], [])
    m.verify_store = lambda con, case, e: []
    if not hooks:
        return m
    m.KEY = "fake_hooks"
    m.SHAREABLE_HOLDS = ["fake pack: the number of its records"]
    m.SHAREABLE_LEAVES_OUT = ["fake pack: everything else"]
    m.calls = []

    def check_store(con, entries):
        m.calls.append("check_store")
        have = dict(con.execute("SELECT evidence_id, count(*) FROM sg_fakeh_event GROUP BY 1").fetchall())
        return [f"evidence {e['evidence_id']}: store has {have.get(e['evidence_id'], 0)} fake row(s), manifest says "
                f"{e['records_parsed']}" for e in entries if have.get(e["evidence_id"], 0) != e["records_parsed"]]
    m.check_store = check_store

    def projection_sql(case):
        cols = {c: "NULL" for c, _t in sources.EVENT_COLUMNS}
        cols.update({c: c for c in ("evidence_id", "ordinal", "record_id", "row_sha256", "ts_raw", "ts_utc", "event",
                                    "message_id", "email", "raw")})
        cols.update(ts_precision="'s'", ts_assumed_tz="false",
                    msg_root="split_part(message_id, '.', 1)",
                    email_domain="nullif(regexp_extract(email, '@(.+)$', 1), '')")
        return "SELECT " + ", ".join(f"{e} AS {c}" for c, e in cols.items()) + " FROM sg_fakeh_event"
    m.projection_sql = projection_sql
    m.recipient_sql = lambda: "SELECT bcc AS email FROM sg_fakeh_event WHERE bcc <> ''"

    def analyze_block(case, con, a, top):
        assert {"summary", "coverage", "cross_file", "reconciliation", "targeting", "field_availability",
                "dedup"} <= set(a)
        n = con.execute("SELECT count(*) FROM sg_fakeh_event").fetchone()[0]
        w = analyze.sending_window(case, con, a)
        return {"records": n, "window": None if w is None else [str(w[0]), str(w[1]), w[2]],
                "rows": [{"n": i} for i in range(5)],
                "headline_items": [{"text": f"Fake pack: {n} record(s).", "attention": False}],
                "cannot_see": ["Fake pack: what it does not hold."], "has_content": True}
    m.analyze = analyze_block
    m.render = lambda block, top, where: [f"FAKE-FULL-{where}: {block['records']} record(s)", ""]
    m.strip_for_json = lambda block: dict(block, rows=block["rows"][:2], rows_total=len(block["rows"]))

    def write_tables(case, con, block, res):
        p = case.guard_output(res / "fake_hooks.csv")
        p.write_text("n\n" + "".join(f"{r['n']}\n" for r in block["rows"]))
        return [p]
    m.write_tables = write_tables
    m.shareable = lambda con, a, block, top: {"records": block["records"],
                                              "read_first": [f"Fake pack: {block['records']} record(s)."]}
    m.render_shareable = lambda sb, top, where: [f"FAKE-SHARE-{where}: {sb['records']} record(s)", ""]

    def write_shareable_tables(case, con, sb, res):
        p = case.guard_output(res / "fake_hooks_shareable.csv")
        p.write_text(f"records\n{sb['records']}\n")
        return [p]
    m.write_shareable_tables = write_shareable_tables

    def restricted_files(case, con, folder):
        p = case.guard_output(folder / "fake_hooks_bcc.csv")
        rows = con.execute("SELECT DISTINCT bcc FROM sg_fakeh_event WHERE bcc <> '' ORDER BY 1").fetchall()
        p.write_text("email\n" + "".join(f"{r[0]}\n" for r in rows))
        return [(p, "blind-copy addresses of the fake pack")]
    m.restricted_files = restricted_files
    return m


def _register(monkeypatch, m):
    monkeypatch.setitem(sys.modules, m.__name__, m)
    st = sources.SourceType(FAKE_TYPE, m.__name__, True, False, False, True, "synthetic test pack")
    monkeypatch.setattr(sources, "SOURCE_TYPES", sources.SOURCE_TYPES + (st,))
    monkeypatch.setattr(sources, "_BY_NAME", {**sources._BY_NAME, FAKE_TYPE: st})
    monkeypatch.setattr(sources, "PACKS", sources.PACKS + (m.__name__,))
    monkeypatch.setattr(ingest, "SOURCES", sources.names())
    return m


@pytest.fixture
def hook_pack(monkeypatch):
    return _register(monkeypatch, _pack(True))


@pytest.fixture
def bare_pack(monkeypatch):
    return _register(monkeypatch, _pack(False))


def _case_with_batch(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    batch = root / "evidence" / "batch.json"
    batch.write_text(json.dumps([
        {"ts": T0, "event": "processed", "message_id": "m1.filter", "email": "jo.harbormaster@harbor.example",
         "bcc": "quentin.archivist@vault.example"},
        {"ts": T0 + 60, "event": "delivered", "message_id": "m1.filter", "email": "jo.harbormaster@harbor.example"}]))
    batch.chmod(0o444)
    assert main(["intake", str(root), str(batch), "--source", FAKE_TYPE]) == 0
    return root


def _latest(root: Path, pattern: str) -> Path:
    return sorted((root / "reports").glob(pattern))[-1]


def test_every_hook_of_a_pack_is_used(tmp_path, hook_pack, capsys):
    root = _case_with_batch(tmp_path)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    js = json.loads(_latest(root, "sendgrid-triage-*.json").read_text())
    md = _latest(root, "sendgrid-triage-*.md").read_text()
    # the projected records are analyzed as activity
    assert js["summary"]["totals"]["records"] == 2 and js["has_activity"] and js["packs"] == ["fake_hooks"]
    assert {e["event"] for e in js["summary"]["events"]} == {"processed", "delivered"}
    b = js["fake_hooks"]
    assert b["records"] == 2 and b["rows_total"] == 5 and len(b["rows"]) == 2            # strip_for_json
    assert b["window"][2] == "every analyzed record (the case holds no activity export)"   # sending_window
    assert "Fake pack: 2 record(s)." in js["headline"] and "Fake pack: what it does not hold." in js["cannot_see"]
    places = [x.split(":")[0] for x in md.splitlines() if x.startswith("FAKE-FULL-")]
    assert places == ["FAKE-FULL-" + w for w in sources.REPORT_PLACES]
    assert md.index("FAKE-FULL-coverage") < md.index("## 4. Timeline") < md.index("FAKE-FULL-timeline") \
        < md.index("## 5. Sending sources") < md.index("FAKE-FULL-sources") < md.index("## 6.")
    assert md.index("## 10.") < md.index("FAKE-FULL-reconciliation") < md.index("## 11.") < md.index("FAKE-FULL-method")
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
    assert (res / "fake_hooks.csv").read_text().count("\n") == 6
    sj = json.loads(_latest(root, "sendgrid-shareable-*.json").read_text())
    smd = _latest(root, "sendgrid-shareable-*.md").read_text()
    assert sj["packs"] == ["fake_hooks"] and sj["fake_hooks"]["records"] == 2
    assert "Fake pack: 2 record(s)." in sj["read_first"]
    assert [x.split(":")[0] for x in smd.splitlines() if x.startswith("FAKE-SHARE-")] == [
        "FAKE-SHARE-" + w for w in sources.SHAREABLE_PLACES]
    assert "fake pack: the number of its records" in smd and "fake pack: everything else" in smd
    sres = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-shareable-*"))[-1]
    assert (sres / "fake_hooks_shareable.csv").exists()
    # every output a hook wrote is recorded in the audit log, so verify re-hashes it
    log = [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]
    recorded = {Path(o["path"]).name for o in log[-1]["outputs"]}
    assert {"fake_hooks.csv", "fake_hooks_shareable.csv"} <= recorded
    assert "check_store" in hook_pack.calls
    # the pack's recipient addresses join the recipient name set: one outside the analyzed records is counted
    assert js["privacy"]["recipient_addresses_checked"] == 2
    # restricted files
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    assert (rdir / "fake_hooks_bcc.csv").read_text() == "email\nquentin.archivist@vault.example\n"
    assert "fake_hooks_bcc.csv: blind-copy addresses of the fake pack." in (rdir / "README.txt").read_text()
    assert main(["verify", str(root)]) == 0


def test_a_pack_recipient_address_in_an_output_refuses_the_report(tmp_path, hook_pack, capsys):
    root = _case_with_batch(tmp_path)
    hook_pack.render = lambda block, top, where: (["leak: quentin.archivist@vault.example", ""]
                                                  if where == "coverage" else [])
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root)]) == 3
    assert "recipient address" in capsys.readouterr().err
    assert not list((root / "reports").glob("sendgrid-triage-*"))


def test_the_report_refuses_a_store_that_a_pack_check_finds_different(tmp_path, hook_pack, capsys):
    root = _case_with_batch(tmp_path)
    import duckdb
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"))
    con.execute("DELETE FROM sg_fakeh_event WHERE ordinal = 2")
    con.close()
    capsys.readouterr()
    assert main(["sendgrid", "report", str(root)]) == 3
    err = capsys.readouterr().err
    assert "the evidence store does not match the manifest" in err and "store has 1 fake row(s), manifest says 2" in err


def test_a_pack_without_analysis_hooks_adds_nothing_and_breaks_nothing(tmp_path, bare_pack, capsys):
    root = _case_with_batch(tmp_path)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    js = json.loads(_latest(root, "sendgrid-triage-*.json").read_text())
    assert js["packs"] == [] and js["summary"]["totals"]["records"] == 0
    assert json.loads(_latest(root, "sendgrid-shareable-*.json").read_text())["packs"] == []
    capsys.readouterr()
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 3
    assert "no addresses to export" in capsys.readouterr().err


def test_sending_window_prefers_the_activity_exports(tmp_path, hook_pack):
    root = _case_with_batch(tmp_path)
    csv = root / "evidence" / "act.csv"
    csv.write_text("processed,message_id,event,email\n"
                   f"{T0 + 3600},m9.filter,processed,kim@harbor.example\n"
                   f"{T0 + 3700},m9.filter,delivered,kim@harbor.example\n")
    csv.chmod(0o444)
    assert main(["intake", str(root), str(csv), "--source", "sendgrid-activity-csv", "--filter", "all"]) in OK
    assert main(["sendgrid", "report", str(root)]) in OK
    js = json.loads(_latest(root, "sendgrid-triage-*.json").read_text())
    # the pack's earlier 'processed' record does not widen the window
    assert js["fake_hooks"]["window"] == ["2026-10-11 07:26:40", "2026-10-11 07:26:40", "the activity exports"]
    assert js["summary"]["totals"]["records"] == 4
