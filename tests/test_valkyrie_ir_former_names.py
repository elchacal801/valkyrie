"""Files and case stores that valkyrie-ir wrote with British spellings, before the change to American spelling, still
work.

Those builds (up to commit 028703f, which report version 0.2.0.dev1 as the later builds do) named the enrichment
answer column 'organisation' (domains.csv, the answer files, the import's CSV copy and the en_domain table of the case
store) and the sector 'religious organisation'. enrich-import and enrich-run read them as 'organization' and
'religious organization'; report and verify read a store and import copies that hold the former names.

All inputs are SYNTHETIC (see tests/test_valkyrie_ir_enrichment.py), and model answers come from a fake HTTP server
on 127.0.0.1 in this file. The files of an earlier build are written by the current code with the former names
patched in (enrich.DOMAIN_FILL, LIMITS, KINDS and SCHEMA, and the sector list), which writes what that build wrote
for these steps: the export's domains.csv with an empty 'organisation' column, an import's domains.csv copy
with that column, and an en_domain table whose column is 'organisation'.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

duckdb = pytest.importorskip("duckdb")

from valkyrie_ir import knowledge  # noqa: E402
from valkyrie_ir.cli import main  # noqa: E402
from valkyrie_ir.sendgrid import enrich, legacy_names, llm  # noqa: E402
from tests.test_valkyrie_ir_enrichment import (  # noqa: E402
    D_HEAD, OK, S_HEAD, export, fill, new_case, read, report, store_rows, write)

FORMER_D_HEAD = ["key", "organisation", "description", "sector", "hq_country", "confidence", "notes"]
FORMER_FILL = tuple(FORMER_D_HEAD[1:])


def store_columns(root, table="en_domain"):
    return [c for (c,) in store_rows(root, "SELECT column_name FROM information_schema.columns WHERE table_name = "
                                           f"'{table}' ORDER BY ordinal_position")]


def former_names(m):
    """Patch ``m`` (a monkeypatch context) so that enrich-export and enrich-import write what the builds before the
    spelling change wrote."""
    m.setattr(enrich, "DOMAIN_FILL", FORMER_FILL)
    m.setattr(enrich, "LIMITS", {("organisation" if k == "organization" else k): v for k, v in enrich.LIMITS.items()})
    m.setitem(enrich.KINDS, "domains", FORMER_FILL)
    m.setattr(enrich, "SCHEMA", enrich.SCHEMA.replace("organization VARCHAR", "organisation VARCHAR"))
    m.setattr(knowledge, "SECTORS", [{"religious organization": "religious organisation"}.get(s, s)
                                     for s in knowledge.SECTORS])
    m.setattr(legacy_names, "COLUMNS", {})
    m.setattr(legacy_names, "SECTORS", {})


def former_fill(exp, name="01", org="Former Org"):
    """Answer files as filled for an earlier build's export: the column 'organisation', the former sector."""
    write(exp / "filled" / f"domains-{name}.csv", FORMER_D_HEAD,
          [[r["key"], f"{org} {i}", "d", "religious organisation" if i == 0 else "Religious Organisation" if i == 1
            else "government", "", "low", ""] for i, r in enumerate(read(exp / "domains.csv"))])
    write(exp / "filled" / f"subjects-{name}.csv", S_HEAD,
          [[r["key"], "German", "t", "unknown", "", "x", "low", ""] for r in read(exp / "subjects.csv")])


def test_answer_files_with_the_former_column_and_sector_names_import_under_the_current_names(tmp_path):
    root = new_case(tmp_path)
    exp = export(root)
    former_fill(exp)
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "analyst (former names)"]) == 0
    rows = sorted(store_rows(root, "SELECT key, organization, sector FROM en_domain"))
    keys = [r["key"] for r in read(exp / "domains.csv")]
    assert len(rows) == len(keys) >= 3
    assert {r[1] for r in rows} == {f"Former Org {i}" for i in range(len(keys))}
    assert {r[0]: r[2] for r in rows}[keys[0]] == {r[0]: r[2] for r in rows}[keys[1]] == "religious organization"
    imp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("import-*"))[-1]
    assert list(read(imp / "domains.csv")[0]) == D_HEAD      # the import's copy uses the current names
    js, md = report(root)
    en = js["targeting"]["enrichment"]
    assert {r["organization"] for r in en["domains"]["top"]} == {f"Former Org {i}" for i in range(len(keys))}
    assert "religious organization" in {r["sector"] for r in en["sectors"]}
    assert main(["verify", str(root)]) == 0


def test_an_answer_file_with_a_column_under_both_names_is_refused(tmp_path, capsys):
    root = new_case(tmp_path)
    exp = export(root)
    write(exp / "filled" / "domains-01.csv", D_HEAD + ["organisation"],
          [[r["key"], "New", "d", "government", "", "low", "", "Old"] for r in read(exp / "domains.csv")])
    capsys.readouterr()
    assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "x"]) == 3
    err = capsys.readouterr().err
    assert "domains-01.csv: has both column(s) organization and organisation" in err
    assert store_rows(root, "SELECT count(*) FROM en_domain") is None


def test_verify_report_and_a_new_import_read_a_case_made_with_the_former_names(tmp_path, monkeypatch):
    root = new_case(tmp_path)
    with monkeypatch.context() as m:
        former_names(m)
        exp = export(root)
        assert "organisation" in read(exp / "domains.csv")[0]
        former_fill(exp)
        assert main(["sendgrid", "enrich-import", str(root), str(exp), "--enriched-by", "earlier build"]) == 0
    assert "organisation" in store_columns(root) and "organization" not in store_columns(root)
    imp = sorted((root / "analysis" / "valkyrie" / "enrichment").glob("import-*"))[-1]
    assert list(read(imp / "domains.csv")[0]) == FORMER_D_HEAD
    assert {s for (s,) in store_rows(root, "SELECT sector FROM en_domain")} >= {"religious organisation"}
    # verify compares the store with the import's copy and SHA-256 under either name
    assert main(["verify", str(root)]) == 0
    js, _ = report(root)
    en = js["targeting"]["enrichment"]
    assert {r["organization"] for r in en["domains"]["top"]} >= {"Former Org 0", "Former Org 1"}
    assert "religious organization" in {r["sector"] for r in en["sectors"]}
    assert "religious organisation" not in {r["sector"] for r in en["sectors"]}
    # A later import into that store, with the current names, is stored and read with it.
    exp2 = export(root)
    fill(exp2, org="Current Org")
    assert main(["sendgrid", "enrich-import", str(root), str(exp2), "--enriched-by", "current"]) == 0
    assert "organisation" in store_columns(root)
    js, _ = report(root)
    assert {r["organization"] for r in js["targeting"]["enrichment"]["domains"]["top"]} == {
        f"Current Org {i}" for i in range(len(read(exp2 / "domains.csv")))}
    assert main(["verify", str(root)]) == 0


class FormerNamesModel(BaseHTTPRequestHandler):
    """An OpenAI-compatible chat API that answers with the former column name 'organisation' and sector."""
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))).decode())
        FormerNamesModel.seen.append(body)
        user = body["messages"][-1]["content"]
        rows = json.loads(user.split("<<<ROWS", 1)[1].split("ROWS>>>", 1)[0])
        ans = [{"key": r["key"], "language": "German", "translation_en": "t", "intent": "unknown", "theme": "x",
                "confidence": "low"} if "template" in r else
               {"key": r["key"], "organisation": "Model Org", "description": "d", "sector": "religious organisation",
                "confidence": "low"} for r in rows]
        data = json.dumps({"choices": [{"message": {"content": json.dumps({"answers": ans})}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def former_model(monkeypatch):
    FormerNamesModel.seen = []
    monkeypatch.setattr(llm, "_sleep", lambda s: None)
    for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "VALKYRIE_LLM_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FormerNamesModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_enrich_run_fills_an_export_of_the_former_version_and_reads_answers_under_the_former_names(
        tmp_path, monkeypatch, former_model):
    root = new_case(tmp_path)
    with monkeypatch.context() as m:
        former_names(m)
        exp = export(root)      # domains.csv with the empty answer column 'organisation'
    assert "organisation" in read(exp / "domains.csv")[0]
    assert main(["sendgrid", "enrich-run", str(root), str(exp), "--provider", "openai-compatible", "--base-url",
                 former_model + "/v1", "--model", "fake"]) in OK
    assert FormerNamesModel.seen
    filled = sorted((exp / "filled").glob("domains-*.csv"))
    assert len(filled) == 1 and list(read(filled[0])[0]) == D_HEAD
    assert {(r["organization"], r["sector"]) for r in read(filled[0])} == {("Model Org", "religious organization")}
    assert {r for (r,) in store_rows(root, "SELECT DISTINCT organization FROM en_domain")} == {"Model Org"}
    assert main(["verify", str(root)]) == 0
