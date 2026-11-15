"""The documentation against the code: the option names, source types, exit codes, output file names, store table
names, limits and fixed texts that the user guide and the other documents name are the ones the code has, so that
the documents cannot drift from it unnoticed.

Nothing here runs an intake: the tests read the documents as text and the code's own registries (the argument
parser, sendgrid.sources, the pack modules' constants and the file names in the source).
"""

import argparse
import re
from pathlib import Path

import pytest

import valkyrie_ir
from valkyrie_ir import cli
from valkyrie_ir.sendgrid import activity_json, ingest, recipients, sources
from valkyrie_ir.sendgrid.config import catalog
from valkyrie_ir.sendgrid.config import intake as config_intake
from valkyrie_ir.sendgrid.emaillogs import analysis as logs_analysis
from valkyrie_ir.sendgrid.emaillogs import intake as logs_intake
from valkyrie_ir.sendgrid.emaillogs import query as logs_query
from valkyrie_ir.sendgrid.webhook import analysis as webhook_analysis
from valkyrie_ir.sendgrid.webhook import intake as webhook_intake
from valkyrie_ir.sendgrid.webhook import reader as webhook_reader

ROOT = Path(__file__).resolve().parent.parent
GUIDE = "docs/sendgrid-triage.md"
USER_DOCS = (GUIDE, "README.md", "docs/getting-started.md", "docs/reference/sendgrid-evidence-sources.md",
             "examples/sendgrid/README.md", "docs/README.md")
SOURCE = ROOT / "src" / "valkyrie_ir"
# Options of other programs that the documents show in commands (curl and pip), and the two every program has.
OTHER_PROGRAMS = {"--data-binary", "--find-links", "--no-index", "--upgrade", "--help", "--version"}


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _flat(text: str) -> str:
    return " ".join(text.split())


def _section(text: str, heading: str) -> str:
    """The text of a Markdown section, from its heading line to the next heading of the same or a higher level."""
    level = len(heading) - len(heading.lstrip("#"))
    start = text.index("\n" + heading + "\n")
    m = re.compile(rf"^#{{1,{level}}} ", re.M).search(text, start + len(heading) + 2)
    return text[start:m.start() if m else len(text)]


def _parsers(parser: argparse.ArgumentParser, name: str = "valkyrie-ir") -> dict[str, argparse.ArgumentParser]:
    out = {name: parser}
    for a in parser._actions:
        if isinstance(a, argparse._SubParsersAction):
            for sub, p in a.choices.items():
                out.update(_parsers(p, f"{name} {sub}"))
    return out


def _options(parser: argparse.ArgumentParser) -> set[str]:
    return {s for a in parser._actions for s in a.option_strings if s.startswith("--")}


PARSERS = _parsers(cli.build_parser())
ALL_OPTIONS = set().union(*(_options(p) for p in PARSERS.values()))


# ----- options -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("rel", USER_DOCS)
def test_every_option_a_document_names_is_an_option_of_the_tool(rel):
    named = set(re.findall(r"(?<![\w-])--[a-z][a-z0-9-]+", _text(rel)))
    unknown = sorted(named - ALL_OPTIONS - OTHER_PROGRAMS)
    assert not unknown, f"{rel} names options the parser does not have: {unknown}"


@pytest.mark.parametrize("command", ["valkyrie-ir intake", "valkyrie-ir sendgrid inspect", "valkyrie-ir sendgrid report",
                                     "valkyrie-ir sendgrid recipients", "valkyrie-ir verify",
                                     "valkyrie-ir evidence annotate", "valkyrie-ir case init",
                                     "valkyrie-ir case repair"])
def test_the_guide_names_every_option_of_the_commands_it_documents(command):
    guide = _text(GUIDE)
    missing = sorted(o for o in _options(PARSERS[command]) - {"--help"} if o not in guide)
    assert not missing, f"the guide does not name these options of '{command}': {missing}"


def test_the_pack_options_are_the_ones_the_guide_gives_each_source_type():
    guide = _text(GUIDE)
    for key in sources.PACK_OPTIONS:
        assert f"`--{key.replace('_', '-')}" in guide, key
    logs = _section(guide, "### Email Logs")
    assert all(f"`--{o.replace('_', '-')}" in logs for o in logs_intake.OPTIONS)
    hooks = _section(guide, "### Event Webhook batches")
    assert all(f"`--{o.replace('_', '-')}" in hooks for o in webhook_intake.OPTIONS)
    config = _section(guide, "### Account configuration snapshots")
    assert all(f"`--{o.replace('_', '-')}" in config for o in config_intake.OPTIONS)
    assert "`--records-key" in _section(guide, "### Exports in JSON or JSON Lines")
    assert activity_json.OPTIONS == ("records_key",)


def test_the_option_table_says_which_source_types_read_the_general_options():
    """--encoding (other than utf-8) and --map are read by both activity source types, --delimiter by the CSV one
    only, as the option table of step 3 says."""
    uses = {s.name: set(s.uses) for s in sources.SOURCE_TYPES}
    assert {n for n, u in uses.items() if "encoding" in u} == {"sendgrid-activity-csv", "sendgrid-activity-json"}
    assert {n for n, u in uses.items() if "overrides" in u} == {"sendgrid-activity-csv", "sendgrid-activity-json"}
    assert {n for n, u in uses.items() if "delimiter" in u} == {"sendgrid-activity-csv"}
    assert {n for n, u in uses.items() if "ts_format" in u} == {"sendgrid-activity-csv", "sendgrid-activity-json",
                                                                 "sendgrid-webhook"}
    assert {n for n, u in uses.items() if "assume_tz" in u} == set(uses) - {"sendgrid-stats-json"}
    row = next(line for line in _text(GUIDE).splitlines() if line.startswith("| `--map`, `--delimiter`, `--encoding`"))
    assert ("`--map` and `--encoding` (other than `utf-8`) apply to `sendgrid-activity-csv` and "
            "`sendgrid-activity-json`, `--delimiter` to `sendgrid-activity-csv`") in row
    assert "every source type but `sendgrid-stats-json`" in row


# ----- source types ----------------------------------------------------------------------------------------------------

def test_the_documents_name_the_registered_source_types_and_no_other():
    names = set(sources.names())
    choices = next(a for a in PARSERS["valkyrie-ir intake"]._actions if "--source" in a.option_strings).choices
    assert set(choices) == names | {"ip-intel", "m365-ual", "entra-signins", "entra-audit", "exo-message-trace",
                                    "m365-snapshot"}
    for rel in (GUIDE, "README.md", "docs/reference/sendgrid-evidence-sources.md"):
        text = _text(rel)
        assert all(f"`{n}`" in text or f"--source {n}" in text for n in names), rel
    for rel in USER_DOCS:
        used = set(re.findall(r"--source[ =]`?(sendgrid-[a-z-]+)", _text(rel)))
        assert used <= names, f"{rel} names source types that are not registered: {sorted(used - names)}"
    table = _section(_text(GUIDE), "## What you need")
    assert set(re.findall(r"\| `(sendgrid-[a-z-]+)` \|", table)) == names


# ----- exit codes ------------------------------------------------------------------------------------------------------

def test_the_exit_codes_of_the_guide_are_the_ones_the_tool_returns():
    codes = {cli.EXIT_OK, cli.EXIT_ATTENTION, cli.EXIT_USAGE, cli.EXIT_ERROR, cli.EXIT_UNEXPECTED,
             cli.EXIT_INTERRUPTED}
    assert codes == {0, 1, 2, 3, 4, 130}
    table = _section(_text(GUIDE), "## Exit codes")
    assert {int(c) for c in re.findall(r"^\| (\d+) \|", table, re.M)} == codes
    assert "129: by SIGHUP" in table and "143: by SIGTERM" in table
    assert {int(c) for c in re.findall(r"^  (\d+)  ", cli.EPILOG, re.M)} | {130} == codes
    started = _section(_text("docs/getting-started.md"), "### Exit codes")
    assert {int(c) for c in re.findall(r"^\| (\d+) \|", started, re.M)} == codes


# ----- output files ----------------------------------------------------------------------------------------------------

def _csv_names_in_source() -> set[str]:
    names: set[str] = set()
    for p in (SOURCE / "sendgrid").rglob("*.py"):
        names |= set(re.findall(r"[\"'/`]([a-z][a-z0-9_]*\.csv)\b", p.read_text(encoding="utf-8")))
    return names


def test_every_table_the_packs_write_is_named_in_the_guide_and_every_named_table_exists():
    guide = _text(GUIDE)
    written = _csv_names_in_source()
    pack_tables = {n for n in written if n.startswith(("config_", "email_logs_", "webhook_", "account_"))}
    assert {"config_snapshots.csv", "config_objects.csv", "config_changes.csv", "config_leads.csv",
            "config_timeline.csv", "account_configuration.csv", "account_people.csv", "account_secrets.csv",
            "account_senders.csv", "email_logs_searches.csv", "email_logs_inventory.csv", "email_logs_days.csv",
            "email_logs_activity_match.csv", "email_logs_requests.csv", "email_logs_request_sources.csv",
            "email_logs_request_hours.csv", "email_logs_leads.csv", "email_logs_attribution.csv",
            "email_logs_search_recipients.csv", "webhook_batches.csv", "webhook_event_types.csv",
            "webhook_duplicates.csv", "webhook_rejected_records.csv"} == pack_tables
    missing = sorted(n for n in pack_tables | set(recipients.FILES) if f"`{n}`" not in guide)
    assert not missing, f"the guide does not name: {missing}"
    named = {n for n in re.findall(r"`([a-z][a-z0-9_]*\.csv)`", guide)
             if n.startswith(("config_", "email_logs_", "webhook_", "account_"))}
    unknown = sorted(named - pack_tables)
    assert not unknown, f"the guide names tables the packs do not write: {unknown}"


def test_covered_intervals_are_named_where_they_are_written():
    """Only the shareable report writes covered_intervals.csv; the full report has the intervals in its JSON."""
    full = (SOURCE / "sendgrid" / "report.py").read_text(encoding="utf-8")
    shared = (SOURCE / "sendgrid" / "shareable.py").read_text(encoding="utf-8")
    assert "covered_intervals.csv" not in full and "covered_intervals.csv" in shared
    guide = _flat(_text(GUIDE))
    assert "only the shareable report writes `covered_intervals.csv`" in guide
    assert "in the full report's JSON (`cross_file.covered_intervals`) and in the shareable report's" in guide
    assert "The covered intervals are listed in `covered_intervals.csv`" not in guide
    files = _section(_text(GUIDE), "## Output files")
    full_table = files.split("The CSV tables in `analysis/valkyrie/results/sendgrid-<time>/`:", 1)[1]
    assert "| `covered_intervals.csv`" not in full_table.split("The covered intervals are in the JSON", 1)[0]


def test_the_restricted_files_and_the_privacy_list_match_the_code():
    guide = _flat(_text(GUIDE))
    for name in recipients.ACCOUNT_FILES:
        assert f"`{name}`" in guide
    assert "`analysis/valkyrie/extracted/`, which holds the extracted members of the zips" in guide
    assert "extracted" in (SOURCE / "sendgrid" / "ingest.py").read_text(encoding="utf-8")
    notice = recipients.restricted_notice(list(recipients.FILES) + list(recipients.ACCOUNT_FILES))
    assert notice.split(";")[0] in guide


# ----- store tables ----------------------------------------------------------------------------------------------------

def test_the_store_tables_the_documents_name_are_the_tables_of_the_store():
    tables = set(sources.tables()) | {"sg_event", "sg_reject", "sg_stats"}
    fields = {"sg_event_id", "sg_message_id", "sg_message_id_created_at"}   # SendGrid field names, not tables
    for name in sources.names():
        assert set(sources.tables_written(name)) <= tables
    guide = _text(GUIDE)
    files = _section(guide, "## Output files")
    for name in sources.names():
        row = next(line for line in files.splitlines() if f"`{name}`" in line and "| `sg_" in line)
        assert set(re.findall(r"`(sg_[a-z_]+)`", row)) == set(sources.tables_written(name)), name
    for rel in USER_DOCS + ("CONTRIBUTING.md", "SECURITY.md"):
        named = set(re.findall(r"`(sg_[a-z_]+)`", _text(rel))) - fields
        assert named <= tables, f"{rel} names tables the store does not have: {sorted(named - tables)}"


# ----- limits and fixed texts ---------------------------------------------------------------------------------------------

def test_the_limits_the_guide_states_are_the_codes():
    guide = _flat(_text(GUIDE))
    assert ingest.MAX_SIDECAR_BYTES == 1024 * 1024 and "at most 1 MiB (1,048,576 bytes)" in guide
    assert logs_intake.DETAIL_EVENT_CAP == 100 and "at most its 100 most recent events" in guide
    assert logs_query.MAX_LIMIT == 1000 and logs_query.DEFAULT_LIMIT == 10
    assert "a whole number from 1 to 1,000 (default 10)" in guide
    assert logs_analysis.RETENTION_DAYS == 30 and "Email Logs keeps 30 days of messages" in guide
    assert logs_intake.ERROR_SHOWN == 200 and "An error message is kept cut at 200 characters" in guide
    assert webhook_intake.MAX_LEADING == 20 and "Up to 20 other values can come before it" in guide
    assert webhook_reader.MAX_HEADER_NAMES == 64 and "for at most 64 names per POST" in guide
    assert webhook_intake.MAX_KEY_FILE == 64 * 1024 and "at most 64 KiB" in guide
    assert webhook_intake.LATE_AFTER_S == 25 * 3600 and "more than 25 hours after one" in guide
    assert activity_json.INSPECT_RECORDS == 1000 and "the keys of the first 1,000 records" in guide
    assert config_intake.MAX_LABEL == 100 and "a label of 1 to 100 characters" in guide
    assert config_intake.DATE_TOLERANCE_S == 3600 and "more than an hour from `--collected-utc`" in guide
    assert catalog.MAX_API_KEYS == 100 and "100 API keys, the most an account can have" in guide


def test_the_signature_states_forms_and_settings_texts_of_the_guide_are_the_codes():
    guide = _text(GUIDE)
    hooks = _section(guide, "### Event Webhook batches")
    states = hooks.split("**The signature states:**", 1)[1].split("**What intake checks:**", 1)[0]
    assert tuple(re.findall(r"^\| `([a-z ]+)` \|", states, re.M)) == webhook_intake.STATES
    forms = hooks.split("**The three forms.**", 1)[1].split("A headers file holds", 1)[0]
    assert tuple(re.findall(r"^\| ([a-z-]+) \|", forms, re.M)) == webhook_intake.FORMS
    code = (SOURCE / "sendgrid" / "webhook" / "analysis.py").read_text(encoding="utf-8")
    reading = guide.split("\n## Reading the report\n", 1)[1]
    table = reading.split("| What the settings say | Meaning |", 1)[1].split("\n\n", 1)[0]
    texts = [t for row in re.findall(r"^  \| (.+?) \| ", table, re.M) for t in re.findall(r"`([^`]+)`", row)]
    assert len(texts) == 10
    for text in texts:
        fixed = text.replace("snapshot S", "snapshot {label}").removesuffix(": ...")
        assert fixed in _flat(code).replace('" f"', "").replace('" "', "").replace('" \\ f"', ""), text
    assert webhook_analysis.CONFLICT.startswith("the settings changed between these events and the snapshot")
    assert _flat(webhook_analysis.CONFLICT) in _flat(table)


def test_the_guide_lists_every_configuration_endpoint_and_its_pull_list_is_read():
    """The 32 endpoints of the catalog are in the guide, and every request of the guide's pull list is one the
    configuration intake reads."""
    guide = _text(GUIDE)
    config = _section(guide, "### Account configuration snapshots")
    assert len(catalog.ENDPOINTS) == 32 and "the responses of 32 `GET` endpoints" in _flat(config)
    block = config.split("```bash\n", 1)[1].split("\n```", 1)[0]
    pulled = set()
    for url in re.findall(r'"\$API/([^"]+)"', block):
        url = url.replace("$id", "ID1").replace("$u", "someone")
        pulled.add(config_intake.parse_request(f"GET https://api.sendgrid.com/v3/{url}", "the guide")["ep"].template)
    assert len(pulled) == 29
    rest = {e.template for e in catalog.ENDPOINTS} - pulled
    assert rest == {"/v3/teammates/{username}/subuser_access", "/v3/user/webhooks/event/settings/signed",
                    "/v3/user/webhooks/event/settings/signed/{id}"}
    for template in rest:
        assert f"`GET {template}`" in config, template
    assert "the 29 of the list above and three more" in _flat(config)
    for path in ("/v3/suppression", "/v3/asm/suppressions", "/v3/asm/groups/{id}/suppressions"):
        assert f"`{path}`" in config and catalog.suppression(path.replace("{id}", "7"))


def test_the_version_the_documents_state_is_the_one_the_tool_reports():
    version = valkyrie_ir.__version__
    assert f'version = "{version}"' in _text("pyproject.toml")
    assert f"Status: pre-release, version {version}." in _text(GUIDE)
    assert f"VALKYRIE is pre-release ({version})" in _flat(_text("README.md"))
    assert f"## Available now: {version}" in _text("docs/roadmap.md")


# ----- wordings the documents no longer use --------------------------------------------------------------------------------

def test_the_event_webhook_part_is_said_to_name_a_snapshot_by_its_label_as_shown():
    """The Event Webhook part of the report names a configuration snapshot by its label shown as section 11 shows it
    (test_valkyrie_ir_cross_source checks the report); the guide says so and no longer says the label is masked
    'wherever the report and its tables name them'."""
    guide = _flat(_text(GUIDE))
    assert "wherever the report and its tables name them" not in guide
    assert "by its label shown the same way" in guide


def test_the_documents_do_not_call_the_stored_records_verbatim():
    """A stored record is a CSV row as a JSON object of its cells, or a record's canonical JSON: 'show' says which, and
    'verify' derives the stored columns again from it. The documents describe that and do not call the store verbatim."""
    guide = _flat(_text(GUIDE))
    for phrase in ("every record verbatim", "keeps every row verbatim", "every response verbatim",
                   "against its verbatim values"):
        assert phrase not in guide, phrase
    assert "every parsed record, verbatim" not in _flat(_text("README.md"))
    assert "verbatim evidence" not in _flat(_text("examples/sendgrid/README.md"))
    assert "`show` prints the record as stored at intake" in guide
    assert "'record' below is" in (SOURCE / "cli.py").read_text(encoding="utf-8")


def test_inspect_is_described_for_csv_and_json_and_delimiter_on_json_has_no_effect(tmp_path, capsys):
    guide = _flat(_text(GUIDE))
    assert "`inspect` reads a CSV export or an export in JSON, plain or `.gz`, and shows no values" in guide
    assert "Given with a JSON file, `--delimiter` has no effect on `inspect`" in guide
    p = tmp_path / "export.jsonl"
    p.write_text('{"timestamp": 1791244860, "event": "processed", "email": "a@x.example"}\n', encoding="utf-8")
    assert cli.main(["sendgrid", "inspect", str(p)]) == 0
    plain = capsys.readouterr().out
    assert cli.main(["sendgrid", "inspect", str(p), "--delimiter", ";"]) == 0
    assert capsys.readouterr().out == plain
    assert "values are not shown" in plain and "a@x.example" not in plain
    assert "shows no values" in cli.EPILOG
