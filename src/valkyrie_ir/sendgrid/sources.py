"""The SendGrid source types: the ``--source`` value, the module that parses it, and what its records feed.

ingest.py parses ``sendgrid-activity-csv`` and ``sendgrid-stats-json`` itself. Every other source type is parsed by
its own module, which is imported only when it is needed. A source type is registered by adding it to SOURCE_TYPES; a
pack (a module with store tables and intake output of its own) is also named in PACKS. The packs add their own
blocks to the analysis and the reports through the functions below.

A module that parses a source type defines:

- ``OPTIONS``: the pack intake options (PACK_OPTIONS) it accepts;
- ``check_options(opts)``: raise IntakeError for a pack option or a missing value that does not fit;
- ``ingest(case, con, path, comp, stats, entry, opts, label) -> dict``: parse one file and store its records;
  returns the manifest entry's new keys (``records_parsed`` and ``records_rejected`` at least);
- ``WRITES`` (optional): the store tables its intake writes rows to, when they are not its own ``TABLES``;
- ``READS_SIDECARS`` (optional): True when it reads files next to an evidence file (ingest.read_sidecar); intake
  then skips a file named like one (SIDECAR_SUFFIXES) instead of reading it on its own.

A pack module (PACKS) also defines:

- ``SOURCE_TYPES``: the ``--source`` values it parses;
- ``TABLES``, ``SCHEMA``: its store tables (each with an ``evidence_id INTEGER NOT NULL`` column) and the
  ``CREATE TABLE IF NOT EXISTS`` statements that make them;
- ``RECORD_TABLES``: (table, raw column) of its tables whose rows carry ``record_id`` and ``ordinal`` ('show');
- ``intake_lines(entry)`` and ``intake_warnings(entry) -> (warnings, notes)``: what intake prints;
- ``verify_store(con, case, entry) -> list[str]``: per-record checks for ``verify`` (record_id, row hash and stored
  fields against the stored record).

A pack that takes part in the analysis and the reports also defines the following; each is optional, and a pack
without one adds nothing there:

- ``KEY``: the key of its block in the analysis and in the JSON reports (required for the functions below);
- ``SHAREABLE_HOLDS``, ``SHAREABLE_LEAVES_OUT``: lines added to the shareable report's statement of what it holds
  and leaves out;
- ``check_store(con, entries) -> list[str]``: differences between the store and the manifest (the report refuses
  to run on any; ``verify`` lists them through ``verify_store``);
- ``projection_sql(case) -> str | None``: a SELECT of EVENT_COLUMNS (by name) over its tables, for the records that
  join the activity analysis (timeline, sources, content, outcomes, targeting, recipients), or None. An entry whose
  records are projected records a ``column_map`` at intake (see is_event_entry);
- ``recipient_sql() -> str | None``: a SELECT with one column ``email`` (lower case, trimmed, as in sg_event) of
  every recipient address its tables hold, for the recipient name set and the privacy gate;
- ``analyze(case, con, a, top) -> dict | None``: its block, or None when the case has none of its evidence. A block
  holds ``headline_items`` ([{"text", "attention"}], added to section 1), ``cannot_see`` (strings, added to the
  section on what the evidence cannot show) and ``has_content`` (bool). ``a`` is the analysis so far (summary,
  coverage, cross_file, reconciliation, targeting, field_availability, dedup); the blocks of the packs before it in
  PACKS are in it under their KEY;
- ``render(block, top, where) -> list[str]``: Markdown lines for the full report at ``where`` (REPORT_PLACES);
- ``write_tables(case, con, block, res) -> list[Path]`` and ``strip_for_json(block) -> dict``;
- ``shareable(con, a, block, top) -> dict | None``: its shareable block (counts and indicators only; ``read_first``
  holds its lines for the shareable section 1), ``render_shareable(sblock, top, where) -> list[str]``
  (SHAREABLE_PLACES) and ``write_shareable_tables(case, con, sblock, res) -> list[Path]``;
- ``restricted_files(case, con, folder) -> list[tuple[Path, str]]``: files it writes into the restricted folder of
  ``sendgrid recipients --include-personal-data``, with a description of each for the folder's README.txt.

The sending window that leads are placed by is shared: ``analyze.sending_window(case, con, a)``.
"""

import importlib
from dataclasses import dataclass


@dataclass(frozen=True)
class SourceType:
    name: str
    module: str | None   # the module that parses it; None: ingest.py
    events: bool         # its records can join the activity analysis (sg_event, or the module's projection)
    windowed: bool       # an activity export: its requested window and the export cap define the time it covers
    zip_ok: bool         # a zip of such files is read member by member
    repeat_ok: bool      # a file whose content is already in the case is read again, as a repeated observation
    help: str
    uses: tuple[str, ...] = ()   # the GENERAL_OPTIONS it reads; intake refuses the others (ingest.check_options)


# Intake options (opts keys) that only some source types read: how a file is parsed, and the requested window that
# defines the time an activity export covers. A source type that does not read one refuses it, so that none is
# silently ignored. Each is (opts key, option, whether it was given).
GENERAL_OPTIONS = (
    ("overrides", "--map", lambda o: bool(o.get("overrides"))),
    ("encoding", "--encoding",
     lambda o: bool(o.get("encoding_explicit")) and (o.get("encoding") or "utf-8") != "utf-8"),
    ("delimiter", "--delimiter", lambda o: (o.get("delimiter") or ",") != ","),
    ("accept_unaccounted_lines", "--accept-unaccounted-lines", lambda o: bool(o.get("accept_unaccounted_lines"))),
    ("ts_format", "--ts-format", lambda o: o.get("ts_format") is not None),
    ("assume_tz", "--assume-tz", lambda o: (o.get("assume_tz") or "UTC") != "UTC"),
    ("aggregated_by", "--aggregated-by", lambda o: o.get("aggregated_by") is not None),
    ("requested_start", "--requested-start", lambda o: o.get("requested_start") is not None),
    ("requested_end", "--requested-end", lambda o: o.get("requested_end") is not None),
)
_WINDOW = ("requested_start", "requested_end")

SOURCE_TYPES = (
    SourceType("sendgrid-activity-csv", None, True, True, True, False,
               "Email Activity CSV export (console, POST /v3/messages/download or SendGrid support)",
               ("overrides", "encoding", "delimiter", "accept_unaccounted_lines", "ts_format", "assume_tz", *_WINDOW)),
    SourceType("sendgrid-activity-json", "valkyrie_ir.sendgrid.activity_json", True, True, True, False,
               "an activity export in JSON or JSON Lines (for example a SendGrid support export), read through the "
               "column map", ("overrides", "encoding", "ts_format", "assume_tz", *_WINDOW)),
    SourceType("sendgrid-stats-json", None, False, False, True, False,
               "Stats API JSON (GET /v3/stats, GET /v3/subusers/stats)", ("aggregated_by",)),
    SourceType("sendgrid-email-logs", "valkyrie_ir.sendgrid.emaillogs", True, False, False, True,
               "Email Logs API JSON (POST /v3/logs, GET /v3/logs/{sg_message_id})", ("assume_tz",)),
    SourceType("sendgrid-webhook", "valkyrie_ir.sendgrid.webhook", True, False, False, True,
               "Event Webhook batches: POST bodies saved as received (with the request headers when they were "
               "kept), a log of POSTs with their bodies and headers, or events saved without their bodies",
               ("ts_format", "assume_tz")),
    SourceType("sendgrid-config", "valkyrie_ir.sendgrid.config", False, False, False, True,
               "account configuration snapshot: saved responses of read-only SendGrid API requests (API keys, "
               "teammates, subusers, webhooks, IP access, senders, domains, templates and more), each with its "
               "request line", ("assume_tz",)),
)
# The pack modules, in analysis and report order: a pack can read the blocks of the packs before it.
PACKS: tuple[str, ...] = ("valkyrie_ir.sendgrid.config", "valkyrie_ir.sendgrid.emaillogs",
                          "valkyrie_ir.sendgrid.webhook")
# Intake options that only module-parsed source types take (opts keys; the CLI option is --key with '_' as '-').
PACK_OPTIONS = ("request", "request_body", "headers", "records_key", "snapshot", "on_behalf_of", "webhook_id",
                "public_key_file")
# Where a pack's render(block, top, where) adds lines to the full report, and render_shareable to the shareable one:
# at the end of the section on coverage, the timeline, the sending sources and the reconciliation with the
# statistics (the shareable report: coverage, totals and timeline, sources), in section 11, "Account configuration"
# ("section": the configuration pack's state, leads and differences; the reports say there when the case holds no
# configuration snapshot), and in the method list.
REPORT_PLACES = ("coverage", "timeline", "sources", "reconciliation", "section", "method")
SHAREABLE_PLACES = ("coverage", "totals", "sources", "section", "method")
# Files named like this are read with the file they belong to (see ingest.read_sidecar), never on their own.
SIDECAR_SUFFIXES = (".headers.txt", ".request.txt", ".request.json")
# The store tables ingest.py writes for the source types it parses itself.
_ACTIVITY_TABLES = ("sg_event", "sg_reject")
_STATS_TABLES = ("sg_stats",)
# The columns (and types) of sg_event, which every projection_sql gives by name.
EVENT_COLUMNS = (
    ("evidence_id", "INTEGER"), ("ordinal", "BIGINT"), ("record_id", "VARCHAR"), ("row_sha256", "VARCHAR"),
    ("ts_raw", "VARCHAR"), ("ts_utc", "TIMESTAMP"), ("ts_precision", "VARCHAR"), ("ts_assumed_tz", "BOOLEAN"),
    ("event", "VARCHAR"), ("message_id", "VARCHAR"), ("msg_root", "VARCHAR"), ("recv_message_id", "VARCHAR"),
    ("api_key_id", "VARCHAR"), ("credential_id", "VARCHAR"), ("email", "VARCHAR"), ("email_domain", "VARCHAR"),
    ("from_addr", "VARCHAR"), ("subject", "VARCHAR"), ("originating_ip", "VARCHAR"), ("outbound_ip", "VARCHAR"),
    ("outbound_ip_type", "VARCHAR"), ("reason", "VARCHAR"), ("url", "VARCHAR"), ("url_domain", "VARCHAR"),
    ("mx", "VARCHAR"), ("attempt", "VARCHAR"), ("asm_group_id", "VARCHAR"), ("template_id", "VARCHAR"),
    ("category", "VARCHAR"), ("subuser", "VARCHAR"), ("user_agent", "VARCHAR"), ("raw", "JSON"),
)
_BY_NAME = {s.name: s for s in SOURCE_TYPES}


def names() -> tuple[str, ...]:
    return tuple(_BY_NAME)


def get(name: str) -> SourceType | None:
    return _BY_NAME.get(name)


def module(name: str):
    """The module that parses source type ``name``, or None when ingest.py parses it."""
    s = _BY_NAME.get(name)
    return importlib.import_module(s.module) if s and s.module else None


def packs() -> list:
    return [importlib.import_module(m) for m in PACKS]


def pack_for(name: str):
    """The pack module that handles source type ``name``, or None."""
    for p in packs():
        if name in p.SOURCE_TYPES:
            return p
    return None


def _modules() -> list:
    out: list = []
    for name in [s.module for s in SOURCE_TYPES if s.module] + list(PACKS):
        mod = importlib.import_module(name)
        if mod not in out:
            out.append(mod)
    return out


def tables() -> tuple[str, ...]:
    """Every store table a module creates."""
    out: list[str] = []
    for mod in _modules():
        for t in getattr(mod, "TABLES", ()):
            if t not in out:
                out.append(t)
    return tuple(out)


def schema() -> str:
    """The CREATE TABLE statements of every module's tables."""
    out: list[str] = []
    for mod in _modules():
        sql = getattr(mod, "SCHEMA", "")
        if sql and sql not in out:
            out.append(sql)
    return "\n".join(out)


def tables_written(name: str) -> tuple[str, ...]:
    """The store tables the intake of source type ``name`` writes rows to (none for a name that is not known)."""
    s = _BY_NAME.get(name)
    if s is None:
        return ()
    if s.module is None:
        return _ACTIVITY_TABLES if s.windowed else _STATS_TABLES
    mod = importlib.import_module(s.module)
    return tuple(getattr(mod, "WRITES", None) or getattr(mod, "TABLES", ()))


def reads_sidecars(name: str) -> bool:
    """Whether the module of source type ``name`` reads files next to an evidence file."""
    mod = module(name)
    return bool(mod is not None and getattr(mod, "READS_SIDECARS", False))


def is_event_entry(e: dict) -> bool:
    """A parsed evidence entry whose records join the activity analysis: an activity export, or evidence of a pack
    that recorded a column_map for the records it projects."""
    s = _BY_NAME.get(e.get("source_type") or "")
    return bool(e.get("role") == "parsed" and s and s.events and (s.windowed or "column_map" in e))


def is_activity_entry(e: dict) -> bool:
    """A parsed activity export (CSV or JSON, stored in sg_event): its requested window and the export cap define
    the time it covers."""
    s = _BY_NAME.get(e.get("source_type") or "")
    return bool(e.get("role") == "parsed" and s and s.windowed)


def cast_projection(sql: str) -> str:
    """``sql`` with every EVENT_COLUMNS column cast to its sg_event type, so that it unions with sg_event."""
    cols = ", ".join(f"CAST({c} AS {t}) AS {c}" for c, t in EVENT_COLUMNS)
    return f"SELECT {cols} FROM ({sql})"


def analysis_packs() -> list:
    """The pack modules that add a block to the analysis (those with a KEY), in PACKS order."""
    return [p for p in packs() if getattr(p, "KEY", None)]
