"""Event Webhook batches (``--source sendgrid-webhook``): POST bodies as the receiver saved them, with an offline
signature check where the raw body and the signature headers were kept.

The pack interface is described in valkyrie_ir.sendgrid.sources. Intake: webhook.intake (the three forms of a file,
the header blocks, the keys) with webhook.reader; the signature check: webhook.signature (standard library only).
The events join the activity analysis through ``projection_sql`` after their repeats (one ``sg_event_id`` delivered
more than once) are removed, so an event also in an activity export is counted once; webhook.analysis builds the
block and webhook.report renders it.
"""

from valkyrie_ir.sendgrid.webhook import analysis as _analyze
from valkyrie_ir.sendgrid.webhook import intake as _ingest
from valkyrie_ir.sendgrid.webhook import report as _render
from valkyrie_ir.sendgrid.webhook.store import RECORD_TABLES, SCHEMA, TABLES

KEY = "webhook"
SOURCE_TYPES = (_ingest.SOURCE_TYPE,)
OPTIONS: tuple[str, ...] = _ingest.OPTIONS
READS_SIDECARS = True
SHAREABLE_HOLDS: list[str] = ["Event Webhook: batches, events per type and the result of the signature check"]
SHAREABLE_LEAVES_OUT: list[str] = ["Event Webhook IDs, verification keys, request headers and custom arguments"]

__all__ = ["KEY", "SOURCE_TYPES", "OPTIONS", "READS_SIDECARS", "TABLES", "SCHEMA", "RECORD_TABLES",
           "SHAREABLE_HOLDS", "SHAREABLE_LEAVES_OUT"]


def check_options(opts: dict) -> None:
    _ingest.check_options(opts)


def ingest(case, con, path, comp, stats, entry, opts, label) -> dict:
    return _ingest.ingest(case, con, path, comp, stats, entry, opts, label)


def intake_lines(entry: dict) -> list[str]:
    return _analyze.intake_lines(entry)


def intake_warnings(entry: dict) -> tuple[list[str], list[str]]:
    return _analyze.intake_warnings(entry)


def check_store(con, entries: list[dict]) -> list[str]:
    return _analyze.check_store(con, entries)


def verify_store(con, case, entry: dict) -> list[str]:
    return _analyze.verify_store(con, case, entry)


def projection_sql(case) -> str | None:
    return _analyze.projection_sql(case)


def recipient_sql() -> str | None:
    return "SELECT email FROM sg_webhook_event WHERE coalesce(email, '') <> ''"


def analyze(case, con, a: dict, top: int) -> dict | None:
    return _analyze.analyze(case, con, a, top)


def render(block, top: int, where: str) -> list[str]:
    return _render.render(block, top, where)


def write_tables(case, con, block, res) -> list:
    return _render.write_tables(case, con, block, res)


def strip_for_json(block):
    return _render.strip_for_json(block)


def shareable(con, a: dict, block, top: int):
    return _render.shareable(con, a, block, top)


def render_shareable(sblock, top: int, where: str) -> list[str]:
    return _render.render_shareable(sblock, top, where)


def write_shareable_tables(case, con, sblock, res) -> list:
    return _render.write_shareable_tables(case, con, sblock, res)


def restricted_files(case, con, folder) -> list:
    """The pack writes no file of its own into the restricted folder: the recipients of webhook events are in the
    recipient files with those of every analyzed record."""
    return []
