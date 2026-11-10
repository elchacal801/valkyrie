"""Account configuration snapshots (``--source sendgrid-config``): API responses saved by the analyst, each the state
of part of the account at its collection time.

The pack interface is described in valkyrie_ir.sendgrid.sources. Modules: catalog (the endpoints and what is read
from each object), intake (intake and the per-record checks of 'verify'), store (tables), state (snapshots, paging
completeness, state, differences and times), shown (how objects are shown, with personal details masked), leads
(leads for the analyst), analysis (the block), report (the full report, its tables, the shareable report and the
restricted files).
"""

from valkyrie_ir.sendgrid.config import store as _store
from valkyrie_ir.sendgrid.config.intake import OPTIONS, PARENT, SOURCE_TYPE

KEY = "config"
SOURCE_TYPES = (SOURCE_TYPE,)
READS_SIDECARS = True
TABLES = _store.TABLES
SCHEMA = _store.SCHEMA
RECORD_TABLES = _store.RECORD_TABLES
SHAREABLE_HOLDS = ["account configuration: objects per endpoint and snapshot, API keys by what they can do, people's "
                   "addresses by whether their domain is the account's, leads per type, and as indicators the "
                   "webhook, Parse and sender domains and access IPs"]
SHAREABLE_LEAVES_OUT = ["account configuration values: API key IDs and names, usernames, snapshot labels and subuser "
                        "names, people's e-mail addresses and their domains, personal names, phone numbers and postal "
                        "addresses, URLs beyond the registrable domain, invite tokens, download links, OAuth client "
                        "IDs, template names, subjects and content, and contact list and segment names"]


def check_options(opts: dict) -> None:
    from valkyrie_ir.sendgrid.config import intake as _ingest
    _ingest.check_options(opts)


def ingest(case, con, path, comp, stats, entry, opts, label) -> dict:
    from valkyrie_ir.sendgrid.config import intake as _ingest
    return _ingest.ingest(case, con, path, comp, stats, entry, opts, label)


def intake_lines(entry: dict) -> list[str]:
    from valkyrie_ir.sendgrid.config import report
    return report.intake_lines(entry)


def intake_warnings(entry: dict) -> tuple[list[str], list[str]]:
    from valkyrie_ir.sendgrid.config import report
    return report.intake_warnings(entry)


def check_store(con, entries: list[dict]) -> list[str]:
    return _store.check_store(con, entries)


def verify_store(con, case, entry: dict) -> list[str]:
    from valkyrie_ir.sendgrid.config import intake as _ingest
    return _ingest.verify_store(con, case, entry)


def projection_sql(case) -> str | None:
    return None   # configuration objects are not activity records


def recipient_sql() -> str | None:
    return None   # configuration responses hold no recipient addresses (suppression lists are not read)


def analyze(case, con, a: dict, top: int) -> dict | None:
    from valkyrie_ir.sendgrid.config import analysis as _analyze
    return _analyze.analyze(case, con, a, top)


def render(block, top: int, where: str) -> list[str]:
    from valkyrie_ir.sendgrid.config import report
    return report.render(block, top, where)


def write_tables(case, con, block, res) -> list:
    from valkyrie_ir.sendgrid.config import report
    return report.write_tables(case, con, block, res)


def strip_for_json(block):
    from valkyrie_ir.sendgrid.config import report
    return report.strip_for_json(block)


def shareable(con, a: dict, block, top: int):
    from valkyrie_ir.sendgrid.config import report
    return report.shareable(con, a, block, top)


def render_shareable(sblock, top: int, where: str) -> list[str]:
    from valkyrie_ir.sendgrid.config import report
    return report.render_shareable(sblock, top, where)


def write_shareable_tables(case, con, sblock, res) -> list:
    from valkyrie_ir.sendgrid.config import report
    return report.write_shareable_tables(case, con, sblock, res)


def restricted_files(case, con, folder) -> list:
    from valkyrie_ir.sendgrid.config import report
    return report.restricted_files(case, con, folder)


# ----- for the other packs --------------------------------------------------------------------------------------------

def event_webhooks(con, case=None) -> list[dict]:
    """Every Event Webhook in the snapshots of the case, one row per webhook and snapshot view: webhook_id, enabled,
    events (event type -> bool, as the settings name them), url_host, created_utc, updated_utc, public_key (base64
    DER, or None), public_key_sha256, snapshot, view, collected_utc, evidence_id, record_id. The public key comes
    from GET /v3/user/webhooks/event/settings/all, else from the webhook's signed-key response of the same snapshot
    and view. collected_utc is the manifest's when ``case`` is given or the analysis has run on ``con``, else the
    value recorded at intake. [] when the case holds no configuration snapshot."""
    from valkyrie_ir.sendgrid.config import state
    return state.event_webhooks(con, case)


def subusers(con, case=None) -> list[dict]:
    """Every subuser in the snapshots of the case: id (string), username, region, disabled, snapshot, view,
    evidence_id. [] when the case holds no configuration snapshot."""
    from valkyrie_ir.sendgrid.config import state
    return state.subusers(con, case)


__all__ = ["KEY", "SOURCE_TYPES", "OPTIONS", "READS_SIDECARS", "TABLES", "SCHEMA", "RECORD_TABLES",
           "SHAREABLE_HOLDS", "SHAREABLE_LEAVES_OUT", "PARENT"]
