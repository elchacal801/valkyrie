"""The source-type registry: every source type and every pack of valkyrie-ir, as data.

A **source type** is a ``--source`` value: the module that parses it, what its records feed and the store schema its
entries are written in (SourceType). A **pack** is the set of source types that share one table prefix and one pack
interface module (Pack). The SendGrid pack is ``valkyrie_ir.sendgrid.sources``, which builds its names from the
declarations here.

This module imports nothing but the standard library: ``valkyrie_ir.case`` reads it before a case is opened (the
reader check), and ``valkyrie_ir.catalog`` reads it with no case at all (``references check``). Pack modules are
imported only by the functions that need them, as ``pack_module`` does.

A pack interface module (``Pack.module``) defines:

- ``names() -> tuple[str, ...]``, ``get(name) -> SourceType | None``: its source types;
- ``tables() -> tuple[str, ...]``, ``schema() -> str``: every store table its modules create (each name starts with
  the pack's prefix, each table has an ``evidence_id INTEGER NOT NULL`` column), and their ``CREATE TABLE IF NOT
  EXISTS`` statements;
- ``tables_written(name) -> tuple[str, ...]``: the tables the intake of source type ``name`` writes rows to.

The functions below ask each pack's interface module, so that what a pack registers at run time is what the core
reads.

A pack's ``catalog_module``, when it has one, declares only module-level ``DETECTIONS`` and ``PLAYBOOKS`` tuples
(valkyrie_ir.catalog) and imports neither DuckDB nor parsing code. ``catalog.SOURCE_PACKS`` is the catalog module of
every pack that has one, in pack order (catalog_modules).
"""

import importlib
from dataclasses import dataclass

# The store schema of an entry that states none: every entry that valkyrie-ir 0.2.0.dev1 wrote, and every SendGrid
# entry of later versions.
DEFAULT_STORE_SCHEMA = 2


@dataclass(frozen=True)
class SourceType:
    name: str
    module: str | None   # the module that parses it; None: the pack's own intake (sendgrid/ingest.py)
    events: bool         # its records can join the activity analysis (sg_event, or the module's projection)
    windowed: bool       # an activity export: its requested window and the export cap define the time it covers
    zip_ok: bool         # a zip of such files is read member by member
    repeat_ok: bool      # a file whose content is already in the case is read again, as a repeated observation
    help: str
    uses: tuple[str, ...] = ()   # the general intake options it reads; intake refuses the others
    pack: str | None = None      # the pack_id of the pack it belongs to
    store_schema: int = DEFAULT_STORE_SCHEMA   # the store schema its entries are written in
    shapes: tuple[str, ...] = ()               # the file shapes it reads, where it tells several apart


@dataclass(frozen=True)
class Pack:
    pack_id: str
    prefix: str                       # every store table of the pack starts with it
    module: str                       # the pack interface module
    source_types: tuple[str, ...]     # the names of its source types, in --source order
    catalog_module: str | None = None  # the module that declares its DETECTIONS and PLAYBOOKS


# ----- SendGrid -------------------------------------------------------------------------------------------------
_WINDOW = ("requested_start", "requested_end")
SENDGRID_SOURCE_TYPES = (
    SourceType("sendgrid-activity-csv", None, True, True, True, False,
               "Email Activity CSV export (console, POST /v3/messages/download or SendGrid support)",
               ("overrides", "encoding", "delimiter", "accept_unaccounted_lines", "ts_format", "assume_tz", *_WINDOW),
               pack="sendgrid"),
    SourceType("sendgrid-activity-json", "valkyrie_ir.sendgrid.activity_json", True, True, True, False,
               "an activity export in JSON or JSON Lines (for example a SendGrid support export), read through the "
               "column map", ("overrides", "encoding", "ts_format", "assume_tz", *_WINDOW), pack="sendgrid"),
    SourceType("sendgrid-stats-json", None, False, False, True, False,
               "Stats API JSON (GET /v3/stats, GET /v3/subusers/stats)", ("aggregated_by",), pack="sendgrid"),
    SourceType("sendgrid-email-logs", "valkyrie_ir.sendgrid.emaillogs", True, False, False, True,
               "Email Logs API JSON (POST /v3/logs, GET /v3/logs/{sg_message_id})", ("assume_tz",), pack="sendgrid"),
    SourceType("sendgrid-webhook", "valkyrie_ir.sendgrid.webhook", True, False, False, True,
               "Event Webhook batches: POST bodies saved as received (with the request headers when they were "
               "kept), a log of POSTs with their bodies and headers, or events saved without their bodies",
               ("ts_format", "assume_tz"), pack="sendgrid"),
    SourceType("sendgrid-config", "valkyrie_ir.sendgrid.config", False, False, False, True,
               "account configuration snapshot: saved responses of read-only SendGrid API requests (API keys, "
               "teammates, subusers, webhooks, IP access, senders, domains, templates and more), each with its "
               "request line", ("assume_tz",), pack="sendgrid"),
)

# ----- IP intelligence ------------------------------------------------------------------------------------------
IPINTEL_SOURCE_TYPES = (
    SourceType("ip-intel", "valkyrie_ir.ipintel", False, False, False, False,
               "IP intelligence the analyst states: a CSV of network,asn,as_org,country[,label], labeled \"stated by "
               "analyst, not reproduced\" (plain or .gz)", pack="ipintel", store_schema=3, shapes=("ipintel.csv",)),
)
IPINTEL_PACK = Pack("ipintel", "ipintel_", "valkyrie_ir.ipintel", tuple(s.name for s in IPINTEL_SOURCE_TYPES))

# ----- Microsoft 365 --------------------------------------------------------------------------------------------
# The source types of the Microsoft 365 packs (table prefix m365_), by the --source values of the v0.3.0 design
# (.v030-design/DESIGN.md section 5.1): every name, registered or not. Every one of them is registered
# (M365_SOURCE_TYPES); a name listed here and not registered would be a name only, which intake does not accept.
# Entries of these source types alone give a case's default incident window (valkyrie_ir.coverage.case_window,
# through m365_source_names).
M365_SOURCE_TYPE_NAMES = ("m365-ual", "entra-signins", "entra-audit", "exo-message-trace", "m365-snapshot")
M365_SOURCE_TYPES = (
    SourceType("m365-ual", "valkyrie_ir.m365.pack", False, True, False, False,
               "Unified Audit Log: Search-UnifiedAuditLog output saved as CSV (AuditData with ResultIndex and "
               "ResultCount), with --shape a Purview portal CSV export, a Management Activity API content blob "
               "(a JSON array of audit records), or the records of a Graph auditLogQuery (list response bodies of "
               "auditLogRecord objects, with --query-object for the query object) (plain or .gz)",
               ("encoding", *_WINDOW), pack="m365", store_schema=3,
               shapes=("ual.purview_csv", "ual.sual_csv", "ual.mgmt_api_json", "ual.auditlogquery_json")),
    SourceType("entra-signins", "valkyrie_ir.m365.pack", False, True, False, False,
               "Entra ID sign-ins: Microsoft Graph signIns list responses (v1.0 or beta), one response body or one per "
               "line (plain or .gz)",
               ("encoding", *_WINDOW), pack="m365", store_schema=3, shapes=("signin.graph_v1", "signin.graph_beta")),
    SourceType("entra-audit", "valkyrie_ir.m365.pack", False, True, False, False,
               "Entra ID directory audit: Microsoft Graph directoryAudits list responses (v1.0 or beta), one response "
               "body or one per line (plain or .gz)",
               ("encoding", *_WINDOW), pack="m365", store_schema=3, shapes=("diraudit.graph_v1", "diraudit.graph_beta")),
    SourceType("exo-message-trace", "valkyrie_ir.m365.pack", False, True, False, False,
               "Exchange Online message trace: the EAC Enhanced summary report CSV (Get-MessageTraceV2 and "
               "Get-MessageTraceDetailV2 output and the Summary and Extended reports have no parser) (plain or .gz)",
               ("encoding", "assume_tz", *_WINDOW), pack="m365", store_schema=3, shapes=("trace.eac_enhanced_csv",)),
    SourceType("m365-snapshot", "valkyrie_ir.m365.pack", False, False, False, False,
               "Microsoft 365 coverage-input snapshot: one saved Microsoft Graph response (subscribedSkus, users with "
               "assignedLicenses, organization, domains) with its request line, or one Exchange Online PowerShell "
               "output (Get-AdminAuditLogConfig, Get-OrganizationConfig, Get-Mailbox) saved with ConvertTo-Json or Export-Csv with its command "
               "line (plain or .gz)",
               ("encoding",), pack="m365", store_schema=3,
               shapes=("snapshot.graph_json", "snapshot.powershell_json", "snapshot.powershell_csv")),
)
M365_PACK = Pack("m365", "m365_", "valkyrie_ir.m365.pack", tuple(s.name for s in M365_SOURCE_TYPES),
                 catalog_module="valkyrie_ir.m365.catalog")

# ----- the registry ---------------------------------------------------------------------------------------------
# Every source type, and every pack in pack order (the order of analysis, reports and catalog_modules).
SOURCE_TYPES: tuple[SourceType, ...] = SENDGRID_SOURCE_TYPES + IPINTEL_SOURCE_TYPES + M365_SOURCE_TYPES
PACKS: tuple[Pack, ...] = (
    Pack("sendgrid", "sg_", "valkyrie_ir.sendgrid.sources", tuple(s.name for s in SENDGRID_SOURCE_TYPES)),
    IPINTEL_PACK,
    M365_PACK,
)


def problems(packs=None, source_types=None) -> list[str]:
    """What is wrong with a registry (by default this one): two packs with one ID, a table prefix that two packs use
    (or one that starts another), a source type declared twice, a source type whose pack is missing or that its pack
    does not list, and a pack that lists a source type not declared with it."""
    packs = PACKS if packs is None else packs
    source_types = SOURCE_TYPES if source_types is None else source_types
    out: list[str] = []
    ids = [p.pack_id for p in packs]
    for i in sorted({x for x in ids if ids.count(x) > 1}):
        out.append(f"pack {i!r} is declared more than once")
    for a in range(len(packs)):
        if not packs[a].prefix:
            out.append(f"pack {packs[a].pack_id!r} has no table prefix")
        for b in range(a + 1, len(packs)):
            pa, pb = packs[a].prefix, packs[b].prefix
            if pa and pb and (pa.startswith(pb) or pb.startswith(pa)):
                out.append(f"packs {packs[a].pack_id!r} and {packs[b].pack_id!r} use one table prefix "
                           f"({pa!r}, {pb!r})")
    names = [s.name for s in source_types]
    for n in sorted({x for x in names if names.count(x) > 1}):
        out.append(f"source type {n!r} is declared more than once")
    by_id = {p.pack_id: p for p in packs}
    for s in source_types:
        p = by_id.get(s.pack)
        if p is None:
            out.append(f"source type {s.name!r} names pack {s.pack!r}, which is not declared")
        elif s.name not in p.source_types:
            out.append(f"source type {s.name!r} is not listed by its pack {s.pack!r}")
    declared = {s.name: s.pack for s in source_types}
    for p in packs:
        for n in p.source_types:
            if declared.get(n, None) != p.pack_id:
                out.append(f"pack {p.pack_id!r} lists source type {n!r}, which is not declared with it")
    return out


_PROBLEMS = problems()
if _PROBLEMS:   # pragma: no cover - the drift test keeps this empty
    raise ValueError("the source-type registry is inconsistent: " + "; ".join(_PROBLEMS))


def m365_source_names() -> tuple[str, ...]:
    """The Microsoft 365 source type names: those the m365 pack registers, then the names of
    M365_SOURCE_TYPE_NAMES no pack registers yet."""
    registered = tuple(s.name for s in declared("m365"))
    return registered + tuple(n for n in M365_SOURCE_TYPE_NAMES if n not in registered)


def declared(pack_id: str) -> tuple[SourceType, ...]:
    """The source types declared with pack ``pack_id``, in its order."""
    by_name = {s.name: s for s in SOURCE_TYPES if s.pack == pack_id}
    p = next((p for p in PACKS if p.pack_id == pack_id), None)
    return tuple(by_name[n] for n in p.source_types) if p else ()


def catalog_modules() -> tuple[str, ...]:
    """The catalog module of every pack that has one, in pack order (catalog.SOURCE_PACKS)."""
    return tuple(p.catalog_module for p in PACKS if p.catalog_module)


def pack_module(pack: Pack):
    return importlib.import_module(pack.module)


def _interfaces() -> list:
    return [pack_module(p) for p in PACKS]


def source_names() -> tuple[str, ...]:
    """Every source type name that a pack registers."""
    out: list[str] = []
    for mod in _interfaces():
        out.extend(n for n in mod.names() if n not in out)
    return tuple(out)


def source_type(name: str) -> SourceType | None:
    """The source type ``name``, or None when no pack registers it."""
    for mod in _interfaces():
        s = mod.get(name)
        if s is not None:
            return s
    return None


def pack_of(name: str) -> Pack | None:
    """The pack whose interface module registers source type ``name``, or None."""
    for p in PACKS:
        if pack_module(p).get(name) is not None:
            return p
    return None


def store_schema(name) -> int | None:
    """The store schema of source type ``name``: the highest ``store_schema`` this version reads for its entries,
    or None when no pack registers it."""
    s = source_type(name) if isinstance(name, str) else None
    return None if s is None else s.store_schema


def tables() -> tuple[str, ...]:
    """Every store table a pack creates, in pack order."""
    out: list[str] = []
    for mod in _interfaces():
        out.extend(t for t in mod.tables() if t not in out)
    return tuple(out)


def schema() -> str:
    """The CREATE TABLE statements of every pack's tables."""
    return "\n".join(s for s in (mod.schema() for mod in _interfaces()) if s)


def tables_written(name: str) -> tuple[str, ...]:
    """The store tables the intake of source type ``name`` writes rows to (none for a name no pack registers)."""
    for mod in _interfaces():
        if mod.get(name) is not None:
            return tuple(mod.tables_written(name))
    return ()
