"""Coverage-input snapshots of ``--source m365-snapshot`` (design section 6.8; Q2: only these kinds in v0.3.0): one
saved response or cmdlet output per file, with its request or command line.

**Kinds** (KINDS, valkyrie_ir.snapshots.SnapshotKind):

- ``graph.subscribed_skus``: a Microsoft Graph ``GET /subscribedSkus`` list body (SUBSCRIBEDSKU_URL): each
  ``subscribedSku`` keyed by ``skuId``, with ``skuPartNumber``, ``capabilityStatus``, ``appliesTo`` and
  ``servicePlans`` (``servicePlanId``, ``servicePlanName``, ``provisioningStatus``, ``appliesTo``; SERVICEPLANINFO_URL).
- ``graph.user_licenses``: a ``GET /users`` list body, keyed by ``id``, with ``userPrincipalName`` and
  ``assignedLicenses`` (``skuId``, ``disabledPlans``). The user page says ``assignedLicenses`` is "Returned only on
  $select", so a user object without the key has licenses that are ``not_in_export``, never none.
- ``graph.organization``: a ``GET /organization`` list body, keyed by ``id`` ("The tenant ID"), with
  ``verifiedDomains``, ``tenantType`` and ``displayName``. Its ``id`` is the entry's tenant ID, checked against the
  case's tenant as every Microsoft 365 file is (valkyrie_ir.m365.tenant).
- ``graph.domains``: a ``GET /domains`` list body, keyed by ``id`` (the domain's name), with
  ``authenticationType`` (``Managed`` or ``Federated``), ``isVerified``, ``isDefault``, ``isInitial`` and ``isRoot``.
- ``exo.admin_audit_log_config``: ``Get-AdminAuditLogConfig`` output with ``UnifiedAuditLogIngestionEnabled``, the
  property the auditing pages name. One object, keyed ``organization``.
- ``exo.organization_config``: ``Get-OrganizationConfig`` output with ``AuditDisabled``, the property the mailbox
  auditing page names ("The value False indicates that mailbox auditing on by default is turned on for the
  organization"; ``Set-OrganizationConfig -AuditDisabled $true`` turns it off, and from that time "no mailbox actions are
  audited, even if mailbox auditing is enabled on a mailbox"). One object, keyed ``organization``.
- ``exo.mailbox_audit``: ``Get-Mailbox`` output with the audit properties the mailbox auditing pages name
  (``AuditEnabled``, ``DefaultAuditSet``, ``AuditOwner``, ``AuditDelegate``, ``AuditAdmin``), ``RecipientTypeDetails``
  and ``ExchangeGuid``, keyed by ``ExchangeGuid`` (else ``Identity``, else ``Name``).

The Graph kinds are schema-derived from the resource pages and the ``$metadata`` of microsoftgraph/msgraph-metadata
at commit 06a4f0c (property names only). The two cmdlets' output has no format on any Microsoft page: a file is read
as ``ConvertTo-Json`` output (one object, or an array of objects: ``snapshot.powershell_json``) or ``Export-Csv``
output (a header of property names, a first ``#TYPE`` line skipped: ``snapshot.powershell_csv``), with the property
names the pages name (assumption, marked in shapes.json). A value that is a .NET type name where a value was
expected (``System.Object[]``, ``Microsoft.Exchange...``: what Export-Csv writes for a list, and ConvertTo-Json past
its depth) is ``serialization_damaged``; a number where the pages name words (an enum serialized as its number) is
``unparseable``.

**Which kind a file is.** A Graph body names its resource in ``@odata.context`` and the request line
(``--request``) names it in its path; a cmdlet output is read only with its command line (``--command``), whose first
word names the cmdlet. Sources that disagree, or none, refuse the file.

**Completeness** of the kind in the file (``completeness``; valkyrie_ir.snapshots states): a Graph list by its paging
check (valkyrie_ir.m365.graph.decide: ``capped`` is ``incomplete``, ``not_capped`` is ``complete``, every other file
``not_evaluable``); ``Get-AdminAuditLogConfig`` is ``complete`` with exactly one object; ``Get-Mailbox`` is
``complete`` only when the command line is exactly ``Get-Mailbox -ResultSize Unlimited`` (an allowlist: an identity,
a filter, a switch or an abbreviated parameter may narrow the mailboxes, and the Get-Mailbox page gives ``Default
value: None`` for ``-ResultSize`` and no number); later pipeline stages keep every object only when they are
``ConvertTo-Json``, ``Export-Csv`` or ``Select-Object`` with property names (``parse_command``). A Graph list whose
request line holds a query parameter other than ``$select`` (``$filter``, ``$search``, ``$top``) is ``not_evaluable``.
A file declared part of a larger export (``--part-of``) is ``not_evaluable``.

**What the cmdlets can show** (valkyrie_ir.m365.licenses reads them): ``UnifiedAuditLogIngestionEnabled`` True means
auditing was on at collection; False means it was off at collection only when the analyst states that the output was
saved in Exchange Online PowerShell (``--powershell-session exchange-online``, recorded as stated by the analyst), since
in Security & Compliance PowerShell the property "is always False" and the file does not show which session wrote it.
``AuditDisabled`` False means mailbox auditing on by default was on at collection, True that it was off; neither says
since when. ``AuditEnabled`` True never shows that ``Set-Mailbox -AuditEnabled $true`` was run on the mailbox: with
mailbox auditing on by default "the AuditEnabled property returned by the Get-Mailbox cmdlet always displays True", and
with it off "setting the AuditEnabled property on a new or existing mailbox to True is ignored" (AUDIT_MAILBOXES_URL).

**Identity observations**: a user's ``id`` (``object_id``) and ``userPrincipalName`` (``upn``), and a mailbox's
``ExchangeGuid`` (``mailbox_guid``), role ``target``, of the record table ``m365_snap_object``.

Pure Python: no DuckDB. Messages name lines, objects and keys, never a value from the file.
"""

import csv
import hashlib
import json
import re
from dataclasses import dataclass, field

from valkyrie_ir import fields, identity, jsonread, snapshots, textio

SOURCE = "m365-snapshot"
RESPONSE_TABLE = "m365_snap_response"
OBJECT_TABLE = "m365_snap_object"
REJECT_TABLE = "m365_snap_reject"
SCHEMA = """
CREATE TABLE IF NOT EXISTS m365_snap_response (
    evidence_id         INTEGER NOT NULL,
    response_index      INTEGER NOT NULL,   -- 1 for the first response body of the file
    line                BIGINT  NOT NULL,   -- the line it starts on
    kind                VARCHAR NOT NULL,   -- the snapshot kind (valkyrie_ir.m365.snapshot.KINDS)
    shape               VARCHAR NOT NULL,
    request_line        VARCHAR,            -- the request or command line as recorded (addresses masked)
    api_version         VARCHAR,            -- v1.0 or beta for a Graph response
    odata_context       VARCHAR,
    next_link           BOOLEAN NOT NULL,   -- whether the body holds @odata.nextLink
    objects             BIGINT  NOT NULL    -- the elements of its value array, or the objects of the cmdlet output
);
CREATE TABLE IF NOT EXISTS m365_snap_object (
    evidence_id         INTEGER NOT NULL,
    ordinal             BIGINT  NOT NULL,
    record_id           VARCHAR NOT NULL,
    row_sha256          VARCHAR NOT NULL,   -- SHA-256 of raw
    line                BIGINT  NOT NULL,
    response_index      INTEGER NOT NULL,
    kind                VARCHAR NOT NULL,
    object_key          VARCHAR NOT NULL,   -- what identifies the object within its kind
    time_basis          VARCHAR NOT NULL,   -- 'time unknown': the kinds carry no time of their own
    attrs               JSON    NOT NULL,   -- the properties read, as written
    raw                 JSON    NOT NULL    -- the object as parsed (a CSV row: its cells by column name)
);
CREATE TABLE IF NOT EXISTS m365_snap_reject (
    evidence_id         INTEGER NOT NULL,
    ordinal             BIGINT  NOT NULL,   -- the reject's number in the file, from 1
    line                BIGINT  NOT NULL,
    response_index      INTEGER NOT NULL,
    kind                VARCHAR NOT NULL,
    reason              VARCHAR NOT NULL,
    raw                 JSON    NOT NULL
);
"""
GRAPH_SHAPE, PS_JSON, PS_CSV = "snapshot.graph_json", "snapshot.powershell_json", "snapshot.powershell_csv"
SHAPES = (GRAPH_SHAPE, PS_JSON, PS_CSV)
SHAPE_VERSION = 1
STATED = "stated by analyst, not reproduced"
RECOGNIZED = "recognized"
SUBSCRIBEDSKU_URL = "https://learn.microsoft.com/graph/api/resources/subscribedsku?view=graph-rest-1.0"
SERVICEPLANINFO_URL = "https://learn.microsoft.com/graph/api/resources/serviceplaninfo?view=graph-rest-1.0"
AUDIT_MAILBOXES_URL = "https://learn.microsoft.com/purview/audit-mailboxes"
AUDIT_ENABLE_URL = "https://learn.microsoft.com/purview/audit-log-enable-disable"

SKUS, USERS, ORG, DOMAINS = "graph.subscribed_skus", "graph.user_licenses", "graph.organization", "graph.domains"
AALC, MAILBOX, ORGCFG = "exo.admin_audit_log_config", "exo.mailbox_audit", "exo.organization_config"
# The one-object cmdlet kinds: keyed "organization", complete with exactly one object
ONE_OBJECT = (AALC, ORGCFG)
# The PowerShell session a cmdlet output was saved from, as the analyst states it (--powershell-session)
SESSIONS = {"exchange-online": "Exchange Online PowerShell", "security-compliance": "Security & Compliance PowerShell"}
# The Graph resource each Graph kind is read from (the path of its list request)
GRAPH_KINDS = {"subscribedskus": SKUS, "users": USERS, "organization": ORG, "domains": DOMAINS}
CMDLETS = {"get-adminauditlogconfig": AALC, "get-mailbox": MAILBOX, "get-organizationconfig": ORGCFG}
_GUID = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
_TYPE_NAME = re.compile(r"^(System|Microsoft)\.[A-Za-z0-9_.`+]+(\[[^\]]*\])*$")

F = fields.FieldSpec
# The properties read of each kind: (field name, property, kind of value). bool: true or false; text; list; object;
# guid
PROPS = {
    SKUS: (("skus_sku_id", "skuId", "guid"), ("skus_sku_part_number", "skuPartNumber", "text"),
           ("skus_capability_status", "capabilityStatus", "text"), ("skus_applies_to", "appliesTo", "text"),
           ("skus_service_plans", "servicePlans", "list")),
    USERS: (("users_id", "id", "guid"), ("users_user_principal_name", "userPrincipalName", "text"),
            ("users_assigned_licenses", "assignedLicenses", "list")),
    ORG: (("org_id", "id", "guid"), ("org_verified_domains", "verifiedDomains", "list"),
          ("org_tenant_type", "tenantType", "text"), ("org_display_name", "displayName", "text")),
    DOMAINS: (("domains_id", "id", "text"), ("domains_authentication_type", "authenticationType", "text"),
              ("domains_is_verified", "isVerified", "bool"), ("domains_is_default", "isDefault", "bool"),
              ("domains_is_initial", "isInitial", "bool"), ("domains_is_root", "isRoot", "bool")),
    AALC: (("aalc_unified_audit_log_ingestion_enabled", "UnifiedAuditLogIngestionEnabled", "bool"),),
    ORGCFG: (("orgcfg_audit_disabled", "AuditDisabled", "bool"),),
    MAILBOX: (("mbx_exchange_guid", "ExchangeGuid", "guid"), ("mbx_audit_enabled", "AuditEnabled", "bool"),
              ("mbx_default_audit_set", "DefaultAuditSet", "words"), ("mbx_audit_owner", "AuditOwner", "words"),
              ("mbx_audit_delegate", "AuditDelegate", "words"), ("mbx_audit_admin", "AuditAdmin", "words"),
              ("mbx_recipient_type_details", "RecipientTypeDetails", "text"), ("mbx_identity", "Identity", "text"),
              ("mbx_name", "Name", "text")),
}
# The properties that hold personal data: read only by the restricted folder
PERSONAL = {USERS: ("userPrincipalName",), MAILBOX: ("Identity", "Name"), ORG: ("displayName",)}
KEY_PROPS = {SKUS: ("skuId",), USERS: ("id",), ORG: ("id",), DOMAINS: ("id",), AALC: (), ORGCFG: (), MAILBOX: ("ExchangeGuid",
                                                                                                    "Identity", "Name")}


class SnapshotError(ValueError):
    """A file this reader refuses; the message says where and why, never a value from the file."""


@dataclass
class Command:
    """A cmdlet command line as the analyst recorded it (--command). ``whole``: the command line is one this version
    reads as returning every object of the cmdlet (WHOLE_STAGES); ``why`` says why not."""
    cmdlet: str
    kind: str
    words: list
    whole: bool
    why: str


# The pipeline stages after the cmdlet that keep every object it returns: saving it (ConvertTo-Json, Export-Csv
# without -Append) and choosing properties by name (Select-Object with names or -Property only). Any other stage
# (Where-Object, Select-Object -First, a script block) may drop objects.
WHOLE_STAGES = ("convertto-json", "export-csv", "select-object")


def _stage_keeps_all(words: list) -> bool:
    name, args = words[0].lower(), [w.lower() for w in words[1:]]
    if name not in WHOLE_STAGES:
        return False
    if name == "export-csv":
        return not any(a.startswith("-a") and "-append".startswith(a.split(":", 1)[0]) for a in args)
    if name == "select-object":
        return all(not a.startswith("-") or a == "-property" for a in args) and not any(c in "".join(args)
                                                                                         for c in "{}@$(")
    return True


def parse_command(text) -> Command:
    """The cmdlet and parameters of a command line; raises SnapshotError for one this version does not read. Cmdlet
    and parameter names are compared without regard to letter case (assumption: PowerShell's own rule, on no page
    checked here). ``Get-Mailbox`` returns every mailbox only as exactly ``Get-Mailbox -ResultSize Unlimited``
    followed by stages of WHOLE_STAGES: an allowlist, so that an identity, a filter, a switch such as
    ``-InactiveMailboxOnly`` or ``-Archive``, an abbreviated parameter or a later filtering stage never reads as
    every mailbox."""
    if not isinstance(text, str) or not text.strip() or len(text) > 8192 or any(not c.isprintable() for c in text):
        raise SnapshotError("--command: a command line of printable characters, at most 8,192 of them")
    stages = [s.split() for s in text.split("|")]
    words = stages[0]
    kind = CMDLETS.get(words[0].lower()) if words else None
    if kind is None:
        raise SnapshotError(f"--command: the command line's first word is not a cmdlet this version reads "
                            f"({', '.join(sorted(CMDLETS))}, letter case aside)")
    later_ok = all(s and _stage_keeps_all(s) for s in stages[1:])
    if kind == MAILBOX:
        args = [w.lower().strip("'\"") for w in words[1:]]
        if args != ["-resultsize", "unlimited"]:
            return Command(words[0], kind, words, False,
                           "the command line is not exactly Get-Mailbox -ResultSize Unlimited (an identity, a filter, "
                           "a switch or another parameter may narrow the mailboxes, and without -ResultSize Unlimited "
                           "the Get-Mailbox page states no number its default returns)")
    if not later_ok:
        return Command(words[0], kind, words, False, "a later stage of the pipeline may drop objects (only "
                                                     "ConvertTo-Json, Export-Csv and Select-Object with property "
                                                     "names keep every object)")
    return Command(words[0], kind, words, True, "")


def kind_of_resource(resource: str | None) -> str | None:
    return GRAPH_KINDS.get((resource or "").strip("/").lower())


def _kind_spec(kind: str) -> snapshots.SnapshotKind:
    return KINDS[kind]


def _rule(responses: list[dict]) -> tuple[str, str]:
    """The completeness of a kind in one snapshot, from its responses (each file's own state): complete only when
    every file is complete; incomplete when one is; else not_evaluable."""
    states = [r.get("completeness") for r in responses]
    reasons = "; ".join(dict.fromkeys(r.get("completeness_reason") or "" for r in responses if r.get("completeness")
                                      != snapshots.COMPLETE))
    if states and all(s == snapshots.COMPLETE for s in states):
        return snapshots.COMPLETE, "every response of the kind is complete"
    if snapshots.INCOMPLETE in states:
        return snapshots.INCOMPLETE, reasons
    return snapshots.NOT_EVALUABLE, reasons or "no completeness was recorded"


KINDS = {
    SKUS: snapshots.SnapshotKind(SKUS, ("GET /v1.0/subscribedSkus", "GET /beta/subscribedSkus"), ("skuId",), (),
                                 ("skuPartNumber", "capabilityStatus", "appliesTo", "servicePlans"), (), _rule),
    USERS: snapshots.SnapshotKind(USERS, ("GET /v1.0/users", "GET /beta/users"), ("id",), (),
                                  ("userPrincipalName", "assignedLicenses"), PERSONAL[USERS], _rule, lean=True),
    ORG: snapshots.SnapshotKind(ORG, ("GET /v1.0/organization", "GET /beta/organization"), ("id",), (),
                                ("verifiedDomains", "tenantType"), PERSONAL[ORG], _rule),
    DOMAINS: snapshots.SnapshotKind(DOMAINS, ("GET /v1.0/domains", "GET /beta/domains"), ("id",), (),
                                    ("authenticationType", "isVerified", "isDefault", "isInitial", "isRoot"), (),
                                    _rule),
    AALC: snapshots.SnapshotKind(AALC, ("Get-AdminAuditLogConfig",), ("organization",), (),
                                 ("UnifiedAuditLogIngestionEnabled",), (), _rule),
    ORGCFG: snapshots.SnapshotKind(ORGCFG, ("Get-OrganizationConfig",), ("organization",), (), ("AuditDisabled",), (),
                                   _rule),
    MAILBOX: snapshots.SnapshotKind(MAILBOX, ("Get-Mailbox",), ("ExchangeGuid",), (),
                                    ("AuditEnabled", "DefaultAuditSet", "AuditOwner", "AuditDelegate", "AuditAdmin",
                                     "RecipientTypeDetails"), PERSONAL[MAILBOX], _rule, lean=True),
}
FIELD_MAPS = {k: fields.FieldMap(f"snapshot.{k.split('.', 1)[1]}", tuple(
    F(name, prop, "other") for name, prop, _ in PROPS[k])).check() for k in PROPS}


@dataclass
class Obj:
    line: int
    response_index: int
    key: str | None
    attrs: dict
    raw: object
    states: dict
    reject: str | None = None
    observations: list = field(default_factory=list)


@dataclass
class Read:
    shape: str
    kind: str
    collector_basis: str
    layout: str
    responses: list
    objects: list            # (line, response index, value, reject reason or None)
    api_version: str | None = None
    kind_basis: str = ""
    completeness: str = snapshots.NOT_EVALUABLE
    completeness_reason: str = ""
    cap: dict | None = None
    decoding: object = None
    type_line: bool = False
    tenant_counts: dict = field(default_factory=dict)
    keys_not_in_schema: int = 0


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_id(evidence_sha256: str, ordinal: int) -> str:
    return hashlib.sha256(f"{evidence_sha256}:{ordinal}".encode()).hexdigest()


def row_sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _state(value, kind: str, source: str) -> str:
    """The field state of one property value (module docstring)."""
    st = fields.classify(value, source=source)
    if st != "populated":
        return st
    if isinstance(value, str) and _TYPE_NAME.fullmatch(value.strip()):
        return "serialization_damaged"
    if kind == "bool":
        if isinstance(value, bool) or (source == "csv" and value in ("True", "False")):
            return "populated"
        return "unparseable"
    if kind == "guid":
        return "populated" if isinstance(value, str) and _GUID.fullmatch(value) else "unparseable"
    if kind == "list":
        return "populated" if isinstance(value, list) else "unparseable"
    if kind == "text":
        return "populated" if isinstance(value, str) else "unparseable"
    if kind == "words":   # a list of names or one name; a number is an enum written as its number
        if isinstance(value, str) or (isinstance(value, list) and all(isinstance(x, str) for x in value)):
            return "populated"
        return "unparseable"
    return "populated"


def bool_value(value) -> bool | None:
    """True or False as JSON or Export-Csv writes it, else None."""
    if isinstance(value, bool):
        return value
    if value in ("True", "False"):
        return value == "True"
    return None


def derive(kind: str, obj, source: str, rid: str, synthetic: bool = False) -> Obj:
    """The key, attributes, field states and identity observations of one object of a kind."""
    if not isinstance(obj, dict):
        return Obj(0, 0, None, {}, obj, {}, reject="not a JSON object")
    states, attrs = {}, {}
    for name, prop, vk in PROPS[kind]:
        v = obj.get(prop, fields.MISSING)
        states[name] = _state(v, vk, source)
        if v is not fields.MISSING:
            attrs[prop] = v
    key = None
    if kind in ONE_OBJECT:
        key = "organization"
    else:
        for prop in KEY_PROPS[kind]:
            name = next(n for n, p, _ in PROPS[kind] if p == prop)
            if states[name] == "populated":
                key = obj[prop].lower() if prop in ("id", "skuId", "ExchangeGuid") and _GUID.fullmatch(obj[prop]) \
                    else obj[prop]
                break
    o = Obj(0, 0, key, attrs, obj, states)
    if key is None:
        o.reject = f"no {', '.join(KEY_PROPS[kind])} that identifies the object"
        return o
    O = identity.Observation
    if kind == USERS:
        if states["users_id"] == "populated":
            o.observations.append(O(OBJECT_TABLE, rid, "users_id", "object_id", obj["id"], "target", "user",
                                    synthetic).check())
        if states["users_user_principal_name"] == "populated" and obj["userPrincipalName"].strip():
            o.observations.append(O(OBJECT_TABLE, rid, "users_user_principal_name", "upn", obj["userPrincipalName"],
                                    "target", "user", synthetic).check())
    elif kind == MAILBOX and states["mbx_exchange_guid"] == "populated":
        o.observations.append(O(OBJECT_TABLE, rid, "mbx_exchange_guid", "mailbox_guid", obj["ExchangeGuid"], "target",
                                "mailbox", synthetic).check())
    return o


# ----- reading a file ---------------------------------------------------------------------------------------------

def _text(chunks, encoding):
    d = textio.Decoding()
    try:
        return "".join(textio.decode_lines(chunks, encoding, decoding=d)), d
    except textio.TextError as e:
        raise SnapshotError(str(e)) from None


def read(chunks, *, encoding=None, stated_shape=None, request=None, command=None, part_of=None) -> Read:
    """Read one snapshot file whole (module docstring); raises SnapshotError for a file that is refused.
    ``request`` is a parsed request line (valkyrie_ir.m365.graph.Request), ``command`` a Command."""
    from valkyrie_ir.m365 import graph
    if request is not None and command is not None:
        raise SnapshotError("--request and --command both given: a file holds one Graph response or one cmdlet output")
    text, dec = _text(chunks, encoding)
    lead = text.lstrip(" \t\r\n\ufeff")[:1]
    if command is None:
        if stated_shape in (PS_JSON, PS_CSV):
            raise SnapshotError(f"--shape {stated_shape} is cmdlet output, which is read only with its command line "
                                f"(--command)")
        if lead != "{":
            raise SnapshotError("the file is not a Microsoft Graph response body, and no command line is recorded "
                                "(--command): a cmdlet output is read only with the command line that wrote it")
        return _read_graph(text, dec, request, part_of, graph)
    if stated_shape == GRAPH_SHAPE:
        raise SnapshotError(f"--shape {GRAPH_SHAPE} is a Graph response, and --command names a cmdlet")
    if lead in ("[", "{"):
        if stated_shape == PS_CSV:
            raise SnapshotError(f"--shape {PS_CSV} was given, and the file holds JSON")
        return _read_ps_json(text, dec, command, part_of)
    if stated_shape == PS_JSON:
        raise SnapshotError(f"--shape {PS_JSON} was given, and the file does not hold JSON")
    return _read_ps_csv(text, dec, command, part_of)


def _read_graph(text, dec, request, part_of, graph) -> Read:
    try:
        layout, pages = graph.read_pages(text)
    except graph.GraphError as e:
        raise SnapshotError(f"{e}; a Graph snapshot is a list response body of subscribedSkus, users, organization "
                            f"or domains") from None
    found = {}
    if request is not None:
        k = kind_of_resource(request.resource)
        if k is None:
            raise SnapshotError("--request names a resource that is not a snapshot kind of this version "
                                "(subscribedSkus, users, organization, domains)")
        found["request_line"] = (k, request.version)
    ctx_kinds = set()
    for p in pages:
        if p.context is None:
            continue
        c = graph.parse_context(p.context)
        k = kind_of_resource(c.resource) if c is not None else None
        if k is None:
            raise SnapshotError(f"response body {p.number} (line {p.line}): @odata.context does not name the "
                                f"metadata of subscribedSkus, users, organization or domains")
        ctx_kinds.add((k, c.version))
    if len(ctx_kinds) > 1:
        raise SnapshotError("the response bodies name different resources or API versions in @odata.context")
    if ctx_kinds:
        found["odata_context"] = ctx_kinds.pop()
    if not found:
        raise SnapshotError("which list the file holds cannot be told: no @odata.context and no request line "
                            "(--request)")
    if len({v for v in found.values()}) > 1:
        raise SnapshotError("the request line (--request) and @odata.context name different lists or API versions")
    basis = "odata_context" if "odata_context" in found else "request_line"
    kind, version = found[basis]
    cap = graph.decide(pages, request=request, part_of=part_of)
    state = {"capped": snapshots.INCOMPLETE, "not_capped": snapshots.COMPLETE}.get(cap["cap_state"],
                                                                                  snapshots.NOT_EVALUABLE)
    why = "; ".join(cap["cap_basis"])
    narrowing = sorted(k for k in (request.query if request is not None else {})
                       if k.lower() not in ("$select", "$skiptoken", "$skip"))
    if narrowing and state == snapshots.COMPLETE:   # $filter, $search, $top and the like may leave objects out
        state, why = snapshots.NOT_EVALUABLE, (f"the request line holds {', '.join(narrowing)}, which may leave "
                                               f"objects of the list out; only $select keeps every object")
    r = Read(GRAPH_SHAPE, kind, RECOGNIZED, layout, [], [], api_version=version, kind_basis=basis,
             completeness=state, completeness_reason=why, cap=cap, decoding=dec)
    for p in pages:
        r.responses.append({"response_index": p.number, "line": p.line, "context": p.context,
                            "next_link": p.next_link, "objects": len(p.values)})
        for v in p.values:
            r.objects.append((p.line, p.number, v, None))
    return r


def _ps_completeness(kind: str, n: int, command: Command, part_of) -> tuple[str, str]:
    if part_of is not None:
        return snapshots.NOT_EVALUABLE, "the file is declared as part of a larger export (--part-of)"
    if kind in ONE_OBJECT:
        if n == 1 and command.whole:
            return snapshots.COMPLETE, f"one {command.cmdlet} object"
        return snapshots.NOT_EVALUABLE, (command.why if n == 1 else
                                         f"{n:,} objects where {command.cmdlet} returns one")
    if not command.whole:
        return snapshots.NOT_EVALUABLE, command.why
    return snapshots.COMPLETE, "Get-Mailbox -ResultSize Unlimited, saved without a stage that drops objects"


def _read_ps_json(text, dec, command: Command, part_of) -> Read:
    try:
        res = jsonread.read_document(text)
    except jsonread.DocumentError as e:
        raise SnapshotError(str(e)) from None
    if res.layout != "array" and isinstance(res.records[0].value, dict) and "value" in res.records[0].value \
            and any(k.startswith("@odata.") for k in res.records[0].value):
        raise SnapshotError("the file holds a Microsoft Graph response body, and --command names a cmdlet")
    st, why = _ps_completeness(command.kind, len(res.records), command, part_of)
    r = Read(PS_JSON, command.kind, STATED, res.layout, [], [], kind_basis="command_line", completeness=st,
             completeness_reason=why, decoding=dec)
    r.responses.append({"response_index": 1, "line": 1, "context": None, "next_link": False,
                        "objects": len(res.records)})
    for rec in res.records:
        r.objects.append((rec.line, 1, rec.value, None))
    return r


def _read_ps_csv(text, dec, command: Command, part_of) -> Read:
    lines = text.splitlines(keepends=True)
    start = 0
    type_line = False
    if lines and lines[0].startswith("#TYPE"):
        type_line, start = True, 1
    reader = csv.reader(lines[start:], strict=True)
    try:
        header = next(reader, None)
        if not header:
            raise SnapshotError("the file holds no header line")
        if len(set(header)) != len(header):
            raise SnapshotError(f"line {start + 1}: a column name is given more than once")
        rows = []
        while True:
            line = start + reader.line_num + 1
            cells = next(reader, None)
            if cells is None:
                break
            if not cells:
                continue
            if len(cells) != len(header):
                rows.append((line, {"cells": cells}, f"{len(cells):,} cell(s), the header names {len(header):,}"))
                continue
            rows.append((line, dict(zip(header, cells)), None))
    except csv.Error:
        raise SnapshotError("a row is not a CSV line (an unclosed quote or a stray quote character); the file is "
                            "not read") from None
    if not any(p in header for _, p, _ in PROPS[command.kind]):
        raise SnapshotError(f"line {start + 1}: the header names none of the properties this version reads of "
                            f"{command.cmdlet} output")
    st, why = _ps_completeness(command.kind, len(rows), command, part_of)
    r = Read(PS_CSV, command.kind, STATED, "csv", [], [], kind_basis="command_line", completeness=st,
             completeness_reason=why, decoding=dec, type_line=type_line)
    r.responses.append({"response_index": 1, "line": start + 1, "context": None, "next_link": False,
                        "objects": len(rows)})
    for line, obj, bad in rows:
        r.objects.append((line, 1, obj, bad))
    return r
