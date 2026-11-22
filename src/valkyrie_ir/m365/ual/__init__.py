"""The Unified Audit Log (UAL) shapes of ``--source m365-ual``: recognition, reading and the columns, field states
and identity observations of each record.

**Shapes read** (SHAPES; ``knowledge/m365/shapes.json`` gives each its status, ``schema-derived``):

- ``ual.sual_csv``: ``Search-UnifiedAuditLog`` output saved as CSV, recognized by an ``AuditData`` column with
  ``ResultIndex`` and ``ResultCount`` columns (the cmdlet page names both properties; the Invictus IR file holds them
  as columns [B18]). Other columns (``CreationDate``, ``UserIds``, ``Operations``, ``RecordType``, and Splunk's
  ``_raw`` and ``_indextime`` of a re-export through Splunk [B18]) are kept in ``raw`` and not mapped.
- ``ual.purview_csv``: the Purview portal's CSV export, whose ``AuditData`` column holds a JSON object [B17]. A CSV
  with ``AuditData`` but without ``ResultIndex`` and ``ResultCount`` can be this export or ``Search-UnifiedAuditLog``
  output saved with fewer columns (the export page shows both: ``CreationDate, UserIds, Operations, AuditData`` for
  the portal and ``CreationDate, UserIds, RecordType, AuditData`` for the cmdlet), and their caps differ, so such a
  file is read only when ``--shape`` states which (CsvError otherwise).

- ``ual.mgmt_api_json``: a content blob of the Office 365 Management Activity API as its "Retrieve content"
  operation returns it: "a collection of one more actions or events in JSON format", a JSON array whose elements are
  audit records of the common schema (the reference page's sample response; MGMT_REFERENCE_URL). Recognized by an
  array whose objects all hold the common-schema keys MGMT_KEYS and none an ``AuditData`` key (assumption: the page
  gives the sample, not a rule), or stated with ``--shape``. Each element is read as the ``AuditData`` object of a
  CSV row, and stored as parsed in ``raw``; an element that is not a JSON object is rejected with its line.

- ``ual.auditlogquery_json``: the records of a Microsoft Graph ``auditLogQuery`` (``microsoft.graph.security``,
  v1.0) as the List records operation returns them (``GET /security/auditLog/queries/{id}/records``; LIST_RECORDS_URL):
  Graph list response bodies (valkyrie_ir.m365.graph reads them: one body, or one per line) whose ``value`` array
  holds ``auditLogRecord`` objects (AUDITLOGRECORD_URL: ``id``, ``createdDateTime``, ``auditLogRecordType``,
  ``operation``, ``organizationId``, ``userType``, ``userId``, ``service``, ``objectId``, ``userPrincipalName``,
  ``clientIp``, ``administrativeUnits`` and ``auditData``). Recognized by an ``@odata.context`` that names the
  records of an ``auditLogQuery``, or by records that all hold ``auditData`` or the ``@odata.type`` of
  ``auditLogRecord``, or stated with ``--shape``. Each record's ``auditData`` (without its ``@odata.type``) is read as
  the ``AuditData`` object of a CSV row; the record is stored as parsed in ``raw``. The record's ``organizationId``
  is read as a tenant ID too (the tenant check sees every tenant a record names), and gives ``organization_id`` where
  ``auditData`` holds no ``OrganizationId``. The query object (``auditLogQuery``, AUDITLOGQUERY_URL) saved beside the
  records (``--query-object``) is read by read_query_object for the cap check (valkyrie_ir.m365.ual.caps).

The other JSON shapes of the design (NO_PARSER) have no parser: ``Search-UnifiedAuditLog`` output saved as JSON
(elements that hold ``AuditData``), JSON objects that are not a Graph list of ``auditLogRecord`` objects (audit records
one per line, as a SIEM re-export writes them, for example) and Microsoft-Extractor-Suite output are refused with that
reason, never read under another shape's assumptions.

**Records.** Every CSV row is one record, kept as written (``raw``: its cells by column name). Its ``AuditData`` is
parsed as JSON with valkyrie_ir.jsonread; a cell that does not parse is ``unparseable``, one that holds a PowerShell
type name (``System.Object[]`` and the like; assumption: this ``Export-Csv`` behavior is on no checked page [B17])
``serialization_damaged``, and the record is stored and counted either way, never dropped. A row with more or fewer
cells than the header cannot be read as a record and is rejected with its line (Reject). A row equal to the header
starts a new part (another export joined to the file; design section 5.3), and blank lines are counted.

**Columns** (derive) come from ``AuditData`` alone, by the common schema of the Office 365 Management Activity API
schema page (MGMT_SCHEMA_URL): ``Id``, ``RecordType``, ``CreationTime``, ``Operation``, ``OrganizationId``,
``UserType``, ``UserKey``, ``Workload``, ``ResultStatus``, ``ObjectId``, ``UserId``, ``ClientIP``,
``AppAccessContext`` (``AADSessionId``, ``ClientAppId``), the STS logon schema's ``DeviceProperties``
(``SessionId``) and ``ApplicationId``, the Azure Active Directory schema's ``Actor`` and ``Target``, and
``InternetMessageId`` and ``UserAgent`` where a record holds them at its top level. The CSV's ``CreationDate`` is
kept as written and not read: the record's time is ``CreationTime``, which the schema page states is UTC ("The date
and time in Coordinated Universal Time (UTC) when the audit log record was generated"), so a value without an offset
gets ``ts_basis`` ``utc_by_schema`` and every value ``ts_role`` ``recorded`` (the page names the time the record was
generated, not the time of the activity). A locale date such as M/D/YYYY in ``CreationDate`` [B18] is therefore
never parsed.

**Identity observations** (valkyrie_ir.identity): ``UserId`` as a UPN (the schema page: "The UPN (User Principal
Name) of the user who performed the action"; system accounts and ``app@sharepoint`` appear there too), except for
record type 40, whose UserId the page says is "always SecurityComplianceAlerts", ``UserKey``
as a PUID only for SharePoint, OneDrive and Exchange records (the page: "populated with the passport unique ID (PUID)
for events performed by users in SharePoint, OneDrive, and Exchange") and only in the form of 16 hexadecimal digits
(PUID_FORM, an assumption: the page gives no form, and those workloads also write system account names and claims
there), both of subject ``user``; every other UserKey is counted (``user_keys_not_read``); each entry of
``Actor`` and ``Target`` as its own subject, by its type (UPN, PUID, Name; the numbers 5, 3 and 1 by the enum
order the page lists, an inference [C14]); ``AppAccessContext.ClientAppId`` as the acting application. Entries of
other types (Claim, Other, SPN) are not read as identities and are counted.

Messages name lines and columns, never a cell's text, which is untrusted. Pure Python: no DuckDB.
"""

import csv
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from valkyrie_ir import fields, identity, jsonread, textio, timemodel
from valkyrie_ir.m365.ual import security

SHAPES = ("ual.purview_csv", "ual.sual_csv", "ual.mgmt_api_json", "ual.auditlogquery_json")
CSV_SHAPES = ("ual.purview_csv", "ual.sual_csv")
NO_PARSER = ("ual.sual_json", "ual.mes_csv", "ual.mes_json")
# 2 (M4 run 1): ual_id only from a populated Id; an OrganizationId or organizationId that is not a GUID is
# unparseable and names no tenant; numbers too large to be finite and integers past jsonread.MAX_INT_DIGITS make an
# AuditData cell unparseable
# 3 (M4 run 2): a record of a security record type (valkyrie_ir.m365.ual.security) also gets the field states of its
# type's schema section and the smtp_address observations of its senders and recipients; no other record changes
SHAPE_VERSION = 3
COLLECTORS = {"ual.purview_csv": "purview-portal", "ual.sual_csv": "search-unifiedauditlog",
              "ual.mgmt_api_json": "mgmt-activity-api", "ual.auditlogquery_json": "graph-auditlogquery"}
QUERY = "ual.auditlogquery_json"
AUDITLOGRECORD_URL = "https://learn.microsoft.com/graph/api/resources/security-auditlogrecord?view=graph-rest-1.0"
AUDITLOGQUERY_URL = "https://learn.microsoft.com/graph/api/resources/security-auditlogquery?view=graph-rest-1.0"
LIST_RECORDS_URL = "https://learn.microsoft.com/graph/api/security-auditlogquery-list-records?view=graph-rest-1.0"
RECORD_TYPE = "#microsoft.graph.security.auditLogRecord"
QUERY_TYPE = "#microsoft.graph.security.auditLogQuery"
# The properties of auditLogRecord and auditLogQuery as their v1.0 resource pages list them (checked 2026-11-13)
RECORD_KEYS = frozenset(("administrativeUnits", "auditData", "auditLogRecordType", "clientIp", "createdDateTime", "id",
                         "objectId", "operation", "organizationId", "service", "userId", "userPrincipalName",
                         "userType"))
QUERY_KEYS = frozenset(("administrativeUnitIdFilters", "approximateReturnedRecordCount", "displayName",
                        "filterEndDateTime", "filterStartDateTime", "id", "ipAddressFilters",
                        "isRecordCountLimitExceeded", "keywordFilter", "objectIdFilters", "operationFilters",
                        "recordCountLimit", "recordTypeFilters", "serviceFilters", "status",
                        "userPrincipalNameFilters"))
QUERY_FILTERS = ("recordTypeFilters", "serviceFilters", "operationFilters", "userPrincipalNameFilters",
                 "ipAddressFilters", "objectIdFilters", "administrativeUnitIdFilters")
# Filters whose values are not identities or addresses, kept as written; the others are counted only
QUERY_FILTERS_KEPT = ("recordTypeFilters", "serviceFilters", "operationFilters")
_RECORDS_CONTEXT = re.compile(r"^https://([A-Za-z0-9.-]+)/(v1\.0|beta)/\$metadata#security/auditLog/queries"
                              r"\('([^'/]+)'\)/records$")
_RECORDS_PATH = re.compile(r"^security/auditLog/queries/([^/]+)/records$", re.IGNORECASE)
MGMT_REFERENCE_URL = ("https://learn.microsoft.com/office/office-365-management-api/"
                      "office-365-management-activity-api-reference")
# The common-schema keys every record of a Management Activity API content blob holds (the schema page's common
# schema; the reference page's sample response)
MGMT_KEYS = ("CreationTime", "Id", "Operation", "OrganizationId", "RecordType")
RECOGNIZED = "recognized"
STATED = "stated by analyst, not reproduced"
RECORD_TABLE = "m365_ual"
MGMT_SCHEMA_URL = ("https://learn.microsoft.com/office/office-365-management-api/"
                   "office-365-management-activity-api-schema")
TS_ROLE = "recorded"
PUID_WORKLOADS = ("SharePoint", "OneDrive", "Exchange")
# The form of a PUID as UserKey is read: 16 hexadecimal digits (assumption: the schema page gives no form; other
# UserKey values of those workloads, such as system account names or claims, are not read as a PUID)
PUID_FORM = re.compile(r"^[0-9A-Fa-f]{16}$")
SERIALIZED_TYPE = re.compile(r"^System\.[A-Za-z0-9_.`]+(\[[A-Za-z0-9_.`, \[\]]*\])?$")
_TIME = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?"
                   r"(Z|[+-][0-9]{2}:[0-9]{2})?$")
# The form of a tenant ID: the schema page calls OrganizationId "The GUID for your organization's tenant"
GUID = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
_HOST_PORT = re.compile(r"^\[([0-9A-Fa-f:.]+)\](?::[0-9]{1,5})?$|^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):[0-9]{1,5}$")

# The identity types of an Actor or Target entry: as named on the schema page, and by number in the order the page
# lists them (Claim 0, Name 1, Other 2, PUID 3, SPN 4, UPN 5; an inference [C14]).
ENTRY_TYPES = {"UPN": ("upn", None), 5: ("upn", None), "PUID": ("puid", None), 3: ("puid", None),
               "Name": ("display_name", None), 1: ("display_name", None)}

F = fields.FieldSpec
FIELD_MAP = fields.FieldMap("ual.auditdata", (
    F("id", "Id", "other"),
    F("record_type", "RecordType", "other"),
    F("creation_time", "CreationTime", "time", ts_role=TS_ROLE),
    F("operation", "Operation", "other"),
    F("organization_id", "OrganizationId", "other"),
    F("user_type", "UserType", "other"),
    F("user_key", "UserKey", "identity", role="actor"),
    F("workload", "Workload", "other"),
    F("result_status", "ResultStatus", "other"),
    F("object_id", "ObjectId", "other"),
    F("user_id", "UserId", "identity", role="actor"),
    F("client_ip", "ClientIP", "ip", role="device"),
    F("aad_session_id", "AppAccessContext.AADSessionId", "other"),
    F("client_app_id", "AppAccessContext.ClientAppId", "identity", role="client_app"),
    F("application_id", "ApplicationId", "identity", role="client_app"),
    F("device_properties", "DeviceProperties", "other"),
    F("internet_message_id", "InternetMessageId", "other"),
    F("user_agent", "UserAgent", "other"),
    F("actor", "Actor", "identity", role="actor", multi=True),
    F("target", "Target", "identity", role="target", multi=True),
)).check()
# The fields the coverage model needs (design section 6.5): intake lists those that are not populated everywhere.
COVERAGE_FIELDS = ("id", "creation_time", "record_type", "operation", "organization_id", "user_id", "workload")
CSV_FIELDS = ("audit_data", "result_index", "result_count")

# The stored columns of m365_ual after the record contract, in table order, with their types.
COLUMNS = (
    ("line", "BIGINT"), ("part", "BIGINT"), ("ual_id", "VARCHAR"), ("record_type", "VARCHAR"),
    ("operation", "VARCHAR"), ("workload", "VARCHAR"), ("organization_id", "VARCHAR"),
    *timemodel.TS_COLUMNS,
    ("user_id_raw", "VARCHAR"), ("user_key", "VARCHAR"), ("user_type", "VARCHAR"), ("client_ip_raw", "VARCHAR"),
    ("client_ip", "VARCHAR"), ("object_id", "VARCHAR"), ("session_id", "VARCHAR"), ("session_basis", "VARCHAR"),
    ("internet_message_id", "VARCHAR"), ("app_id", "VARCHAR"), ("user_agent", "VARCHAR"),
    ("result_status", "VARCHAR"), ("result_index", "BIGINT"), ("result_count", "BIGINT"),
    ("audit_data_state", "VARCHAR"), ("audit_data", "JSON"), ("raw", "JSON"),
)
DERIVED = tuple(c for c, _ in COLUMNS if c not in ("line", "part", "raw"))


class CsvError(ValueError):
    """A file the UAL reader refuses; the message says where and why, never a cell's text."""


@dataclass
class Row:
    line: int                 # the physical line the row starts on (header = line 1)
    part: int                 # 1 for the first export of the file, 2 after the first repeated header, ...
    cells: dict               # column name -> cell text
    reject: tuple | None = None   # (kind, message) for a row that is not a record


@dataclass
class Derived:
    columns: dict
    states: dict                                          # field -> state, for FIELD_MAP and CSV_FIELDS
    observations: list = field(default_factory=list)      # identity.Observation
    entries_not_read: int = 0
    user_key_not_read: bool = False    # a UserKey that is not read as a PUID (another workload, or another form)
    more_records: bool | None = False   # None: an AuditSearchRequestMetadata cell that cannot be read
    other_tenant: str | None = None     # an auditLogRecord's organizationId that its auditData does not name
    tenant_unparseable: bool = False    # an OrganizationId or organizationId that is not a GUID (never a tenant ID)
    security: tuple | None = None       # (record type, keys outside its schema) of a security record type


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def row_sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def record_id(evidence_sha256: str, ordinal: int) -> str:
    return hashlib.sha256(f"{evidence_sha256}:{ordinal}".encode()).hexdigest()


# ----- recognition ---------------------------------------------------------------------------------------------

def shape_of(header: list, stated: str | None) -> tuple[str, str]:
    """(shape, collector_basis) of a CSV with this header (module docstring); raises CsvError."""
    names = set(header)
    if "AuditData" not in names:
        raise CsvError("line 1: the header has no AuditData column, so the file is not a UAL CSV export this "
                       "version reads (it reads ual.sual_csv and ual.purview_csv; localized headers are not read)")
    has_result = {"ResultIndex", "ResultCount"} <= names
    if stated is not None and stated not in CSV_SHAPES:
        raise CsvError(f"--shape {stated}: no parser in this version reads that shape for --source m365-ual "
                       f"(it reads {', '.join(SHAPES)})")
    if has_result:
        if stated == "ual.purview_csv":
            raise CsvError("--shape ual.purview_csv was given, but the header has ResultIndex and ResultCount "
                           "columns, which mark Search-UnifiedAuditLog output (ual.sual_csv)")
        return "ual.sual_csv", RECOGNIZED if stated is None else STATED
    if stated is None:
        raise CsvError("the file has an AuditData column without ResultIndex and ResultCount: a Purview portal export "
                       "and Search-UnifiedAuditLog output saved with fewer columns look alike, and their caps differ. "
                       "Give --shape ual.purview_csv or --shape ual.sual_csv")
    return stated, STATED


class JsonContent:
    """The records of a Management Activity API content blob (module docstring), read whole from byte chunks, with
    the attributes of CsvFile: ``header`` (none), ``shape``, ``collector_basis``, ``decoding``, ``blank_lines``,
    ``header_repeats``; iterate for Row objects (part 1; ``cells`` the record as parsed)."""

    def __init__(self, chunks, *, encoding: str | None, stated_shape: str | None):
        self.decoding = textio.Decoding()
        try:
            text = "".join(textio.decode_lines(chunks, encoding, decoding=self.decoding))
        except textio.TextError as e:
            raise CsvError(str(e)) from None
        if stated_shape is not None and stated_shape != "ual.mgmt_api_json":
            raise CsvError(f"the file holds JSON, and --shape {stated_shape} is a CSV shape")
        try:
            res = jsonread.read_document(text)
        except jsonread.DocumentError as e:
            raise CsvError(str(e)) from None
        if res.layout != "array":
            raise CsvError("the file holds JSON, an object, not an array of audit records; a Graph auditLogQuery records "
                           "list and the other JSON UAL shapes (" + ", ".join(NO_PARSER) + ") have no parser in this "
                           "version")
        objs = [r.value for r in res.records if isinstance(r.value, dict)]
        if any("AuditData" in o for o in objs):
            raise CsvError("the file holds JSON whose array elements hold AuditData: Search-UnifiedAuditLog output saved as JSON "
                           "(ual.sual_json), which has no parser in this version")
        lacking = sum(1 for o in objs if not all(k in o for k in MGMT_KEYS))
        if stated_shape is None and (not objs or lacking):
            raise CsvError(f"the file holds JSON: {lacking:,} of {len(objs):,} object element(s) lack a common-schema key "
                           f"({', '.join(MGMT_KEYS)}), so the array is not recognized as a Management Activity API "
                           f"content blob; give --shape ual.mgmt_api_json to read it as one")
        self.shape = "ual.mgmt_api_json"
        self.collector_basis = RECOGNIZED if stated_shape is None else STATED
        self.header = []
        self.blank_lines = 0
        self.header_repeats = 0
        self._records = res.records

    def __iter__(self):
        for r in self._records:
            if isinstance(r.value, dict):
                yield Row(r.line, 1, r.value)
            else:
                yield Row(r.line, 1, {"cells": r.value}, (NOT_OBJECT, mgmt_reject_message(r.index)))


NOT_OBJECT = "not_object"


def mgmt_reject_message(ordinal: int) -> str:
    return f"element {ordinal:,} of the array is not a JSON object"


def lead_character(head: bytes, encoding: str | None = None) -> str:
    """The first character of a file other than white space and a byte order mark, decoded from its first bytes as
    valkyrie_ir.textio decodes the file (a UTF-16 file by its mark, or by ``encoding``); "" when it cannot tell."""
    d = textio.Decoding()
    try:
        skip = textio.detect(head, encoding, d)
    except textio.TextError:
        return ""
    text = head[skip:].decode(d.encoding, "ignore")   # a character cut at the end of the bytes read is left out
    return text.lstrip(" \t\r\n\ufeff")[:1]


def looks_like_json(head: bytes, encoding: str | None = None) -> bool:
    return lead_character(head, encoding) in ("[", "{")


def looks_like_object(head: bytes, encoding: str | None = None) -> bool:
    return lead_character(head, encoding) == "{"


def records_context(text) -> tuple[str, str] | None:
    """(API version, query id) of an @odata.context that names the records of an auditLogQuery, else None."""
    m = _RECORDS_CONTEXT.fullmatch(text) if isinstance(text, str) else None
    return (m.group(2), m.group(3)) if m else None


def request_query_id(request) -> str | None:
    """The query id of a request line (valkyrie_ir.m365.graph.Request) that lists the records of an auditLogQuery;
    raises CsvError for a request line of another list."""
    m = _RECORDS_PATH.fullmatch(request.resource or "")
    if not m:
        raise CsvError("--request names another list, not the records of an auditLogQuery "
                       "(GET /security/auditLog/queries/{id}/records)")
    return m.group(1)


def query_reject_message(index: int, page: int) -> str:
    return f"element {index:,} of the value array of response body {page:,} is not a JSON object"


class GraphRecords:
    """The records of a Graph auditLogQuery records list (module docstring) from byte chunks, with the attributes of
    CsvFile and ``pages``, ``layout`` and ``query_ids`` (the query ids its @odata.context values name); iterate for
    Row objects (part 1, the line the record's body starts on; ``cells`` the record as parsed).

    **Streamed bodies** (design section 13, M5 run 5): a file of one body per line (``json_lines``) is decoded and
    parsed one body at a time as it is iterated, and a body's records are handed on before the next line is read, so
    a list of 1,000,000 records is never held whole; a file of one body is read whole, as before. After its records
    are handed on, a body's ``values`` keeps only their count (valkyrie_ir.m365.graph.Drained). The checks are the
    same as for a file read whole, made in file order: a body that does not parse, a body whose @odata.context names
    other records and a decoding error stop the read where they are met, and the checks over the whole file (one
    query id; records shown to be ``auditLogRecord`` objects) when the last body has been read. A caller stores no row
    before the iteration ends (valkyrie_ir.m365.pack.read_file runs inside intake's staging), so a file refused late
    leaves the case unchanged."""

    def __init__(self, chunks, *, encoding: str | None, stated_shape: str | None):
        from valkyrie_ir.m365 import graph
        self.decoding = textio.Decoding()
        self._stated = stated_shape
        self._raw = textio.decode_lines(chunks, encoding, decoding=self.decoding)
        head, self._filled, self._line_no = [], [], 0
        try:
            for piece in self._raw:
                head.append(piece)
                for ln in piece.splitlines():
                    self._line_no += 1
                    if ln.strip(" \t\r\n"):
                        self._filled.append((self._line_no, ln))
                if len(self._filled) >= 2:
                    break
        except textio.TextError as e:
            raise CsvError(str(e)) from None
        if stated_shape is not None and stated_shape != QUERY:
            raise CsvError(f"the file holds a JSON object, and --shape {stated_shape} is not a shape of one (a JSON "
                           f"object is read as {QUERY})")
        first = None
        if len(self._filled) > 1:
            try:
                first = jsonread.parse_value(self._filled[0][1])
            except jsonread.JsonError:
                first = None
        self.shape = QUERY
        self.collector_basis = RECOGNIZED if stated_shape is None else STATED
        self.header = []
        self.blank_lines = 0
        self.header_repeats = 0
        self.query_ids, self._versions = [], set()
        self._objs = self._marked = 0
        self.pages = []
        if isinstance(first, dict):
            self.layout = "json_lines"
            self._stream = True
            return
        self._stream = False
        try:
            text = "".join(head) + "".join(self._raw)
        except textio.TextError as e:
            raise CsvError(str(e)) from None
        try:
            self.layout, pages = graph.read_pages(text)
        except graph.GraphError as e:
            raise CsvError(self._graph_message(e)) from None
        for p in pages:
            self._context(p)
        for p in pages:
            self._count(p)
        self._whole_file()
        self.pages = pages

    @property
    def versions(self):
        return sorted(self._versions)

    @staticmethod
    def _graph_message(e) -> str:
        return (f"{e}. A JSON object is read only as a Graph auditLogQuery records list ({QUERY}); audit records one "
                f"per line (as a SIEM re-export writes them) and the JSON UAL shapes without a parser "
                f"({', '.join(NO_PARSER)}) are not read")

    def _context(self, p) -> None:
        if p.context is None:
            return
        c = records_context(p.context)
        if c is None:
            raise CsvError(f"response body {p.number} (line {p.line}): @odata.context does not name the records "
                           f"of an auditLogQuery (security/auditLog/queries('ID')/records), so the body is not "
                           f"read as {QUERY}")
        self._versions.add(c[0])
        if c[1] not in self.query_ids:
            self.query_ids.append(c[1])

    def _count(self, p) -> None:
        objs = [r for r in p.values if isinstance(r, dict)]
        self._objs += len(objs)
        self._marked += sum(1 for r in objs if "auditData" in r or r.get("@odata.type") == RECORD_TYPE)

    def _whole_file(self) -> None:
        if len(self.query_ids) > 1:
            raise CsvError(f"the response bodies name {len(self.query_ids):,} different auditLogQuery ids in "
                           f"@odata.context; a file holds the records of one query")
        if self._stated is None and not self.query_ids and (not self._objs or self._marked != self._objs):
            raise CsvError(f"the file holds a Graph list body whose records are not shown to be auditLogRecord "
                           f"objects: {self._objs - self._marked:,} of {self._objs:,} hold neither auditData nor the "
                           f"@odata.type of auditLogRecord, and no @odata.context names an auditLogQuery's records. "
                           f"Give --shape {QUERY} to read it as one")

    def _bodies(self):
        """The pages of a json_lines file, parsed one line at a time."""
        from valkyrie_ir.m365 import graph
        k = 0
        filled = list(self._filled)
        self._filled = []
        try:
            while True:
                for n, ln in filled:
                    k += 1
                    try:
                        yield graph.line_page(ln, k, n)
                    except graph.GraphError as e:
                        raise CsvError(self._graph_message(e)) from None
                filled = []
                piece = next(self._raw, None)
                if piece is None:
                    return
                for ln in piece.splitlines():
                    self._line_no += 1
                    if ln.strip(" \t\r\n"):
                        filled.append((self._line_no, ln))
        except textio.TextError as e:
            raise CsvError(str(e)) from None

    def _rows(self, p):
        from valkyrie_ir.m365 import graph
        values, n = p.values, len(p.values)
        for i, rec in enumerate(values, 1):
            if isinstance(rec, dict):
                yield Row(p.line, 1, rec)
            else:
                yield Row(p.line, 1, {"cells": rec}, (NOT_OBJECT, query_reject_message(i, p.number)))
        p.values = graph.Drained(n)

    def __iter__(self):
        if not self._stream:
            for p in self.pages:
                yield from self._rows(p)
            return
        for p in self._bodies():
            self._context(p)
            self._count(p)
            self.pages.append(p)
            yield from self._rows(p)
        if not self.pages:   # pragma: no cover - two filled lines were read to choose this layout
            raise CsvError("the file holds no JSON value")
        self._whole_file()


class QueryObjectError(ValueError):
    """A query object file that is not read; the message says why, never a value from it."""


def read_query_object(data: bytes) -> dict:
    """The facts of a saved auditLogQuery object (AUDITLOGQUERY_URL): the object itself, or wrapped in ``value`` as
    the Get operation's example response shows it, with @odata annotations. Filter values that hold identities or
    addresses (userPrincipalNameFilters, ipAddressFilters, objectIdFilters, administrativeUnitIdFilters) are counted,
    never kept. Raises QueryObjectError."""
    try:
        text, _ = textio.decode(data, None)
    except textio.TextError as e:
        raise QueryObjectError(f"the query object is not text this version reads ({e})") from None
    try:
        v = jsonread.parse_value(text)
    except jsonread.JsonError as e:
        raise QueryObjectError(f"the query object does not parse as one JSON value ({e.kind}, line {e.line})") from None
    if not isinstance(v, dict):
        raise QueryObjectError("the query object is not a JSON object")
    if "value" in v and isinstance(v["value"], dict) and all(k == "value" or k.startswith("@") for k in v):
        v = v["value"]
    t = v.get("@odata.type")
    if t is not None and t != QUERY_TYPE:
        raise QueryObjectError("the object's @odata.type is not that of an auditLogQuery")
    if not isinstance(v.get("id"), str) or not v["id"].strip():
        raise QueryObjectError("the object has no id, so it is not shown to be an auditLogQuery object")
    flag = v.get("isRecordCountLimitExceeded", fields.MISSING)
    if flag is not fields.MISSING and not isinstance(flag, bool):
        raise QueryObjectError("isRecordCountLimitExceeded is not true or false")

    def count(key):
        x = v.get(key)
        return x if isinstance(x, int) and not isinstance(x, bool) and x >= 0 else None
    filters = {}
    for k in QUERY_FILTERS:
        x = v.get(k)
        if isinstance(x, list) and x:
            filters[k] = ([y for y in x if isinstance(y, str)] if k in QUERY_FILTERS_KEPT else len(x))
    status = v.get("status")
    return {"id": v["id"], "status": status if isinstance(status, str) else None,
            "is_record_count_limit_exceeded": None if flag is fields.MISSING else flag,
            "record_count_limit": count("recordCountLimit"),
            "approximate_returned_record_count": count("approximateReturnedRecordCount"),
            "filter_start": v.get("filterStartDateTime") if isinstance(v.get("filterStartDateTime"), str) else None,
            "filter_end": v.get("filterEndDateTime") if isinstance(v.get("filterEndDateTime"), str) else None,
            "keyword_filter": "stated" if isinstance(v.get("keywordFilter"), str) and v["keywordFilter"] else None,
            "filters": filters,
            "keys_not_in_schema": len([k for k in v if not k.startswith("@") and k not in QUERY_KEYS])}


# ----- reading -------------------------------------------------------------------------------------------------

# The longest cell a CSV reader takes: the line limit of valkyrie_ir.jsonread (an AuditData cell is read as one JSON
# value). The csv module's own limit (131,072 characters by default) is process-wide, so it is raised only around
# each row this reader reads and restored after.
MAX_CELL_CHARS = jsonread.MAX_LINE_CHARS


def next_row(reader, start: int):
    """The next row of ``reader`` (None at the end) with the cell limit MAX_CELL_CHARS; raises CsvError for a cell
    past it or a row that is not a CSV line, TextError from the decoder."""
    old = csv.field_size_limit(MAX_CELL_CHARS)
    try:
        return next(reader, None)
    except csv.Error as e:
        if "field larger than field limit" in str(e):
            raise CsvError(f"line {start}: a cell is longer than {MAX_CELL_CHARS:,} characters, the most this reader "
                           f"takes; the file is not read") from None
        raise CsvError(f"line {start}: the row is not a CSV line (an unclosed quote or a stray quote character); the "
                       f"file is not read") from None
    finally:
        csv.field_size_limit(old)


class CsvFile:
    """The rows of a UAL CSV file, read once from byte chunks: ``header``, ``shape``, ``collector_basis``,
    ``decoding``, then iterate for Row objects; ``blank_lines`` and ``header_repeats`` are counted as rows are
    read."""

    def __init__(self, chunks, *, encoding: str | None, stated_shape: str | None):
        self.decoding = textio.Decoding()
        self._lines = textio.decode_lines(chunks, encoding, decoding=self.decoding)
        self._reader = csv.reader(self._lines, strict=True)
        try:
            header = next_row(self._reader, 1)
        except textio.TextError as e:
            raise CsvError(str(e)) from None
        except CsvError as e:
            if "longer than" in str(e):
                raise
            raise CsvError("line 1: the header is not a CSV line") from None
        if not header:
            raise CsvError("the file holds no header line")
        if self._reader.line_num != 1:
            raise CsvError("line 1: a column name runs over more than one line")
        dup = sorted({h for h in header if header.count(h) > 1})
        if dup:
            raise CsvError(f"line 1: {len(dup):,} column name(s) given more than once; the file is not read")
        self.header = header
        self.shape, self.collector_basis = shape_of(header, stated_shape)
        self.blank_lines = 0
        self.header_repeats = 0

    def __iter__(self):
        part = 1
        while True:
            start = self._reader.line_num + 1
            try:
                cells = next_row(self._reader, start)
            except textio.TextError as e:
                raise CsvError(str(e)) from None
            if cells is None:
                return
            if not cells:
                self.blank_lines += 1
                continue
            if cells == self.header:
                self.header_repeats += 1
                part += 1
                continue
            if len(cells) != len(self.header):
                yield Row(start, part, {"cells": cells},
                          ("cell_count", f"{len(cells):,} cell(s), the header names {len(self.header):,}"))
                continue
            yield Row(start, part, dict(zip(self.header, cells)))


# ----- one record ----------------------------------------------------------------------------------------------

class _Several:
    """A path through a list of several objects: the value is there, but which entry holds it is not one reading."""
    __slots__ = ()


SEVERAL = _Several()


def _get(obj, path: str):
    cur = obj
    for key in path.split("."):
        if isinstance(cur, list):
            if len(cur) > 1 and any(isinstance(x, dict) and key in x for x in cur):
                return SEVERAL
            if len(cur) == 1:
                cur = cur[0]
        if not isinstance(cur, dict) or key not in cur:
            return fields.MISSING
        cur = cur[key]
    return cur


def _text(v):
    if v is fields.MISSING or v is None or v is SEVERAL:
        return None
    if isinstance(v, str):
        return v
    return canonical_json(v)


def _int(text):
    """A whole number of at most 18 digits (it fits the BIGINT column), else None (the cell is unparseable)."""
    if isinstance(text, str) and text.isascii() and text.strip().isdigit() and len(text.strip()) <= 18:
        return int(text.strip())
    return None


def parse_time(raw) -> dict | None:
    """The time columns of a CreationTime value, or None when it does not parse."""
    if not isinstance(raw, str):
        return None
    m = _TIME.fullmatch(raw)
    if not m:
        return None
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    frac, off = m.group(7), m.group(8)
    try:
        t = datetime(y, mo, d, h, mi, s)
    except ValueError:
        return None
    if frac:
        t += timedelta(microseconds=int((frac[1:] + "000000")[:6]))
    if off and off != "Z":
        sign = 1 if off[0] == "+" else -1
        t -= sign * timedelta(hours=int(off[1:3]), minutes=int(off[4:6]))
    basis = timemodel.ts_basis(offset_in_value=bool(off), utc_by_column=False, tz_assumed=False,
                               format_stated=False, utc_by_schema=True)
    precision = "s" if not frac else "ms" if len(frac) == 4 else "subsecond"
    return {"ts_raw": raw, "ts_utc": t, "ts_precision": precision, "ts_assumed_tz": timemodel.ts_assumed_tz(basis),
            "ts_role": TS_ROLE, "ts_basis": basis}


def parse_ip(raw):
    """The canonical text of a ClientIP value (an address, IPv4 with a port, or [IPv6] with a port), or None."""
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return None
    from valkyrie_ir import ipclass
    candidates = [raw]
    m = _HOST_PORT.fullmatch(raw)
    if m:
        candidates.append(m.group(1) or m.group(2))
    for c in candidates:
        try:
            ipaddress.ip_address(c)
            return ipclass.canonical(c)
        except ValueError:
            continue
    return None


def _session(ad: dict):
    s = _get(ad, "AppAccessContext.AADSessionId")
    if isinstance(s, str) and s:
        return s, "AppAccessContext.AADSessionId"
    props = ad.get("DeviceProperties")
    if isinstance(props, list):
        for p in props:
            if isinstance(p, dict) and p.get("Name") == "SessionId" and isinstance(p.get("Value"), str) \
                    and p["Value"]:
                return p["Value"], "DeviceProperties.SessionId"
    return None, None


def audit_data_state(text) -> tuple[str, object]:
    """(state, parsed object or None) of an AuditData cell."""
    if text is fields.MISSING:
        return "not_in_export", None
    if text == "":
        return "absent_or_empty", None
    if SERIALIZED_TYPE.fullmatch(text):
        return "serialization_damaged", None
    try:
        value = jsonread.parse_value(text)
    except jsonread.JsonError:
        return "unparseable", None
    if not isinstance(value, dict):
        return "unparseable", None
    return "populated", value


def derive(cells: dict, shape: str, rid: str, synthetic: bool = False) -> Derived:
    """The stored columns, field states and identity observations of one record (module docstring). A record of a
    Management Activity API content blob is read as the AuditData object of a row."""
    top_org = None
    top_org_bad = False
    if shape == "ual.mgmt_api_json":
        cells = {"AuditData": canonical_json(cells)}
    elif shape == QUERY:
        rec = cells
        top_org = rec.get("organizationId") if isinstance(rec.get("organizationId"), str) else None
        if top_org is not None and not GUID.fullmatch(top_org):   # not a tenant ID: kept in raw, never counted
            top_org, top_org_bad = None, bool(top_org)
        a = rec.get("auditData", fields.MISSING)
        if isinstance(a, dict):
            a = {k: x for k, x in a.items() if k != "@odata.type"}
            a = canonical_json(a) if a else ""
        elif a is None:
            a = ""
        elif a is not fields.MISSING and not isinstance(a, str):
            a = canonical_json(a)
        cells = {} if a is fields.MISSING else {"AuditData": a}
    state, ad = audit_data_state(cells.get("AuditData", fields.MISSING))
    cols = {c: None for c in DERIVED}
    cols["audit_data_state"] = state
    states = {"audit_data": state}
    sual = shape == "ual.sual_csv"
    for name in ("result_index", "result_count"):
        col = {"result_index": "ResultIndex", "result_count": "ResultCount"}[name]
        v = cells.get(col, fields.MISSING) if sual else fields.MISSING
        cols[name] = _int(v) if v is not fields.MISSING else None
        if sual:
            s = fields.classify(v, source="csv")
            states[name] = "unparseable" if s == "populated" and cols[name] is None else s
    out = Derived(cols, states)
    meta = cells.get("AuditSearchRequestMetadata")
    if isinstance(meta, str) and meta.strip():
        try:
            m = jsonread.parse_value(meta)
        except jsonread.JsonError:
            m = None
        flag = m.get("moreRecordsAvailable", fields.MISSING) if isinstance(m, dict) else None
        # True or False as written; None for a cell that cannot be read (the signal is then not evaluable)
        out.more_records = flag if isinstance(flag, bool) else (False if flag is fields.MISSING else None)
    if ad is None:
        for f in FIELD_MAP.fields:
            states[f.name] = state
        if top_org:
            cols["organization_id"] = top_org
        out.tenant_unparseable = top_org_bad
        return out
    cols["audit_data"] = canonical_json(ad)
    for f in FIELD_MAP.fields:
        v = _get(ad, f.source)
        if v is SEVERAL:
            states[f.name] = "ambiguous"
            continue
        st = fields.classify(v, source="json")
        if st == "populated" and isinstance(v, str) and SERIALIZED_TYPE.fullmatch(v) and f.kind != "time":
            st = "serialization_damaged"
        states[f.name] = st
    # A record's Id is its key in m365_ual_unique only when it is populated: an empty Id or a damaged one
    # (System.Object[]) is no key, so such records are never merged
    cols["ual_id"] = _text(_get(ad, "Id")) if states["id"] == "populated" else None
    cols["record_type"] = _text(_get(ad, "RecordType"))
    cols["operation"] = _text(_get(ad, "Operation"))
    cols["workload"] = _text(_get(ad, "Workload"))
    cols["organization_id"] = _text(_get(ad, "OrganizationId"))
    if states["organization_id"] == "populated" and not GUID.fullmatch(cols["organization_id"] or ""):
        # not a tenant ID (the schema page: "The GUID for your organization's tenant"): kept as written in the
        # column and in raw, never read as a tenant
        states["organization_id"] = "unparseable"
        out.tenant_unparseable = True
    cols["user_type"] = _text(_get(ad, "UserType"))
    cols["user_id_raw"] = _text(_get(ad, "UserId"))
    cols["user_key"] = _text(_get(ad, "UserKey"))
    cols["client_ip_raw"] = _text(_get(ad, "ClientIP"))
    cols["client_ip"] = parse_ip(_get(ad, "ClientIP"))
    if cols["client_ip_raw"] and cols["client_ip"] is None and states["client_ip"] == "populated":
        states["client_ip"] = "unparseable"
    cols["object_id"] = _text(_get(ad, "ObjectId"))
    cols["session_id"], cols["session_basis"] = _session(ad)
    cols["internet_message_id"] = _text(_get(ad, "InternetMessageId"))
    app = _get(ad, "AppAccessContext.ClientAppId")
    if not (isinstance(app, str) and app):
        app = _get(ad, "ApplicationId")
    cols["app_id"] = app if isinstance(app, str) and app else None
    cols["user_agent"] = _text(_get(ad, "UserAgent"))
    cols["result_status"] = _text(_get(ad, "ResultStatus"))
    ts = parse_time(_get(ad, "CreationTime"))
    if ts is not None:
        cols.update(ts)
    else:
        cols["ts_raw"] = _text(_get(ad, "CreationTime"))
        cols["ts_role"] = TS_ROLE
        if states["creation_time"] == "populated":
            states["creation_time"] = "unparseable"
    out.tenant_unparseable = out.tenant_unparseable or top_org_bad
    if top_org:
        if not cols["organization_id"]:
            cols["organization_id"] = top_org
        elif states["organization_id"] != "populated":
            out.other_tenant = top_org
        elif cols["organization_id"].lower() != top_org.lower():
            out.other_tenant = top_org
    _observe(out, ad, cols, states, rid, synthetic)
    sec = security.read(ad, rid, synthetic)
    if sec is not None:
        rt, sec_states, sec_obs, outside = sec
        states.update(sec_states)
        out.observations.extend(sec_obs)
        out.security = (rt, outside)
    return out


def _observe(out: Derived, ad: dict, cols: dict, states: dict, rid: str, synthetic: bool) -> None:
    O = identity.Observation

    def add(fname, key_type, value, role, subject):
        if isinstance(value, str) and value.strip():
            out.observations.append(O(RECORD_TABLE, rid, fname, key_type, value, role, subject, synthetic).check())
    # record type 40: the schema page says "The UserId and UserKey of these events are always
    # SecurityComplianceAlerts", so its UserId names no user and is no identity observation
    if states["user_id"] == "populated" and security.record_type_of(cols["record_type"]) != 40:
        add("user_id", "upn", cols["user_id_raw"], "actor", "user")
    if states["user_key"] == "populated":
        if cols["workload"] in PUID_WORKLOADS and PUID_FORM.fullmatch(cols["user_key"] or ""):
            add("user_key", "puid", cols["user_key"], "actor", "user")
        else:
            out.user_key_not_read = True
    for name in ("actor", "target"):
        spec = FIELD_MAP.field(name)
        v = _get(ad, spec.source)
        if v is fields.MISSING or v is None:
            continue
        entries = fields.list_entries(spec, v, id_key="ID", type_key="Type")
        for e in entries:   # a type that is not a name or a number is no type of the schema's
            t = e.get("type_raw")
            if isinstance(t, bool) or not isinstance(t, (str, int)):
                e["type_raw"] = None
        obs, skipped = identity.from_list_entries(RECORD_TABLE, rid, entries, ENTRY_TYPES, synthetic)
        out.observations.extend(obs)
        out.entries_not_read += len(skipped)
    if states["client_app_id"] == "populated":
        add("client_app_id", "app_id", _get(ad, "AppAccessContext.ClientAppId"), "client_app", "client_app")
