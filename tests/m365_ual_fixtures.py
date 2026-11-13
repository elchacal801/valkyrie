"""Unified Audit Log CSV fixtures for the m365-ual tests: synthetic and schema-derived, built when a test runs. No
fixture here is a capture, and none holds third-party data.

- The ``AuditData`` object of each record follows the common schema, the AppAccessContext complex type, the Azure
  Active Directory schema (``Actor``, ``Target`` as IdentityTypeValuePair lists) and the STS logon schema
  (``DeviceProperties``) of the Office 365 Management Activity API schema page,
  https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema
  (checked 2026-11-12). ``CreationTime`` is written without an offset, as the page's type ``Edm.Date`` and its UTC
  statement leave it.
- The ``ual.sual_csv`` header is the column set that .v030-design/claims-verified.md records for the Invictus IR
  file under B18 (``CreationDate``, ``UserIds``, ``Operations``, ``RecordType``, ``ResultIndex``, ``ResultCount``,
  and Splunk's ``_raw`` and ``_indextime``), with ``AuditData``; the Search-UnifiedAuditLog page names
  ``ResultIndex`` and ``ResultCount``
  (https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog, checked 2026-11-12).
  ``AuditSearchRequestMetadata`` as a column is an assumption: the cmdlet page names the property, not where a CSV
  export keeps it.
- A ``ual.mgmt_api_json`` content blob is a JSON array of such records, as the "Retrieve content" sample response
  of https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-reference
  (checked 2026-11-12) shows it.
- The ``ual.purview_csv`` header is the four columns of the Purview export page
  (https://learn.microsoft.com/purview/audit-log-export-records, checked 2026-11-12): ``CreationDate``,
  ``UserIds``, ``Operations``, ``AuditData``.

- A ``ual.auditlogquery_json`` file is a Graph list response body (``value`` array, ``@odata.context``,
  ``@odata.nextLink``) of ``auditLogRecord`` objects with the properties of
  https://learn.microsoft.com/graph/api/resources/security-auditlogrecord?view=graph-rest-1.0 and the List records
  operation https://learn.microsoft.com/graph/api/security-auditlogquery-list-records?view=graph-rest-1.0 (both
  checked 2026-11-13); its ``auditData`` holds a common-schema record as above. The ``@odata.context`` form
  ``$metadata#security/auditLog/queries('ID')/records`` is an assumption (the page's example response shows none). A
  query object has the properties of
  https://learn.microsoft.com/graph/api/resources/security-auditlogquery?view=graph-rest-1.0 (checked 2026-11-13).

Values are invented: addresses of the documentation ranges (RFC 5737, RFC 3849), names under ``.example``.
"""

import csv
import io
import json
from datetime import datetime, timedelta

TENANT = "8f2c1b9e-3d4a-4c5b-9e6f-0a1b2c3d4e5f"
SUAL_HEADER = ["CreationDate", "UserIds", "Operations", "RecordType", "AuditData", "ResultIndex", "ResultCount",
               "_raw", "_indextime"]
PURVIEW_HEADER = ["CreationDate", "UserIds", "Operations", "AuditData"]
START = datetime(2026, 10, 1, 8, 0, 0)


def record_id_of(i: int) -> str:
    return f"{i:08x}-0000-4000-8000-{i:012x}"


def audit_data(i: int, **over) -> dict:
    """An Exchange mailbox record (RecordType 50, MailItemsAccessed) of the common schema."""
    t = START + timedelta(minutes=i)
    ad = {"CreationTime": t.strftime("%Y-%m-%dT%H:%M:%S"), "Id": record_id_of(i), "Operation": "MailItemsAccessed",
          "OrganizationId": TENANT, "RecordType": 50, "ResultStatus": "Succeeded", "UserKey": "10032000AAAA0001",
          "UserType": 0, "Version": 1, "Workload": "Exchange", "ClientIP": "192.0.2.10", "UserId": "jo@contoso.example",
          "AppAccessContext": {"AADSessionId": "0a1b2c3d-0000-4000-8000-00000000aa01",
                               "ClientAppId": "00000002-0000-0ff1-ce00-000000000000"}}
    ad.update(over)
    return ad


def aad_record(i: int, actor: list, target: list | None = None) -> dict:
    """An Azure Active Directory record (RecordType 8) with an Actor list (IdentityTypeValuePair: ID, Type)."""
    t = START + timedelta(minutes=i)
    return {"CreationTime": t.strftime("%Y-%m-%dT%H:%M:%S"), "Id": record_id_of(i), "Operation": "Add member to role.",
            "OrganizationId": TENANT, "RecordType": 8, "ResultStatus": "Success",
            "UserKey": "10032000AAAA0002@contoso.example",
            "UserType": 0, "Workload": "AzureActiveDirectory", "ClientIP": None, "UserId": "admin@contoso.example",
            "Actor": actor, "Target": target or []}


def sts_record(i: int, session: str) -> dict:
    """An STS logon record (RecordType 15) with DeviceProperties (Name, Value) holding a SessionId."""
    t = START + timedelta(minutes=i)
    return {"CreationTime": t.strftime("%Y-%m-%dT%H:%M:%S"), "Id": record_id_of(i), "Operation": "UserLoggedIn",
            "OrganizationId": TENANT, "RecordType": 15, "ResultStatus": "Success", "UserKey": "aaaa0003",
            "UserType": 0, "Workload": "AzureActiveDirectory", "ClientIP": "2001:db8::15",
            "UserId": "jo@contoso.example",
            "ApplicationId": "4765445b-32c6-49b0-83e6-1d93765276ca",
            "DeviceProperties": [{"Name": "OS", "Value": "Windows"}, {"Name": "SessionId", "Value": session}]}


def _creation_date(ad: dict) -> str:
    t = datetime.strptime(ad["CreationTime"][:19], "%Y-%m-%dT%H:%M:%S") if isinstance(ad, dict) and \
        isinstance(ad.get("CreationTime"), str) else START
    return f"{t.month}/{t.day}/{t.year} {t.strftime('%I:%M:%S %p').lstrip('0')}"


def sual_row(ad, index: int, count: int, *, text: str | None = None, extra: dict | None = None) -> dict:
    """One Search-UnifiedAuditLog row; ``text`` replaces the AuditData cell as written."""
    cell = text if text is not None else json.dumps(ad, separators=(",", ":"))
    row = {"CreationDate": _creation_date(ad), "UserIds": (ad or {}).get("UserId", "") if isinstance(ad, dict) else "",
           "Operations": (ad or {}).get("Operation", "") if isinstance(ad, dict) else "", "RecordType": "ExchangeItem",
           "AuditData": cell, "ResultIndex": str(index), "ResultCount": str(count), "_raw": cell,
           "_indextime": "1790000000"}
    row.update(extra or {})
    return row


def session(n: int, *, count: int | None = None, first: int = 0, **kw) -> list:
    """The rows of one session: ResultIndex 1 to n, ResultCount ``count`` (default n)."""
    return [sual_row(audit_data(first + k), k + 1, n if count is None else count, **kw) for k in range(n)]


def purview_row(ad, *, text: str | None = None) -> dict:
    cell = text if text is not None else json.dumps(ad, separators=(",", ":"))
    return {"CreationDate": _creation_date(ad), "UserIds": ad.get("UserId", "") if isinstance(ad, dict) else "",
            "Operations": ad.get("Operation", "") if isinstance(ad, dict) else "", "AuditData": cell}


def csv_bytes(header: list, rows: list, *, repeat_header_before: tuple = (), encoding: str = "utf-8",
              line_end: str = "\r\n") -> bytes:
    """The CSV text as Export-Csv writes it (every cell quoted, CRLF), with the header written again before the
    rows whose positions ``repeat_header_before`` lists (two exports joined in one file)."""
    buf = io.StringIO(newline="")
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator=line_end)
    w.writerow(header)
    for k, r in enumerate(rows):
        if k in repeat_header_before:
            w.writerow(header)
        w.writerow([r.get(h, "") for h in header])
    return buf.getvalue().encode(encoding)


def mgmt_bytes(records: list, *, indent: int | None = 2) -> bytes:
    """A Management Activity API content blob: the JSON array the Retrieve content operation returns."""
    return json.dumps(records, indent=indent).encode("utf-8")


QUERY_ID = "168ec429-084b-a489-90d8-504a87846305"   # the query id of the Get auditLogQuery page's example
GRAPH = "https://graph.microsoft.com"


def audit_log_record(i: int, **over) -> dict:
    """An auditLogRecord whose auditData is the common-schema record audit_data(i)."""
    ad = audit_data(i)
    r = {"@odata.type": "#microsoft.graph.security.auditLogRecord", "id": record_id_of(i),
         "createdDateTime": ad["CreationTime"] + "Z", "auditLogRecordType": "exchangeItem",
         "operation": ad["Operation"], "organizationId": TENANT, "userType": "regular", "userId": ad["UserId"],
         "service": "Exchange", "objectId": None, "userPrincipalName": ad["UserId"], "clientIp": ad["ClientIP"],
         "administrativeUnits": [], "auditData": {"@odata.type": "microsoft.graph.security.auditData", **ad}}
    r.update(over)
    return r


def records_body(records: list, *, query_id: str | None = QUERY_ID, version: str = "v1.0",
                 next_link: bool = False) -> dict:
    b = {}
    if query_id is not None:
        b["@odata.context"] = f"{GRAPH}/{version}/$metadata#security/auditLog/queries('{query_id}')/records"
    if next_link:
        b["@odata.nextLink"] = (f"{GRAPH}/{version}/security/auditLog/queries/{query_id or QUERY_ID}/records"
                                f"?$skiptoken=abc123")
    b["value"] = records
    return b


def records_request(query_id: str = QUERY_ID, version: str = "v1.0", query: str = "") -> str:
    return f"GET {GRAPH}/{version}/security/auditLog/queries/{query_id}/records{query}"


def query_object(*, query_id: str = QUERY_ID, status: str | None = "succeeded", exceeded: bool | None = False,
                 limit: int | None = 1000000, wrapped: bool = False) -> dict:
    """A saved auditLogQuery object; ``exceeded`` None leaves isRecordCountLimitExceeded out."""
    q = {"@odata.type": "#microsoft.graph.security.auditLogQuery", "id": query_id, "displayName": "synthetic query",
         "filterStartDateTime": "2026-10-01T00:00:00Z", "filterEndDateTime": "2026-10-02T00:00:00Z",
         "recordTypeFilters": ["exchangeItem"], "keywordFilter": "", "serviceFilters": [],
         "operationFilters": ["MailItemsAccessed"], "userPrincipalNameFilters": ["jo@contoso.example"],
         "ipAddressFilters": ["192.0.2.10"], "objectIdFilters": [], "administrativeUnitIdFilters": []}
    if status is not None:
        q["status"] = status
    if exceeded is not None:
        q["isRecordCountLimitExceeded"] = exceeded
    if limit is not None:
        q["recordCountLimit"] = limit
        q["approximateReturnedRecordCount"] = 3
    return {"value": q} if wrapped else q
