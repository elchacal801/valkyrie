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
