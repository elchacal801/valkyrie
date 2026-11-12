"""Entra ID fixtures for the entra-signins and entra-audit tests: synthetic and schema-derived, built when a test runs.
No fixture here is a capture, and none holds third-party data.

- Sign-in records follow the properties of the signIn resource pages,
  https://learn.microsoft.com/graph/api/resources/signin?view=graph-rest-1.0 and
  https://learn.microsoft.com/graph/api/resources/signin?view=graph-rest-beta (both checked 2026-11-12), and the
  v1.0 example response of https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-1.0 (checked
  2026-11-12) for the nesting of ``status`` and ``deviceDetail``.
- Directory audit records follow https://learn.microsoft.com/graph/api/resources/directoryaudit?view=graph-rest-1.0
  and ?view=graph-rest-beta, with ``initiatedBy`` (auditActivityInitiator: ``user`` as userIdentity, ``app`` as
  appIdentity) and ``targetResources`` (targetResource) as their v1.0 pages give them (all checked 2026-11-12).
- Every property name used was cross-checked against the entity and complex types of the $metadata files of
  microsoftgraph/msgraph-metadata at commit 06a4f0c (MIT license; nothing of the files is copied here).
- A response body is ``{"@odata.context": ..., "value": [...]}`` with ``@odata.nextLink`` when a later page exists,
  as the paging page (https://learn.microsoft.com/graph/paging, checked 2026-11-12) and the list pages show it.

Values are invented: addresses of the documentation ranges (RFC 5737, RFC 3849), names under ``.example``, GUIDs
built from a counter.
"""

import json
from datetime import datetime, timedelta

TENANT = "8f2c1b9e-3d4a-4c5b-9e6f-0a1b2c3d4e5f"
OTHER_TENANT = "1a2b3c4d-0000-4000-8000-00000000beef"
START = datetime(2026, 10, 1, 8, 0, 0)
GRAPH = "https://graph.microsoft.com"


def guid(i: int, tag: int = 0) -> str:
    return f"{i:08x}-{tag:04x}-4000-8000-{i:012x}"


def context(version: str, resource: str) -> str:
    return f"{GRAPH}/{version}/$metadata#auditLogs/{resource}"


def signin_v1(i: int, **over) -> dict:
    """A v1.0 signIn record (the v1.0 page's properties)."""
    t = START + timedelta(minutes=i)
    r = {"id": guid(i, 1), "createdDateTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "userDisplayName": "Jo Example",
         "userPrincipalName": "jo@contoso.example", "userId": guid(7, 2), "appId": "de8bc8b5-d9f9-48b1-a8ad-b748da725064",
         "appDisplayName": "Graph Explorer", "ipAddress": "192.0.2.10", "clientAppUsed": "Browser",
         "correlationId": guid(i, 3), "conditionalAccessStatus": "notApplied", "isInteractive": True,
         "riskDetail": "none", "riskLevelAggregated": "none", "riskLevelDuringSignIn": "none", "riskState": "none",
         "riskEventTypes_v2": [], "resourceDisplayName": "Microsoft Graph",
         "resourceId": "00000003-0000-0000-c000-000000000000",
         "status": {"errorCode": 0, "failureReason": None, "additionalDetails": None},
         "deviceDetail": {"deviceId": "", "displayName": None, "operatingSystem": "Windows 10", "browser": "Edge",
                          "isCompliant": None, "isManaged": None, "trustType": None},
         "location": {"city": "Example", "state": "Example", "countryOrRegion": "US"},
         "appliedConditionalAccessPolicies": []}
    r.update(over)
    return r


def signin_beta(i: int, **over) -> dict:
    """A beta signIn record: the v1.0 properties and the beta-only ones of [C2]."""
    r = signin_v1(i)
    r.update({"sessionId": guid(i, 4), "uniqueTokenIdentifier": f"dGVzdHRva2Vu{i:04d}",
              "authenticationProcessingDetails": [], "incomingTokenType": "none", "originalTransferMethod": "none",
              "signInEventTypes": ["interactiveUser"], "authenticationProtocol": "none",
              "crossTenantAccessType": "none", "tokenIssuerType": "AzureAD", "userType": "member",
              "homeTenantId": TENANT, "resourceTenantId": TENANT, "userAgent": "Mozilla/5.0 (Example)"})
    r.update(over)
    return r


def audit_v1(i: int, **over) -> dict:
    t = START + timedelta(minutes=i)
    r = {"id": f"Directory_{guid(i, 5)}", "category": "UserManagement", "correlationId": guid(i, 6),
         "result": "success", "resultReason": "", "activityDisplayName": "Update user",
         "activityDateTime": t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", "loggedByService": "Core Directory",
         "operationType": "Update",
         "initiatedBy": {"app": None, "user": {"id": guid(9, 2), "displayName": None,
                                               "userPrincipalName": "admin@contoso.example",
                                               "ipAddress": "198.51.100.7"}},
         "targetResources": [{"id": guid(7, 2), "displayName": None, "type": "User",
                              "userPrincipalName": "jo@contoso.example", "groupType": None,
                              "modifiedProperties": []}],
         "additionalDetails": []}
    r.update(over)
    return r


def audit_beta(i: int, **over) -> dict:
    r = audit_v1(i)
    r["userAgent"] = "Mozilla/5.0 (Example)"
    r.update(over)
    return r


def body(records: list, *, version: str | None = "v1.0", resource: str = "signIns", next_link: bool = False) -> dict:
    b = {}
    if version is not None:
        b["@odata.context"] = context(version, resource)
    if next_link:
        b["@odata.nextLink"] = f"{GRAPH}/{version or 'v1.0'}/auditLogs/{resource}?$skiptoken=abc123"
    b["value"] = records
    return b


def body_bytes(b: dict, *, indent: int | None = 2) -> bytes:
    return json.dumps(b, indent=indent).encode("utf-8")


def lines_bytes(bodies: list) -> bytes:
    return b"".join(json.dumps(b, separators=(",", ":")).encode("utf-8") + b"\n" for b in bodies)


def request(version: str = "v1.0", resource: str = "signIns", query: str = "") -> str:
    return f"GET {GRAPH}/{version}/auditLogs/{resource}{query}"
