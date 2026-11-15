"""Builders of the coverage-input snapshot files that --source m365-snapshot reads (valkyrie_ir.m365.snapshot).

SCHEMA-DERIVED, NOT CAPTURES. The Graph bodies follow the subscribedSku, servicePlanInfo, user, organization and
domain resource pages of Microsoft Learn and the $metadata of microsoftgraph/msgraph-metadata at commit 06a4f0c
(property names only), and the list layout of the List subscribedSkus page's example response; the service plan and
SKU identifiers are those of the Product names and service plan identifiers for licensing page (checked 2026-11-15).
The cmdlet outputs carry only the property names the auditing pages name (UnifiedAuditLogIngestionEnabled;
AuditEnabled, DefaultAuditSet, AuditOwner, AuditDelegate, AuditAdmin, ExchangeGuid, RecipientTypeDetails, Name) in
the layouts ConvertTo-Json and Export-Csv write (an assumption: no Microsoft page gives the layout of saved cmdlet
output). Every name and address is under the reserved .example domain; every ID is made up.
"""

import csv
import io
import json

GRAPH = "https://graph.microsoft.com"
TENANT = "6c1f3a52-1b2c-4d3e-8f90-a1b2c3d4e5f6"
ATP_ENTERPRISE = ("f20fedf3-f3c3-43c3-8267-2bfdd51c0939", "ATP_ENTERPRISE")
THREAT_INTELLIGENCE = ("8e0c0a52-6a6c-4d40-8370-dd62790dcd70", "THREAT_INTELLIGENCE")
ADVANCED_AUDITING = ("2f442157-a11c-46b9-ae5b-6e39ff4e5849", "M365_ADVANCED_AUDITING")
SPE_E5 = ("06ebc4ee-1bb5-47dd-8120-11324bc54e06", "SPE_E5", (ATP_ENTERPRISE, THREAT_INTELLIGENCE, ADVANCED_AUDITING))
SPB = ("cbdc14ab-d96c-4c30-b9f4-6ada7cdc1d46", "SPB", (ATP_ENTERPRISE,))
BUSINESS_STANDARD = ("f245ecc8-75af-4f8e-b61f-27d8114de5f3", "O365_BUSINESS_PREMIUM", ())
# Microsoft 365 E5 Compliance (the retention page: Microsoft Purview Suite, formerly Microsoft 365 E5 Compliance)
E5_COMPLIANCE = ("184efa21-98c3-4e5d-95ab-d07053a96e67", "INFORMATION_PROTECTION_COMPLIANCE", (ADVANCED_AUDITING,))
# A product this version does not list, holding the Advanced Auditing plan (made up)
OTHER_WITH_AUDITING = ("aaaaaaaa-1111-4222-8333-444444444444", "SYNTHETIC_OTHER", (ADVANCED_AUDITING,))


def sku(spec, *, status="Enabled", provisioning="Success", units=5) -> dict:
    sid, part, plans = spec
    return {"accountId": "00000000-0000-4000-8000-00000000a001", "accountName": "Synthetic account",
            "appliesTo": "User", "capabilityStatus": status, "consumedUnits": units, "id": f"synthetic_{sid}",
            "prepaidUnits": {"enabled": units, "lockedOut": 0, "suspended": 0, "warning": 0},
            "servicePlans": [{"servicePlanId": pid, "servicePlanName": name, "provisioningStatus": provisioning,
                              "appliesTo": "User"} for pid, name in plans],
            "skuId": sid, "skuPartNumber": part, "subscriptionIds": ["synthetic-subscription"]}


def body(resource: str, values: list, *, next_link: bool = False, context: bool = True, version="v1.0") -> bytes:
    b = {}
    if context:
        b["@odata.context"] = f"{GRAPH}/{version}/$metadata#{resource}"
    if next_link:
        b["@odata.nextLink"] = f"{GRAPH}/{version}/{resource.split('(')[0]}?$skiptoken=c3ludGhldGlj"
    b["value"] = values
    return json.dumps(b, indent=1).encode("utf-8")


def request(resource: str, version="v1.0") -> str:
    return f"GET {GRAPH}/{version}/{resource}"


def user(n: int, licenses=None, *, select=True, disabled=()) -> dict:
    u = {"id": f"0000{n:04d}-1111-4222-8333-444444444444", "userPrincipalName": f"user-{n:02d}@contoso.example"}
    if select:
        u["assignedLicenses"] = [{"disabledPlans": list(disabled), "skuId": s[0]} for s in (licenses or [])]
    return u


def organization(tenant=TENANT) -> dict:
    return {"id": tenant, "displayName": "Synthetic Contoso", "tenantType": "AAD",
            "verifiedDomains": [{"capabilities": "Email", "isDefault": True, "isInitial": False,
                                 "name": "contoso.example", "type": "Managed"}]}


def domain(name: str, auth: str) -> dict:
    return {"id": name, "authenticationType": auth, "isDefault": False, "isInitial": False, "isRoot": True,
            "isVerified": True, "supportedServices": ["Email"]}


def mailbox(n: int, *, guid=True, audit="True") -> dict:
    m = {"Name": f"Synthetic User {n:02d}", "RecipientTypeDetails": "UserMailbox", "AuditEnabled": audit,
         "DefaultAuditSet": "Admin, Delegate, Owner"}
    if guid:
        m["ExchangeGuid"] = f"{n:08d}-aaaa-4bbb-8ccc-dddddddddddd"
    return m


def csv_bytes(rows: list, *, type_line: bool = True) -> bytes:
    header = list(rows[0]) if rows else ["Name", "ExchangeGuid", "AuditEnabled"]
    buf = io.StringIO(newline="")
    if type_line:
        buf.write("#TYPE Selected.Microsoft.Exchange.Data.Directory.Management.Mailbox\r\n")
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(header)
    for r in rows:
        w.writerow([r.get(h, "") for h in header])
    return buf.getvalue().encode("utf-8")


MAILBOX_ALL = "Get-Mailbox -ResultSize Unlimited | Export-Csv mailboxes.csv"
AALC = "Get-AdminAuditLogConfig | ConvertTo-Json"
