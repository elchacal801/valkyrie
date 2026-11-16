"""Playbook P0 of the Microsoft 365 pack (design section 9): intake and coverage, as a catalog.Playbook whose steps cite
units and sections of the vendored reference records ``knowledge/reference/ms-learn-ir/2026-11-10.json`` and
``ms-purview-exchange/2026-11-10.json`` (valkyrie_ir.references). Each step's text says only what the cited section
holds, as read on Microsoft Learn on 2026-11-16; the records hold hashes, not text, so ``valkyrie-ir references
check`` reports when a cited section changes in a later edition, and the text is re-read then.

``P0`` is the playbook and ``STEPS`` its steps. ``NOTES`` holds a note per step that has one (P0-5: the pages its cap
check also rests on that no vendored edition holds yet). ``NOT_DECLARED`` names the design's steps that are not
declared, with the reason (P0-9: no vendored edition covers the Graph best-practices or ``signIn`` pages).

This module declares no ``PLAYBOOKS`` tuple and the m365 pack names no ``catalog_module`` yet, so
``catalog.SOURCE_PACKS`` does not name it and ``references check`` does not walk it (see the questions of M5 run 2 in
the design); ``m365 report`` reads ``P0`` directly. It imports neither DuckDB nor parsing code.
"""

from valkyrie_ir.catalog import Playbook, PlaybookStep, Reference

EDITION = "2026-11-10"


def _ref(pack: str, target: str, supports: str) -> Reference:
    return Reference(f"{pack}:{target}@{EDITION}", supports)


LEARN, PURVIEW = "ms-learn-ir", "ms-purview-exchange"

STEPS = (
    PlaybookStep("P0-1", (
        "Record the tenant: its ID, cloud and Entra edition, whether it is on Audit (Standard) or Audit (Premium), and "
        "the licenses of each user. Entra keeps audit and sign-in logs for 7 days on Free and 30 days on P1 or P2, "
        "and they are separate from the unified audit log; Audit (Standard) and Audit (Premium) each have "
        "subscription requirements."), (
        _ref(PURVIEW, "purview-audit-solutions-overview.licensing-requirements",
             "Audit (Standard) and Audit (Premium) have subscription requirements, which the section links to"),
        _ref(LEARN, "entra-reference-reports-data-retention.how-long-does-microsoft-entra-id-store-the-data",
             "Entra log storage varies by report and license type; Entra audit and sign-in logs are separate from "
             "the unified audit log"),
        _ref(LEARN, "entra-reference-reports-data-retention.activity-reports",
             "audit logs and sign-ins are kept 7 days on Microsoft Entra ID Free and 30 days on P1 and P2"))),
    PlaybookStep("P0-2", (
        "Establish whether auditing was on before the incident. Auditing is not on by default for Business Basic, "
        "Business Standard and Business Premium, or for unmanaged tenants on enterprise trials. In Exchange Online "
        "PowerShell, Get-AdminAuditLogConfig shows UnifiedAuditLogIngestionEnabled True when auditing is on and False "
        "when it is not; in Security & Compliance PowerShell the value is always False. Turning auditing on or off "
        "writes an audit record that says when, by whom and from which IP address, found with Search-UnifiedAuditLog "
        "-Operations Set-AdminAuditLogConfig."), (
        _ref(PURVIEW, "purview-audit-log-enable-disable",
             "auditing is not enabled by default for SMB licenses (Business Basic, Standard and Premium) or for "
             "unmanaged tenants on free trials of enterprise licenses"),
        _ref(PURVIEW, "purview-audit-log-enable-disable.verify-the-auditing-status-for-your-organization",
             "UnifiedAuditLogIngestionEnabled True means on and False off in Exchange Online PowerShell, and is always "
             "False in Security & Compliance PowerShell"),
        _ref(PURVIEW, "purview-audit-log-enable-disable.audit-records-when-auditing-status-is-changed",
             "turning auditing on or off is audited, with the time, the admin and the IP address, and is found with "
             "Search-UnifiedAuditLog -Operations Set-AdminAuditLogConfig"))),
    PlaybookStep("P0-3", (
        "State each user's unified audit log retention, and the users whose mailbox events the search paths cannot "
        "return. The default Audit (Premium) policy keeps the Exchange Online, SharePoint, OneDrive and Microsoft "
        "Entra records of users with an Office 365 or Microsoft 365 E5 license, Microsoft Purview Suite or an E5 "
        "eDiscovery and Audit add-on for one year; other users' records are kept 180 days (90 days for Audit "
        "(Standard) records generated before 2023-10-17). The Purview portal, Search-UnifiedAuditLog and the Office "
        "365 Management Activity API return mailbox audit events only for users with E5 licenses unless auditing is "
        "turned on for the mailbox with Set-Mailbox -AuditEnabled $true. Public folder and resource mailboxes are not "
        "audited."), (
        _ref(PURVIEW, "purview-audit-log-retention-policies",
             "the default Audit (Premium) policy keeps Exchange Online, SharePoint, OneDrive and Entra records one "
             "year for E5-class users; non-E5 and guest users' records 180 days; 90 days before 2023-10-17"),
        _ref(PURVIEW, "purview-audit-troubleshooting-scenarios.search-for-mailbox-activities-performed-by-users-"
                      "with-non-e5-licenses",
             "the three search paths return mailbox audit events only for users with E5 licenses, unless mailbox "
             "auditing is enabled on the mailbox"),
        _ref(PURVIEW, "purview-audit-mailboxes.supported-mailbox-types",
             "public folder and resource mailboxes are not supported by mailbox auditing"))),
    PlaybookStep("P0-4", (
        "Record each export's path, collector, filter and requested window. A search by user (the Users list of the "
        "audit search in the Purview portal, or Search-UnifiedAuditLog -UserIds) returns no activity performed in a "
        "shared mailbox and no activity of a delegate; a search of a mailbox uses -FreeText with its ExchangeGuid. In "
        "the portal a search spans at most 180 days, and a blank Users field returns every user and service "
        "account."), (
        _ref(PURVIEW, "purview-audit-troubleshooting-scenarios.search-for-mailbox-activities-performed-in-a-"
                      "specific-mailbox-including-shared-mailboxes",
             "a user-filtered search returns no shared-mailbox activity and no delegate activity; a mailbox is "
             "searched by its ExchangeGuid"),
        _ref(PURVIEW, "purview-audit-search.get-started-with-search",
             "the portal's date range is at most 180 days; a blank Users field returns all users and service "
             "accounts"))),
    PlaybookStep("P0-5", (
        "Check every file against the cap of its export path. An export from a Purview audit search holds at most "
        "50,000 records with Audit (Standard) and 1,000,000 with Audit (Premium), and above that may omit records; "
        "the audit log search script returns at most 50,000 records each run, and 5,000 per call of "
        "Search-UnifiedAuditLog; an Entra portal download holds at most 100,000 sign-in or 250,000 audit records per "
        "file; Get-MessageTraceV2 output gives no sign that results are partial, so results are read round by "
        "round."), (
        _ref(PURVIEW, "purview-audit-log-export-records",
             "an export holds up to 50,000 records (Audit (Standard)) or 1,000,000 (Audit (Premium)) and omits some "
             "above that"),
        _ref(PURVIEW, "purview-audit-log-search-script.step-2-modify-and-run-the-script-to-retrieve-audit-records",
             "50,000 records at most each time the script runs the cmdlet; 5,000 the maximum result size of a call"),
        _ref(LEARN, "entra-howto-download-logs.log-download-considerations",
             "up to 100,000 sign-in or provisioning records and 250,000 audit records per downloaded file"),
        _ref(PURVIEW, "exo-message-trace-modern-eac.how-can-we-tell-if-partial-results-are-displayed",
             "Exchange Online PowerShell gives no hint of partial results yet; the next round is read with -EndDate"))),
    PlaybookStep("P0-6", (
        "State which sign-in and directory audit days had expired at collection. A premium license bought later shows "
        "no data older than the 7 days the Free edition keeps: retention changes are not retroactive. Downloading "
        "the logs through Microsoft Graph needs a premium license."), (
        _ref(LEARN, "entra-reference-reports-data-retention.can-i-see-last-months-data-after-getting-a-premium-"
                    "license",
             "after an upgrade from Free only up to 7 days of data are available; expired data cannot be recovered"),
        _ref(LEARN, "entra-howto-download-logs.prerequisites",
             "downloading logs programmatically with Microsoft Graph requires a premium license"))),
    PlaybookStep("P0-7", (
        "For each federated domain, record that its failed sign-ins are at the identity provider: with federated "
        "authentication, successful sign-ins are stored in Microsoft Entra ID and failed sign-ins at the identity "
        "provider; with managed authentication (cloud-only, password hash sync, pass-through authentication) both "
        "are in the Entra sign-in logs. Staged Rollout can make specific users of a federated domain managed."), (
        _ref(LEARN, "ms-ir-password-spray.is-the-authentication-federated-or-managed",
             "federated: successful sign-ins in Entra ID, failed sign-ins at the identity provider; managed: both in "
             "the Entra sign-in logs; Staged Rollout"),)),
    PlaybookStep("P0-8", (
        "Message trace: the Exchange admin center searches up to 90 days, but a summary report holds only 10 days at "
        "a time, and a range of more than 10 days is a downloadable report prepared from archived data. "
        "Get-MessageTraceV2 returns at most 5,000 results per query (1,000 by default) and has no pagination. The "
        "original client IP address is available only for 10 days and only in the Enhanced summary and Extended "
        "reports."), (
        _ref(PURVIEW, "exo-message-trace-modern-eac.time-range",
             "date ranges up to 90 days; 10 days at a time for a summary report; more than 10 days only as a "
             "downloadable report from archived data"),
        _ref(PURVIEW, "exo-message-trace-modern-eac.using-powershell-cmdlet-get-messagetracev2",
             "a default of 1,000 and a maximum of 5,000 results per query; pagination is not supported"),
        _ref(PURVIEW, "exo-message-trace-modern-eac.detailed-search-options",
             "the original client IP address is available only for 10 days and only in the Enhanced summary and "
             "Extended reports"))),
    PlaybookStep("P0-10", (
        "List what the evidence cannot show. The audit log activities page describes, by service, the activities "
        "recorded in the Microsoft 365 audit log, and mailbox auditing does not support public folder and resource "
        "mailboxes."), (
        _ref(PURVIEW, "purview-audit-log-activities",
             "its tables describe the activities recorded in the Microsoft 365 audit log, by service"),
        _ref(PURVIEW, "purview-audit-mailboxes.supported-mailbox-types",
             "public folder and resource mailboxes are not supported by mailbox auditing"))),
    PlaybookStep("P0-11", (
        "Deadlines: what to collect next, and by when each part of the incident window leaves retention (Entra audit "
        "and sign-in logs 7 days on Free and 30 days on P1 or P2; unified audit log records 180 days, or one year "
        "for the Exchange Online, SharePoint, OneDrive and Entra records of E5-class users; message trace up to 90 "
        "days)."), (
        _ref(LEARN, "entra-reference-reports-data-retention.activity-reports",
             "audit logs and sign-ins are kept 7 days on Free and 30 days on P1 and P2"),
        _ref(PURVIEW, "purview-audit-log-retention-policies",
             "one year for E5-class users' Exchange Online, SharePoint, OneDrive and Entra records, 180 days "
             "otherwise"),
        _ref(PURVIEW, "exo-message-trace-modern-eac.time-range", "message trace date ranges up to 90 days"))),
)

NOTES = {
    "P0-5": ("Pending a vendored edition (Q5): the cap checks also rest on the Search-UnifiedAuditLog, auditLogQuery, "
             "Microsoft Graph throttling limits and Office 365 Management Activity API pages, which no vendored "
             "edition holds."),
}

NOT_DECLARED = {
    "P0-9": ("Graph lists: API version and the Prefer header. Not declared: no vendored edition holds the Microsoft "
             "Graph best-practices page or the signIn resource pages in v1.0 and beta (Q5). The field-state rule "
             "of design section 6.6 runs without it."),
}

# The step order of the design's table, P0-9 included.
ORDER = ("P0-1", "P0-2", "P0-3", "P0-4", "P0-5", "P0-6", "P0-7", "P0-8", "P0-9", "P0-10", "P0-11")

P0 = Playbook("P0", "Intake and coverage", STEPS)


def references() -> tuple:
    """Every reference of P0, in step order, each once (the vendor-documentation block of m365 report)."""
    seen, out = set(), []
    for s in STEPS:
        for r in s.references:
            if r.ref not in seen:
                seen.add(r.ref)
                out.append(r)
    return tuple(out)
