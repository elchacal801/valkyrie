# v0.3.0 claims: verification against primary sources

Checked 2026-11-10/11 against `.v030-design/claims-to-reverify.md` (66 claims; A13 holds no claim).

Method:
- Microsoft Learn pages were downloaded with curl from learn.microsoft.com (the same pages the Learn fetch tool returns) and read in full as text; the Learn search tool was used to find pages.
- "Updated" is the page's visible "Last updated on" date; "not shown" where the page shows none (Exchange cmdlet reference pages).
- Microsoft blog pages were read with curl where they render server-side. Two Tech Community posts render only in a browser; their quotations are marked "(as returned by the fetch tool)" and are a summarizer's rendering, not guaranteed verbatim.
- Third-party repositories were cloned (shallow, read-only) and their files read directly. The Invictus dataset was extracted locally and counted; only counts are reported here.

Verdict counts: CONFIRMED 38, PARTLY 22, CORRECTED 3, NOT FOUND 3, OUTDATED 0 (total 66). A13: no claim to check.

---

## A. Retention, licensing and editions

### A1
- **Claim:** Entra ID Free keeps sign-ins seven days, and upgrading recovers nothing.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention (updated 2026-03-25)
- **Quote:** "Log retention changes aren't retroactive. When you upgrade from Microsoft Entra ID Free to P1 or P2, only data still within the free retention period (up to seven days) is available."
- **Note:** License-dependent (Free 7 days; P1/P2 30 days). Data still inside the 7-day window remains visible after the upgrade.

### A2
- **Claim:** SMB (Business) plans start with auditing off.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/purview/audit-log-enable-disable (updated 2026-06-19)
- **Quote:** "Auditing isn't enabled by default for Small and Medium Business (SMB) licenses , including Microsoft 365 Business Basic, Business Standard, and Business Premium. Additionally, unmanaged tenants that use free trials of enterprise licenses don't have auditing enabled by default."
- **Note:** Also applies to unmanaged enterprise-trial tenants.

### A3
- **Claim:** Graph sign-in download needs Entra ID P1 or P2.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/entra/identity/monitoring-health/howto-download-logs (updated 2025-04-25)
- **Quote:** "The option to download logs is available in all editions of Microsoft Entra ID. Downloading logs programmatically with Microsoft Graph requires a premium license."
- **Note:** The page says "premium license" without naming P1 or P2; the licensing page (https://learn.microsoft.com/entra/fundamentals/licensing, updated 2026-07-28) lists sign-in logs as available on Free, so the P1/P2 requirement is for the programmatic route only.

### A4
- **Claim:** The Entra portal sign-in download works on every edition.
- **Verdict:** CONFIRMED
- **Source:** same page as A3 (updated 2025-04-25)
- **Quote:** "The option to download logs is available in all editions of Microsoft Entra ID."
- **Note:** Per-file caps: "You can download up to 100,000 sign-in or provisioning records per file. You can download up to 250,000 audit records per file."

### A5
- **Claim:** On Free, a portal sign-in CSV covers at most 7 days.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention (updated 2026-03-25)
- **Quote:** "Azure stores up to seven days of activity data for a free version."
- **Note:** The limit is retention, not a property of the CSV; the file is also capped at 100,000 sign-in records (A4).

### A6
- **Claim:** Directory audit retention is 7 or 30 days, longer as UAL `AzureActiveDirectory` records on E5-class tenants.
- **Verdict:** PARTLY
- **Holds:** 7 days (Free) or 30 days (P1/P2) in Entra; one year in the UAL for E5-licensed users.
- **Correction:** UAL copies are retained 180 days for every user under Audit (Standard), not only on E5; one year applies per user with E5 / Purview Suite / E5 eDiscovery and Audit. No page checked states that every Entra directory audit event is mirrored into the UAL.
- **Sources:**
  - https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention (updated 2026-03-25): "Organizations with Microsoft 365 E5, Office 365 E5, Microsoft Purview Suite, or E5 eDiscovery and Audit add-on licenses can also use Microsoft Purview Audit (Premium) to retain Microsoft Entra ID audit logs beyond the default period, providing an alternative to exporting logs to Azure Storage."
  - https://learn.microsoft.com/purview/audit-log-retention-policies (updated 2026-06-19): "The default audit log retention policy only applies to audit records for activity performed by users who are assigned an Office 365 or Microsoft 365 E5 license or have a Microsoft Purview Suite (formerly known as Microsoft 365 E5 Compliance) or E5 eDiscovery and Audit add-on license. If you have non-E5 users or guest users in your organization, their corresponding audit records are retained for 180 days."
- **Note:** License-dependent, per user (not per tenant).

### A7
- **Claim:** Graph activity logs need P1/P2 and a diagnostic setting created before the incident.
- **Verdict:** CONFIRMED
- **Sources:**
  - https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention (updated 2026-03-25): "*Microsoft Graph activity logs are only available for Microsoft Entra ID P1 and P2 licenses. Data isn't retained unless it's archived to a storage account or integrated with analytics tools."
  - same page: "For Microsoft Graph activity logs, the collection process starts when the log category is enabled in diagnostic settings."
  - https://learn.microsoft.com/graph/microsoft-graph-activity-logs-overview (updated 2026-07-04) lists "A Microsoft Entra ID P1 or P2 tenant license" as a prerequisite.
- **Note:** Also needs an Azure subscription for the destination (same overview page).

### A8
- **Claim:** `appCredentialSignInActivities` gives the last use per `keyId` and needs P1 or P2.
- **Verdict:** CONFIRMED
- **Sources:**
  - https://learn.microsoft.com/graph/api/resources/appcredentialsigninactivity?view=graph-rest-beta (updated 2024-07-31): "This resource contains information about the last usage time of an application credential." (resource has a `keyId` property; list API supports a by-`keyId` example)
  - https://learn.microsoft.com/entra/identity/monitoring-health/concept-usage-insights-report (updated 2026-10-29): prerequisite "A Microsoft Entra ID P1 or P2 license to view the sign-in data".
- **Note:** Beta only ("Use of these APIs in production applications is not supported"); the report is labeled preview.

### A9
- **Claim:** `servicePrincipalSignInActivities` exists as a last-use report (P1 or P2).
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/graph/api/resources/serviceprincipalsigninactivity?view=graph-rest-beta (updated 2024-07-31)
- **Quote:** "Represents the service principal sign-in activity usage in a given tenant. This resource contains information about the last usage time of a service principal."
- **Note:** Beta only; P1/P2 per the Usage and insights prerequisites (A8).

### A10
- **Claim:** User `signInActivity` is kept "for as long as the user object exists".
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/graph/api/resources/signinactivity?view=graph-rest-1.0 (updated 2025-07-05)
- **Quote:** "Because signInActivity describes a property of the user object, Microsoft Entra ID stores sign-in activity for your users for as long as the user object exists."
- **Note:** Date boundaries: `lastSuccessfulSignInDateTime` exists from 2023-12-01 and "The data isn't backfilled for this property"; non-interactive sign-ins are kept "going back to May 2020".

### A11
- **Claim:** Business Premium includes Defender for Office 365 Plan 1.
- **Verdict:** CONFIRMED (the C1 page does say it)
- **Source:** https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema (updated 2026-10-01)
- **Quote:** "For example, Microsoft 365 Business Premium includes Defender for Office 365 Plan 1, and Microsoft 365 A5/E5/G5 includes Defender for Office 365 Plan 2."
- **Note:** Threat Investigation and Response, AIR and Attack simulation events need Plan 2 (same section).

### A12
- **Claim:** "Trial-only tenants are limited to 30 days" (Microsoft).
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/microsoft-365/commerce/try-or-buy-microsoft-365 (updated 2026-04-23)
- **Quote:** "Trial-only tenants are limited to 30 days and 300 GB."

### A13
- **Claim:** none survives (trial extension).
- **Verdict:** no claim to check.

### A14
- **Claim:** Deleted directory objects are hard-deleted after 30 days (the deleted-items snapshot has a 30-day window).
- **Verdict:** PARTLY
- **Holds:** The 30-day window applies to soft-deleted object types.
- **Correction:** Only users, Microsoft 365 Groups, cloud security groups and application registrations are soft-deleted. Every other object type is hard-deleted at once and never appears in the deleted-items snapshot.
- **Source:** https://learn.microsoft.com/entra/architecture/recover-from-deletions (updated 2026-05-06)
- **Quotes:**
  - "A delete event for applications, users, Microsoft 365 Groups, and cloud security groups is a soft delete. For any other object type, it's a hard delete."
  - "In this state, items keep their properties and can be restored for 30 days. After 30 days, objects in the soft-deleted state are permanently deleted or hard deleted."

### A15
- **Claim:** Message trace keeps 90 days, and data older than 10 days needs a different retrieval path.
- **Verdict:** CORRECTED
- **Correct statement:**
  - `Get-MessageTraceV2` and `Get-MessageTraceDetailV2` search the last 90 days directly, at most 10 days per query, up to 5,000 results per query, with no pagination. The next round is fetched with `StartingRecipientAddress` + `EndDate`.
  - The "older than 10 days" split applies to the legacy `Get-MessageTrace` (replaced by V2; see C12) (10 days only; Start-HistoricalSearch beyond) and to the EAC: ranges over 10 days become downloadable Enhanced or Extended CSV reports built from archived data.
  - Some fields, such as client IP, exist only for 10 days.
- **Sources:**
  - https://learn.microsoft.com/powershell/module/exchangepowershell/get-messagetracev2 (updated: not shown): "You can use this cmdlet to search message data for the last 90 days." and "You can only return 10 days worth of data per query."
  - https://learn.microsoft.com/exchange/monitoring/trace-an-email-message/new-message-trace (updated 2026-09-16): "Client IP address information is available only for 10 days and only in the Enhanced summary report or the Extended report (downloadable CSV files)."

### A16
- **Claim:** There is a date-dependent schema or semantics boundary at 2023-10-17.
- **Verdict:** CORRECTED
- **Correct statement:** 2023-10-17 is a retention boundary, not a schema change: Audit (Standard) records generated before it are kept 90 days, those on or after it 180 days.
- **Source:** https://learn.microsoft.com/purview/audit-log-retention-policies (updated 2026-06-19)
- **Quote:** "Audit (Standard) logs generated before October 17, 2023 are retained for 90 days. Audit (Standard) logs generated on or after October 17, 2023 follow the new default retention of 180 days."
- **Note:** No page checked shows a schema change at that date. The nearby date boundary in Entra data is 2023-12-01 for `lastSuccessfulSignInDateTime` (A10).

### A17
- **Claim:** Current export shapes need samples from after July 2025, which implies the shapes changed around then.
- **Verdict:** NOT FOUND
- **Checked:** the Management Activity API schema page, the Get-MessageTraceV2, Get-MessageTraceDetailV2 and Get-MessageTrace pages, the EAC message trace page, the Purview audit search and export pages, and the Entra download and retention pages. None names a July 2025 change to an export shape.

### A18
- **Claim:** Python 3.10 reached end of life on 2026-10-01.
- **Verdict:** CONFIRMED
- **Source:** https://devguide.python.org/versions/ (date not shown)
- **Quote (as returned by the fetch tool):** "| 3.10 | PEP 619 | end-of-life | 2021-10-04 | 2026-10-01 | … |"

## B. Unified Audit Log: record types, operations and search

All B rows citing C1 use https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema (updated 2026-10-01), "the schema page" below.

### B1
- **Claim:** Record type 51 (HygieneEvent) logs Listed and Delisted events for "users who are restricted from sending email".
- **Verdict:** CONFIRMED
- **Source:** schema page
- **Quote:** "Hygiene events are related to outbound spam protection. These events are related to users who are restricted from sending email." / "The values for this parameter are Listed or Delisted."
- **Note:** The record-type table lists "51 | HygieneEvent | Events related to outbound spam protection."

### B2
- **Claim:** Record types 28, 41, 47 and 64 are Defender for Office 365 types. The email events carry `InternetMessageId`, `Recipients`, `Latest Delivery location` and a "Mail bombing" detection technology.
- **Verdict:** CONFIRMED
- **Source:** schema page
- **Quotes:**
  - Record-type table: 28 ThreatIntelligence "Phishing and malware events from the built-in security features for all cloud mailboxes and Microsoft Defender for Office 365"; 41 ThreatIntelligenceUrl "Safe links time-of-block and block override events from Microsoft Defender for Office 365"; 47 ThreatIntelligenceAtpContent; 64 AirInvestigation "Automated incident response (AIR) events."
  - Email message events table lists `InternetMessageId`, `Recipients` and "Latest Delivery location | The latest delivery location of the email message at the time of the event."
  - Detection technologies: "Mail bombing | A distributed denial of service (DDoS) attack that typically subscribes recipients to a large number of legitimate newsletters and services."
- **Note:** AIR (64) needs Defender for Office 365 Plan 2.

### B3
- **Claim:** Record types 40 (alerts), 61 (compromised user alerts), 65 (quarantine) and 29 (user submissions).
- **Verdict:** CONFIRMED
- **Source:** schema page, record-type table
- **Quote:** "40 | SecurityComplianceAlerts | Security and compliance alert signals." … "61 | InformationWorkerProtection | Events related to compromised user alerts." … "65 | Quarantine | Quarantine events." … "29 | MailSubmission | Submission events from the built-in security features for all cloud mailboxes and Microsoft Defender for Office 365."

### B4
- **Claim:** Microsoft's pages conflict on record type 28 for EOP-only tenants: the table says built-in protection for all cloud mailboxes; the schema section says Defender for Office 365 is needed.
- **Verdict:** CONFIRMED (the conflict is present on the current page)
- **Source:** schema page
- **Quotes:**
  - Table: "28 | ThreatIntelligence | Phishing and malware events from the built-in security features for all cloud mailboxes and Microsoft Defender for Office 365."
  - Schema section: "Microsoft Defender for Office 365 events are available for Microsoft 365 customers who have Defender for Office 365, either included or as an add-on subscription."
- **Note:** License-dependent. Treat absence of type 28 in an EOP-only tenant as "not evaluable", not as "no detections".

### B5
- **Claim:** CopilotInteraction is record type 261, and PowerPlatform `Bot*` records exist.
- **Verdict:** PARTLY
- **Holds:** 261 is confirmed.
- **Not found:** `Bot*` operations or record types under PowerPlatform appear neither on the schema page nor on the audit activities page (https://learn.microsoft.com/purview/audit-log-activities, updated 2026-11-03). That page's only `Bot*` operations are the Teams `BotAddedToTeam` and `BotRemovedFromTeam`. The Copilot Studio audit URL now redirects to a data-policy page.
- **Quote (schema page table):** "261 | CopilotInteraction | Copilot interaction events."
- **Note:** Copilot Studio agent interactions are logged as Operation and RecordType `CopilotInteraction` with AppIdentity `Copilot.Studio.<appId>` (https://learn.microsoft.com/purview/audit-copilot, updated 2026-08-26: "A user interacts with a custom-built Copilot Studio application (whose appId is the GUID contained in appIdentity).").

### B6
- **Claim:** Teams `ChatCreated` is logged only for chats created through Graph, not in the Teams client.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/purview/audit-log-activities (updated 2026-11-03), Teams table row "Created a chat 1, 6 | ChatCreated"
- **Quote (footnote 1):** "An audit record for this event is only logged when the operation is performed by calling a Microsoft Graph API. If the operation is performed in the Teams client, an audit record isn't logged."
- **Note:** See B7 for an apparent conflict with Microsoft's blog. Footnote 6: "This event is included in all participating tenants for federated chats."

### B7
- **Claim:** A Microsoft blog post of 2026-04-18 says "We regularly see a 'ChatCreated' event to indicate a first contact situation".
- **Verdict:** CONFIRMED
- **Source:** https://www.microsoft.com/en-us/security/blog/2026/04/18/crosstenant-helpdesk-impersonation-data-exfiltration-human-operated-intrusion-playbook/ (published 2026-04-18)
- **Quote:** "We regularly see a “ChatCreated” event to indicate a first contact situation, followed by suspicious chats or vishing, remote management, and other events that commonly produce alerts to include mailbombing or URL click alerts."
- **Note:** The blog's `ChatCreated` is a Defender XDR `ActionType` in its hunting query (`| where ActionType == "ChatCreated"`), which may not be the same record as the Purview UAL operation in B6. The conflict between B6 and B7 stays open.

### B8
- **Claim:** The UAL has the Teams operations `UserAccepted`, `CreateThreadProbe`, `TeamsImpersonationDetected`, `SecurityRiskInCallDetected`, `CallParticipantDetail` and `MeetingParticipantDetail`, the last with "take, give, or request control … accepted" events.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/purview/audit-log-activities (updated 2026-11-03)
- **Quotes:**
  - "UserAccepted | Accept a new message from a person who never established contact with."
  - MeetingParticipantDetail: "When take, give, or request control was activated - If these control requests were accepted - Who accepted these control requests".
- **Note:**
  - Also present: `SecurityRiskInMeetingDetected`.
  - Footnote 11 on CallParticipantDetail: "An audit record isn't logged for activities with Agents or Bots."
  - Footnote 14: MeetingParticipantDetail is now shared with all participating tenants.
  - Footnote 5 marks some Teams events unavailable in GCC, GCC High and DoD (cloud-dependent).

### B9
- **Claim:** Mailbox events "for some users aren't found in audit log searches" even when auditing is on.
- **Verdict:** PARTLY
- **Holds:** The claim holds.
- **Missing cause:** The claim omits the cause, which is licensing.
- **Source:** https://learn.microsoft.com/purview/audit-troubleshooting-scenarios (updated 2026-03-30)
- **Quote:** "Even when mailbox auditing on by default is turned on for your organization, you might notice that mailbox audit events for some users don't appear in audit log searches by using the Microsoft Purview portal, the Search-UnifiedAuditLog cmdlet, or the Office 365 Management Activity API. The reason for this behavior is that mailbox audit events return only for users with E5 licenses when you use one of the previous methods to search the unified audit log."
- **Note:** License-dependent. The workaround is `Set-Mailbox -AuditEnabled $true` per mailbox. A missing mailbox event for a non-E5 user is "not evaluable", not "did not happen".

### B10
- **Claim:** Resource and public-folder mailboxes are not audited.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/purview/audit-mailboxes (updated 2026-06-19)
- **Quote:** "The following table describes mailbox types that mailbox auditing supports by default:". In that table, Public folder mailboxes and Resource mailboxes have no check under "Auditing supported" or "On by default supported".
- **Note:** The same page adds that cross-geo mailbox auditing isn't supported in multigeo tenants.

### B11
- **Claim:** A Purview audit search filtered on Users misses shared-mailbox activity; Microsoft says to search on Keywords instead.
- **Verdict:** CORRECTED
- **Correct statement:** A search filtered on Users (portal) or `-UserIds` (cmdlet) misses shared-mailbox activity and delegate activity. Microsoft's remedy is `Search-UnifiedAuditLog -FreeText (Get-Mailbox <id>).ExchangeGuid`, not the portal Keyword field. The portal Keyword field searches only indexed common-schema content.
- **Sources:**
  - https://learn.microsoft.com/purview/audit-troubleshooting-scenarios (updated 2026-03-30): "Also, using the User dropdown list in the audit log search tool or the Search-UnifiedAuditLog -UserIds doesn't return results for activities performed in a shared mailbox. To search for the activities performed in a specific mailbox or to search for activities performed in a shared mailbox, use the following syntax when running the Search-UnifiedAuditLog cmdlet:"
  - https://learn.microsoft.com/purview/audit-search (updated 2026-06-19): "Terms entered in the Keyword Search field are only searched within indexed content (content within the Audit common schema ). Audit data content in the audit log isn't searched for these keywords."

### B12
- **Claim:** How far back `Search-UnifiedAuditLog` reaches (90, 180 or 365 days) is not settled; it has an undocumented `-LongerRetentionEnabled` whose description reads "{{ Fill LongerRetentionEnabled Description }}".
- **Verdict:** PARTLY
- **Holds:** `-LongerRetentionEnabled` is still undocumented, as is `-LegacyFlow`. The cmdlet page states no reach-back limit.
- **Retention framework:** Purview pages set retention at 180 days (Audit Standard, records on or after 2023-10-17) and one year (E5 users), plus 10 years with the add-on. The Purview search UI accepts at most a 180-day range.
- **Sources:**
  - https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog (updated: not shown): "-LongerRetentionEnabled … {{ Fill LongerRetentionEnabled Description }}".
  - https://learn.microsoft.com/purview/audit-search (updated 2026-06-19): "The maximum date range that you can specify is 180 days. An error is displayed if the selected date range is greater than 180 days."
- **Note:**
  - License- and date-dependent.
  - The cmdlet "is available in Office 365 operated by 21Vianet, but it doesn't return any results."
  - Whether the cmdlet reaches records older than 180 days for E5 users remains unverified.

### B13
- **Claim:** `Search-UnifiedAuditLog` pages with `ResultIndex`/`ResultCount` and has 50,000 and 5,000 limits.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog (updated: not shown)
- **Quotes:**
  - "ReturnLargeSet: This value causes the cmdlet to return unsorted data. By using paging, you can access a maximum of 50,000 results."
  - "The ResultSize parameter specifies the maximum number of results to return. The default value is 100, maximum is 5,000."
- **Note:**
  - ReturnNextPreviewPage is capped at 5,000.
  - Mixing the two SessionCommand values for one SessionId "limited to 10,000 results".
  - The page also lists `AuditSearchRequestMetadata.moreRecordsAvailable` as a progress flag.
  - Microsoft's script guidance: hitting 50,000 means records in the range "likely weren't included" (https://learn.microsoft.com/purview/audit-log-search-script, updated 2026-06-19).

### B14
- **Claim:** `Search-UnifiedAuditLog` and MES exports made without `-HighCompleteness` may omit records.
- **Verdict:** PARTLY
- **Holds:** The switch exists. Microsoft describes it only as trading performance for completeness; no page checked says that results without it omit records.
- **MES (main branch, version 4.1.0):** no use of `-HighCompleteness` anywhere. `Get-UAL` splits time windows to stay under 5,000 records per call.
- **Sources:**
  - https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog (updated: not shown): "The HighCompleteness switch specifies completeness instead performance in the results."
  - https://github.com/invictus-ir/Microsoft-Extractor-Suite/blob/main/docs/source/functionality/M365/UnifiedAuditLog.rst: "If there are more than 5,000 records within the specified time window, only the first 5,000 records are collected, and the rest are ignored."

### B15
- **Claim:** MailItemsAccessed has Sync and Bind modes and is throttled ("unknown: up to the full mailbox for 24 h"); it depends on licensing.
- **Verdict:** PARTLY
- **Holds:** Sync is recorded per folder (all items assumed compromised) and Bind per message, with InternetMessageId aggregated over 2-minute intervals. Licensing applies: it is enabled by default for E3/E5.
- **Not found:** Throttling (any "throttled", 24-hour or 1,000-record behavior) appears on none of the pages checked: audit-log-investigate-accounts (updated 2026-06-24), audit-mailboxes (updated 2026-06-19) and audit-log-activities (updated 2026-11-03).
- **Source:** https://learn.microsoft.com/purview/audit-log-investigate-accounts (updated 2026-06-24)
- **Quotes:**
  - "The MailItemsAccessed action is part of Audit (Standard) functionality. It's part of Exchange mailbox auditing and is enabled by default for users that are assigned an Office 365 E3/E5 or Microsoft 365 E3/E5 license."
  - "So, instead of generating an audit record for each mail item that's synced, the system generates an audit event for the mail folder containing items that were synced. All mail items in the synced folder are assumed to be compromised."
- **Note:**
  - "Sync operations are only recorded when a mailbox is accessed by a desktop version of the Outlook client for Windows or Mac."
  - Deduplication: duplicates within one hour are filtered unless key properties differ.
  - Search visibility for non-E5 users is subject to B9.

### B16
- **Claim:** When sign-ins have aged out, UAL `AADSessionId` and RecordType 15 serve as the session fallback.
- **Verdict:** PARTLY
- **Holds:** Both fields are documented.
- **Design inference:** That they work as a fallback is a design conclusion, not a Microsoft statement.
- **Source:** schema page
- **Quotes:**
  - AppAccessContext: "AADSessionId | … The Microsoft Entra SessionId of the Entra sign-in that was performed by the app on behalf of the user."
  - STS Logon (type 15) DeviceProperties: "This property includes various device details, including Id, Display name, OS, Browser, IsCompliant, IsCompliantAndManaged, SessionId, and DeviceTrustType."
- **Note:** Date-dependent. The 2021 Invictus data has no `AppAccessContext` (B19), so older exports cannot use this fallback.

### B17
- **Claim:** In CSV exports AuditData is a JSON string; exports also suffer depth truncation and `System.Object[]` serialization damage.
- **Verdict:** PARTLY
- **Holds:** AuditData is a JSON object in a CSV column. ConvertTo-Json's default depth is 2, and it warns on truncation from PowerShell 7.1.
- **Not found:** "`System.Object[]` damage" is not described on any Microsoft page checked; it is a known PowerShell `Export-Csv` behavior that no fetched page states.
- **Sources:**
  - https://learn.microsoft.com/purview/audit-log-export-records (updated 2026-06-19): "When you search the audit log and download the search results to a comma-separated value (.csv) file, the file contains a column named AuditData . This column holds extra information about each event."
  - https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/convertto-json?view=powershell-7.5 (updated: not shown): "The default value is 2 . ConvertTo-Json emits a warning if the number of levels in an input object exceeds this number."
- **Note:** Purview CSV export is capped at 50,000 rows (Standard) and 1,000,000 (Premium) and "might omit some audit logs" above that (export page).

### B18
- **Claim:** The Invictus UAL file has 9,611 rows for 5,373 unique `Id` values (local count).
- **Verdict:** CONFIRMED (local recount)
- **Source:** https://github.com/invictus-ir/o365_dataset (HEAD 405ce04, 2026-08-12), `auditrecords.7z` → `auditrecords.csv`.
- **Recount:**
  - 9,611 data rows; 3 rows whose AuditData does not parse as JSON; 5,373 unique `AuditData.Id`.
  - CreationTime range 2021-03-23 to 2021-07-20.
  - The README badge says "records-9,608".
- **Note:** The CSV is a Splunk export of `Search-UnifiedAuditLog` output. Its columns include `CreationDate`, `UserIds`, `Operations`, `RecordType`, `ResultIndex`, `ResultCount` and Splunk fields such as `_raw` and `_indextime`. It is not a Purview portal export, so the CreationDate format is locale style (M/D/YYYY).

### B19
- **Claim:** The Invictus (2021) data has no `AppAccessContext`; it counts 308 user-days raw against 301 case-folded.
- **Verdict:** CONFIRMED (local recount)
- **Source:** as B18
- **Recount:**
  - 0 records with `AppAccessContext`.
  - (UserId, CreationTime date) pairs: 308 raw and 301 case-folded, identical with or without deduplication by Id and with UserId taken from AuditData or from the `UserIds` column.
- **Note:** Counting days from the CSV `CreationDate` text gives different numbers (318/312) because of its M/D/YYYY format.

## C. Entra ID, Graph, Exchange and identity keys

### C1
- **Claim:** Graph evolvable-enum fields return newer members as `unknownFutureValue` unless the request carries `Prefer: include-unknown-enum-members`; this affects beta signIn `authenticationProtocol`.
- **Verdict:** PARTLY
- **Holds:** The header and the beta `authenticationProtocol` example are confirmed.
- **Not stated:** The best-practices page says only that unknown members are not returned by default. It does not say they are substituted with `unknownFutureValue`.
- **Sources:**
  - https://learn.microsoft.com/graph/best-practices-concept (updated 2024-11-07): "By default, a GET operation returns only known members for properties of evolvable enum types and your application needs to handle only the known members. If you design your application to handle unknown members as well, you can opt in to receive those members by using an HTTP Prefer request header:" (`Prefer: include-unknown-enum-members`)
  - https://learn.microsoft.com/graph/api/resources/signin?view=graph-rest-beta (updated 2025-11-28), `authenticationProtocol`: "Use the Prefer: include-unknown-enum-members request header to get the following values from this evolvable enum : authenticationTransfer , nativeAuth , … prtGrant , seamlessSso , prtBrokerBased , prtNonBrokerBased , onBehalfOf , samlOnBehalfOf ."
- **Note:** Other masked beta signIn enums are `crossTenantAccessType` (`passthrough`) and `incomingTokenType` (`remoteDesktopToken`, `refreshToken`). Without the header, values the design depends on (for example `prtGrant`, `refreshTokenGrant`, `onBehalfOf`, and the `refreshToken` incoming token type) are not returned: a silent false negative.

### C2
- **Claim:** These signIn fields exist only in beta: `sessionId`, `uniqueTokenIdentifier`, `authenticationProcessingDetails`, `incomingTokenType`, `originalTransferMethod`, `signInEventTypes`.
- **Verdict:** CONFIRMED
- **Sources:**
  - https://learn.microsoft.com/graph/api/resources/signin?view=graph-rest-1.0 (updated 2025-11-28): none of the six names occurs anywhere on the v1.0 page (case-insensitive search of the full page text: 0 matches).
  - The beta page (updated 2025-11-28) lists all six, for example "sessionId | String | Identifier of the session that was generated during the sign-in."
- **Note:** `authenticationProtocol` is also beta-only.

### C3
- **Claim:** The Graph `$metadata` for v1.0 and beta was taken from msgraph-metadata commit `fd42f0e`, dated 2026-10-06.
- **Verdict:** CONFIRMED
- **Source:** https://github.com/microsoftgraph/msgraph-metadata (git clone)
- **Evidence:** `fd42f0e5bcd96b0c5edd5e62e2956a1dc1c5d17a 2026-10-06 "Update clean beta metadata file with 247501 [skip ci] (#1218)"`. Its parent `15780e9` (same day) is "Update clean v1.0 metadata file with 247501", so the tree at `fd42f0e` holds both refreshed files.
- **Note:** The repository owner is `microsoftgraph`, not `microsoft`. `fd42f0e` itself changes only the beta files.

### C4
- **Claim:** Agent sign-ins "might appear across each of the four sign-in log types".
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/entra/agent-id/sign-in-audit-logs-agents (updated 2026-05-01)
- **Quote:** "Because agents can sign in with either user-delegated or app-only permissions, their sign-ins might appear across each of the four sign-in log types."

### C5
- **Claim:** For federated authentication, successful sign-ins are stored in Entra ID and failed sign-ins only at the IdP.
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/security/operations/incident-response-playbook-password-spray (updated 2026-11-03)
- **Quote:** "If the authentication is federated, then successful sign-ins are stored in Microsoft Entra ID. The failed sign-ins are in their Identity Provider (IDP)."
- **Note:** The page does not say "only", but it locates failures at the IdP. Spray detection on federated domains therefore needs AD FS or IdP logs.

### C6
- **Claim:** Device-code to PRT chain: Broker client `29d9ed98-…`, then Device Registration Service `01cb2876-…`, then a registration within 60 minutes, then `primaryRefreshToken` sign-ins from that device.
- **Verdict:** PARTLY
- **Holds:** The chain (Broker client ID in device-code flow → refresh token → Device Registration Service token → actor device registration → PRT) is confirmed by Microsoft.
- **Not found:** The two client-ID GUIDs and the 60-minute window. Microsoft says only "close-in-time device registrations".
- **Source:** https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/ (published 2025-02-13; updates 2025-02-14 and 2026-07-31 per the fetch tool)
- **Quote:** "Using this client ID enables Storm-2372 to receive a refresh token that can be used to request another token for the device registration service, and then register an actor-controlled device within Entra ID. With the same refresh token and the new device identity, Storm-2372 is able to obtain a Primary Refresh Token (PRT) and access an organization’s resources."

### C7
- **Claim:** FOCI family refresh tokens allow refresh-token hopping between first-party clients.
- **Verdict:** CONFIRMED (third-party primary research; Microsoft does not document FOCI behavior)
- **Source:** https://github.com/secureworks/family-of-client-ids-research (README)
- **Quote (as returned by the fetch tool):** a family refresh token "can be redeemed for access tokens for every/any/all other family client applications."
- **Note:** According to the same README, Microsoft's documentation mentions FOCI only by name. Treat FOCI behavior as researched, not as vendor-documented.

### C8
- **Claim:** AADSTS 65001 against a foreign app marks a user who clicked an OAuth-redirect lure. Every first-factor-succeeded AADSTS code from spray infrastructure means "password known", and 50072 calls for a method-registration check.
- **Verdict:** PARTLY
- **Holds:** The code meanings are as documented.
- **Analyst inference:** The lure and "password known" readings are inferences, not Microsoft statements.
- **Source:** https://learn.microsoft.com/entra/identity-platform/reference-error-codes (updated 2025-02-03)
- **Quotes:**
  - "AADSTS65001 | DelegationDoesNotExist - The user or administrator hasn't consented to use the application with ID X."
  - "AADSTS50072 | UserStrongAuthEnrollmentRequiredInterrupt - User needs to enroll for second factor authentication (interactive)."
- **Note:** The page does not classify codes by "first factor succeeded". Any such list (50074, 50076, 50079, 50158, 53003 and others) is the design's own mapping and must be labeled as such.

### C9
- **Claim:** Exchange RBAC for Applications grants are "independent of the unscoped grants in Microsoft Entra ID"; the effective permission is their union; Microsoft calls the consolidated Entra view "upcoming".
- **Verdict:** CONFIRMED
- **Source:** https://learn.microsoft.com/exchange/permissions-exo/application-rbac (updated 2026-08-21)
- **Quotes:**
  - "These permission grants are independent of the unscoped grants in Microsoft Entra ID."
  - "In other words, the assigned permissions are a union operation on the permissions from Microsoft Entra ID and the permissions assigned in Exchange Online RBAC."
  - "To ensure admins have a consolidated view of app permissions, we surface these permissions granted in Exchange Online in a Microsoft Entra admin experience. This feature is upcoming, stay tuned."

### C10
- **Claim:** Basic auth for SMTP AUTH is "currently available" and can be enabled per mailbox; `Get-TransportConfig` has `SmtpClientAuthenticationDisabled`; the EAC SMTP AUTH clients report covers up to 90 days.
- **Verdict:** CONFIRMED (date-dependent)
- **Sources:**
  - https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/deprecation-of-basic-authentication-exchange-online (updated 2026-07-16): "Although SMTP AUTH is currently available, Microsoft has announced plans to retire Basic authentication for SMTP AUTH in Exchange Online."
  - https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission (updated 2026-09-16): `Get-TransportConfig | Format-List SmtpClientAuthenticationDisabled`; per mailbox `Set-CASMailbox -Identity <MailboxIdentity> -SmtpClientAuthenticationDisabled <$true | $false | $null>`.
  - https://learn.microsoft.com/exchange/monitoring/mail-flow-reports/mfr-smtp-auth-clients-report (updated 2025-06-26): "By default, the report shows data for the last 7 days." / "You can specify a date range up to 90 days."
  - Timeline: https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835 (published 2026-01-27, updated 2026-01-29). Quotes as returned by the fetch tool: "End of December 2026: SMTP AUTH Basic Authentication will be disabled by default for existing tenants." and "Second half of 2027: Microsoft will announce the final removal date for SMTP AUTH Basic Authentication."
- **Note:** This affects a v0.3.0 (early 2027) snapshot. An org-level or per-mailbox SMTP AUTH enablement after December 2026 is a deliberate re-enable. The timeline post says it applies to "all cloud environments" (per the fetch tool).

### C11
- **Claim:** An organization setting `RejectDirectSend` exists; how attackers abuse Direct Send was not verified.
- **Verdict:** PARTLY
- **Holds:** The setting is confirmed.
- **Scope only:** Microsoft's blog states what the setting covers but does not describe attacker abuse in a quotable passage.
- **Sources:**
  - https://learn.microsoft.com/powershell/module/exchangepowershell/set-organizationconfig (updated: not shown): "The RejectDirectSend parameter specifies whether to block Direct Send in your organization."
  - https://techcommunity.microsoft.com/blog/exchange/introducing-more-control-over-direct-send-in-exchange-online/4408790 (published 2025-04-28, updated 2026-05-20). Quote as returned by the fetch tool: "By its definition, Reject Direct Send covers anonymous messages sent from your own domain to your organization’s mailboxes."
- **Note:**
  - Cloud-dependent. Per the same post (fetch tool): "RejectDirectSend setting is currently not enabled for GCC-High, DoD and USNat/USSec environments."
  - The mail-flow page (updated 2026-09-16) says "We're working on an option to disable Direct Send by default to protect customers."

### C12
- **Claim:** `Get-MessageTraceV2` replaces the retired `Get-MessageTrace`, and `Get-MessageTraceDetailV2` exists.
- **Verdict:** PARTLY
- **Holds:** V2 replaces V1, and `Get-MessageTraceDetailV2` exists.
- **Correction:** Learn calls V1 replaced and "will eventually be deprecated", not retired.
- **Sources:**
  - https://learn.microsoft.com/powershell/module/exchangepowershell/get-messagetrace (updated: not shown): "This cmdlet is replaced by the Get-MessageTraceV2 cmdlet and will eventually be deprecated."
  - https://learn.microsoft.com/powershell/module/exchangepowershell/get-messagetracedetailv2 (updated: not shown): "You can use this cmdlet to search message data for the last 90 days. You can only query 10 days worth of data per query."
- **Note:**
  - V2 needs Exchange Online PowerShell module 3.7.0 or later (EAC message trace page).
  - Throttling: "A maximum of 100 query requests are accepted within a 5 minute running window."
  - MES `Get-MessageTraceLog` already calls `Get-MessageTraceV2`.

### C13
- **Claim:** Identity keys to resolve: objectId, UPN history, PUID (`UserKey`), mailbox GUID, SID, aliases, `#EXT#` guest UPNs, `ServicePrincipal_` actors and `UserId` case variants.
- **Verdict:** PARTLY
- **Holds:** `UserKey` = PUID is confirmed. The Actor identity types UPN, PUID, SPN and Other are documented.
- **Design list:** The rest is a design list; `#EXT#` and the `ServicePrincipal_` prefix do not appear on the schema page.
- **Source:** schema page
- **Quote:** "UserKey | … An alternative ID for the user identified in the UserId property. This property is populated with the passport unique ID (PUID) for events performed by users in SharePoint, OneDrive, and Exchange."
- **Note:** In the Invictus data, 93 of 670 RecordType 8 records carry a `ServicePrincipal_`-prefixed Actor ID (local count), so the prefix occurs in real exports. Case variants are confirmed locally (B19: 308 vs 301).

### C14
- **Claim:** The `Actor` list of a record type 8 (AzureActiveDirectory) entry mixes the acting user with the client app.
- **Verdict:** CONFIRMED (local recount; Microsoft's schema does not say it)
- **Schema:** Actor is "The user or service principal that performed the action" (Collection of IdentityTypeValuePair; types Claim, Name, Other, PUID, SPN, UPN). Source: the schema page.
- **Local:** In the Invictus data, a minority, 38 of 670 RecordType 8 records, list a UPN together with a Name-type entry that is a first-party application's display name ("Microsoft Office 365 Portal" 29, "Office 365 SharePoint Online" 9).
- **Note:**
  - The type numbers are inferred from the enum order on the schema page (Claim 0, Name 1, Other 2, PUID 3, SPN 4, UPN 5). All 532 Type 5 IDs in these records contain "@", which fits UPN.
  - Date-dependent (2021 data); not re-checked on current exports.

## D. Threat activity

### D1
- **Claim:** Storm-1811 pattern: mail bombing, then Teams or phone vishing, then remote-control access. Microsoft also reported cross-tenant help-desk cases in 2026.
- **Verdict:** PARTLY
- **Holds:** Vishing by phone and Teams, then Quick Assist and RMM access, are attributed to Storm-1811. The 2026 cross-tenant help-desk post exists and ties mail bombing to that pattern.
- **Not attributed:** In the 2024 post the email-flood step is introduced generically ("In other cases, threat actors initiate link listing attacks – a type of email bombing attack…"), not as a step Microsoft attributes to Storm-1811.
- **Sources:**
  - https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/ (published 2024-05-15, June 2024 update): "The observed activity begins with impersonation through voice phishing ( vishing ), followed by delivery of malicious tools, including remote monitoring and management (RMM) tools like ScreenConnect and NetSupport Manager, malware like Qakbot, Cobalt Strike, and ultimately Black Basta ransomware." and "At the end of May 2024, Microsoft observed Storm-1811 using Microsoft Teams to send messages to and call target users."
  - https://www.microsoft.com/en-us/security/blog/2026/04/18/crosstenant-helpdesk-impersonation-data-exfiltration-human-operated-intrusion-playbook/ (published 2026-04-18): cross-tenant Teams help-desk impersonation, with ChatCreated followed by "mailbombing or URL click alerts" (see B7).
- **Note:** The 2024 post describes the email flood ("link listing") ahead of the call. According to the fetch tool, the 2026 post does not name Storm-1811.

### D2
- **Claim:** Storm-1747 operates Tycoon2FA; Storm-2755 and Storm-2657 run AiTM and SharePoint-lure BEC waves.
- **Verdict:** PARTLY
- **Holds:** Storm-1747 and Tycoon2FA. AiTM for both Storm-2755 and Storm-2657.
- **Correction:** Both are payroll-diversion ("payroll pirate") actors. Storm-2657 hits HR SaaS (Workday) and Storm-2755 targets Canadian employees.
- **Not found:** No SharePoint lure is described for either: the Storm-2657 post does not mention SharePoint (fetch tool), and the Storm-2755 post names SEO poisoning or malvertising as initial access.
- **Sources:**
  - https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/ (published 2026-03-04): "The phishing kit - developed, supported, and advertised by the threat actor tracked by Microsoft Threat Intelligence as Storm-1747 - provided adversary-in-the-middle (AiTM) capabilities that allowed even less skilled threat actors to bypass multifactor authentication (MFA), significantly lowering the barrier to conducting account compromise at scale."
  - https://www.microsoft.com/en-us/security/blog/2025/10/09/investigating-targeted-payroll-pirate-attacks-affecting-us-universities/ (published 2025-10-09). Quote as returned by the fetch tool: "the threat actor gained initial access through phishing emails crafted to steal MFA codes using adversary-in-the-middle".
  - Storm-2755: see D3.
- **Note:** Microsoft's Digital Crimes Unit disrupted Tycoon2FA in March 2026 (Tycoon2FA post), so the kit's 2026 volume is far lower.

### D3
- **Claim:** In the Storm-2755 "payroll pirate" attacks, a user-agent switch within one session marks replay.
- **Verdict:** CONFIRMED
- **Source:** https://www.microsoft.com/en-us/security/blog/2026/04/09/investigating-storm-2755-payroll-pirate-attacks-targeting-canadian-employees/ (published 2026-04-09)
- **Quote:** "When the session shifts from legitimate user activity to threat actor control, the user-agent for the session changes to Axios; typically, version 1.7.9, however the session ID will remain consistent, indicating that the token has been replayed."
- **Note:** The post also records "a 50199 sign-in interrupt error immediately before Storm-2755 successfully compromised the account".

### D4
- **Claim:** Named actors and techniques: Storm-2372 device-code phishing, Midnight Blizzard, Octo Tempest/Scattered Spider, Void Blizzard, Storm-0501, Silk Typhoon, Storm-1674.
- **Verdict:** PARTLY
- **Holds:** All seven names appear in Microsoft's naming table, and Octo Tempest is mapped to "SCATTERED SPIDER, 0ktapus". Storm-2372's device-code phishing is confirmed (C6).
- **Not checked:** The techniques of the other six were not checked against their reports.
- **Sources:**
  - https://learn.microsoft.com/unified-secops/microsoft-threat-actor-naming (updated 2026-10-21): table rows, for example "Octo Tempest | Financially motivated | SCATTERED SPIDER, 0ktapus".
  - https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/ (per the fetch tool): "Storm-2372’s device code phishing campaign has been active since August 2024."

### D5
- **Claim:** BEC through a compromised mailbox is the most frequent pattern that reaches Exchange.
- **Verdict:** NOT FOUND
- **Checked:** the Microsoft blog posts listed in D1 to D3; no prevalence ranking found. A ranking would need a vendor report (for example the Digital Defense Report), and none was fetched.

### D6
- **Claim:** Session or token replay is the most widely shared identity detection idea after password spray.
- **Verdict:** NOT FOUND
- **Checked:** no primary source ranks detection ideas. This is the earlier agent's own survey result, not a fact that can be cited.

## E. Third-party tools, datasets and licenses

### E1
- **Claim:** MES triage skips some organization-wide tasks when it is filtered by user.
- **Verdict:** CONFIRMED
- **Source:** https://github.com/invictus-ir/Microsoft-Extractor-Suite/blob/main/docs/source/functionality/Tools/Mes-Triage.rst
- **Quote (local clone, line 203):** "**Organization-wide tasks**: Some tasks automatically skip when UserIds are specified (e.g., Get-TransportRules)".
- **Note:** Only `Get-TransportRules` is named as an example.

### E2
- **Claim:** The MES template operation names come from a GPL-2.0 source.
- **Verdict:** CONFIRMED
- **Source:** https://github.com/invictus-ir/Microsoft-Extractor-Suite (main, commit 369182e, 2026-11-10; ModuleVersion 4.1.0). `LICENSE` begins "GNU GENERAL PUBLIC LICENSE Version 2, June 1991". The templates are `Templates/*.psd1` (Comprehensive, Quick, Slow_Mail_UAL, Standard, [custom]) in the same repository.
- **Note:** GPL-2.0 is not compatible with relicensing under Apache-2.0. Use only the function names as facts, or recognize the files without copying them.

### E3
- **Claim:** Hawk and DFIR-O365RC are both maintained; the October digests rated their output formats P1 ingest.
- **Verdict:** PARTLY
- **Hawk** (https://github.com/T0pCyber/hawk, MIT): the default branch `master` was last committed 2025-02-23 and `Development` 2025-03-02. A feature branch `feature/agent-identity-collectors` was committed 2026-06-10.
- **DFIR-O365RC** (https://github.com/ANSSI-FR/DFIR-O365RC, GPL-3.0): `main` was last committed 2025-09-22. Its README states the 2.0.0 refactor of August 2024.
- **Assessment:** Both show activity within the last 21 months, but Hawk's default branch has not changed since February 2025, so "maintained" is weak for Hawk.
- **Not checkable:** The "P1 ingest" rating is an internal digest judgment.
- **Note:** DFIR-O365RC's UAL collection uses the Graph `New-MgBetaSecurityAuditLogQuery` (README table: "Unified Audit Log / Purview | 180 days"). Its license is GPL-3.0, not Apache-compatible for copying.

### E4
- **Claim:** Timesketch can import the planned JSONL export.
- **Verdict:** CONFIRMED (with conditions)
- **Source:** https://github.com/google/timesketch/blob/master/docs/guides/user/import-from-json-csv.md (master bb8cdc0, 2026-11-10)
- **Quote:** "You can ingest timeline data from a JSONL or CSV file. You can have any number of attributes/columns as you wish but there are some mandatory fields that Timesketch needs in order to render the events in the UI."
- **Note:**
  - The mandatory fields are `message`, `datetime` (ISO 8601) and `timestamp_desc`.
  - "The filename must end with `.csv / .jsonl` otherwise the import will fail."
  - OpenSearch ignores keyword/wildcard sub-fields over 32,766 bytes.

### E5
- **Claim:** Dataset licenses: Splunk attack_data Apache-2.0; OTRF GoldenSAMLADFSMailAccess MIT; Azure-Sentinel training lab MIT; Splunk BOTS v3 CC0; CISA ScubaGear sample CC0; Invictus IR o365_dataset CC BY 4.0.
- **Verdict:** CONFIRMED (repository-level licenses)
- **Sources** (LICENSE files read from each repository's default branch):
  - github.com/splunk/attack_data: "Apache License Version 2.0"
  - github.com/OTRF/Security-Datasets: "MIT License"
  - github.com/Azure/Azure-Sentinel: "MIT License"
  - github.com/splunk/botsv3: "CC0 1.0 Universal"
  - github.com/cisagov/ScubaGear: "CC0 1.0 Universal"
  - github.com/invictus-ir/o365_dataset: "Attribution 4.0 International", with CITATION.cff `license: CC-BY-4.0`
- **Note:**
  - Date-dependent for Invictus: the LICENSE and CITATION files were added in commit 894de26 (2026-07-28) and merged 2026-08-12 (405ce04). Before that, from 2021 to July 2026, the repository had no license file.
  - Attribution must cite Invictus IR per CITATION.cff.

### E6
- **Claim:** In Splunk attack_data at commit 4389fa7, 9 dataset YAMLs carry a statement that tenant details were replaced and 23 do not.
- **Verdict:** PARTLY
- **Holds:** Commit `4389fa7a4e74a7c083c0fbe448fa2c7c32378981` exists (2026-10-06, "Merge pull request #1237"). Some YAMLs carry the statement, for example `datasets/attack_techniques/T1078.004/azure_ad_service_principal_authentication/azure_ad_service_principal_authentication.yml`: "Tenant specific details have been replaced in the dataset including tenant id, user …".
- **Could not check:** The 32-file subset behind "9 vs 23" was not recovered, so the counts cannot be checked.
- **Local count:** Across all 92 YAMLs at that commit whose path names O365, Azure AD, Entra, M365 or Office, 32 carry a replaced/sanitized/anonymized statement and 60 do not.

### E7
- **Claim:** The Invictus dataset is described by its publisher as live BEC attacks (description added 2026-07-28 from a contributor fork). It was not sanitized by the publisher, and some addresses are Microsoft 365 sample personas.
- **Verdict:** PARTLY
- **Holds:** The README now says "real-world dataset … capturing live business email compromise (BEC) attacks". This text came in commit 894de26 (2026-07-28) from a contributor's branch, merged by the publisher on 2026-08-12. The 2021–2022 README said only "The dataset contains all kinds of suspicious/malicious data" and asked readers "try not to attack any of the environments or IP-addresses mentioned in the dataset". No README version mentions sanitization.
- **Could not check:** "Sample personas" was not checked; it would need reading personal fields.
- **Source:** https://github.com/invictus-ir/o365_dataset (README at 405ce04 and at b3361cd).

### E8
- **Claim:** The Azure-Sentinel training-lab data is a pre-recorded recording from Microsoft demo tenants; the OTRF data is a SimuLand lab capture with placeholder IPs and GUIDs; the ScubaGear sample comes from a sanitized tenant with placeholder names.
- **Verdict:** PARTLY
- **Holds:**
  - Azure-Sentinel: "pre-recorded data". Source: https://github.com/Azure/Azure-Sentinel/tree/master/Solutions/Training/Azure-Sentinel-Training-Lab README: "The lab deploys a Microsoft Sentinel workspace and ingests pre-recorded data to simulate scenarios that showcase various Microsoft Sentinel features."
  - OTRF: the dataset README links the SimuLand lab `labs/01_GoldenSAMLADFSMailAccess`.
- **Not checked:** "Demo tenants", the placeholder IPs and GUIDs, and the ScubaGear "sanitized tenant".
- **Note:** ScubaGear `PowerShell/ScubaGear/Sample-Reports/` was last changed 2026-10-21 (cce2bcf), after the staging, so a staged copy may differ from the current files.

### E9
- **Claim:** Detection-content licenses: Azure-Sentinel MIT; SigmaHQ DRL 1.1; Splunk security_content Apache-2.0; Elastic detection-rules Elastic License 2.0 (ideas only).
- **Verdict:** CONFIRMED
- **Sources** (LICENSE files):
  - Azure/Azure-Sentinel: "MIT License"
  - SigmaHQ/sigma: "The rules contained in the SigmaHQ repository … are released under the Detection Rule License (DRL) 1.1"
  - splunk/security_content (default branch `develop`): "Apache License Version 2.0"
  - elastic/detection-rules `LICENSE.txt`: "Elastic License 2.0"
- **Note:**
  - DRL 1.1 and Elastic License 2.0 are not Apache-2.0-compatible for copying rules.
  - The Sigma specification and logo are public domain.

### E10
- **Claim:** Microsoft's Security Testing Rules of Engagement apply to the tenant owner, and Microsoft may interrupt tests in progress.
- **Verdict:** CONFIRMED
- **Source:** https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement (date not shown)
- **Quotes (as returned by the fetch tool):**
  - "All encouraged testing activities must be performed within your own tenant or assets"
  - "Microsoft may, at our discretion, interrupt attacks in progress by you or your agents"

---

## Facts the design needs that the list lacks

1. **Graph Audit Search API (auditLogQuery) is a v1.0 UAL source with its own caps.** It is a third export path besides `Search-UnifiedAuditLog` and the Management Activity API; MES (`Get-UALGraph`) and DFIR-O365RC already use it.
   - https://learn.microsoft.com/graph/api/resources/security-auditlogquery?view=graph-rest-1.0 (updated 2026-10-10, namespace microsoft.graph.security): "Represents a query against the Microsoft 365 unified audit log."
   - https://learn.microsoft.com/graph/throttling-limits (updated 2026-02-06):
     - Baseline limits: at least 200 submissions per day, at least 50 queued or running queries, and at least 1,000,000 records per query.
     - "If a query exceeds its record-count limit, record generation stops at the applicable threshold and the query completes successfully with information indicating that the limit was exceeded."
     - The property that carries it, under "Identify a query that exceeded its record-count limit" (checked 2026-11-12): `isRecordCountLimitExceeded`, "Indicates whether the query exceeded its per-query record-count limit. Treat this property as the authoritative indicator."
   - This is a truncation the importer must flag.
2. **Purview portal search and export caps.** Source: https://learn.microsoft.com/purview/audit-log-export-records (updated 2026-06-19).
   - "When you use Audit (Standard), you can export up to 50,000 records to a .csv file from a single audit search query. For Audit (Premium), the export limit increases to 1,000,000 records."
   - The portal date range is at most 180 days (https://learn.microsoft.com/purview/audit-search, updated 2026-06-19).
   - License-dependent. A row count exactly at 50,000 or 1,000,000 marks a truncated export.
3. **Non-user audit records have a fixed one-year retention.** Source: https://learn.microsoft.com/purview/audit-solutions-overview (updated 2026-05-18), footnote 2.
   - "Audit records generated by non-user entities (such as service principal actions, system events, and application activities) are retained for a fixed period of one year."
   - The footnote sits under the 10-year retention row. Whether it applies to Audit (Standard) tenants is not stated plainly.
4. **Management Activity API reaches only 7 days back, with per-cloud endpoints.** Source: https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-reference (updated 2024-12-03).
   - startTime and endTime "must be no more than 24 hours apart, with the start time no more than 7 days in the past."
   - Separate endpoints exist for GCC (`manage-gcc.office.com`), GCC High (`manage.office365.us`) and DoD.
   - Cloud-dependent. An API-collected archive covers only what the customer pulled.
5. **Message trace report caps.** Source: https://learn.microsoft.com/exchange/monitoring/trace-an-email-message/new-message-trace (updated 2026-09-16).
   - EAC Summary report "returns up to 20,000 results". The Enhanced summary report returns up to 100,000, the Extended report up to 1,000, and CSV files are capped at 800 MB.
   - Start-HistoricalSearch allows 250 searches per 24 hours over 90 days (https://learn.microsoft.com/powershell/module/exchangepowershell/start-historicalsearch, updated: not shown).
   - Get-MessageTraceV2: at most 5,000 per query, no pagination.
6. **SMTP AUTH Basic is disabled by default from the end of December 2026** for existing tenants, and the final removal date will be announced in the second half of 2027 (C10; dates as returned by the fetch tool from the Tech Community post). This changes how a v0.3.1 SMTP AUTH snapshot reads.
7. **RejectDirectSend has a cloud gap.** It is not enabled in GCC High, DoD or USNat/USSec (C11), so its absence there is not a misconfiguration finding.
8. **Entra ID Protection risky sign-ins retention.** Source: https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention (updated 2026-03-25).
   - Retention table: "Risky sign-ins | 7 days | 30 days | 90 days" (Free, P1, P2) and "Risky users | No limit".
   - "Risky users and workload identities are not deleted until the risk has been remediated."
   - "For security signals, the collection process starts when you opt in to use the Identity Protection Center."
9. **The `signInActivity` date boundaries.** `lastSuccessfulSignInDateTime` is available only from 2023-12-01 and is not backfilled. Non-interactive data goes back to May 2020 (A10). A null value before those dates is "not evaluable".
10. **Search-UnifiedAuditLog session pitfalls.** Source: https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog (updated: not shown).
    - Mixing ReturnLargeSet and ReturnNextPreviewPage for one SessionId caps output at 10,000.
    - `AuditSearchRequestMetadata.moreRecordsAvailable` signals more results.
    - In 21Vianet the cmdlet "doesn't return any results".
    - Microsoft's script guidance treats exactly 50,000 results as incomplete (B13).
