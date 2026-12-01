# valkyrie-ir v0.3.0 and v0.3.1 design: Entra ID and Microsoft 365

Status: proposed. It builds on `valkyrie-ir` 0.2.0.dev1 as the repository holds it. The owner's decisions are
binding (split release; test data built from a synthetic generator and public captures, Invictus excerpts under
CC BY 4.0 with attribution; scope additions as chosen below; checked references on every playbook step and
detection; containment and remediation out of scope; nothing new depends on a language model or the network; no
GPL, DRL or Elastic-licensed text or code copied in). Dates are set by the owner; this document sizes work in steps.

## How to read this document

- **Claim tags.** `[A1]` to `[E10]` are the claim IDs of `.v030-design/claims-verified.md`. `[F1]` to `[F10]` are the
  ten numbered items of its section "Facts the design needs that the list lacks", in their order there. Section 14
  lists every tag with its source URL. A claim marked PARTLY, NOT FOUND or open there is treated here as unknown,
  and the design gives "not evaluable" for it.
- **Code facts** name the file they come from, for example (code: `case.py`).
- **(assumption)** marks a statement grounded in neither the code nor `claims-verified.md`. Each one is either checked
  in a milestone (section 11) or listed as a question (section 13).
- **Names.** Coverage codes, field states, table and function names are this design's proposals. Compatibility items
  are numbered K1 to K9 so that they do not collide with claim IDs.

## 1. Summary

- **v0.3.0 is intake and coverage.** It reads the Unified Audit Log (UAL) in its common export shapes, Entra ID
  sign-in and audit downloads and Graph lists, Exchange message trace, the Defender for Office 365, alert, quarantine,
  submission and hygiene record types already in the UAL, and a small set of coverage-input snapshots. It recognizes
  Hawk and DFIR-O365RC output without parsing it. It states, per source, user and time interval, what the evidence
  covers and why not where it does not, with retention deadlines. It adds `m365 timeline` and `m365 pivot` with a
  JSONL export, and the intake-and-coverage playbook P0. It runs no detections.
- **v0.3.1 is detections and playbooks.** The full snapshot pack, the findings ledger, the twelve required detections
  and eleven "should" detections, the remaining playbooks, the IOC sweep, the Claude Code plugin and published
  evaluation, and the withdrawal of `analyze_cloud_logs` from the MCP server.
- **The core grows a source-independent seam.** One source-type registry for every pack, per-source tables, store
  schema 3 for new entries, coverage codes, field states and roles, a time model, a snapshot library generalized
  from the SendGrid configuration pack, DuckDB hardening and an audit checkpoint. SendGrid reports, shareable reports
  and restricted files stay as they are, and cases written by 0.2.0.dev1 open, verify and report unchanged.
- **The anchor is the case with the least evidence**: Entra ID Free or a Business plan, collected after the 7-day
  sign-in retention, with the UAL as the main source. Every v0.3.0 statement is written to be true on that evidence.

## 2. Scope

### 2.1 v0.3.0: intake and coverage

1. Core seam: one source-type registry, the generic intake driver, per-source tables, store schema 3, reader rules
   for older and newer cases (section 6).
2. Core semantics: coverage codes and qualifiers over a scope model, field states and roles, the time model, IP
   classes and analyst-supplied IP-to-ASN data, the Microsoft 365 subset of the actor model with identity
   resolution, dated knowledge files (section 6).
3. The four core changes of the roadmap's v0.3.0 section: per-source tables, audit append from the tail, DuckDB
   extension downloads off, read-only query connections without external file access (section 6.10).
4. Snapshot intake and diff in the core, and the coverage-input snapshot kinds that coverage reads: audit
   configuration, mailbox audit settings, licenses and per-user license assignments, tenant and domains
   (section 6.8).
5. Parsers for the UAL (Purview portal CSV, `Search-UnifiedAuditLog` CSV and JSON, Graph `auditLogQuery` records,
   Management Activity API content, Microsoft-Extractor-Suite UAL output), Entra ID (portal sign-in and audit
   downloads, Graph `signIns` and `directoryAudits` lists in v1.0 and beta, Microsoft-Extractor-Suite sign-in and
   audit output), message trace (`Get-MessageTraceV2` and `Get-MessageTraceDetailV2` CSV, EAC downloadable reports)
   (sections 4 and 5).
6. The Defender for Office 365, alert, quarantine, user-submission and hygiene record types in the UAL: record types
   28, 29, 40, 41, 47, 51, 61, 64 and 65, parsed with their observability by license [B1], [B2], [B3], [B4].
7. Recognition of Hawk and DFIR-O365RC output: hashed, labeled with the collector, completeness "not evaluable",
   never parsed under another collector's assumptions.
8. Commands: `m365 inspect`, `m365 coverage`, `m365 report` (coverage-centered, with `--shareable`),
   `m365 timeline` and `m365 pivot` (by identity, session or token ID, IP address, app, device, `InternetMessageId`)
   with a JSONL export Timesketch can import [E4], `m365 restricted` (section 7).
9. Playbook P0, intake and coverage, declared in the catalog with checked references (section 9).
10. The synthetic tenant generator for the intake and coverage scenarios, and the first public excerpts (section 10).

### 2.2 v0.3.1: detections and playbooks

1. The snapshot pack: inbox and transport rules, forwarding, delegation, OAuth grants, authentication methods,
   Conditional Access, devices, role assignments, app and service-principal credentials, Exchange RBAC for
   Applications assignments [C9], `Get-CASMailbox` protocol settings and `Get-TransportConfig`
   `SmtpClientAuthenticationDisabled` [C10], the last-use reports `appCredentialSignInActivities` [A8],
   `servicePrincipalSignInActivities` [A9] and user `signInActivity` [A10], and the deleted-items snapshot [A14].
2. Event-sourced inventory: objects rebuilt from their creation events in the UAL and the directory audit log, so
   that deleted objects still show.
3. Entra ID Protection (risky users, risky sign-ins, risk detections) [F8], storage `PT1H.json` archives and raw
   Graph page sets beyond the list shapes of v0.3.0.
4. The findings ledger: every citation re-checked against the cited records; approval only from a human examiner.
5. Detections: 12 required (D01, D02-lite, D03, D04, D06, D07, D08, D10 audit half, D12, D14, D15, D19) and 11
   "should" (D05, D09, D10 sign-in half, D26-lite, D27, D41 to D46), each with positive, lookalike and not-evaluable
   fixtures and a defined result on UAL-only evidence. D19 is the check for text aimed at language models.
6. Playbooks: P0 extended, the compromised-identity spine with P1 to P5 as its branches, P6 with an actor-centric
   mode, P7, P8 and P10 (ten playbooks; the spine is counted as one).
7. The tenant-wide IOC sweep.
8. The Claude Code plugin and the published evaluation.
9. `analyze_cloud_logs` leaves the host-forensics MCP server, when the detections that replace it exist.

### 2.3 In neither release

- Containment, remediation and any write to a tenant; collecting evidence from a live tenant or API (roadmap, Out of
  scope). Every collector named here is one the analyst ran.
- Anything that needs a language model or a network connection.
- Log Analytics and Sentinel exports (v0.4), Microsoft Graph activity logs (v0.5; they exist only with P1 or P2 and a
  diagnostic setting created before the incident [A7]), Defender XDR advanced-hunting tables (v0.6), Intune audit.
- Teams-to-remote-access with a host join, insider theft and cloud-stage ransomware playbooks (later releases).
- Copying code or rules from Microsoft-Extractor-Suite (GPL-2.0) [E2], DFIR-O365RC (GPL-3.0) [E3], SigmaHQ rules
  (DRL 1.1) or Elastic detection rules (Elastic License 2.0) [E9]. Their output may be read as tool output.
- Detecting forged identity-provider tokens; Copilot prompt content; PST, OST and eDiscovery content review.
- More than one tenant per case (a case holds one tenant ID; evidence that names a second one is reported, not
  merged; see Q12).

## 3. The evidence anchor

This design chooses its anchor case; no source checked gives the share of cases that look like it (the prevalence
claims D5 and D6 are NOT FOUND). The anchor is:

- Entra ID Free or a Microsoft 365 Business plan.
- Collected after the 7-day sign-in retention of Entra ID Free has run out [A1], [A5], usually after remediation.
- The UAL as the main source, with retention of 180 days under Audit (Standard) for records generated on or after
  2023-10-17 and 90 days for records before it [A16], and one year per user only for users with E5-class licenses
  [A6].
- Auditing possibly never turned on: it is not on by default for Business Basic, Business Standard, Business Premium
  and unmanaged enterprise trials [A2].

What each v0.3.0 output states when only that evidence is available:

| Topic | Statement |
|---|---|
| Entra sign-ins | Days older than 7 before collection are `expired` on Free; upgrading later recovers nothing [A1]. A portal download covers at most what the tenant still held, capped at 100,000 sign-in records per file [A4]. Graph sign-in lists need a premium license, so their absence on Free is `not_collected` with the cause "path needs a premium license" [A3] |
| Directory audit | 7 days in Entra on Free [A6]. Entra records in the UAL are read as a separate copy; no checked page says every directory audit event reaches the UAL, so a directory change missing from the UAL is never "did not happen" [A6] |
| UAL | Covered only from the time auditing was on. When the case has no proof of the auditing status before the incident, coverage is `recording_not_established` [A2] |
| Mailbox events of non-E5 users | Searches through the Purview portal, `Search-UnifiedAuditLog` and the Management Activity API return mailbox audit events only for E5 users unless the mailbox was set with `Set-Mailbox -AuditEnabled $true` [B9]. For such users, mailbox access is `not_observable` with cause `search_path_excludes`, never `covered` |
| Shared mailboxes | An export filtered by user (portal Users, `-UserIds`) holds no shared-mailbox or delegate activity [B11]. Such an export never gives an owner-keyed scope |
| Resource and public-folder mailboxes | `not_observable`: not audited [B10] |
| Defender for Office 365 record types | Business Premium includes Plan 1 [A11]; AIR (64) needs Plan 2 [B2]. Without a license snapshot, absence of record type 28 is "not evaluable", not "no detections" [B4] |
| Message trace | 90 days directly, at most 10 days and 5,000 results per `Get-MessageTraceV2` query [A15], [F5]. Client IP exists for only 10 days [A15] |
| Reach of `Search-UnifiedAuditLog` beyond 180 days | Unknown [B12]: an export that reaches further is read as it is, and coverage of earlier days without such an export is `retention_not_established` |
| Detections | Every v0.3.0 report, timeline and pivot output opens with: "valkyrie-ir 0.3.0 runs no detections. Nothing here is a finding, and the absence of a lead is not evidence that nothing happened." |

Where each output says it, on anchor evidence:

| Output | What it states |
|---|---|
| `intake` | Per file: the shape and its status, the cap check, and the fields coverage needs that are not `populated` |
| `m365 coverage` | Every row of the table above that applies, as coverage cells with causes and claim tags, and the deadlines |
| `m365 report` | The same, with the P0 checklist: on anchor evidence P0-2 (auditing status) and P0-3 (per-user retention) read "answered with limits" or "open" unless snapshots or declarations settle them |
| `m365 report --shareable` | The codes and counts per family and record class, without identities |
| `m365 timeline`, `m365 pivot` | For each family and day in the span, its code; days that are not `covered` read "not evaluable", never "no records" |

## 4. Sources and export shapes in v0.3.0

### 4.1 What each source records, and how long it is kept

| Source | What it records (as v0.3.0 reads it) | Retention by license, and date boundaries |
|---|---|---|
| Unified Audit Log (UAL) | Exchange, SharePoint, OneDrive, Teams, Entra and other workload records; record type, operation, user, client IP, `AuditData` [B17] | Audit (Standard): 180 days for records generated on or after 2023-10-17, 90 days for earlier ones [A16]. Users with Office 365 or Microsoft 365 E5, Purview Suite or E5 eDiscovery and Audit: one year, decided per acting user [A6]. Non-user records (service principals, system events): a fixed year per a footnote whose reach to Audit (Standard) is not stated plainly [F3], so treated as unknown beyond 180 days. Auditing off by default on Business plans [A2] |
| UAL mailbox events | `MailItemsAccessed` (Sync per folder, Bind per message, aggregated in 2-minute intervals) and other mailbox actions [B15] | As the UAL; `MailItemsAccessed` is on by default for E3 and E5 users [B15]; searches return mailbox events only for E5 users unless auditing was set per mailbox [B9]. Throttling of `MailItemsAccessed` is not documented on the pages checked [B15], so no rule here depends on it |
| UAL security record types | 28 ThreatIntelligence, 29 MailSubmission, 40 SecurityComplianceAlerts, 41 ThreatIntelligenceUrl, 47 ThreatIntelligenceAtpContent, 51 HygieneEvent (Listed or Delisted restricted senders), 61 InformationWorkerProtection, 64 AirInvestigation, 65 Quarantine [B1], [B2], [B3]. Email events carry `InternetMessageId`, `Recipients` and the latest delivery location; a "Mail bombing" detection technology exists [B2] | As the UAL. Defender for Office 365 events need Defender for Office 365 [B4]; Business Premium includes Plan 1 [A11]; AIR needs Plan 2 [B2]. Microsoft's pages conflict on type 28 for tenants without Defender for Office 365 [B4] |
| UAL Teams records | `UserAccepted`, `CreateThreadProbe`, `TeamsImpersonationDetected`, `SecurityRiskInCallDetected`, `SecurityRiskInMeetingDetected`, `CallParticipantDetail`, `MeetingParticipantDetail` [B8]; `ChatCreated` only when created through Graph [B6] | As the UAL. Some Teams events are not available in GCC, GCC High and DoD [B8] |
| UAL session fields | `AppAccessContext.AADSessionId`; record type 15 `DeviceProperties` with `SessionId` [B16] | Absent in older exports: 0 records with `AppAccessContext` in the 2021 Invictus data [B19]. The date the field appeared is not known, so it is never a boundary here |
| Entra sign-in logs | Interactive, non-interactive, service principal and managed identity sign-ins; agent sign-ins may appear in each of the four [C4]. For federated domains, successful sign-ins are in Entra and failures at the identity provider [C5] | Free 7 days, P1 or P2 30 days; not retroactive on upgrade [A1] |
| Entra directory audit | Directory changes (consent, credentials, roles, Conditional Access, MFA registration) | Free 7 days, P1 or P2 30 days; E5-class licenses can keep them longer in Purview Audit (Premium) [A6] |
| Message trace | Per-message delivery records; detail events through `Get-MessageTraceDetailV2` [C12] | 90 days; client IP only 10 days and only in the Enhanced summary and Extended reports [A15] |
| Coverage-input snapshots | Audit configuration, mailbox audit settings, licenses, tenant and domains at collection time (section 6.8) | Current state only |

### 4.2 Export paths and their caps

| Path | Caps and limits | Truncation signal intake reads |
|---|---|---|
| Purview portal search and CSV export | Date range at most 180 days [B12]; export at most 50,000 records under Audit (Standard) and 1,000,000 under Audit (Premium), and may omit records above that [F2], [B17] | Row count equal to 50,000 or 1,000,000 gives `capped` |
| `Search-UnifiedAuditLog` | `-ResultSize` at most 5,000; `-SessionCommand ReturnLargeSet` pages to at most 50,000; mixing the two session commands on one session limits it to 10,000; `AuditSearchRequestMetadata.moreRecordsAvailable` flags more results; Microsoft's script guidance treats 50,000 results as likely incomplete [B13], [F10]. `-HighCompleteness` "specifies completeness instead performance"; no checked page says results without it omit records [B14]. No reach-back limit is documented, and `-LongerRetentionEnabled` is undocumented [B12]. Returns nothing in 21Vianet [B12] | Count of 5,000, 10,000 or 50,000 in one session gives `capped`. When the file keeps `ResultIndex` and `ResultCount` [B18], a `ResultCount` above the rows read gives `capped` (assumption: `ResultCount` is the session total; checked on captures in M3). `moreRecordsAvailable` true gives `capped` |
| Graph `auditLogQuery` (v1.0, `microsoft.graph.security`) | At least 1,000,000 records per query, 200 submissions a day, 50 queued or running queries. A query over its record limit "completes successfully with information indicating that the limit was exceeded" [F1] | `isRecordCountLimitExceeded` true on the query object, when it was saved with the records, gives `capped`: Microsoft names it the authoritative indicator that a query exceeded its per-query record-count limit, and a `succeeded` status does not exclude it (https://learn.microsoft.com/graph/throttling-limits, updated 2026-02-06, checked 2026-11-12) [F1]. The records are a paged Graph list (`ual.auditlogquery_json`): a last body with `@odata.nextLink` gives `capped`, as for the Entra lists. The query object comes from `--query-object FILE` (owner's decision Q27), matched to the records by its `id` (their `@odata.context` or `--request`); exactly 1,000,000 records, or as many as its `recordCountLimit`, give `capped`. `not_capped` only with a query object of status `succeeded` whose `isRecordCountLimitExceeded` is false ("Use isRecordCountLimitExceeded to determine whether the limit was exceeded", the `auditLogQuery` page, checked 2026-11-13) and records whose paging check is `not_capped`. A query object without the property (its absence is not read as false), another status, a query object the records do not name, or no query object: `cap_state` `not_evaluable` (code: `m365/ual/caps.py` `decide_query`) |
| Office 365 Management Activity API | `startTime` and `endTime` at most 24 hours apart, start at most 7 days in the past; separate GCC, GCC High and DoD endpoints [F4]. The `NextPageUri` header pages the listing of available content, not a content blob (the reference page, checked 2026-11-12) | An archive covers only what was pulled: coverage is the union of the content windows recorded; days outside it are `not_collected`. A content blob (`ual.mgmt_api_json`) shows neither the listing that named it nor its `NextPageUri`, so its `cap_state` is always `not_evaluable` (`mgmt-api.next-page-uri`; code: `m365/ual/caps.py`); listings kept in a sidecar are not read yet |
| Microsoft-Extractor-Suite (MES) UAL | `Get-UAL` splits time windows to stay under 5,000 records per call; "if there are more than 5,000 records within the specified time window, only the first 5,000 records are collected, and the rest are ignored"; version 4.1.0 uses no `-HighCompleteness` [B14]. `Get-UALGraph` uses `auditLogQuery` [F1]. Triage filtered by user skips some organization-wide tasks such as `Get-TransportRules` [E1] | A window holding exactly 5,000 records gives `capped`. MES writes its window boundaries only to its own log (assumption, to be checked on MES captures); without that log the per-window check is `not_evaluable` and the entry carries the qualifier `collector_drops_silently` |
| Entra portal download (sign-ins, audit) | All editions; at most 100,000 sign-in records and 250,000 audit records per file [A4] | 100,000 or 250,000 rows give `capped`. No parser yet: the download page names the formats and the caps, not the columns or keys, so these shapes are `no_parser` and such a file is refused (code: `m365/entra/__init__.py`) |
| Graph `signIns` and `directoryAudits` lists | Need a premium license [A3]. `sessionId`, `uniqueTokenIdentifier`, `authenticationProcessingDetails`, `incomingTokenType`, `originalTransferMethod`, `signInEventTypes` and `authenticationProtocol` exist only in beta [C2]. Evolvable enums return newer members only with `Prefer: include-unknown-enum-members` [C1]. A page holds `@odata.nextLink` "when there's at least one more page of data available", and "The final page will not contain an @odata.nextLink property" (https://learn.microsoft.com/graph/paging and https://learn.microsoft.com/graph/best-practices-concept, checked 2026-11-12). Without a `signInEventTypes` filter the beta list returns interactive sign-ins only (the beta `signIn` page, checked 2026-11-12) | The last response body of a file holding `@odata.nextLink` gives `capped` (`graph.next-link`). `not_capped` only for one body kept with its `@odata.context` that is the first page of its list (its request line, `--request`, has no `$skiptoken` or `$skip`) and holds no next link (`graph.final-page`); every other file, among them a file of several bodies (that each body is the page its predecessor's link names cannot be shown from the bodies), is `not_evaluable` with `cap_not_evaluable` (code: `m365/graph.py`). Enum fields read without a recorded Prefer header get the field state `enum_mask_possible` (section 6.6) |
| MES sign-in and audit output | Collected through Graph (assumption, checked on MES captures) | As the Graph lists, plus the collector profile |
| `Get-MessageTraceV2`, `Get-MessageTraceDetailV2` | Last 90 days, 10 days per query, at most 5,000 results per query, no pagination; the next round is fetched with `StartingRecipientAddress` and `EndDate`; at most 100 queries in a running 5-minute window; module 3.7.0 or later [A15], [C12]. `Get-MessageTrace` (V1) is replaced and "will eventually be deprecated" [C12]. MES `Get-MessageTraceLog` calls V2 [C12] | 5,000 rows in one query gives `capped`. A window over 10 days in one file is impossible for one query, so such a file is read as several rounds and checked round by round where the rounds are recorded, else `not_evaluable`. Without `-ResultSize` a query returns at most 1,000 results (the default; `trace-v2.default-result-size`), so a round of exactly 1,000 rows whose `-ResultSize` is not recorded is at a cap too. In code after M4 run 1 the round rule is the pure function `m365/trace/caps.py` `decide_rounds` (a full last round gives `capped`, a round over 10 days or rounds that do not reach across the window give `not_evaluable`); no parser uses it, since `trace.v2_csv` has no parser (section 5.1) |
| EAC message trace reports | Summary up to 20,000 results, Enhanced summary up to 100,000, Extended up to 1,000, CSV files up to 800 MB; ranges over 10 days become downloadable Enhanced or Extended reports [A15], [F5]. `Start-HistoricalSearch`: 250 searches per 24 hours over 90 days [F5]. The Enhanced summary and Extended reports are prepared from archived data, and "the last 24 hours of archived data isn't typically available" (`eac.archive-lag`, checked 2026-11-15) | Row counts at those caps give `capped`. In code after M4 run 1, for the Enhanced summary report (`m365/trace/caps.py` `decide`): a part (a report; a repeated header starts another) of exactly 100,000 rows, or a file of at least 800,000,000 bytes of decoded text (the smaller reading of 800 MB), is `capped`; a part of more rows than one report returns, several reports without a cap, and `--part-of` give `not_evaluable`; one report below both caps is `not_capped` |
| Hawk output (MIT [E3]) | Default branch last committed 2025-02-23 [E3] | Recognized only: role `recognized`, completeness `not_evaluable` |
| DFIR-O365RC output (GPL-3.0 [E3]) | Its UAL collection uses `New-MgBetaSecurityAuditLogQuery`, so the `auditLogQuery` limits apply [E3], [F1] | Recognized only, as Hawk |

The SMTP AUTH clients report in the EAC (up to 90 days [C10]) has no export path that v0.3.0 reads; coverage
lists it as `ui_only`.

## 5. Intake

### 5.1 Source types and shapes

Each new `--source` value names a family. Intake identifies the exact shape inside the family and records it in the
manifest entry as `shape`; `--shape` states it where recognition is ambiguous, and intake refuses a file it cannot
place (exit 3, nothing changed), as it refuses an unreadable SendGrid file today (code: `cli.py`, `sendgrid/ingest.py`).

| `--source` | Shapes (`shape` value) |
|---|---|
| `m365-ual` | `ual.purview_csv`, `ual.sual_csv`, `ual.sual_json`, `ual.auditlogquery_json`, `ual.mgmt_api_json`, `ual.mes_csv`, `ual.mes_json` |
| `entra-signins` | `signin.portal_csv`, `signin.portal_json`, `signin.graph_v1`, `signin.graph_beta`, `signin.mes` |
| `entra-audit` | `diraudit.portal_csv`, `diraudit.portal_json`, `diraudit.graph_v1`, `diraudit.graph_beta`, `diraudit.mes` |
| `exo-message-trace` | `trace.v2_csv`, `trace.detail_v2_csv`, `trace.eac_summary_csv`, `trace.eac_enhanced_csv`, `trace.eac_extended_csv` |
| `m365-snapshot` | The coverage-input kinds of section 6.8, one response or cmdlet output per file, each with its request or command line; as built (M4 run 2): `snapshot.graph_json`, `snapshot.powershell_json`, `snapshot.powershell_csv` |
| `ip-intel` | `ipintel.csv`: an analyst-supplied network-to-ASN table (section 6.11) |

How intake tells the shapes apart. Only the first two signatures rest on a checked source; every other one is an
assumption, written from captured or schema-derived samples in M3 and M4 and recorded in `shapes.json`:

| Shape | Recognized by |
|---|---|
| UAL CSV (any) | An `AuditData` column holding a JSON object [B17] |
| `ual.sual_csv` | `AuditData` with `ResultIndex` and `ResultCount` columns [B18]; extra Splunk columns such as `_raw` and `_indextime` mark a re-export through Splunk [B18] and are kept unmapped |
| `ual.purview_csv` | Stated with `--shape`: `AuditData` without `ResultIndex` and `ResultCount` is also what `Search-UnifiedAuditLog` output saved with fewer columns gives (the export page shows `CreationDate, UserIds, Operations, AuditData` for the portal and `CreationDate, UserIds, RecordType, AuditData` for the cmdlet [B17]), and the caps of the two paths differ, so intake refuses such a file without `--shape` (code: `m365/ual/__init__.py`) |
| `ual.mgmt_api_json` | A JSON array whose objects all hold the common-schema keys `CreationTime`, `Id`, `Operation`, `OrganizationId` and `RecordType` and none an `AuditData` key, as the "Retrieve content" sample response of the Management Activity API reference shows (assumption: the page gives a sample, not a rule), or `--shape` (code: `m365/ual/__init__.py` `JsonContent`) |
| `ual.auditlogquery_json` | Graph list response bodies (one, or one per line) of `auditLogRecord` objects (the `auditLogRecord` and List records pages, checked 2026-11-13): an `@odata.context` naming `security/auditLog/queries('ID')/records` (assumption: the page's example response shows no context), records that all hold `auditData` or the `@odata.type` of `auditLogRecord`, or `--shape`. Each record's `auditData` is read as the `AuditData` of a CSV row, and its `organizationId` as a tenant ID too (code: `m365/ual/__init__.py` `GraphRecords`) |
| `ual.sual_json`, `ual.mes_json` | No parser yet: an array whose elements hold `AuditData` (cmdlet output saved as JSON), audit records one JSON object per line (the layout of the Splunk add-on: all 14 Microsoft 365 and Entra `.json` files of Splunk attack_data at `4389fa7`, checked in M3 run 3, and the two `.log` files taken as excerpts) and any other JSON object that is not a Graph list of `auditLogRecord` objects are refused with the reason |
| `ual.mes_csv` and the MES sign-in and audit shapes | MES's file names and headers from captured runs (assumption) |
| `signin.portal_*`, `diraudit.portal_*` | No parser: no checked page gives the columns or keys of a portal download (`no_parser` in `shapes.json`) |
| `signin.graph_*`, `diraudit.graph_*` | Graph list response bodies (an object with a `value` array and `@odata` annotations), one per file or one per line (assumption); `v1.0` or `beta` from `--shape`, the request line (`--request`), `@odata.context`, or the key set: any of the beta-only keys of [C2] means beta for sign-ins, `userAgent` or `performedBy` for directory audits. Sources that disagree, or none, refuse the file (code: `m365/graph.py`, `m365/entra/__init__.py`) |
| `trace.eac_enhanced_csv` | The columns the modern EAC message trace page lists for the Enhanced summary report CSV file (`origin_timestamp`, `sender_address`, `Recipient_status`, `message_subject`, `total_bytes`, `message_id`, `network_message_id`, `original_client_ip`, `directionality`, `connector_id`, `delivery_priority`; checked 2026-11-15): a header holding `origin_timestamp` and `Recipient_status`, letter case aside (assumption: the page marks `origin_timestamp` as available only in this report and gives no rule), or `--shape`; a documented column the file lacks is `not_in_export` (code: `m365/trace/__init__.py`) |
| `trace.v2_csv`, `trace.detail_v2_csv`, `trace.eac_summary_csv`, `trace.eac_extended_csv` | No parser (M4 run 1): no checked page gives the output columns of `Get-MessageTraceV2` (its page names `Received` and `RecipientAddress` in prose only) or `Get-MessageTraceDetailV2`; the EAC page names the Summary report's on-screen fields and says its columns can be customized, not its exported headers; its list for the Extended report names no time column, is headed as the Enhanced report's CSV file and says the report includes another report's information. Such a file is refused with that reason (checked 2026-11-15) |
| Hawk, DFIR-O365RC | File and folder names of each tool's output as its public repository gives them (Hawk at commit a44536f: the `Hawk_TENANT_yyyyMMdd_HHmmss` folder, `Hawk.log`, `_Investigate.txt` and the `-FilePrefix` values of `Out-MultipleFileType`; DFIR-O365RC at commit 36eb281: the file names of its README, "Files generated"), read as facts on GitHub (code: `m365/recognize.py`); headers are not read |

A file of Hawk or DFIR-O365RC output given under any of these is recorded with role `recognized` and its
collector, hashed, and not parsed. Recognition reads the file and folder names of the tools' output, and for a
generic Hawk prefix the names of the file's folder: such a file is recognized only next to `Hawk.log` or in a Hawk
output folder (Q29, answered 2026-11-13). In M3 run 2 the names were taken from the tools'
public repositories as facts (Hawk's code, MIT; DFIR-O365RC's README, GPL-3.0), with the file and commit each comes
from; nothing of either is copied, and captures of runs (M6) confirm or correct them.

Every shape has a status in `knowledge/m365/shapes.json`: `no_parser` (no parser reads it yet), `captured` (checked
against a real sample), `schema-derived` (built from a vendor schema page, no real sample yet) or `legacy` (a retired
path, with the date of its fixture); the loader refuses an entry without one of these (code: `knowledge/dated.py`). A
report lists the status of each shape it read. The test-data plan's rule that current shapes need samples from after
July 2025 has no source [A17]; the rule here is the project's own: a shape is `captured` only after a real sample
of it has been compared with its parser.

### 5.2 What intake records per evidence entry

The SendGrid entry keys (`requested_start`, `requested_end`, `filter`, `received_from`, `collected_utc`, `note`,
`sidecars`; code: `case.py` `_ENTRY_TYPES`) carry over. Microsoft 365 entries add:

| Key | Content |
|---|---|
| `shape`, `shape_version` | As above; `shape_version` changes when the parser's reading of the shape changes |
| `collector`, `collector_version`, `collector_basis` | `purview-portal`, `search-unifiedauditlog`, `graph-auditlogquery`, `mgmt-activity-api`, `mes`, `entra-portal`, `graph`, `exo-powershell`, `eac`, `hawk`, `dfir-o365rc`, `unknown`; basis `recognized` or `stated by analyst, not reproduced` (roadmap principle 5) |
| `completeness_mode` | `high_completeness`, `default`, `unknown` (for `Search-UnifiedAuditLog`; from `--high-completeness`) |
| `api_version`, `prefer_unknown_enums` | For Graph shapes: `v1.0` or `beta` from the recorded request line, and `yes`, `no` or `unknown` from the recorded request headers or `--prefer-header` |
| `filter_scope` | The parsed filter: users, record types, operations, free text, mailbox `ExchangeGuid` [B11]; `unrecorded` when no filter was stated |
| `observed_first_utc`, `observed_last_utc`, `records_parsed`, `records_rejected` | As SendGrid activity entries |
| `cap`, `cap_state`, `cap_basis` | The cap of the path (section 4.2), `capped`, `not_capped` or `not_evaluable`, and the signal that decided it |
| `tenant_ids` | Every tenant ID seen in the file |
| `store_schema` | `3` |

New intake options, each refused by source types that do not read it (the existing rule of
`sendgrid/sources.py` `GENERAL_OPTIONS`): `--shape`, `--collector`, `--collector-version`,
`--high-completeness {yes,no,unknown}`, `--prefer-header {yes,no,unknown}`, `--snapshot` (as for SendGrid
configuration), `--allow-other-tenant REASON` (section 6.13), `--part-of LABEL` (section 5.3), and `--reparse` (re-read a `recognized` entry or an entry whose `shape_version` is older, adding a
new entry that supersedes it; the old entry and its rows are kept). In code after M3 run 2: `--shape`, `--part-of`,
`--high-completeness`, `--prefer-header`, `--allow-other-tenant`, `--request 'GET URL'` (the existing SendGrid
option, read for the Graph lists, and for the `auditLogQuery` records of `m365-ual`, as their recorded request line:
version, list, `$filter`, first page or not) and, after M3 run 3, `--query-object FILE` (the saved `auditLogQuery`
object of a records file, read as a sidecar: its `id`, `status`, `isRecordCountLimitExceeded`, `recordCountLimit`,
filter window and filters; the filters that hold identities or addresses are counted, never recorded);
After M4 run 2: `--snapshot LABEL` and `--request` for `m365-snapshot`, and `--command CMDLINE` (the command line of a
saved cmdlet output, recorded with addresses masked: `cli.py` `MASKED_BY_COMMAND`). `--collector`,
`--collector-version` and `--reparse` are not built yet (code: `m365/pack.py` `SOURCE_OPTIONS`).

### 5.3 Rules intake applies to every Microsoft 365 file

- **Filter before truncate**: field statistics, observed edges and cap checks run over every record before any view
  is cut (CLAUDE.md).
- **Cap checks are per export.** A cap applies to one export as its path produced it: one portal download, one
  `Search-UnifiedAuditLog` session, one `auditLogQuery`, one message trace query. A file that holds several exports
  (a repeated header, a `ResultIndex` that starts again; assumption) is checked part by part, and a cap found in any
  part keeps the whole file `capped`: merging never removes a code (section 6.5). A file the analyst declares as a
  part of a larger export (`--part-of LABEL`), or a file of several exports in which no part shows a cap, gets
  `cap_state: not_evaluable` and the qualifier `cap_not_evaluable`, unless a signal of the collector itself
  (`ResultCount`, `moreRecordsAvailable`, `isRecordCountLimitExceeded`) decides it.
- **A capped file that reports success is still capped.** No success message of a collector, and no absence of an
  error, clears `cap_state`. A count exactly at a cap is `capped` even when the true total may equal the cap.
- **Records are kept as written**: every UAL copy is stored, and de-duplication happens in a view (section 6.4),
  so the 9,611 rows of the Invictus file stay 9,611 rows over 5,373 unique `Id` values [B18].
- **CSV `AuditData` is parsed as JSON**; a row whose `AuditData` does not parse is stored with field state
  `unparseable` and counted (3 such rows in the Invictus file [B18]), never dropped. Values that look like a
  PowerShell type name where an object was expected are flagged `serialization_damaged` (assumption: the
  `System.Object[]` behavior of `Export-Csv` is not on any checked page [B17]). `ConvertTo-Json` output deeper than
  its depth limit (default 2, with a warning from PowerShell 7.1 [B17]) is flagged `truncated_depth` where the
  truncation is visible in the value.
- **Locale dates**: a `CreationDate` written in M/D/YYYY (the Invictus file [B18]) is not read: the record's time is
  `AuditData.CreationTime`, which the schema page states is UTC (owner's answer on M3 run 1), so such a column needs
  no `--ts-format` and refuses nothing (code: `m365/ual/__init__.py`; the `md-dates` defect of the generator).
- **Localized headers**: recognizers match English headers; a file with other headers is refused, not misread
  (assumption: localized portal headers exist; not verified).

## 6. Core changes

### 6.1 What is reused, generalized and new

| Part | Today (code) | v0.3.0 |
|---|---|---|
| Case layout, `Case.guard_output`, manifest damage check, `newer_case` | `case.py` | Reused. `KNOWN_ROLES` gains `recognized`; `MAX_STORE_SCHEMA` becomes 3; the known source names come from the core registry instead of `sendgrid.sources` |
| Hash-chained audit log, `verify` | `audit.py`; `append` already reads only the last entry (`_last_entry`) | Reused, plus a checkpoint (section 6.10) |
| Hashing, references grammar and check, catalog types | `hashing.py`, `references.py`, `catalog.py` | Reused as is |
| Source-type registry and pack interface | `sendgrid/sources.py` (`SourceType`, `SOURCE_TYPES`, `PACKS`, `pack_for`, `tables`, `schema`) | Generalized into `valkyrie_ir/registry.py` (section 6.2). `sendgrid/sources.py` keeps every name it exports, now built from the core registry, so no SendGrid module changes its imports |
| Intake driver | `sendgrid/ingest.py`: hashing before reading, `.gz` and `.zip` handling with size limits, sidecars (`read_sidecar`), retries, manifest entries | The source-independent parts move to `valkyrie_ir/intake.py`; `sendgrid/ingest.py` re-exports them under their current names. Parsing of SendGrid shapes stays where it is |
| Store | `store.py`: `connect` creates `sg_event`, `sg_reject`, `sg_stats` and every pack's tables in every case | Per-source table creation, connection modes (section 6.10) |
| Snapshot state and differences | `sendgrid/config/state.py` (`snapshots`, `completeness`, `merge`, `current`, `differences`, "time unknown") | Generalized into `valkyrie_ir/snapshots.py` (section 6.8); the SendGrid configuration pack keeps its own copy until it moves onto the library under the byte-identical test |
| Privacy normalization and gate | `sendgrid/privacy.py` | The normalization functions are reused by import; an identity name set and gate are new (section 8) |
| New modules | | `coverage.py`, `fields.py`, `timemodel.py`, `ipclass.py`, `identity.py`, `textio.py` (encodings, BOM, UTF-16), `jsonread.py` (bounded JSON and JSON Lines reading), `knowledge/m365/*.json`, and the `m365/` package (`ual/`, `entra/`, `trace/`, `snapshot/`, `recognize.py`, `coverage_rules.py`, `report.py`, `timeline.py`, `pivot.py`, `playbooks.py`) |

### 6.2 Decision: one source-type registry, one content registry

`sendgrid/sources.py` and `catalog.SOURCE_PACKS` do different jobs and stay two registries, with one declared
relation:

- **`valkyrie_ir/registry.py` holds every source type and pack.** It is pure data and imports nothing heavy:
  `SourceType` (the existing fields plus `pack`, `store_schema`, `shapes`) and `Pack(pack_id, prefix, module,
  source_types, catalog_module)`. `newer_case`, `store.all_tables`, `misplaced_rows`, intake, `verify` and `show`
  read it. Pack modules are imported only when a command needs them (as `sources.module` does today).
- **`catalog.SOURCE_PACKS` is derived from it**: the `catalog_module` of every pack that has one, in pack order.
  A catalog module declares only `DETECTIONS` and `PLAYBOOKS` and imports neither DuckDB nor parsing code, so
  `references check` keeps working without a case and without loading a pack.
- **A test fails** when a module declares `DETECTIONS` or `PLAYBOOKS` without being some pack's `catalog_module`,
  when a source type's pack is missing, or when a table prefix is used by two packs.

Why: `references check` must run with no case; `newer_case` needs the known source names cheaply before anything is
opened (code: `case.py` imports `sendgrid.sources` today); and pack imports must stay lazy.

### 6.3 Compatibility with cases of other versions

| Item | Rule |
|---|---|
| K1 | A case written by 0.2.0.dev1 (no `min_reader`, entries without `store_schema`) opens, verifies and reports in v0.3.0 as before. An entry without `store_schema` is read as schema 2 |
| K2 | SendGrid entries written by v0.3.0 carry no `store_schema` and add no `min_reader`, so a SendGrid-only case written by v0.3.0 stays readable by 0.2.0.dev1 |
| K3 | A Microsoft 365, `ip-intel` or `recognized` entry, or a `declarations` key, sets top-level `min_reader: "0.3.0"`; Microsoft 365 and `ip-intel` entries carry `store_schema: 3`. 0.2.0.dev1 as it stands on `master` at `047ffab` and later refuses such a case before writing anything (its `newer_case`, code: `case.py`, from commit `25c9688`, merged as `047ffab`); 0.2.0.dev1 at `99c7a23`, the commit of the released case fixture, has no reader check and does not refuse it |
| K4 | The first SendGrid intake of a case creates the same SendGrid tables as 0.2.0.dev1 (all of them, at once); a case with no SendGrid entry has none, and every reader of an `sg_` table checks `store.has_table` first (today `verify` queries `sg_event` unconditionally, code: `cli.py`) |
| K5 | Audit entries written by v0.3.0 add a `checkpoint` object to `result`. 0.2.0.dev1 accepts extra keys there (code: `audit.py` `entry_problem` checks only the keys it needs) |
| K6 | SendGrid reports, shareable reports, tables and restricted folders written by v0.3.0 are byte-identical to 0.2.0.dev1 output for the same case, except the generation stamp, the audit head and the version string. The test extends `tests/test_valkyrie_ir_released_case.py`, which opens the case archive that 0.2.0.dev1 wrote (`tests/fixtures/sendgrid/released/`). SendGrid reports render no vendor-documentation block (no call of `references.render_markdown` under `sendgrid/`), so registering P0 does not change them |
| K7 | A `recognized` entry is re-read by a later version only on `intake --reparse` |
| K8 | `show` finds records in every pack's record tables through the registry |
| K9 | Cases of the v0.1.0 era open as they do now; the `v0.1.0` tag cannot be changed to refuse newer cases |

### 6.4 Per-source tables and store schema 3

Every table keeps the existing contract: an `evidence_id INTEGER NOT NULL` column, so that `orphan_rows`,
`misplaced_rows` and `case repair` work unchanged (code: `store.py`); every record row has `ordinal`, `record_id`
(`sha256(evidence_sha256 || ':' || ordinal)`, as `sg_event`) and `row_sha256`. Table names start with the pack's
prefix (`sg_`, `m365_`, `ipintel_`); the registry refuses two packs with one prefix. Derived results (coverage
cells, identity clusters, timelines) are computed when a command runs and written as result files under
`analysis/valkyrie/results/`, not stored as tables.

| Table | One row per | Main columns besides the contract |
|---|---|---|
| `m365_ual` | UAL record copy | `ual_id`, `record_type`, `operation`, `workload`, `organization_id`, `ts_raw`, `ts_utc`, `ts_precision`, `ts_role`, `user_id_raw`, `user_key`, `user_type`, `client_ip_raw`, `client_ip`, `object_id`, `session_id`, `session_basis` (`AppAccessContext.AADSessionId` or `DeviceProperties.SessionId` [B16]), `internet_message_id`, `app_id`, `user_agent`, `result_status`, `audit_data` (JSON as parsed), `raw` (JSON, the row verbatim); in code also `line`, `part` (the export of the file it is in), `result_index`, `result_count` and `audit_data_state` (code: `m365/ual/__init__.py` `COLUMNS`) |
| `m365_ual_unique` (view) | `(organization_id, ual_id)` | The earliest copy in evidence order, and `copies`; a row without an `Id` is never merged with another |
| `m365_signin` | sign-in record | `signin_id`, `correlation_id`, `signin_kind` (interactive, non-interactive, service principal, managed identity, or `not_established`), `ts_*`, `user_object_id`, `upn_raw`, `app_id`, `resource_id`, `ip`, `status_code`, `ca_status`, `session_id`, `unique_token_id`, `incoming_token_type`, `authentication_protocol`, `device_id`, `user_agent`, `raw`; in code also `line`, `page`, `page_index`, `user_display_name`, `ip_raw`, `is_interactive`, `home_tenant_id` and `resource_tenant_id` (code: `m365/entra/__init__.py` `SIGNIN_COLUMNS`) |
| `m365_dir_audit` | directory audit record | `audit_id`, `ts_*`, `category`, `activity`, `result`, `initiated_by` (JSON), `target_resources` (JSON), `correlation_id`, `raw`; in code also `line`, `page`, `page_index`, `operation_type`, `result_reason`, `logged_by_service` and `user_agent` (`AUDIT_COLUMNS`) |
| `m365_trace` | message trace row | `ts_*`, `message_trace_id`, `internet_message_id`, `sender_raw`, `recipient_raw`, `status`, `from_ip`, `to_ip`, `round` (the query round it came from, where recorded), `raw`; in code also `line`, `part`, `recipient_address`, `recipient_count`, `from_ip_raw`, `direction`, `connector_id` and `total_bytes`; `message_trace_id` holds `network_message_id` (the EAC page: `MessageTraceId` is the Network Message ID), `round` is null for an EAC report (code: `m365/trace/__init__.py` `COLUMNS`) |
| `m365_snap_response`, `m365_snap_object`, `m365_snap_reject` | snapshot response, object, rejected object | The shape of `sg_cfg_response`, `sg_cfg_object` and `sg_cfg_reject` (code: `sendgrid/config/store.py`) with `kind` from the Microsoft 365 kind catalog; as built (M4 run 2): responses with `response_index`, `line`, `kind`, `shape`, `request_line`, `api_version`, `odata_context`, `next_link`, `objects`; objects with the record contract, `line`, `response_index`, `kind`, `object_key`, `time_basis`, `attrs` (the properties read) and `raw`; rejects with `ordinal`, `line`, `response_index`, `kind`, `reason`, `raw` (code: `m365/snapshot/__init__.py` `SCHEMA`) |
| `m365_identity_obs` | identity value seen in a record | `record_table`, `record_id`, `field`, `key_type` (`upn`, `object_id`, `puid`, `sid`, `mailbox_guid`, `app_id`, `sp_object_id`, `display_name`, and after M4 run 1 `smtp_address` for message trace addresses), `key_raw`, `key_norm`, `role`, `subject` (the entry of a list field, such as one `Actor` entry, that the value belongs to) |
| `m365_field_stats` | evidence, field and state | `field`, `state`, `n` |
| `m365_reject` | record that could not be stored | `ordinal`, `line`, `error_type`, `error_message`; in code also `part` and `raw` (the row's cells) |
| `ipintel_net` | network of an `ip-intel` file | `line` (the file's line number), `network`, `asn`, `as_org`, `country`, `label`, `raw` |

Column lists not named in a checked source (for example the message trace columns) are taken from captured or
schema-derived samples in M3, and the table definitions follow them (assumption).

### 6.5 Coverage codes, qualifiers and the scope model

**Scope.** A coverage cell is `(family, path, record class, principal set, UTC day)`:

- `family`: `ual`, `signin`, `dir_audit`, `trace`, `snapshot`.
- `record class`: for the UAL, a workload or a group of record types (mailbox actions, Teams, security record
  types, directory, SharePoint and OneDrive); for sign-ins, the four kinds.
- `principal set`: `tenant`, a recorded user filter, or an owner scope; an owner scope of a shared mailbox comes only
  from an export without a user filter or from a search on the mailbox's `ExchangeGuid` [B11].

**Codes.** Each cell gets one code, the first that applies in this order:

| Order | Code | Meaning | Example |
|---|---|---|---|
| 1 | `not_observable` | The source never records this class for this principal set, or the export path cannot return it | Teams-client chat creation [B6]; resource and public-folder mailboxes [B10]; shared-mailbox activity in a user-filtered export [B11]; mailbox events of non-E5 users through search paths, cause `search_path_excludes` [B9]; failed sign-ins of a federated domain, cause `at_identity_provider` [C5] |
| 2 | `not_recording` | The source was not recording; cause `not_enabled_before_incident` (the roadmap's code, kept as a cause), `disabled_in_window` or `license_excludes` | UAL before auditing was turned on [A2]; Defender for Office 365 types without a license [B4] |
| 3 | `expired` | The day was past retention at collection time | Entra Free sign-ins older than 7 days [A1]; Audit (Standard) records past 180 days [A6] |
| 4 | `recording_not_established` | Whether the source was recording cannot be decided | Auditing status before the incident unknown, on a plan where it is off by default [A2] |
| 5 | `retention_not_established` | Whether the day was still retained cannot be decided | Unknown licenses; `Search-UnifiedAuditLog` beyond 180 days [B12]; non-user records past 180 days [F3] |
| 6 | `vendor_held_unavailable`, `vendor_held_requested` | Only the vendor holds it, or it was requested | As in the roadmap |
| 7 | `ui_only` | Visible only in a portal | The EAC SMTP AUTH clients report [C10] |
| 8 | `not_collected` | Retained at collection time, but in no collected file, or outside the filter | A day between two UAL slices; Graph sign-ins on Free [A3]; days outside the Management Activity API content windows pulled [F4] |
| 9 | `capped` | Inside a collected file whose `cap_state` is `capped` | A Purview export of exactly 50,000 rows [F2] |
| 10 | `gap_unexplained` | Inside a collected window, but the observed records stop or thin out without a cause the case explains | A collected window whose last 3 days hold no record of a class seen every other day (the rule is in `coverage_rules.py` and is reported as a lead, never as a conclusion) |
| 11 | `covered` | Recording, retained, collected and not capped | Only when no code above applies |

A query over the cells (`timeline`, `pivot`, and the detections of v0.3.1) that finds nothing in a `covered` cell answers `logged_none_found`; over any other cell it answers with that cell's code, never "none".

**Qualifiers** add to a code and never replace it: `completeness_mode_default` (a `Search-UnifiedAuditLog` export
without `-HighCompleteness`; Microsoft describes the switch as preferring completeness, without saying what the
default omits [B14]), `collector_drops_silently` (MES windows that may exceed 5,000 [B14]), `collector_unknown`,
`filter_unrecorded`, `cap_not_evaluable`, `edge_heuristic`, `stated_by_analyst` and `vendor_incomplete` (a vendor page states that the
path may omit records, as the Purview export above its cap [F2]). A `covered` cell with any qualifier is shown as
"covered, with limits" (and an empty query over it as "none found, with limits"), and the limits are listed.
As built (M5 run 2): `time_zone_assumed` (a message trace value without an offset placed in the default zone, no
`--assume-tz` stated) is a qualifier too (Q37), the last of `coverage.QUALIFIERS`; and a recognized (Hawk,
DFIR-O365RC) file with a requested window gives `collector_unknown` to the moments of that window, inside the incident
window, that no read file holds, in every tenant scope of its family (Q42; a recognized file with a recorded filter, or
without a requested window, gives none). The second is a finding without a code, so removing the recognized file
takes `collector_unknown` from cells that are not `covered`; the rule below is read, and tested, over `covered`
cells (Q49).
As built (M5 run 4): the [B11] cell of a stated user filter has the cause `user_filter_excludes`, a third cause of
`not_observable` in `coverage.CAUSES` (Q57). Each user of the `graph.user_licenses` snapshot has the principal set
`owner` whose member is its pseudonym (section 8), on every tenant path of the UAL in the record class `all`, holding
what the path's tenant-wide files hold, with the user's own retention class (Q43, Q56); the rules read the case's
pseudonym key and never make it, so without one no owner set is built and the facts say why. A recognized file's
`collector_unknown` lands on owner scopes too. The metamorphic test keys an owner set by its user, since each case of
the test has its own key.

**Rules that never bend:**

- Removing a file never turns any cell into `covered` and never removes a qualifier.
- Duplicating a file changes no cell. Splitting or merging files never removes a code or a qualifier; it can add the
  qualifier `cap_not_evaluable` (section 5.3), never take one away.
- A cell is only as good as its weakest file: two files that cover one day combine by taking, per day, the union
  of what they cover; a `capped` file contributes only the span it holds.
- An empty result is never reported as zero (CLAUDE.md); a count shown for a cell that is not `covered` carries
  the cell's code.

**Shape in code.** `coverage.compute(case, con) -> Coverage`; `Coverage.cells` (list of dicts with the five scope
keys, `code`, `cause`, `qualifiers`, `evidence_ids`, `basis` with claim tags), `Coverage.deadlines`,
`Coverage.declarations_used`. A pack contributes rules through `coverage_rules(case, con) -> list[Rule]`; the core
combines them. Result file: `analysis/valkyrie/results/coverage-<time>.json`.

**Deadlines.** For every family and license class the case holds, `coverage` prints the date each part of the
incident window leaves retention: `day + retention` from `knowledge/m365/retention.json` (Entra Free sign-ins and
audit 7 days, P1 or P2 30 days [A1], [A6]; UAL 180 days or one year per user [A6]; message trace 90 days, client
IP 10 days [A15]). The incident window starts at `m365 declare --incident-start` or, without it, at the
earliest requested start of the case's Microsoft 365 evidence. It ends at the remediation time the analyst declares
(`m365 declare --remediated-utc`) or, without it, at the latest `--collected-utc` of the case's Microsoft 365
evidence: the entries whose source type is one of `m365-ual`, `entra-signins`, `entra-audit`, `exo-message-trace` and
`m365-snapshot` (`registry.M365_SOURCE_TYPE_NAMES`), so a SendGrid or `ip-intel` entry never moves the window. The
output names the basis of each end (`incident_start_declared` or `earliest_requested_start`;
`remediated_utc_declared` or `latest_collected_utc`), and `coverage.Window` refuses any other basis. Deadlines are
computed against the time the command runs, and the output says so.

### 6.6 Field states and field roles

Every field a parser reads is recorded per evidence entry in `m365_field_stats` with one of these states:

| State | Meaning |
|---|---|
| `populated` | A value is present |
| `empty` | The field is present and empty |
| `null` | JSON `null` |
| `absent_or_empty` | A CSV cell that cannot tell "no such value" from "empty" |
| `not_in_export` | The column or key is missing from this file |
| `not_in_schema` | The path cannot carry the field (for example `sessionId` in a Graph v1.0 sign-in list [C2]) |
| `vendor_placeholder` | A placeholder value listed in `knowledge/m365/placeholders.json` with its source, such as `unknownFutureValue` where it appears as a value (assumption: [C1] does not say that masked members are replaced by `unknownFutureValue`). The all-zero GUID is not listed: no checked page documents it as a placeholder, and identity resolution treats it as a value that cannot identify a principal (section 6.12) |
| `enum_mask_possible` | An evolvable enum field read from a Graph list whose request did not carry `Prefer: include-unknown-enum-members`, or where that is not recorded [C1]. Newer members are then not returned, and the page does not say what is returned instead [C1] |
| `redacted` | A value replaced by the collector or the analyst, recorded as such |
| `unparseable`, `serialization_damaged`, `truncated_depth` | Section 5.3 |
| `ambiguous` | A value that fits two readings (a date whose day and month can swap) |

Anything not `populated` is unknown, never "none". A rule that needs a field reports "not evaluable" for the
records where it is not `populated`, with the count.

**Roles.** Every field map (`m365/ual/fields.py` and the others) declares the role of each identity and IP field:
`actor`, `effective_identity`, `target`, `recipient`, `sender`, `client_app`, `resource`, `device` or `proxy`. A
recipient's or a proxy's address is never an actor's. The `Actor` list of a record type 8 entry can hold a user and
a first-party application's display name together (38 of 670 such records in the Invictus data [C14]); its entries
are read one by one by their type (UPN, PUID, SPN, Name and the others [C14]), never merged into one principal.

### 6.7 Time model

Every timestamp column set is `ts_raw` (verbatim), `ts_utc`, `ts_precision` (`s`, `ms`, `subsecond`, `minute`,
`day`), `ts_assumed_tz` (as `sg_event` today, code: `store.py`), plus two new columns:

- `ts_role`: `occurred` (the activity time), `recorded` (when the service logged it), `collected` or `ingested`. A
  parser declares the role of each time field it reads; where the vendor schema does not say which a field is, the
  role is `unstated`. The UAL `CreationTime` is "the date and time in Coordinated Universal Time (UTC) when the audit
  log record was generated" (the Management Activity API schema page, checked 2026-11-12), so its role is `recorded`,
  not `occurred`: the page does not say the record is generated at the time of the activity.
- `ts_basis`: `offset_in_value`, `utc_by_column` (a header that names UTC), `assumed` (`--assume-tz`),
  `format_stated` (`--ts-format`) or `utc_by_schema` (a value without an offset in a field the vendor's schema page
  states is UTC, such as the UAL `CreationTime`).

The Graph `signIn` `createdDateTime` ("the sign-in was initiated") and `directoryAudit` `activityDateTime` ("the
activity was performed"), both "always in UTC" (the resource pages, checked 2026-11-12), have `ts_role` `occurred`
(code: `m365/entra/__init__.py`).

Date boundaries live in `knowledge/m365/boundaries.json`, each with its claim tag: 2023-10-17, where Audit
(Standard) retention changes from 90 to 180 days (a retention boundary, not a schema change [A16]); 2023-12-01,
before which `lastSuccessfulSignInDateTime` is not backfilled, and May 2020 for non-interactive `signInActivity`
[A10] (both used in v0.3.1); the end of December 2026, from which SMTP AUTH Basic authentication is off by default
for existing tenants [C10], [F6] (used in v0.3.1).

### 6.8 Snapshot intake and diff in the core

`valkyrie_ir/snapshots.py` generalizes what the SendGrid configuration pack does today (code:
`sendgrid/config/state.py`, `store.py`, `intake.py`):

- a snapshot is every file intaken with one `--snapshot` label (default: `--collected-utc`, which is required);
- each response is stored with its request or command line and paging facts; each object with its kind, key,
  attributes and times, `raw` holding everything (read only by the restricted folder);
- completeness per kind and snapshot: `complete`, `incomplete` (a page cursor still open, a failed response, a count
  at a page cap) or `not_evaluable`;
- objects that carry no timestamp are "time unknown";
- differences between two snapshots per kind: added, removed, changed (field by field), or "not comparable" with the
  reason (one side incomplete).

A pack declares its kinds with `SnapshotKind(kind, request_patterns, key_fields, time_fields, compared_fields,
personal_fields, completeness_rule)`.

**Kinds in v0.3.0 (coverage inputs):**

| Kind | Read from | Feeds |
|---|---|---|
| `exo.admin_audit_log_config` | `Get-AdminAuditLogConfig` output (assumption: field names, among them the UAL ingestion setting, are taken from captures) | UAL `not_recording` |
| `exo.mailbox_audit` | `Get-Mailbox` audit properties, per mailbox (assumption: the property that `Set-Mailbox -AuditEnabled` sets is readable there; checked on captures) | B9 visibility: a mailbox set with `-AuditEnabled $true` [B9] |
| `graph.subscribed_skus`, `graph.user_licenses` | Graph `subscribedSkus` and per-user `assignedLicenses` (assumption: resource names checked in M2) | Per-user UAL retention [A6]; Defender for Office 365 [A11], [B4]; mailbox-event visibility [B9] |
| `graph.organization`, `graph.domains` | Graph `organization`, `domains` (assumption: resource names and the field that marks a federated domain, checked in M2) | Tenant ID; federated domains [C5] |

The SendGrid configuration pack keeps its own tables and code in v0.3.0. It moves onto the library in a later 0.3.x
step only when the K6 byte-identical test passes with it.

As built (M4 run 2; code: `m365/snapshot/`, `m365/licenses.py`):

- `graph.subscribed_skus`, `graph.user_licenses`, `graph.organization` and `graph.domains` are Graph list bodies
  (`GET /subscribedSkus`, `/users` with `assignedLicenses` selected, `/organization`, `/domains`), told by
  `@odata.context` and the request line; their completeness is the paging check of section 4.2 (`capped` is
  `incomplete`, `not_capped` is `complete`, the rest `not_evaluable`). A user object without `assignedLicenses`
  ("Returned only on $select", the user page) has licenses `not_in_export`, never none.
- `exo.admin_audit_log_config` and `exo.mailbox_audit` are read only with their command line (`--command`), as
  `ConvertTo-Json` or `Export-Csv` output (assumption: no page gives the layout), with the property names the
  auditing pages name. `Get-AdminAuditLogConfig` is `complete` with one object; `Get-Mailbox` only when the command
  line is exactly `Get-Mailbox -ResultSize Unlimited` (an allowlist; its page gives `Default value: None` for
  `-ResultSize` and no number), and either cmdlet only when every later pipeline stage is `ConvertTo-Json`,
  `Export-Csv` (without `-Append`) or `Select-Object` with property names. A Graph list whose request line holds a
  query parameter other than `$select` is `not_evaluable`.
- The organization's `id` ("The tenant ID") is the entry's tenant ID, checked as section 6.13 says; no other kind
  names a tenant.
- `licenses.state` takes, per kind, the latest snapshot that holds it, with `snapshots.completeness` (files of one
  label collected more than 3,600 seconds apart are `incomplete`, as in the SendGrid pack).
- What feeds coverage: Defender for Office 365 from `graph.subscribed_skus` (a plan is shown by a service plan of
  `knowledge/m365/licenses.json` in force: `capabilityStatus` Enabled and `provisioningStatus` Success; absent only in
  a complete snapshot whose every status the pages define: the subscribedSku page defines only Enabled and LockedOut,
  so Warning, Suspended and Deleted leave the state not established), the absence answer of each UAL security record type and its findings
  (`licenses.coverage_findings`: `recording_not_established`, or `not_recording` with `license_excludes`, for the
  record class `security.rt<type>`), the per-user retention class (`licenses.user_retention`), the auditing status at
  collection and the federated domains. `m365 coverage` (M5 run 1) wires them into its rules (code:
  `m365/coverage_rules.py`).

As built (M5 run 1, Q34 and Q35):

- `exo.organization_config` is the fifth cmdlet kind: `Get-OrganizationConfig` output with `AuditDisabled`, keyed
  `organization`, `complete` with exactly one object (as `Get-AdminAuditLogConfig`). `False` reads as mailbox auditing
  on by default turned on at collection, `True` as turned off ("From the time you turn off mailbox auditing on by
  default, no mailbox actions are audited, even if mailbox auditing is enabled on a mailbox", `audit-mailboxes`,
  checked 2026-11-15); no page says since when, so neither reads for an earlier day (`licenses.mailbox_auditing_at_collection`).
  Either way `AuditEnabled` never lifts the `search_path_excludes` of non-E5 mailbox events [B9]: with the default on
  it "always displays True", and with it off setting it to True "is ignored".
- `--powershell-session exchange-online|security-compliance` (with `--command` only) records the session the analyst
  states, with the basis "stated by analyst, not reproduced" and the qualifier `stated_by_analyst`.
  `UnifiedAuditLogIngestionEnabled` False reads as `off_at_collection` only when every file of the snapshot is stated
  as Exchange Online PowerShell output; True stated as Security & Compliance PowerShell output contradicts the page
  ("always False") and is not established.

### 6.9 The eight must-have items

| Item [coverage answer] | Release | Concrete shape |
|---|---|---|
| Graph enum masking | v0.3.0 | Field state `enum_mask_possible`; `prefer_unknown_enums` per entry; `knowledge/m365/evolvable_enums.json` lists the fields per API version with their source: beta `signIn.authenticationProtocol`, `crossTenantAccessType`, `incomingTokenType` [C1] |
| Collector profiles and per-path caps | v0.3.0 | `knowledge/m365/collectors.json`: per collector and path, its caps, window rules, license needs, known silent drops, the claim tag and the date it was checked (section 4.2) |
| Date-dependent boundaries | v0.3.0 | `knowledge/m365/boundaries.json` (section 6.7). The earlier "schema boundary at 2023-10-17" is a retention boundary [A16] |
| Dated knowledge files | v0.3.0 loader and schema; files filled as needed | `knowledge/m365/<name>.json`: `schema_version`, `as_of`, `sources` (URL and date per entry), `entries`. v0.3.0 needs first-party application IDs for labels in `timeline` and `pivot` (each ID with its source; assumption: a Microsoft page lists them, found in M2); tool fingerprints and abused applications come with the detections in v0.3.1. The client IDs of the device-code chain are not in the checked source [C6] and are not added until one is found |
| Analyst-supplied IP-to-ASN | v0.3.0 | Source type `ip-intel` (section 6.11), pulled forward from v0.4 |
| Microsoft 365 actor subset | v0.3.0 | Section 6.12, pulled forward from v0.4 |
| Event-sourced inventory | v0.3.1 | v0.3.0 stores every field it needs (`m365_ual.audit_data`, `m365_dir_audit.target_resources`) |
| Deleted-items snapshot | v0.3.1 | Only users, Microsoft 365 groups, cloud security groups and application registrations are soft-deleted and kept 30 days; every other object type is hard-deleted at once and never appears in it [A14]. Its coverage says so per object type |

### 6.10 The four core changes of the roadmap, and connection modes

1. **Each source creates its own tables.** `store.connect` stops running every pack's `SCHEMA`. Intake calls
   `store.ensure_tables(con, source_type)` for the tables that source type writes (from the registry), inside the
   intake transaction; K4 keeps SendGrid's set together.
2. **An audit append reads only the last entry.** `audit.append` already does (code: `audit.py` `_last_entry`), but
   every command that changes a case reads the whole log first (`_open_for_write` calls `audit.entries` and
   `recorded_outputs`, code: `cli.py`). v0.3.0 writes `result.checkpoint = {"manifest_sha256": ..., "seq": ...}` on
   every entry: the hash of `case.json` as the log last recorded it. `_open_for_write` then reads the last entry
   only, and falls back to the full scan when the last entry has no checkpoint (a legacy case; the next entry adds
   one). `verify` still checks the whole chain.
3. **DuckDB extension downloads off**: every connection sets `autoinstall_known_extensions = false`,
   `autoload_known_extensions = false` and `allow_community_extensions = false`, then `lock_configuration = true`.
   These settings exist in DuckDB 1.5.6 (checked locally with `duckdb_settings()`); `requirements.txt` allows
   `duckdb>=1.4,<2`, and a test checks them on the lowest version CI installs.
4. **Every query connection is read-only, with external file access off**: `read_only = true`,
   `enable_external_access = false`.

| Mode | Used by | Settings |
|---|---|---|
| `intake` | `intake`, `case repair` | read-write; `enable_external_access = true` with `allowed_paths` set to the file being read and `allowed_directories` to the staging folder under `analysis/valkyrie/` (assumption: these restrict `read_csv` as their descriptions say; tested in M1); temp directory set before the lock |
| `query` | `verify`, every report, `coverage`, `timeline`, `pivot`, `show` | read-only; `enable_external_access = false` |
| `write-derived` | `enrich-import` and other commands that write rows | read-write; `enable_external_access = false` |

The two outputs that use DuckDB `COPY ... TO` today (code: `sendgrid/recipients.py`, `sendgrid/emaillogs/report.py`;
no other `COPY` in the package) are written with Python's `csv` module through `Case.guard_output`, with K6 checking
the bytes are unchanged. Intake reads files with `read_csv` in `sendgrid/ingest.py`, `sendgrid/activity_json.py`,
`sendgrid/emaillogs/intake.py` and `sendgrid/webhook/intake.py`, which is why the `intake` mode keeps file access.
`lock_configuration` is set last, after the `TimeZone`, `memory_limit`, `threads` and `temp_directory` settings that
`store.connect` makes today.

### 6.11 IP classes and analyst IP intelligence

`ipclass.classify(ip) -> str` gives `private`, `loopback`, `link_local`, `shared_100_64` (100.64.0.0/10, its own
class, declarable internal per case), `documentation`, `multicast`, `reserved`, `ipv4_mapped` or `public`, with the
same result on every supported Python version (a test runs it on each). 6to4, Teredo and NAT64 64:ff9b::/96 addresses
are `public`, the local-use NAT64 prefix 64:ff9b:1::/48 is `private`, and `ipclass.transition(ip)` gives the IPv4
address embedded in an IPv4-mapped, 6to4, Teredo or NAT64 address with its class (section 13).

`--source ip-intel` reads a CSV the analyst supplies (`network,asn,as_org,country[,label]`), labeled "stated by
analyst, not reproduced". `timeline` and `pivot` show the ASN and organization where a network matches; without a
file they say "no IP intelligence in this case". MMDB input is not in v0.3.0. VALKYRIE never looks an address up.

### 6.12 Identity resolution and the actor subset

`identity.resolve(con) -> Clusters` groups `m365_identity_obs` values into principals:

- Links with `same_record` basis: an object ID and a UPN in one sign-in record; a UPN and a `UserKey` (PUID [C13])
  in one UAL record. These merge.
- Links with `heuristic` basis (case-folded UPNs, `#EXT#` guest forms (assumption: not on the schema page [C13]),
  display names): shown, never merged
  silently. Case variants are real: 308 user-days raw against 301 case-folded in the Invictus data [B19], [C13].
- Service principals: UAL actors with a `ServicePrincipal_` prefix occur (93 of 670 record type 8 records in the
  Invictus data [C13]); the prefix is not documented on the schema page [C13], so it is read as a label, not a type.
- The actor subset keeps apart, per record: the initiator, the effective identity, the target and the acting app
  (section 6.6 roles).

- Values that identify no one: the all-zero GUID `00000000-0000-0000-0000-000000000000` (in any GUID spelling) under a
  GUID key type cannot identify a principal. No checked page documents it as a placeholder; it is kept as an
  observation of its record with the label `non_identifying`, never acts as a merge key and links no two records
  (code: `identity.py` `NIL_GUID`).

Every cluster lists its members with the record IDs that link them. A cluster that holds two different values of an
object ID, service principal object ID, PUID, SID or application ID is marked `ambiguous`. Two UPNs in one cluster
are not (a renamed user).

### 6.13 One tenant per case

A case holds one tenant. Intake records every tenant ID a file holds (`tenant_ids`); the first Microsoft 365 entry
sets the case's tenant, and a later file whose records name another tenant as the organization is refused, unless
`--allow-other-tenant` records why (for example guest or cross-tenant records), in which case those records are
kept and labeled. See Q12.

As built (M3 run 2; code: `m365/tenant.py`):

- The case's tenant is the declared `--tenant-id` in force, else the `tenant_id` of the earliest Microsoft 365 entry
  that recorded one, else the only tenant ID of the earliest entry whose `tenant_ids` hold one (an entry of M3 run
  1). Every new entry records `tenant_id` and `tenant_basis`.
- The organization tenant of a record is the UAL `OrganizationId`. The Graph `signIn` and `directoryAudit`
  resources name none: beta sign-ins hold `homeTenantId` (the user's tenant) and `resourceTenantId`, which are kept
  apart (`home_tenant_ids`, `resource_tenant_ids`) and neither set nor refuse the case's tenant; the rule that a
  sign-in of tenant T names T as its home or resource tenant is on no checked page, so it refuses nothing (Q12a).
- A refusal is exit 3 with the file's rows not stored. With `--allow-other-tenant REASON` the records are kept, and
  the entry's `cross_tenant` holds the reason (addresses masked, as in the audit log's command line), the other
  tenant IDs and the number of records; the cross-tenant records are those whose `organization_id` is among those
  IDs, so no column is added to `m365_ual`.
- A file whose records name several tenants is refused while the case has no tenant, with or without
  `--allow-other-tenant`: nothing says which is the case's.
- `declarations.tenant_facts` compares a declared tenant with each entry's `tenant_ids` less its cross-tenant IDs;
  an Entra entry states no tenant fact.

## 7. Commands and options

The new commands follow the existing conventions (code: `cli.py`): a `case_dir` first argument, a pack command
group (`sendgrid ...` today, `m365 ...` here), every command that changes a case or writes a file recorded in the
audit log, the audit head printed last, and the exit codes `0` success, `1` done but something needs the analyst's
attention, `2` usage error, `3` error (nothing changed), `4` unexpected error, `130` interrupted.

| Command | What it does and prints | Exit codes |
|---|---|---|
| `intake CASE FILES --source {m365-ual,entra-signins,entra-audit,exo-message-trace,m365-snapshot,ip-intel}` with the options of section 5.2 | As today, plus per entry: shape and its status, collector and basis, observed span, rows, cap and `cap_state` with its basis, field states not `populated` for the fields coverage needs, tenant IDs. A `recognized` entry prints why it was not parsed | 0; 1 when an entry is `capped`, `recognized`, or has a warning; 2; 3 |
| `m365 inspect FILE [--shape S] [--encoding E] [--delimiter D]` (as built: `[--source S] [--shape S] [--encoding E] [--prefer-header P] [--request 'GET URL'] [--query-object FILE] [--assume-tz ZONE]`; no `--delimiter`, since intake reads only comma-separated UAL CSV) | Needs no case and writes nothing (as `sendgrid inspect`). Prints the family, shape, collector guess, the mapping of columns or keys to fields, field-state counts over the whole file, rows, observed span and the cap check; never a value of a record (as built after M4 run 1: for `auditLogQuery` records the query id, the query object's status and `recordCountLimit`, escaped; it refuses the options intake refuses, with the same exit code, and recognizes on the absolute path) | 0 recognized; 1 recognized with a warning (at a cap, ambiguous dates, recognized only); 3 not recognized or unreadable |
| `m365 declare CASE [--tenant-id] [--cloud {commercial,gcc,gcc-high,dod,21vianet}] [--entra-edition {free,p1,p2,unknown}] [--audit {standard,premium,unknown}] [--auditing-on-since ISO] [--incident-start ISO] [--remediated-utc ISO] [--note TEXT]` | Records the analyst's statements in `case.json` `declarations`, each labeled "stated by analyst, not reproduced" with its time. A statement that a snapshot in the case contradicts is kept and both are shown | 0; 1 when a statement conflicts with evidence; 3 |
| `m365 coverage CASE [--json] [--by {source,user,day}]` | Prints the coverage cells over the incident window grouped as asked, with codes, causes, qualifiers and claim tags; then the deadlines; then what the evidence cannot show. Writes `analysis/valkyrie/results/coverage-<time>.json` (as built in M5 run 1: also the inputs read; `--by user` groups by principal set, the tenant or a filtered file's `filter.e<id>`; `--json` prints the result document; as built in M5 run 3: every printed line and the result document pass the identity gate of section 8) | 0 when every cell the incident window needs is `covered` without qualifiers (as built: and no entry limit outside the cells and no declaration conflict); 1 otherwise; 3 (as built: no incident window, nothing written) |
| `m365 report CASE [--top N] [--shareable]` | Writes `reports/m365-<time>.md` and `.json` and their CSV tables: the detection banner; case and tenant facts with their basis; evidence by shape and status; coverage; deadlines; field availability; caps and truncation; what the evidence cannot show; the P0 checklist with each step's status; method; the vendor-documentation block (`references.render_markdown`); the audit head and the `verify --expect-head` line. `--shareable` also writes `reports/m365-shareable-<time>.md` and `.json` (section 8) (as built in M5 run 2: `m365 report CASE`, without `--top`, `--shareable` and CSV tables; the Markdown and JSON name evidence entries by id, hold no filter, note, request line, snapshot label or record value, and the JSON adds the vendor-documentation block as data; code: `m365/report.py`, `cli.py` `cmd_m365_report`; as built in M5 run 3: `m365 report CASE [--shareable]`, the files passing the identity gate of section 8, and `--shareable` writing `reports/m365-shareable-<time>.md`, `.json`, `-coverage.csv`, `-p0.csv` and `-evidence.csv` without the tenant ID or any pseudonym) | 0; 1 when the report lists anything that needs attention (as `sendgrid report`); 3 (as built: 0 only when every cell is `covered` without qualifiers, every declared P0 step is `answered` and no declaration conflicts with the evidence; 3 without an incident window or when the report would hold an address, nothing written; M5 run 3: also when a shareable file would hold an identity value, an address, a pseudonym or a tenant ID, or two written values would share a pseudonym) |
| `m365 timeline CASE [--from ISO] [--to ISO] [--family F]... [--identity X] [--limit N] [--format {text,jsonl}] [--include-personal-data]` | Text: rows in time order with family, record ID, operation, roles and the join basis of each identity, then the coverage of each family over the span asked and the total row count before `--limit`. JSONL: writes `analysis/valkyrie/results/timeline-<time>.jsonl`, pseudonymized as section 8 says, with the Timesketch fields `message`, `datetime` (ISO 8601) and `timestamp_desc` [E4] and a manifest `timeline-<time>.json` (filters, counts, coverage, the banner). Values longer than 32,766 bytes are cut in the export with a flag field, the full value staying in the store [E4]. With `--include-personal-data`, the export goes to the restricted folder with identities in clear (as built in M5 run 4; code: `m365/timeline.py`, `cli.py` `cmd_m365_timeline`: the families `ual` (`m365_ual_unique`), `signin`, `dir_audit` and `trace`; the span defaults to the incident window, else the rows' own span; the coverage of a family is its tenant cells of every path and record class over the span's UTC days, from `coverage.compute` over the incident window, a day outside the window `not_assessed`, and its answer `coverage.query_answer`; without an incident window every family is `not_evaluable` and the rows are still shown; a row without `ts_utc` is counted, never shown in a span; `--limit` caps the rows shown and exported after every filter; the text writes nothing and records no audit entry; the export's `timestamp_desc` is the time's role and field, such as `recorded (CreationTime)`; it holds no message ID, see section 8; as built in M5 run 5: it holds the UAL and message trace `InternetMessageId` as a `msg-` pseudonym, Q64) | 0; 1 when a family in the span is not `covered`; 3 (as built: 0 only when every family asked is `covered` without qualifiers on every day of the span; 2 for `--include-personal-data` without `--format jsonl`) |
| `m365 pivot CASE (--identity X \| --session ID \| --token ID \| --ip IP \| --app ID \| --device ID \| --message-id ID) [--from ISO] [--to ISO] [--json]` | Every record that holds the value, across families, with the link basis of each step (`same_record`, `documented_field` such as `AADSessionId` [B16], `heuristic`), grouped by family; for each family, its coverage over the span: a family that is not `covered` reads "not evaluable for these days", never "no records". `--json` writes `analysis/valkyrie/results/pivot-<time>.json` with identities, user object IDs, device IDs and IP addresses as pseudonyms (section 8). The value asked for may be given in clear or as a pseudonym (as built in M5 run 4; code: `m365/pivot.py`, `cli.py` `cmd_m365_pivot`: the bases are `same_value` and `same_record` of the identity clusters (`identity.LINK_BASES` without `heuristic`), `documented_field` for an exact value in a column the schema documents, with the column and its source (a session or token ID marked as an inference, [B16]), and `heuristic` (a heuristically linked cluster, or the value in another letter case or, for a message ID, without angle brackets) in a group of its own; `--token` also reads the UAL `AppAccessContext.UniqueTokenId`; a pseudonym is taken for `--identity`, `--ip` and `--device` only; the JSON writes the value as its pseudonym, as given for session, token and application IDs, and not at all for a message ID; as built in M5 run 5: a message ID may be given as its `msg-` pseudonym and is written and recorded in the audit log as one, Q64) | 0 when every family over the span is `covered`; 1 otherwise; 3 (as built: covered without qualifiers) |
| `m365 restricted CASE (--include-personal-data \| --delete DIR)` | As `sendgrid recipients`: writes `analysis/valkyrie/restricted/m365-<time>/` with the pseudonym map, device names, user IP addresses, and raw snapshot objects, with a README; `--delete` removes such a folder and records it (as built in M5 run 5; code: `m365/restricted.py`, `cli.py` `cmd_m365_restricted`: `pseudonyms.csv`, `devices.csv`, `ip_addresses.csv`, `snapshot_objects.jsonl` and `README.txt`, mode 0700 and files 0600; `--delete` also removes the `timeline-<time>` folders of `m365 timeline --include-personal-data` (Q68), only with the files an audit entry of the folder's command recorded and nothing else in it, every path through `Case.guard_output`; the audit entry `m365 restricted (delete)` lists each file with its SHA-256 and `verify` no longer expects them) | 0; 3 (as built: 1 when a deleted file had changed since it was recorded) |
| `show CASE RECORD_ID` | Unchanged; finds Microsoft 365 records through the registry and prints the record as stored (it holds personal data, as today) | 0; 3 |
| `verify CASE [--expect-head H]` | Unchanged in form; checks the new tables through each pack's `verify_store` | As today |

## 8. Privacy

The rules of CLAUDE.md and roadmap principle 7 apply: shareable outputs hold counts, domains and indicators; only
an explicit restricted command writes personal data, into `analysis/valkyrie/restricted/`. Identity data in a
Microsoft 365 case is personal data. Output classes:

| Output | User principal names, e-mail addresses, display names | Object IDs, session and token IDs, device IDs | IP addresses of users | Device names |
|---|---|---|---|---|
| Terminal output of `show`, `timeline` (text) and `pivot` | Clear (as `show` today) | Clear | Clear | Clear |
| Full report (`reports/m365-*`) | Pseudonyms (`user-` and 8 hex characters; 12 since M5 run 5, Q67), with the UPN's domain when it is a domain of the tenant, else its registrable domain | Not shown (the v0.3.0 report needs none) | Not shown | Pseudonyms (`device-` and 8 hex characters; 12 since M5 run 5) |
| Result files (`analysis/valkyrie/results/`: coverage, timeline JSONL, pivot JSON) | Pseudonyms | User object IDs and device IDs as pseudonyms; session, token and app IDs clear (the joins need them; see Q8) | Pseudonyms (`ip-` and 8 hex characters; 12 since M5 run 5) with the IP class, ASN and country kept | Pseudonyms |
| Shareable report (`reports/m365-shareable-*`) | Counts by domain type (tenant domain, external) | Not shown | Not shown | Not shown |
| Restricted folder (`m365 restricted --include-personal-data`, `timeline --include-personal-data`) | Clear | Clear | Clear | Clear |

- **Why result files are pseudonymized too**: SendGrid writes its shareable tables into `analysis/valkyrie/results/`
  (code: `sendgrid/shareable.py`), so that folder holds shareable files and cannot hold personal data in clear.
- **Pseudonyms** are an HMAC-SHA256 of the normalized identifier under a random key made per case and kept under
  `analysis/valkyrie/keys/` (never in a report, a result file or the restricted folder's shareable parts), so they
  are stable within a case and cannot be reversed from the reports alone.
- **The identity gate**: before any report or result file is recorded, it is checked for every UPN, e-mail address,
  display name and device name of the case (the identity name set, built with the normalization of
  `sendgrid/privacy.py`), and a hit is masked or the write is refused, as the recipient gate does today.
- **Strings from evidence** (subjects, user agents, file names, display names, rule names) are escaped in every
  output and never followed as instructions (CLAUDE.md).
- **Command lines in the audit log**: `cli._audit` records `argv` through `privacy.mask_argv`, which replaces
  e-mail addresses in the values of the options in `privacy.MASKED_OPTIONS` (`--request`, `--on-behalf-of`,
  `--webhook-id`, `--snapshot`, `--records-key`) and keeps every other word as given. A UPN typed into
  `pivot --identity` would therefore land in `logs/` unless `--identity` joins that list. `pivot` and `timeline`
  accept a pseudonym in its place. See Q7.
- **Excerpts of public datasets** are pseudonymized before they are committed (section 10.2).

As built (M5 run 3; code: `valkyrie_ir/pseudonyms.py`, `valkyrie_ir/m365/identity_gate.py`, `m365/report.py`,
`cli.py` `cmd_m365_coverage`, `cmd_m365_report` and `verify`; tests: `tests/test_valkyrie_ir_m365_privacy.py`):

- **The key** is 32 bytes of `os.urandom` in `analysis/valkyrie/keys/pseudonym.key`, made by the first `m365 coverage`
  or `m365 report` that has an incident window, under the case lock, through `Case.guard_output`, with `O_CREAT |
  O_EXCL` and mode 0600 in a directory of mode 0700. It is never replaced (a file of another size is an error, exit 3)
  and never written to a report, a result file, the terminal or the audit log. The command's audit entry records
  `pseudonym_key` `{"key_id", "created"}`, the `key_id` being the first 16 hex characters of an HMAC of a fixed label
  under the key; `verify` reports a key whose `key_id` differs from a recorded one (replaced) and a recorded key that
  is gone (its pseudonyms cannot be made again). A key no entry records (made by a command that then wrote nothing)
  is not a problem. `intake` and the SendGrid commands make no key.
- **Pseudonyms**: `user-`, `device-` or `ip-` and the first 8 hex characters of HMAC-SHA256(key, class, NUL, the
  normalized value); the normalization is `sendgrid/privacy.py`'s `normalize` with the domain of a value with one `@`
  in its IDNA ASCII form, so case and IDN spellings of one address get one pseudonym. User principal names,
  addresses and display names share the class `user`.
- **The identity name set** (`identity_gate.names`): the UPNs, SMTP addresses and display names of
  `m365_identity_obs`; the UPN, display name and `deviceDetail.displayName` (a device name) of each sign-in; the
  users of a directory audit record's `initiatedBy` and `targetResources`; the user, mailbox and organization names
  of the snapshot objects; and a UAL record's `DeviceProperties` entry named `DisplayName` or `DeviceName`. Matching
  is on the folded form of `sendgrid/privacy.py` and on whole tokens; a name of one word that is a word of the
  outputs' own code or of `knowledge.common_words` is not looked for (a mailbox named `Coverage` neither masks nor
  refuses the report's heading). Any address is found whether the case holds it or not, in any script.
- **The gate's two modes.** The full report, the coverage result file and the coverage output (text and `--json`):
  a display or device name becomes its pseudonym; a UPN or any address refuses the output (exit 3, nothing written),
  as the report and the coverage result refused an address before (section 7). The shareable files: any identity
  value, address, pseudonym or tenant ID of the case refuses the whole run, before anything is written. JSON
  documents are gated as data before they are serialized (`ensure_ascii` would hide a non-ASCII domain from a text
  scan); dict keys are not changed. Two values that would be written with one pseudonym refuse the output; values
  that are not written are not compared.
- **The shareable report** holds what the table above says, read strictly: no tenant ID (Q54), no declared
  `--tenant-id`, only the name of a conflicting declaration, and no pseudonym; the principal sets are the cells'
  tokens (`tenant`, `filter.e<id>`). Per-user principal sets are not built (see M5 run 3 in section 13).

As built (M5 run 4; code: `m365/coverage_rules.py`, `m365/report.py`, `m365/identity_gate.py`, `m365/timeline.py`,
`m365/pivot.py`, `cli.py` `cmd_m365_timeline`, `cmd_m365_pivot` and `_selector_argv`; tests:
`tests/test_valkyrie_ir_m5_run4.py`, `tests/test_valkyrie_ir_m365_timeline.py`):

- **Per-user principal sets** (Q43, Q56): the coverage result file, the coverage output and the full report name each
  user of the `graph.user_licenses` snapshot by its `user-` pseudonym (of the UPN, or of `object:<object id>`) with
  its retention class, domain type and domain (the UPN's domain when it is a domain of the tenant, from the
  `graph.domains` and `graph.organization` snapshots, else its registrable domain). The shareable report replaces the
  owner scopes by counts (Q60): sets by domain type and by retention class, and user-days by code.
- **Gate refusals** (Q61) name where the first hit is (a path of the document's keys and list indexes, or a line of a
  text; a key that is not a plain name reads `<key>`) and the field of the case the value was read from (a table and
  column, or a JSON key the gate names itself), or that an address is not in the name set; never the value. The name
  set is read with SQL `DISTINCT` (Q62); a test compares it with the row-by-row reading of M5 run 3 over every profile,
  the Invictus capture and fixtures with device and mailbox names.
- **The timeline export and the pivot result** are result files: user principal names, addresses and display names,
  and user object IDs, PUIDs, SIDs and mailbox GUIDs become `user-` pseudonyms, device IDs and device names `device-`
  pseudonyms, IP addresses `ip-` pseudonyms with the IP class, ASN and country kept; session, token, correlation and
  application IDs are kept. They are made from the store by an allow-list of columns, not by the gate (Q59): `raw`,
  `AuditData`, the UAL `ObjectId` and `UserId` as written and the `InternetMessageId` (which has the form of an
  address) are not exported. The gate then checks every line in mask mode. `--include-personal-data` writes the
  timeline in clear to `analysis/valkyrie/restricted/timeline-<time>/` (0700, files 0600, a README.txt).
- **Command lines** (Q7): the audit log records the value of `--identity`, `--ip` and `--device` of `m365 timeline`
  and `m365 pivot` as its pseudonym under the case's key (as given when it is one), and `--message-id`, or a value
  when the case has no key, as `<masked>`, in every spelling argparse accepts.

As built (M5 run 5; code: `valkyrie_ir/pseudonyms.py`, `m365/timeline.py`, `m365/pivot.py`, `m365/restricted.py`,
`m365/identity_gate.py`, `cli.py` `cmd_m365_restricted` and `_selector_argv`; tests:
`tests/test_valkyrie_ir_m5_run5.py`, `tests/test_valkyrie_ir_m365_m5_exit.py`):

- **12 hex characters** (Q67): every pseudonym is its class prefix and the first 12 hex characters of the HMAC
  (`pseudonyms.HEX`, `pseudonyms.TOKEN`). The 8-character form is no pseudonym to the gate or to `--identity`, `--ip`,
  `--device` and `--message-id`. No case written with 8-character tokens is read again (the owner's answer on Q67):
  `verify` checks the key's `key_id`, not the tokens' length, and says nothing of it.
- **Message IDs** (Q64): the class `msg`. A message ID is normalized apart (`normalized_message_id`): trimmed, its
  letter case and angle brackets kept, since the message trace page says a message ID filter takes "the full string,
  including any angled brackets" and that other mail systems use other syntax; no `@` is assumed (an arbitrary value
  is assigned when the header is missing). The timeline export and the pivot result write the UAL and message trace
  `internet_message_id` as its `msg-` pseudonym, so the two families' rows of one message carry one pseudonym;
  `m365 pivot --message-id` takes the value or its `msg-` pseudonym, the pseudonym matching exactly what the
  `documented_field` match is (another letter case or the value without brackets stays a `heuristic` of a value in
  clear, and has another pseudonym); the audit log records the value as its pseudonym. The shareable report holds no
  pseudonym: the gate's refuse mode finds a `msg-` token as a pseudonym.
- **`m365 restricted`**: as section 7 says. The pseudonym map is made by the rules the outputs use (the columns and
  identity observations whose key type has a class in `KEY_CLASS`, the identity name set of the gate and the owner
  sets of `coverage_rules.owner_tokens`), so every pseudonym of a report or result file is in it (a test over every
  profile), save that of a selector value the case does not hold.
  The key is never in the folder. CSV cells are neutralized as the SendGrid CSV tables are.

## 9. Playbook P0: intake and coverage

P0 is declared in `valkyrie_ir/m365/catalog.py` (the pack's `catalog_module`) as a `catalog.Playbook` whose steps
are `catalog.PlaybookStep`s with `catalog.Reference`s. Each reference below resolves against the vendored editions
of 2026-11-10 (checked with `references.resolve_reference` while writing this design). `m365 report` shows each
step with the output that answers it, and the step's status (`answered`, `answered with limits`, `open`).
Resolving a reference shows only that the section exists in the edition; that the section supports the step's
claim is checked by reading it when the step is written, and `references check` then reports when it changes.

| Step | Text (short) | Answered by | References |
|---|---|---|---|
| P0-1 | Record the tenant: ID, cloud, Entra edition, Audit (Standard) or (Premium), licenses per user | `m365 declare`, license and organization snapshots | `ms-purview-exchange:purview-audit-solutions-overview.licensing-requirements@2026-11-10`; `ms-learn-ir:entra-reference-reports-data-retention.how-long-does-microsoft-entra-id-store-the-data@2026-11-10` |
| P0-2 | Establish whether auditing was on before the incident | `exo.admin_audit_log_config` snapshot, UAL auditing-status records, declarations | `ms-purview-exchange:purview-audit-log-enable-disable.before-you-turn-auditing-on-or-off@2026-11-10`; `ms-purview-exchange:purview-audit-log-enable-disable.verify-the-auditing-status-for-your-organization@2026-11-10`; `ms-purview-exchange:purview-audit-log-enable-disable.audit-records-when-auditing-status-is-changed@2026-11-10` |
| P0-3 | Per-user UAL retention, and which users' mailbox events searches cannot return | License snapshots, `exo.mailbox_audit` | `ms-purview-exchange:purview-audit-log-retention-policies@2026-11-10`; `ms-purview-exchange:purview-audit-troubleshooting-scenarios.search-for-mailbox-activities-performed-by-users-with-non-e5-licenses@2026-11-10`; `ms-purview-exchange:purview-audit-mailboxes.supported-mailbox-types@2026-11-10` |
| P0-4 | Record each export's path, collector, filter and window; a user filter misses shared mailboxes | Intake entries | `ms-purview-exchange:purview-audit-troubleshooting-scenarios.search-for-mailbox-activities-performed-in-a-specific-mailbox-including-shared-mailboxes@2026-11-10`; `ms-purview-exchange:purview-audit-search.get-started-with-search@2026-11-10` |
| P0-5 | Check every file against the cap of its path | `cap_state` per entry | `ms-purview-exchange:purview-audit-log-export-records@2026-11-10`; `ms-purview-exchange:purview-audit-log-search-script.step-2-modify-and-run-the-script-to-retrieve-audit-records@2026-11-10`; `ms-learn-ir:entra-howto-download-logs.log-download-considerations@2026-11-10`; `ms-purview-exchange:exo-message-trace-modern-eac.how-can-we-tell-if-partial-results-are-displayed@2026-11-10`; pending a vendored edition: `Search-UnifiedAuditLog`, `auditLogQuery`, Graph throttling limits, Management Activity API (Q5) |
| P0-6 | State which sign-in and directory-audit days had expired at collection | Coverage `expired` cells | `ms-learn-ir:entra-reference-reports-data-retention.can-i-see-last-months-data-after-getting-a-premium-license@2026-11-10`; `ms-learn-ir:entra-howto-download-logs.prerequisites@2026-11-10` |
| P0-7 | For federated domains, record that failed sign-ins are at the identity provider | `graph.domains` snapshot | `ms-learn-ir:ms-ir-password-spray.is-the-authentication-federated-or-managed@2026-11-10` (the vendored unit's URL differs from the page checked for [C5]; the claim is re-read against the vendored unit before the step is declared) |
| P0-8 | Message trace: the 90-day reach, 10 days per query and the 10-day client IP | `exo-message-trace` entries | `ms-purview-exchange:exo-message-trace-modern-eac.time-range@2026-11-10`; `ms-purview-exchange:exo-message-trace-modern-eac.using-powershell-cmdlet-get-messagetracev2@2026-11-10` |
| P0-9 | Graph lists: API version and the Prefer header | Entry keys `api_version`, `prefer_unknown_enums` | None vendored yet: Graph best practices and the `signIn` resource in v1.0 and beta are not in either edition. The step is declared only once an edition covers them (Q5); until then the field-state rule of section 6.6 runs and the report's method section names its source URL from `knowledge/m365/evolvable_enums.json` |
| P0-10 | List what the evidence cannot show | Coverage `not_observable` cells | `ms-purview-exchange:purview-audit-log-activities@2026-11-10`; `ms-purview-exchange:purview-audit-mailboxes.supported-mailbox-types@2026-11-10` |
| P0-11 | Deadlines: what to collect next, and by when | Coverage deadlines | As P0-1 and P0-3 |

The vendored message-trace unit is the page `message-trace-modern-eac`, while [A15] was checked on `new-message-trace`;
the step text cites only what the vendored unit's sections hold, checked when the step is written. P0-5 ships with
its vendored references and a step note naming the pending pages; no step ships without at least one checked
reference.

As built (M5 run 2; every cited section read on Microsoft Learn on 2026-11-16, the pages `audit-log-enable-disable`,
`reference-reports-data-retention`, `howto-download-logs`, `audit-solutions-overview`,
`audit-troubleshooting-scenarios`, `audit-log-export-records`, `audit-search`, `message-trace-modern-eac` and the
password spray playbook fetched whole, and the sections of `audit-mailboxes`, `audit-log-search-script`,
`audit-log-retention-policies` and `audit-log-activities` read as the Microsoft Learn search tool returns them): `m365/catalog.py` declares `P0`
(`catalog.Playbook`) with the steps P0-1 to P0-8, P0-10 and P0-11, `NOTES` (P0-5's pending pages) and `NOT_DECLARED`
(P0-9 and its reason); 26 references, every one resolving in the editions of 2026-11-10. The references differ from
the table above where the sections read on 2026-11-16 do not hold the claim:

- P0-1 adds `ms-learn-ir:entra-reference-reports-data-retention.activity-reports@2026-11-10`: the 7-day and 30-day
  tables are in that subsection, not in "How long does Microsoft Entra ID store the data?", which holds only the
  opening paragraph and the note that Entra logs are separate from the UAL. The "Licensing requirements" section of
  `audit-solutions-overview` now holds only a link to the subscription requirements (no license list), so P0-1 says
  only that Audit (Standard) and Audit (Premium) have subscription requirements.
- P0-2 cites the whole unit `ms-purview-exchange:purview-audit-log-enable-disable@2026-11-10` in place of its section
  "Before you turn auditing on or off": the statement that auditing is not on by default for Business Basic, Standard
  and Premium and unmanaged enterprise trials is in the page's opening, before any section; that section holds only
  the role needed to turn auditing on or off.
- P0-7: the vendored unit's URL (`security/zero-trust/security-operations-playbook-password-spray`) differs from the
  page checked for [C5]; its section "Is the authentication federated or managed?" holds the claim (successful
  sign-ins in Entra ID, failed ones at the identity provider; managed authentication keeps both in Entra), and a note
  on Staged Rollout, which the step text states too.
- P0-8 adds `ms-purview-exchange:exo-message-trace-modern-eac.detailed-search-options@2026-11-10`: the 10-day client
  IP is stated in that section's "Original client IP address" note, not in "Time range". The "10 days per query" of
  [A15] for `Get-MessageTraceV2` is on the cmdlet page, which no edition holds; the vendored sections state 10 days at
  a time for a summary report, and 5,000 results at most per `Get-MessageTraceV2` query (1,000 by default).
- P0-5: the export page's caps (50,000 for Audit (Standard), 1,000,000 for Audit (Premium)) are in its section "Step
  1"; the step cites the unit, as the table does.

`P0` is not named by `catalog.SOURCE_PACKS` (the m365 pack has no `catalog_module`, and the module assigns no
`PLAYBOOKS`): naming it changes what `references check` prints for an empty registry, which tests of
`tests/test_valkyrie_ir_references.py` state (Q48). `m365 report` reads `P0` directly, and
`tests/test_valkyrie_ir_m365_report.py` runs `references.run_check` over a registry that holds it.

## 10. Test data

Every fixture says whether it is captured or schema-derived (CLAUDE.md). Three layers:

### 10.1 The synthetic tenant generator (schema-derived)

`examples/m365/make_synthetic_tenant.py`, standard library only, beside the SendGrid generator
(`examples/sendgrid/make_synthetic_export.py`). It models one tenant (users with licenses, mailboxes including a
shared mailbox, devices, apps, domains with one federated), plays baseline activity, renders every v0.3.0 shape, and
writes beside each file a `provenance.json` line: "synthetic, schema-derived from <page or $metadata commit>, not a
capture". Graph field lists come from the resource pages and the `$metadata` of msgraph-metadata commit `06a4f0c`
(2026-11-09; the commit the parsers are built from, MIT per Q10), not `fd42f0e` [C3]. UAL fields come from the
Management Activity API schema page [B1], [B2]. In code after M3 run 3: the world model, `smb-late` and `p1-mid`
(`e5-mixed` waits for the security record types of M4), the renderers of every parsed shape, the defect injectors of
the table below that rest on parsed shapes (`--defects`; those of 50,000 and 1,000,000 records only with `--large`),
`GROUND_TRUTH.json` per bundle (world facts and the entry keys intake records, written from the world model and each
injector's statement, never from valkyrie-ir's output) and `defects/DEFERRED.json` (the rows no injector builds yet:
MES and portal caps, message trace, and the coverage-cell rows, which `m365 coverage` checks from M5). `smb-late`
renders no portal sign-in CSV (no parser) and no snapshot (M4), and lists both under `not_rendered`; it holds no Graph
list, since those need a premium license and the profile is Entra Free (code: `examples/m365/make_synthetic_tenant.py`;
tests: `tests/test_valkyrie_ir_m365_generator.py`). In code after M4 run 1: `smb-late` also renders an EAC Enhanced
summary report of the last 10 days before collection (`trace.eac_enhanced_csv`), and the defects add two Enhanced
summary reports joined in one file (`not_evaluable`) and, with `--large`, a report of 100,000 rows (`capped`); the
5,000-row query of `Get-MessageTraceV2` stays in `DEFERRED.json` (no parser). In code after M4 run 2: `e5-mixed`
(two Microsoft 365 E5 users and four Business Premium users; a tenant-wide `Search-UnifiedAuditLog` export with the
security record types 28, 29, 40, 41, 64 and 65; the six snapshot kinds) and six defects on its world (type 28 absent
without a license snapshot; a complete license snapshot without Defender for Office 365; a license list with
`@odata.nextLink`; user objects without `assignedLicenses`; `Get-AdminAuditLogConfig` False; `Get-Mailbox` narrowed to
one mailbox), whose `GROUND_TRUTH.json` states what `m365/licenses.py` must answer. The 82 files of the earlier
profiles and defects are byte-identical (`tests/test_valkyrie_ir_m365_generator.py`).

**Profiles:** `smb-late` (the anchor and the default: Entra Free, Business Standard, auditing turned on partway
through the history, a Purview CSV filtered to two users, one tenant-wide `Search-UnifiedAuditLog` export, a
portal sign-in CSV of at most 7 days ending after remediation, snapshots taken after remediation, no
service-principal sign-ins, no IP intelligence), `p1-mid` (P1, 30-day sign-ins, Graph beta lists with and without
the Prefer header) and `e5-mixed` (some E5 users with one-year retention, Defender for Office 365 Plan 2 record
types).

**Defect injectors**, each with the result it must produce (written to `GROUND_TRUTH.json`, the expected coverage
cells and entry keys):

| Defect | Expected result |
|---|---|
| Purview export of exactly 50,000 or 1,000,000 rows [F2] | `capped` |
| `Search-UnifiedAuditLog` export of 5,000, 10,000 or 50,000 rows; `ResultCount` above the rows; `moreRecordsAvailable` true [B13], [F10] | `capped` |
| `auditLogQuery` with `isRecordCountLimitExceeded` true and a "succeeded" status [F1] | `capped` |
| MES window of exactly 5,000 records [B14] | `capped`; without the MES log, `not_evaluable` with `collector_drops_silently` |
| Entra portal file of 100,000 sign-ins or 250,000 audit records [A4] | `capped` |
| Message trace query of 5,000 rows [A15] | `capped` |
| A missing column; a v1.0 list read for `sessionId` [C2]; a list without the Prefer header [C1] | `not_in_export`; `not_in_schema`; `enum_mask_possible` |
| A user-filtered export over a shared mailbox [B11]; a non-E5 user's mailbox events [B9] | `not_observable` |
| Days past retention at collection; unknown licenses; unknown auditing status; a gap between slices | `expired`; `retention_not_established`; `recording_not_established`; `not_collected` |
| Records before auditing was on [A2] | `not_recording`, cause `not_enabled_before_incident` |
| The same file twice; two overlapping slices | No cell changes |
| A file split in two, or two exports joined in one file | `cap_not_evaluable` added; no code or qualifier removed |
| M/D/YYYY dates [B18]; unparseable `AuditData` | No refusal: `CreationDate` is not read, `CreationTime` is (section 5.3); `unparseable` counted |
| `Actor` lists mixing a UPN and an app name [C14]; `UserId` case variants [B19]; `ServicePrincipal_` actors [C13] | Separate roles; a `heuristic` link, not a merge; a label |
| A second tenant ID | Refusal without `--allow-other-tenant` |

**Metamorphic tests** over the generated bundles: removing any file never turns a cell into `covered` or drops a
qualifier; duplicating a file changes nothing; splitting or merging files never removes a code or qualifier;
truncating a file at any cap makes it `capped`;
shifting every timestamp by a fixed amount shifts every cell and deadline by it.

**What only synthetic data can test.** The public captures of section 10.2 do not exercise the retention horizons
(assumption, checked when excerpts are taken), and a trial-only tenant is limited to 30 days [A12]. Retention after
day 30, the 180-day and one-year limits, the 2023-10-17 boundary [A16], the
90-day message trace reach [A15] and the 30-day deleted-items window [A14] are tested on synthetic data only, and the
release notes say so.

**What synthetic data cannot prove**: that real exports look as documented, or how often anything happens. No shape
becomes `captured` (section 5.1) on synthetic data, and no result on it is published as precision or recall.

### 10.2 Public captures

Small excerpts only, each with its source commit, path, license and capture date in a `provenance.json`, and a
`NOTICE` line where the license asks for attribution. Only licenses compatible with an Apache-2.0 repository: MIT,
BSD, Apache-2.0, CC0, and CC BY with attribution.

| Dataset | License [E5] | Use | Notes |
|---|---|---|---|
| Invictus IR `o365_dataset` | CC BY 4.0, with `CITATION.cff` | `ual.sual_csv` real-shape excerpts; the counts of [B18], [B19], [C13], [C14] | The license and citation files were added in commit `894de26` (2026-07-28) and merged on 2026-08-12 as `405ce04`; before that the repository had no license file [E5]. Excerpts are taken only from `405ce04` or later, and attribution cites Invictus IR as `CITATION.cff` asks [E5]. The publisher describes it as live business email compromise data, and no README version mentions sanitization [E7], so excerpts are pseudonymized with a keyed re-pseudonymizer (consistent replacement of names, addresses, IPs and tenant IDs, the key kept outside the repository) before they are committed, and the excerpt says it was changed. The file is a Splunk export of `Search-UnifiedAuditLog` output, not a Purview portal export [B18]: it is read as `ual.sual_csv` with its Splunk columns kept in `raw` and unmapped |
| Splunk `attack_data` at `4389fa7` | Apache-2.0 | Sign-in, audit and UAL shapes where present | Of 92 Microsoft 365 and Entra dataset YAMLs, 32 state that tenant details were replaced and 60 do not [E6]; files without the statement are pseudonymized as above |
| OTRF Security-Datasets `GoldenSAMLADFSMailAccess` | MIT | Graph and mail-access shapes (assumption: checked when excerpts are taken) | A SimuLand lab capture [E8] |
| Azure-Sentinel training lab | MIT | Field shapes | "Pre-recorded data" [E8] |
| Splunk BOTS v3 | CC0 | Older UAL shapes, labeled `legacy` (assumption: which Microsoft 365 shapes it holds is checked when excerpts are taken) | |
| CISA ScubaGear sample reports | CC0 | Context for snapshot kinds only (ScubaGear import is "by demand" in the roadmap) | `Sample-Reports/` changed on 2026-10-21 [E8]; excerpts are taken from the current files |

Microsoft-Extractor-Suite, Hawk and DFIR-O365RC: their output, from runs the project makes itself, may be committed
as captures under Apache-2.0 (the earlier choice that the project's own captures are Apache-2.0); their code,
templates and rules are never copied [E2], [E3].

### 10.3 Items only a real capture settles

Each is a capture item for M6 and stays an assumption until then: the Purview CSV column set; whether
`ResultCount` is the session total; MES's log of its windows and
its output layouts; Graph next-page links in saved pages; localized portal headers; the UAL time field's role; the
message trace CSV columns; Hawk and DFIR-O365RC output layouts; the `Get-AdminAuditLogConfig` field that states UAL
ingestion. How far `Search-UnifiedAuditLog` reaches for E5 users [B12] needs records older than 180 days, which no capture in
section 10.2 is known to hold, so it stays `retention_not_established`.

## 11. Build order

Dates are set by the owner. Each milestone is sized in steps; a step is one reviewed change with its tests, the full
suite passing (`python -m pytest tests/ -v`), a `CHANGELOG.md` line under `[Unreleased]` when user-visible, and the
documents it touches checked against the code.

### 11.1 The first three milestones in detail

**M1 Core seam and hardening (7 steps).**

1. `valkyrie_ir/registry.py`; `sendgrid/sources.py` rebuilt on it with every current name; `catalog.SOURCE_PACKS`
   derived; the drift test of section 6.2.
2. `newer_case` reads the registry; `KNOWN_ROLES` gains `recognized`; `MAX_STORE_SCHEMA = 3`; `min_reader` written
   per K3. Tests: K1, K2, K3 and K9, extending `tests/test_valkyrie_ir_reader_check.py` and
   `tests/test_valkyrie_ir_released_case.py`; and a CI job that installs 0.2.0.dev1 at commit `047ffab` (on `master`,
   the first commit with the reader check) and runs it on v0.3.0 Microsoft 365 case fixtures, expecting exit 3 with
   case.json, store and log unchanged (assumption: CI can install that commit). 0.2.0.dev1 at `99c7a23`, the
   commit of the released case fixture, has no reader check, so the job does not run it. The job is a change
   under `.github/`, which the owner approves; it is deferred to the pull request.
3. `store.ensure_tables`; `has_table` guards in `verify`, reports and `show`; K4 tests.
4. Audit checkpoint; `_open_for_write` from the last entry, full-scan fallback for legacy logs; tests for a log
   without checkpoints, a cut last line and a large log.
5. DuckDB connection modes and settings; a test that a `query` connection cannot read a file and cannot load an
   extension, and still spills to its temp directory under a low memory limit; `allowed_paths` checked on intake
   (the assumption of section 6.10).
6. `COPY ... TO` replaced by Python CSV writers; the K6 byte-identical test over the SendGrid fixture cases.
7. `valkyrie_ir/intake.py` extracted with re-exports; the whole SendGrid suite passes without a test change.

Exit: every existing test passes unchanged; K6 holds; a 0.2.0.dev1 case opens, verifies and reports; 0.2.0.dev1 at
`047ffab` and later refuses a v0.3.0 Microsoft 365 case and changes nothing (0.2.0.dev1 at `99c7a23` has no reader
check and does not refuse it; the CI job that runs the earlier reader is deferred to the pull request).

**M2 Core semantics (8 steps).**

1. `coverage.py`: scope model, codes, causes, qualifiers, precedence, deadlines, result file.
2. `fields.py`: field states, `m365_field_stats`, roles in field maps.
3. `timemodel.py`: `ts_role`, `ts_basis`, `boundaries.json`.
4. `ipclass.py` and the `ip-intel` source type.
5. `identity.py`: observations, clusters, link bases.
6. The knowledge-file loader and schema; `collectors.json`, `retention.json`, `evolvable_enums.json`,
   `placeholders.json`, `shapes.json`, each entry with its source URL and checked date.
7. `snapshots.py` from `sendgrid/config/state.py`, with the configuration pack's state tests run against both.
8. `m365 declare`.

Exit: every coverage code, cause and qualifier is produced by a unit fixture; the metamorphic rules of section 10.1
hold on hand-built cell sets; `ipclass` gives the same answers on every supported Python version.

**M3 UAL and Entra parsers, generator start (8 steps).**

1. `textio.py`, `jsonread.py`.
2. `m365-ual` shapes with caps and field states; the `m365_ual_unique` view.
3. `entra-signins` and `entra-audit` shapes, v1.0 and beta, with the Prefer-header rule.
4. The Hawk and DFIR-O365RC recognizer.
5. `m365 inspect`.
6. The generator: world model, `smb-late`, the UAL and Entra renderers, the defect injectors of section 10.1 for
   these shapes, `GROUND_TRUTH.json`.
7. Invictus and Splunk excerpts, pseudonymized, with `NOTICE` lines.
8. A local check, not committed: the full Invictus file reads as 9,611 rows, 5,373 unique `Id` values and 3 rows
   whose `AuditData` does not parse [B18].

Exit (owner's decision 8, M3 run 3): every UAL and Entra shape that has a parser parses or is refused with a reason;
every cap of section 4.2 for the parsed paths has a defect fixture that yields `capped`; no shape is marked
`captured` yet. The shapes without a parser (the Entra portal downloads, MES output, `ual.sual_json`) stay
`no_parser`, are refused with the reason, and are listed as such; their caps wait for their parsers.

Status after M3 run 2: steps 1 to 5 are in code. Parsed: `ual.sual_csv`, `ual.purview_csv`, `ual.mgmt_api_json`,
`signin.graph_v1`, `signin.graph_beta`, `diraudit.graph_v1`, `diraudit.graph_beta`. Refused with a reason
(`no_parser`): `ual.sual_json`, `ual.auditlogquery_json`, `ual.mes_csv`, `ual.mes_json`, the Entra portal CSV and
JSON downloads and the MES sign-in and audit output. Caps with a defect fixture that yields `capped`: the Purview
caps, the `Search-UnifiedAuditLog` caps and signals, and `@odata.nextLink`; without one: the Entra portal caps of
100,000 and 250,000 (no portal parser), `isRecordCountLimitExceeded` and 1,000,000 records of `auditLogQuery` (Q27),
and MES's 5,000 per window (no MES parser). Steps 6 to 8 are not started.

Status after M3 run 3: steps 1 to 8 are done. Parsed: the shapes above and `ual.auditlogquery_json` (with
`--query-object`); `no_parser`: `ual.sual_json`, `ual.mes_csv`, `ual.mes_json`, the Entra portal CSV and JSON
downloads and the MES sign-in and audit output. Every cap of section 4.2 for a parsed path has a defect fixture that
yields `capped`: the Purview caps of 50,000 and 1,000,000, the `Search-UnifiedAuditLog` caps of 5,000, 10,000 and
50,000, `ResultCount` above the rows and `moreRecordsAvailable` (`tests/test_valkyrie_ir_m365_ual_caps.py`),
`@odata.nextLink` of the Entra lists (`tests/test_valkyrie_ir_m365_entra.py`) and of the `auditLogQuery` records,
`isRecordCountLimitExceeded` true with a succeeded status, 1,000,000 records and `recordCountLimit`
(`tests/test_valkyrie_ir_m365_auditlogquery.py`), each also as a generator defect
(`tests/test_valkyrie_ir_m365_generator.py`; those of 50,000 and 1,000,000 records checked on the cap functions with
their counts). A Management Activity API content blob has no cap signal in the file (section 4.2), so it is always
`not_evaluable`. The Invictus and Splunk excerpts are in `tests/fixtures/m365/captures/`; the local check of step 8
read the full Invictus file as 9,611 rows, 5,373 distinct `Id` values and 3 rows whose `AuditData` cell is empty
(`absent_or_empty`, counted as not read; the Splunk `meta` column of the three says `truncated`), so
`m365_ual_unique` holds 5,376 rows (the three rows without an `Id` are each their own row).

### 11.2 The remaining milestones

| Milestone | Steps | Content | Exit criteria |
|---|---|---|---|
| M4 Message trace, security record types, coverage-input snapshots | 6 | `exo-message-trace` shapes and rounds; record types 28, 29, 40, 41, 47, 51, 61, 64, 65 with their license rules; the v0.3.0 snapshot kinds; the `e5-mixed` generator profile | Each shape parses or is refused; type 28 absence without a license snapshot is "not evaluable" [B4] |
| M5 Coverage outputs | 8 | `m365 coverage`, `m365 report` and `--shareable`, P0 in the catalog, `m365 timeline` and JSONL export, `m365 pivot`, `m365 restricted`, the identity gate; batched storage of record lists too large for one intake | Every generator profile gives its `GROUND_TRUTH.json` cells exactly; `references check` resolves every P0 reference; no UPN, address, display name or device name in any report or result file (privacy test over every profile) |
| M6 Captures and release | 6 | Real samples compared with each shape's parser; shapes become `captured` or stay `schema-derived`; `docs/m365-triage.md`, `docs/reference/m365-evidence-sources.md`, `CHANGELOG.md`; the roadmap edits the owner approves (Q1) | The release lists each shape's status; the review-docs test covers the new documents; the v0.3.0 release gate |
| M7 Snapshot pack and inventory (v0.3.1) | 8 | The kinds of section 2.2 item 1; event-sourced inventory; the deleted-items snapshot with [A14]; ID Protection; `PT1H.json` | Every kind parses or is refused; deleted objects of every type appear or are reported as hard-deleted |
| M8 Findings ledger (v0.3.1) | 5 | Citations re-checked against records; human-only approval; a `stale` state when cited evidence changes | Every seeded fabricated citation is rejected |
| M9 Detections (v0.3.1) | 12 | The 12 required, then the 11 "should", each with references, ATT&CK tags, positive, lookalike and not-evaluable fixtures and a UAL-only result | Pass on `smb-late` and `e5-mixed`; a mutated query (an inner join, a dropped filter) fails at least one truth test |
| M10 Playbooks (v0.3.1) | 6 | P0 extended, the spine with P1 to P5, P6, P7, P8, P10 | The spine gives "initial access undetermined (sign-ins expired)" on `smb-late` and names the branch on a variant still inside 7 days |
| M11 Sweep, plugin, evaluation, withdrawal (v0.3.1) | 6 | IOC sweep; the plugin; the published evaluation (lead rate "not measured" without production data, Q14); `analyze_cloud_logs` leaves the MCP server | The v0.3.1 release gate |

Status after M5 run 5: M5 is done. Its exit criteria are a test, `tests/test_valkyrie_ir_m365_m5_exit.py`, which
passes: every generator profile gives exactly the cells of its `GROUND_TRUTH.json`; `references check` resolves P0's
26 references with 0 errors; and no user principal name, address, display name or device name of a profile is in any
report or result file of `m365 coverage`, `m365 report` (full and `--shareable`), `m365 timeline`, `m365 pivot` and
`m365 restricted`, nor in the audit log's command lines, while the result files hold pseudonyms that are all in the
restricted pseudonym map. Built in this run: pseudonyms of 12 hex characters (Q67), the `msg-` class (Q64), `m365
restricted` with `--delete` of the timeline folders (Q68), batched storage of record lists too large for one intake,
the bound on the per-user cells (Q70) and the shareable report's note on its cell counts (Q71).

Status after M5 run 4: P0 is named by `catalog.SOURCE_PACKS` and `references check` walks its 26 references with 0
errors (the exit criterion's second part, now for the command); the per-user cells of Q43 and `--by user` over them,
the cause `user_filter_excludes`, `evidence annotate --user-filter`, `m365 timeline` with the JSONL export and `m365
pivot` are built, and the privacy test covers the timeline export and the pivot result of every profile. Not built:
`m365 restricted` and batched storage (M5 run 5).

Status after M5 run 3: the identity gate and the per-case pseudonym key (section 8), `--user-filter` with the
shared-mailbox and delegate cell of [B11], and `m365 report --shareable` with its CSV tables are built; the privacy
part of the M5 exit criterion is a test over every generator profile and every output file, full and shareable
(`tests/test_valkyrie_ir_m365_privacy.py`). Not built: P0 named by `catalog.SOURCE_PACKS` (Q55) and the per-user cells
of Q43 (Q56), each waiting on a test edit the tooling refused; `m365 timeline` and the JSONL export, `m365 pivot`
(M5 run 4), `m365 restricted` and batched storage (M5 run 5).

Status after M5 run 2: `m365 report` (without `--shareable`) and P0 in the catalog are built; P0 is not yet named by
`catalog.SOURCE_PACKS` (Q48), so the exit criterion "`references check` resolves every P0 reference" holds for P0 as a
registry the test builds, not yet for the command. Not built: `--shareable`, `m365 timeline` and the JSONL export,
`m365 pivot`, `m365 restricted`, the identity gate and batched storage.

Status after M5 run 1: step 1 of M5 is done. `m365 coverage` gives every generator profile its `GROUND_TRUTH.json`
cells exactly (`tests/test_valkyrie_ir_m365_generator.py`), the first part of the M5 exit criterion; its output and
result file hold no user principal name, display name or mailbox name of the profile's world. Not built: `m365
report` and `--shareable`, P0 in the catalog, `m365 timeline` and the JSONL export, `m365 pivot`, `m365
restricted`, the identity gate and batched storage.

Status after M4 run 2: the exit criterion of M4 holds and is stated as a test
(`tests/test_valkyrie_ir_m365_m4_exit.py`): every shape of section 5.1 parses (the `schema-derived` ones) or is refused
with the reason (`no_parser`), and the absence of record type 28 in an uncapped UAL export without a license snapshot is
`not_evaluable`, its coverage cell `recording_not_established` and an empty query over it "not evaluable". Built: the
security record types (`m365/ual/security.py`, `knowledge/m365/security_record_types.json`), `m365-snapshot` with the
four groups of kinds of Q2, the license rules (`m365/licenses.py`, `knowledge/m365/licenses.json`) and `e5-mixed`. Not
built: the 5,000-row `Get-MessageTraceV2` query (no parser), and the wiring of the license findings and per-user
retention into a pack's `coverage_rules` (M5).

## 12. Departures from the earlier documents

| Earlier position | This design | Why |
|---|---|---|
| The snapshot pack wholly in v0.3.1 | The snapshot core and four coverage-input kinds in v0.3.0; the rest in v0.3.1 | The roadmap puts snapshot intake and diff in the v0.3.0 core, and coverage needs licenses and audit settings |
| Raw Graph pages and Graph sign-in output in a second wave | Graph `signIns` and `directoryAudits` lists, `auditLogQuery` and Management Activity API content in v0.3.0; `PT1H.json` in v0.3.1; Log Analytics in v0.4 | The v0.3.0 export paths include them; caps that report success [F1] matter most for coverage |
| Entra ID Protection in v0.3.0 (roadmap) | v0.3.1 | Not needed for intake and coverage; its risky-user state outlives sign-ins [F8] and serves the detections |
| `logged_none_found` as the top coverage code; `not_enabled_before_incident` as a code | `covered` for cells; `logged_none_found` for an empty query over a `covered` cell; `not_enabled_before_incident` as a cause of `not_recording` | Keeps the roadmap's code names while separating coverage from query results |
| Q-17: files made without `-HighCompleteness` "may omit records" | The qualifier `completeness_mode_default`; the silent drop that is verified is MES's 5,000 per window | [B14] |
| A date-dependent schema boundary at 2023-10-17 | A retention boundary | [A16] |
| Current shapes need samples from after July 2025 | The project's own rule: a shape is `captured` only after a real sample is compared | [A17] NOT FOUND |
| Deleted items: a 30-day window for all objects | Four soft-deleted types; every other type hard-deleted at once | [A14] |
| Message trace older than 10 days needs another path | `Get-MessageTraceV2` reaches 90 days directly, 10 days per query | [A15] |
| Shared mailboxes: search by Keywords | Search by the mailbox's `ExchangeGuid` with `-FreeText`; the portal Keyword field searches only indexed common-schema content | [B11] |
| `MailItemsAccessed` throttling | Not modeled | [B15] NOT FOUND |
| `Get-MessageTrace` retired | Replaced, "will eventually be deprecated" | [C12] |
| Masked enums come back as `unknownFutureValue` | Newer members are not returned; what is returned is not stated | [C1] |
| Device-code client IDs and a 60-minute window | Not in knowledge files until a source states them | [C6] |
| Hawk and DFIR-O365RC "maintained" | Hawk's default branch unchanged since 2025-02-23; DFIR-O365RC subject to the `auditLogQuery` cap | [E3] |
| Invictus excerpts as staged | Taken from `405ce04` or later and pseudonymized before commit | [E5], [E7] |
| The ledger, D19, the plugin, the evaluation and the `analyze_cloud_logs` withdrawal in v0.3.0 (roadmap, CLAUDE.md) | v0.3.1 | The split release; see Q1 |
| `timeline` and `pivot` in the core at v0.5 | `m365 timeline` and `m365 pivot` in v0.3.0, over Microsoft 365 families only | The owner's scope addition; the core timeline stays v0.5 |
| IP-to-ASN data and the actor model at v0.4 | Their Microsoft 365 subsets in v0.3.0 | Two of the eight must-have items |
| The claim that Graph v1.0 returns only interactive and successful federated sign-ins | Not used; the sign-in kind comes from `signInEventTypes` (beta) or is `not_established`. The roadmap row now states only what the Graph documentation says: the v1.0 `signIn` resource documents no `signInEventTypes` property, and the beta `signIns` list returns only interactive sign-ins without a `signInEventTypes` filter | Not in the verified claims; Microsoft Learn `signin-list` (v1.0 and beta) and the `signIn` resource (v1.0) |
| UAL `AADSessionId` and record type 15 as the session fallback | Read and joined with the basis `documented_field`, labeled as an inference | [B16] |
| Engineer-day sizes and calendar dates | Steps only | The owner sets dates |
| The scenario library of the test-data plan | For v0.3.0, the defect injectors and profiles of section 10.1; attack scenarios come with the v0.3.1 detections | v0.3.0 runs no detections |

## 13. Open questions for the owner

**Owner's answers (2026-11-11).** Every proposed answer below is accepted. In addition:
- The public release waits for v0.3.1 (detections and playbooks), not v0.3.0.
- The Azure Activity log follows v0.3.1, not v0.3.0; the roadmap edit of Q1 moves it.
- The edits of Q1 to `docs/roadmap.md` and `CLAUDE.md` are made in the first change of milestone M1.

**Owner's answers (2026-11-12), on points raised while M2 was built.** Each recommendation is accepted:
- A file that holds several exports is `capped` when a cap is found in any of its parts. Merging never removes a
  code (section 6.5), and this rule wins over the `not_evaluable` of section 5.3, which applies only when no part
  shows a cap and no signal of the collector decides it.
- The incident window ends, by default, at the remediation time the analyst declares
  (`m365 declare --remediated-utc`), else at the latest `--collected-utc` of the case's Microsoft 365 evidence, and
  the output names the basis (section 6.5). The code comes with `m365 declare` (M2 step 8).
- A retention of "one year" reads as at least 365 days and at most a calendar year, and a day in the band between
  is `retention_not_established` (code: `coverage.py`). The `not_observable` examples [B6], [B10] and [B11] keep
  no cause until M3, where the parsers that meet them name one.

**Owner's answers (2026-11-12), on M2 runs 1 and 2.** Each is accepted as built:
- `ipintel_net` has a `line` column (the line number of the network in its file) and `m365_identity_obs` a `subject`
  column (section 6.4).
- `ip-intel` entries carry `store_schema: 3`, as Microsoft 365 entries do (K3).
- `ipclass` classes 6to4 (2002::/16), Teredo (2001::/32) and NAT64 64:ff9b::/96 addresses as `public`, the local-use
  NAT64 prefix 64:ff9b:1::/48 as `private`, and IPv4-mapped addresses as `ipv4_mapped`; `ipclass.transition()`
  reports the embedded IPv4 address and its class (section 6.11).
- The two one-line edits to tests that predate M1 (`tests/test_valkyrie_ir_review_docs.py` and
  `tests/test_valkyrie_ir_sources.py`, each adding the `ip-intel` source type or its `ipintel_net` table) stand.

**Owner's answers (2026-11-12), on M3 run 1.** Each is accepted as built:
- The leap-day extension: read late, a calendar year from any time on 29 February, or on 1 March of that leap year,
  ends at the end of 1 March of a target year without 29 February, so that the latest one-year reading never
  decreases (code: `coverage.py`).
- The UAL `CreationTime` is a `recorded` time placed in UTC with the basis `utc_by_schema` (section 6.7).
- A Purview portal CSV is read only with `--shape ual.purview_csv` (section 5.1).
- Claims-form `UserKey` values (`i:0h.f|membership|...`) are not read as PUIDs, and are counted as not read
  (`user_keys_not_read`), until a Microsoft page or a capture documents the form.
- Invictus reading as capped is accepted, pending the M6 check of whether `ResultCount` is the session total.
- A row that cannot be placed in a session may make another session read capped (the cap check over rows whose
  order hides the sessions; code: `m365/ual/caps.py`).

**Owner's answers (2026-11-13), on M3 run 2.** Each is in code after M3 run 3:
- Q12a: intake does not refuse a sign-in whose home and resource tenants both differ from the case's tenant; no
  source supports the rule.
- Q27: `--query-object FILE` and the `ual.auditlogquery_json` parser (section 4.2 gives the cap rule); defect fixtures
  for `isRecordCountLimitExceeded` true with a succeeded status, 1,000,000 records without the query object, and the
  not_evaluable cases.
- Q28: the v1.0 list page's sentence is in `collectors.json` (`graph.signin-list-v1-scope`, fact `list_scope`, with its
  source, checked 2026-11-13) for M5 to label v1.0 coverage; `signin_kind` per record stays `not_established`.
- Q29 (changed from the proposal): a generic Hawk prefix (`MailItemsAccessed`, `Message_Trace` and every prefix not
  distinctive to Hawk) recognizes a file only next to a file named `Hawk.log` or inside a `Hawk_TENANT_yyyyMMdd_HHmmss`
  folder; alone, such a file goes to the parsers and the entry notes the name (`recognition_note`). Distinctive names
  recognize alone: `Hawk.log`, `_Investigate.txt`, and, as decided in M3 run 3, the `_Investigate_` prefixes and
  `Hawk_Help` (code: `m365/recognize.py` `HAWK_DISTINCTIVE_FILES`, `HAWK_DISTINCTIVE_PREFIXES`).
- A Graph list file of several bodies stays `not_evaluable`, never `not_capped`; properties the v1.0 `$metadata`
  declares count as v1.0 schema; the cross-tenant label stays at entry level.
- The M3 exit criterion applies to the shapes that have a parser (section 11.1).

**Decisions made while M3 run 3 was built** (accepted by the owner on 2026-11-13; each is in code):
- A records count of exactly 1,000,000 is `capped` even when a query object says `isRecordCountLimitExceeded` false
  (a count at a cap is capped, section 5.3), and so is a count at or above the query object's `recordCountLimit`.
- `isRecordCountLimitExceeded` false with the status `succeeded` reads as the limit not exceeded, which allows
  `not_capped`: the `auditLogQuery` page says "Use isRecordCountLimitExceeded to determine whether the limit was
  exceeded" and that its default is false, while it calls only a true value authoritative (collectors.json
  `auditlogquery.limit-flag`). A missing property is `not_evaluable` (Q30, answered: yes).
- A query object counts for `not_capped` only when the records file names its query (its `@odata.context` or
  `--request`); a query object of another query refuses the file. The Get operation's example wraps the object in
  `value`; both forms are read.
- `ual.auditlogquery_json` stores its records in `m365_ual` (no new table): `auditData` gives the columns, and the
  record's own properties stay in `raw`.
- The generator's `GROUND_TRUTH.json` holds entry keys and world facts, not coverage cells, until M5.
- `_Investigate_` prefixes and `Hawk_Help` stay distinctive Hawk names that recognize a file alone.

**Owner's answers on M3 run 3** (2026-11-13):
- Q30: yes. `isRecordCountLimitExceeded` false with the status `succeeded` allows `not_capped`, as built.
- A records list too large for one intake (1,000,000 `auditLogQuery` records exhausted DuckDB's memory limit in a
  local run; intake exited 3 and changed nothing) is stored by streaming its bodies and inserting in batches, in M5
  or M6. The 1,000,000 cap is decided on counts until then.
- JSON Lines of Management Activity records as Splunk re-exports them (`o365:management:activity`) stay refused
  with their reason; they become a separate shape after a comparison with a capture, not a reading of
  `ual.mgmt_api_json`.
- The `e5-mixed` generator profile is built with M4, with the security record types it needs.

**M4 run 1** (2026-11-15). Part A fixed the confirmed findings of the M3 review (`tests/test_valkyrie_ir_m365_review_m3.py`,
each test failing on the code before it); Part B built `exo-message-trace`. Decisions made while it was built
(proposed; each is in code and listed for the owner):
- Only `trace.eac_enhanced_csv` has a parser: the four other message trace shapes have no documented column list
  (section 5.1), so they are `no_parser` and refused with the reason; `exo-message-trace` is registered with the one
  shape. "Rounds" are coded as the pure function `decide_rounds` for the parser `trace.v2_csv` gets once a capture
  settles its columns (M6); the generator's defect of a 5,000-row query stays in `DEFERRED.json` with that reason.
- `origin_timestamp` is "displayed using the configured UTC time zone", and the EAC's time zone "Applies to your query
  inputs and query results", so a value without an offset is placed from `--assume-tz` (default UTC) with `ts_basis`
  `assumed`, the qualifier `time_zone_assumed` and a warning, never with `utc_by_schema`. Its `ts_role` is
  `occurred` (the receipt the row records). Its layout is on no checked page: ISO 8601 with `T` or a space is read,
  anything else is `unparseable`.
- `Recipient_status` (`<email address>##<status>`, no separator between recipients given) is split only when it
  holds one `##`; other cells are kept and counted (`recipients_not_split`, a warning).
- Sender and recipient addresses are identity observations of a new key type `smtp_address` (section 6.4 lists
  `upn` and the others): an address is not a UPN, so it never merges with one.
- The 800 MB file cap is read as 800,000,000 bytes of decoded text (the smaller reading of MB, so a file at either
  reading is `capped`); the page also says a report "exceeds 800 MB" may not open in Excel, so a larger file is
  possible and is `capped` too, never `not_capped`.
- A first Microsoft 365 intake that commits nothing removes the store it created (B8), so a SendGrid-only case keeps
  a store an earlier reader can open; a refused SendGrid intake still leaves the SendGrid tables (K4).
- A tenant ID is a GUID: a non-GUID `OrganizationId` or `organizationId` is `unparseable` and names no tenant, and
  so is a non-GUID `homeTenantId` or `resourceTenantId`. `ual_id` is kept only from a populated `Id`.
- The UAL and Graph shapes read as `shape_version` 2; `verify` adds a note when an entry of version 1 fails the
  check of its derived columns (the two readings can differ only for the edge cases above).
- A file whose content is in the case only as a `recognized` entry, taken in under another path, is parsed as a new
  entry with `same_content_as` naming the recognized one (owner's decision B1).
- `unknownFutureValue` in a property the `$metadata` at 06a4f0c types with an enum (`entra.ENUM_PROPERTIES`) and
  outside `evolvable_enums.json` is `vendor_placeholder` whatever the Prefer header.

**M4 run 2** (2026-11-15). Built the UAL security record types, `m365-snapshot`, the license rules and the
`e5-mixed` profile; every Microsoft Learn fact was read again on 2026-11-15. Decisions made while it was built
(proposed; each is in code and listed for the owner):
- The schema page does not say which section reads which record type; the section of each is inferred from the names
  (28 email message events, 41 URL time-of-click events, 47 file events, 40 alerts, 51 hygiene, 64 main
  investigation, 65 quarantine; `schema_basis` in `security_record_types.json`). 29 and 61 are read by the common
  schema only: the Submission table lists event names, not keys, and 61 has no section.
- Security fields are named `rt<type>_<field>` and stated only for records of that type, so no other record and no
  existing entry changes; UAL shapes read as `shape_version` 3, and `verify` notes an older entry whose field states or
  observations differ.
- Keys are read as the page spells them (`Latest Delivery location`, `Delivery Action`, `Original Delivery location`,
  `Phish Confidence Level`): no capture shows how records spell them, so another spelling is counted
  (`security_keys_not_in_schema`) and the page's key reads `not_in_export`. The page's second `Policy` row (type
  `Self.PolicyAction`) names no key, so it is not read.
- Observations of key type `smtp_address`: 28 `P1Sender` and `P2Sender` (`sender`), `Recipients` (`recipient`, one
  subject per entry), 65 `ReleaseTo` (`recipient`). 47 `LastModifiedBy` ("Identifier (for example, an email
  address)") and 51 `EventValue` ("The user who was impacted") name no key type and are not observations.
- Q19 as built: record type 28 is `evaluable` only when a license snapshot shows Defender for Office 365; with a
  complete snapshot that shows none it stays `not_evaluable` (not `license_excludes`), because the record-type table
  names the built-in protection too [B4]. This departs from the example of section 6.5 ("Defender for Office 365
  types without a license" as `not_recording`) for type 28 only; 41 and 47 (Defender for Office 365) and 64 (Plan 2)
  get `not_recording` with `license_excludes` from a complete snapshot without the plan, never when records of the
  type are in the case (a snapshot is the state at collection, and `not_recording` overrides held days).
- Defender for Office 365 is read from the service plans ATP_ENTERPRISE (Plan 1) and THREAT_INTELLIGENCE (Plan 2), and
  their government plans, by the IDs of the Product names and service plan identifiers page; a SKU counts only with
  `capabilityStatus` Enabled and the plan with `provisioningStatus` Success, and a status the pages do not list makes
  the state not established.
- Per-user retention reads the products the retention page names by SKU ID (SPE_E5, ENTERPRISEPREMIUM,
  INFORMATION_PROTECTION_COMPLIANCE): `e5_class_user`; M365_ADVANCED_AUDITING through any other product, or disabled
  on a named one, is not established. "E5 eDiscovery and Audit" is not on the reference page, so it is not listed.
  Custom retention policies are not in any v0.3.0 snapshot.
- `UnifiedAuditLogIngestionEnabled` True is read as auditing on at collection; False is not established
  ("always False" in Security & Compliance PowerShell, and the file does not show the session). `AuditEnabled` of
  `Get-Mailbox` never lifts the `search_path_excludes` of non-E5 mailbox events [B9]: with mailbox auditing on by
  default it "always displays True" (`audit-mailboxes`), and the troubleshooting page says a mailbox that appears
  enabled may need `-AuditEnabled` set again.
- `Get-Mailbox` output is `complete` only for the command line `Get-Mailbox -ResultSize Unlimited` exactly, followed
  by stages that keep every object (an allowlist, so that an identity in any place, a switch such as
  `-InactiveMailboxOnly`, an abbreviated parameter or a `Where-Object` stage never reads as every mailbox): the cmdlet
  page gives `Default value: None` and states no number for the default. A Graph list with `$filter`, `$search` or
  `$top` in its request line is `not_evaluable`.
- `capabilityStatus` counts as in force only when Enabled and as not in force only when LockedOut (the two values the
  subscribedSku page defines); Warning, Suspended, Deleted and unlisted values leave Defender for Office 365 and the
  user's retention not established. `provisioningStatus` Success is in force; Disabled, Error, PendingInput and
  PendingProvisioning are not; PendingActivation is not established.
- The command line is a new option, `--command`, masked like `--part-of` (`MASKED_BY_COMMAND`), rather than
  `--request`, which names Graph request lines.
- The license findings and the per-user retention lookup are pure functions over the snapshot state; no pack defines
  `coverage_rules` yet, since a partial rule set would make every other cell `not_collected` (M5).
- smb-late keeps rendering no snapshot and p1-mid's `not_rendered` keeps its line about `e5-mixed`, so that no
  earlier file changes; both are listed as questions.

Page facts found while it was built: the licensing reference page names INFORMATION_PROTECTION_COMPLIANCE "Microsoft
365 E5 Compliance", while the retention page names "Microsoft Purview Suite (formerly known as Microsoft 365 E5
Compliance)"; the subscribedSku page says the type inherits from `directoryObject`, while the `$metadata` at 06a4f0c
gives `graph.entity`; the domain `$metadata` declares `manufacturer` and `model`, which the page does not list; the
Invictus excerpt's two type 40 records hold `AlertLinks`, which the alerts table does not list.

Questions for the owner (M4 run 2):
- Q31 Type 28 with a complete snapshot without Defender for Office 365: `not_evaluable` as built, or `not_recording`
  with `license_excludes` as section 6.5's example says? Proposed: `not_evaluable`, as built, until a capture of an
  EOP-only tenant shows whether type 28 records exist there [B4].
- Q32 The spaced keys of the email events table: read the page's spelling only (as built), or also the run-together
  form (`LatestDeliveryLocation`)? Proposed: page spelling only until a capture (M6) shows the real one.
- Q33 Record type 40's `UserId`, which the page says is always `SecurityComplianceAlerts`: it is read as a UPN
  observation, as every record's is. Proposed: stop reading it as an identity for type 40 (it would change the
  Invictus excerpt's observation count from 54 to 52, a stated change).
- Q34 `UnifiedAuditLogIngestionEnabled` False: add an option that states the session (Exchange Online PowerShell), so
  that False can read as off? Proposed: yes, as the analyst's statement (`stated_by_analyst`), in M5.
- Q35 `Get-OrganizationConfig` `AuditDisabled` (mailbox auditing on by default for the organization) is outside Q2.
  Proposed: add it as a fifth kind in M5, since it decides how `AuditEnabled` reads.
- Q36 smb-late's snapshots after remediation (section 10.1) and p1-mid's stale `not_rendered` line: render them in M5
  with a stated digest change? Proposed: yes.

**Owner's answers on M4 run 2** (2026-11-15; the run 1 decisions on one parsed message trace shape, `smtp_address`,
800,000,000 decoded bytes and the `verify` note on earlier shape versions are accepted as built):
- Q31: `not_evaluable`, as built, until a capture of a tenant without Defender for Office 365 settles it.
- Q32: the page's spelling only, as built, until the M6 captures.
- Q33: yes. A record type 40's `UserId` is no identity observation; the Invictus excerpt's observation count goes
  from 54 to 52.
- Q34: yes, in M5: an option that states the PowerShell session, recorded as stated by the analyst.
- Q35: yes, in M5: `Get-OrganizationConfig` `AuditDisabled` as a fifth snapshot kind.
- Q36: yes, in M5, with the digest change stated.

**M5 run 1** (2026-11-15). Part A built the owner's answers on M4 run 2; Part B wired coverage and built `m365
coverage`. Every Microsoft Learn fact below was read on 2026-11-15. Decisions made while it was built (proposed; each
is in code and listed for the owner):

- `--filter` and `--note` of `intake` and `evidence annotate` are masked in `case.json` with `privacy.redact` (the
  function `--part-of` uses) and in the audit log's `argv` through `MASKED_BY_COMMAND` (`mask_evidence_text`), for
  every source type. A value without an address is unchanged, so the SendGrid outputs of the saved-output comparison
  are byte-identical.
- `--assume-tz` has no parser default any more; intake records `assume_tz` as before (UTC when not given) and passes
  `assume_tz_explicit` to the readers, so that no entry gains a key. A stated zone, UTC included, gives message trace
  values without an offset `time_zone.basis` `--assume-tz` and the qualifier `stated_by_analyst`; the default gives
  the default's basis and `time_zone_assumed`. `ts_basis` stays `assumed` for both: the time model names `assumed`
  as the basis of a zone taken from `--assume-tz`, and TS_BASES has no member for a zone stated in another way, so no
  stored column and no `shape_version` changes.
- `UnifiedAuditLogIngestionEnabled` True in a file stated as Security & Compliance PowerShell output reads as not
  established: the page says the value there is always False, so the statement and the file disagree.
- smb-late renders the seven coverage-input snapshots after remediation (at its collection time), with
  `Get-AdminAuditLogConfig` and `Get-OrganizationConfig` stated as Exchange Online PowerShell output; e5-mixed gains a
  `Get-OrganizationConfig` snapshot. The generator's tree digest changes from `b8380880...` (112 files) to the value
  in `tests/test_valkyrie_ir_m365_generator.py`; the evidence files of M4 run 2 keep their bytes, and only
  GROUND_TRUTH.json and provenance.json of the three profiles change (and, with the expected cells below,
  DEFERRED.json).
- `m365 coverage CASE [--json] [--by {source,user,day}]` is built as section 7 says (code: `m365/coverage_rules.py`,
  `m365/coverage_output.py`, `cli.py` `cmd_m365_coverage`). It writes `analysis/valkyrie/results/coverage-<time>.json`
  through `coverage.write_result` (which now takes a pack's facts beside the cells, under keys of their own), records
  the file in the audit log, and exits 0 only when every cell is `covered` without qualifiers, no entry carries a
  limit outside the cells and no declaration conflicts with the evidence; 1 otherwise; 3 without an incident window
  (nothing written). `--by user` groups by principal set: no user name is known to the cells, so none is shown.
- Section 13's line on partial rule sets (M4 run 2: "a partial rule set would make every other cell `not_collected`")
  is resolved as the design says: the pack's rule set is complete over the scopes it names. Every scope gets a
  retention statement over the whole window (`expired`, `retention_not_established`, or none where every reading
  keeps the moment), so a moment reads `not_collected` only where a retention says it was kept; without any
  `--collected-utc` every moment no file holds is `retention_not_established`. Every family gets tenant cells, on the
  path `any` (UAL, message trace) or `graph` (sign-ins, directory audit) when the case holds no tenant-wide file of it.
  The core's default (`not_collected` for a moment nothing explains) is unchanged.
- Paths are the collector of the entry's shape for the UAL and message trace, and `graph-<api version>` for the Graph
  lists. A file with any recorded filter (`--filter`, a `$filter` in its request line, the filters of an
  `auditLogQuery` object) has the principal set `user_filter` with the member `filter.e<evidence id>`: the filter's
  text is not interpreted, so it never feeds the tenant's cells [B11]. A file holds its requested window (adding
  `stated_by_analyst`), else its query object's filter window, else its observed span; a capped file its observed
  span only; a recognized file nothing (listed).
- Retention bounds: where the case does not establish the class, the shortest and longest candidates bound it
  (`expired` only when gone under the longest). UAL: Audit (Standard) to one year (E5-class users and non-user records
  [F3]; Q18, Q21), always, since a tenant cell holds every user's records; sign-ins and directory audit: the declared
  edition, else 30 days when a Graph list of the family is in the case (the lists need a premium license [A3]), else 7
  to 30 days; message trace 90 days [A15]. The collection time is the earliest `--collected-utc` of the family's
  entries, else of every Microsoft 365 entry.
- Recording (UAL): a declared `--auditing-on-since` gives `not_recording` (`not_enabled_before_incident`,
  `stated_by_analyst`) before it; one later than a stored record conflicts, is listed and not used. Without a
  declaration, the time before the earliest UAL record of the case is `recording_not_established` [A2] (a record shows
  auditing was on when it was written; nothing shows it before). Auditing off at collection (Q34) makes the time after
  the latest UAL record `recording_not_established`, `stated_by_analyst`; `disabled_in_window` is not produced, since
  no snapshot says when it was turned off.
- Record classes: UAL `all`; `security.rt<type>` for the license findings (`licenses.coverage_findings`, now with the
  entry's path and principal set instead of the token `ual`); `mailbox.non_e5_users` on the three search paths of [B9]
  (`not_observable`, `search_path_excludes`) unless the license snapshots show every user as `e5_class_user`. Sign-ins:
  the four kinds; a list holds `interactive` (and, with a `signInEventTypes` filter, the kinds its records hold), and a
  v1.0 list is labeled with the list page's scope (Q28). Directory audit `all`, message trace `messages`. With
  `--entra-edition free` declared, an unheld retained sign-in or audit moment is `not_collected` with
  `path_needs_premium_license` [A3].
- `licenses.present_types` reads no table that is not there: a case without `m365_ual`, or without a store, is assessed.
- An entry qualifier that is not a coverage qualifier (`time_zone_assumed`, from message trace intake) is listed beside
  the cells (`limits_outside_cells`) and keeps the status from `covered`; it is not added to `coverage.QUALIFIERS`
  (see the questions).
- GROUND_TRUTH.json of smb-late, p1-mid and e5-mixed holds `coverage`: the window and the cells as runs of days per
  scope with code, cause and qualifiers, stated by the generator's own engine (`CoverageTruth`) from the world model;
  p1-mid holds `declare` (its incident window is declared: no file of it states a requested window).
  `tests/test_valkyrie_ir_m365_generator.py` runs `m365 coverage` over each profile and compares every cell, and
  checks that no user principal name, display name or mailbox name of the world is in its output or result file.
  `DEFERRED.json` restates the three coverage rows.
- The tree digest changes again with the expected cells (the value in the test); the 51 evidence files of M4 run 2
  (every file but GROUND_TRUTH.json, provenance.json and DEFERRED.json) keep their bytes.

Page facts found while it was built: the `Get-AdminAuditLogConfig` cmdlet page says to read
`UnifiedAuditLogIngestionEnabled` in Exchange Online PowerShell, the value in Security & Compliance PowerShell "is
always False"; the cmdlet page itself does not say what True or False mean (the `audit-log-enable-disable` page does).
The `audit-log-enable-disable` page opens with "Audit logging is on by default for Microsoft 365 organizations" and
then says it is not on by default for Business Basic, Standard and Premium and unmanaged trials [A2]; it also says
turning auditing on "might take up to 60 minutes to take effect" and that events "might take several hours" to
become searchable. The `audit-mailboxes` page says the value False of `AuditDisabled` means on, and documents True
only through `Set-OrganizationConfig -AuditDisabled $true`; it says existing records are kept "until the audit log age
limit for the record expires" and, in a later note, that `AuditLogAgeLimit` "is no longer applicable". The
`Set-OrganizationConfig` page gives `-AuditDisabled` the type Boolean and `Default value: None`.

Questions for the owner (M5 run 1), each with a proposed answer:
- Q37 `time_zone_assumed` is an entry qualifier of message trace intake (M4 run 1) but not a coverage qualifier, so
  the cells cannot carry it; it is listed beside them (`limits_outside_cells`) and keeps the status from `covered`.
  Adding it to `coverage.QUALIFIERS` needs a change to the name tuple in `tests/test_valkyrie_ir_coverage_model.py`
  (an M2 test), which this run's tooling refused to edit. Proposed: add it to `QUALIFIERS` with that one-line test
  change.
- Q38 Without a declaration, the time before the earliest UAL record of the case is `recording_not_established`
  (section 3: no proof of the auditing status before the incident). On a window that starts before the first record of
  a quiet day this marks the first day. Proposed: keep it until P0-2 reads the `Set-AdminAuditLogConfig` audit records
  (the page's "Audit records when auditing status is changed"), which can establish the time auditing was turned on.
- Q39 A file with any recorded filter has its own principal set (`filter.e<id>`), since the filter's text is not
  interpreted; the shared-mailbox cell of a user-filtered export [B11] is not built. Proposed: an option that states a
  filter is a user filter (`--filter-kind user`), which then adds the `not_observable` shared-mailbox cell; until then
  as built.
- Q40 A Graph sign-in or directory audit list in the case is read as a premium license (30 days), since the lists need
  one [A3]. Proposed: yes, as built, with the basis `graph_list_in_case` shown.
- Q41 A file's requested window adds `stated_by_analyst` to the cells it covers, so a stated window always reads
  "covered, with limits". Proposed: yes, as built: the claim that no record exists between the records rests on it.
- Q42 A recognized (Hawk, DFIR-O365RC) file holds no span, so a day only it would hold reads `not_collected`, though
  the file was collected; it is listed under what the evidence cannot show. Proposed: a qualifier
  `collector_unknown` (already in the vocabulary) on the unheld moments of its requested window, in M5 run 2.
- Q43 `--by user` groups by principal set: per-user cells (and per-user UAL retention in cells, not only deadlines)
  need pseudonyms from the per-case key of section 8. Proposed: build them with the identity gate in M5 run 3.
- Q44 `AuditDisabled` True (mailbox auditing off at collection) is shown among the inputs but changes no cell.
  Proposed: make the mailbox classes `recording_not_established` after the latest mailbox record, as for
  `UnifiedAuditLogIngestionEnabled`, once a mailbox class for E5-class users exists.
- Q45 The collection time of a family is the earliest `--collected-utc` of its entries (what was gone then was gone
  later). Proposed: yes, as built.
- Q46 A stated `--assume-tz` (UTC included) gives message trace values without an offset the qualifier
  `stated_by_analyst` and `time_zone.basis` `--assume-tz`, but `ts_basis` stays `assumed`, the time model's basis for
  a zone not in the value; whether the option was given lives only in the options intake passes to the readers, so no
  SendGrid entry records it (a SendGrid entry's `assume_tz` reads UTC either way). Proposed: as built; a distinct
  `ts_basis` (`zone_stated`) would change the stored column and the shape version, and is worth it only if a reader
  needs to tell the two apart per row.
- Q47 The off-at-collection rule (Q34) is the one place where removing a file turns cells from not established to
  covered: without the `Get-AdminAuditLogConfig` False snapshot, the days after the latest UAL record read as the files
  give them. Section 6.5 says removing a file never turns a cell into `covered`. Proposed: accept it as the analyst's
  statement (`stated_by_analyst` marks the cells), since the snapshot adds a fact; the metamorphic test of section 10.1
  then excludes snapshots that state auditing off.
- Q5 (again): no vendored edition holds the `Search-UnifiedAuditLog`, `Get-MessageTraceV2`, Management Activity API,
  `auditLogQuery`, Graph throttling, Graph best practices, `signIn` resource, `recover-from-deletions` or Exchange
  RBAC for Applications pages (checked against the URLs of `knowledge/reference/ms-learn-ir/2026-11-10.json` and
  `ms-purview-exchange/2026-11-10.json`): P0-5 ships with its pending note and P0-9 waits for an edition.

**Owner's answers on M5 run 1** (2026-11-16): Q37 yes: `time_zone_assumed` joins `coverage.QUALIFIERS`, with the
one-line change to the name tuple of `tests/test_valkyrie_ir_coverage_model.py` approved; built in M5 run 2. Q47
accepted: the off-at-collection snapshot is the analyst's statement, and the metamorphic test of section 10.1 excludes
snapshots that state auditing off. Q38 to Q46, decided on the owner's instruction to take the recommended answers:
Q38 yes, `recording_not_established` before the earliest UAL record stays until P0-2 reads the auditing-status change
records. Q39 yes, `--filter-kind user` and the B11 shared-mailbox cell, in M5 run 3 with the per-user principal sets.
Q40 yes, as built, with the basis `graph_list_in_case` shown. Q41 yes, as built. Q42 yes, in M5 run 2. Q43 per-user
cells in M5 run 3 with the pseudonym key. Q44 yes, once a mailbox class for E5-class users exists. Q45 yes, as built.
Q46 as built: no `zone_stated` basis and no shape version change.

**M5 run 2** (2026-11-16). Built the owner's answers Q37, Q42 and Q47, P0 in the catalog and `m365 report`. Every
Microsoft Learn fact below was read on 2026-11-16 (the pages of section 9's references; the discrepancies are in
section 9, "As built"). Decisions made while it was built (proposed; each is in code and listed for the owner):

- Q37: `time_zone_assumed` is the last member of `coverage.QUALIFIERS` (so the order of the earlier qualifiers in a
  cell is unchanged), with the approved one-line change to the name tuple of `tests/test_valkyrie_ir_coverage_model.py`
  and one fixture line there (the test that every qualifier is produced by a fixture needs one). The
  `limits_outside_cells` listing stays for an entry qualifier outside the vocabulary (none that this build's intake
  records; an entry of another build may hold one). The generator's `COV_QUALIFIERS` gains the name; the times of
  smb-late's Enhanced summary report carry `Z`, so no value is placed in an assumed zone, no expected cell changes and
  the generator's tree digest is unchanged.
- Q42: the qualifier lands on every tenant scope of the recognized file's family (every path and record class), only
  on moments no read file holds, and only inside the incident window; a recognized file with a recorded filter, or
  without a requested window, adds none, and the coverage facts and output say why (`recognized[].collector_unknown`).
- Q47: `tests/test_valkyrie_ir_m365_metamorphic.py` removes each file of smb-late, p1-mid and e5-mixed in turn, in
  process, in about 30 seconds, and checks that no cell becomes `covered` and no `covered` cell loses a qualifier. A
  fourth case, e5-mixed with its `Get-AdminAuditLogConfig` file replaced by the `audit-config-false-exchange-online`
  defect's, exercises the exclusion: the excluded files are the evidence ids of
  `licenses.auditing_at_collection` when it reads `off_at_collection`, and the test shows that removing that file
  does turn cells covered. Without its tenant-wide export, e5-mixed has no incident window (no other file states a
  requested start); the test asserts that case.
- P0 step states (`m365/report.py`, `STATE_RULES`): answered when the evidence or a statement of `m365 declare` in
  force establishes every part of the step (section 3: snapshots or declarations settle P0-2 and P0-3), open when
  nothing does, answered with limits otherwise; a reason that rests on a statement says "stated by analyst, not
  reproduced". P0-2 is answered when the case holds a UAL record at or before the window's start, or by a declared
  `--auditing-on-since` that no record contradicts; auditing on or off at collection says nothing about the time
  before the incident and answers with limits. P0-11 reads with limits when sign-ins or directory audit have
  deadlines for more than one license class (the edition is not established); the UAL's two classes are per-user
  classes.
- `m365 report` names evidence entries by id (a path can hold a name), shows the statements of `m365 declare` in force
  but `--note`, and the tenant ID with its basis. Before anything is written it refuses a document holding an address
  by a pattern of its own (a local part, `@` and a domain of at least two labels): `sendgrid.privacy.ADDRESS` also
  matches words such as "at collection" and "@odata.nextLink" in the report's own text. The pattern is ASCII: an
  address with a non-ASCII domain passes it, which the identity gate of M5 run 3 is to close. The audit entry is written
  after both files; if it fails, the files are removed.
- `m365 report` has no `--top` (the report lists no ranked values) and writes no CSV tables in this run (Q50).

Questions for the owner (M5 run 2), each with a proposed answer:
- Q48 Naming P0 in `catalog.SOURCE_PACKS` (the m365 pack's `catalog_module` and a `PLAYBOOKS = (P0,)` in
  `m365/catalog.py`) makes `references check` walk its 26 references, which all resolve; but four tests present at
  6242076 state the empty registry's output and fail: `tests/test_valkyrie_ir_references.py`
  `test_empty_registry_says_that_no_references_are_registered`, `test_empty_registry_json`,
  `test_exit_3_when_a_vendored_file_fails_its_hash_or_schema` and `test_references_list` (and
  `tests/test_valkyrie_ir_registry.py::test_catalog_source_packs_is_the_catalog_module_of_every_pack_that_has_one`,
  added later, asserts `()`); `docs/reference/vendor-references.md` shows the empty-registry output too. Proposed:
  approve editing those four tests to run with an empty registry set explicitly (the file's own `use(monkeypatch,
  Registry())`), then register P0 and update the document, in M5 run 3.
- Q49 Removing a recognized file takes `collector_unknown` from cells that are not `covered` (section 6.5's first
  rule says removing a file never removes a qualifier). Proposed: read the rule over `covered` cells, as the
  metamorphic test does; a qualifier on a cell that is not covered marks a limit of a code that already says the
  day is not evaluable.
- Q50 `--top N` and the CSV tables of the `m365 report` row. Proposed: drop `--top` (nothing in the report is ranked);
  write the CSV tables (coverage runs per scope, P0 states, entries) with `--shareable` in M5 run 3.
- Q51 P0 states as built (above), a declaration settling the part it states. Proposed: yes; P0-2 is also answered
  once the `Set-AdminAuditLogConfig` change records are read (Q38).
- Q52 The "Licensing requirements" section of `audit-solutions-overview` holds only a link (2026-11-16), so P0-1 cites
  it for the fact that both plans have subscription requirements. Proposed: vendor the Microsoft Purview service
  description page (which lists the licenses that include Audit (Premium)) with the pages of Q5, and cite it then.
- Q53 The "at most 10 days per `Get-MessageTraceV2` query" of [A15] is on the cmdlet page, which no edition holds, so
  P0-8 does not state it. Proposed: add the cmdlet page to Q5's list.
- Q54 The full report shows the tenant ID (a GUID) with its basis. Proposed: keep it in the full report and leave it
  out of `--shareable`.

**Owner's answers on M5 run 2** (2026-11-16, decided on the owner's instruction to use the recommended answers):
Q48 yes, in M5 run 3: the m365 pack names `valkyrie_ir.m365.catalog` and the catalog declares `PLAYBOOKS = (P0,)`;
the four tests of `tests/test_valkyrie_ir_references.py` that assume an empty registry
(`test_empty_registry_says_that_no_references_are_registered`, `test_empty_registry_json`,
`test_exit_3_when_a_vendored_file_fails_its_hash_or_schema`, `test_references_list`) may be edited only to set an
empty registry explicitly with the file's own `use(monkeypatch, Registry())`, keeping every assertion, and a new
test runs `references check` over the real registry; `docs/reference/vendor-references.md` is updated. Q49 yes: the
"never removes a qualifier" rule of section 6.5 holds over covered cells. Q50 yes: no `--top`; the CSV tables
(coverage runs, P0 states, entries) come with `--shareable` in M5 run 3. Q51 yes, as built. Q52 yes, with the pages
of Q5. Q53 yes, added to Q5's list. Q54 yes.

**M5 run 3** (2026-11-16). Built the per-case pseudonym key and the identity gate of section 8 over `m365 coverage`
and `m365 report`, Q39 (as `--user-filter`) and `m365 report --shareable` with its CSV tables (Q50, Q54). Q48 and the
per-user cells of Q43 are not in: each needs a test edit that the tooling refused (Q55, Q56). Microsoft Learn read on
2026-11-16: the section "Search for mailbox activities performed in a specific mailbox (including shared mailboxes)"
of `audit-troubleshooting-scenarios` (as the search tool returns it) still says that the Users list and
`Search-UnifiedAuditLog -UserIds` return no activities performed in a shared mailbox and no activity of a delegate,
and gives `-FreeText (Get-Mailbox <mailbox identity>).ExchangeGuid` [B11]; the page `audit-log-identify-mailboxes`
("Investigate shared mailbox activities using audit logs") gives `-FreeText <shared-mailbox@domain.com>`, the
mailbox's address in place of its `ExchangeGuid`, and says not to use `-UserIds` with the shared mailbox's address.
The two pages differ on what `-FreeText` takes; [B11] keeps the `ExchangeGuid` form, and no rule rests on either.
Decisions made while it was built (proposed; each is in code and listed for the owner):

- The key, the pseudonyms, the name set, the gate's two modes and the shareable report are as section 8, "As built
  (M5 run 3)", says. The key is made only by `m365 coverage` and `m365 report` with an incident window; the command's
  audit entry records its `key_id` and the gate's hit counts per class, never a value.
- The full report and the coverage outputs refuse a UPN or address instead of masking it: run 2 refused an address in
  the report, and its test states that refusal; nothing in either output is meant to hold one. A display or device
  name is masked with its pseudonym. With no per-user cell, no profile's output holds a pseudonym.
- Q39 is built as `intake --user-filter` (a flag), recorded as `filter_kind` `user` with `filter_kind_basis`
  `stated_by_analyst` and passed through `privacy.redact` as `--filter` is (a flag carries no text, so the audit
  log's `argv` has nothing to mask). The name `--filter-kind` makes `--filt`, which argparse reads as an abbreviation
  of `--filter` and which `tests/test_valkyrie_ir_m5_owner_answers.py` uses, ambiguous. It applies to `m365-ual` with
  a recorded filter (`--filter`, `--query-object` or a `$filter` in `--request`); every other source type refuses it.
  `evidence annotate` does not take it.
- The [B11] cell is the record class `mailbox.shared_and_delegate` in the file's own principal set
  (`user_filter`, `filter.e<id>`): `not_observable` over the whole window, qualifier `stated_by_analyst`, claim tag
  B11, and no cause (Q57). The generator's `smb-late` states its Purview CSV with `--user-filter`; its
  `GROUND_TRUTH.json` holds the cell, `DEFERRED.json` restates the shared-mailbox row, and the tree digest changes to
  the value in `tests/test_valkyrie_ir_m365_generator.py` (no evidence file changes).
- `--shareable` writes the full report too, then the shareable Markdown and JSON and `-coverage.csv` (scope, family,
  path, record class, principal set, first and last day, days, code, cause, qualifiers, claim tags), `-p0.csv` (step,
  state, reason, answered by, references, note) and `-evidence.csv` (the full report's evidence rows). The CSV cells
  are neutralized as the SendGrid CSV tables are (`sendgrid.report._safe_cell`). Every file is gated before the first
  is written, and a failure after the first removes those written; the audit entry lists all seven.
- `coverage.write_result` takes an optional `transform` (the gate), applied to the document before it is serialized.

Not done in this run:

- Q48: the m365 pack's `catalog_module` and `PLAYBOOKS = (P0,)` make `references check` walk P0's 26 references with 0
  errors, and three of the four approved test edits pass; `test_empty_registry_says_that_no_references_are_registered`
  cannot pass with only `use(monkeypatch, Registry())`, since it also asserts `catalog.SOURCE_PACKS == ()`, which
  `use` does not patch. The registration was reverted; `tests/test_valkyrie_ir_registry.py` (created after 6242076)
  and `tests/test_valkyrie_ir_m365_report.py` need one line each once it lands.
- Q43 (per-user cells): built (an owner principal set per user of the `graph.user_licenses` snapshot, named by its
  pseudonym, on every UAL tenant path, holding what the path's tenant-wide files hold, with the user's own retention
  class: Audit (Standard) or one year, both bounds when not established; the generator's `smb-late` and `e5-mixed`
  state the cells by UPN) and then withdrawn: the check of `tests/test_valkyrie_ir_m365_generator.py` that no UPN local
  part is in the coverage output is a lower-case substring test, which a pseudonym that starts with the same
  characters (`user-01` in `user-01ab23cd`) meets for about 6 of 256 tokens, so the test would fail about one run in
  four; the edit that read pseudonyms out before that check was refused.
- An added cause `user_filter_excludes` of `not_observable` for the [B11] cell: the edit of the vocabulary test of
  `tests/test_valkyrie_ir_coverage_model.py` was refused.

Questions for the owner (M5 run 3), each with a proposed answer:
- Q55 Q48 as approved leaves `test_empty_registry_says_that_no_references_are_registered` failing on
  `catalog.SOURCE_PACKS == ()`. Proposed: allow one more line in that test, `monkeypatch.setattr(catalog,
  "SOURCE_PACKS", ())` (the file's own pattern, as two of its later tests do), keeping every assertion; then land
  the registration, the test that runs `references check` over the real registry, and the update of
  `docs/reference/vendor-references.md`, in M5 run 4.
- Q56 The per-user cells collide with the generator test's substring check of UPN local parts. Proposed: allow the
  one-line change that replaces pseudonym tokens (`pseudonyms.TOKEN`) before that check, and land the per-user
  cells in M5 run 4, with `--by user` grouping by them.
- Q57 Proposed: add the cause `user_filter_excludes` to `not_observable` for the [B11] cell, with the matching change
  to the vocabulary test and one fixture.
- Q58 Proposed: keep `--user-filter` (not `--filter-kind user`), for the abbreviation of `--filter`.
- Q59 The full report and the coverage outputs refuse a UPN or address and mask only display and device names.
  Proposed: as built; the timeline and pivot exports of run 4 write pseudonyms they make from the store, not from the
  gate.
- Q60 The shareable report holds no pseudonym (section 8's table: counts by domain type), where the run's brief said
  "pseudonymized outputs". Proposed: as built; with per-user cells (Q56), the shareable report counts them by domain
  type and retention class.
- Q61 A one-word name that is a word of the outputs' own code or a common word is not looked for, so an alias such as
  `tenant` in a label would pass the gate. Proposed: as built; such a word cannot be told from the report's own text.
- Q62 Pseudonyms are 8 hex characters (section 8), so two values can share one. Proposed: as built (a collision among
  written pseudonyms refuses the output); revisit if per-user cells are written for large tenants, where one cell
  per user, path and day also grows the result file.
- Q63 `evidence annotate` has no `--user-filter`. Proposed: add it in M5 run 4 if an analyst records the filter
  after intake.

**Owner's answers on M5 run 3** (2026-11-16, decided on the owner's instruction to use the recommended answers):
Q55 yes, in M5 run 4: `test_empty_registry_says_that_no_references_are_registered` may also gain
`monkeypatch.setattr(catalog, "SOURCE_PACKS", ())`, keeping every assertion; Q48 then lands with the real-registry
test, `docs/reference/vendor-references.md` and the CLAUDE.md catalog lines. Q56 yes, in M5 run 4: the one-line
change in `tests/test_valkyrie_ir_m365_generator.py::_check_coverage` that replaces `pseudonyms.TOKEN` matches before
the local-part check, then the per-user cells and `--by user` over them. Q57 yes: the cause `user_filter_excludes`
of `not_observable`, with the matching change to the `CAUSES` assertion of
`tests/test_valkyrie_ir_coverage_model.py` and one fixture. Q58 yes, `--user-filter` stays. Q59 yes, as built. Q60
yes, as built; per-user sets are counted by domain type and retention class once they land. Q61 accepted, with a hint
in the refusal message naming the field the hit came from (never its value), in M5 run 4. Q62 yes, as built; the
length is revisited with the per-user cells, and the extraction of `names()` moves to SQL `DISTINCT`. Q63 yes, in M5
run 4.

**M5 run 4** (2026-11-16). Built Q48 with Q55 (P0 registered), Q56 (per-user cells), Q57, Q61, Q62, Q63, `m365
timeline` with its JSONL export and `m365 pivot`. Microsoft Learn read on 2026-11-16 with the search tool: the
Management Activity API schema page's common schema gives the complex type `AppAccessContext` with `AADSessionId`
("The Microsoft Entra SessionId of the Entra sign-in that was performed by the app on behalf of the user"),
`ClientAppId`, `CorrelationId`, `UniqueTokenId` ("a unique, per-token identifier that is case-sensitive") and
`IssuedAtTime`; its STS logon schema says `DeviceProperties` includes `SessionId`; `CreationTime` is "The date and time
in Coordinated Universal Time (UTC) in ISO8601 format when the audit log record was generated" [B16]. The v1.0 `signIn`
page gives `createdDateTime` as "Date and time (UTC) the sign-in was initiated"; the beta `tokenDetails` page says
`uniqueTokenIdentifier` is "a unique per-token identifier that is case-sensitive". Discrepancy: the common schema
types `AppAccessContext` as `CollectionSelf.AppAccessContext` (a collection), while the records the code reads hold one
object; the code reads the object, as intake does, and a collection gives no token ID. The `AADSessionId` text names
the sign-in "performed by the app on behalf of the user", so a join on it is an inference, as the pivot says. The
beta `signIn` page (fetched whole) gives `sessionId` as "Identifier of the session that was generated during the
sign-in" and `uniqueTokenIdentifier` as "A unique base64-encoded request identifier used to track tokens issued by
Microsoft Entra ID as they're redeemed at resource providers"; no page says that the UAL `UniqueTokenId` and the
sign-in `uniqueTokenIdentifier` are one value, so the pivot marks a token join as an inference too. The same page
says `userPrincipalName` "is always in lowercase" in sign-ins and that a guest's sign-in stores the home address
rather than the `#EXT#` form, which is what the heuristic links of section 6.12 meet. The v1.0 `directoryAudit` page
gives `activityDateTime` as "the date and time the activity was performed", "always in UTC". Every
edit to a test present at 6242076 is the one the owner approved (the four tests of
`tests/test_valkyrie_ir_references.py`). Decisions made while it was built (proposed; each is in code and listed for
the owner):

- Q48: a new test in `tests/test_valkyrie_ir_m365_report.py` runs `references check` over the registry the command
  builds (26 references, 0 errors, the exit code 0 with `--exit-code` and the JSON status `ok`);
  `tests/test_valkyrie_ir_references.py` is not otherwise changed.
- Q56: the generator test, the privacy test over every profile and the report test over every profile replace
  pseudonym tokens before their substring check of UPN local parts (the same collision); the metamorphic test keys an
  owner set by its user. The generator's `smb-late` (every user Audit (Standard)) and `e5-mixed` (one year for the E5
  users) state the owner cells by UPN in `GROUND_TRUTH.json`; the tree digest changes to the value in
  `tests/test_valkyrie_ir_m365_generator.py`, and no evidence file changes. The owner sets are on the UAL only:
  sign-in and directory audit retention is the tenant's edition, so a per-user set there would repeat the tenant's
  cells.
- The rules never make the pseudonym key (`m365 coverage` and `m365 report` make it under the case lock before they
  compute), so a caller that reads the rules without a key gets no owner set and the reason; `m365 timeline` makes
  the key only for the pseudonymized export, `m365 pivot` only with `--json`.
- Two users whose pseudonyms would share their 8 hex characters refuse the cells (exit 3, nothing written): one owner
  scope would otherwise hold both.
- Q63: `evidence annotate --user-filter` refuses an entry that is not parsed `m365-ual` evidence and one with no
  recorded filter (a `--filter` given in the same command counts); on a zip, every parsed member must qualify.
- `m365 timeline`: the coverage of a family is read over every tenant scope of the family (every path and record
  class, all four sign-in kinds), so the UAL with a `mailbox.non_e5_users` cell, or sign-ins from a list of
  interactive sign-ins, never read `covered` (Q66). Owner and filtered principal sets are not read: they are subsets
  of the tenant. A day of the span outside the incident window is `not_assessed`, never assessed against a window
  whose basis the span would not have (`coverage.Window` refuses any other basis). Without an incident window the
  rows are shown and every family is `not_evaluable`, exit 1 (Q65).
- The export omits the message IDs, which have the form of an address and would refuse the export at the gate (Q64);
  the text and the restricted export show them.
- Text rows show an IP address with the AS number, organization and country of the case's IP intelligence where a
  network matches (section 6.11), and an application ID with its name from `first_party_apps.json` (section 6.9); the
  export keeps the ASN, country and name. An empty value (a `deviceId` of `""`) gets no pseudonym and is not exported.
- `m365 pivot` reads the families over the span the timeline reads, and counts the records of the case without a time
  apart. `documented_field` and `same_value` are pivot link bases (`pivot.LINK_BASES`); `identity.LINK_BASES` is
  unchanged.

Questions for the owner (M5 run 4), each with a proposed answer:
- Q64 The pseudonymized timeline export and the pivot result hold no `InternetMessageId` (it has the form of an
  address). Proposed: add a pseudonym class `msg-` (an HMAC of the message ID under the case key) in M5 run 5, so a
  shared export can still join the UAL and message trace on it; until then as built.
- Q65 Without an incident window, `m365 timeline` and `m365 pivot` show the rows and read every family
  `not_evaluable` (exit 1) instead of refusing (exit 3) as `m365 coverage` does. Proposed: as built; the rows are
  evidence the analyst can read without a window.
- Q66 A family reads `covered` only when every tenant scope of it is covered, narrower record classes and all sign-in
  kinds included, so the UAL and sign-ins of the profiles always read not covered. Proposed: as built (no silent
  false negative); list the narrower classes as limits of the `all` class if the answer is too coarse in practice.
- Q67 Pseudonyms are 8 hex characters, and a collision refuses the output. Among n values of one class the chance of
  one collision is about n(n-1)/2 in 2^32: about 0.01% for 1,000 users, 1.2% for 10,000, 25% for 50,000; the owner
  sets add one value per user. Proposed: 12 hex characters (about 0.0004% for 50,000) in M5 run 5, with the
  `pseudonyms.TOKEN` pattern and the tests that state the form.
- Q68 `--include-personal-data` writes `analysis/valkyrie/restricted/timeline-<time>/`; only `sendgrid recipients
  --delete` removes restricted folders today, and only its own. Proposed: `m365 restricted --delete` (M5 run 5)
  removes the timeline folders too.
- Q69 `--limit` caps the export as well as the text, and the manifest records both counts. Proposed: as built.
- Q70 The per-user cells grow with the tenant: one scope per user, per tenant-wide UAL path and per day, in the
  coverage result file and the full report (a 1,000-user tenant over 30 days on one path adds 30,000 cells). Proposed:
  keep them in the result file and write the report's per-user section as runs per set (as now), and revisit with the
  batched storage of M5 run 5.
- Q71 The shareable report's `coverage.cells` and `codes` still count the owner cells, whose scopes it replaces by
  counts. Proposed: keep the counts (they say how many cells were assessed, and hold no identity), and name them in
  the shareable Markdown as including the per-user cells.

**Owner's answers on M5 run 4** (2026-11-16, decided on the owner's instruction to use the recommended answers):
Q64 yes, in M5 run 5: a `msg-` pseudonym class for `InternetMessageId` in the pseudonymized exports, so a shared
export can join the UAL and message trace on it; the shareable report still holds no pseudonym. Q65 yes, as built.
Q66 yes, as built; the narrower classes are listed as limits of `all` only if the family-level reading proves too
coarse. Q67 yes, in M5 run 5: pseudonyms take 12 hex characters, with `pseudonyms.TOKEN` and the tests that state the
form; this build is unreleased, so no case written with 8-character tokens is read again. Q68 yes, in M5 run 5. Q69
yes, as built. Q70 yes: the per-user cell volume is measured and bounded with batched storage in M5 run 5. Q71 yes,
in M5 run 5: the shareable Markdown says its cell counts include the per-user cells.

**M5 run 5** (2026-11-22). Built Q67, Q64, `m365 restricted` with Q68, batched storage of record lists too large for
one intake, the bound on the per-user cells of Q70, Q71 and the M5 exit check as a test
(`tests/test_valkyrie_ir_m365_m5_exit.py`). No test present at 6242076 was edited, and no edit was refused.
Microsoft Learn read on 2026-11-22 with the search tool (excerpts of the pages, not whole pages): the "Message trace in
the Exchange admin center in Exchange Online" page says the message ID is "the internet message ID (also known as the
Client ID) in the Message-ID header field", "constant for the lifetime of the message"; that for messages created in
Microsoft 365 or Exchange it "uses the format `<GUID@ServerFQDN>`, including the angled brackets"; that "Other email
systems might use different syntax or values", that the value "is supposed to be unique, but not all email systems
strictly follow this requirement", that "An arbitrary value is assigned if the Message-ID: header field doesn't exist
or is blank for incoming messages from external sources", and that a filter on it must "include the full string,
including any angled brackets"; its Enhanced summary report section gives `message_id` the same example. The
on-premises "Message tracking in Exchange" page gives `message-id` the same form. The Office 365 Management Activity
API schema page types `InternetMessageId` as `Edm.String` with "Internet message identifier for each folder item"
(Exchange mailbox schema), "Internet message identifier" (`ExchangeItem`) and "The Internet Message Id" (the Defender
for Office 365 schema), and states no form: no checked page says that the UAL value carries the angle brackets, so a
UAL and a message trace row of one message share a `msg-` pseudonym only where both write the value alike (the
generator writes the trace page's form in both). Decisions made while it was built (proposed; each is in code and
listed for the owner):

- Q67: `pseudonyms.HEX` is 12 and `TOKEN` matches 12 hex characters; the refusal messages of a collision name the
  length. The tests created after 6242076 that state the form use 12 characters; the generator's `GROUND_TRUTH.json`
  names owner sets by UPN, so no pseudonym is fixed in a committed file. `verify` says nothing about the tokens'
  length (no case of 8 characters is read again).
- Q64: the class `msg` with its own normalization (trimmed only, `normalized_message_id`), so `<A@b>` and `<a@b>`, and
  a value with and without its brackets, have different pseudonyms; the pivot's `heuristic` group still finds those
  variants of a value given in clear, and a `msg-` pseudonym given to `--message-id` matches only the exact value.
  `--message-id` is recorded in the audit log as its pseudonym (it was `<masked>`), and the pivot result writes it as
  one (it wrote none).
- `m365 restricted --include-personal-data` refuses a case without a store or without Microsoft 365 tables (exit 3,
  nothing written); otherwise it makes the pseudonym key when the case has none and records `pseudonym_key` in its
  audit entry (which `verify` checks as it checks the other commands' entries). The pseudonym map holds every value
  of the case that an output pseudonymizes (the exports' columns, every identity observation whose key type has a
  class, snapshot objects included, the gate's name set and the owner sets), each value as written with where it was
  read, and refuses a collision as every pseudonymizing output does; a selector value the case does not hold is not in
  it. `devices.csv` lists the sign-in device IDs and names and the UAL `DeviceProperties` names of the name set, with
  where each was read; `ip_addresses.csv` has one row per address, family and column, with its record count.
- `m365 restricted --delete` takes a folder directly in `analysis/valkyrie/restricted/` whose name starts with `m365-`
  or `timeline-` and whose files an audit entry of `m365 restricted` or `m365 timeline` recorded; a link, a folder of
  another command (`recipients-` included), an entry no audit entry recorded and an entry that is not a regular file
  refuse it (exit 3, nothing deleted). Every file and the folder pass `Case.guard_output` before the first removal and
  again at their own. The audit entry is `m365 restricted (delete)` (with the deleted files' SHA-256 and, after a
  partial failure, which were deleted), which `verify` reads as it reads `sendgrid recipients (delete)`. It exits 1
  when a deleted file had changed since it was recorded, as `sendgrid recipients --delete` does.
- Batched storage: the readers of `m365-ual`, `entra-signins`, `entra-audit` and `exo-message-trace` stage rows in
  files of at most `pack.BATCH_ROWS` (100,000) rows and insert one file per statement (`pack.Stage`). An
  `auditLogQuery` records list of one response body per line (`json_lines`) is decoded and parsed one body at a time
  (`ual.GraphRecords`), a body's records handed on before the next line is read and its value array then kept as its
  count (`graph.Drained`, which refuses to be iterated). A file of one body is read whole, as before. The checks are
  those of a file read whole, made in file order: a body that does not parse, a body whose `@odata.context` names
  other records or a decoding error is met where it is, and the checks over the whole file (one query id; records
  shown to be `auditLogRecord` objects) after the last body. So a file with two such defects is refused with the
  message of the first in file order, where the earlier reader named a decoding error first, then a body that did not
  parse, then a context. No row is stored before the file has been read and its tenant checked, and a failure in any
  batch leaves no row of the file (intake removes the rows of an evidence id it did not commit). The Graph sign-in and
  directory audit lists, the snapshot bodies, the Management Activity API content blob (one JSON array) and `m365
  inspect` still read a file whole (Q73).
- Measured in scratch on the generator's `auditlogquery-one-million` defect (1,000,000 records in 1,000 bodies, one per
  line, 1,063,845,858 bytes; Python 3.13, DuckDB with the default memory limit of half of 15 GiB, 4 threads): before
  this run, intake exited 3 after 222 s with "Out of Memory Error: failed to allocate data of size 2.0 GiB (6.0 GiB/6.5
  GiB used)" at a peak RSS of 4.9 GB, and changed nothing; after it, intake stores the 1,000,000 records in 241 s at a
  peak RSS of 1.3 GB (exit 1: the list is `capped`). `verify` of that case passes in 343 s at a peak RSS of 3.5 GB, and
  `m365 timeline --limit 5` runs in 89 s at a peak RSS of 6.1 GB (it reads every row of the families; Q74).
- Q70, measured in scratch: `m365 coverage` over a `graph.user_licenses` snapshot of N users (schema-derived fixtures of
  `tests/m365_snapshot_fixtures.py`) and one tenant-wide UAL file whose requested window spans the incident window,
  one UAL path:

  | Users | Days | Cells | Per-user cells | Result file | Time | Peak RSS |
  |---|---|---|---|---|---|---|
  | 100 | 31 | 3,472 | 3,100 | 1.9 MB | 0.3 s | 119 MB |
  | 1,000 | 31 | 31,372 | 31,000 | 17.7 MB | 2.5 s | 216 MB |
  | 5,000 | 31 | 155,372 | 155,000 | 87.8 MB | 23.5 s | 609 MB |
  | 9,999 | 31 | 310,341 | 309,969 | 175.4 MB | 76.7 s | 1,093 MB |
  | 1,000 | 91 | 92,092 | 91,000 | 49.1 MB | 7.2 s | 396 MB |

  (The 10,000th user of the fixture has an object ID that is no GUID, so intake rejected it with a warning.) A per-user
  cell costs about 565 bytes of the result file, and the time grows faster than the cells. The bound: when users x
  tenant-wide UAL paths x days of the window would exceed `coverage_rules.OWNER_CELL_LIMIT` (250,000 cells, about
  140 MB and under a minute on this machine), no owner set is built, the facts give the reason and the counts
  (`principals_not_built`, `principals_limit`), the output and the report show the reason, and the status cannot be
  `covered` (exit 1). Nothing is dropped silently: the tenant cells still hold every user's records (Q72). This departs
  from the owner's answer on Q70 ("bounded with batched storage"): the bound is a limit on what is built, not a store
  of the cells in batches; the batched storage of this run is that of the records (above), and the cells' own is
  proposed in Q72.
- Q71: the shareable Markdown's coverage status line adds "These counts include the N cell(s) of the per-user
  principal sets, whose scopes this report replaces by counts", N the per-user cells (`per_user.cells` in the shareable
  JSON, the sum of its user-days by code).
- The exit check runs every M5 command over each profile in one case, scans every file of `reports/` and
  `analysis/valkyrie/results/`, what `m365 coverage`, `m365 report` and `m365 restricted` print and the audit log, and
  checks that the restricted folders' files are recorded only under `analysis/valkyrie/restricted/` and that the
  restricted timeline export holds the UPNs (the scan finds what it looks for). The terminal rows of `m365 timeline` and
  `m365 pivot` hold identities in clear, as section 8 says, and are not scanned. The generator's sign-ins carry no
  device name, so a test of `tests/test_valkyrie_ir_m5_run5.py` runs the same commands over sign-ins that name devices
  and checks that no device name or device ID is in any report or result file, and that their pseudonyms are.

Questions for the owner (M5 run 5), each with a proposed answer:
- Q72 Above 250,000 per-user cells no per-user set is built (a 10,000-user tenant over 30 days on one path is past
  it). Removing a tenant-wide UAL file can then lower the path count below the bound and bring the per-user sets back
  (new scopes, not a cell turned `covered`, so the metamorphic rule of section 10.1 holds, but the outputs differ more
  than the file's own cells). Proposed: keep the bound for v0.3.0; if a tenant needs more, store the cells in a store
  table in batches and write the result file's per-user cells as runs of days per set, in v0.3.1.
- Q73 The Graph sign-in and directory audit lists, the snapshot bodies and the Management Activity API content blob
  are still read whole, and `verify` re-reads a 1,000,000-record list at 3.5 GB. Proposed: stream the Graph lists of
  one body per line as `ual.GraphRecords` now does, and `verify` with them, in M6 once a capture shows the sizes
  analysts bring; the content blob stays whole (the API returns it as one array).
- Q74 `m365 timeline` and `m365 pivot` read every row of the families into memory (6.1 GB for 1,000,000 UAL records).
  Proposed: read the rows of the span in batches ordered by time in DuckDB, in v0.3.1 with the detections that read
  them.
- Q75 A message ID is pseudonymized exactly as written (letter case and brackets kept), so a UAL value written without
  the brackets would not join the message trace row by pseudonym. Proposed: keep it (the trace page says the full
  string, brackets included, is the value) and revisit when a capture shows how the UAL writes `InternetMessageId`.
- Q76 The pseudonym map holds every value that has a pseudonym, external senders' addresses of record type 28 among
  them. Proposed: keep it: the map is the one way to read any pseudonym of an output back.
- Q77 `m365 restricted` makes the pseudonym key when the case has none, so the map's pseudonyms are those later
  outputs write. Proposed: keep it.

Proposed scope of M6 run 1: compare the parsers with real samples where a capture exists (the pseudonymized Invictus
and Splunk excerpts already in `tests/fixtures/m365/captures/`, and any capture the owner supplies), mark each shape
`captured` or keep it `schema-derived` in `knowledge/m365/shapes.json` with the reason; write `docs/m365-triage.md`
and `docs/reference/m365-evidence-sources.md` from the code as built, with the review-docs test covering them; and, if
Q73 is accepted, stream the Graph sign-in and directory audit lists. The release gate, the roadmap edits of Q1 and
the vendored editions of Q5 stay for later M6 runs.

**Owner's answers on M5 run 5** (2026-12-01, the proposed answers accepted): Q72 yes: the 250,000-cell bound stays
for v0.3.0, and batched storage of the per-user cells, written as runs of days per set, comes in v0.3.1. Q73 yes: the
Graph lists of one body per line, and `verify` with them, are streamed in M6. Q74 yes: `m365 timeline` and `m365
pivot` read the span in batches in v0.3.1. Q75 yes, as built. Q76 yes, as built. Q77 yes, as built.

**Decisions made while M3 run 2 was built** (proposed; each is in code and listed for the owner; answered above):
- Q12a. Sign-in records name no organization tenant, so they never refuse or set the case's tenant; their home and
  resource tenant IDs are kept apart (section 6.13).
- A Graph list file of several response bodies is `not_evaluable`, never `not_capped`, and one body is `not_capped`
  only with a recorded first-page request line (section 4.2).
- The v1.0 `$metadata` declares properties the v1.0 `signIn` page does not list (`homeTenantId`,
  `resourceTenantId`, `servicePrincipalId`, `servicePrincipalName`, `userAgent`, `authenticationAppDeviceDetails`,
  `riskEventTypes`): they count as in the v1.0 schema, so a v1.0 record without them is `not_in_export`, not
  `not_in_schema`.
- `riskDetail` (v1.0 and beta) and the beta `tokenIssuerType` are evolvable enums whose pages name members that need
  the Prefer header; they are added to `evolvable_enums.json`, and the Prefer rule applies to v1.0 lists too. The
  beta `$metadata` lists members after those the pages name (`officeS2S` and `wsTrust` in `protocolType`;
  `aiElevatedAccountRisk` and `userPassedVerifiedIdDrivenByRiskBasedPolicy` in `riskDetail`); they are not entered,
  and a value outside a field's members is treated as any other value of the field: `enum_mask_possible` without the
  header, read as written with it.
- `servicePrincipalId` of a sign-in is not read as an identity: the beta page calls it "The application identifier
  used for sign-in", which names neither an application ID nor an object ID. `resourceId` is read as an
  application ID (assumption, from the page's example value).
- The Hawk and DFIR-O365RC names come from the tools' repositories (section 5.1), and a recognized file counts as in
  the case for a repeated intake (code: `case.py` `with_sha256`). A folder name alone recognizes nothing; a file
  named like Hawk output (some Hawk prefixes are generic, such as `MailItemsAccessed` or `Message_Trace`) is
  recognized wherever it is, and the reason says to intake a renamed copy if it is not Hawk's (Q29).
- `--allow-other-tenant` given where no record names another tenant, or on an Entra list, is recorded as unused
  (`allow_other_tenant_unused`) and noted.
- `--request` is the analyst's statement: an entry that has one gets the qualifier `stated_by_analyst`, and the API
  version's basis is the file's own evidence (`odata_context`, `key_set`) when the file tells it.
- `auditLogQuery` records are not built in this run. The records list has a checked source (the `auditLogRecord`
  page), and without the query object its cap would be `not_evaluable` (section 4.2); what no checked page gives is
  how the query object, which carries `isRecordCountLimitExceeded`, is saved with its records. Proposed: an option
  naming the saved query object, read as a sidecar (Q27).
- The v1.0 `signin-list` page (checked 2026-11-12) now says "Sign-ins that are interactive in nature ... and
  successful federated sign-ins are currently included"; section 12 keeps that claim unused, and a v1.0 sign-in's
  kind stays `not_established` (Q28).

- **Q10 answered by the check of M3 run 2**: microsoftgraph/msgraph-metadata is MIT-licensed (its `LICENSE` at commit
  06a4f0c, 2026-11-09). Only property and member names were read from it, as facts; no text is copied, so no
  `NOTICE` line is added.
- **Q30 An explicit false** (answered 2026-11-13: yes). Is `isRecordCountLimitExceeded` false with a `succeeded` status enough for `not_capped`
  (with the records' own paging check), given that the page calls only true authoritative? Proposed: yes, as built;
  the alternative is `not_evaluable` for every `auditLogQuery` file, which would make no such export ever read as
  complete.
- **Q12a Sign-in tenants** (answered 2026-11-13: no). May intake refuse a sign-in file whose records name neither the case's tenant as home
  tenant nor as resource tenant? Proposed: not until a Microsoft page or a capture shows that every sign-in a tenant's
  log holds names it in one of the two.
- **Q27 auditLogQuery** (answered 2026-11-13: built in M3 run 3). Proposed: `--query-object FILE` for the saved `auditLogQuery` object of a records list; with
  it, `isRecordCountLimitExceeded` true gives `capped`; without it, `not_evaluable`, and exactly 1,000,000 records
  give `capped`.
- **Q29 Recognition by file name** (answered 2026-11-13: generic prefixes need Hawk's context). Proposed: keep every Hawk prefix (a file of Hawk output parsed as a UAL export is
  the worse error) with the renaming advice; revisit with captures in M6.
- **Q28 The v1.0 sign-in list's scope** (answered 2026-11-13: as proposed). Proposed: record the page's sentence as a fact in `collectors.json` and label
  v1.0 lists "interactive and successful federated sign-ins (per the list page)" in coverage (M5), without setting
  `signin_kind` per record.

Each has a proposed answer. Questions carried over from the earlier Q-1 to Q-29 name their origin; Q-1 (superseded
by the split), Q-2, Q-3, Q-6, Q-9, Q-10, Q-16, Q-19, Q-21 and Q-27 are applied as accepted, and Q-29 (the reader
check) is in the code (`case.py` `newer_case`). Q-20 and Q-24 (staffing and dates) are the owner's to set and are
not asked again; Q-12 continues as Q14 and section 10.2.

- **Q1 Roadmap and CLAUDE.md edits** (from Q-13 and Q-26). The roadmap's v0.3.0 section still lists the ledger,
  D19, the plugin, the evaluation, ID Protection, Log Analytics and `PT1H.json` sources, ten required detections,
  and the `analyze_cloud_logs` withdrawal; CLAUDE.md also dates the withdrawal at v0.3.0. Proposed: when v0.3.0
  work starts, add a v0.3.1 section, move those items to it (Log Analytics to v0.4), state 12 required and 11
  "should" detections and ten playbooks with P9 retired, list `not_recording` with its causes and the added codes,
  and note `timeline`, `pivot`, IP-to-ASN and the actor subset as pulled forward.
- **Q2 Snapshot kinds in v0.3.0.** Proposed: only the four coverage-input kinds of section 6.8; every other kind in
  v0.3.1.
- **Q3 Coverage vocabulary.** Proposed: `covered` for coverage cells, `logged_none_found` only for an empty query
  over a `covered` cell, `not_enabled_before_incident` kept as a cause of `not_recording`, and the added code
  `recording_not_established` for an auditing status that cannot be decided.
- **Q4 Absence over `Search-UnifiedAuditLog` without `-HighCompleteness`** (Q-17 rewritten after [B14]). Proposed:
  such files cover their days with the qualifier `completeness_mode_default`; an empty query over them reads "none
  found, with limits", and v0.3.1 detections state the limit rather than refuse.
- **Q5 References for pages not in the vendored editions**: the Management Activity API schema and reference, the
  `Search-UnifiedAuditLog` and `Get-MessageTraceV2` cmdlet pages, `auditLogQuery`, Graph throttling limits, Graph
  best practices and the `signIn` resource, `recover-from-deletions` and Exchange RBAC for Applications. Proposed:
  ask for an ir-reference-packs edition covering them before M5; P0-9 and the v0.3.1 detections that need them wait
  for it.
- **Q6 Pseudonyms in the full report.** Proposed: the full report shows pseudonyms, never UPNs; responders map them
  with `m365 restricted`. Alternative: clear identities in the full report, which would make it a restricted output.
- **Q7 Identity values in the audit log's `argv`.** Proposed: add every new option that takes an identity
  (`--identity` and similar) to `privacy.MASKED_OPTIONS`, so the audit log records it masked as it does the
  SendGrid request options today, and let `pivot` and `timeline` take pseudonyms.
- **Q8 IP addresses and IDs outside the restricted folder.** Proposed: no IP addresses in shareable outputs in
  v0.3.0, and user IPs, user object IDs and device IDs pseudonymized in reports and result files; session, token
  and app IDs kept in result files because the joins need them. Indicator sharing is designed with the v0.3.1
  detections.
- **Q9 Microsoft-Extractor-Suite function names** (Q-11 restated after [E2]). Proposed: the names, as facts, in a
  knowledge file written by the project; nothing copied from the GPL-2.0 templates, so no `NOTICE` line.
- **Q10 The msgraph-metadata license.** Not verified. Proposed: check it before M3; if it is not compatible, use the
  Graph reference pages only and record field names as facts, with the `$metadata` commit [C3] as a cross-check.
- **Q11 Hawk output.** Hawk is MIT [E3], so parsing it is allowed. Proposed: recognize only in v0.3.0; parse in a
  later 0.3.x once real output has been captured.
- **Q12 One tenant per case**, with `--allow-other-tenant` for labeled cross-tenant records. Proposed: yes.
- **Q13 Python 3.10**, end of life on 2026-10-01 [A18]; `requires-python` is `>=3.10` (code: `pyproject.toml`)
  (Q-14). Proposed: keep it through v0.3.x and decide at v0.4.
- **Q14 The lead-rate gate without production data** (Q-23). Proposed: publish "not measured on production data"
  rather than block v0.3.1.
- **Q15 The plugin** (Q-7, Q-18). Proposed: no MCP server in v0.3.1; the plugin reads only shareable outputs unless
  the analyst opts in to full reports, which sends case data to the model provider.
- **Q16 ATT&CK pin** (Q-15). Proposed: re-pin before v0.3.1 if a newer version is out, with a `CHANGELOG.md` line.
- **Q17 Host-track knock-on** (Q-25, critic 6.7). The host pack needs M1's per-source tables and connection modes.
  Proposed: M1 lands before host work resumes; the host milestone dates are the owner's.
- **Q18 Search reach beyond 180 days** [B12]. Proposed: until a capture settles it, days before 180 days of
  collection are `retention_not_established` for every user unless an export holding them is in the case.
- **Q19 Record type 28 without Defender for Office 365** [B4]. Proposed: "not evaluable" unless a license snapshot
  shows Defender for Office 365; never "no detections".
- **Q20 `ChatCreated`** [B6], [B7]. Proposed: v0.3.0 parses it and never reads its absence as "no first contact";
  the conflict is settled by a capture before D26-lite in v0.3.1.
- **Q21 The non-user one-year retention** [F3]. Proposed: treat as unknown for Audit (Standard) tenants
  (`retention_not_established` past 180 days) until Microsoft's page states its reach.
- **Q22 Command group.** Proposed: `m365 timeline` and `m365 pivot` now; the core `timeline` of v0.5 takes them over,
  keeping the `m365` forms as aliases.
- **Q23 Detection IDs** (Q-4). Proposed: as earlier, D02 version 1 for D02-lite, D41 to D46, D40 retired; applied in
  v0.3.1.
- **Q24 YAML sources for knowledge files** (Q-5). Proposed: no YAML in v0.3.0; knowledge files are written as JSON,
  so no PyYAML dependency is needed. Revisit if v0.3.1 rules are authored in YAML.
- **Q25 Signed approvals in the ledger** (Q-8). Proposed: not in v0.3.1; approval is recorded in the audit log with
  the examiner's stated name.
- **Q26 Evidence file names that hold an address.** Intake refuses an evidence path that holds an e-mail address
  (code: `sendgrid/ingest.py`), because `case.json` and the audit log record paths as given. Collectors may name
  per-user files by UPN (assumption, to settle with captures). Proposed: keep the refusal, and have the message tell
  the analyst to rename the copy and record the original name with `evidence annotate --note`, which is masked in
  reports.

## 14. Sources

Claim IDs are those of `.v030-design/claims-verified.md` (checked 2026-11-10 and 2026-11-11); `[F1]` to `[F10]` are
the numbered items of its last section. Each line gives the claim's verdict there and its source.

| Tag | Verdict | Source |
|---|---|---|
| A1 | CONFIRMED | https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention |
| A2 | CONFIRMED | https://learn.microsoft.com/purview/audit-log-enable-disable |
| A3 | CONFIRMED | https://learn.microsoft.com/entra/identity/monitoring-health/howto-download-logs; https://learn.microsoft.com/entra/fundamentals/licensing |
| A4 | CONFIRMED | https://learn.microsoft.com/entra/identity/monitoring-health/howto-download-logs |
| A5 | CONFIRMED | https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention |
| A6 | PARTLY | https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention; https://learn.microsoft.com/purview/audit-log-retention-policies |
| A7 | CONFIRMED | https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention; https://learn.microsoft.com/graph/microsoft-graph-activity-logs-overview |
| A8 | CONFIRMED | https://learn.microsoft.com/graph/api/resources/appcredentialsigninactivity?view=graph-rest-beta; https://learn.microsoft.com/entra/identity/monitoring-health/concept-usage-insights-report |
| A9 | CONFIRMED | https://learn.microsoft.com/graph/api/resources/serviceprincipalsigninactivity?view=graph-rest-beta |
| A10 | CONFIRMED | https://learn.microsoft.com/graph/api/resources/signinactivity?view=graph-rest-1.0 |
| A11 | CONFIRMED | https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema |
| A12 | CONFIRMED | https://learn.microsoft.com/microsoft-365/commerce/try-or-buy-microsoft-365 |
| A14 | PARTLY | https://learn.microsoft.com/entra/architecture/recover-from-deletions |
| A15 | CORRECTED | https://learn.microsoft.com/powershell/module/exchangepowershell/get-messagetracev2; https://learn.microsoft.com/exchange/monitoring/trace-an-email-message/new-message-trace |
| A16 | CORRECTED | https://learn.microsoft.com/purview/audit-log-retention-policies |
| A17 | NOT FOUND | (pages listed under A17 in claims-verified.md) |
| A18 | CONFIRMED | https://devguide.python.org/versions/ |
| B1, B2, B3, B4 | CONFIRMED | https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema |
| B6 | CONFIRMED | https://learn.microsoft.com/purview/audit-log-activities |
| B7 | CONFIRMED (conflict with B6 open) | https://www.microsoft.com/en-us/security/blog/2026/04/18/crosstenant-helpdesk-impersonation-data-exfiltration-human-operated-intrusion-playbook/ |
| B8 | CONFIRMED | https://learn.microsoft.com/purview/audit-log-activities |
| B9 | PARTLY | https://learn.microsoft.com/purview/audit-troubleshooting-scenarios |
| B10 | CONFIRMED | https://learn.microsoft.com/purview/audit-mailboxes |
| B11 | CORRECTED | https://learn.microsoft.com/purview/audit-troubleshooting-scenarios; https://learn.microsoft.com/purview/audit-search |
| B12 | PARTLY | https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog; https://learn.microsoft.com/purview/audit-search |
| B13 | CONFIRMED | https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog; https://learn.microsoft.com/purview/audit-log-search-script |
| B14 | PARTLY | https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog; https://github.com/invictus-ir/Microsoft-Extractor-Suite/blob/main/docs/source/functionality/M365/UnifiedAuditLog.rst |
| B15 | PARTLY | https://learn.microsoft.com/purview/audit-log-investigate-accounts |
| B16 | PARTLY | https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema |
| B17 | PARTLY | https://learn.microsoft.com/purview/audit-log-export-records; https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/convertto-json?view=powershell-7.5 |
| B18, B19 | CONFIRMED (local recount) | https://github.com/invictus-ir/o365_dataset (HEAD `405ce04`) |
| C1 | PARTLY | https://learn.microsoft.com/graph/best-practices-concept; https://learn.microsoft.com/graph/api/resources/signin?view=graph-rest-beta |
| C2 | CONFIRMED | https://learn.microsoft.com/graph/api/resources/signin?view=graph-rest-1.0; the beta page above |
| C3 | CONFIRMED | https://github.com/microsoftgraph/msgraph-metadata (commit `fd42f0e`) |
| C4 | CONFIRMED | https://learn.microsoft.com/entra/agent-id/sign-in-audit-logs-agents |
| C5 | CONFIRMED | https://learn.microsoft.com/security/operations/incident-response-playbook-password-spray |
| C6 | PARTLY | https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/ |
| C9 | CONFIRMED | https://learn.microsoft.com/exchange/permissions-exo/application-rbac |
| C10 | CONFIRMED (date-dependent) | https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/deprecation-of-basic-authentication-exchange-online; https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission; https://learn.microsoft.com/exchange/monitoring/mail-flow-reports/mfr-smtp-auth-clients-report; https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835 |
| C12 | PARTLY | https://learn.microsoft.com/powershell/module/exchangepowershell/get-messagetrace; https://learn.microsoft.com/powershell/module/exchangepowershell/get-messagetracedetailv2 |
| C13 | PARTLY | https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema; local count on the Invictus data |
| C14 | CONFIRMED (local recount) | The schema page above; local count on the Invictus data |
| D5, D6 | NOT FOUND | No source ranks prevalence; the anchor is this design's choice |
| E1 | CONFIRMED | https://github.com/invictus-ir/Microsoft-Extractor-Suite/blob/main/docs/source/functionality/Tools/Mes-Triage.rst |
| E2 | CONFIRMED | https://github.com/invictus-ir/Microsoft-Extractor-Suite (commit `369182e`, `LICENSE`) |
| E3 | PARTLY | https://github.com/T0pCyber/hawk; https://github.com/ANSSI-FR/DFIR-O365RC |
| E4 | CONFIRMED (with conditions) | https://github.com/google/timesketch/blob/master/docs/guides/user/import-from-json-csv.md |
| E5 | CONFIRMED | https://github.com/splunk/attack_data; https://github.com/OTRF/Security-Datasets; https://github.com/Azure/Azure-Sentinel; https://github.com/splunk/botsv3; https://github.com/cisagov/ScubaGear; https://github.com/invictus-ir/o365_dataset |
| E6 | PARTLY | https://github.com/splunk/attack_data (commit `4389fa7`) |
| E7 | PARTLY | https://github.com/invictus-ir/o365_dataset (README at `405ce04` and `b3361cd`) |
| E8 | PARTLY | https://github.com/Azure/Azure-Sentinel/tree/master/Solutions/Training/Azure-Sentinel-Training-Lab; https://github.com/OTRF/Security-Datasets; https://github.com/cisagov/ScubaGear |
| E9 | CONFIRMED | https://github.com/Azure/Azure-Sentinel; https://github.com/SigmaHQ/sigma; https://github.com/splunk/security_content; https://github.com/elastic/detection-rules |
| F1 | Fact 1 | https://learn.microsoft.com/graph/api/resources/security-auditlogquery?view=graph-rest-1.0; https://learn.microsoft.com/graph/throttling-limits |
| F2 | Fact 2 | https://learn.microsoft.com/purview/audit-log-export-records; https://learn.microsoft.com/purview/audit-search |
| F3 | Fact 3 | https://learn.microsoft.com/purview/audit-solutions-overview |
| F4 | Fact 4 | https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-reference |
| F5 | Fact 5 | https://learn.microsoft.com/exchange/monitoring/trace-an-email-message/new-message-trace; https://learn.microsoft.com/powershell/module/exchangepowershell/start-historicalsearch |
| F6 | Fact 6 | As C10 |
| F8 | Fact 8 | https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention |
| F10 | Fact 10 | https://learn.microsoft.com/powershell/module/exchangepowershell/search-unifiedauditlog |

Repository sources: `CLAUDE.md`; `docs/roadmap.md`; `docs/reference/vendor-references.md`; `src/valkyrie_ir/cli.py`,
`case.py`, `audit.py`, `store.py`, `catalog.py`, `references.py`, `sendgrid/sources.py`, `sendgrid/ingest.py`,
`sendgrid/privacy.py`, `sendgrid/config/` (`__init__.py`, `state.py`, `store.py`); the vendored reference records
`knowledge/reference/ms-learn-ir/2026-11-10.json` and `ms-purview-exchange/2026-11-10.json`; and the planning
documents in `.v030-design/` (`decisions.md`, `documents/coverage-answer.md`, `documents/design-v1-predecessor.md`,
`documents/critic.md`, `documents/test-data-plan.md`, `documents/design-v3.md`, `documents/decisions.md`). The DuckDB
setting names of section 6.10 were read from `duckdb_settings()` of the installed DuckDB 1.5.6.
