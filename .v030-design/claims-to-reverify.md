# Claims to re-verify

These are the factual claims about Microsoft products, log schemas, retention, licensing, record types, identity keys,
third-party tools and datasets that the v0.3.0 research and design rely on, as far as they survive in the log. None
has been checked in this recovery, and none is marked verified. Each must be re-checked against a primary source.

How to read the columns:
- **Where** names the passage in this folder that holds the claim, with its log time.
- **Key** is the citation key the source text gives:
  - `C1`–`C18` are the critic's sources.
  - `S1`–`S42` are the first design's Appendix A.
  - `L1`–`L12` are the first design's local checks.
  - "TP source 47" is the test-data plan's §12.
  - "—" means the text cites nothing.
- **URL in log**:
  - "yes" means the log shows the URL next to the claim.
  - "key only" means the key is cited, but its URL list was never printed.
  - "no" means neither.
- **Premise** marks a statement that a workflow prompt gave the agents as background to check. These are not research findings.

Of all the citation keys, the log shows a URL for only one: the critic's C1,
https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema. A few further
URLs appear in agent result previews, and those are listed in the rows where they occur. The run's own citation check
covered 249 citations: 23 were "partly" supported and 1 not at all. Which citations those were is not in the log,
because `citation-problems.json` was never printed.

## A. Retention, licensing and editions

| # | Claim (as the log states it) | Where | Key | URL in log |
|---|---|---|---|---|
| A1 | Entra ID Free keeps sign-ins seven days, and upgrading recovers nothing | documents/design-v1-predecessor.md §0 (2026-10-11T18:29:58Z); coverage-answer.md | S17 | key only |
| A2 | SMB (Business) plans start with auditing off | design-v1 §0 | S10 | key only |
| A3 | Graph sign-in download needs Entra ID P1 or P2 | design-v1 §0 | S3 | key only |
| A4 | The Entra portal sign-in download works on every edition | design-v1 §0 | S1 | key only |
| A5 | On Free, a portal sign-in CSV covers at most 7 days | test-data-plan.md, answer 4 (18:30:04Z) | — | no |
| A6 | Directory audit retention is 7 or 30 days, longer as UAL `AzureActiveDirectory` records on E5-class tenants | October scope, read 2026-10-11T12:33:17Z (prior research in git, `9fe5ce8^:docs/scope/cloud-identity-ir-scope.md`) | — | no |
| A7 | Graph activity logs need P1/P2 and a diagnostic setting created before the incident | October scope (12:33:17Z) | — | no |
| A8 | `appCredentialSignInActivities` gives the last use per `keyId` and needs P1 or P2 | critic.md §2.2 | C2 | key only |
| A9 | `servicePrincipalSignInActivities` exists as a last-use report (P1 or P2) | critic.md §2.2 | C2 | key only |
| A10 | User `signInActivity` is kept "for as long as the user object exists" | critic.md §2.2 | C3 | key only |
| A11 | Business Premium includes Defender for Office 365 Plan 1 | critic.md §2.1 | C1 | yes (check that this page actually says it) |
| A12 | "Trial-only tenants are limited to 30 days" (Microsoft) | critic.md §4.1 | TP source 47 | key only |
| A13 | Trial extension: no claim about whether or how a trial can be extended survives outside passages withheld under the privacy gate | — | — | — |
| A14 | Deleted directory objects are hard-deleted after 30 days (the deleted-items snapshot has a 30-day window) | coverage-answer.md; critic.md §4.1 | — | no |
| A15 | Message trace keeps 90 days, and data older than 10 days needs a different retrieval path ("the message-trace window older than 10 days") | critic.md §2.1, §4.1 | — | no |
| A16 | There is a date-dependent schema or semantics boundary at 2023-10-17 | critic.md §4.1 | — | no |
| A17 | Current export shapes need samples from after July 2025, which implies the shapes changed around then | test-data-plan.md, answer 2 | — | no |
| A18 | Python 3.10 reached end of life on 2026-10-01 | design-v1 Q-14 | S42 | key only |

## B. Unified Audit Log: record types, operations and search

| # | Claim | Where | Key | URL in log |
|---|---|---|---|---|
| B1 | Record type 51 (HygieneEvent) logs Listed and Delisted events for "users who are restricted from sending email" | critic.md §1.2 | C1 | yes |
| B2 | Record types 28, 41, 47 and 64 are Defender for Office 365 types. The email events carry `InternetMessageId`, `Recipients`, `Latest Delivery location` and a "Mail bombing" detection technology | critic.md §2.1 | C1 | yes |
| B3 | Record types 40 (alerts), 61 (compromised user alerts), 65 (quarantine) and 29 (user submissions) | critic.md §2.1 | C1 | yes |
| B4 | Microsoft's pages conflict on record type 28 for EOP-only tenants. The record-type table says the events come from the built-in protection for all cloud mailboxes; the schema section says they need Defender for Office 365 | critic.md §3.3 | C1 | yes |
| B5 | CopilotInteraction is record type 261, and PowerPlatform `Bot*` records exist | documents/coverage-matrix.md (recommendation list, 18:29:46Z) | — | no |
| B6 | Teams `ChatCreated` is logged only for chats created through Graph, not for chats created in the Teams client | critic.md §3.2 | C7 | key only |
| B7 | A Microsoft blog post of 2026-04-18 says "We regularly see a 'ChatCreated' event to indicate a first contact situation" | critic.md §3.2 | C8 | key only |
| B8 | The UAL has the Teams operations `UserAccepted`, `CreateThreadProbe`, `TeamsImpersonationDetected`, `SecurityRiskInCallDetected`, `CallParticipantDetail` and `MeetingParticipantDetail`, the last with "take, give, or request control … accepted" events | critic.md §1.1 | C7 | key only |
| B9 | Mailbox events "for some users aren't found in audit log searches" even when auditing is on | critic.md §3.5 | C15 | key only |
| B10 | Resource and public-folder mailboxes are not audited | critic.md §1.6 | C10 | key only |
| B11 | A Purview audit search filtered on Users misses shared-mailbox activity; Microsoft says to search on Keywords instead | critic.md §1.6 | C11 | key only |
| B12 | How far back `Search-UnifiedAuditLog` reaches (90, 180 or 365 days) is not settled. The cmdlet has an undocumented `-LongerRetentionEnabled` parameter whose description reads "{{ Fill LongerRetentionEnabled Description }}" | critic.md §3.1 | C5, C6 | key only |
| B13 | `Search-UnifiedAuditLog` pages with `ResultIndex`/`ResultCount` and has 50,000 and 5,000 limits | workflows.md §1, agent `research:schemas-m365` prompt (premise) | — | no |
| B14 | `Search-UnifiedAuditLog` and MES exports made without `-HighCompleteness` may omit records | design-v1 Q-17 | — | no |
| B15 | MailItemsAccessed has Sync and Bind modes and is throttled. Sync means the whole folder, Bind means message IDs, and a throttled window means "unknown: up to the full mailbox for 24 h". It also depends on licensing | October scope P7 (12:33:22Z); workflows.md §1 prompt (premise); recommendation P7 | — | no |
| B16 | When sign-ins have aged out, UAL `AADSessionId` and RecordType 15 serve as the session fallback | October scope P1 (12:33:22Z) | — | no |
| B17 | In CSV exports, AuditData is a JSON string. Exports also suffer depth truncation and `System.Object[]` serialization damage | workflows.md §1 prompt (premise); October scope | — | no |
| B18 | The Invictus UAL file has 9,611 rows for 5,373 unique `Id` values (local count) | design-v1 Q-19 | L6 | local analysis |
| B19 | The Invictus (2021) data has no `AppAccessContext`. It counts 308 user-days raw against 301 case-folded | critic.md §4.4, §4.5 | C18 | key only |

## C. Entra ID, Graph, Exchange and identity keys

| # | Claim | Where | Key | URL in log |
|---|---|---|---|---|
| C1 | Graph evolvable-enum fields return newer members as `unknownFutureValue` unless the request carries `Prefer: include-unknown-enum-members`. Among others, this affects beta signIn `authenticationProtocol` | workflows.md §1, preview of `research:emerging-and-logging`; recommendation `NEW-enum-masking` | — | no |
| C2 | These signIn fields exist only in beta: `sessionId`, `uniqueTokenIdentifier`, `authenticationProcessingDetails`, `incomingTokenType`, `originalTransferMethod`, `signInEventTypes` | workflows.md §1, `research:schemas-entra` prompt (premise) | — | no |
| C3 | The Graph `$metadata` for v1.0 and beta was taken from msgraph-metadata commit `fd42f0e`, dated 2026-10-06 | preview of `research:schemas-entra` | — | no |
| C4 | Agent sign-ins "might appear across each of the four sign-in log types" | preview of `verify:citations-3` | — | yes: https://learn.microsoft.com/entra/agent-id/sign-in-audit-logs-agents |
| C5 | For federated authentication, successful sign-ins are stored in Entra ID and failed sign-ins only at the IdP | preview of `verify:citations-2` | — | yes: https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray |
| C6 | Device-code to PRT chain: Broker client `29d9ed98-…`, then Device Registration Service `01cb2876-…`, then a registration within 60 minutes, then `primaryRefreshToken` sign-ins from that device | October scope P3 (12:33:22Z) | — | no |
| C7 | FOCI family refresh tokens allow refresh-token hopping between first-party clients | recommendation `NEW-foci-hopping` | — | no |
| C8 | AADSTS 65001 against a foreign app marks a user who clicked an OAuth-redirect lure. Every first-factor-succeeded AADSTS code from spray infrastructure means "password known", and 50072 calls for a method-registration check | recommendation D46; October scope P5 | — | no |
| C9 | Exchange RBAC for Applications grants are "independent of the unscoped grants in Microsoft Entra ID". The effective permission is their union, and Microsoft calls the consolidated Entra view "upcoming" | critic.md §1.3 | C4 | key only |
| C10 | Basic auth for SMTP AUTH is "currently available" and can be enabled per mailbox. `Get-TransportConfig` has `SmtpClientAuthenticationDisabled`. The EAC SMTP AUTH clients report covers up to 90 days | critic.md §1.4 | C12 | key only |
| C11 | An organization setting `RejectDirectSend` exists. How attackers abuse Direct Send was not verified (the Exchange blog was unreachable) | critic.md §1.5 | C13 | key only |
| C12 | `Get-MessageTraceV2` replaces the retired `Get-MessageTrace`, and `Get-MessageTraceDetailV2` exists | workflows.md §1 prompt (premise), §2 MD-1; critic.md §2.3 | — | no |
| C13 | Identity keys to resolve: objectId, UPN history, PUID (`UserKey`), mailbox GUID, SID, aliases, `#EXT#` guest UPNs, `ServicePrincipal_` actors and `UserId` case variants | critic.md §4.5, §5.2; workflows.md §2 prompt | — | no |
| C14 | The `Actor` list of a record type 8 (AzureActiveDirectory) entry mixes the acting user with the client app | workflows.md §2, preview of `review:design-correctness` (probed on Invictus data) | — | no |

## D. Threat activity

| # | Claim | Where | Key | URL in log |
|---|---|---|---|---|
| D1 | Storm-1811 pattern: mail bombing, then Teams or phone vishing, then remote-control access. Microsoft also reported cross-tenant help-desk cases in 2026 | critic.md §1.1 | C8, C9 | key only |
| D2 | Storm-1747 operates Tycoon2FA; Storm-2755 and Storm-2657 run AiTM and SharePoint-lure BEC waves | preview of `research:ms-threat-intel` | — | no |
| D3 | In the Storm-2755 "payroll pirate" attacks, a user-agent switch within one session marks replay | preview of `verify:citations-4` | — | yes: https://www.microsoft.com/en-us/security/blog/2026/04/09/investigating-storm-2755-payroll-pirate-attacks-targeting-canadian-employees/ |
| D4 | Named actors and techniques: Storm-2372 device-code phishing, Midnight Blizzard, Octo Tempest/Scattered Spider, Void Blizzard, Storm-0501, Silk Typhoon, Storm-1674 | workflows.md §1, `research:ms-threat-intel` prompt (premise) | — | no |
| D5 | BEC through a compromised mailbox is the most frequent pattern that reaches Exchange | preview of `research:industry-ir` | — | no |
| D6 | Session or token replay is the most widely shared identity detection idea after password spray | preview of `research:detection-content` | — | no |

## E. Third-party tools, datasets and licenses

| # | Claim | Where | Key | URL in log |
|---|---|---|---|---|
| E1 | MES triage skips some organization-wide tasks when it is filtered by user | preview of `verify:citations-1` | — | yes: https://github.com/invictus-ir/Microsoft-Extractor-Suite/blob/main/docs/source/functionality/Tools/Mes-Triage.rst |
| E2 | The MES template operation names come from a GPL-2.0 source | design-v1 Q-11 | — | no |
| E3 | Hawk and DFIR-O365RC are both maintained, and the October digests rated their output formats P1 ingest | critic.md §2.4 | C17 | key only |
| E4 | Timesketch can import the planned JSONL export | workflows.md §2 MD-1; decisions.md §3 | — | no |
| E5 | Dataset licenses: Splunk attack_data Apache-2.0; OTRF GoldenSAMLADFSMailAccess MIT; Azure-Sentinel training lab MIT; Splunk BOTS v3 CC0; CISA ScubaGear sample CC0; Invictus IR o365_dataset CC BY 4.0 | test-data-plan.md, answer 1; documents/fixtures-staging.md | — | no |
| E6 | In Splunk attack_data at commit 4389fa7, 9 dataset YAMLs carry a statement that tenant details were replaced and 23 do not | staging report (23:01:31Z) | — | no |
| E7 | The Invictus dataset is described by its publisher as live BEC attacks (a description added 2026-07-28 from a contributor fork). It was not sanitized by the publisher, and some of its addresses are Microsoft 365 sample personas | staging report (23:01:31Z) | — | no |
| E8 | The Azure-Sentinel training-lab data is a pre-recorded recording from Microsoft demo tenants. The OTRF data is a SimuLand lab capture with placeholder IPs and GUIDs. The ScubaGear sample comes from a sanitized tenant with placeholder names | staging report (23:01:31Z) | — | no |
| E9 | Detection-content licenses: Azure-Sentinel MIT; SigmaHQ DRL 1.1; Splunk security_content Apache-2.0; Elastic detection-rules Elastic License 2.0 (ideas only) | workflows.md §1, `research:detection-content` prompt (premise) | — | no |
| E10 | Microsoft's Security Testing Rules of Engagement apply to the tenant owner, and Microsoft may interrupt tests in progress. These come from the previews of the two runbook-review agents, which are otherwise withheld | workflows.md §2 (withheld previews) | — | yes: https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement |

Total: 67 rows (A 18, B 19, C 14, D 6, E 10). Row A13 records that no trial-extension claim survives, so 66 rows carry a claim.
