# VALKYRIE Scope: Cloud & Identity-Plane Incident Response

**Date:** 2026-10-04 · **Status:** proposed scope for v0.2 → v1.0 · **Supersedes:** audit §7–§9 where they differ (see §15)

This document defines what VALKYRIE will be after the re-scope agreed in October 2026: an **offline,
evidence-preserving analysis layer for incidents that happen in the tenant, not on the disk**. It covers:

- the evidence sources, by priority;
- the investigations and detections to support;
- the data model;
- evidence handling, AI safety and evaluation;
- a dated roadmap.

**How it was produced.**

- **Research.** Eleven research agents with web access each covered one domain: Entra ID, Microsoft 365, Azure,
  AWS, Google Cloud/Workspace, identity providers and SaaS, Kubernetes/CI-CD, IR process and standards, the
  2024–2026 threat landscape, existing tooling, and AI-agent safety.
- **Fact-checks.** Each domain's 5–8 load-bearing claims (retention periods, licence gates, field availability,
  deprecations) were checked by an independent verifier told to refute them. Of 88 claims, 62 were confirmed and
  25 were partially correct; their corrected values are used here. One was unverifiable and none were refuted.
- **Synthesis.** Three architects drafted plans from different angles: incident frequency, MVP feasibility and
  ecosystem fit. The drafts were merged.
- **Critique and revision.** Two critics challenged the merged plan: a principal incident responder and an
  open-source maintainer. The plan was then revised, with every accepted and rejected point recorded.
- **Re-run.** The Azure domain returned no findings on its first run and was re-run with its own verification
  pass (8 claims: 6 confirmed, 2 partially correct, included in the totals above). Its findings are summarised in
  §3.3; they did not change the source order.

The research notes, with sources and verdicts, are in [`docs/research/2026-10/`](../research/2026-10/). Facts marked
*unverified* or listed under §14 must be confirmed before code depends on them. ATT&CK IDs follow ATT&CK v19.x as
the research found it. That release renumbered some techniques and split Defense Evasion into Stealth (TA0005) and
Defense Impairment (TA0112); for example, T1562.008 is revoked by T1685.002. A verifier confirmed that example
against the enterprise-attack 19.2 STIX bundle, but the other IDs were not each checked: validate every ID against
the pinned ATT&CK table (§7) before a detection ships. Ported Sentinel rules still carry pre-v19 IDs.

---

## 1. Summary

**What VALKYRIE is.** A Python toolkit and MCP server. It ingests the exports a responder actually receives after
the fact: Microsoft-Extractor-Suite output, Graph and portal downloads, Purview and `Search-UnifiedAuditLog` CSVs,
and Exchange and identity-state snapshots. It does five things with them:

1. Hashes them on intake and checks the hashes against those taken at collection.
2. Parses them into a per-case database in which every row keeps its provenance.
3. Before anything else, reports what evidence exists, what is missing and what has expired.
4. Gives an analyst, human or AI, typed and read-only tools for timelines, session and token reconstruction,
   pivots, scoping and a small set of well-tested stateful identity detections.
5. Records findings only in a ledger that checks every citation and accepts approval from a human examiner only.

**Who it is for.** Primary users:

- External IR consultancies and MSSPs working BEC and identity-compromise cases from client exports, usually
  without live tenant access. Many clients are SMBs on Entra ID Free, with 7-day sign-in retention.
- Internal IR and SOC teams in Entra/M365 organisations without long SIEM retention.

From v0.4 it also serves SIFT users whose host case (Mulder, TRUDI, Protocol SIFT) has a tenant component.

**Why.** Mandiant's M-Trends 2026 puts the top initial vectors in 2025 cloud compromises at voice phishing (23%),
third-party compromise (17%), stolen credentials (16%) and email phishing (15%), with data theft in 59% of cases.
The identity cases behind those numbers dominate cloud IR casework:

- AiTM session theft leading to BEC;
- help-desk and vishing account takeovers;
- device-code and OAuth consent phishing;
- password spray;
- service-principal credential backdoors.

No open-source tool reconstructs these offline, across sources, with chain of custody. The SIFT-bundled agents
(Mulder, TRUDI) are host-focused and parse none of these logs.

| Release | Target | Content |
|---|---|---|
| **v0.2.0.dev1** | 2026-10-09 | SendGrid triage CLI on the first slice of the core: case layout, intake with row provenance, coverage (export caps, window edges, gaps, field population), Stats reconciliation, report, verify (`docs/sendgrid-triage.md`) |
| **v0.2.0** | Week 5 (2026-11-06) | Deterministic CLI core plus the full SendGrid pack (Email Logs, Event Webhook, configuration snapshots, mapped support exports). For design partners. |
| **v0.3.0 (MVP)** | About 2027-01-08 (was week 9, 2026-12-04; moved back about four weeks for SendGrid) | Entra ID and M365 on the provenance core: ledger with guards, 10 must-ship and 3 should-ship detections, 9 playbooks, scoping, report, Claude Code plugin, published evaluation |
| **v0.4** | ~2027-04 (shifted with the MVP) | Okta, Log Analytics/Sentinel exports, AWS CloudTrail (with offline digest validation), Sigma rule pack, generic SaaS mapping, `blast_radius` |
| **v0.5** | ~2027-04 | Azure Activity, Graph activity logs, Teams vishing chain, headless Agent SDK CLI, host hand-off manifest |
| **v1.0** | ~2027-06 | Frozen schemas, signed releases and SBOM, SIFT salt-state inclusion, legacy host wrappers removed |
| **1.x** | Quarterly, demand-driven | Google Workspace, GitHub/CI, Salesforce, GCP, Snowflake, Kubernetes, ecosystem adapters |

**What VALKYRIE deliberately leaves to others:**

| Job | Leave to |
|---|---|
| Acquisition | Microsoft-Extractor-Suite (MES), Invictus-AWS, GAM/ALFA, Grove, dfTimewolf |
| Sigma fast-forensics over raw logs | Suzaku |
| Dashboards | Timesketch, SOF-ELK |
| Posture and attack paths | ScubaGear, Maester, Prowler, BloodHound |
| Host, disk and memory evidence | Mulder, TRUDI, plaso |
| Live-tenant AI | Security Copilot, Sentinel MCP |
| Containment | Always a human: VALKYRIE gives advice only and never acts on a tenant |

---

## 2. Design principles

1. **Evidence is the export, and it is never modified.** Everything VALKYRIE derives can be rebuilt from the hashed
   inputs with pinned parser and database versions.
2. **Coverage before conclusions.** Every case starts by establishing:
   - what exists and what was never collected;
   - what has expired, and which licence or audit settings limited logging;
   - what was truncated or throttled.

   No negative claim ("no other accounts compromised") and no "first seen" claim is accepted without a coverage
   record that supports it.
3. **The response is not the attack.** The collector's own export session, admin accounts and the remediation
   window are labelled *before* any detector runs. Without this, the consultant's MES session triggers "first-seen"
   logic and clean-up looks like attacker cover-up.
4. **Joins say how strong they are.** Session and token lineage across sources is labelled *exact-key* or
   *heuristic*, with missing-key counts.
5. **Detections produce leads, not verdicts.** Hits are "suspected". A missing field or baseline gives "not
   evaluable", never an empty result. Detector hits alone never establish attribution.
6. **The agent sees a closed, typed, read-only surface.** The agent:
   - has no shell, no network and no file access to evidence or raw results;
   - receives attacker-controlled strings only inside an untrusted-data envelope;
   - cannot approve its own findings.
7. **Everything also works without an LLM.** A deterministic CLI runs the whole pipeline, for engagements where tenant
   data may not go to a model provider.
8. **Volatile knowledge lives in dated data files, not code paths.** This covers retention tables, AADSTS code
   classes, first-party app catalogues, egress ranges and the acquisition runbook. Each carries a verified-on date.
9. **Installs the SIFT way.** Ubuntu 22.04 and 24.04, Python 3.10–3.12, a venv under `/opt`, no MCP registration at
   image-build time, and the Protocol SIFT case layout.

---

## 3. Evidence sources

### 3.1 MVP (v0.3.0): Entra ID and Microsoft 365

| Source | Ingest shapes (MVP) | Key investigation questions | Retention / licence caveats |
|---|---|---|---|
| **Entra ID sign-ins**: interactive, non-interactive, service principal, managed identity | MES `Get-GraphEntraSignInLogs` JSON; raw Graph **beta** `/auditLogs/signIns` pages; Azure Monitor diagnostic records (JSON Lines, `{records:[]}`, `PT1H.json`); admin-center JSON. Graph v1.0 pages are ingested minimally and flagged. | Attacker infrastructure; which `sessionId` / `uniqueTokenIdentifier` were replayed; device-code use followed by PRT from a new device; which spray targets had their password proven valid; which SP credential (`keyId`) authenticated; CA decisions | 7 days (Free) / 30 days (P1/P2), not retroactive; Graph download needs P1/P2. **Graph v1.0 lacks** sessionId, UTI, userAgent, authenticationDetails, device-code and SP-key fields, so those analyses are *not evaluable* on v1.0-only exports. Never pass MES `-UserIds` (it silently skips SP/MI sign-ins). |
| **Entra directory audit** | MES `Get-GraphEntraAuditLogs`; Graph `directoryAudits`; diagnostic `AuditLogs`; admin-center JSON. `modifiedProperties` is flattened recursively, including JSON-in-string CA bodies, `keyCredentials` and the `StrongAuthentication*` method inventories. | Persistence and privilege changes: methods/TAP, resets/SSPR, device registration, consents and grants, SP/app credentials, roles and PIM, CA and named locations, domains and federation, cross-tenant settings | 7 / 30 days (longer as UAL `AzureActiveDirectory` records on E5-class tenants). Audit-to-sign-in joins are usually heuristic and labelled so. |
| **Entra ID Protection** (riskDetections, riskyUsers, riskyServicePrincipals) | MES `Get-RiskyDetections` / `Get-RiskyUsers`; Graph `/identityProtection/*` | Corroboration only: did Microsoft flag anomalousToken, AiTM, password spray or leaked credentials for in-scope sessions? | Detail needs P2; AiTM detection needs a Defender for Cloud Apps (E5-class) signal. **Never a playbook seed**; coverage states whether premium detections were possible. |
| **M365 Unified Audit Log** | Purview portal CSV; `Search-UnifiedAuditLog \| Export-Csv`, keeping `ResultIndex`/`ResultCount` as truncation evidence; MES `Get-UAL` CSV/JSONL. `Parameters`, `ModifiedProperties`, `OperationProperties` and `AppAccessContext` are expanded; `AuditData` is kept verbatim. | Rules, forwarding, transport rules and delegations created in attacker sessions; what was read (`MailItemsAccessed` Sync = whole folder, Bind = message IDs) and sent; scripted file access; audit tampering; operations sharing `AADSessionId` / `UniqueTokenId` with attacker sign-ins; RecordType 15 STS logons beyond the Entra window | 180 days (Audit Standard, records from 2023-10-17); 1 year (Audit Premium, E5-class users, selected workloads). **Not on by default for SMB plans**: check `UnifiedAuditLogIngestionEnabled`. 60–90 min typical latency, no SLA. `IsThrottled` suppresses Bind records for 24 h and they are never backfilled. Search limits: 5,000/call, 50,000/session. |
| **Tenant state snapshots**: mailbox and transport rules (`-IncludeHidden`), remote domains, outbound spam policies, audit config, OAuth grants, MFA methods, devices, CA policies, per-user licences, app/SP credentials and federated credentials | MES (`Get-MailboxRules`, `Get-TransportRules`, `Get-MailboxAuditStatus`, `Get-OAuthPermissionsGraph`, `Get-MFA`, `Get-Devices`, `Get-ConditionalAccessPolicies`, `Get-Licenses`/`ByUser`); prescribed EXO/Graph PowerShell JSON (`-Depth 10`). Serialisation damage (`System.Object[]`, depth truncation) is detected per row. | Is attacker persistence still present? Was external forwarding actually allowed (most restrictive control wins)? Were mailboxes audit-bypassed? Which licence horizons apply per user? | Point-in-time state, not history. **Remediation before acquisition destroys it**; the runbook puts snapshots first. |
| **Exchange message trace** (should-ship) | MES `Get-MessageTraceLog`; `Get-MessageTraceV2 \| Export-Csv` (one shape) | Who received the lure; whether fraudulent or forwarded mail was delivered (or bounced 5.7.520); internal phishing blast radius | 90 days. V2 queries: ≤10 days and 5,000 rows each, no paging; a slice returning exactly 5,000 rows is flagged. Inbound mail and rule-based forwards produce no UAL `Send` event, which is why trace is needed. |

### 3.2 Later tiers

| Tier | Sources | Why that tier |
|---|---|---|
| **v0.4** | **Okta System Log** (with ITP/ThreatInsight events) | 90-day API window (silently truncated beyond it). Least time-critical of the identity sources, and its bridge to Entra is heuristic. Its acquisition recipe is in the MVP runbook *now*, because the logs expire. |
| **v0.4** | **Log Analytics / Sentinel exports** (SigninLogs, AAD*SignInLogs, AuditLogs, AADUserRiskEvents, OfficeActivity), plus Get-UALGraph, Management API and portal CSV shapes | Column typing differs per table (dynamic vs string), making these the costliest shapes for data the primary users hold less often |
| **v0.4** | **AWS CloudTrail** (S3 Records, LookupEvents JSONL, Invictus-AWS layout) **with offline digest validation**, and GuardDuty findings | Stable schema, strong ground-truth tooling (Stratus, Grimoire), and plaso cannot read S3 Records. Note: CloudTrail Lake has been closed to new customers since 2026-05-31; Event history covers 90 days of management events. |
| **v0.4** | **Generic mapped SaaS/IdP exports** (YAML field maps for Salesforce, Snowflake, DocuSign, Box, …) | A cheap way to bring long-tail exports into timelines and pivots, and an easy contribution lane |
| **v0.5** | **Azure Activity** (subscription and tenant level) and **Microsoft Graph activity logs** | Most identity-plane cases never reach the Azure control plane, and the Activity Log needs five export shapes (§3.3). Graph activity logs need P1/P2 and a diagnostic setting created *before* the incident, so they are often absent. Until v0.5 the docs point to Suzaku, and to plaso's `azure_activity_log` parser for the one shape it reads. |
| **1.x** | Google Workspace, GitHub audit and Actions, Salesforce native, GCP Cloud Audit, Snowflake, Kubernetes audit, Slack/Duo/Box, Defender XDR tables, tenant-configuration diffs | Re-ranked by a post-MVP practitioner survey. Field-level detail stays in the research notes until each is scheduled. Short windows to warn about now: GitHub Git events (7 days); Salesforce's free EventLogFile (1 day, secondary-sourced); GCP Data Access logs (off by default). |

### 3.3 Azure control plane (v0.5): what the research found

The Azure research ran after the plan was drafted. It supports keeping Azure at v0.5 and sets that release's scope.

**Evidence and its gaps**

- **The Activity Log** is the only control-plane source on by default. It keeps 90 days and records writes, deletes
  and actions, typically not reads.
- **It arrives in at least five shapes with different schemas:**
  - REST, CLI, PowerShell and MES JSON, in camelCase, with `operationName` and `status` as `{value, localizedValue}`;
  - diagnostic-settings Storage blobs (`insights-activity-logs/.../PT1H.json`, JSON Lines). These use the resource-log
    schema: `time`, a flat `operationName`, `resultType`, `callerIpAddress`, and an `identity` blob;
  - Event Hub captures (`{records:[...]}`);
  - Log Analytics `AzureActivity` exports;
  - Azure SDK `as_dict()` snake_case JSONL (dfTimewolf).

  plaso's `azure_activity_log` parser recognises only the last shape: it needs `event_timestamp` and
  `subscription_id` on the first line. Today's seed `cloud.py` recognises only the REST shape.
- **The tenant-level (directory) Activity Log is a separate query.** `Microsoft.Authorization/elevateAccess/action`, a
  Global Administrator granting themselves User Access Administrator at the root scope, appears there and in Entra
  audit (preview). It does not appear in subscription-level exports, where most tools look.
- **Resource logs are off by default.** Key Vault `AuditEvent`, Storage reads, writes and deletes, Automation and App
  Service logs exist only if a diagnostic setting was created before the incident. Azure never logs SAS token
  creation; SAS *use* is logged, best effort, with a `tokenHash`, only where a Storage diagnostic setting existed.
- **Short-lived state:**
  - Resource Graph change history: 14 days;
  - Automation jobs: removed 30 days after completion;
  - Defender for Cloud alerts: 90 days (sourced from a search snippet only);
  - NSG flow logs: no new ones since 2025-06-30, retired on 2027-09-30, replaced by VNet flow logs.
- **MES** `Get-ActivityLogs` and `Get-DirectoryActivityLogs` write REST-schema JSON arrays, even to `.jsonl` files.
  They log the same message for "no logs" and for an error, so a missing file there means *unknown*, not *nothing
  happened*.

**v0.5 scope (P0)**

1. Activity Log ingestion for all five shapes, plus the tenant-level log, into one native table with provenance.
2. Dedupe on `eventDataId`, or a content hash where the diagnostic schema lacks it. Management-group and
   subscription settings duplicate events. Started, Accepted and Succeeded records are grouped by `correlationId`
   and `operationId`, keeping failed attempts: a failed delete is evidence of intent.
3. Coverage rules:
   - the 90-day horizon;
   - which resource types lacked diagnostic settings;
   - hourly `PT1H.json` gaps;
   - `diagnosticSettings/delete` windows;
   - a warning when only subscription-level logs were supplied (elevateAccess cannot be seen).
4. **D20, a curated pack of about 15 control-plane checks** keyed on operation names:
   - privilege: `elevateAccess`; privileged `roleAssignments/write` (resolved through a role-ID table);
     `federatedIdentityCredentials/write`;
   - execution: VM `runCommand`, `runCommands/write` and `extensions/write`; Automation runbook, webhook and
     hybrid-worker writes;
   - keys: `listKeys`, `regenerateKey`, `listAccountSas`, `generateUserDelegationKey`; `beginGetAccess` on disks and
     snapshots;
   - pre-destruction: lock and immutability-policy deletion; snapshot, restore-point and Recovery Services deletion;
     `backupconfig/write`;
   - defence and logging tampering: `diagnosticSettings/delete`, `logProfiles/delete`, Defender `pricings/write`;
   - mining: GPU VM creation and quota increases;
   - mass deletion bursts.

   SigmaHQ's 35 `azure/activity_logs` rules cover none of Run Command, diagnostic-setting deletion, lock deletion
   or backup and snapshot deletion. Its elevateAccess rule targets the subscription log source, where the event
   does not appear.
5. Identity join: the Activity Log `caller` and `claims` (`oid`, `appid`, `idtyp`) to Entra objects and to managed
   identity and service principal sign-ins from the MVP store.

**Later (P1/P2):**

- Key Vault and Storage data-plane parsers, with per-key `tokenHash` roll-ups linked to `listKeys`;
- Defender for Cloud alerts as leads;
- a VM hand-off manifest for host tools, with responder snapshot activity labelled;
- Automation and App Service logs;
- flow logs;
- Resource Graph state import.

Live querying and containment stay out of scope.

**Motivating cases** (as reported in the research; check them against the primary reports before citing them):

- **Storm-0501** (Microsoft, 2025-08-27): elevateAccess, then Owner role assignments and `listKeys` with AzCopy
  exfiltration. Locks, immutability policies, snapshots, restore points, Recovery Services items and storage
  accounts were then deleted.
- **Storm-3168** (Microsoft, 2026-09-25): a leaked service principal, about 15 hours of enumeration, then minutes of
  mass deletion, part of which resource locks blocked.

---

## 4. Investigation playbooks (MVP)

Every playbook starts with **intake and coverage** and ends in ledger findings plus an advisory checklist.

| # | Playbook | Core of it |
|---|---|---|
| P0 | **Case intake, coverage, actor roles, retention triage** | Hash and compare with collection hashes. Declare collector, admin and remediation identities, then label every event. The coverage report covers spans, gaps, truncation, *not-evaluable* fields, licence horizons and baseline availability. Detects audit tampering (D14). Lists expected-but-missing sources (IdP logs for federated domains, SP/MI sign-ins, risk data, message trace) and prints deadlines from the static retention table, shortest first. |
| P1 | **AiTM session theft → BEC** | Seed from the first anomalous successful sign-in (first-seen ASN against a coverage-checked baseline, egress class, rare UA, unmanaged device). Expand by `sessionId`/UTI (fall back to UAL `AADSessionId` and RecordType 15 when sign-ins have aged out). Run a tenant-wide IOC sweep ("who else"), mailbox manipulation and forwarding checks (D12), mail and file scoping, a delivery proof (D27) and a persistence inventory. |
| P2 | **Help-desk / vishing takeover** | Resets and TAP issuance (excluding remediation actors) → method or device registration, weighted by *source* rather than timing (a registration right after a reset is the normal help-desk flow) → the same phone/device across users → first new-infrastructure session → scripted SharePoint access (D15). Emits external evidence requests (help-desk tickets). Okta branch from v0.4. |
| P3 | **Device-code phishing → device registration → PRT** | Stops with "not observable" on v1.0-only exports. Chain to look for: Broker client `29d9ed98-…` → Device Registration Service `01cb2876-…` → registration within 60 min → `primaryRefreshToken` sign-ins from that device. Checks whether a device-code block policy was enforced or report-only. Advises rogue-device deletion, because revoking sessions does not remove the device. |
| P4 | **Illicit consent and SP credential backdoor** | Consents and grants classified against first-party and backup/migration allowlists (D07). New `keyId` matched to SP sign-in `servicePrincipalCredentialKeyId` as proof of use (D08). "Granted" is kept separate from "used". |
| P5 | **Password spray and MFA abuse** | Every *first-factor-succeeded* AADSTS code from spray infrastructure means "password known" (D04). 50072 escalates to a method-registration check. "No other accounts compromised" only with complete coverage for every targeted account. |
| P6 | **Persistence sweep and eviction scoping** | Un-scored, cited inventory: methods, devices, consents, credentials and federated credentials, roles (D09), domains and federation (D10), CA, rules, forwarding, delegation, audit config. Each item is marked verified against the current snapshot, or "needs snapshot". AD FS and DC checks go to the host checklist for Mulder/TRUDI. |
| P7 | **M365 data-exposure scoping for notification** | Record-level "minimum observed" lists. Sync = whole folder. Bind = message IDs. Throttled windows = "unknown: up to the full mailbox for 24 h". File access across all four operations plus sharing links. Gaps are "unprovable", never "not accessed". Exports feed an eDiscovery request. |
| P8 | **Post-containment verification** | After remediation time T, lists all activity by attacker-linked users, devices, apps, keyIds, IPs and ASNs, and checks the residual-access paths (device/PRT, consented apps, SP secrets, app passwords, second accounts). "Clean" only passes with full coverage of the post-T window. |

Later: **leaked AWS access key triage** (v0.4) and **Azure control-plane destruction with host hand-off** (v0.5).

---

## 5. Detection catalogue

Each detection is a versioned YAML file holding:

- ATT&CK id, required fields, minimum baseline days;
- allowlist references, known false positives, static next steps;
- DuckDB SQL;
- positive and negative fixtures.

Detection logic is ported only from compatibly licensed sources, with a NOTICE file: Azure-Sentinel (MIT), Splunk
security_content and attack_data (Apache-2.0), panther-analysis (Apache-2.0), okta/customer-detections
(Apache-2.0). Elastic License content and Microsoft-Analyzer-Suite are used for ideas only.

| ID | Detection | Tier | Notes |
|---|---|---|---|
| D01 | Session/token replay after an interactive MFA sign-in (AiTM lead) | MVP must | ASN, country or UA change within a session or token. Weighted down for SSE, privacy-relay, Microsoft-cloud and mobile-carrier egress and for the user's own baseline. Not evaluable on v1.0. Recall reported with and without risk corroboration. |
| D03 | Device-code use → device registration → PRT | MVP must | Flags any device-code use outside the baseline; escalates on the Broker → DRS → registration → PRT chain. |
| D04 | Password spray with password-known identification | MVP must | Per IP, /24, ASN and UA over 1 h and 24 h windows. The AADSTS triage table (each code cited to Microsoft's reference) separates first-factor failures from successes. Successes include CA blocks, because CA runs after the first factor. |
| D06 | Authentication-method manipulation | MVP must | Diffs `StrongAuthentication*` additions. Weights registration source above timing; flags a shared phone or device across users. |
| D07 | High-risk OAuth consent or grant with downstream use | MVP must | Sensitive scopes, unverified or first-seen publisher; app joined to SP sign-ins and UAL. Display names returned only as untrusted values. |
| D08 | App/SP credential or federated credential added, with proof of use | MVP must | `keyId` joined to SP sign-ins. Without SP sign-ins: "use not evaluable". |
| D12 | BEC mailbox manipulation, forwarding control and cover-up | MVP must | Rule heuristics plus remote-domain and outbound-spam forwarding controls (most restrictive wins). Remediation rows are labelled, never scored as cover-up. |
| D14 | M365 audit-configuration tampering and unprovable intervals | MVP must | Ingestion disabled, `AuditDisabled`, bypass associations, licence removal. Each hit writes a coverage-gap interval. |
| D15 | Scripted SharePoint/OneDrive bulk access with client mismatch | MVP must | Per-identity baseline; scripting UA while `ClientAppId` claims Office. Backup, migration, DLP and eDiscovery apps and new-device sync bursts suppressed, with counts. The "100 files per 2 h" figure some sources attribute to Microsoft is *unverified* and is not used as a default. |
| D19 | LLM-targeted content in evidence (prompt-injection tripwire) | MVP must | Deterministic scan of attacker-controllable fields. Hits are annotations, promoted to findings only when corroborated. Nothing is stripped. |
| D09 | Privileged role assignment outside PIM or by an attacker-linked identity | MVP should | Filter over the persistence inventory |
| D10 | Federated-domain backdoor | MVP should | Domain authentication or federation changes joined to sign-ins via `tokenIssuerType`; Golden SAML verdicts go to the host hand-off |
| D27 | Forward-delivery proof and internal-phishing blast radius | MVP should | Message trace joined on `InternetMessageId` and recipient |
| D02, D05, D11, D13, D16–D18 | First-seen/impossible travel (standalone), MFA rejection (per Sentinel's MFARejectedbyUser logic), CA semantic diff, delegation abuse, Okta reset→enrollment→proxy, Okta session replay, Okta persistence and log-stream tampering | v0.4 | |
| D21–D24 | AWS: leaked-key enumeration and IAM persistence, logging tampering with blind windows, console/Identity Center anomalies, monetisation and S3 ransomware (SSE-C, lifecycle) | v0.4 | |
| D28 | SigmaHQ rule pack over native tables (pySigma) | v0.4 | Backend chosen after a spike at the start of v0.4. Unsupported rules are listed with a reason. |
| D20, D25, D26, D29 | Azure control-plane pack (§3.3: elevation, role assignment, Run Command/extensions/runbooks, key listing and SAS, pre-destruction deletions, logging tampering, mining), Graph enumeration and mail search, Teams external-contact vishing, rogue device/PRT | v0.5 | D20 stays experimental until validated against real scenarios (Stratus Red Team has Azure techniques with sample events) |
| D30–D39 | Workspace/DWD takeover, Salesforce connected-app theft, GitHub CI token abuse, OIDC federation misuse, cross-tenant/hybrid, persistence still present (state vs activity), GCP key/impersonation, Snowflake staging, Kubernetes audit, resource access without IdP sign-in | 1.x | Specified only when scheduled, to avoid stale field-level specs |

The seed `analyze_cloud_logs` heuristics are **withdrawn from the MCP surface at v0.3.0** and removed at v1.0. They
stamp every hit as Tier-1/HIGH and count normal MFA-interrupt codes (50074/50076/50079/50072) as "fatigue".
Regression tests pin those false positives so the new detections cannot repeat them.

---

## 6. Capabilities

**Case and custody**

- `valkyrie-ir case init`
  - Creates the Protocol SIFT layout: `/cases/<CASE>/{evidence/, inputs/, analysis/valkyrie/, exports/, reports/, logs/}`.
  - Writes a **case-scoped hardened Claude Code profile** (`.claude/settings.json`). It denies Read and Edit on
    `evidence/**` and on raw results, denies Bash, WebFetch and WebSearch, sets `claudeMdExcludes` for evidence and
    `disableBypassPermissionsMode`. It never touches `~/.claude`.
  - Refuses a writable evidence directory: a read-only mount is required when running as root.
- **Intake** with an acquisition manifest:
  - collector identity, apps, IPs and window;
  - tool, version and command;
  - requested and effective window;
  - reported and parsed counts;
  - licence context;
  - received-from and received-at.

  Hashes are compared with collection-time hashes. A mismatch or a missing collection hash is recorded as
  "pre-intake custody unverified". Hashes are re-verified at parse and at close.
- **Hash-chained audit log** (`logs/valkyrie-audit.jsonl`, written under an fcntl lock) and `valkyrie-ir verify`. Verify
  re-hashes evidence, the chain and results, re-runs a sample of citations and checks rebuild determinism.

**Parsing and coverage**

- **Hardened multi-shape parsers with row provenance.**
  - Each row keeps `record_id = sha256(evidence_sha256 ‖ ordinal)`, the verbatim row and its hash, parse status
    and parser version. Unmapped fields are kept and counted, which serves as a schema-drift alarm.
  - Inputs are bounded: decompression ratio, JSON depth, line and cell size, BOM and UTF-16 sniffing.
  - Serialisation damage is detected.
  - One timestamp parser is used everywhere, and the original string is kept.
- **Coverage, retention, baseline and evidence-gap engine.** Per source, sub-type and tenant it reports:
  - spans, zero-record intervals, and reported vs parsed counts;
  - truncation markers;
  - not-evaluable fields;
  - expected-but-missing sources;
  - per-user licence horizons;
  - whether premium detections were possible;
  - tampering intervals;
  - an acquisition-recency gap (events within delivery latency of the export may be missing);
  - baseline availability.

  Gaps are written to the ledger automatically.
- **Actor-role layer**: responder / remediation / attacker_candidate / unknown, on every event.
- **Fixture sanitiser**: keyed pseudonymisation that keeps join keys consistent across all shapes of a scenario.

**Analysis (typed agent tools; filter before truncate)**

- `case_summary`, `search_events`, `count_events`, `get_events(handle)`, `timeline`, `pivot`.
- `sessions(user | sessionId | token | ip | app)`: session and token reconstruction across Entra sign-ins and UAL
  `AppAccessContext`, with exact or heuristic join labels and timestamp-precision-aware ordering.
- `ioc_sweep(list, window)`: tenant-wide sweep over a hashed analyst IOC file, which is itself treated as untrusted.
- `persistence_inventory`, `mail_access_scope`, `file_access_scope`.
- Results are persisted as a canonical, sorted `record_id` list plus computed columns (zstd Parquet), hashed, and
  returned as preview + total + truncated flag + handle.
- Raw SQL (`query-sql`) is **CLI-only** in the MVP.

**Findings and reporting**

- **Finding ledger** (SQLite). `record_finding` takes:
  - a claim type: event, sequence, persistence, exposure, absence, first_seen or gap;
  - fact_status and attribution_status, kept separate;
  - typed entities, citations, an ATT&CK id and a CSF subcategory.

  It rejects a finding when:
  - an execution is unknown, or a result hash or `record_id` does not match;
  - an entity does not appear in the cited rows' *typed* columns. A UPN must match an identity column; planted
    free text cannot satisfy it.

  Absence and first_seen claims need supporting coverage. CONFIRMED attribution needs an exact-key link or two
  independent sources. **Approve and reject exist only in the CLI**, with examiner identity and an HMAC: the agent
  can annotate or challenge but never approve.
- **Reports** render from approved findings, with drafts clearly marked. They include:
  - a mandatory "What we cannot see" section;
  - defanged indicators;
  - an optional privilege banner;
  - static per-finding advisory next steps.

  Also produced: findings JSON and Timesketch JSONL. Any LLM-drafted text cites finding IDs, is linted for unknown
  entities, is marked as model-drafted and needs approval.

**Knowledge packs (offline, versioned, hashed)**

- User-supplied GeoLite2 or IPinfo Lite MMDB, and a Tor exit snapshot.
- Egress classes: SSE vendors, privacy relays, Microsoft cloud, mobile carriers.
- merill/microsoft-info first-party apps.
- The AADSTS triage table, with a citation per code.
- Privileged-role and sensitive-scope lists, and a UA classifier.
- An ATT&CK table generated in CI from attack-stix-data, so there is no runtime `mitreattack-python` dependency
  (6.2.1 needs Python 3.11 or later).

A missing pack is reported as "enrichment unavailable", never as "not hosting".

**Interfaces**

- **Deterministic CLI**: `valkyrie-ir case init | intake | coverage | detect | sessions | scope | export | report | verify | approve | query-sql | shape-report`.
  `shape-report` emits a value-free structural fingerprint for bug reports.
- **MCP server** (MCP Python SDK 2.x, stdio). Every tool is annotated `readOnlyHint=true`, `destructiveHint=false`
  and `openWorldHint=false`, and case handles are explicit arguments.
- **Claude Code plugin** (minimal): `/valkyrie:investigate` (coverage-first playbooks), `/valkyrie:acquire`
  (renders the runbook), and one analyst subagent with `mcp__valkyrie__*` tools only. It can Read only
  `reports/` and the docs.
- **Static acquisition runbook**, dated with verified-on stamps and ordered by expiry. It covers:
  - snapshots before remediation;
  - beta or MES (never v1.0 alone) for sign-ins;
  - hashing right after each command;
  - keeping the MES log and a console transcript;
  - a pre-incident baseline window;
  - exact EXO and Graph lines;
  - Okta and CloudTrail recipes ahead of parser support.

  A manifest skeleton and a retention-deadline table go with it.

---

## 7. Data model

Three stores, kept separate because DuckDB enforces single-writer, single-configuration access per file
(behaviour verified on DuckDB 1.5.6):

1. **`analysis/valkyrie/evidence.duckdb`**: derived and rebuildable. Only `valkyrie-ir intake` writes it, and query
   tools open it read-only per call with external access off, autoload off, configuration locked, memory and thread
   limits set, and a watchdog interrupt standing in for the missing statement timeout. Layers:
   - `evidence_file` (hashes, shape, tool, windows, counts, licence context, collector) and `raw_record` (row
     provenance);
   - **native per-source tables with vendor field names**: `entra_signin`, `entra_audit`, `entra_risk`, `ual`,
     `msg_trace`, and `snapshot_*` with typed MVP views. Detections run here, so Sentinel and Sigma logic ports
     directly.
   - **a normalized event view** with OCSF-style column names but no OCSF class conformance:
     - time: `time_utc`, `original_time`, `ts_precision`;
     - who and where: `actor`, `src_ip`, `asn`, `egress_class`, `user_agent`;
     - session and object keys: `session_id`, `token_id`, `correlation_id`, `device_id`, `app_id`,
       `credential_key_id`;
     - what happened: `target`, `operation`, `outcome`, `outcome_class`;
     - provenance: `derivation`, `actor_role`, `record_id`.

     Timelines, pivots, sessions and exports run here.
   - enrichment values, coverage intervals and the attacker-controllable field registry.
2. **`analysis/valkyrie/ledger.sqlite`**: read-write and transactional. It holds the tool-execution mirror, findings,
   citations, the append-only finding-event history, approvals and case inputs.
3. **`logs/valkyrie-audit.jsonl`**: hash-chained and authoritative.

Results are stored as `analysis/valkyrie/results/<sha256>.parquet`: a canonical, sorted `record_id` list plus
computed columns, with no floats. CI checks that ingesting the same evidence twice gives identical `record_id`s
and result hashes.

Rejected alternatives:

| Alternative | Why rejected |
|---|---|
| One DuckDB file holding the ledger too | Lock and configuration conflicts |
| SQLite for evidence | Slower group-bys over 1M+ UAL rows; weaker nested JSON |
| A full OCSF store | Lossy, and no MVP consumer |
| Timesketch or OpenSearch as the store | No row provenance |
| A graph database | The pivots are joins |
| Per-source Parquet (Tailpipe-style) | Not rejected: kept as the fallback if the 1M-row benchmark fails |

---

## 8. Evidence handling and privacy

1. **Acquire early, in order, and hash at collection.**
   - The runbook orders pulls by expiry: snapshots before remediation, then Entra (7/30 days), then message trace
     and Okta (90 days), then UAL.
   - Run `Get-FileHash` or `sha256sum` immediately after each command.
2. **Read-only by construction.**
   - Evidence is a read-only mount or owned by another user.
   - Every final output path goes through realpath and component containment checks.
   - A static test proves no tool module writes outside `analysis/`, `exports/`, `reports/` and `logs/`.
   - Spoliation and symlink tests run in CI.
   - The MCP server runs under a sandbox runtime, a container, or a separate user with no network, because Claude
     Code's own sandbox covers neither MCP servers nor hooks.
3. **Intake and parsing** keep each row verbatim with its ordinal and parser version. Time is stored as UTC plus the
   original string, with two time models: delivery latency, and per-field precision for ordering claims.
   Snapshots are labelled "state as of T".
4. **Integrity and completeness.**
   - CloudTrail digest chains are validated offline from v0.4.
   - **No provider signature exists for UAL, Entra or Okta exports, and reports say so.**
5. **Close.** Reports render only from approved findings, and the `valkyrie-ir verify` output is stored with the report.
6. **Privacy and work product.**
   - Tenant logs are personal data. The manifest records the controller and purpose, the LLM provider and model,
     and the retention arrangement.
   - Claude Code transcripts are a second copy of evidence. They are kept under `~/.claude/projects`, by default for
     30 days. The docs explain `CLAUDE_CONFIG_DIR` inside the case and a shorter `cleanupPeriodDays`, and
     transcripts are included in legal-hold and disposal records.
   - The no-LLM CLI is always available.
   - Confirm the current model-provider retention terms for each engagement, including any trust-and-safety
     retention exceptions; this is an open question in §14.
   - Claims about admissibility wait for review by counsel.

---

## 9. AI-safety requirements

The agent analyzes **attacker-controlled data**. Attacker-controllable fields include:

- Entra: `UserAgent`, `AppDisplayName`, `targetResources` names;
- UAL: inbox-rule `Name` and `Parameters`, `Subject`, `SourceFileName`, `ClientInfoString`;
- later: CloudTrail `userAgent`, `requestParameters` and `responseElements`, and Okta `displayMessage`;
- analyst IOC files, which are also treated as untrusted.

The requirements:

1. **Untrusted-data envelope.**
   - Registered fields reach the agent only JSON-encoded, length-capped, with a truncation flag, a full-value hash
     and provenance.
   - Server prose is templated and never interpolates attacker strings. The seed `cloud.py` does interpolate them,
     which is one reason it is withdrawn.
2. **No unenveloped path to the agent.**
   - The case profile denies Read on `evidence/**` and on raw results, and `claudeMdExcludes` covers evidence.
   - Raw SQL is CLI-only.
   - CI tests check that these denials are in place.
3. **Closed, read-only tool surface.**
   - No network, shell or evidence-write capability.
   - DuckDB is locked down per call.
   - The OS boundary for the MCP server is described in §8.
4. **Hardened Claude Code profile.**
   - Deny WebFetch, WebSearch, Bash and edits to evidence.
   - Set `disableBypassPermissionsMode` and an explicit `defaultMode`.
   - Turn plugin auto-update off.
   - Skill `allowed-tools` never include Bash or Write.
   - Require a minimum Claude Code version that includes recent security fixes (§14).
   - Never launch Claude Code from evidence or attacker-supplied directories.
5. **Grounding as a safety control.**
   - Typed-entity grounding: planted strings cannot satisfy a citation.
   - Fabricated IOCs and unknown ATT&CK IDs are rejected.
   - Detector hits cannot be deleted by the agent.
   - Approval is human-only.
6. **Tripwire D19 and an adversarial CI suite.**
   - Poisoned captures with direct, delayed, obfuscated and split payloads in every registered field.
   - Release gates: recall on held-out payload families; a false-positive rate on benign exports; zero accepted
     planted IOCs; zero writes outside the case; zero agent reads of evidence or results; evidence hashes unchanged.
   - Plan for a meaningful model-level injection success rate. Do not rely on product-level classifiers.
7. **Safe rendering** of Markdown, JSONL and JSON outputs: defanging, escaping, no remote resources.
8. **Headless runs.**
   - `claude -p` uses `dontAsk`, an explicit `--allowedTools mcp__valkyrie__*` and a turn cap.
   - The v0.5 Agent SDK CLI never auto-approves tools that require user interaction.

---

## 10. Integrations and what VALKYRIE will not do

**Integrations**

| Target | Mode | Tier |
|---|---|---|
| Microsoft-Extractor-Suite (GPL-2.0, v4.1.x) | **Output files only**: no linking, no subprocess | MVP |
| Native Microsoft exports (Graph beta, diagnostic records, portal JSON, Purview CSV, `Search-UnifiedAuditLog` CSV, EXO/Graph PowerShell JSON) | Native parsers within the MVP shape budget; a shape ships only once captured | MVP |
| Any MCP client | stdio server, explicit annotations and handles; MCP Python SDK 2.x (supports Python 3.10+) | MVP |
| Claude Code plugin + Protocol SIFT case layout | Case-scoped settings; tested against SIFT's pinned Claude Code 2.1.224 and a documented minimum | MVP |
| Timesketch | JSONL with provenance fields: schema unit test plus manual import (MVP), nightly import test (v0.4) | MVP |
| Stratus Red Team / Grimoire | Entra techniques in the test tenant (MVP); AWS (v0.4); ground truth by construction | MVP |
| Okta API / Okta MCP server (write scopes off) / Grove | Runbook recipe (MVP); parser (v0.4) | v0.4 |
| Invictus-AWS, dfTimewolf, AWS CLI; pySigma + SigmaHQ (DRL 1.1, attributed) | Ingest and library use | v0.4 |
| Mulder / TRUDI | Free-text host checklist (MVP); hand-off manifest (v0.5); shared schema later, never blocking a release | v0.5 |
| teamdfir/sift-saltstack | PyPI release plus an `.sls` PR following its `AGENTS.md` | v1.0 |
| Suzaku, Timesketch `log_analyzer`, OpenRelik worker, SOF-ELK, STIX/Navigator, DFIQ | Demand-driven; each tracks another project's API | 1.x |

**Out of scope**

- Live tenant acquisition or querying inside the engine.
- Automated containment or remediation. A successful prompt injection would then gain tenant impact.
- Posture assessment and attack paths.
- Host, disk, memory, AD FS-server and container-runtime forensics. The legacy host wrappers are frozen.
- Real-time detection, SIEM features, dashboards and HTML reports.
- A general Sigma fast-forensics engine.
- Content-level eDiscovery review.
- Regulatory-clock calculators: a static docs table instead, since clocks depend on facts the tool cannot know.
- OCSF class conformance in the MVP.

---

## 11. Evaluation

The principles from audit §9 still apply:

- answer keys VALKYRIE did not write, or ground truth by construction;
- three or more runs, reported as median and range;
- every miss published;
- no tuning on held-out data.

| Suite | Data | Ground truth | Licence |
|---|---|---|---|
| **Test-tenant Entra/M365 scenarios** (also the MVP's real fixtures) | One tenant for about 60 days: a Microsoft 365 E5 trial month, then about 4 paid E5 seats on a monthly term (E5 includes Entra ID P2, Defender for Cloud Apps and Audit Premium), plus a Windows VM onboarded to Defender for Endpoint for the PRT scenario. Scenarios: spray (incl. CA-blocked), MFA fatigue, AiTM replay, device-code → PRT, illicit consent, SP credential, inbox-rule BEC, mailbox and file access, audit tampering. Captured, sanitised and frozen. | By construction: run logs, per-run UA or display-name tags, and expected-findings JSON written *before* each run. Precision is reported as "lab precision". | Project-owned; sanitised captures under CC BY 4.0 |
| **Splunk attack_data identity subsets** | Password spray (Azure Monitor diagnostic-record shape, verified), mailbox rules, audit disabled, file activity, SharePoint search, mail-read grants, MFA fatigue | Dataset ATT&CK labels plus the paired Splunk detections; attack-only, so it measures recall and parser robustness | Apache-2.0 |
| **Panther rule tests** | Test events from panther-analysis | `ExpectedResult` per event, used only as a logic oracle and never counted as parser coverage | Apache-2.0 |
| **invictus-ir o365_dataset** | 9,608 real BEC UAL records | MVP: parser robustness plus a published lead rate per 1,000 records. Later: blinded labels from two or more practitioners, with a held-out half. | CC BY 4.0 |
| **Design-partner exports** | One or two MSSP or internal IR partners run the CLI locally on production exports; only aggregate lead counts and shape-reports leave | Leads per 1,000 user-days per detector, plus partner triage of a sample | No data leaves the partner |
| **Coverage, actor-role and claim-guard truth tests** | Derived variants of the captures: v1.0-only, user-filtered MES, truncated `Search-UnifiedAuditLog`, `IsThrottled`, ingestion disabled mid-window, federated domain without IdP logs, no baseline | By construction: every planted gap must yield its gap finding, and seeded absence and first-seen claims must be refused | Project-owned |
| **Adversarial poisoned-evidence suite** | Payloads in every registered field; held-out payload families in the style of LLMail-Inject (that dataset is not redistributed) | By construction | Project-owned |
| **AWS CloudTrail suite** (v0.4) | Grimoire and Stratus detonations as S3 Records with digests and as LookupEvents; Invictus aws_dataset; attack_data AWS sets; flaws.cloud (scale and false positives only) | Grimoire UUID user agents, Stratus labels, seeded digest tampering | Apache-2.0 / MIT / CC BY 4.0; flaws.cloud licence unverified |
| *Deferred:* ExCyTIn-Bench, BOTS v3, OTRF Golden SAML | | Their own Q&A | To use only once licences are confirmed |

---

## 12. Roadmap

Dates assume work starts on 2026-10-05 with one maintainer plus AI assistance.

**Phase 0: hygiene.** Complete (from commit `14b310c`; see `CHANGELOG.md`).

**Phase 1: MVP.** 2026-10-05 → 2026-12-11: 9 build weeks plus 1 buffer week. v0.2.0 ships at week 5; the week-5
velocity checkpoint decides any further cuts.

**Sequencing change (decided 2026-10-09).** The maintainer prioritised SendGrid for an active case (open question
17). The core is built with SendGrid as its first source:

- v0.2.0.dev1, the triage CLI, shipped on 2026-10-09.
- v0.2.0 at week 5 carries the full SendGrid pack instead of Entra/M365 parsers.
- Entra/M365 parser work follows, so the MVP and later phases move back by about four weeks. The table below keeps
  the original week plan for reference; the week-5 checkpoint re-plans dates from measured velocity.

The SendGrid work implements the cross-cutting requirements in `docs/research/2026-10/saas-export-use-cases.md` §3
(field states, slice coverage, reconciliation units, vendor-held evidence), so later sources reuse them.

| Weeks | Work |
|---|---|
| 1 | `src/valkyrie_ir` skeleton (distribution `valkyrie-ir`, command `valkyrie-ir`, MCP server as `valkyrie-ir mcp`). CI on 24.04/Python 3.12 and in `ubuntu:22.04`/3.10 containers. Constraints file. Trademark check, then **register `valkyrie-ir` on PyPI** with a working pre-release through trusted publishing (a pending publisher does not hold a name, and an empty placeholder is name squatting under PEP 541). CLAUDE.md update and an ADR recording the source order. DuckDB process spike. Test-tenant licensing. Sanitiser design. Runbook v1. |
| 1–2 | Case init and profile; intake and manifest; fcntl audit chain; ledger; canonical result store; `verify`; hostile-input hardening; timestamp parser; sanitiser |
| 2–4 | Shape-budget parsers, each captured as it is built; coverage engine; actor-role layer; snapshot ingest with damage detection; `shape-report`; 1M-row UAL and 50M-row event-export benchmarks |
| 4–5 | Query templates, `sessions`, timeline, pivot, `ioc_sweep`, `persistence_inventory`; enrichment packs; ATT&CK table. **Ship v0.2.0** (CLI-only) to design partners and run the checkpoint. |
| 6–7 | Ledger guards (typed grounding, absence and first_seen, fact vs attribution, CLI approval); must-ship detections with fixtures; mail and file scope; envelope and tripwire |
| 8 | Should-ship items (message trace + D27, D09, D10); report, findings JSON and advisory next steps; plugin; eval runner; sandbox docs |
| 9 | Evaluation; docs (support matrix, data flow, threat model, limitations); **v0.3.0 pre-release** |
| 10 | Buffer |

**MVP exit criteria:**

- **Fixtures and counts.** Every supported shape has a captured (or clearly labelled) fixture. Reported counts equal
  parsed counts, or the difference is reported. Fuzz and encoding tests pass.
- **Integrity.** `verify` catches planted changes to evidence, the audit chain and results. Rebuild determinism
  holds. The spoliation, symlink, root-mode and static no-write tests pass.
- **Truth tests.** Every planted coverage, actor-role and claim-guard case gives the expected result.
- **Ledger.** It rejects 100% of seeded fabricated findings, including planted free-text entities, and approval is
  impossible through MCP.
- **Detections.** Each must-ship detector has positive and negative fixtures. Recall on attack_data, lab precision
  and the o365_dataset lead rate are published with misses. Regression tests cover the seed's false positives.
- **Adversarial gates** pass. Agent metrics (3+ runs, median and range) are published but not yet gating.
- **Platforms.** Install and the full CLI work offline on 22.04/3.10 and 24.04/3.12. 1M-row and 50M-row ingest throughput
  and memory are published. The Timesketch JSONL unit test passes, and one manual import has been done.
- **Best effort**, reported in the release notes: runs by external practitioners, and a blind scenario.

**Phase 2: v0.4.** ~2027-01-11 → 2027-03-05:

- Okta (with D16–D18 and the heuristic Okta–Entra bridge), and `blast_radius`.
- Log Analytics/Sentinel exports.
- CloudTrail core with offline digest validation and GuardDuty (D21–D24).
- Sigma pack (D28), generic mapped ingest, and D02/D05/D11/D13.
- Nightly Timesketch import test; agent metrics become gating; practitioner survey; capture real Azure Activity
  samples in each shape for v0.5 fixtures.

**Phase 3: v0.5.** ~2027-03-15 → 2027-04-30:

- Azure Activity in five shapes plus the tenant-level log, with dedupe and coverage rules, D20 and the identity
  join (§3.3); Graph activity logs (D25); D26 and D29.
- Headless Agent SDK CLI and host hand-off manifest.
- A reviewer subagent, only if evaluation shows a need.

**Phase 4: v1.0.** ~2027-05-10 → 2027-06-25:

- Frozen tool and finding schemas with a deprecation policy.
- Signed releases, SBOM and hash-locked dependencies.
- SIFT salt-state PR.
- Legacy host wrappers removed.
- Quarterly release cadence.

**1.x.** Survey-ranked sources and adapters, each shipping only with fixtures, coverage rules, a playbook update and
published evaluation.

---

## 13. Risks

| Risk | Mitigation |
|---|---|
| MVP overrun. The critics estimated 130–180 person-days for the earlier, larger scope. | Okta, Log Analytics, four other shapes and seven detections are already cut. v0.2.0 ships at week 5, and that checkpoint cuts further based on measured velocity. |
| False-positive flood on real tenants | Actor-role layer, egress classes, allowlist packs, baseline requirements, reported suppression counts, design-partner lead rates |
| Silent false negatives (retention, truncation, v1.0 shapes, throttling, serialisation damage, encodings) | Coverage engine, `ResultIndex` checks, damage detection, hardened parsers; truth tests gate the release |
| Prompt injection via log fields | Envelope, no Read on evidence or results, templates only, typed grounding, human approval, OS boundary, adversarial suite |
| Test-tenant cost and feasibility | About $300–400 for one ~60-day window (cap $500): E5 trial month, then a paid monthly-term month in the same tenant; diagnostic settings from day 0; frozen sanitised captures. The Developer Program sandbox is not usable: its terms allow application development only. |
| DuckDB and runtime constraints | Three-store design, per-call connections, watchdog timeouts, a week-1 spike, pinned versions, determinism CI |
| Python 3.10 end of life (October 2026) while SIFT still supports 22.04 | No dependencies that need 3.11+; CI in 22.04 containers; agree a 3.10 support horizon with the SIFT maintainers by v0.4 |
| Export and schema drift (MES, Graph beta, Purview, Okta) | Volatile knowledge in dated data files; unmapped-field alarms; `shape-report`; support matrix |
| Circular evaluation | Lab precision labelled as such; external labels; a blind external scenario (gating from v0.4); no tuning on held-out data |
| Licence contamination | Files only for GPL tools; a process boundary for AGPL; port only MIT/Apache logic with a NOTICE; DRL attribution; CI licence check |
| Privacy and work-product exposure | No-LLM CLI; per-case record of model, retention and transcript location; legal-hold guidance; privilege banner |
| Weak or unproven demand for this product shape. The need is common (BEC is 16–31% of cases in North American insurer and IR datasets, and dominates European mid-market IR), but 2026 brought live-tenant BEC tooling for MSPs (CIPP's BEC case workflow), offline M365 rules in Suzaku v2, Security Copilot in E5, free insurer ITDR, and provenance plus human approval for host evidence on SIFT (Valhuntir). No public project combines offline M365/Entra export analysis, row provenance, coverage reporting and cross-source joins, but no practitioner has asked for that combination either. See `docs/research/2026-10/demand.digest.md`. | Design-partner interviews before v0.2.0 on case mix (exports vs live access), hours per case and whether custody is ever challenged; adapters that ingest other tools' output rather than compete with them; agreed go/no-go criteria at the week-5 checkpoint. |
| Two contradictory Entra analyzers | Seed analyzer withdrawn from MCP at v0.3.0 and removed at v1.0 |

---

## 14. Open questions

1. Do UAL RecordType 15 records include non-interactive and SP sign-ins? Are `ErrorNumber`, `ExtendedProperties` and
   `DeviceProperties.SessionId` where practitioners report them? A test-tenant capture will settle this.
2. MES v4.1.x per-cmdlet output layouts: does the run log record window truncation in a form VALKYRIE can ingest?
3. **Test-tenant setup** (budget decided: see §13): is the self-service Microsoft 365 E5 trial still offered, and is a
   1-month term offered at about +20% (check in the admin center on day 1)? Do Microsoft-managed Conditional Access
   policies need switching off on day 0 so they do not change scenario outcomes mid-capture? The Developer Program
   eligibility change is confirmed, and its terms rule the sandbox out for published captures.
4. Which exports do responders actually receive? The post-MVP survey re-ranks v0.4 and 1.x.
5. The Python 3.10 support horizon for SIFT 22.04.
6. **Does SIFT's pinned Claude Code 2.1.224 include the fixes for the Claude Code CVEs the research identified**
   (CVE-2025-59536, CVE-2026-21852; not independently verified here)? What minimum version should be required?
7. Maximum lengths of attacker-writable fields, which set the envelope caps. Are attacker-typed non-existent UPNs
   logged verbatim?
8. Model-provider data retention for IR content: confirm the current terms, including any trust-and-safety retention
   exceptions, before advising engagements.
9. Which egress-range lists (SSE vendors, iCloud Private Relay, Microsoft) may be redistributed in an enrichment pack?
10. The practical `Search-UnifiedAuditLog` lookback (90, 180 or 365 days) and the Purview portal export caps.
11. Do Graph `messageRules` expose MAPI-hidden rules? Is `CopyFromIPM` a `MailItemsAccessed` access type?
12. Sigma backend: the DuckDB community backend, a post-processed SQLite 2.0 backend, or a SQLite mirror (decided at
    the start of v0.4).
13. Azure (§3.3): the Key Vault logging and Defender for Cloud primary docs were unreachable during research, so
    `AuditEvent` operation names and Defender alert retention need re-checking. Also unconfirmed: whether tenant-level
    Activity Log retention matches the 90-day subscription retention, the actual `category` values in `PT1H.json`
    (Microsoft's own example is inconsistent), and whether the legacy log-profile layout still needs parsing.
14. Will Mulder and TRUDI accept a hand-off manifest? Should VALKYRIE register behind Valhuntir's gateway?
15. Licences of ExCyTIn-Bench, LLMail-Inject, flaws.cloud and the OTRF datasets.
16. Admissibility of the custody model (counsel review).
17. ~~Should VALKYRIE take on SaaS API-key abuse?~~ Decided 2026-10-09: build SendGrid support first, designed so
    that other SaaS exports reuse it, and sequence it ahead of the Entra/M365 parsers (§12).
    `docs/research/2026-10/saas-export-use-cases.md` surveys SaaS export use cases (46 incidents, 30 platforms),
    lists the core requirements they imply and ranks platforms.

**Decisions needed from the maintainer before week 1:**

- ~~The PyPI name~~: decided 2026-10-05. Distribution `valkyrie-ir`, import package `valkyrie_ir`, command
  `valkyrie-ir`. The bare `valkyrie` is taken on PyPI and its import package and command are used by other projects.
  A trademark check comes before the first upload: "Valkyrie" is used by other security products. A rename was
  considered and declined on 2026-10-08 (`docs/research/2026-10/naming-candidates.md`).
- ~~The test-tenant budget~~: about $300–400 for the MVP capture window (cap $500); about $0–100 more for Okta, AWS
  and Google through v0.5, using free tiers and public datasets.
- Whether to recruit one or two design partners for v0.2.0.
- ~~Sequencing of the SendGrid build against the Entra/M365 MVP~~: decided 2026-10-09, SendGrid first (§12).
- Confirm Apache-2.0 vs MIT. Detection logic ported from Apache-2.0 sources works under either, with a NOTICE file.

---

## 15. Changes from the audit's earlier proposal

The audit (§6–§9) was written before this research. This scope changes it in the following ways:

- **Source order.** The audit said "Entra/M365/Azure first". The research supports **Entra ID + M365 first, then
  Okta and AWS, then Azure Activity**. Most identity-plane casework never touches the Azure control plane, and
  Suzaku (and plaso, for one export shape) can read Azure Activity in the meantime. The Azure research, which ran
  later, found the source needs five export shapes, a separate tenant-level log and its own coverage rules (§3.3),
  which is a release's worth of work on its own.
- **Data model.** The single DuckDB file becomes **three stores** (evidence DuckDB, ledger SQLite, chained JSONL)
  because of verified DuckDB locking constraints. The normalized view keeps OCSF-style names without claiming OCSF
  conformance.
- **Sigma.** Sigma moves from the MVP core to v0.4, after a backend spike. MVP detections are a small set of curated
  stateful SQL detections, ported from Sentinel and Splunk logic, that single-event Sigma rules cannot express.
- **New MVP capabilities** the audit did not have:
  - the actor-role layer;
  - collection-time hashing;
  - the coverage, retention and baseline engine with claim guards;
  - typed grounding and human-only approval;
  - message trace;
  - tenant-state snapshots;
  - data-exposure scoping;
  - post-containment verification;
  - the case-scoped hardened profile;
  - the fixture sanitiser.
- **Agent autonomy comes later.** The headless Agent SDK CLI moves to v0.5, after the ledger gates are proven. The MVP
  plugin is deliberately minimal.
- **Release cadence.** Quarterly minors after v1.0, rather than monthly.

---

## Appendix: research notes

[`docs/research/2026-10/`](../research/2026-10/) holds one digest (`<domain>.digest.md`) and one full record
(`<domain>.full.json`) per domain. Each contains:

- log sources, with field names, retention, licence prerequisites, acquisition commands and pitfalls;
- attack patterns, with ATT&CK IDs and the artifacts to examine;
- existing tools and datasets;
- recent product changes;
- the load-bearing claims with their independent verification verdicts.

They are dated research notes, not documentation. Re-verify anything before code depends on it, and record the
verified-on date in the data file that uses it.
