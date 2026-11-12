# Roadmap

VALKYRIE is an offline, evidence-preserving toolkit for incident response and threat-intelligence analysis on
evidence the analyst has already collected: host, endpoint and appliance evidence; logs exported from identity,
cloud, SaaS, AI, and email and messaging services; network and edge device logs; and captures of attacker
infrastructure. Every source shares one core: hashed intake, records that keep their provenance, coverage before
conclusions and a hash-chained audit log, and from v0.3.1 findings that a person approves. One source pack is
available now; every other source is planned, most for a target release and the rest by demand. VALKYRIE is
pre-release. Release dates are targets, re-planned at each release.

## Available now: 0.3.0.dev1

- **The core** in the `valkyrie-ir` command-line tool: case folders, hashing before reading, record provenance, the
  hash-chained audit log and `valkyrie-ir verify` (see [Core platform](#core-platform)).
- **SendGrid** ([Email and messaging](#email-and-messaging)): Email Activity exports in CSV (from the console, the
  API or SendGrid support; plain, `.gz` or `.zip`) or in JSON, Stats API JSON, Email Logs API JSON (searches and
  message details), Event Webhook batches with an offline signature check, and account configuration snapshots with
  the differences between them. They are read into one coverage-first report with a timeline, sources, content,
  outcomes and targeting analysis, a shareable report, and an optional restricted folder for recipient addresses
  and the account's personal data and secrets. See the [SendGrid triage guide](sendgrid-triage.md) and the
  [SendGrid evidence sources](reference/sendgrid-evidence-sources.md).
- **In development for v0.3.0, in this build and not released**: `intake --source ip-intel` (IP intelligence the
  analyst states), `--source m365-ual` (the Unified Audit Log: `Search-UnifiedAuditLog` CSV, Purview portal CSV and
  Management Activity API content), `--source entra-signins` and `--source entra-audit` (Microsoft Graph sign-in and
  directory audit lists, v1.0 and beta), the recognition of Hawk and DFIR-O365RC output, `m365 declare` and
  `m365 inspect`. The Microsoft 365 parsers are built from Microsoft's schema pages and not yet compared with real
  exports.
- **Optional model-assisted enrichment** of a SendGrid case (organization descriptions, sectors, subject translations
  and campaign intent) through the Claude API (default model Claude Sonnet 5.5), Claude on Amazon Bedrock or Google
  Vertex AI in the customer's own cloud account, OpenAI, Gemini, a local OpenAI-compatible server or Claude Code.
  The answers stay in their own report section, labeled "model-generated, unverified".
- **Host-forensics agent**: an MCP server for SIFT tools, the `/investigate` Claude Code skill and evidence-protection
  hooks. These receive security and correctness fixes only. Host forensics in `valkyrie-ir` is the planned host pack
  (see the [Host-forensics track](#host-forensics-track)). See [Host-forensics agent](host-forensics-agent.md).

## Tracks

| Your case | Tracks |
|---|---|
| A sending-platform API key used for phishing, spam or SMS | [Email and messaging](#email-and-messaging) |
| Business email compromise, token theft or a help-desk takeover | [Identity](#identity), [SaaS](#saas), [Email and messaging](#email-and-messaging) |
| Stolen cloud keys, or the victim's account used to run AI models | [Cloud platforms](#cloud-platforms), [AI](#ai) |
| Data theft from Salesforce, GitHub, Snowflake or other SaaS | [SaaS](#saas) |
| A compromised CI pipeline, package or container image | [SaaS](#saas) (developer platforms), [Cloud platforms](#cloud-platforms) (Kubernetes and containers) |
| A compromised Windows, Linux or macOS host, a phone, or a hypervisor | [Host and endpoint](#host-and-endpoint) |
| An exploited VPN, firewall or other edge appliance | [Network and edge](#network-and-edge) |
| An attack run with or against an AI agent | [AI](#ai), [Threat intelligence](#threat-intelligence) |
| An attacker's open directory or exposed server | [Threat intelligence](#threat-intelligence) |
| Notification scoping, an extortion claim, or handing the case to other tools | [Interop and reporting](#interop-and-reporting) |

The **Release** column uses these labels: **Now** is 0.3.0.dev1, the development version of v0.3.0, which holds the content of v0.2.0; **v0.3.0** to **v1.0**
are the releases listed under [Releases](#releases), **v0.3.x** being the first host release, after v0.3.1; **v1.1**
onward are the quarterly 1.x waves; **By demand** means a field map, coverage rules and fixtures, built when a real
export is available and someone asks for the source.

### Core platform

| Capability | What it does | Release |
|---|---|---|
| Case, intake and verification | Case folders, hashing before reading, record provenance, the hash-chained audit log and `verify` | Now |
| Slice manifest and truncation | Each export records its requested window, observed first and last times, row count and the cap in force. Truncation is flagged when the count equals a known cap, when the observed edges fall short of the window, or when a vendor cursor was still open | Now for SendGrid (cap and window edges); every source from v0.3.0, with cursor checks for sources that page with a cursor |
| Field states and field roles | A field is told apart as not in the schema, present but empty, redacted, masked by the reader's role, a vendor placeholder, or populated. Anything not populated is reported as unknown, never as none. Each field map declares the role of every IP address and identity field (actor, recipient or proxy), so a recipient's or a proxy's IP address is never treated as the actor's | v0.3.0 |
| Coverage codes | One code per source, record class, principal set and UTC day: `not_observable`, `not_recording` (caused by `not_enabled_before_incident`, `disabled_in_window` or `license_excludes`), `expired`, `recording_not_established`, `retention_not_established`, `vendor_held_unavailable`, `vendor_held_requested`, `ui_only`, `not_collected`, `capped`, `gap_unexplained` and `covered`. A query that finds nothing in a `covered` day answers `logged_none_found`; over any other day it answers with that day's code. Later: `swept_by_tool_retention` for agent stores (v1.1) and `silenced_by_tamper` for a quiet window from a suspect appliance (v1.2) | v0.3.0 |
| Time model | Each timestamp is kept verbatim, in UTC, with its precision and its role (occurred, recorded or ingested). Local times, missing zones, syslog lines without a year and attacker-controlled clocks are flagged | v0.3.0 |
| Snapshot intake and diff | "State at collection time" records for configuration and inventories, marked "time unknown" where objects carry no timestamp, and the differences between two snapshots | Now for SendGrid configuration; every source from v0.3.0 |
| Findings ledger | Re-checks every citation against the cited records; approval comes only from a human examiner | v0.3.1 |
| Check for text aimed at language models | Runs over every text source, agent transcripts included | v0.3.1, then each new source |
| Third-party tool output | Imports the output of tools the analyst ran, with the tool and version recorded and labeled "stated by analyst, not reproduced" | v0.3.x |
| Generic field-map ingest | YAML field maps for exports that have no dedicated parser | v0.4 |
| Actor model and credential registry | Keeps the initiator, the effective identity, the impersonated target and the acting app apart. One registry of credentials across platforms, keyed by platform, key space and key ID: AWS access keys, GitHub `hashed_token`, OCI key fingerprints, OpenAI and Anthropic key IDs, Bedrock bearer-token use, sending-platform key IDs. Coverage shows, per source, which field identifies the credential and how often it is filled. A join on part of a key is labeled heuristic | v0.3.0 for the Microsoft 365 actors (initiator, effective identity, target and acting app, with identity resolution), pulled forward from v0.4; v0.4 for the rest |
| One timeline | Host, cloud, SaaS, network and agent records on one timeline, joined on IP address and ASN, user identifiers (UPN, SID, Okta ID), device IDs, session and token IDs, `InternetMessageId`, Community ID, file SHA-256, key IDs and agent request IDs. Each join cites the record IDs on both sides | v0.5 |
| Vendor-request and manual-capture intake | A manifest of what was asked of each vendor: scope, dates, format, and the hash of what came back. Screenshots, HTML and PDF captured by hand, with the capture time and the operator's statement | v0.6 |
| Restricted outputs for all sensitive data | Rule 7 of the [Design principles](#design-principles) applied to every source | v0.6 |
| Stable schemas | Frozen record, tool and finding schemas, with a deprecation policy | v1.0 |
| File-tree intake | A folder of files that the analyst extracted from a disk image or copied out of a collection, hashed file by file into a manifest of paths and hashes and labeled with the image or collection it came from as the analyst states it | v1.1 |
| Scale | 10 million host events (milestone M6); mirrored attacker trees of several gigabytes | v0.5, v1.1 |

### Email and messaging

**Sending platforms**

| Source and evidence | What matters most | Release |
|---|---|---|
| SendGrid Email Activity CSV and Stats API JSON | One CSV export holds at most 1,000,000 events; an export at the cap is flagged as truncated | Now |
| SendGrid Email Logs API JSON | The per-request `received` event carries the client IP, user agent, protocol and recipient count | Now |
| SendGrid Event Webhook batches | Exist only if a webhook was configured before the incident; signatures are checked offline where the raw body and headers were kept | Now |
| SendGrid account configuration snapshots | Objects without a timestamp are marked "time unknown" | Now |
| SendGrid activity exports in JSON or JSON Lines (for example support bulk exports) | Read through the column map of the CSV exports | Now |
| Mailgun events | Whether events carry the API key ID is to be confirmed | v0.6 |
| Twilio messaging logs, Monitor events, usage records and Verify attempts (SMS) | Usage records count segments, not messages. No record names the API key, and how API-key actions are attributed is to be confirmed. Verify attempts (`/v2/Attempts`) are read for SMS pumping | v0.6 |
| Brevo transactional events | The `ip` field is the recipient's open or click IP, not the sender's | v0.6 |
| Mailchimp Transactional activity | The activity CSV carries no API key and no client IP | v0.6 |
| Postmark | A Server token is scoped to one server, so attribution can stop at the server | v0.6 |
| Amazon SES | Read through the AWS CloudTrail pack | v0.4 (CloudTrail), v0.6 (sending analyses) |
| Other email and SMS sending platforms | Field maps through generic ingest, with the same sending analyses | By demand |
| DMARC aggregate and failure reports | Count mail for the customer's own From domain outside the platform's caps, if a report address was published before the incident | v1.3 |

Each sending platform, from its release, gets the same sending analyses: volume over time, sending IPs and
credentials, content, outcomes and who was targeted. New client IPs for a key, volume against a pre-incident baseline
and senders missing from the account's sender list are reported as leads, not verdicts.

**Email content and security gateways**

| Source and evidence | What matters most | Release |
|---|---|---|
| Exchange Online message trace | Reaches back 90 days, at most 10 days per query | v0.3.0 |
| Defender for Office 365 `Email*` advanced-hunting tables | Read with the other Defender XDR exports | v0.6 |
| EML and MSG files | Headers checked against RFC 8601, 8617 and 6376; MSG transport headers come from property `0x007D`. Every part is hashed and nested messages are followed; a rotated DKIM key reads "unverifiable", not "fail" | v1.3 |
| Gmail logs (Workspace Reports API, Email Log Search, BigQuery export) | Each Reports API query spans at most 30 days | v1.3 |
| Exchange Server and SharePoint Server on premises | IIS logs through the web access-log parser; message tracking logs (format to be researched) | v1.3 |
| Proofpoint TAP SIEM API | Message and click records, joined to other traces on `messageID` | v1.6 |
| Mimecast SIEM batch exports | Mimecast API 1.0 is end of life | v1.6 |
| Barracuda Email Security Gateway, Cisco Secure Email, Abnormal, Sublime | Needs research | By demand |
| PST, OST and mbox | Metadata and hashes only, read by a separate program | By demand |
| Purview eDiscovery and Google Vault export metadata; Slack and Teams content exports | Metadata and hashes only | By demand |

### Identity

| Source and evidence | What matters most | Release |
|---|---|---|
| Entra ID sign-in logs, all four types (interactive, non-interactive, service principal, managed identity), from Graph, Microsoft-Extractor-Suite, storage `PT1H.json`, Log Analytics and portal exports | Kept 7 days on Entra ID Free and 30 days on P1 or P2. The Graph v1.0 `signIn` resource documents no `signInEventTypes` property; Microsoft's queries for non-interactive, service-principal and managed-identity sign-ins use the beta `signIns` list with a `signInEventTypes` filter, and without that filter the beta list returns only interactive sign-ins | v0.3.0 (Graph lists, Microsoft-Extractor-Suite and portal exports); v0.3.1 (storage `PT1H.json`); v0.4 (Log Analytics) |
| Entra directory audit log | Records consent, credentials, roles, Conditional Access, federation and MFA registration; same retention as sign-ins | v0.3.0 |
| Entra ID Protection | Risky-user state has no retention limit, so it can corroborate a compromise after the sign-ins have expired | v0.3.1 |
| Entra records in the Unified Audit Log | A 180-day fallback on Audit (Standard) | v0.3.0 |
| Entra tenant snapshots: Conditional Access, authentication methods, app and service-principal credentials, OAuth grants, devices, role assignments, licenses | Current state only | v0.3.0 (licenses and per-user license assignments, tenant and domains, which coverage reads); v0.3.1 (the rest) |
| Session and token pivots | `SessionId` and `UniqueTokenIdentifier` link sign-ins, audits, Graph activity and Exchange, SharePoint and Teams records | v0.3.0 |
| Domain-controller Security logs (on-premises Active Directory) | Read by the Windows event-log import | v0.3.x |
| Okta System Log | Kept 90 days | v0.4 |
| Microsoft Graph activity logs | Exist only if a diagnostic setting was created before the incident (Entra ID P1 or P2) | v0.5 |
| Google Workspace and Cloud Identity: Reports API (login, admin, token, user accounts, Drive, SAML, Gmail), BigQuery export, Cloud Logging copies, Directory and Alert Center snapshots | The Reports API returns at most 180 days. Its `isAgenticAction` and `agentAttributionInfo` fields mark actions taken by AI agents | v1.3 |
| AD FS and Golden SAML; Entra Connect and hybrid sync (the sync account, password hash sync, pass-through authentication) | Correlated with the host pack's domain-controller and AD FS event logs | v1.5 |
| ADTimeline output (ANSSI's timeline of Active Directory replication metadata) and BloodHound (an Active Directory and Entra ID attack-path mapping tool) collections as context | ADTimeline runs as a separate program; its output is imported | v1.5 |
| Cisco Duo Admin API logs (authentication, administrator, telephony) | The Admin API returns the last 180 days | v1.5 |
| Secret stores: HashiCorp Vault audit, 1Password; Azure Key Vault, Google Secret Manager and AWS Secrets Manager through the cloud packs | Who read which secret, and when | v1.5 |
| Help-desk tickets (ServiceNow, Jira Service Management) | Joined to password and MFA resets in the identity logs | v1.5 |
| Agent identities: Entra Agent ID, Copilot Studio | Agent fields are kept from v0.3.0; detections come in v1.5 | v1.5 |
| PingOne and PingFederate, OneLogin, JumpCloud, Auth0 | Field maps | By demand |
| CyberArk and other privileged-access vaults; AD Certificate Services abuse | Needs research | By demand |
| OCI identity domains | Sign-on event names to be confirmed | By demand |

Identity capabilities: the v0.3.1 playbooks and detections (see
[v0.3.1](#v031-entra-id-and-microsoft-365-detections-and-playbooks)); an Okta detection pack and an identity-to-SaaS
pivot from a session, device, IP address or API token (v0.4).

### Cloud platforms

**AWS**

| Source and evidence | What matters most | Release |
|---|---|---|
| CloudTrail: trails, organization trails and Event history, with offline digest validation | Event history keeps only 90 days of management events per region, and no trail exists by default | v0.4 |
| GuardDuty findings | Kept 90 days; read as leads that cite the CloudTrail events beneath them | v0.4 |
| IAM state snapshots: users, access keys, roles and trust policies | Current state only; a key that vanished without an audit event reads "state changed outside the evidence window" | v0.4 |
| S3 server access logs, VPC Flow Logs, Route 53 Resolver query logs, Config history, Security Hub findings, Session Manager logs, ALB, CloudFront and WAF logs, Security Lake | All off by default | v1.5 |

AWS capabilities: a playbook for leaked access keys (v0.4); a cloud-to-host hand-off manifest that lists the targets of
`SendCommand` and similar calls for the host pack (v0.5).

**Azure**

| Source and evidence | What matters most | Release |
|---|---|---|
| Activity log at subscription and tenant level, in each export shape (REST and CLI, storage `PT1H.json`, Event Hub, the Log Analytics `AzureActivity` table, SDK JSONL) | On by default and kept 90 days; records writes, not reads. `elevateAccess` is recorded in the tenant-level log and in the Entra directory audit log (preview); subscription-level exports should not be relied on for it | v0.3.x |
| Key Vault and Storage resource logs, Defender for Cloud alerts, VNet and NSG flow logs, Resource Graph state | Resource logs exist only if a diagnostic setting existed beforehand | v1.5 |

**Google Cloud**

| Source and evidence | What matters most | Release |
|---|---|---|
| Cloud Audit Logs (`gcloud` JSON, storage sinks, BigQuery sinks) | Admin Activity is kept 400 days and cannot be disabled; Data Access is off by default except for BigQuery, so the token-minting call behind service-account impersonation, and object and secret reads, are often unlogged. Writes made through impersonation appear in Admin Activity with the delegation chain | v1.3 |
| Cloud Asset Inventory, service-account key snapshots, Security Command Center findings as leads | Asset history covers 35 days | v1.3 |

**Oracle Cloud and other clouds**

| Source and evidence | What matters most | Release |
|---|---|---|
| OCI Audit (console exports, CLI output, Connector Hub objects) | The `credentials` field names the API-signing-key fingerprint. Each region is queried on its own and overlapping exports are de-duplicated on `eventId`. The SDK allows a retention of 90 to 365 days (Oracle's documentation reportedly says 365 days, fixed: to be confirmed), so the tenancy's setting is recorded | v1.5 |
| OCI Cloud Guard (as leads), VCN flow logs, Logging and Connector Hub archives | The Logging service keeps at most 180 days | By demand |
| Alibaba Cloud ActionTrail | Field names to be confirmed | By demand |
| IBM Cloud Activity Tracker Event Routing (CADF) | An event that matches no route, with no default target set, is dropped | By demand |
| DigitalOcean | The actions API records no actor and no source IP | By demand |
| Tencent Cloud, Huawei Cloud, Hetzner, OVHcloud, Vultr, Linode and other smaller clouds | Built when a real export is available | By demand |

**Kubernetes and containers**

| Source and evidence | What matters most | Release |
|---|---|---|
| Kubernetes audit logs: native JSONL, EKS, AKS, GKE | Off by default on EKS and AKS; GKE Admin Activity is always on | v1.5 |
| Container identity in cloud logs: EKS access entries, IRSA, Pod Identity | Sessions used from outside the cluster | v1.5 |
| Container registries: ECR, ACR and Artifact Registry pushes and pulls; Sigstore signatures | Which identity pushed which image | v1.5 |
| Runtime alerts (Falco, Tetragon, GuardDuty EKS protection), Kubernetes object snapshots, node log bundles; Terraform state and Terraform Cloud | | By demand |

### SaaS

What each platform's logs record, the plans its audit log needs, how long it keeps data and its export caps are in
[SaaS evidence sources](reference/saas-evidence-sources.md).

**Microsoft 365 and Google Workspace**

| Source and evidence | What matters most | Release |
|---|---|---|
| Microsoft 365 Unified Audit Log (Exchange, SharePoint, OneDrive, Teams), in every common export shape | Kept 180 days on Audit (Standard) and one year for the Exchange, SharePoint, OneDrive and Entra records of E5 users; retention follows the acting user's license | v0.3.0 |
| Exchange Online and tenant configuration snapshots: inbox and transport rules, forwarding, delegation, audit settings | Current state only | v0.3.0 (audit configuration and mailbox audit settings, which coverage reads); v0.3.1 (the rest) |
| Defender XDR exports: `CloudAppEvents`, email and device tables | Read with the endpoint exports (see [Host and endpoint](#host-and-endpoint)) | v0.6 |
| Google Workspace | See [Identity](#identity) | v1.3 |
| ScubaGear (CISA's Microsoft 365 secure-configuration assessment tool) results | Imported as a configuration snapshot, for context only | By demand |

**Developer and data platforms**

| Source and evidence | What matters most | Release |
|---|---|---|
| GitHub audit log and Git events | Exact token attribution (`hashed_token`, `token_id`); Git events are kept only 7 days | v1.3 |
| GitHub Actions runs, jobs and logs | Each job's `secrets_passed` field lists the secrets to rotate. Logs are kept 90 days by default, and from 2026-10-01 the same setting also deletes run metadata | v1.3 |
| CI-to-cloud OIDC federation | Joined to CloudTrail `AssumeRoleWithWebIdentity`, Entra service-principal sign-ins and Google Cloud token exchanges | v1.3 |
| Snowflake `ACCOUNT_USAGE` views, with a versioned SQL query pack | Kept 365 days | v1.5 |
| npm and PyPI publish history, matched against the OpenSSF malicious-packages list | Which versions of a package were published, and when | v1.5 |
| GitLab, Databricks, CircleCI, Docker Hub, Jenkins, Azure DevOps, Bitbucket; findings of the GitHub Actions workflow scanners zizmor and poutine | GitLab's CSV export stops at 100,000 rows and keeps the oldest | By demand |

**Business SaaS**

| Source and evidence | What matters most | Release |
|---|---|---|
| Salesforce: LoginHistory, Setup Audit Trail, Event Log Files, Real-Time Event Monitoring | Identifies the connected app per event, not the token | v1.3 |
| Integrator side of OAuth campaigns (Salesloft Drift, Gainsight, Klue, Gong) | Evidence held by the vendor is recorded as `vendor_held_*`; the vendor's IOC lists are kept as evidence | v0.6 |
| Stripe request logs, Shopify activity log, Twilio SMS-pumping protection settings, domain registrar and DNS account changes; vendor breach notices | No export exists: manual capture only. Breach notices are kept as hashed, versioned evidence | v0.6 |
| Workday audit logs | Export format to be researched | v1.5 |
| Other payroll and HR platforms (ADP, UKG, Gusto) | Needs research | By demand |
| Integration inventory across iPaaS and data-sync platforms: Airbyte, Fivetran, Zapier, Workato, Make, MuleSoft, Segment, Tines | One list of every integration and the credentials it holds; per-platform export formats to be researched | v1.5 (inventory), by demand (per platform) |
| MOVEit Transfer and MOVEit Cloud | Evidence is the audit database or an export of it | v1.5 |
| Other managed file transfer products | Needs research | By demand |
| SaaS data destruction (deleted repositories, projects and records) | What was deleted, when, by which credential, and whether recovery exists; event names to be researched | v1.5 |
| Slack, Atlassian, Box, Dropbox, Zoom, Notion, HubSpot, Zendesk, ServiceNow, DocuSign, MongoDB Atlas, Asana, Smartsheet, Monday.com, Airtable, Figma, Miro | Field maps through generic ingest | By demand |
| Contact-center and telephony platforms: Genesys, Five9, Amazon Connect, Zoom Phone, RingCentral | Needs research | By demand |
| Remote-access and access-plane services: ScreenConnect, AnyDesk, Teleport, Tailscale | | By demand |
| Copies held by SSPM, CASB and SSE products and by SaaS backup vendors | Recorded with a `collector` provenance | By demand |
| Snyk; environment-variable stores of Vercel, Netlify, Render and Heroku; Datadog, Splunk Cloud, New Relic, Sentry | | By demand |

### AI

**Provider logs and LLM key abuse**

| Source and evidence | What matters most | Release |
|---|---|---|
| Amazon Bedrock: CloudTrail rules and model invocation logs | Invocation logging is a per-region setting, off by default. Bearer-token use appears in `additionalEventData` for Bedrock and in `requestParameters` for Bedrock Mantle | v0.4 |
| Azure OpenAI and Foundry key and deployment operations in the Activity log | `listKeys`, `regenerateKey` and `deployments/write` | v0.5 |
| Azure OpenAI and Foundry diagnostic logs | Off until a diagnostic setting exists | v1.5 |
| OpenAI audit log, usage and costs | The audit log names the API key for control-plane actions; inference appears only as per-key usage totals, with no source IP | v1.5 |
| Anthropic Compliance Activity Feed and session transcripts; Usage and Cost API | The feed is not retroactive, and an administrator switching it off is logged as `org_compliance_api_settings_updated`, so a gap may be deliberate | v1.5 |
| LLM key-abuse timeline across providers | Key created, first non-zero usage, last use | v1.5 |
| Microsoft 365 Copilot interaction records in the Unified Audit Log | Prompt-injection and jailbreak flags to be confirmed | v1.5 |
| Google Vertex AI audit logs | Read by the Google Cloud Audit Logs reader. Whether model-usage calls appear only in Data Access logs, which are off by default, is to be confirmed | v1.3 |
| Google Vertex AI rules and request-response logs (the customer's BigQuery table) | Request-response logging is opt-in and sampled | By demand |
| AI gateways: LiteLLM, Cloudflare AI Gateway, Portkey | LiteLLM stores prompts only when configured to. LiteLLM 1.82.7 and 1.82.8 on PyPI were malicious (OpenSSF MAL-2026-2144), so a gateway host may itself be compromised; installed versions are matched against the OpenSSF malicious-packages list. Cloudflare AI Gateway logs by default, but a client can suppress its own entry; Portkey's export to be confirmed | By demand |
| OpenTelemetry GenAI spans and OpenAI Agents SDK traces | | By demand |

**AI-agent investigations**

The same parsers read agent stores from victim hosts, developer machines and attacker servers, wherever the stores
arrive: in Velociraptor and UAC collections, in file trees that the analyst extracted from disk images (file-tree
intake) and in mirrored directories, all from v1.1.

| Source and evidence | What matters most | Release |
|---|---|---|
| Agent-home discovery | Finds `.claude`, `.codex`, `.gemini` (with `projects.json`), `.copilot`, `.cursor`, `.openclaw` (and the `.openclaw.pre-migration*` folders that `hermes claw cleanup` renames it to), the `.clawdbot` and `.moltbot` folders of OpenClaw's former names, `.moldbot` (which collectors also gather), `.hermes`, CyberStrikeAI `data/`, `~/.cc-switch`, `/tmp/claude-<uid>` and `/tmp/openclaw`. Also lists agent instruction and memory files, such as `AGENTS.md`, `MEMORY.md` and `memory/` folders, wherever they appear | v1.1 |
| Claude Code (Anthropic's agentic coding tool): transcripts, `history.jsonl`, subagent transcripts, file history, settings, `.mcp.json` | Transcripts are deleted after 30 days by default, and `history.jsonl` usually outlives them. Tool calls, results and recorded permission decisions become events | v1.1 |
| Codex CLI (OpenAI's coding agent): rollouts and SQLite state | Rollouts may be zstd-compressed; spawn edges link sub-agents | v1.1 |
| Gemini CLI (Google's coding agent) | Project folders are named through the `projects.json` registry; sessions are deleted after 30 days by default | v1.1 |
| GitHub Copilot CLI sessions and enterprise agentic audit events | | v1.1 |
| OpenClaw (an open-source, self-hosted AI agent, formerly Clawdbot and Moltbot) | Configuration is JSON5. Transcripts are JSONL up to 2026.7.1 and SQLite from 2026.8.1, as `event_json` text or zstd-compressed `event_zstd`. Gateway logs in `/tmp/openclaw` are deleted after 24 hours. The workspace holds the agent's instruction and memory files: `AGENTS.md`, `SOUL.md`, `USER.md`, `IDENTITY.md`, `MEMORY.md` and `memory/YYYY-MM-DD.md`. OpenClaw runs Codex from each agent's `codex-home/` folder | v1.1 |
| Hermes Agent (Nous Research's open-source agent with messaging gateways) | `state.db` runs in WAL mode, so its `-wal` file is collected with it. `hermes claw migrate` can copy an OpenClaw installation's memories, skills and, optionally, API keys onto the same host. Before it migrates, it writes a full backup of the Hermes home to `backups/pre-migration-<timestamp>.zip` (unless run with `--no-backup`), which is collected and read like the live store | v1.1 |
| CyberStrikeAI (an open-source AI penetration-testing platform with MCP tools, web-shell management and a built-in C2) | `conversations.db` holds conversations, tool executions, attack chains, web-shell connections, C2 sessions and an audit table; audit records are deleted after 15 days by default | v1.1 |
| CC Switch (a tool that moves Claude Code, Codex, Gemini CLI, OpenClaw, Hermes Agent and other agents between model providers) | `backups/live-first-write/` keeps each agent's configuration from before CC Switch first rewrote it | v1.1 |
| ARTEX (an open-source penetration-testing console that drives language-model agents) | Configuration files and PostgreSQL dumps; layout to be confirmed against the upstream project | v1.1 |
| MCP configurations and Claude Desktop MCP logs | One list of every configured MCP server, from every agent | v1.1 |
| Agent configuration planted in source trees: `.claude/` hooks, `.mcp.json`, `.cursor/`, `.vscode/` | Found by scanning repositories, collections and extracted file trees | v1.1 |
| Cursor (an AI code editor) local stores; configuration of Cline and Continue (open-source coding agents for code editors), which infostealers target; logs of HexStrike AI (an MCP server that lets AI agents run security tools); CrowdStrike agent-session events | Cursor's storage layout and the CrowdStrike event schema to be confirmed | By demand |

AI-agent capabilities (v1.1): a causal chain for each agent action, from the record that brought untrusted text in,
through the model turn that decided and whatever authorized the call, to its effect on the host or in the cloud; and
corroboration from records outside the agent, each from the release that brings its source: Bedrock records (v0.4),
OpenAI and Anthropic usage and Anthropic compliance transcripts (v1.5), network sensors (v1.6) and AI gateways (by
demand).

### Host and endpoint

#### Host-forensics track

The host pack brings host forensics into `valkyrie-ir`. It registers disk images, imports the output of forensic
tools that the analyst has run (the Windows event-log parser EvtxECmd, the plaso timeline engine, the NTFS MFT parser
MFTECmd and the Volatility 3 memory-analysis framework, which the SIFT Workstation installs, and Hayabusa, a Windows
event-log threat-hunting and timeline tool that is installed separately), and imports the files of Mulder cases. Host
records go into the same case store as the cloud and SaaS records, so one timeline and one report cover both. The
pack adds no dependency beyond DuckDB and needs no language model, no network connection and no administrator rights.

- **`valkyrie-ir host register`** hashes E01 and raw image segment sets and checks them against the acquisition
  hash. It runs no forensic tool: an `ewfverify` result is recorded only when the analyst supplies its output, which
  is hashed and labeled "stated by analyst, not reproduced". It refuses images on read-write mounts and refuses
  writes to image folders.
- **`valkyrie-ir host import`** reads tool output: EvtxECmd and Hayabusa first (domain-controller and Sysmon logs
  included), then plaso's `psort`, MFTECmd and Volatility 3. Every row gets a record ID, a row hash and a verbatim
  copy. The producing tool is recorded and labeled "stated by analyst, not reproduced".
- **Coverage comes first.** Each source shows as parsed, failed or not evaluated, never as zero. The report states
  how far back each event log reaches and any log clears (Security event 1102, System event 104). When an imported
  Security log covers a period and holds no process-creation events (Security event 4688) in it, the report states
  that process auditing was probably off for that period. Without a parsed Security log, process auditing is
  reported as not evaluated.
- **One timeline for host and cloud.** A match on an IP address, a domain or a user name cites the record IDs on both
  sides.
- **Findings go through the v0.3.1 findings ledger.** Cited rows are re-hashed and the claimed values re-read. The
  confidence tier is computed from the kinds of evidence cited. A claim that something did not happen is refused
  without coverage that supports it, and so is an impossible time. Approval needs a person at a terminal, and a case
  may close with no findings.

| Milestone | Release | Content |
|---|---|---|
| M2 | After v0.2.0, before v0.3.0 | Real output of the tools above, and Mulder cases (the versions are chosen when M2 starts), captured on a SIFT Workstation as labeled test fixtures. A read-only `host inspect` that shows what a tool output file or a Mulder case holds without importing it |
| M3 | v0.3.0 | The core changes listed under [v0.3.0](#v030-entra-id-and-microsoft-365) |
| M4 | v0.3.x | `host register` |
| M5 | v0.3.x | **First host release:** event-log import (EvtxECmd and Hayabusa output), coverage, timeline and report |
| M6 | v0.5 | `psort`, MFTECmd and Volatility 3 imports, and a scale test at 10 million events |
| M7 | v0.5 | Mulder case import (see below) |
| M8 | v0.6 | Finding checks for host evidence, reference data on what each host artifact shows and does not show, host and cloud correlation, and a rule for personal data in host output |
| M9 | v0.6 | Documentation, and test cases built to catch failures: tampered, decoy and clean cases |

The release that carries each of M6 to M9 is confirmed when v0.3.0 ships.

#### Mulder cases: files only

[Mulder](https://github.com/calebevans/mulder) is an open-source (Apache-2.0) host-forensics agent for SIFT tools.
The analyst runs Mulder separately. VALKYRIE reads the files a Mulder case leaves behind (its SQLite case database,
with the database's `-wal` file when one exists, its audit log and its report) and nothing else: it never imports
Mulder's Python package and never depends on it. The case database is read with Python's built-in `sqlite3` module,
opened read-only on the preserved copy.

The import:

- keeps preserved, hashed copies of the case files and works only on those copies, and refuses a case database
  whose `-wal` file exists but was not copied with it (the copy would lack rows that Mulder committed);
- checks the case database against Mulder's own audit log;
- repeats the database queries each finding cites on the copy and compares the results with the hashes in Mulder's
  audit log. The check goes only as far as those hashes: for tools that return a window of records (the process
  tree, for example) Mulder hashes only the counts, and Mulder 1.4.0 hashed only a summary of any output larger than
  about 10 KB (or a list of more than 200 items, or a mapping of more than 100 keys). A cited result that its hash
  does not cover is marked UNCHECKABLE;
- labels each Mulder finding "model-generated, unverified", with a status of CONSISTENT, WEAK, INCONSISTENT or
  UNCHECKABLE;
- reports when the Mulder run sent indicators to a service outside the machine.

The chain of custody of a Mulder case starts when VALKYRIE imports it. The Mulder versions the import accepts are
chosen from the cases captured in M2. Mulder 1.5.2 runs MVT, iLEAPP, ALEAPP and Zircolite (mobile, Linux and macOS
tools, described under [Endpoint breadth](#endpoint-breadth)) in a temporary folder that it deletes, and indexes their
text in windows of at most 4,096 characters. A Mulder finding that cites such a text window is marked UNCHECKABLE. For
mobile, Linux and macOS evidence, the analyst runs those tools separately and VALKYRIE imports their output through
its own importers, which come after M7: Zircolite in v1.2, MVT in v1.6, and iLEAPP and ALEAPP by demand. Mulder dates
syslog lines that carry no year in the current year unless it is given a reference year, so the times of such records
carry a stated assumption (design principle 11).

#### Endpoint breadth

| Source and evidence | What matters most | Release |
|---|---|---|
| Windows artifacts beyond event logs: registry, Prefetch, Amcache, SRUM, LNK files, jump lists, ShimCache | Through plaso `psort` output (M6), then the CSV output of Eric Zimmerman's EZ Tools (RECmd, PECmd, AmcacheParser and others) | v0.5, v1.2 |
| Microsoft Defender for Endpoint: advanced-hunting CSV and JSON, Streaming API records; the investigation package's CollectionSummaryReport | An export at the row limit the analyst selected is flagged as truncated; device events join Entra sign-ins through the account object ID. The CollectionSummaryReport, which lists each collected item's status and error code (to be confirmed), is read as coverage | v0.6 |
| Velociraptor (an open-source endpoint collection and hunting tool) offline collections, with the collection's manifest verified | The collector's log gives the zip's SHA-256 as "Container hash"; results are JSONL even when named `.json`; encrypted containers are opened only with a key the analyst supplies | v1.1 |
| UAC (Unix-like Artifacts Collector) archives, including its AI-tool artifacts, with the acquisition log verified | Hashes are MD5 and SHA-1 by default, and per-file hash lists exist only when collected with `-H`; the credential files it collects go to the restricted folder | v1.1 |
| KAPE (Kroll's Windows triage collector) copy logs and module CSV output | SHA-1 only, and deduplicated files appear only in the skip log. KAPE's terms exclude commercial use (third-party networks, paid engagements) from 2026-01-01 | v1.2 |
| Linux journald (`journalctl -o json`) | Entries are grouped by boot ID, and whether the files were sealed is recorded | v1.2 |
| Linux auditd logs | Lines are grouped by serial; the loaded rules decide what could be recorded | v1.2 |
| Linux auth and secure logs, wtmp, btmp and lastlog | Traditional syslog lines carry no year, so the year is stated as an assumption | v1.2 |
| Shell histories | A history without timestamp lines gives commands with "time unknown", never "no commands"; plaso reads only histories with timestamp lines | v1.2 |
| Sysmon for Linux | Through the output of Zircolite (a Sigma-rule scanner for event logs, auditd and Sysmon for Linux) | v1.2 |
| Browser artifacts: history, cookies, saved logins, extensions | Link infostealer cookie theft to token replay in identity logs | v1.2 |
| Infostealer infections | From the infected host to the exposed credentials, cookies and AI-tool configurations, then a log request for each platform through the credential registry | v1.2 |
| macOS Unified Logs (JSONL from `unifiedlog_iterator`, Mandiant's open-source Unified Log reader) | The earliest surviving record per boot is reported as coverage; redacted values are counted | v1.6 |
| macOS FSEvents, KnowledgeC and Biome, quarantine events, launch items and background items, TCC | FSEvents records carry no time of their own, so their times read "bounded by file mtime"; TCC needs a native reader, because plaso's plugin expects the schema used before Big Sur | v1.6 |
| Mobile: acquisitions by AndroidQF (the MVT project's Android data-acquisition tool), Android Intrusion Logging, MVT (Mobile Verification Toolkit, a tool that checks iOS and Android data for signs of compromise) output | AndroidQF's `hashes.csv` gives a SHA-256 per entry and `acquisition.json` gives each module's status; Intrusion Logging time units differ between event types, so the unit is detected per value; MVT records file hashes only when run with `--hashes`. MVT's license (MVT License 1.1, §3.0) requires that the data owner consent to the procedure | v1.6 |
| CrowdStrike Falcon Data Replicator | Host identity is joined from `aidmaster`; each batch's file list is checked against its queue message | v1.6 |
| SentinelOne Cloud Funnel, Carbon Black Cloud Data Forwarder, Elastic Defend | Carbon Black records carry two clocks, and both are shown | By demand |
| Output of the macOS triage tools mac_apt and Aftermath; LAVA databases from iLEAPP and ALEAPP (iOS and Android artifact parsers) and Sysdiagnose Analysis Framework JSON (mobile) | | By demand |
| CyLR (an open-source live-response collector) collections | No hashes and no manifest | By demand |
| Output of osquery (an endpoint query tool that exposes the system as SQL tables) and Wazuh (an open-source security monitoring platform); Intune and Jamf device and action logs | | By demand |
| Exports from the commercial forensic suites Cellebrite, Magnet AXIOM and X-Ways | Needs research | By demand |

#### Virtualization, backup and storage

| Source and evidence | What matters most | Release |
|---|---|---|
| VMware ESXi: `hostd`, `auth`, `shell`, `audit`, `vmkwarning` and `esxupdate` logs, the image profile, per-VM `vmware.log`, `vm-support` bundles | The audit log is off by default, and logs are lost at reboot without a persistent location; clock changes are detected | v1.2 |
| vCenter events | Export format to be confirmed | v1.6 |
| Veeam Backup & Replication event forwarding | Events keyed by `instanceId`; deletion of jobs, snapshots and repositories often precedes ransomware | v1.6 |
| Hyper-V event logs; QNAP and Synology NAS logs | | By demand |
| Commvault, Rubrik, Cohesity, NetBackup, NetApp, Nutanix, Proxmox | Needs research | By demand |

### Network and edge

| Source and evidence | What matters most | Release |
|---|---|---|
| Fortinet FortiGate logs | Local time with a separate `tz` field. Remote syslog received before tampering began is the most reliable source for every appliance below | v1.2 |
| Palo Alto PAN-OS and GlobalProtect logs; tech-support files registered as hashed containers | Column order by PAN-OS version to be confirmed | v1.2 |
| Cisco ASA and FTD syslog | Parsed by message ID; other messages kept verbatim | v1.2 |
| Ivanti Connect Secure syslog | Attackers have deleted entries from its logs, so a quiet window from a suspect appliance is `silenced_by_tamper`, not a quiet period | v1.2 |
| NetScaler ADC and Gateway logs | GMT or local time, with month-first dates | v1.2 |
| SonicWall logs | Events keyed by `m=` ID; a "logs cleared" event opens a gap | v1.2 |
| Output of appliance check tools: Ivanti Integrity Checker, the Mandiant and Citrix NetScaler scanner, NCSC-NL citrix-2025, Fox-IT `iocitrix`, CISA ED 25-03 core-dump results | Imported as "stated by analyst, not reproduced"; VALKYRIE never runs these tools | v1.2 |
| Device configuration backups | Hold recoverable credentials, so they go to the restricted folder; formats to be researched | v1.2 |
| Device versions matched to CISA Known Exploited Vulnerabilities entries | KEV data is CC0 | v1.2 |
| Web server access logs: Apache, nginx, IIS | Read through the server's own format string, verbatim line kept; also links a leaked key to the host that exposed it | v1.2 |
| Cloudflare audit logs v2 and Logpush `http_requests`, `firewall_events`, Access and Gateway | Logpush cannot backfill, and a job with no successful delivery for 24 hours is disabled: both become coverage facts | v1.2 |
| Check Point, Cisco IOS XE, F5 BIG-IP, Juniper | Needs research | By demand |
| Cloud flow logs (AWS, Azure, Google Cloud, OCI) in one flow table | One schema for every provider's flow records | v1.5 |
| Logs of the Zeek network monitor and EVE JSON from the Suricata intrusion-detection engine | Joined on Community ID | v1.6 |
| PCAP files | Registered as hashed containers and read through imported Zeek or Suricata output, never dissected inside VALKYRIE | v1.6 |
| NetFlow and IPFIX (nfdump CSV or JSON); DNS server logs (Windows DNS Server, Zeek `dns.log`); web proxies (Squid, Zscaler) | Windows DNS Server analytical logging is off by default | By demand |

### Threat intelligence

VALKYRIE imports the analyst's capture of attacker infrastructure and never contacts the server itself.

| Source and evidence | What matters most | Release |
|---|---|---|
| Open-directory snapshots: WARC files, wget `--warc-file` mirrors, scan databases from OpenDirectoryDownloader (an open-source crawler that indexes open directories) | The URL, capture time, response headers and each file's hash are recorded. Where the capture kept response headers, each file's `Last-Modified` header gives its modification time to the second in GMT; listing times are labeled by server (Apache: local time with no zone; nginx: UTC by default; Python `http.server`: none) | v1.1 |
| Attacker-side agent stores: CyberStrikeAI, Hermes Agent, OpenClaw, ARTEX, Claude Code memory and histories, CC Switch; agent instruction, knowledge and memory files (`AGENTS.md`, `KNOWLEDGE.md`, `MEMORY.md`, `memory/` folders) | Read with the [AI-agent parsers](#ai); times are labeled "attacker clock" | v1.1 |
| Two-agent setups | Stores are joined on MCP tool names, files handed from one agent to another, the model backend of each turn, and UTC time. Examples: ARTEX or Hermes Agent alongside Claude Code; OpenClaw running Codex from each agent's `codex-home/` folder; Hermes Agent importing an OpenClaw installation on the same host with `hermes claw migrate`; CyberStrikeAI's optional audit agent approving another agent's tool calls; CC Switch moving several agents between backends | v1.1 |
| Victim and target data found in captures | Restricted, counted by keyed hash, and handed off with a record; never used to contact anyone | v1.1 |
| Output of indicator, rule and secret scanners the analyst ran on a capture (iocsearcher, YARA-X, capa, FLOSS, gitleaks) | Secrets are shown masked | v1.1 |
| Transcripts from Interlinear (an open-source tool, `interlinear-cti` on PyPI, that glosses attacker shell histories, scripts and agent transcripts line by line with ATT&CK techniques), run by the analyst | The `transcript.json` is imported as tool output with the tool and version recorded. Each gloss keeps its source: `model` glosses are labeled "model-generated, unverified", and every gloss is a lead. Interlinear defangs indicators and replaces encoded blobs with their SHA-256, so the raw files are still taken in by VALKYRIE's own readers | v1.1 |
| STIX 2.1 bundles and MISP events the analyst supplies | Read as hashed, versioned indicator sources and swept across the case, like IOC lists | v1.1 |
| Export of the case's infrastructure findings as STIX 2.1 bundles and MISP events or file packages | Exports use the STIX `infrastructure` types and the `directory` observable | v1.1 |
| IP-to-ASN and geolocation databases the analyst supplies (MMDB or TSV) | The database's hash and build date are recorded. MaxMind GeoLite2's license requires old versions to be destroyed within 30 days of an update; VALKYRIE does not bundle it | v0.3.0 for IP-to-ASN data from a CSV the analyst supplies (network, ASN, organization and country), shown in the Microsoft 365 timeline and pivots, pulled forward from v0.4; v0.4 for the databases (MMDB or TSV) and the rest |
| IOC lists from vendors and campaign reports (CSV and text) | Kept as hashed, versioned evidence and swept across the case | v0.6 |
| Reference data shipped with VALKYRIE: IPtoASN and sapics ASN and country data (PDDL), DB-IP Lite (CC BY 4.0), MISP warninglists (CC0, with each list's license checked before it ships), CISA KEV (CC0) | Each dataset is versioned and hashed | v1.1 |
| Similarity and type identification (TLSH, ppdeep, Magika); TLS fingerprints (JA3, JA4, JARM) | | By demand |
| Capture exports from internet-scanning services (Hunt.io, Censys) | Formats to be confirmed | By demand |
| Output of malware configuration extractors (MWCP, malduck) | Imported, never run | By demand |

Whether VALKYRIE reads infostealer log archives found in captures as threat-intelligence evidence is not yet decided.

### Interop and reporting

| Capability | What matters most | Release |
|---|---|---|
| Log Analytics and Sentinel table exports | A query returns at most 500,000 records or about 100 MB; data export files late rows under their `TimeGenerated` folder, so a later collection can add rows to old folders | v0.4 |
| Sigma rule pack (Sigma is the open rule format for log detections), run over the parsed tables through pySigma | Rules run offline against the case store | v0.4 |
| Timesketch (an open-source collaborative timeline tool) JSONL and CSV export of the case timeline | Values over 256 bytes lose Timesketch's keyword sub-field, so they cannot be aggregated or sorted there | v0.5 |
| Breach-scope table | Record-level exposure (mail, files, storage objects, SaaS rows), distinct people counted by keyed hash, and an estimate of the incident's magnitude | v1.4 |
| Notification-deadline tracker | Dates tracked against the case timeline; each regime's deadlines are to be confirmed against the legal texts; never legal advice | v1.4 |
| Extortion-claim verification | Matches an attacker's sample (record IDs, hashes, row text) against ingested records, labeled exact or heuristic. Leak-site context comes from ransomwatch (a public-domain archive of ransomware leak-site posts, last entry 2025-06-16) and the output of RansomLook (an open-source ransomware leak-site tracker) | v1.4 |
| Chain-of-custody export package | One bundle with the case manifest, the audit chain and every file's hash; container format (BagIt or a MISP file package) to be decided; CASE/UCO JSON-LD by demand | v1.4 |
| Cases shared by several analysts | Each analyst's identity in the audit chain, examiner approval, and case hand-off and merge by file, without a central server | v1.4 |
| Handling markings, such as TLP, on every export | Marking scheme to be confirmed | v1.4 |
| OpenRelik (an open-source platform for forensic processing workers) workers | `valkyrie-ir` steps packaged as workers | v1.4 |
| DFIR-IRIS (an open-source incident case-management platform) payloads | IRIS v3 has no bulk CSV endpoint, so payloads are written per case object | v1.4 |
| Kibana CSV and Splunk exports | Kibana's defaults stop at 10,000 rows or 250 MB, and an empty export can mean failed shards; Splunk's export cap to be confirmed | v1.4 |
| Ingest and export aligned with OCSF (the Open Cybersecurity Schema Framework), for Security Lake and Security Hub | ECS (the Elastic Common Schema) by demand | v1.4 |
| ATT&CK Navigator layers | From the pinned ATT&CK version the detections use | v1.4 |
| TheHive (a case-management platform for security incident response) | Current product status to be confirmed | By demand |
| Contributions to DFIQ (Digital Forensics Investigative Questions, an open catalog of investigation scenarios and questions) | | By demand |

## Releases

Each source ships with fixtures, coverage rules, a playbook update and a published evaluation. Fixtures come from real
captures or follow the vendor's documented schema, and say which.

| Release | Target | Content |
|---|---|---|
| **v0.2.0** | Available now in the development version 0.3.0.dev1 | The full SendGrid pack (see [v0.2.0](#v020-the-full-sendgrid-pack)) |
| **v0.3.0** | About January 2027 | Entra ID and Microsoft 365 intake and coverage (see [v0.3.0](#v030-entra-id-and-microsoft-365)); coverage codes, field states, the time model and snapshot intake in the core |
| **v0.3.1** | After v0.3.0 | Entra ID and Microsoft 365 detections and playbooks (see [v0.3.1](#v031-entra-id-and-microsoft-365-detections-and-playbooks)); the findings ledger; the Claude Code plugin and a published evaluation |
| **v0.3.x**, the first host release, after v0.3.1 | About March 2027 | The Azure Activity log at subscription and tenant level; `host register`, and Windows event-log import (domain-controller and Sysmon logs included) with coverage, a timeline and a report (milestones M4 and M5) |
| **v0.4** | About May 2027 | Okta; AWS CloudTrail with digest validation, GuardDuty, IAM snapshots, a leaked-access-key playbook and Bedrock rules; Log Analytics and Sentinel exports, Entra ID sign-ins among them; a Sigma rule pack; generic field-map ingest; the actor model beyond Microsoft 365 and the credential registry; IP-to-ASN data from a database the analyst supplies (MMDB or TSV) |
| **v0.5** | About July 2027 | Microsoft Graph activity logs; one timeline across host and cloud, with Timesketch export; a cloud-to-host hand-off manifest; a headless command-line agent; host milestones M6 (plaso, MFTECmd and Volatility 3 imports) and M7 (Mulder case import) |
| **v0.6** | About September 2027 | Mailgun, Twilio, Brevo, Mailchimp Transactional, Postmark and Amazon SES sending analyses; Defender XDR exports; vendor-request and manual-capture intake; IOC lists as evidence; restricted outputs for every kind of sensitive data; host milestones M8 and M9 |
| **v1.0** | Late 2027 | The first wave, complete and stable (see [v1.0](#v10-the-first-wave-stable)) |
| **v1.1** | About Q1 2028 | AI-agent investigations and open-directory threat intelligence; Velociraptor and UAC collections with their manifests verified, and file-tree intake; STIX and MISP intake and export; bundled reference data |
| **v1.2** | About Q2 2028 | KAPE collections, Linux, Windows artifacts from EZ Tools CSV output, browsers and infostealer infections, ESXi, edge appliances and their check tools, web access logs, Cloudflare |
| **v1.3** | About Q3 2028 | GitHub, GitHub Actions and CI-to-cloud federation; Google Workspace and Google Cloud, Vertex AI audit logs included; Salesforce; EML and MSG; Gmail logs; DMARC reports; Exchange Server and SharePoint Server |
| **v1.4** | About Q4 2028 | Breach scoping, notification deadlines, extortion-claim verification, chain-of-custody packages, multi-analyst cases and handling markings; OpenRelik, DFIR-IRIS, Kibana and Splunk exports, OCSF and ATT&CK Navigator layers |
| **v1.5** | About Q1 2029 | AWS and Azure log extensions, OCI Audit, cloud flow logs, Kubernetes and registries; Snowflake, npm and PyPI; AD FS and hybrid identity, ADTimeline, Duo, secret stores, help-desk tickets and agent identities; Workday, the integration inventory, MOVEit and SaaS destruction; OpenAI, Anthropic and Azure OpenAI logs, Copilot records and the LLM key-abuse timeline |
| **v1.6** | About Q2 2029 | macOS, mobile and CrowdStrike FDR; vCenter and Veeam; Proofpoint and Mimecast; Zeek, Suricata and PCAP |
| **Later 1.x** | Quarterly | Sources marked "By demand", in the order they are requested |

To ask for a source, open an issue with the **Log source / format support** template.

### v0.2.0: the full SendGrid pack

The development version 0.3.0.dev1 holds the content of this release:

- Email Logs API JSON: searches, and message details with the per-request `received` event (client IP, user
  agent, protocol, recipient count).
- Event Webhook batches, with an offline signature check where the raw body and headers were kept.
- Account configuration snapshots: API keys and scopes, teammates, subusers, webhooks, Parse settings, senders,
  domain authentication, link branding, the IP Access Management allowlist and its access attempts, templates and
  contact export jobs, with the differences between snapshots. Objects that carry no timestamp are marked "time
  unknown".
- Activity exports in JSON or JSON Lines (for example support bulk exports), read through the column map of the CSV
  exports.

### v0.3.0: Entra ID and Microsoft 365

v0.3.0 reads the evidence and states what it covers. It runs no detections.

- Sources: the Microsoft 365 Unified Audit Log (Purview portal CSV, `Search-UnifiedAuditLog` CSV and JSON, Graph
  `auditLogQuery` records, Management Activity API content and Microsoft-Extractor-Suite output), with the Defender
  for Office 365, alert, quarantine, user-submission and hygiene record types it holds; Entra ID sign-in logs (the
  four kinds) and the directory audit log, from portal downloads, the Graph `signIns` and `directoryAudits` lists
  and Microsoft-Extractor-Suite (an open-source PowerShell module that collects Microsoft 365 and Entra ID
  evidence); Exchange message trace (`Get-MessageTraceV2` and `Get-MessageTraceDetailV2` CSV, and the reports the
  Exchange admin center offers for download); and the snapshots that coverage reads: audit configuration, mailbox
  audit settings, licenses and per-user license assignments, tenant and domains. Hawk and DFIR-O365RC output is
  hashed and labeled with its collector, not parsed.
- Coverage per source, record class, user and UTC day, with the codes of [Core platform](#core-platform) and the
  retention deadlines that follow from the licenses.
- Commands to inspect the evidence, report coverage (with a shareable report), and build a Microsoft 365 timeline
  and pivots by identity, session or token ID, IP address, app, device or `InternetMessageId`, with a JSONL export
  that Timesketch can import. The timeline and the pivots cover Microsoft 365 records only; the timeline across
  every source stays in v0.5.
- Pulled forward from v0.4: IP-to-ASN data from a CSV the analyst supplies, and the Microsoft 365 part of the actor
  model, with identity resolution.
- The playbook for case intake and coverage, with checked references to
  [ir-reference-packs](https://github.com/elchacal801/ir-reference-packs) editions: each claim about what a log
  field or an activity means cites the vendor section it comes from, and `valkyrie-ir references check` lists the
  references whose section changed or is gone in a later edition (see
  [Vendor-documentation references](reference/vendor-references.md)).
- Core: coverage codes, field states, the time model, and snapshot intake and diff, shared by every later source.
- Core changes that the host pack also needs: each source creates its own tables in the case store; an audit-log
  append reads only the last entry; DuckDB extension downloads are turned off; every query connection is read-only,
  with external file access turned off.

### v0.3.1: Entra ID and Microsoft 365 detections and playbooks

- Sources: Entra ID Protection (risky users, risky sign-ins and risk detections), storage `PT1H.json` archives, and
  the remaining tenant snapshots: inbox and transport rules, forwarding, delegation, OAuth grants, authentication
  methods, Conditional Access policies, devices, role assignments, app and service-principal credentials, Exchange
  RBAC for Applications assignments, mailbox protocol settings and the last-use reports of credentials and sign-ins.
  Objects are also rebuilt from their creation events in the Unified Audit Log and the directory audit log, so that
  deleted objects still show.
- A findings ledger that checks every citation against the cited records and accepts approval only from a human
  examiner.
- Ten investigation playbooks: case intake and coverage, extended; one compromised-identity investigation whose
  five branches are AiTM session theft leading to business email compromise, help-desk and vishing takeover, OAuth
  token flows (device-code phishing among them), illicit consent and service-principal credential backdoors, and
  password spray and MFA abuse; a persistence sweep with an actor-centric mode, which also covers a compromised
  privileged administrator; Microsoft 365 data-exposure scoping; post-containment verification; and triage that
  starts from a phishing or payment-fraud message.
- Detections for the attacks above, tagged with a pinned ATT&CK version, among them a check for text in the
  evidence aimed at language models. Twelve are required for the release and eleven more should be in it. Each has
  positive, lookalike and not-evaluable test fixtures and a defined result on evidence that holds only the Unified
  Audit Log. Detections produce leads, not verdicts.
- A sweep of the whole tenant's evidence for indicators the analyst supplies.
- The playbooks and detections carry checked references, as in v0.3.0.
- A Claude Code plugin and a published evaluation.
- `analyze_cloud_logs` leaves the host-forensics MCP server; the Entra ID and Microsoft 365 detections replace it.
  It is deleted at v1.0.

### v1.0: the first wave, stable

- The first wave: SendGrid and the other email and SMS sending platforms; Entra ID and Microsoft 365; Okta; AWS;
  Azure; Windows host forensics with the Mulder case import; and the core (findings ledger, credential registry,
  coverage codes, vendor-request and manual-capture intake, one timeline).
- Frozen tool and finding schemas, with a deprecation policy.
- Signed releases, an SBOM and hash-locked dependencies.
- Packaging for the SIFT Workstation.
- The host-forensics MCP wrappers and `analyze_cloud_logs` are removed.

## Model providers and running tools

**The core needs no model.** Intake, parsing, coverage, detections, timelines, reports and verification run without a
language model and without a network connection.

Enrichment and agent features use these providers:

| Provider | Enrichment | Agent features |
|---|---|---|
| Claude API | Now, with Claude Sonnet 5.5 as the default model | Yes |
| Amazon Bedrock and Google Vertex AI (Claude through the customer's own cloud account) | Now | Yes |
| Local OpenAI-compatible servers (Ollama, LM Studio, llama.cpp, vLLM), for cases where nothing may leave the machine | Now | Yes |
| OpenAI and Google Gemini | Now | No |
| Claude Code, used interactively by an analyst | Now (`/sendgrid-enrich`) | Yes |

- **Agent features** are the Claude Code plugin (v0.3.1) and the headless command-line agent (v0.5).
- **Authentication.** Automated agent runs authenticate with an API key, Amazon Bedrock or Google Vertex AI. An analyst
  may use Claude Code interactively.
- **Agent access to a case.** Whether agents query a case through a read-only MCP server is not yet decided.
- **Running forensic tools.** Whether VALKYRIE runs forensic tools itself, `ewfverify` included, is decided after the
  first host release (v0.3.x). Until then the analyst runs them and `valkyrie-ir` imports their output. A runner would
  reuse the host-forensics MCP server's `safe_subprocess`, its checked list of Volatility 3 plugins and its handling of
  plaso, MFTECmd and RECmd, and would record every run in the case's audit log.

## Design principles

These rules hold for every source, the planned ones included.

1. **Offline by default.** Every `valkyrie-ir` command runs without network access, except `sendgrid enrich-run`,
   which contacts only the model endpoint you name. The whole pipeline works without a language model. Apart from that
   model endpoint, VALKYRIE never contacts a tenant, the vendor whose logs are under investigation, a victim or
   attacker infrastructure: captures of attacker servers come from the analyst's own mirror.
2. **Evidence is read-only.** `valkyrie-ir` writes only `case.json` and files under the case's `analysis/`,
   `reports/` and `logs/` folders. It checks every output path, after resolving symbolic links, and refuses any path
   inside an evidence folder, on an evidence file or on a link to one.
3. **Disk images are registered by hash.** When the host pack registers an image (planned, see
   [Host-forensics track](#host-forensics-track)), it records the SHA-256 of each of the image's files (every segment
   of an E01 or raw segment set), checks them against the acquisition hash when one was recorded, refuses an image on
   a read-write mount, and protects image folders as it protects evidence folders. VALKYRIE does not mount images.
4. **Every record keeps its provenance.** Each file is hashed before it is read. Each parsed record keeps its file,
   its position in the file, a record ID and a hash of its original values. Every command that changes a case is
   recorded in a hash-chained audit log. `valkyrie-ir verify` re-checks the hashes, the stored records and the audit
   log.
5. **Tool output is evidence-derived data with its producer recorded.** When VALKYRIE imports the output of a
   forensic tool, a triage collector, an appliance check tool or a scanner, or the files of a Mulder case (planned),
   it hashes them and their records keep the same provenance as any other record. Each import records the tool and
   version that produced the file, and a producer that VALKYRIE did not run is labeled "stated by analyst, not
   reproduced". A collection's own manifest is checked, and a weaker hash algorithm (MD5 or SHA-1) or a missing
   per-file hash is reported as coverage.
6. **Coverage comes before conclusions.** A report first states what the evidence covers: export caps, missing
   edges of the requested window, gaps, how often each field is filled, and what the evidence cannot show. A column
   that an export lacks is reported as "not in this export", never as zero. A source that failed to parse, or that
   no imported output covers, is reported as failed or not evaluated, never as zero. A quiet window from an appliance
   suspected of tampering, or from an agent store that deletes old records, is a gap, not a quiet period. A
   conclusion that something did not happen, or happened first, needs coverage that supports it.
7. **Sensitive data stays out of shareable outputs.** Reports and tables show recipients as counts and domains. Only
   `valkyrie-ir sendgrid recipients --include-personal-data` writes addresses, into a restricted folder. The same
   rule covers every source. Victim and target data found in attacker material is treated like recipient addresses.
   Secrets found in agent transcripts, configuration files and collections are sensitive: shareable outputs show
   them masked, and full values go only to the restricted folder. Mobile content and other personal data stay
   restricted too. VALKYRIE never tests whether a found credential works.
8. **Model output is kept apart and labeled.** Answers from a language model are validated, hashed, stored with who
   produced them, and shown in their own report section labeled "model-generated, unverified". Findings from a
   Mulder case, once the host pack imports them (planned), are model output and are labeled the same way, with the
   result of VALKYRIE's checks. Text from the evidence, such as subjects, sender names, file names, event-log fields,
   prompts and agent transcripts, is treated as untrusted data, never as instructions.
9. **Nothing from the evidence is executed or rendered.** Captured tools, scripts, exploits, malware, macros and
   vendor check scripts are never run. HTML is never rendered. Domains and other indicators are defanged in reports,
   and attachments and binaries are stored inert under names VALKYRIE chooses.
10. **Archives and databases are opened safely.** Archive members are extracted under the case's `analysis/` folder
    with names VALKYRIE chooses, so no member can write outside it; the total size and each member's compression
    ratio are limited, and the extracted members are read-only. Encrypted containers are opened only with a key the
    analyst supplies. SQLite databases are read read-only from a preserved copy, taken together with their `-wal`
    and `-shm` files.
11. **Times are never assumed silently.** A source written in local time, without a zone or without a year is read
    with a stated assumption that the report shows, and a clock that an attacker controlled is labeled as such.

## Out of scope

| Out of scope | Instead |
|---|---|
| Collecting evidence: pulling logs from a live tenant or API, imaging disks, capturing memory, extracting phones, mounting images, mirroring or crawling attacker servers, logging in to exposed attacker consoles, testing found keys | Imports what the analyst's own tools collected, with the tool and version recorded |
| Running anything from the evidence: captured tools, exploits, malware, macros, vendor check scripts | Stores it inert, and imports the output of tools the analyst ran, labeled "stated by analyst, not reproduced" |
| Containment and remediation | Reports leads and findings; the analyst acts on them |
| Posture assessment and attack-path analysis (SSPM, CSPM, KSPM) | Imports BloodHound collections (v1.5) and ScubaGear results (by demand) as context |
| Real-time detection, SIEM features, dashboards and streaming subscriptions | Reads exports after the fact, SIEM exports included |
| Full eDiscovery review, legal hold and privilege review | Keeps metadata and hashes of eDiscovery and content exports |
| Malware reverse engineering, sandboxing and C2 decryption | Imports the output of scanners and malware configuration extractors the analyst ran |
| Copyleft, source-available, use-restricted or non-commercial code inside VALKYRIE (Velociraptor, eml_parser, extract-msg, Elastic integrations, CobaltStrikeParser, JA4+, MVT and AndroidQF) | Imports the output of these tools, run by the analyst as separate programs, or reads their formats with VALKYRIE's own code |
| Abuse of SaaS features from attacker-owned accounts (DocuSign invoices, Zoom remote control) | Records the vendor's evidence as `vendor_held_requested` or `vendor_held_unavailable` |
| Vendor-internal evidence that cannot be exported | Recorded as the coverage code `vendor_held_unavailable` |
| Deciding notification obligations or giving legal advice | Tracks record-level exposure and dates for counsel (v1.4) |
| Detecting forged identity-provider tokens (signing-key forgery) | Session and token pivots (v0.3.0) show which tokens were used; telemetry that only the provider holds is recorded as `vendor_held_unavailable` |
| A prompt-injection firewall or activation-based detection | Checks every text source for text aimed at language models and reports it as a lead (v0.3.1) |
| An MCP or search interface to the ir-reference-packs packs, or bundling pack content | Cites dated pack editions by reference and vendors only their history records: URLs, titles and hashes, no article text |
| A hosted, multi-tenant or central collaboration server | Analysts share cases by file (v1.4) |
| Buying or trawling infostealer marketplaces; contacting victims found in captures | Restricts victim and target data and records a hand-off (v1.1) |
| Investigating fraudulent remote IT workers as a product line | Such signals are recorded as leads |
