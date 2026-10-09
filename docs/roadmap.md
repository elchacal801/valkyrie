# Roadmap

VALKYRIE is an offline, evidence-preserving incident-response toolkit for cloud, identity and SaaS logs. It is
pre-release. The dates below are targets; dates after v0.2.0 are re-planned when v0.2.0 ships.

## Available now: 0.2.0.dev1

- **SendGrid triage** with the `valkyrie-ir` command-line tool. It reads Email Activity CSV exports (from the
  console, the API or SendGrid support; plain, `.gz` or `.zip`) and Stats API JSON. It writes a coverage-first report
  with a timeline, sources, content, outcomes and targeting analysis, an optional restricted list of recipients, and
  optional model-assisted enrichment. See the [SendGrid triage guide](sendgrid-triage.md) and the
  [SendGrid evidence sources](reference/sendgrid-evidence-sources.md).
- **Host-forensics agent**: an MCP server for SIFT tools, the `/investigate` Claude Code skill and evidence-protection
  hooks. These receive security and correctness fixes only and gain no new features. See
  [Host-forensics agent](host-forensics-agent.md).

## Planned releases

| Release | Target | Content |
|---|---|---|
| **v0.2.0** | 2026-11-06 | The full SendGrid pack (see below) |
| **v0.3.0** | About January 2027 | Entra ID and Microsoft 365 |
| **v0.4** | About April 2027 | Okta, Log Analytics and Sentinel exports, AWS CloudTrail |
| **v0.5** | About April 2027 | Azure Activity and Microsoft Graph activity logs |
| **v1.0** | About June 2027 | Stable schemas, signed releases, SIFT packaging |
| **1.x** | Quarterly | Google Workspace, GCP and other SaaS sources |

### v0.2.0: the full SendGrid pack

- Email Logs API JSON: message lists, and message details with the per-request `received` event (client IP, user
  agent, protocol, recipient count).
- Event Webhook batches, with an offline signature check where the raw body and headers were kept.
- Account configuration snapshots: API keys and scopes, teammates, subusers, webhooks, Parse settings, senders,
  domain authentication, link branding, the IP Access Management allowlist and its access attempts, templates and
  contact export jobs. Objects that carry no timestamp are marked "time unknown".
- Support bulk exports in other formats, read through a column map.

### v0.3.0: Entra ID and Microsoft 365

- Sources: Entra ID sign-in logs (interactive, non-interactive, service principal and managed identity), the Entra
  directory audit log, Entra ID Protection, the Microsoft 365 Unified Audit Log, tenant state snapshots (mailbox and
  transport rules, OAuth grants, authentication methods, devices, Conditional Access policies, licences, app and
  service principal credentials) and Exchange message trace. Exports from Microsoft-Extractor-Suite, Microsoft Graph,
  the admin portals and PowerShell.
- A findings ledger that checks every citation against the cited records and accepts approval only from a human
  examiner.
- Investigation playbooks: case intake and coverage; AiTM session theft leading to business email compromise;
  help-desk and vishing takeover; device-code phishing; illicit consent and service-principal credential backdoors;
  password spray and MFA abuse; persistence sweep; Microsoft 365 data-exposure scoping; post-containment
  verification.
- Detections for the attacks above, and a check for text in the evidence aimed at language models. Ten are required
  for the release and three more are planned for it. Each has positive and negative test fixtures. Detections
  produce leads, not verdicts.
- A Claude Code plugin and a published evaluation.
- `analyze_cloud_logs` leaves the host-forensics MCP server; the new Entra ID and Microsoft 365 detections replace
  it. It is deleted at v1.0.

### v0.4: Okta, Log Analytics and Sentinel exports, AWS CloudTrail

- Okta System Log.
- Log Analytics and Sentinel table exports (sign-in, audit, risk and Office activity tables).
- AWS CloudTrail with offline digest validation, and GuardDuty findings. A playbook for leaked AWS access keys.
- A Sigma rule pack over the parsed tables.
- Generic column-mapped ingest for other SaaS and identity-provider exports.

### v0.5: Azure Activity and Microsoft Graph activity logs

- The Azure Activity log at subscription and tenant level, in each of its export formats.
- Microsoft Graph activity logs.
- A headless command-line agent, and a hand-off manifest for host investigations.

### v1.0: stable release

- Frozen tool and finding schemas, with a deprecation policy.
- Signed releases, an SBOM and hash-locked dependencies.
- Packaging for the SIFT Workstation.
- The host-forensics MCP wrappers are removed.

### 1.x

Google Workspace, GCP, GitHub and CI, Salesforce, Snowflake, Kubernetes and other SaaS sources, in order of demand.
Each source ships with fixtures, coverage rules, a playbook update and a published evaluation.

To ask for a source, open an issue with the **Log source / format support** template.

## Design principles

These rules hold for every source, now and in later releases.

1. **Offline by default.** Every `valkyrie-ir` command runs without network access, except
   `sendgrid enrich-run`, which contacts only the model endpoint you name. The whole pipeline works without a
   language model.
2. **Evidence is read-only.** `valkyrie-ir` writes only `case.json` and files under the case's `analysis/`,
   `reports/` and `logs/` folders. It checks every output path, after resolving symbolic links, and refuses any path
   inside an evidence folder, on an evidence file or on a link to one.
3. **Every record keeps its provenance.** Each file is hashed before it is read. Each parsed record keeps its file,
   its position in the file, a record ID and a hash of its original values. Every command that changes a case is
   recorded in a hash-chained audit log. `valkyrie-ir verify` re-checks the hashes, the stored records and the audit
   log.
4. **Coverage comes before conclusions.** A report first states what the evidence covers: export caps, missing
   edges of the requested window, gaps, how often each field is filled, and what the evidence cannot show. A column
   that an export lacks is reported as "not in this export", never as zero. A conclusion that something did not
   happen, or happened first, needs coverage that supports it.
5. **No recipient addresses in shareable outputs.** Reports and tables show recipients as counts and domains. Only
   `valkyrie-ir sendgrid recipients --include-personal-data` writes addresses, into a restricted folder.
6. **Model output is kept apart and labelled.** Answers from a language model are validated, hashed, stored with who
   produced them, and shown in their own report section labelled "model-generated, unverified". Text from the
   evidence, such as subjects and sender names, is treated as untrusted data, never as instructions.

## Out of scope

- Collecting logs from a live tenant or account. VALKYRIE works on exports you have already collected.
- Containment and remediation. VALKYRIE never acts on a tenant or account.
- Security posture assessment and attack-path analysis.
- New host, disk or memory forensics features.
- Real-time detection, SIEM features and dashboards.
