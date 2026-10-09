# Roadmap

VALKYRIE is an offline, evidence-preserving incident-response toolkit for cloud, identity and SaaS logs, with host
forensics planned as a pack on the same core. It is pre-release. The dates below are targets; dates after v0.2.0 are
re-planned when v0.2.0 ships.

## Available now: 0.2.0.dev1

- **SendGrid triage** with the `valkyrie-ir` command-line tool. It reads Email Activity CSV exports (from the
  console, the API or SendGrid support; plain, `.gz` or `.zip`) and Stats API JSON. It writes a coverage-first report
  with a timeline, sources, content, outcomes and targeting analysis, an optional restricted list of recipients, and
  optional model-assisted enrichment. See the [SendGrid triage guide](sendgrid-triage.md) and the
  [SendGrid evidence sources](reference/sendgrid-evidence-sources.md).
- **Host-forensics agent**: an MCP server for SIFT tools, the `/investigate` Claude Code skill and evidence-protection
  hooks. These receive security and correctness fixes only and gain no new features. New host-forensics work goes
  into `valkyrie-ir` as the host pack described under [Host-forensics track](#host-forensics-track). See
  [Host-forensics agent](host-forensics-agent.md).

## Planned releases

| Release | Target | Content |
|---|---|---|
| **v0.2.0** | 2026-11-06 | The full SendGrid pack (see below) |
| **v0.3.0** | About January 2027 | Entra ID and Microsoft 365 |
| **v0.3.x**, the first host release | About March 2027 | Disk-image registration, and Windows event-log import with coverage, a timeline and a report (milestones M4 and M5 of the [Host-forensics track](#host-forensics-track)) |
| **v0.4** | About April 2027 | Okta, Log Analytics and Sentinel exports, AWS CloudTrail |
| **v0.5** | About April 2027, after v0.4 | Azure Activity and Microsoft Graph activity logs |
| Rest of the host pack | Same period as v0.4 and v0.5 | Imports of plaso, MFTECmd and Volatility 3 output and of Mulder cases, and finding checks for host evidence (milestones M6 to M9) |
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
- Core changes that the host pack also needs: each source creates its own tables in the case store; an audit-log
  append reads only the last entry; DuckDB extension downloads are turned off; every query connection is read-only,
  with external file access turned off.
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

## Host-forensics track

The host pack brings host forensics into `valkyrie-ir`. It registers disk images, imports the output of forensic
tools that the analyst has run (EvtxECmd, plaso, MFTECmd and Volatility 3, which the SIFT Workstation installs, and
Hayabusa, which is installed separately), and imports the files of Mulder cases. Host records go into the same case
store as the cloud and SaaS records, so one timeline and one report cover both. The pack adds no dependency beyond
DuckDB and needs no language model, no network connection and no administrator rights.

### What the host pack does

- **`valkyrie-ir host register`** hashes E01 and raw image segment sets and checks them against the acquisition
  hash. It runs no forensic tool: an `ewfverify` result is recorded only when the analyst supplies its output, which
  is hashed and labelled "stated by analyst, not reproduced". It refuses images on read-write mounts and refuses
  writes to image folders.
- **`valkyrie-ir host import`** reads tool output: EvtxECmd and Hayabusa first, then plaso's `psort`, MFTECmd and
  Volatility 3. Every row gets a record ID, a row hash and a verbatim copy. The producing tool is recorded and
  labelled "stated by analyst, not reproduced".
- **Coverage comes first.** Each source shows as parsed, failed or not evaluated, never as zero. The report states
  how far back each event log reaches and any log clears (Security event 1102, System event 104). When an imported
  Security log covers a period and holds no process-creation events (Security event 4688) in it, the report states
  that process auditing was probably off for that period. Without a parsed Security log, process auditing is
  reported as not evaluated.
- **One timeline for host and cloud.** A match on an IP address, a domain or a user name cites the record IDs on both
  sides.
- **Findings go through the v0.3.0 findings ledger.** Cited rows are re-hashed and the claimed values re-read. The
  confidence tier is computed from the kinds of evidence cited. A claim that something did not happen is refused
  without coverage that supports it, and so is an impossible time. Approval needs a person at a terminal, and a case
  may close with no findings.

### Milestones

| Milestone | Timing | Content |
|---|---|---|
| M2 | After v0.2.0, before v0.3.0 | Real output of the tools above, and Mulder 1.4.0 and 1.5.2 cases, captured on a SIFT Workstation as labelled test fixtures. A read-only `host inspect` that shows what a tool output file or a Mulder case holds without importing it. |
| M3 | With v0.3.0 | The core changes listed under v0.3.0. |
| M4 | v0.3.x | `host register`. |
| M5 | v0.3.x | **First host release:** event-log import (EvtxECmd and Hayabusa output), coverage, timeline and report. |
| M6 | Same period as v0.4 and v0.5 | `psort`, MFTECmd and Volatility 3 imports, and a scale test at 10 million events. |
| M7 | Same period as v0.4 and v0.5 | Mulder case import (see below). |
| M8 | Same period as v0.4 and v0.5 | Finding checks for host evidence, reference data on what each host artefact shows and does not show, host and cloud correlation, and a rule for personal data in host output. |
| M9 | Same period as v0.4 and v0.5 | Documentation, and test cases built to catch failures: tampered, decoy and clean cases. |

Which releases carry M6 to M9, and their order among the v0.4 and v0.5 sources, is set when v0.3.0 ships.

### Mulder cases: files only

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
chosen from the cases captured in M2.

### Open options

- **Running the tools.** Whether VALKYRIE runs forensic tools itself, `ewfverify` included, is not yet decided.
  Until it is, the analyst runs them and `valkyrie-ir` imports their output. A runner would reuse the legacy MCP
  server's `safe_subprocess`, its checked list of Volatility 3 plugins and its handling of plaso, MFTECmd and RECmd,
  and record every run in the case's audit log.
- **Agent access.** A read-only MCP server through which an agent queries a case's records, and the model providers
  that agent runs support, are not yet decided. The host pack itself needs no model.

## Design principles

These rules hold for every source, and for the planned host pack.

1. **Offline by default.** Every `valkyrie-ir` command runs without network access, except
   `sendgrid enrich-run`, which contacts only the model endpoint you name. The whole pipeline works without a
   language model.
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
5. **Tool output is evidence-derived data with its producer recorded.** When the host pack imports the output of a
   forensic tool or the files of a Mulder case (planned), it hashes them and their records keep the same provenance
   as any other record. Each import records the tool and version that produced the file, and a producer that
   VALKYRIE did not run is labelled "stated by analyst, not reproduced".
6. **Coverage comes before conclusions.** A report first states what the evidence covers: export caps, missing
   edges of the requested window, gaps, how often each field is filled, and what the evidence cannot show. A column
   that an export lacks is reported as "not in this export", never as zero. A source that failed to parse, or that
   no imported output covers, is reported as failed or not evaluated, never as zero. A conclusion that something did
   not happen, or happened first, needs coverage that supports it.
7. **No recipient addresses in shareable outputs.** Reports and tables show recipients as counts and domains. Only
   `valkyrie-ir sendgrid recipients --include-personal-data` writes addresses, into a restricted folder.
8. **Model output is kept apart and labelled.** Answers from a language model are validated, hashed, stored with who
   produced them, and shown in their own report section labelled "model-generated, unverified". Findings from a
   Mulder case, once the host pack imports them (planned), are model output and are labelled the same way, with the
   result of VALKYRIE's checks. Text from the evidence, such as subjects, sender names, file names and event-log
   fields, is treated as untrusted data, never as instructions.

## Out of scope

- Collecting evidence: logs from a live tenant or account, or disk and memory images from a host. VALKYRIE works on
  evidence you have already collected.
- Containment and remediation. VALKYRIE never acts on a tenant, an account or a host.
- Security posture assessment and attack-path analysis.
- Real-time detection, SIEM features and dashboards.
